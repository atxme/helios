//! The negotiation protocol served on the public endpoint, and the in-tunnel
//! release that ends a committed transaction.

use super::*;

#[async_trait::async_trait]
impl NegotiationHandler for GatewayHandler {
    fn announced_identity(&self) -> GatewayIdentity {
        // What is actually served, read from the loaded identity rather than
        // from the configuration file: after a rotation the daemon has not
        // restarted for, those two disagree, and the client must be told the
        // truth so it can name the discrepancy.
        GatewayIdentity {
            wg_public_key: self.gateway_public_key.clone(),
            server_name: self.gateway_pq_certificate.subject.clone(),
        }
    }

    async fn resolve_admitted_peer(
        &self,
        certificate_sha256: &str,
        source: std::net::IpAddr,
    ) -> Option<String> {
        let resolved = self.certificate_peer(certificate_sha256).await?;
        match origin::classify(&*self.network.read().await, source) {
            origin::Origin::Public => Some(resolved),
            origin::Origin::Tunnel { peer_public_key } if peer_public_key == resolved => {
                Some(resolved)
            }
            origin::Origin::Tunnel { peer_public_key } => {
                tracing::warn!(
                    %source,
                    vip_owner = %peer_public_key,
                    certificate_peer = %resolved,
                    "key negotiation refused: an in-tunnel source belongs to another peer than \
                     the presented certificate"
                );
                None
            }
        }
    }

    async fn prepare(
        &self,
        certificate_sha256: String,
        source: std::net::IpAddr,
        authenticated: AuthenticatedKeyNegotiationRequest,
    ) -> Result<PreparedNegotiation, PublicError> {
        let request = &authenticated.request;
        // The gateway used to refuse in silence: the client received a code,
        // the operator saw nothing at all, and the two halves of the same
        // failure could not be put side by side. Every refusal below now says
        // which peer, which transaction and — above all — why.
        let transaction = hex_prefix(&request.transaction_id);
        let peer_key = request.client_wg_public_key.clone();
        request.validate().map_err(|_| {
            tracing::warn!(%transaction, peer = %peer_key, "key negotiation refused: malformed request");
            PublicError::Protocol
        })?;
        self.refuse_if_cut(&request.transaction_id, &peer_key)?;
        // Checked before the peer table is even consulted: an authentic
        // request meant for another gateway must not reach a slot here. In a
        // shared infrastructure two gateways trust the same operator CA, so
        // without this the transcript is portable between them.
        request
            .assert_addressed_to(
                &self.gateway_public_key,
                &self.gateway_pq_certificate.subject,
                &self.served_certificate_fingerprint,
            )
            .map_err(|_| {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    named_gateway = %request.gateway_wg_public_key,
                    // Free text of the peer: compared here, never written.
                    names_this_server =
                        request.server_name == self.gateway_pq_certificate.subject,
                    served_gateway = %self.gateway_public_key,
                    served_server = %self.gateway_pq_certificate.subject,
                    "key negotiation refused: this request names another gateway"
                );
                PublicError::Rejected
            })?;
        let now = unix_time_now().map_err(|error| {
            tracing::error!(
                %transaction,
                peer = %peer_key,
                %error,
                "key negotiation failed: the system clock cannot be read"
            );
            PublicError::Protocol
        })?;
        let (admitted_public_key, pq_fingerprint, minimum_mode, authenticated_epoch) = {
            let network = self.network.read().await;
            let (peer, pq_fingerprint) = self
                .registered_identity(&network, &certificate_sha256, now)
                .await
                .ok_or_else(|| {
                    tracing::warn!(
                        %transaction,
                        peer = %peer_key,
                        presented = %certificate_sha256,
                        "key negotiation refused: this client certificate is not admitted"
                    );
                    PublicError::Rejected
                })?;
            if peer.public_key != request.client_wg_public_key {
                tracing::warn!(
                    %transaction,
                    peer = %peer.name,
                    named = %request.client_wg_public_key,
                    admitted = %peer.public_key,
                    "key negotiation refused: the request names a WireGuard key other than the \
                     one this certificate is admitted for"
                );
                return Err(PublicError::Rejected);
            }
            (
                peer.public_key.clone(),
                pq_fingerprint,
                peer.minimum_key_negotiation_mode,
                // Under the guard the identity was resolved under: a
                // publication retiring it from here on moves this epoch.
                self.admission_epochs.current(&peer.public_key),
            )
        };
        // A peer without a floor is a plain WireGuard peer, which never
        // negotiates: it is refused like a mode below its floor.
        if !minimum_mode.is_some_and(|floor| request.mode.satisfies(floor)) {
            tracing::warn!(
                %transaction,
                peer = %peer_key,
                requested = ?request.mode,
                floor = ?minimum_mode,
                "key negotiation refused: mode below this peer's floor"
            );
            // `Rejected`, not a dedicated code. v4 answered `downgrade` here,
            // which let anyone read a peer's security floor off the public
            // port by trying one mode after another.
            return Err(PublicError::Rejected);
        }
        let in_tunnel = matches!(
            origin::classify(&*self.network.read().await, source),
            origin::Origin::Tunnel { .. }
        );
        // Every issuer the domain admits, and exactly one acceptable
        // fingerprint — the partner of the TLS half already proved. The
        // fingerprint decides before any signature is verified, so a caller
        // presenting a leaf this gateway never issued costs a hash.
        let issuers = self.client_leaf_issuers(now).await;
        let issuer_refs: Vec<&[u8]> = issuers.iter().map(Vec::as_slice).collect();
        authenticated
            .verify_against(&issuer_refs, &[pq_fingerprint.as_str()], now)
            .map_err(|error| {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    %error,
                    "key negotiation refused: ML-DSA-87 authentication failed \
                     (signature, PQ certificate, or a clock too far off)"
                );
                PublicError::Rejected
            })?;
        // The transaction lock serializes admission settlement, the latest
        // configured PSK snapshot, the runtime baseline snapshot, and the
        // reservation. Reading either secret before settlement could carry an
        // old cached baseline into a newly admitted slot.
        let (generation, address, previous_psk, baseline_static_psk) = {
            let mut state = self.transactions.lock().await;
            // The peer was admitted when it was looked up above; a reload may
            // have removed it since. Settled under this lock, a removal wins
            // over the reservation rather than racing it.
            self.settle_admission(&mut state, &admitted_public_key)
                .await?;
            if matches!(state.slot(&admitted_public_key).state, SlotState::Revoked) {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    "key negotiation refused: this peer was removed from admission meanwhile"
                );
                return Err(PublicError::Rejected);
            }
            if state.replay_set.contains(&request.transaction_id) {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    "key negotiation refused: transaction identifier already seen (replay)"
                );
                return Err(PublicError::Rejected);
            }
            if state.peers.contains(&admitted_public_key) {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    "key negotiation refused: a transaction is already in flight for this peer — \
                     the previous session has not been released yet"
                );
                return Err(PublicError::Rejected);
            }
            if let Some(until) = state.slot(&admitted_public_key).resting_until {
                if std::time::Instant::now() < until {
                    tracing::warn!(
                        %transaction,
                        peer = %peer_key,
                        "key negotiation refused: this peer is in the rest period a rolled-back \
                         candidate armed"
                    );
                    return Err(PublicError::Rejected);
                }
            }
            if in_tunnel
                && !origin::tunnel_renewal_allowed(
                    request.mode,
                    &state.slot(&admitted_public_key).state,
                )
            {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    mode = ?request.mode,
                    "key negotiation refused: through the tunnel, only a committed ml_kem slot \
                     may be renewed"
                );
                return Err(PublicError::Rejected);
            }
            // `prepare` reserves one generation and its eventual commit or
            // rollback consumes another. Refuse before reserving the peer or
            // recording the replay identifier if both transitions cannot be
            // represented.
            let Some(reserved_generation) =
                state.slot(&admitted_public_key).generation.checked_add(1)
            else {
                tracing::error!(
                    %transaction,
                    peer = %peer_key,
                    "key negotiation refused: peer generation is exhausted"
                );
                return Err(PublicError::Internal);
            };
            if reserved_generation.checked_add(1).is_none() {
                tracing::error!(
                    %transaction,
                    peer = %peer_key,
                    "key negotiation refused: peer generation has no terminal transition available"
                );
                return Err(PublicError::Internal);
            }

            let baseline_static_psk = self
                .static_psks
                .read()
                .await
                .get(&admitted_public_key)
                .map(SecretString::duplicate);
            // Keep the current configuration stable through reservation. All
            // awaited cache locks precede this read guard, and the backend is
            // called only after the enclosing block drops it.
            let network = self.network.read().await;
            let Some(peer) = network
                .peers
                .iter()
                .find(|peer| peer.public_key == admitted_public_key)
            else {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    "key negotiation refused: this peer left the configuration meanwhile"
                );
                return Err(PublicError::Rejected);
            };
            if !peer
                .minimum_key_negotiation_mode
                .is_some_and(|minimum| request.mode.satisfies(minimum))
            {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    requested = ?request.mode,
                    floor = ?peer.minimum_key_negotiation_mode,
                    "key negotiation refused: this peer's floor rose above the mode meanwhile"
                );
                return Err(PublicError::Rejected);
            }
            // Removed or re-identified since this connection proved its
            // identity: it must not reserve the slot of the new admission.
            if self.admission_epochs.current(&admitted_public_key) != authenticated_epoch {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    "key negotiation refused: this peer's admission was retired since it was \
                     authenticated"
                );
                return Err(PublicError::Rejected);
            }
            let address = peer.address.clone();
            let previous_psk = peer.preshared_key.as_ref().map(SecretString::duplicate);

            // Admission, policy and ownership are now checked under the slot
            // lock. No actor can reserve the peer between that check and this
            // insertion, and no await follows before the slot is preparing.
            state.peers.insert(admitted_public_key.clone());
            state.replay_set.insert(request.transaction_id);
            state.replay_order.push_back(request.transaction_id);
            while state.replay_order.len() > MAX_REPLAY_IDENTIFIERS {
                if let Some(expired) = state.replay_order.pop_front() {
                    state.replay_set.remove(&expired);
                }
            }
            // Reserved, not merely observed. Incrementing the generation and
            // claiming the slot happen under the **same** lock that reserved
            // the peer, so from here on every other actor — a delayed
            // `release`, the reclaimer, a rollback from an earlier
            // transaction — sees a generation it does not hold and a slot it
            // does not own, and is a no-op instead of a write.
            //
            // Reading the generation without taking it, as this did before,
            // left a window in which those actors still matched: they cleared
            // the data plane under a candidate that then committed.
            let slot = state.slot(&admitted_public_key);
            slot.generation = reserved_generation;
            slot.resting_until = None;
            // Checked above under the network guard the publication advances
            // it under, so it matches the admission just checked.
            slot.admission_epoch = authenticated_epoch;
            let previous_state = std::mem::replace(&mut slot.state, SlotState::Empty);
            slot.state = SlotState::Preparing {
                transaction_id: request.transaction_id,
                server_challenge: request.server_challenge,
                previous: Box::new(previous_state),
                address: address.clone(),
                previous_psk: previous_psk.as_ref().map(SecretString::duplicate),
                install_attempted: false,
                candidate: None,
            };
            (slot.generation, address, previous_psk, baseline_static_psk)
        };

        // The request proves a fresh commitment to the configured PSK when
        // it matches. Otherwise, only the settled runtime baseline may satisfy
        // a request that is continuing the existing static-PSK arrangement.
        let current_matches_static_request = request
            .static_psk_commitment
            .as_deref()
            .zip(previous_psk.as_ref().map(SecretString::expose))
            .is_some_and(|(presented, current)| {
                aether::key_negotiation::static_psk_commitment(
                    current,
                    &request.transaction_id,
                    &request.client_nonce,
                    &request.server_challenge,
                    &request.client_wg_public_key,
                    &self.gateway_public_key,
                )
                .is_ok_and(|expected| {
                    aether::key_negotiation::commitments_match(&expected, presented)
                })
            });
        let configured_static_psk = if current_matches_static_request {
            previous_psk.as_ref().map(SecretString::expose)
        } else {
            baseline_static_psk.as_ref().map(SecretString::expose)
        };

        let gateway_nonce = match random_nonce() {
            Ok(nonce) => nonce,
            Err(error) => {
                tracing::error!(
                    %transaction,
                    peer = %peer_key,
                    %error,
                    "key negotiation failed: no gateway nonce could be drawn"
                );
                self.abandon(
                    request.transaction_id,
                    request.server_challenge,
                    Some(generation),
                    &request.client_wg_public_key,
                )
                .await;
                return Err(PublicError::Protocol);
            }
        };
        let material = match prepare_key_material(
            request,
            &self.gateway_public_key,
            gateway_nonce,
            configured_static_psk,
            DEFAULT_CONFIRMATION_TIMEOUT,
        ) {
            Ok(material) => material,
            Err(error) => {
                tracing::warn!(
                    %transaction,
                    peer = %peer_key,
                    ?error,
                    "key negotiation refused: preparing the key material failed"
                );
                self.abandon(
                    request.transaction_id,
                    request.server_challenge,
                    Some(generation),
                    &request.client_wg_public_key,
                )
                .await;
                return Err(error);
            }
        };

        let response = match authenticate_response(
            material.response,
            self.gateway_pq_certificate.clone(),
            self.gateway_pq_private_key.as_slice(),
        ) {
            Ok(response) => response,
            Err(error) => {
                tracing::error!(
                    %transaction,
                    peer = %peer_key,
                    %error,
                    "key negotiation failed: the response could not be signed"
                );
                self.abandon(
                    request.transaction_id,
                    request.server_challenge,
                    Some(generation),
                    &request.client_wg_public_key,
                )
                .await;
                return Err(PublicError::Protocol);
            }
        };

        let client_pq_public_key = authenticated.certificate.ml_dsa_87_public_key.clone();
        let client_certificate = authenticated.certificate.clone();
        let record_certificate_sha256 = certificate_sha256.clone();
        let (mode, server_challenge) = (request.mode, request.server_challenge);
        let record_key = admitted_public_key.clone();
        let record_address = address.clone();
        // Called by `install_candidate` right after the pose and its
        // handshake read, under the same lock: the instants taken here are
        // the pose's.
        let transaction_record = move |handshake_at_pose| Transaction {
            public_key: record_key,
            address: record_address,
            client_pq_public_key,
            mode,
            server_challenge,
            generation,
            handshake_at_pose,
            posed_at: std::time::Instant::now(),
            posed_boot: Clocks::read().boot,
            posed_wall: std::time::SystemTime::now(),
            client_certificate,
            certificate_sha256: record_certificate_sha256,
        };
        let learned_static_psk =
            if request.mode == ProtectionMode::StaticPsk && current_matches_static_request {
                previous_psk.as_ref().map(SecretString::duplicate)
            } else {
                None
            };
        if let Err(error) = self
            .install_candidate(
                request.transaction_id,
                &admitted_public_key,
                &address,
                generation,
                mode,
                material.psk,
                learned_static_psk,
                transaction_record,
            )
            .await
        {
            // Posed **before** answering, always: a client that received a PSK
            // the data plane refused would handshake with nobody.
            tracing::warn!(
                %transaction,
                peer = %peer_key,
                ?error,
                "key negotiation refused: installing the PSK on the data plane failed"
            );
            self.abandon(
                request.transaction_id,
                request.server_challenge,
                Some(generation),
                &request.client_wg_public_key,
            )
            .await;
            return Err(error);
        }
        tracing::info!(
            %transaction,
            peer = %peer_key,
            mode = ?request.mode,
            confirmation_timeout_s = DEFAULT_CONFIRMATION_TIMEOUT.as_secs(),
            "key negotiation prepared: PSK installed, awaiting the client's confirmation"
        );
        Ok(PreparedNegotiation {
            response,
            confirmation_timeout: DEFAULT_CONFIRMATION_TIMEOUT,
            reserved_generation: generation,
        })
    }

    async fn confirm(
        &self,
        confirmation: AuthenticatedKeyNegotiationConfirmation,
    ) -> Result<AuthenticatedKeyNegotiationCommit, PublicError> {
        self.confirm_unless_departed(confirmation, Box::pin(std::future::pending()))
            .await
    }

    /// Point of no return.
    ///
    /// The order below is normative (spec §11.2): verify the signature,
    /// **prove a WireGuard handshake**, persist the floor, sign, and only
    /// then record what the slot now holds. Persisting the floor before
    /// signing is deliberate — a floor that rises for a session the client
    /// never saw committed is still correct, because the peer just proved a
    /// WireGuard handshake at that level, whereas a floor lost to a crash
    /// between signing and writing is a security property gone. Of the two
    /// possible mistakes, one is not a mistake.
    ///
    /// Once this returns `Ok`, no caller may roll back. A commit that cannot
    /// be delivered leaves the slot armed and the client renegotiates, which
    /// converges; undoing it would hand a client a valid commit against a
    /// gateway that had restored the previous state.
    ///
    /// `departed` is looked at between two reads of the data plane, and
    /// nowhere else. A last read follows it, so that a proof already there wins
    /// over a peer that left; from the proof on, the commit goes to its end
    /// (§11.5).
    async fn confirm_unless_departed(
        &self,
        confirmation: AuthenticatedKeyNegotiationConfirmation,
        mut departed: Departure<'_>,
    ) -> Result<AuthenticatedKeyNegotiationCommit, PublicError> {
        let transaction_id = confirmation.confirmation.transaction_id;
        // §11.2, step 1: the `preparing` transaction and its generation come
        // first. Presence in `active` alone stood in for ownership, and the
        // generation was compared only after the handshake read (AUD-08
        // D-04). The check is repeated under the lock that signs, because
        // the slot can still move during the awaits in between.
        let (
            client_pq_public_key,
            public_key,
            mode,
            server_challenge,
            before,
            generation,
            posed_at,
        ) = {
            let mut state = self.transactions.lock().await;
            let found = state.active.get(&transaction_id).map(|transaction| {
                (
                    transaction.client_pq_public_key.clone(),
                    transaction.public_key.clone(),
                    transaction.mode,
                    transaction.server_challenge,
                    transaction.handshake_at_pose,
                    transaction.generation,
                    transaction.posed_at,
                )
            });
            let Some(found) = found else {
                tracing::warn!(
                    transaction = %hex_prefix(&transaction_id),
                    "confirmation refused: no transaction of this name is held"
                );
                return Err(PublicError::Rejected);
            };
            let slot = state.slot(&found.1);
            let owned = slot.generation == found.5
                && matches!(
                    &slot.state,
                    SlotState::Preparing { transaction_id: owner, .. } if *owner == transaction_id
                );
            if !owned {
                tracing::warn!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %found.1,
                    reserved = found.5,
                    current = slot.generation,
                    "confirmation refused: this peer's slot moved on since the candidate was posed"
                );
                return Err(PublicError::Rejected);
            }
            found
        };
        if confirmation.confirmation.server_challenge != server_challenge {
            tracing::warn!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                "confirmation refused: it carries another transaction's challenge"
            );
            return Err(PublicError::Rejected);
        }
        confirmation.verify(&client_pq_public_key).map_err(|_| {
            tracing::warn!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                "confirmation refused: its signature is not the client's"
            );
            PublicError::Rejected
        })?;

        // The gateway's own proof, and the only one that involves the peer's
        // **WireGuard** private key.
        //
        // Everything verified above proves possession of the client's TLS and
        // ML-DSA-87 identities. Those are two keys; the tunnel rests on a
        // third. An attacker who stole a client's negotiation identity but
        // not its WireGuard key could, without this check, present a
        // well-formed confirmation and have the gateway commit a PSK of their
        // choosing into that peer's slot — which cuts the genuine client off,
        // since a slot filled on one side only fails every handshake.
        //
        // The client is told to confirm *after* it observes a handshake, so
        // by the time this runs the data plane has the evidence. The
        // reference was read once the candidate was posed and before the
        // client was answered, so a strictly later value can only come from
        // a handshake made with the candidate. Comparing
        // raw observations rather than clocks keeps the check independent of
        // system time: only the backend's own notion of "later" matters.
        // One read gives both the proof and the byte baseline §12.3 sets at
        // the commit.
        //
        // Read again until the confirmation delay runs out (§11.3, §13 « dans
        // le délai »). The client confirms once *it* sees the handshake, and
        // the gateway, as responder, may record it a moment later — when the
        // client's first packet on the new session arrives. A single read
        // turned that race into a rollback of a valid candidate (AUD-08
        // D-21). The deadline is the pose's, on the runtime clock.
        let remaining = DEFAULT_CONFIRMATION_TIMEOUT.saturating_sub(posed_at.elapsed());
        // `remaining` is at most DEFAULT_CONFIRMATION_TIMEOUT, a 45-second
        // constant, and no client input reaches it: the sum stays within the
        // range of the runtime's monotonic clock.
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "remaining <= DEFAULT_CONFIRMATION_TIMEOUT, a 45-second constant; the monotonic clock cannot overflow by that"
        )]
        let deadline = tokio::time::Instant::now() + remaining;
        let mut pause = HANDSHAKE_PROOF_POLL_FIRST;
        // A diagnostic count of the reads made before the proof or the deadline.
        let mut reads = 0u32;
        let mut peer_left = false;
        let (observed, handshake_proven) = loop {
            let observed = self.observe_peer(&public_key).await.inspect_err(|_| {
                tracing::error!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    "confirmation failed: the data plane cannot be read for the handshake proof"
                );
            })?;
            reads = reads.saturating_add(1);
            let proven = match (before, observed.last_handshake) {
                (_, None) => false,
                (None, Some(_)) => true,
                (Some(before), Some(after)) => after > before,
            };
            if proven || peer_left || tokio::time::Instant::now() >= deadline {
                break (observed, proven);
            }
            tokio::select! {
                () = &mut departed => peer_left = true,
                () = tokio::time::sleep(pause.min(remaining)) => {}
            }
            pause = pause.saturating_mul(2).min(HANDSHAKE_PROOF_POLL_MAX);
        };
        tracing::debug!(
            transaction = %hex_prefix(&transaction_id),
            reads,
            waited_ms = u64::try_from(posed_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            proven = handshake_proven,
            "handshake proof read from the data plane"
        );
        if !handshake_proven && peer_left {
            tracing::warn!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                "confirmation refused: the connection closed before a WireGuard handshake proved \
                 the candidate PSK"
            );
            return Err(PublicError::Rejected);
        }
        if !handshake_proven {
            tracing::warn!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                "confirmation refused: no WireGuard handshake observed since the candidate PSK \
                 was posed, so the confirming party has not proven it holds the peer's WireGuard \
                 private key"
            );
            return Err(PublicError::Rejected);
        }

        // Compare-and-swap before anything durable happens. The candidate
        // this confirmation speaks for must still be the one the slot holds:
        // if the generation has moved, or the slot is no longer `preparing`
        // for this transaction, then the PSK about to be committed is not the
        // PSK on the data plane, and signing a commit for it would hand the
        // client a receipt for a secret the gateway does not have.
        {
            let mut state = self.transactions.lock().await;
            // A peer removed since the candidate was posed is revoked here,
            // which moves the generation: the check below then refuses.
            self.settle_admission(&mut state, &public_key).await?;
            let slot = state.slot(&public_key);
            let still_ours = slot.generation == generation
                && matches!(
                    &slot.state,
                    SlotState::Preparing { transaction_id: owner, .. } if *owner == transaction_id
                );
            if !still_ours {
                tracing::warn!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    reserved = generation,
                    current = slot.generation,
                    "confirmation refused: this peer's slot moved on since the candidate was posed"
                );
                return Err(PublicError::Rejected);
            }
            if slot.generation.checked_add(1).is_none() {
                tracing::error!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    "confirmation refused: peer generation is exhausted"
                );
                return Err(PublicError::Internal);
            }
        }

        // The wait for the lock of `network.toml` comes before the check below.
        // A lock that could not be taken is reported after it, so that a client
        // whose trust is gone is refused as such.
        let floor_file = self.floor_lock(&public_key, mode).await;

        // §11.2, step 4: the client's trust is read again at the instant of
        // the commit, after the proof wait and before any durable effect. The
        // request evaluated it once, and a certificate that expired or was
        // revoked while the transaction waited must not commit. A failure is
        // refused here; the caller rolls the candidate back under the reserved
        // generation, so the floor and the store are left as they were.
        let (client_certificate, certificate_sha256) = {
            let state = self.transactions.lock().await;
            let transaction = state.active.get(&transaction_id).ok_or_else(|| {
                tracing::warn!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    "confirmation refused: the transaction ended before the trust check"
                );
                PublicError::Rejected
            })?;
            (
                transaction.client_certificate.clone(),
                transaction.certificate_sha256.clone(),
            )
        };
        // A candidate posed just before the operator cut the negotiations is
        // rolled back like the ones below.
        self.refuse_if_cut(&transaction_id, &public_key)?;
        let now = unix_time_now().map_err(|error| {
            tracing::error!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                %error,
                "confirmation failed: the system clock cannot be read"
            );
            PublicError::Internal
        })?;
        let Some(pins) = self
            .client_trust_holds(&certificate_sha256, &client_certificate, &public_key, now)
            .await
        else {
            tracing::warn!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                "confirmation refused: the client's trust no longer holds at the commit \
                 (certificate expired or revoked, or its pin or issuer is no longer admitted)"
            );
            return Err(PublicError::Rejected);
        };

        self.raise_security_floor(floor_file?, &public_key, mode, &pins)
            .await?;

        // The signature is the point of no return (§11.2, step 5), so it is
        // produced under the lock that records the transition, after the
        // last check that may still fail and with no `await` between the
        // two. Signed earlier, the task could be destroyed while waiting for
        // this lock and the guard would restore the slot behind a commit
        // that already existed (AUD-08 D-25). Every failure up to the
        // signature itself rolls back; nothing after it can fail.
        //
        // Dropping the reservation and recording what the slot now holds are
        // one locked step. Two steps left a window between them in which the
        // next request could reserve the freed peer and pose its own
        // candidate, only for this transaction's tail to overwrite the slot
        // record with its own — describing a PSK the data plane no longer
        // carried.
        let (commit, transaction, committed_generation) = {
            let mut state = self.transactions.lock().await;
            // Checked again at the point of no return: a removal between the
            // check above and this lock must not end in a signed commit.
            self.settle_admission(&mut state, &public_key).await?;
            if !state.active.contains_key(&transaction_id) {
                tracing::warn!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    "confirmation refused: the transaction ended before the signature, this peer \
                     removed or its slot taken back"
                );
                return Err(PublicError::Rejected);
            }
            let slot = state.slot(&public_key);
            if slot.generation != generation {
                tracing::warn!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    reserved = generation,
                    current = slot.generation,
                    "confirmation refused: this peer's slot moved on before the signature"
                );
                return Err(PublicError::Rejected);
            }
            let Some(next_generation) = slot.generation.checked_add(1) else {
                tracing::error!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    "confirmation refused: peer generation is exhausted"
                );
                return Err(PublicError::Internal);
            };
            let commit = authenticate_commit(
                server_challenge,
                transaction_id,
                self.gateway_pq_private_key.as_slice(),
            )
            .map_err(|error| {
                tracing::error!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    %error,
                    "confirmation failed: the commit cannot be signed"
                );
                PublicError::Internal
            })?;
            // Past this line the transaction is irreversible: its rollback
            // data is dropped rather than moved to a second map.
            let Some(transaction) = state.active.remove(&transaction_id) else {
                return Err(PublicError::Internal);
            };
            state.peers.remove(&transaction.public_key);
            let slot = state.slot(&transaction.public_key);
            // A candidate already judged against the ceiling keeps its volume
            // and its block through its own commit: it is the same PSK.
            let judged = match &slot.state {
                SlotState::Preparing {
                    candidate: Some(candidate),
                    ..
                } => Some((candidate.bytes_baseline, candidate.ceiling)),
                _ => None,
            };
            let (judged_baseline, ceiling) = judged.unwrap_or_default();
            // Two committed states, because the two modes leave two different
            // things in the slot. `ml_kem` leaves a fresh secret this
            // transaction owns, expires and may release. `static_psk` leaves
            // the value the operator configured on both peers: the
            // transaction proved possession of it and ends, but the secret
            // was there before and stays after, owned by nobody.
            slot.state = match mode {
                ProtectionMode::StaticPsk => SlotState::ConfiguredStatic,
                _ => SlotState::Committed(InstalledPsk {
                    transaction_id,
                    public_key: transaction.public_key.clone(),
                    address: transaction.address.clone(),
                    installed_at: transaction.posed_at,
                    installed_boot: transaction.posed_boot,
                    installed_wall: transaction.posed_wall,
                    bytes_baseline: judged_baseline.or(observed.transfer_bytes),
                    ceiling,
                    handshake_seen: HandshakeSighting {
                        value: observed.last_handshake,
                        at: std::time::Instant::now(),
                    },
                }),
            };
            slot.generation = next_generation;
            (commit, transaction, next_generation)
        };
        // Both modes: a static PSK's commit is a completed negotiation too.
        self.rotations
            .record(RotationEvent::Committed, std::time::Instant::now());
        tracing::info!(
            transaction = %hex_prefix(&transaction_id),
            peer = %transaction.public_key,
            mode = ?mode,
            generation = committed_generation,
            "key negotiation committed: the floor is persisted and the slot is final"
        );
        Ok(commit)
    }

    async fn rollback(
        &self,
        transaction_id: [u8; 16],
        server_challenge: [u8; SERVER_CHALLENGE_LEN],
        reserved_generation: Option<u64>,
        client_wg_public_key: &str,
    ) {
        tracing::info!(
            transaction = %hex_prefix(&transaction_id),
            peer = %client_wg_public_key,
            "key negotiation rolled back: the peer's previous PSK slot is restored"
        );
        // Ownership-guarded: if anything has touched this peer's slot since
        // the transaction reserved it, the restore is a no-op rather than a
        // write that would undo a newer negotiation.
        self.abandon(
            transaction_id,
            server_challenge,
            reserved_generation,
            client_wg_public_key,
        )
        .await;
        self.rotations
            .record(RotationEvent::RolledBack, std::time::Instant::now());
    }
}

/// Explicit teardown, arriving **inside the WireGuard tunnel**.
///
/// The gateway learns the caller's identity from the source VIP, which
/// `helios_api::auth::require_peer` has already resolved against the peer
/// table; this only ever *compares* the keys the body carries. So a release
/// engages the peer's WireGuard key — proved by the packet having crossed the
/// tunnel at all — on top of its ML-DSA-87 identity.
///
/// Idempotent and deliberately uninformative: cleared, already empty, owned by
/// another transaction, still `preparing` and holding a configured static PSK
/// are one and the same answer. Telling them apart would be an oracle on a
/// peer's state.
#[async_trait::async_trait]
impl helios_api::key_negotiation::PskReleaseHandler for GatewayHandler {
    async fn release(
        &self,
        caller_wg_public_key: &str,
        authenticated: AuthenticatedPskRelease,
    ) -> Result<(), PskReleaseRefusal> {
        let release = &authenticated.release;
        if release.protocol_version != KEY_NEGOTIATION_VERSION {
            return Err(PskReleaseRefusal::Protocol);
        }
        // The body's own copy of the client key is checked against the one the
        // transport proved, never used to find a peer. A negotiation identity
        // stolen from one client therefore cannot aim a release at another.
        if release.client_wg_public_key != caller_wg_public_key {
            tracing::warn!(
                peer = %caller_wg_public_key,
                "release refused: the body names another peer than the source VIP"
            );
            return Err(PskReleaseRefusal::Rejected);
        }
        if release.gateway_wg_public_key != self.gateway_public_key {
            tracing::warn!(
                peer = %caller_wg_public_key,
                "release refused: it names another gateway"
            );
            return Err(PskReleaseRefusal::Rejected);
        }
        let now = unix_time_now().map_err(|_| PskReleaseRefusal::Internal)?;
        // The tunnel proves identity without a TLS half, so any acceptable
        // PQ generation can sign. A revoked record authorizes none.
        let fingerprints = match self
            .registered_pq_fingerprints(caller_wg_public_key, now)
            .await
        {
            Some(pins) if pins.is_empty() => return Err(PskReleaseRefusal::Rejected),
            Some(pins) => pins,
            None => {
                let network = self.network.read().await;
                let pin = network
                    .peers
                    .iter()
                    .find(|peer| peer.public_key == caller_wg_public_key)
                    .and_then(|peer| peer.key_negotiation_pq_certificate_sha256.clone())
                    .ok_or(PskReleaseRefusal::Rejected)?;
                vec![pin]
            }
        };
        let issuers = self.client_leaf_issuers(now).await;
        let issuer_refs: Vec<&[u8]> = issuers.iter().map(Vec::as_slice).collect();
        let acceptable: Vec<&str> = fingerprints.iter().map(String::as_str).collect();
        authenticated
            .verify_against(&issuer_refs, &acceptable, now)
            .map_err(|error| {
                tracing::warn!(
                    peer = %caller_wg_public_key,
                    %error,
                    "release refused: authentication failed"
                );
                PskReleaseRefusal::Rejected
            })?;

        // Classification and action share one lock inside
        // `release_owned_slot`. If confirmation wins that lock first this
        // clears the PSK it just committed; if the release wins, the slot is
        // not committed yet and nothing is touched.
        match self
            .release_owned_slot(release.installed_transaction_id, caller_wg_public_key)
            .await
        {
            Ok(true) => {
                tracing::info!(
                    peer = %caller_wg_public_key,
                    transaction = %hex_prefix(&release.installed_transaction_id),
                    "signed release accepted: clearing the PSK slot"
                );
                Ok(())
            }
            Ok(false) => {
                tracing::info!(
                    peer = %caller_wg_public_key,
                    "release does not name the committed transaction that owns this peer's \
                     slot; answering without touching anything"
                );
                Ok(())
            }
            // §7.5 (D-202): every failure here depends on the slot (its owner,
            // its generation, its admission), so a status of its own would
            // tell the caller what the slot holds. It answers as every no-op
            // does; the failure is logged, and Orion
            // decides nothing on the answer.
            Err(error) => {
                tracing::warn!(
                    peer = %caller_wg_public_key,
                    ?error,
                    "could not apply the signed release to the PSK slot; the caller is answered \
                     as for a no-op"
                );
                Ok(())
            }
        }
    }
}

fn random_nonce() -> Result<[u8; 16]> {
    let mut nonce = [0u8; 16];
    aether::random::fill_public(&mut nonce)
        .map_err(|error| anyhow::anyhow!("the approved DRBG refused: {error}"))?;
    Ok(nonce)
}

impl GatewayHandler {
    /// The peer's admission pins if the client's trust holds at `now`, `None`
    /// otherwise. Evaluated as the request evaluated it: the identity admitted
    /// for the TLS fingerprint decides the PQ fingerprint, then the certificate
    /// is checked against the issuers and fingerprint the gateway holds at that
    /// instant (D-12).
    async fn client_trust_holds(
        &self,
        certificate_sha256: &str,
        certificate: &PqCertificate,
        peer_key: &str,
        now: u64,
    ) -> Option<AdmissionPins> {
        let (pq_fingerprint, pins) = {
            let network = self.network.read().await;
            self.registered_identity(&network, certificate_sha256, now)
                .await
                .filter(|(peer, _)| peer.public_key == peer_key)
                .map(|(peer, pq_fingerprint)| (pq_fingerprint, AdmissionPins::of(peer)))
        }?;
        let issuers = self.client_leaf_issuers(now).await;
        let issuer_refs: Vec<&[u8]> = issuers.iter().map(Vec::as_slice).collect();
        verify_client_certificate_trust(
            certificate,
            peer_key,
            &issuer_refs,
            &[pq_fingerprint.as_str()],
            now,
        )
        .is_ok()
        .then_some(pins)
    }

    /// The peer a certificate fingerprint is admitted for, ignoring where the
    /// connection comes from.
    async fn certificate_peer(&self, certificate_sha256: &str) -> Option<String> {
        let now = unix_time_now().ok()?;
        let network = self.network.read().await;
        let (peer, _) = self
            .registered_identity(&network, certificate_sha256, now)
            .await?;
        Some(peer.public_key.clone())
    }
}
