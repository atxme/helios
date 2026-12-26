//! The certificate service: the one owner of the registry, and its
//! maintenance loop.

use super::*;

use std::collections::HashMap;
use std::time::Duration;
use tokio::time::Instant;

use aether::certificates::encoding::Fingerprint;

/// The window over which one peer's questions to the authority are counted.
///
/// Each question costs a relay, the authority's manifest signature and a write
/// of the registry, and a peer can poll as fast as it likes.
const AUTHORITY_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// How many of them one peer may cause in that window: more than one, so that
/// a lost answer or a peer that caught up does not wait the window out.
const AUTHORITY_CHECKS_PER_INTERVAL: u8 = 3;

/// What this gateway holds that a peer current on every declared value may
/// still be owed: the request carries none of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Undeclared {
    /// The revocation counter of the gateway identity. It never returns to
    /// zero.
    revocation_epoch: u64,
    /// The CA-PQ and client CA-TLS rotations in preparation, by the
    /// fingerprint of the document that staged each. An anchor's epoch moves
    /// at retirement only, and the authority offers a rotation before its
    /// `activation_at` only.
    ca_rotation: Option<Fingerprint>,
    client_tls_ca_rotation: Option<Fingerprint>,
}

impl Undeclared {
    pub(super) fn at(state: &helios_provisioning::certificates::RegistryState, now: u64) -> Self {
        let preparing = |activation_at: Option<u64>| activation_at.is_some_and(|at| now < at);
        Self {
            revocation_epoch: state.gateway.revocation_epoch,
            ca_rotation: state
                .gateway
                .next_ca_transition_fingerprint
                .filter(|_| preparing(state.gateway.ca_activation_at)),
            client_tls_ca_rotation: state
                .client_tls_ca
                .next_transition_fingerprint
                .filter(|_| preparing(state.client_tls_ca.activation_at)),
        }
    }

    pub(super) fn is_nothing(&self) -> bool {
        self.revocation_epoch == 0
            && self.ca_rotation.is_none()
            && self.client_tls_ca_rotation.is_none()
    }
}

/// The questions asked on behalf of one peer in the current window.
struct AuthorityCheck {
    /// What the gateway held then: a later decision is asked at once.
    undeclared: Undeclared,
    /// The start of the window.
    asked_at: Instant,
    /// How many relays the window has seen.
    relays: u8,
    /// Whether the authority answered: a failure must never read as "nothing".
    answered: bool,
}

impl AuthorityCheck {
    fn new(undeclared: Undeclared, asked_at: Instant) -> Self {
        Self {
            undeclared,
            asked_at,
            relays: 0,
            answered: false,
        }
    }
}

/// What asking the authority for a transaction came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthorityAnswer {
    /// There is nothing to give, or this gateway has no authority.
    Nothing,
    /// A transaction was built and queued for the peer.
    Queued,
    /// The authority did not answer, refused, or built something unusable.
    Failed,
}

/// Owner of the registry, and the only writer of its file.
pub struct CertificateService {
    pub(super) registry: SharedRegistry,
    pub(super) signer: Arc<dyn StageReceiptSigner>,
    /// TPM-derived unlock material retained only so step 9 can atomically
    /// replace the sealed active gateway identity at `not_after`.
    pub(super) gateway_identity_secret: Option<helios_tpm::SecretKey>,
    /// The operator's order to stop negotiating, which the handler obeys.
    pub(super) negotiation_cut: crate::key_negotiation::NegotiationCut,
    /// The authority's transaction producer, when this gateway has one.
    ///
    /// `None` on a gateway deployed without Astra, and that is a supported
    /// shape, not a degraded one: such a domain distributes nothing, so a
    /// lagging client is told the authority has queued nothing — the same
    /// answer, reached without a call that could not succeed.
    authority: Option<Arc<dyn ::astra_channel::TrustUpdatePreparer>>,
    /// One entry per admitted peer at most, keyed by its WireGuard key.
    authority_checks: Mutex<HashMap<String, AuthorityCheck>>,
    /// Fingerprint of the last revocation Astra had applied here, signature
    /// included. In memory: after a restart, a repetition is refused again.
    pub(super) last_revocation: Mutex<Option<Fingerprint>>,
}

impl CertificateService {
    pub fn new(registry: SharedRegistry, signer: Arc<dyn StageReceiptSigner>) -> Self {
        Self {
            registry,
            signer,
            gateway_identity_secret: None,
            negotiation_cut: crate::key_negotiation::NegotiationCut::default(),
            authority: None,
            authority_checks: Mutex::default(),
            last_revocation: Mutex::default(),
        }
    }

    pub fn with_gateway_identity_secret(mut self, secret: Option<helios_tpm::SecretKey>) -> Self {
        self.gateway_identity_secret = secret;
        self
    }

    /// The same service, able to stop the negotiations of the running handler.
    pub fn with_negotiation_cut(mut self, cut: crate::key_negotiation::NegotiationCut) -> Self {
        self.negotiation_cut = cut;
        self
    }

    /// The same service, able to ask the authority to build a transaction.
    pub fn with_authority(
        mut self,
        authority: Arc<dyn ::astra_channel::TrustUpdatePreparer>,
    ) -> Self {
        self.authority = Some(authority);
        self
    }

    /// Asks the authority to build what this lagging peer is missing, and
    /// queues it (spec §0.6).
    ///
    /// An authority's failure is a log line and [`AuthorityAnswer::Failed`],
    /// not an error: for a lagging peer an empty queue already says it, and
    /// only a current peer has to be told apart from "nothing to give".
    ///
    /// What is relayed is a **canonical object this gateway builds**: the
    /// client's authenticated request, the caller resolved from the source
    /// VIP, and the peer snapshot the registry holds. Never the client's
    /// method, path or headers.
    pub(super) async fn prepare_from_authority(
        &self,
        caller: &WireGuardKey,
        request: &aether::certificates::transport::AuthenticatedTrustUpdateRequest,
        now: u64,
    ) -> Result<AuthorityAnswer, TrustUpdateRefusal> {
        let Some(authority) = &self.authority else {
            return Ok(AuthorityAnswer::Nothing);
        };
        let peer = {
            let registry = self.registry.lock().await;
            let peer = registry.peer(caller).ok_or(TrustUpdateRefusal::Rejected)?;
            ::astra_channel::PeerCertificateStateView {
                name: peer.name.clone(),
                state: peer.state.clone(),
                active_pq_certificate: peer.active_pq_certificate.clone(),
                admission_pq_ca: admission_pq_ca(),
            }
        };
        let relayed = ::astra_channel::RelayedTrustUpdatePreparation {
            caller_wg_public_key: *caller,
            request: Box::new(request.clone()),
            peer: Box::new(peer),
        };
        let prepared = match authority.prepare(&relayed).await {
            Ok(prepared) => prepared,
            Err(refusal) => {
                tracing::warn!(
                    peer = %caller, ?refusal,
                    "the authority refused to prepare a transaction for this peer"
                );
                return Ok(AuthorityAnswer::Failed);
            }
        };
        let Some(transaction) = prepared.transaction else {
            return Ok(AuthorityAnswer::Nothing);
        };
        let mut registry = self.registry.lock().await;
        if let Err(error) =
            registry.stage_distribution(caller, transaction.manifest, transaction.chunks, now)
        {
            // The authority built something this gateway will not queue. That
            // is a disagreement worth naming: the two ends hold the same
            // registry contract, and a refusal here means one of them moved.
            tracing::error!(
                peer = %caller, %error,
                "the authority prepared a transaction this gateway refused to queue"
            );
            return Ok(AuthorityAnswer::Failed);
        }
        Ok(AuthorityAnswer::Queued)
    }

    /// Asks the authority what this peer is missing, at most
    /// [`AUTHORITY_CHECKS_PER_INTERVAL`] times per [`AUTHORITY_CHECK_INTERVAL`]
    /// and state of [`Undeclared`], whatever the peer declares.
    ///
    /// A peer signs the values it declares, so it can ask, as current or as
    /// lagging, as often as it likes. Past the bound the last outcome stands:
    /// `Ok` if the authority answered, so that the caller reads the queue and
    /// nothing else, [`TrustUpdateRefusal::Unavailable`] if it did not.
    pub(super) async fn ask_authority(
        &self,
        caller: &WireGuardKey,
        request: &aether::certificates::transport::AuthenticatedTrustUpdateRequest,
        undeclared: Undeclared,
        now: u64,
    ) -> Result<(), TrustUpdateRefusal> {
        let peer = caller.to_base64();
        let relay = {
            let mut checks = self.authority_checks.lock().await;
            let asked_at = Instant::now();
            checks.retain(|_, check| {
                asked_at.duration_since(check.asked_at) < AUTHORITY_CHECK_INTERVAL
            });
            let check = checks
                .entry(peer.clone())
                .or_insert_with(|| AuthorityCheck::new(undeclared, asked_at));
            // The gateway's own state changed, not the peer's: a new window.
            if check.undeclared != undeclared {
                *check = AuthorityCheck::new(undeclared, asked_at);
            }
            if check.relays >= AUTHORITY_CHECKS_PER_INTERVAL {
                return if check.answered {
                    Ok(())
                } else {
                    Err(TrustUpdateRefusal::Unavailable)
                };
            }
            // Recorded before the relay, so that concurrent polls and a
            // cancelled one count against the bound.
            check.relays = check.relays.saturating_add(1);
            check.answered = false;
            (check.asked_at, check.relays)
        };
        if self.prepare_from_authority(caller, request, now).await? == AuthorityAnswer::Failed {
            return Err(TrustUpdateRefusal::Unavailable);
        }
        // The last relay started decides: an older one answering late must not
        // cover for a newer one that failed.
        if let Some(check) = self.authority_checks.lock().await.get_mut(&peer) {
            if (check.asked_at, check.relays) == relay {
                check.answered = true;
            }
        }
        Ok(())
    }

    /// Records a peer's first generation, from the leaves admission carried.
    ///
    /// Shared by the two ways a peer is admitted — the API route, which runs
    /// inside this process, and the console inbox drained by
    /// [`spawn_admission_drain`]. One implementation, because a second one
    /// would eventually date a generation differently and the divergence would
    /// only show at a renewal.
    pub(super) async fn record_first_generation(
        &self,
        name: &str,
        peer_wg_public_key: &str,
        tls_certificate: aether::certificates::encoding::DerCertificate,
        pq_certificate: aether::key_negotiation::PqCertificate,
    ) -> Result<(), TrustUpdateRefusal> {
        use aether::certificates::client::ClientCertificateGeneration;

        let peer_key =
            WireGuardKey::parse(peer_wg_public_key).map_err(|_| TrustUpdateRefusal::Protocol)?;
        let (not_before, not_after) =
            admission::leaves_window(&peer_key, &tls_certificate, &pq_certificate)?;

        let mut registry = self.registry.lock().await;
        let state = registry.state();
        let generation = ClientCertificateGeneration {
            generation: 1,
            ca_tls_epoch: state.client_tls_ca.ca_tls_epoch,
            tls_ca_certificate_fingerprint: state
                .client_tls_ca
                .active_client_tls_ca_certificate
                .fingerprint(),
            tls_certificate_fingerprint: tls_certificate.fingerprint(),
            pq_certificate_fingerprint: aether::certificates::gateway::pq_certificate_fingerprint(
                &pq_certificate,
            )
            .map_err(|_| TrustUpdateRefusal::Protocol)?,
            not_before,
            not_after,
        };
        // Idempotent for a peer already recorded at this exact generation: an
        // admission that failed to persist `network.toml` is re-run by the
        // operator, and refusing the second attempt would leave them with a
        // registry row they cannot get rid of.
        if let Some(existing) = registry.peer(&peer_key) {
            if existing.name == name
                && existing.state.active == generation
                && !existing.state.revoked
            {
                return Ok(());
            }
        }
        registry
            .admit(name, &peer_key, generation, pq_certificate)
            .map_err(|error| {
                tracing::warn!(peer = %name, %error, "certificate registry refused an admission");
                classify(error)
            })?;
        tracing::info!(peer = %name, "first certificate generation recorded");
        Ok(())
    }

    /// Reads one queued admission and records it.
    pub(super) async fn record_queued_admission(&self, path: &std::path::Path) -> Result<String> {
        let encoded = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let queued: QueuedAdmission =
            serde_json::from_slice(&encoded).context("reading the queued admission")?;
        let (tls, pq) = queued.certificates()?;
        self.record_first_generation(&queued.name, &queued.client_wg_public_key, tls, pq)
            .await
            .map_err(|refusal| anyhow::anyhow!("the registry refused it: {refusal:?}"))?;
        Ok(queued.name)
    }

    /// Withdraws this gateway's own identity (spec §10.1, §6.3 `revoked`).
    ///
    /// Terminal, and nothing local repairs it: a revoked gateway offers no
    /// acceptable leaf, so a client refuses the handshake rather than
    /// negotiating with an identity the authority has withdrawn. The counter
    /// is the gateway's own axis (§4.2) and is read from the state this
    /// process holds, never from the object being checked.
    pub(super) async fn revoke_gateway_identity(
        &self,
        revocation: &aether::certificates::revocation::EmergencyCertificateRevocation,
    ) -> Result<(), TrustUpdateRefusal> {
        let mut registry = self.registry.lock().await;
        let state = registry.state();
        if revocation.identity_key != state.gateway.gateway_wg_public_key {
            tracing::warn!(
                identity = %revocation.identity_key,
                "gateway revocation refused: it names another gateway"
            );
            return Err(TrustUpdateRefusal::Rejected);
        }
        revocation
            .verify(
                &state.gateway.current_ca_public_key,
                &state.trust_domain_id,
                state.gateway.ca_epoch,
                state.gateway.revocation_epoch,
            )
            .map_err(|error| {
                tracing::warn!(%error, "gateway revocation refused");
                classify(RegistryError::Certificate(error))
            })?;

        let already_withdrawn =
            crate::key_negotiation::served_identity_withdrawn(&registry.state().gateway);
        let now = now_unix();
        let GatewayRevoked { hit, remembered } =
            registry.revoke_gateway(revocation, now).map_err(|error| {
                tracing::warn!(%error, "gateway revocation could not be applied");
                classify(error)
            })?;
        if !remembered {
            tracing::error!(
                revocation_epoch = revocation.revocation_epoch,
                "the gateway revocation is applied, but the list of revoked certificates is \
                 full: nothing here refuses a later transition that brings the same certificate \
                 back"
            );
        }
        let gateway = &registry.state().gateway;
        let withdrawn =
            !already_withdrawn && crate::key_negotiation::served_identity_withdrawn(gateway);
        if hit && !gateway.revoked && withdrawn {
            // Started during the overlap: the revoked successor is what it serves.
            tracing::error!(
                revocation_epoch = revocation.revocation_epoch,
                "staged gateway identity revoked, and this process serves it: restart heliosd to \
                 serve the active identity again"
            );
        } else if hit && !gateway.revoked {
            tracing::warn!(
                revocation_epoch = revocation.revocation_epoch,
                "staged gateway identity revoked: its transition is cancelled, and the identity \
                 in service is unchanged"
            );
        } else if hit {
            crate::key_negotiation::note_gateway_revoked(now);
            let next = if gateway.awaited_replacement.is_some() {
                "do not restart before the replacement is installed and published, then restart \
                 within 24 hours"
            } else {
                "no replacement is named: do not restart, the trust domain has to be rebuilt"
            };
            tracing::error!(
                revocation_epoch = revocation.revocation_epoch,
                next,
                "gateway certificate identity revoked: a workstation that receives the \
                 revocation refuses it, but this process still negotiates under it until it is \
                 restarted or its negotiations are cut"
            );
        } else {
            tracing::warn!(
                revocation_epoch = revocation.revocation_epoch,
                "gateway revocation recorded for a leaf this gateway does not hold; its counter \
                 is consumed"
            );
        }
        Ok(())
    }

    /// Drops expired candidates and promotes due generations.
    ///
    /// Run on the same lock as everything else, so a purge never races the
    /// commit it competes with.
    pub async fn maintain(&self, now_unix: u64) -> Result<()> {
        self.sweep(now_unix, |registry| {
            crate::gateway_rotation::maintain_gateway_identity(
                registry,
                self.gateway_identity_secret.as_ref(),
                now_unix,
            )
        })
        .await
    }

    /// [`Self::maintain`], with the promotion of the gateway identity given:
    /// the real one needs the sealed slots.
    pub(crate) async fn sweep(
        &self,
        now_unix: u64,
        promote_gateway: impl FnOnce(&mut CertificateRegistry) -> Result<bool>,
    ) -> Result<()> {
        let mut registry = self.registry.lock().await;
        // The three steps are tried whatever the others did: each writes on its
        // own, a failed write leaving the registry as it was. Their failures
        // are returned after the notice.
        let mut failures = Vec::new();
        match registry.purge_expired(now_unix) {
            Ok(purged) => {
                for peer in &purged {
                    tracing::info!(peer = %peer, "staged certificate purged: its lease ran out");
                }
            }
            Err(error) => failures
                .push(anyhow::Error::new(error).context("purging expired staged certificates")),
        }
        match registry.promote_due(now_unix) {
            Ok(promoted) => {
                for peer in &promoted {
                    tracing::info!(
                        peer = %peer,
                        "certificate generation promoted at the end of its overlap"
                    );
                }
            }
            Err(error) => failures
                .push(anyhow::Error::new(error).context("promoting due certificate generations")),
        }
        // Promoted first, as a start does (spec §11.1): compared before, a
        // healthy gateway was told at every rotation that a restart would
        // refuse.
        match promote_gateway(&mut registry) {
            Ok(true) => tracing::info!(
                "gateway certificate identity promoted; the outgoing sealed key was destroyed"
            ),
            Ok(false) => {}
            Err(error) => {
                failures.push(error.context("maintaining the gateway certificate identity"));
            }
        }
        if let Some(reason) =
            crate::key_negotiation::restart_due(&registry.state().gateway, now_unix)
        {
            // Loud, and repeated every sweep: the gateway is presenting a leaf
            // the domain has moved past, and nothing in this process will fix
            // it. Silence here is what turned an expired rollback into a
            // gateway that quietly kept serving the outgoing identity.
            tracing::warn!(%reason, "the key-negotiation identity in service is out of date");
        }
        let mut failures = failures.into_iter();
        let first = failures.next();
        for other in failures {
            tracing::error!(
                error = %format!("{other:#}"),
                "certificate lifecycle maintenance failed"
            );
        }
        first.map_or(Ok(()), Err)
    }
}

/// How often the lifecycle sweeps leases and overlaps.
///
/// A minute: the shortest deadline it enforces is a 24-hour lease, and the
/// commit path checks the clock itself, so the sweep is what turns "expired"
/// into "gone from disk" rather than what decides a race.
pub const MAINTENANCE_INTERVAL_SECS: u64 = 60;

/// Sweeps leases and overlaps for the life of the process.
pub fn spawn_maintenance(service: Arc<CertificateService>) {
    tokio::spawn(async move {
        let mut ticker =
            tokio::time::interval(std::time::Duration::from_secs(MAINTENANCE_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(error) = service.maintain(now_unix()).await {
                // Not fatal: an unwritable registry must not take the tunnel
                // down, and the next sweep tries again. It is loud because a
                // lease that never expires is a candidate that never frees
                // `active + 1`.
                tracing::error!(
                    error = %format!("{error:#}"),
                    "certificate lifecycle maintenance failed"
                );
            }
        }
    });
}
