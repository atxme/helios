//! Production of the in-tunnel trust transactions — spec §8.1.1 and the
//! amendment of 22 August 2026 (§0.6).
//!
//! # The two problems this closes
//!
//! Transport was defined long before production was possible, and two
//! requirements stood in the way. Astra cannot reconstruct Orion's complete
//! local trust state, so it could not compute the `base_state_fingerprint` a
//! transaction is bound to; and its online half never holds `CA-PQ`, so it
//! could not sign the manifest the specification asked `CA-PQ` to sign. §0.6
//! settles both without weakening the anti-rollback:
//!
//! - the fingerprint stays the hash of Orion's **whole** local state, and
//!   travels inside the client's signed request. This module treats it as an
//!   opaque compare-and-swap token: it copies it into the manifest and never
//!   needs a preimage. The receiver recomputes it on its live state at commit,
//!   so anything that moved in between invalidates the transaction rather than
//!   applying a decision taken about a state that no longer exists;
//! - the manifest is signed by the **service key**. It authorizes attribution
//!   to a peer, the base state, the order and the atomic grouping — and no
//!   trust mutation whatsoever. Every object inside keeps the signature its own
//!   state machine demands, `CA-PQ` included. A compromised service key can
//!   therefore delay, omit or reorder a delivery, which was already inside its
//!   blast radius; it cannot fabricate a transition object.
//!
//! # Why nothing here decides what is true
//!
//! The gateway decided the peer is behind, from counters it holds. This module
//! answers a narrower question: which signed objects does this authority hold
//! that the peer's own epochs say it lacks? Where the two disagree the answer
//! is «nothing to distribute» — never an invented object, never a transaction
//! that would fail at the receiver after a full fragment cycle.
//!
//! # A transition reaches a peer only before it comes into force
//!
//! §8.1.1 refuses a transaction past its earliest activation, so an anchor
//! transition is distributable during `[not_before, activation_at)` and not
//! one second later — installing something that should already be in force as
//! if it were still ahead is exactly what that rule exists to stop. The
//! preparation delay of the rotation is therefore the window every peer has to
//! come back in, and the Astra › Rotations tab of Orion is where it is
//! chosen (formerly `astra-signer rotate-ca-pq --prepare-days`). A peer that stays away longer is repaired by an operator, not by a
//! late delivery.
//!
//! # Trust objects are distributed only under their pinned conditions
//!
//! Astra distributes issuer authorizations, CA-PQ transitions, emergency
//! revocations, client CA-TLS transitions, and gateway identity transitions.
//! A client CA-TLS transition is accepted only after its active anchor is
//! pinned with `astra pin-ca-tls`. Gateway transitions are selected only after
//! publication and for peers naming the preceding decision and active leaf.
//! An accepted gateway abort stays unpublished and travels alone, one per
//! batch; the aborts a peer may still need take turns (§6.3). The emergency
//! replacement of a revoked gateway identity travels alone too, in the same
//! turns, behind the revocation (§10).

use std::sync::Arc;

use aether::certificates::authority::RotationReason;
use aether::certificates::encoding::{Fingerprint, WireGuardKey};
use aether::certificates::{
    revocation::{EmergencyCertificateRevocation, RevocationScope},
    transport::{
        signing::{build_transaction, TransactionPlan},
        AuthenticatedTrustUpdateRequest, TrustUpdateChunk, TrustUpdateObject,
        TrustUpdateTransactionManifest, MAX_TRUST_UPDATE_RESPONSE_BYTES,
    },
    CertificateError,
};
use astra_channel::RelayedTrustUpdatePreparation;

use crate::service::AstraService;

/// How long a prepared transaction may be collected.
///
/// Ten minutes: several fragment round trips on a slow link, and far short of
/// the activation of anything it can carry. The manifest also refuses itself
/// past the earliest activation among its objects, so this is a ceiling on
/// collection, never a licence to apply something late.
pub const TRANSACTION_LIFETIME_SECS: u64 = 600;

/// Bytes one fragment's objects may occupy.
///
/// The manifest travels with **every** fragment, so the budget is the response
/// cap minus room for it. Half is deliberately coarse: a manifest is bounded
/// by 64 objects of fixed-width entries, nowhere near 32 KiB, and a tight
/// computation here would be a second place to keep the cap correct.
pub const CHUNK_BUDGET_BYTES: usize = MAX_TRUST_UPDATE_RESPONSE_BYTES / 2;

#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    #[error("the relayed request names a peer other than the one the gateway resolved")]
    CallerMismatch,
    #[error("the peer snapshot describes another identity")]
    PeerMismatch,
    #[error("the client request is refused: {0}")]
    Request(CertificateError),
    #[error("this authority holds no delegated issuer")]
    NoIssuer,
    #[error("the authority could not build this transaction: {0}")]
    Internal(CertificateError),
}

impl PrepareError {
    /// The bounded class the gateway — and through it the client — learns.
    pub fn refusal(&self) -> aether::certificates::transport::TrustUpdateRefusal {
        use aether::certificates::transport::TrustUpdateRefusal as Refusal;
        match self {
            Self::Internal(_) => Refusal::Internal,
            Self::NoIssuer => Refusal::Unavailable,
            _ => Refusal::Rejected,
        }
    }
}

/// Builds the transaction one lagging peer is missing, or nothing.
///
/// Everything is checked before a single object is selected: the gateway's
/// resolution matches the request's own copy, the snapshot describes the same
/// peer, and the request's signature verifies under the **active PQ leaf the
/// gateway holds** — not under a key the request carried. The last one is what
/// stops a gateway from relaying a request it wrote itself.
pub async fn prepare(
    service: &Arc<AstraService>,
    relayed: &RelayedTrustUpdatePreparation,
    now_unix: u64,
) -> Result<Option<(TrustUpdateTransactionManifest, Vec<TrustUpdateChunk>)>, PrepareError> {
    let caller = relayed.caller_wg_public_key;
    if relayed.request.request.client_wg_public_key != caller {
        return Err(PrepareError::CallerMismatch);
    }
    // The snapshot must describe the identity the gateway resolved, and its
    // leaf must be the one the snapshot's own active generation names. Both
    // are cheap, and both turn a disagreement between the two registries into
    // a refusal rather than a signature checked against the wrong key.
    let active = aether::certificates::gateway::pq_certificate_fingerprint(
        &relayed.peer.active_pq_certificate,
    )
    .map_err(PrepareError::Request)?;
    if !active.matches(&relayed.peer.state.active.pq_certificate_fingerprint) {
        return Err(PrepareError::PeerMismatch);
    }

    // Fill the registry from the gateway first, exactly as the renewal route
    // does and for the same reason: Astra admits nobody, it transcribes what
    // the end that was handed the leaves already decided. Without this, a peer
    // reaching this route before its first renewal is unknown here, and the
    // leaf it recorded — the only thing that can authenticate a
    // first-generation identity — does not exist yet.
    //
    // A failure is reported and not raised: the verification below refuses an
    // unknown peer on its own, and turning a transient gateway problem into a
    // different refusal would only rename it.
    if let Err(error) = crate::renewal::transcribe_peer(service, &caller, now_unix).await {
        tracing::warn!(%error, "trust update: this peer could not be transcribed from the gateway");
    }

    let (trust_domain_id, gateway_key, service_epoch, objects) = {
        let registry = service.registry.lock().await;
        let state = registry.state();

        // Both authorities that may have issued this leaf: the anchor, and the
        // delegated issuer an ordinary renewal chains to. Read from this
        // authority's registry, never from the request.
        let mut issuers = vec![&state.ca_public_key];
        if let Some(issuer) = &state.issuer {
            issuers.push(&issuer.authorization.pq_issuer_public_key);
        }
        // The active generation always; the next one only from its activation
        // — the same window the gateway applies, recomputed here rather than
        // relayed as a verdict somebody else reached.
        let mut acceptable = vec![relayed.peer.state.active.pq_certificate_fingerprint];
        if let (Some(next), Some(activation_at)) =
            (&relayed.peer.state.next, relayed.peer.state.activation_at)
        {
            if now_unix >= activation_at {
                acceptable.push(next.pq_certificate_fingerprint);
            }
        }
        // Two ways a client leaf is authentic here, and a peer needs only one.
        //
        // A renewed leaf chains to an authority this registry holds, and the
        // issuer set above answers for it. A **first-generation** leaf does
        // not: it is issued by the operator CA at admission, an authority this
        // registry does not carry and must not learn from the request it is
        // checking. What answers for that one is the leaf Astra itself
        // recorded when it admitted the peer — kept for exactly this.
        //
        // Asking only the first question refused every peer that had never
        // renewed, which on a fresh domain is every peer.
        let recorded = state.peers.get(&caller.to_base64());
        let by_record = recorded.is_some_and(|peer| {
            relayed
                .request
                .verify_against_recorded_leaf(
                    &peer.active_pq_certificate,
                    &state.trust_domain_id,
                    &state.gateway_wg_public_key,
                    &caller,
                    &acceptable,
                    now_unix,
                )
                .is_ok()
        });
        if !by_record {
            relayed
                .request
                .verify(
                    &issuers,
                    &state.trust_domain_id,
                    &state.gateway_wg_public_key,
                    &caller,
                    &acceptable,
                    now_unix,
                )
                .map_err(PrepareError::Request)?;
        }

        let (replacements, mut objects): (Vec<_>, Vec<_>) =
            select_objects(state, &relayed.request, now_unix)
                .into_iter()
                .partition(is_emergency_replacement);
        // What travels alone: the aborts, then the emergency replacement, which
        // an abort may have to precede.
        let mut alone = pending_aborts(state, &relayed.request, now_unix);
        alone.extend(replacements);
        if !alone.is_empty() {
            let mut turns = service.turns_alone.lock().await;
            let peer = caller.to_base64();
            if let Some(object) = next_alone(&alone, turns.alone.get(&peer)) {
                let fingerprint = object.fingerprint().map_err(PrepareError::Internal)?;
                objects = take_turns(
                    object.clone(),
                    objects,
                    &relayed.request.request.base_state_fingerprint,
                    &mut turns.batches,
                    peer.clone(),
                )
                .map_err(PrepareError::Internal)?;
                if objects == [object] {
                    turns.alone.insert(peer, fingerprint);
                }
            }
        }

        (
            state.trust_domain_id,
            state.gateway_wg_public_key,
            state.astra_service_key_epoch,
            objects,
        )
    };

    if objects.is_empty() {
        tracing::info!(
            peer = %caller,
            "preparation: this authority holds nothing this peer is missing"
        );
        return Ok(None);
    }

    // The earliest activation among the objects, which the manifest refuses
    // itself past. Read from the objects rather than chosen: a value picked
    // here could outlive an object that is already in force.
    let minimum_activation_at = objects
        .iter()
        .filter_map(activation_of)
        .min()
        .unwrap_or(u64::MAX);
    let expires_at = now_unix
        .checked_add(TRANSACTION_LIFETIME_SECS)
        .ok_or(PrepareError::Internal(CertificateError::ArithmeticOverflow))?;
    if now_unix >= minimum_activation_at {
        // Every object this authority could send is already in force. Saying
        // nothing beats emitting a transaction the receiver refuses on the
        // rule that exists to stop late application.
        tracing::warn!(
            peer = %caller,
            "preparation: every object this peer lacks is already past its activation"
        );
        return Ok(None);
    }

    let plan = TransactionPlan {
        transaction_id: crate::renewal::fresh_id().map_err(PrepareError::Internal)?,
        trust_domain_id,
        gateway_wg_public_key: gateway_key,
        client_wg_public_key: caller,
        // The opaque token, copied. Its preimage is Orion's business.
        base_state_fingerprint: relayed.request.request.base_state_fingerprint,
        created_at: now_unix,
        expires_at,
        minimum_activation_at,
        authority_epoch: service_epoch,
        authority_private_key: &service.service_private_key,
    };
    let built =
        build_transaction(objects, &plan, CHUNK_BUDGET_BYTES).map_err(PrepareError::Internal)?;
    tracing::info!(
        peer = %caller,
        objects = built.0.objects.len(),
        chunks = built.1.len(),
        "preparation: transaction built and bound to the caller's base state"
    );
    Ok(Some(built))
}

/// The aborts this peer may still need, by epoch: that of each decision it has
/// reached while it could be holding the cancelled transition, that is before
/// that transition's `activation_at`, and that of the very next decision.
///
/// A decision already passed is included: a client whose answer was lost may
/// have taken a later tombstone while still holding the earlier transition.
fn pending_aborts(
    state: &crate::registry::AstraState,
    request: &AuthenticatedTrustUpdateRequest,
    now_unix: u64,
) -> Vec<TrustUpdateObject> {
    let cancellable = |fingerprint: &Fingerprint| {
        state.transitions.iter().any(|stored| {
            matches!(&stored.object, TrustUpdateObject::GatewayIdentityTransition(held)
                if now_unix < held.window.activation_at
                    && held.fingerprint().is_ok_and(|held| held.matches(fingerprint)))
        })
    };
    let decision = request.request.gateway_decision_epoch;
    let next = decision.checked_add(1);
    let mut aborts: Vec<_> = state
        .transitions
        .iter()
        .filter_map(|stored| match &stored.object {
            TrustUpdateObject::GatewayTransitionAbort(abort)
                if abort.ca_epoch == request.request.ca_epoch
                    && (Some(abort.gateway_identity_epoch) == next
                        || (abort.gateway_identity_epoch <= decision
                            && cancellable(&abort.gateway_transition_fingerprint))) =>
            {
                Some((abort.gateway_identity_epoch, stored.object.clone()))
            }
            _ => None,
        })
        .collect();
    aborts.sort_by_key(|(epoch, _)| *epoch);
    aborts.into_iter().map(|(_, abort)| abort).collect()
}

/// Whether `object` is the replacement of a revoked gateway identity
/// (spec §10).
///
/// A client takes it only once it has applied the revocation naming it, and
/// otherwise refuses the whole transaction, the revocation included: the two
/// never travel together.
fn is_emergency_replacement(object: &TrustUpdateObject) -> bool {
    matches!(object, TrustUpdateObject::GatewayIdentityTransition(transition)
        if transition.reason == RotationReason::EmergencyReplacement)
}

/// What this authority remembers of the trust updates of a peer an abort or an
/// emergency replacement is pending for, by WireGuard key. Lost on restart,
/// which only starts the turns over.
#[derive(Debug, Default)]
pub struct AloneTurns {
    /// The last batch served in place of an object that travels alone.
    batches: std::collections::BTreeMap<String, ServedBatch>,
    /// The last object served alone.
    alone: std::collections::BTreeMap<String, Fingerprint>,
}

/// A batch served ahead of an object that travels alone.
#[derive(Debug)]
struct ServedBatch {
    batch: Fingerprint,
    /// The peer's base state when it asked for it.
    base: Fingerprint,
    /// Whether it was served a second time on that same base state.
    resent: bool,
}

/// The object whose turn it is: the one after the last served, else the first.
fn next_alone(
    alone: &[TrustUpdateObject],
    last: Option<&Fingerprint>,
) -> Option<TrustUpdateObject> {
    let served = |object: &TrustUpdateObject| {
        last.is_some_and(|last| {
            object
                .fingerprint()
                .is_ok_and(|fingerprint| fingerprint.matches(last))
        })
    };
    let following = alone.iter().skip_while(|object| !served(object)).nth(1);
    following.or_else(|| alone.first()).cloned()
}

/// The rest first; `object` alone when there is nothing else, or when this
/// very batch was the last one served.
///
/// Before an emergency replacement, a batch whose taking left the peer's base
/// state where it was is served once more: the answer may have been lost, and
/// the replacement it would then refuse costs it a whole period before the
/// revocation comes back. A peer that held the batch already loses one request,
/// never more.
///
/// A client older than this rule refuses an abort of a transition it does not
/// hold, and any client refuses an emergency replacement before the revocation
/// that awaits it; the whole transaction goes with it. Batched with a
/// revocation or an anchor, either would keep those from the client. A request
/// names neither a client version nor a revocation counter, so these never
/// travel with anything, and a new decision never waits behind them.
fn take_turns(
    object: TrustUpdateObject,
    others: Vec<TrustUpdateObject>,
    base: &Fingerprint,
    served: &mut std::collections::BTreeMap<String, ServedBatch>,
    peer: String,
) -> Result<Vec<TrustUpdateObject>, CertificateError> {
    if others.is_empty() {
        return Ok(vec![object]);
    }
    let mut batch = Vec::new();
    for other in &others {
        batch.extend_from_slice(other.fingerprint()?.as_bytes());
    }
    let batch = Fingerprint::of(&batch);
    let mut resent = false;
    if let Some(last) = served
        .remove(&peer)
        .filter(|last| last.batch.matches(&batch))
    {
        resent = is_emergency_replacement(&object) && last.base.matches(base) && !last.resent;
        if !resent {
            return Ok(vec![object]);
        }
    }
    let record = ServedBatch {
        batch,
        base: *base,
        resent,
    };
    served.insert(peer, record);
    Ok(others)
}

/// Everything a gateway revocation does to the peer applying it: what it
/// withdraws, until when, at which counter and which replacement it admits.
#[derive(PartialEq, Eq)]
struct GatewayEffect<'a> {
    ca_epoch: u64,
    identity_key: WireGuardKey,
    server_name: Option<&'a str>,
    revocation_epoch: u64,
    revoked_tls: (Option<Fingerprint>, Option<u64>),
    revoked_pq: (Option<Fingerprint>, Option<u64>),
    replacement: Option<Fingerprint>,
}

fn gateway_effect(revocation: &EmergencyCertificateRevocation) -> GatewayEffect<'_> {
    // Every field is named: one added to the format has to be sorted here.
    let EmergencyCertificateRevocation {
        format_version: _,
        trust_domain_id: _,
        ca_epoch,
        scope: _,
        identity_key,
        server_name,
        revocation_epoch,
        revoked_tls_fingerprint,
        revoked_tls_not_after,
        revoked_pq_fingerprint,
        revoked_pq_not_after,
        effective_at: _,
        reason: _,
        replacement_transition_fingerprint,
        ca_signature: _,
    } = revocation;
    GatewayEffect {
        ca_epoch: *ca_epoch,
        identity_key: *identity_key,
        server_name: server_name.as_deref(),
        revocation_epoch: *revocation_epoch,
        revoked_tls: (*revoked_tls_fingerprint, *revoked_tls_not_after),
        revoked_pq: (*revoked_pq_fingerprint, *revoked_pq_not_after),
        replacement: *replacement_transition_fingerprint,
    }
}

/// Which stored objects this peer's own epochs say it lacks.
fn select_objects(
    state: &crate::registry::AstraState,
    request: &AuthenticatedTrustUpdateRequest,
    now_unix: u64,
) -> Vec<TrustUpdateObject> {
    let mut objects = Vec::new();
    // Anchor transitions first, and by the receiver's own epoch. An operator
    // campaign produced them; this authority only decides who is behind, and
    // «behind» is a comparison the client itself signed.
    for stored in &state.transitions {
        if let TrustUpdateObject::CaTransition(transition) = &stored.object {
            let in_force_later = now_unix < transition.window.activation_at;
            let names_the_peers_anchor = request.request.ca_epoch == transition.current_ca_epoch;
            if in_force_later && names_the_peers_anchor {
                objects.push(stored.object.clone());
            }
        }
    }
    // Revocation counters are independent from certificate generations and
    // are not carried by `TrustUpdateRequest`. While a revocation's own
    // signed validity remains, offer it again: receivers deduplicate it, and a
    // client that missed it gets another chance to learn the decision. A
    // gateway revocation concerns every peer. A client one concerns only the
    // peer it names: any other refuses the whole batch over it. The gateway
    // gets client revocations over the private channel, not from here.
    // A revocation is verified under the anchor the peer holds: one signed
    // under another `ca_epoch` than the request declares is not offered.
    let mut gateway_effects = Vec::new();
    for stored in &state.transitions {
        if let TrustUpdateObject::CertificateRevocation(revocation) = &stored.object {
            let concerns_this_peer = match revocation.scope {
                RevocationScope::Gateway => true,
                RevocationScope::Client => {
                    revocation.identity_key == request.request.client_wg_public_key
                }
            };
            let still_relevant = revocation
                .revoked_tls_not_after
                .into_iter()
                .chain(revocation.revoked_pq_not_after)
                .any(|not_after| now_unix < not_after);
            let verifiable = revocation.ca_epoch == request.request.ca_epoch;
            if concerns_this_peer && still_relevant && verifiable {
                // A gateway revocation signed again for the same effect stands
                // at the same counter, and a peer refuses a batch holding both
                // (spec §10.2): the first stored is the one served.
                if revocation.scope == RevocationScope::Gateway {
                    let effect = gateway_effect(revocation);
                    if gateway_effects.contains(&effect) {
                        continue;
                    }
                    gateway_effects.push(effect);
                }
                objects.push(stored.object.clone());
            }
        }
    }
    // The client TLS anchor, on the receiver's own epoch. Before
    // `activation_at` only: §8.1.1 refuses a transaction past its first
    // activation, and installing as future what should already be in force is
    // exactly what that rule forbids.
    for stored in &state.transitions {
        if let TrustUpdateObject::ClientTlsCaTransition(transition) = &stored.object {
            let in_force_later = now_unix < transition.window.activation_at;
            let names_the_peers_anchor =
                request.request.ca_tls_epoch == transition.current_ca_tls_epoch;
            if in_force_later && names_the_peers_anchor {
                objects.push(stored.object.clone());
            }
        }
    }
    // The gateway identity, and only once §11.1 step 6 has let it leave. A
    // client is offered the decision that moves it from the state it signed:
    // its own decision epoch, and the leaf it says it is pinning. A client on
    // another state would be handed a transition its own `install_transition`
    // refuses, costing it a full poll cycle to discover.
    for stored in &state.transitions {
        if !stored.published {
            continue;
        }
        if let TrustUpdateObject::GatewayIdentityTransition(transition) = &stored.object {
            let follows_the_clients_decision = request
                .request
                .gateway_decision_epoch
                .checked_add(1)
                .is_some_and(|next| next == transition.gateway_identity_epoch);
            let names_the_clients_leaf = request
                .request
                .active_gateway_certificate_fingerprint
                .matches(&transition.active_gateway_certificate_fingerprint);
            if follows_the_clients_decision && names_the_clients_leaf {
                // Before `activation_at` only, as for the anchors: a manifest
                // is refused past the first activation among its objects,
                // and one expired object would take the others with it.
                if now_unix < transition.window.activation_at {
                    objects.push(stored.object.clone());
                } else {
                    tracing::warn!(
                        epoch = transition.gateway_identity_epoch,
                        "preparation: a published gateway transition this peer lacks is past its \
                         activation and is not offered"
                    );
                }
            }
        }
    }
    // The delegation. A client whose `issuer_epoch` is behind cannot build the
    // chain of a delegated leaf at all: it holds the anchor and sees a leaf
    // signed by an intermediate it has never been told about.
    if let Some(issuer) = &state.issuer {
        if issuer.is_usable(now_unix) && request.request.issuer_epoch < issuer.issuer_epoch {
            objects.push(TrustUpdateObject::AstraIssuerAuthorization(Box::new(
                issuer.authorization.clone(),
            )));
        }
    }
    objects
}

/// When an object comes into force, for the objects that carry a window.
///
/// `None` for the ones that apply on receipt — a delegation is usable from its
/// `not_before`, which is in the past by the time it is distributed, and it is
/// not something the receiver may install «too late».
fn activation_of(object: &TrustUpdateObject) -> Option<u64> {
    match object {
        TrustUpdateObject::CaTransition(transition) => Some(transition.window.activation_at),
        TrustUpdateObject::ClientTlsCaTransition(transition) => {
            Some(transition.window.activation_at)
        }
        TrustUpdateObject::AstraServiceKeyTransition(transition) => {
            Some(transition.window.activation_at)
        }
        TrustUpdateObject::GatewayIdentityTransition(transition) => {
            Some(transition.window.activation_at)
        }
        TrustUpdateObject::ClientCertificateStageAuthorization(authorization) => {
            Some(authorization.window.activation_at)
        }
        TrustUpdateObject::ClientCertificateRotationGrant(grant) => {
            Some(grant.window.activation_at)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rest goes first, and the abort alone only once that same batch has
    /// been served. A client that refuses the abort still gets every new batch
    /// at its first request.
    #[test]
    fn an_unheld_abort_and_the_rest_take_turns() {
        let state = state_with_revocation();
        let owed = state.transitions[0].object.clone();
        let fresh = state_with_transition(1).transitions[0].object.clone();
        let abort = state_with_gateway_abort(false).transitions[0]
            .object
            .clone();
        let mut served = Default::default();
        let mut offer = |others: Vec<TrustUpdateObject>| {
            // An abort takes its turn whether the base state moved or not.
            let base = Fingerprint::of(b"local state");
            take_turns(abort.clone(), others, &base, &mut served, "peer".into())
                .expect("fingerprints")
        };

        let old = vec![owed.clone()];
        assert_eq!(offer(old.clone()), old);
        assert_eq!(offer(old.clone()), vec![abort.clone()]);
        assert_eq!(offer(old.clone()), old);
        // A new decision is never held back behind the abort.
        let both = vec![owed, fresh];
        assert_eq!(offer(both.clone()), both);
        assert_eq!(offer(both.clone()), vec![abort.clone()]);
        // Nothing else owed: nothing to hold back for.
        assert_eq!(offer(Vec::new()), vec![abort.clone()]);
        assert_eq!(offer(Vec::new()), vec![abort.clone()]);
    }
    use aether::certificates::authority::CaTransition;
    use aether::certificates::encoding::{
        generate_ml_dsa_87_keypair, Fingerprint, Id16, MlDsa87Signature, TrustDomainId,
        WireGuardKey,
    };
    use aether::certificates::transport::TrustUpdateRequest;
    use aether::certificates::window::TransitionWindow;
    use aether::certificates::{
        approval::AstraPolicyPin, CERTIFICATE_FORMAT_VERSION, CERTIFICATE_PROTOCOL_VERSION,
    };
    use aether::key_negotiation::{PqCertificate, PqCertificateRole, PQ_CERTIFICATE_VERSION};

    /// A state holding one signed anchor transition, and nothing else.
    ///
    /// The signatures are real: `select_objects` never checks one — the
    /// registry did that when it accepted the object — but building the
    /// fixture the honest way is what keeps this test from passing on an
    /// object the real path would have refused.
    fn state_with_transition(current_ca_epoch: u64) -> crate::registry::AstraState {
        let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("keygen");
        let (next_private, next_public) = generate_ml_dsa_87_keypair().expect("keygen");
        let (_, service) = generate_ml_dsa_87_keypair().expect("keygen");
        let trust_domain_id = TrustDomainId::new([1; 16]).expect("domain");
        let transition = CaTransition {
            format_version: CERTIFICATE_FORMAT_VERSION,
            trust_domain_id,
            current_ca_epoch,
            next_ca_epoch: current_ca_epoch + 1,
            current_ca_fingerprint: ca_public.authority_fingerprint(),
            next_ca_fingerprint: next_public.authority_fingerprint(),
            next_ca_public_key: next_public,
            window: TransitionWindow::new(1_000, 90_000, 200_000).expect("window"),
            current_ca_signature: MlDsa87Signature::placeholder(),
            next_ca_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&ca_private, &next_private)
        .expect("signing");

        crate::registry::AstraState {
            trust_domain_id,
            gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
            server_name: "gateway.example".into(),
            authority_url: "https://astra.example".into(),
            webauthn_rp_id: "astra.example".into(),
            astra_policy_fingerprint: AstraPolicyPin::new(Fingerprint::of(b"policy"))
                .expect("policy pin"),
            credential_registry_epoch: 1,
            ca_epoch: current_ca_epoch,
            ca_public_key: ca_public,
            ca_rotation: None,
            ca_tls_epoch: 1,
            ca_tls_fingerprint: Some(Fingerprint::of(b"client tls ca")),
            ca_tls_rotation: None,
            astra_service_key_epoch: 1,
            astra_service_public_key: service,
            issuer: None,
            transitions: vec![crate::registry::StoredTransition {
                campaign_id: Id16::new([7; 16]).expect("id"),
                accepted_at: 2_000,
                object: TrustUpdateObject::CaTransition(Box::new(transition)),
                published: true,
                credential_registry: None,
            }],
            peers: Default::default(),
            status_epochs: Default::default(),
            promoted_credentials: None,
            audit: Default::default(),
        }
    }

    fn request(ca_epoch: u64) -> AuthenticatedTrustUpdateRequest {
        AuthenticatedTrustUpdateRequest {
            request: TrustUpdateRequest {
                protocol_version: CERTIFICATE_PROTOCOL_VERSION,
                request_id: Id16::new([3; 16]).expect("id"),
                trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
                gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
                client_wg_public_key: WireGuardKey::from_bytes([2; 32]),
                ca_epoch,
                ca_tls_epoch: 1,
                astra_service_key_epoch: 1,
                issuer_epoch: 0,
                active_gateway_identity_epoch: 1,
                gateway_decision_epoch: 1,
                client_identity_generation: 4,
                active_gateway_tls_certificate_fingerprint: Fingerprint::of(b"gateway tls"),
                active_gateway_certificate_fingerprint: Fingerprint::of(b"gateway pq"),
                active_client_tls_certificate_fingerprint: Fingerprint::of(b"client tls"),
                active_client_pq_certificate_fingerprint: Fingerprint::of(b"client pq"),
                client_pq_certificate_fingerprint: Fingerprint::of(b"client pq"),
                base_state_fingerprint: Fingerprint::of(b"local state"),
            },
            certificate: PqCertificate {
                version: PQ_CERTIFICATE_VERSION,
                serial: [1; 16],
                subject: "orion".into(),
                issuer: "CA-PQ".into(),
                role: PqCertificateRole::Client,
                wireguard_public_key: WireGuardKey::from_bytes([2; 32]).to_base64(),
                ml_dsa_87_public_key: String::new(),
                not_before_unix: 0,
                not_after_unix: 100_000,
                ml_dsa_87_signature: String::new(),
            },
            ml_dsa_87_signature: MlDsa87Signature::placeholder(),
        }
    }

    fn state_with_revocation() -> crate::registry::AstraState {
        use aether::certificates::revocation::{EmergencyCertificateRevocation, RevocationReason};

        let mut state = state_with_transition(1);
        let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("keygen");
        let revocation = EmergencyCertificateRevocation {
            format_version: CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: state.trust_domain_id,
            ca_epoch: 1,
            scope: RevocationScope::Client,
            identity_key: WireGuardKey::from_bytes([9; 32]),
            server_name: None,
            revocation_epoch: 1,
            revoked_tls_fingerprint: Some(Fingerprint::of(b"withdrawn tls")),
            revoked_tls_not_after: Some(50_000),
            revoked_pq_fingerprint: Some(Fingerprint::of(b"withdrawn pq")),
            revoked_pq_not_after: Some(60_000),
            effective_at: 2_000,
            reason: RevocationReason::KeyCompromise,
            replacement_transition_fingerprint: None,
            ca_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&ca_private)
        .expect("signing");
        state.ca_public_key = ca_public;
        state.transitions = vec![crate::registry::StoredTransition {
            campaign_id: Id16::new([8; 16]).expect("id"),
            accepted_at: 2_000,
            object: TrustUpdateObject::CertificateRevocation(Box::new(revocation)),
            published: true,
            credential_registry: None,
        }];
        state
    }

    /// A peer verifies a revocation under the anchor it holds: one signed under
    /// another `ca_epoch` would only make it reject the whole batch.
    #[test]
    fn a_revocation_of_another_anchor_is_not_offered() {
        let mut state = state_with_revocation();
        let TrustUpdateObject::CertificateRevocation(revocation) = &mut state.transitions[0].object
        else {
            unreachable!("the fixture holds a revocation");
        };
        revocation.identity_key = WireGuardKey::from_bytes([2; 32]);

        assert_eq!(select_objects(&state, &request(1), 3_000).len(), 1);
        assert!(select_objects(&state, &request(2), 3_000).is_empty());
    }

    /// A peer still on the outgoing anchor is exactly who a transition is for.
    #[test]
    fn a_peer_behind_on_the_anchor_is_offered_the_transition() {
        let state = state_with_transition(1);
        let selected = select_objects(&state, &request(1), 2_000);
        assert_eq!(selected.len(), 1);
        assert!(matches!(selected[0], TrustUpdateObject::CaTransition(_)));
    }

    /// A peer that already moved must not be sent a transition it applied: it
    /// would be a transaction refused after a whole fragment cycle.
    #[test]
    fn a_peer_already_on_the_successor_is_offered_nothing() {
        let state = state_with_transition(1);
        assert!(select_objects(&state, &request(2), 2_000).is_empty());
    }

    /// §8.1.1 refuses a transaction past its earliest activation, so offering
    /// one then would be building something the receiver must reject. The
    /// preparation delay is the window every peer has to come back in.
    #[test]
    fn past_the_activation_the_transition_is_no_longer_offered() {
        let state = state_with_transition(1);
        assert_eq!(select_objects(&state, &request(1), 89_999).len(), 1);
        assert!(select_objects(&state, &request(1), 90_000).is_empty());
    }

    /// The gateway decision the client's own request says it is behind on.
    fn state_with_gateway_transition(published: bool) -> crate::registry::AstraState {
        use aether::certificates::authority::RotationReason;
        use aether::certificates::gateway::GatewayIdentityTransition;

        let mut state = state_with_transition(1);
        let transition = GatewayIdentityTransition {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            protocol_version: CERTIFICATE_PROTOCOL_VERSION,
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            ca_epoch: 1,
            gateway_identity_epoch: 2,
            gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
            server_name: "gateway.example".into(),
            active_gateway_tls_certificate_fingerprint: Fingerprint::of(b"gateway tls"),
            next_gateway_tls_certificate: None,
            active_gateway_certificate_fingerprint: Fingerprint::of(b"gateway pq"),
            next_gateway_certificate: None,
            window: aether::certificates::window::TransitionWindow::new(1_000, 90_000, 150_000)
                .expect("window"),
            reason: RotationReason::Scheduled,
            ca_signature: MlDsa87Signature::placeholder(),
        };
        state.transitions = vec![crate::registry::StoredTransition {
            campaign_id: Id16::new([9; 16]).expect("id"),
            accepted_at: 2_000,
            object: TrustUpdateObject::GatewayIdentityTransition(Box::new(transition)),
            published,
            credential_registry: None,
        }];
        state
    }

    /// §6.3 orders it: nothing leaves before the authority has persisted the
    /// publication, and until then an abort is still legitimate.
    #[test]
    fn an_unpublished_gateway_transition_is_offered_to_nobody() {
        let state = state_with_gateway_transition(false);
        assert!(select_objects(&state, &request(1), 2_000).is_empty());
    }

    #[test]
    fn a_published_gateway_transition_reaches_the_client_it_moves() {
        let state = state_with_gateway_transition(true);
        let selected = select_objects(&state, &request(1), 2_000);
        assert!(selected
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::GatewayIdentityTransition(_))));

        // Past `not_after` the decision is spent: the successor is active and
        // the outgoing leaf is gone.
        assert!(!select_objects(&state, &request(1), 150_000)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::GatewayIdentityTransition(_))));
    }

    /// A client pinning another gateway leaf would refuse this decision after
    /// collecting every fragment of it.
    #[test]
    fn a_client_on_another_gateway_leaf_is_offered_no_transition() {
        let state = state_with_gateway_transition(true);
        let mut elsewhere = request(1);
        elsewhere.request.active_gateway_certificate_fingerprint =
            Fingerprint::of(b"another gateway leaf");
        assert!(!select_objects(&state, &elsewhere, 2_000)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::GatewayIdentityTransition(_))));
    }

    fn state_with_client_tls_ca_rotation() -> crate::registry::AstraState {
        use aether::certificates::authority::ClientTlsCaTransition;

        let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("keygen");
        let mut state = state_with_transition(1);
        state.ca_public_key = ca_public;
        let active = Fingerprint::of(b"client tls ca");
        let transition = ClientTlsCaTransition {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            ca_epoch: 1,
            current_ca_tls_epoch: 1,
            next_ca_tls_epoch: 2,
            active_client_tls_ca_fingerprint: active,
            next_client_tls_ca_certificate: aether::certificates::test_x509::client_material(
                "successor",
            )
            .authority,
            window: aether::certificates::window::TransitionWindow::new(1_000, 90_000, 150_000)
                .expect("window"),
            ca_pq_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&ca_private)
        .expect("sign");
        state.transitions = vec![crate::registry::StoredTransition {
            campaign_id: Id16::new([6; 16]).expect("id"),
            accepted_at: 2_000,
            object: TrustUpdateObject::ClientTlsCaTransition(Box::new(transition)),
            published: true,
            credential_registry: None,
        }];
        state
    }

    /// The client anchor follows the receiver's own epoch, like the `CA-PQ`
    /// one, and stops being offered once it is in force.
    #[test]
    fn a_peer_behind_on_the_client_tls_anchor_is_offered_its_rotation() {
        let state = state_with_client_tls_ca_rotation();
        let selected = select_objects(&state, &request(1), 2_000);
        assert!(selected
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::ClientTlsCaTransition(_))));

        // Already on the successor: nothing to hand over.
        let mut ahead = request(1);
        ahead.request.ca_tls_epoch = 2;
        assert!(select_objects(&state, &ahead, 2_000).is_empty());
        // Past the activation, §8.1.1 refuses the transaction anyway.
        assert!(select_objects(&state, &request(1), 90_000).is_empty());
    }

    /// The request of the peer [`state_with_revocation`] revokes.
    fn request_from_the_revoked_peer() -> AuthenticatedTrustUpdateRequest {
        let mut request = request(1);
        request.request.client_wg_public_key = WireGuardKey::from_bytes([9; 32]);
        request
    }

    #[test]
    fn a_revocation_is_offered_until_its_last_signed_expiry() {
        let state = state_with_revocation();
        let revoked = request_from_the_revoked_peer();
        let selected = select_objects(&state, &revoked, 59_999);
        assert_eq!(selected.len(), 1);
        assert!(matches!(
            selected[0],
            TrustUpdateObject::CertificateRevocation(_)
        ));
        assert!(select_objects(&state, &revoked, 60_000).is_empty());
    }

    /// A client refuses a whole batch naming another client's identity, so
    /// that revocation must never reach it.
    #[test]
    fn a_client_revocation_is_not_offered_to_another_peer() {
        let state = state_with_revocation();
        assert!(select_objects(&state, &request(1), 2_000).is_empty());
    }

    #[test]
    fn a_gateway_revocation_is_offered_to_every_peer() {
        let mut state = state_with_revocation();
        if let TrustUpdateObject::CertificateRevocation(revocation) =
            &mut state.transitions[0].object
        {
            revocation.scope = RevocationScope::Gateway;
            revocation.identity_key = WireGuardKey::from_bytes([1; 32]);
            revocation.server_name = Some("gateway.example".into());
        }
        for request in [request(1), request_from_the_revoked_peer()] {
            let selected = select_objects(&state, &request, 2_000);
            assert!(matches!(
                selected.as_slice(),
                [TrustUpdateObject::CertificateRevocation(_)]
            ));
        }
    }

    /// The gateway revocations offered once `change` of the first one has been
    /// stored after it.
    fn offered_of_two(
        change: impl FnOnce(&mut aether::certificates::revocation::EmergencyCertificateRevocation),
    ) -> (Vec<Fingerprint>, Vec<Fingerprint>) {
        let mut state = state_with_revocation();
        let TrustUpdateObject::CertificateRevocation(first) = &mut state.transitions[0].object
        else {
            unreachable!("the fixture holds a revocation");
        };
        first.scope = RevocationScope::Gateway;
        first.identity_key = WireGuardKey::from_bytes([1; 32]);
        first.server_name = Some("gateway.example".into());
        let mut second = first.clone();
        change(&mut second);
        let stored = [first, &second]
            .map(|revocation| {
                TrustUpdateObject::CertificateRevocation(revocation.clone())
                    .fingerprint()
                    .expect("fingerprint")
            })
            .to_vec();
        let mut later = state.transitions[0].clone();
        later.object = TrustUpdateObject::CertificateRevocation(second);
        state.transitions.push(later);
        let offered = select_objects(&state, &request(1), 2_000)
            .iter()
            .map(|object| object.fingerprint().expect("fingerprint"))
            .collect();
        (stored, offered)
    }

    /// Signed again, a revocation of the same effect is not served beside the
    /// first stored one, whichever of the two is dated earlier.
    #[test]
    fn only_the_first_gateway_revocation_of_an_effect_is_offered() {
        use aether::certificates::revocation::RevocationReason;

        for effective_at in [1_000, 2_000] {
            let (stored, offered) = offered_of_two(|second| {
                second.effective_at = effective_at;
                second.reason = RevocationReason::Superseded;
                second.ca_signature = MlDsa87Signature::placeholder();
            });
            assert_eq!(offered, stored[..1]);
        }
    }

    /// Whatever a revocation withdraws or names, one that differs is served.
    #[test]
    fn a_gateway_revocation_of_another_effect_is_never_hidden() {
        use aether::certificates::revocation::EmergencyCertificateRevocation;

        let changes: [fn(&mut EmergencyCertificateRevocation); 10] = [
            |second| second.identity_key = WireGuardKey::from_bytes([7; 32]),
            |second| second.server_name = Some("other.example".into()),
            |second| second.revocation_epoch = 2,
            |second| second.revoked_tls_fingerprint = Some(Fingerprint::of(b"other tls")),
            |second| second.revoked_tls_fingerprint = None,
            |second| second.revoked_tls_not_after = Some(50_001),
            |second| second.revoked_pq_fingerprint = Some(Fingerprint::of(b"other pq")),
            |second| second.revoked_pq_fingerprint = None,
            |second| second.revoked_pq_not_after = Some(60_001),
            |second| {
                second.replacement_transition_fingerprint = Some(Fingerprint::of(b"a replacement"));
            },
        ];
        for change in changes {
            let (stored, offered) = offered_of_two(change);
            assert_eq!(offered, stored);
        }
    }

    fn state_with_gateway_abort(published: bool) -> crate::registry::AstraState {
        use aether::certificates::gateway::{AbortReason, GatewayTransitionAbort};

        let mut state = state_with_transition(1);
        state.transitions = vec![crate::registry::StoredTransition {
            campaign_id: Id16::new([5; 16]).expect("campaign id"),
            accepted_at: 2_000,
            object: TrustUpdateObject::GatewayTransitionAbort(Box::new(GatewayTransitionAbort {
                format_version: CERTIFICATE_FORMAT_VERSION,
                protocol_version: CERTIFICATE_PROTOCOL_VERSION,
                trust_domain_id: state.trust_domain_id,
                ca_epoch: state.ca_epoch,
                gateway_wg_public_key: state.gateway_wg_public_key,
                server_name: state.server_name.clone(),
                gateway_identity_epoch: 2,
                gateway_transition_fingerprint: Fingerprint::of(b"transition"),
                aborted_at: 2_000,
                reason: AbortReason::OperatorCancelled,
                campaign_fingerprint: Fingerprint::of(b"campaign"),
                ca_signature: MlDsa87Signature::placeholder(),
            })),
            published,
            credential_registry: None,
        }];
        state
    }

    fn state_with_issuer(
        lifecycle: aether::certificates::state::IssuerLifecycle,
    ) -> crate::registry::AstraState {
        use aether::certificates::{
            authority::{AllowedUsage, AstraIssuerAuthorization},
            encoding::DerCertificate,
            state::AstraIssuerState,
        };

        let mut state = state_with_transition(1);
        let (_, issuer_public_key) = generate_ml_dsa_87_keypair().expect("issuer key");
        state.issuer = Some(AstraIssuerState {
            issuer_epoch: 4,
            authorization: AstraIssuerAuthorization {
                format_version: CERTIFICATE_FORMAT_VERSION,
                trust_domain_id: state.trust_domain_id,
                ca_epoch: state.ca_epoch,
                ca_tls_epoch: state.ca_tls_epoch,
                gateway_wg_public_key: state.gateway_wg_public_key,
                server_name: state.server_name.clone(),
                issuer_epoch: 4,
                pq_issuer_public_key: issuer_public_key,
                tls_intermediate_certificate: DerCertificate::new(vec![1; 64])
                    .expect("TLS intermediate"),
                allowed_usage: AllowedUsage::AdmittedClientLeafRenewal,
                maximum_leaf_lifetime_secs: 86_400,
                policy_fingerprint: *state.astra_policy_fingerprint.fingerprint(),
                not_before: 1_000,
                not_after: 2_000,
                ca_pq_signature: MlDsa87Signature::placeholder(),
            },
            state: lifecycle,
        });
        state
    }

    fn stage_authorization() -> aether::certificates::client::ClientCertificateStageAuthorization {
        use aether::certificates::{
            authority::RotationReason,
            client::{ClientCertificateStageAuthorization, IssuerKind},
            encoding::{DerCertificate, Id16},
        };

        ClientCertificateStageAuthorization {
            format_version: CERTIFICATE_FORMAT_VERSION,
            protocol_version: CERTIFICATE_PROTOCOL_VERSION,
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            ca_epoch: 1,
            ca_tls_epoch: 1,
            issuer_kind: IssuerKind::Astra,
            issuer_epoch: 1,
            issuer_authorization_fingerprint: Fingerprint::of(b"issuer"),
            issuer_authorization: None,
            stage_id: Id16::new([4; 16]).expect("stage id"),
            request_fingerprint: Fingerprint::of(b"request"),
            renewal_authorization_fingerprint: Fingerprint::of(b"approval"),
            renewal_approval: None,
            campaign_approval: None,
            gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
            server_name: "gateway.example".into(),
            client_wg_public_key: WireGuardKey::from_bytes([2; 32]),
            active_generation: 1,
            next_generation: 2,
            active_tls_certificate_fingerprint: Fingerprint::of(b"active tls"),
            active_pq_certificate_fingerprint: Fingerprint::of(b"active pq"),
            next_tls_ca_certificate_fingerprint: Fingerprint::of(b"next ca"),
            next_tls_certificate: DerCertificate::new(vec![1; 64]).expect("next TLS leaf"),
            next_pq_certificate: request(1).certificate,
            issued_at: 1_000,
            stage_expires_at: 4_000,
            window: TransitionWindow::new(1_000, 90_000, 200_000).expect("window"),
            reason: RotationReason::Scheduled,
            signature: MlDsa87Signature::placeholder(),
        }
    }

    fn rotation_grant() -> aether::certificates::client::ClientCertificateRotationGrant {
        use aether::certificates::{
            authority::RotationReason,
            client::{ClientCertificateRotationGrant, GatewayCertificateStageReceipt, IssuerKind},
        };

        let receipt = GatewayCertificateStageReceipt {
            format_version: CERTIFICATE_FORMAT_VERSION,
            protocol_version: CERTIFICATE_PROTOCOL_VERSION,
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            stage_id: Id16::new([4; 16]).expect("stage id"),
            stage_authorization_fingerprint: Fingerprint::of(b"authorization"),
            request_fingerprint: Fingerprint::of(b"request"),
            renewal_authorization_fingerprint: Fingerprint::of(b"approval"),
            gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
            client_wg_public_key: WireGuardKey::from_bytes([2; 32]),
            active_generation: 1,
            staged_generation: 2,
            staged_tls_certificate_fingerprint: Fingerprint::of(b"next tls"),
            staged_pq_certificate_fingerprint: Fingerprint::of(b"next pq"),
            persisted_at: 1_100,
            stage_expires_at: 4_000,
            active_gateway_identity_epoch: 1,
            gateway_decision_epoch: 1,
            gateway_certificate_fingerprint: Fingerprint::of(b"gateway"),
            gateway_signature: MlDsa87Signature::placeholder(),
        };
        ClientCertificateRotationGrant {
            format_version: CERTIFICATE_FORMAT_VERSION,
            protocol_version: CERTIFICATE_PROTOCOL_VERSION,
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            ca_epoch: 1,
            ca_tls_epoch: 1,
            issuer_kind: IssuerKind::Astra,
            issuer_epoch: 1,
            issuer_authorization_fingerprint: Fingerprint::of(b"issuer"),
            issuer_authorization: None,
            request_fingerprint: Fingerprint::of(b"request"),
            renewal_authorization_fingerprint: Fingerprint::of(b"approval"),
            renewal_approval: None,
            campaign_approval: None,
            stage_receipt_fingerprint: receipt.fingerprint(),
            stage_receipt: receipt,
            gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
            server_name: "gateway.example".into(),
            client_wg_public_key: WireGuardKey::from_bytes([2; 32]),
            active_generation: 1,
            next_generation: 2,
            active_tls_certificate_fingerprint: Fingerprint::of(b"active tls"),
            active_pq_certificate_fingerprint: Fingerprint::of(b"active pq"),
            next_tls_ca_certificate_fingerprint: Fingerprint::of(b"next ca"),
            next_tls_certificate: aether::certificates::encoding::DerCertificate::new(vec![1; 64])
                .expect("next TLS leaf"),
            next_pq_certificate: request(1).certificate,
            stage_expires_at: 4_000,
            window: TransitionWindow::new(1_000, 90_000, 200_000).expect("window"),
            reason: RotationReason::Scheduled,
            signature: MlDsa87Signature::placeholder(),
        }
    }

    /// An abort is never part of the selection: it travels alone, to the peer
    /// one decision behind, and to one at its epoch only while the cancelled
    /// transition could still be cancelled there.
    #[test]
    fn a_stored_gateway_abort_is_pending_for_the_decision_before_it() {
        let state = state_with_gateway_abort(false);
        let at = |decision, ca_epoch| {
            let mut request = request(ca_epoch);
            request.request.gateway_decision_epoch = decision;
            assert!(select_objects(&state, &request, 2_000).is_empty());
            !pending_aborts(&state, &request, 2_000).is_empty()
        };

        assert!(at(1, 1));
        // The cancelled transition is not stored here: nothing left to cancel.
        assert!(!at(2, 1));
        assert!(!at(3, 1));
        assert!(!at(1, 2));
    }

    /// At `activation_at` a holder of the cancelled transition can no longer
    /// drop it, so the client that reached its decision is offered nothing.
    #[test]
    fn an_abort_stops_being_offered_at_the_activation() {
        let mut state = state_with_gateway_transition(false);
        let TrustUpdateObject::GatewayIdentityTransition(transition) = &state.transitions[0].object
        else {
            panic!("a transition");
        };
        let fingerprint = transition.fingerprint().expect("fingerprint");
        let activation_at = transition.window.activation_at;
        let mut abort = state_with_gateway_abort(false).transitions.remove(0);
        let TrustUpdateObject::GatewayTransitionAbort(object) = &mut abort.object else {
            panic!("an abort");
        };
        object.gateway_transition_fingerprint = fingerprint;
        state.transitions.push(abort);
        let mut request = request(1);
        request.request.gateway_decision_epoch = 2;

        assert!(!pending_aborts(&state, &request, activation_at - 1).is_empty());
        assert!(pending_aborts(&state, &request, activation_at).is_empty());
    }

    #[test]
    fn a_delegation_is_offered_only_to_a_behind_peer_while_usable() {
        use aether::certificates::state::IssuerLifecycle;

        let active = state_with_issuer(IssuerLifecycle::Active);
        let mut behind = request(1);
        behind.request.issuer_epoch = 3;
        assert!(select_objects(&active, &behind, 1_000)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::AstraIssuerAuthorization(_))));
        assert!(select_objects(&active, &behind, 1_999)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::AstraIssuerAuthorization(_))));
        assert!(!select_objects(&active, &behind, 999)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::AstraIssuerAuthorization(_))));
        assert!(!select_objects(&active, &behind, 2_000)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::AstraIssuerAuthorization(_))));

        for issuer_epoch in [4, 5] {
            let mut current_or_ahead = request(1);
            current_or_ahead.request.issuer_epoch = issuer_epoch;
            assert!(!select_objects(&active, &current_or_ahead, 1_500)
                .iter()
                .any(|object| matches!(object, TrustUpdateObject::AstraIssuerAuthorization(_))));
        }
        let revoked = state_with_issuer(IssuerLifecycle::Revoked);
        assert!(!select_objects(&revoked, &behind, 1_500)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::AstraIssuerAuthorization(_))));
    }

    #[test]
    fn gateway_selection_does_not_wrap_maximum_client_decision_epoch() {
        let state = state_with_gateway_transition(true);
        let mut maximum = request(1);
        maximum.request.gateway_decision_epoch = u64::MAX;

        assert!(!select_objects(&state, &maximum, 2_000)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::GatewayIdentityTransition(_))));
        assert!(!select_objects(&state, &request(1), 150_000)
            .iter()
            .any(|object| matches!(object, TrustUpdateObject::GatewayIdentityTransition(_))));
    }

    #[test]
    fn activation_lookup_covers_windowed_and_immediate_objects() {
        use aether::certificates::authority::AstraServiceKeyTransition;

        let ca = state_with_transition(1).transitions[0].object.clone();
        let tls = state_with_client_tls_ca_rotation().transitions[0]
            .object
            .clone();
        let gateway = state_with_gateway_transition(true).transitions[0]
            .object
            .clone();
        let service =
            TrustUpdateObject::AstraServiceKeyTransition(Box::new(AstraServiceKeyTransition {
                format_version: CERTIFICATE_FORMAT_VERSION,
                trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
                ca_epoch: 1,
                current_service_key_epoch: 1,
                next_service_key_epoch: 2,
                current_service_key_fingerprint: Fingerprint::of(b"current service"),
                next_service_public_key: generate_ml_dsa_87_keypair().expect("service key").1,
                next_service_key_fingerprint: Fingerprint::of(b"next service"),
                window: TransitionWindow::new(1_000, 90_000, 200_000).expect("window"),
                reason: aether::certificates::authority::RotationReason::Scheduled,
                current_service_key_signature: MlDsa87Signature::placeholder(),
                next_service_key_signature: MlDsa87Signature::placeholder(),
                ca_pq_signature: MlDsa87Signature::placeholder(),
            }));
        let stage =
            TrustUpdateObject::ClientCertificateStageAuthorization(Box::new(stage_authorization()));
        let grant = TrustUpdateObject::ClientCertificateRotationGrant(Box::new(rotation_grant()));

        for object in [&ca, &tls, &service, &gateway, &stage, &grant] {
            assert_eq!(activation_of(object), Some(90_000));
        }
        let revocation = state_with_revocation().transitions[0].object.clone();
        assert_eq!(activation_of(&revocation), None);
        let delegation = TrustUpdateObject::AstraIssuerAuthorization(Box::new(
            state_with_issuer(aether::certificates::state::IssuerLifecycle::Active)
                .issuer
                .expect("issuer")
                .authorization,
        ));
        assert_eq!(activation_of(&delegation), None);
    }

    #[test]
    fn prepare_refusal_classes_remain_coarse_for_the_private_api() {
        use aether::certificates::transport::TrustUpdateRefusal;

        assert_eq!(
            PrepareError::CallerMismatch.refusal(),
            TrustUpdateRefusal::Rejected
        );
        assert_eq!(
            PrepareError::PeerMismatch.refusal(),
            TrustUpdateRefusal::Rejected
        );
        assert_eq!(
            PrepareError::Request(CertificateError::ArithmeticOverflow).refusal(),
            TrustUpdateRefusal::Rejected
        );
        assert_eq!(
            PrepareError::NoIssuer.refusal(),
            TrustUpdateRefusal::Unavailable
        );
        assert_eq!(
            PrepareError::Internal(CertificateError::ArithmeticOverflow).refusal(),
            TrustUpdateRefusal::Internal
        );
    }
}
