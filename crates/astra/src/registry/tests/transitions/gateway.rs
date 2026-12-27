//! Gateway identity transition and gateway revocation tests.

use super::*;
use aether::certificates::transport::TrustUpdateObject;
use aether::certificates::window::TransitionWindow;
use aether::certificates::CERTIFICATE_FORMAT_VERSION;

pub(super) fn gateway_campaign(
    epoch: u64,
    tls: Fingerprint,
    pq: Fingerprint,
) -> aether::certificates::status::AstraRotationCampaign {
    campaign(
        aether::certificates::status::CampaignScope::GatewayIdentity,
        vec![aether::certificates::status::CampaignTarget {
            certificate_kind: aether::certificates::status::CertificateKind::GatewayPq,
            identity_key: WireGuardKey::from_bytes([1; 32]),
            epoch,
            generation: epoch,
            active_tls_certificate_fingerprint: tls,
            active_pq_certificate_fingerprint: pq,
        }],
    )
}

/// The leaf a transition installs. A decision that installs neither
/// half is refused as empty, and rightly: it would consume an epoch
/// and move nothing.
fn gateway_leaf(anchored: &Anchored, epoch: u64) -> PqCertificate {
    use base64::Engine as _;

    let (_, subject) = generate_ml_dsa_87_keypair().expect("keygen");
    aether::key_negotiation::issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [epoch as u8; 16],
            subject: "gateway.example".into(),
            issuer: "helios-ca-pq".into(),
            role: PqCertificateRole::Gateway,
            wireguard_public_key: WireGuardKey::from_bytes([1; 32]).to_base64(),
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD
                .encode(subject.as_bytes()),
            not_before_unix: 0,
            not_after_unix: 100_000,
            ml_dsa_87_signature: String::new(),
        },
        &anchored.ca_private,
    )
    .expect("issue")
}

pub(super) fn gateway_transition(
    anchored: &Anchored,
    epoch: u64,
    tls: Fingerprint,
    pq: Fingerprint,
) -> TrustUpdateObject {
    use aether::certificates::authority::RotationReason;
    use aether::certificates::gateway::GatewayIdentityTransition;

    let object = GatewayIdentityTransition {
        format_version: CERTIFICATE_FORMAT_VERSION,
        protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: anchored.registry.state().trust_domain_id,
        ca_epoch: 1,
        gateway_identity_epoch: epoch,
        gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
        server_name: "gateway.example".into(),
        active_gateway_tls_certificate_fingerprint: tls,
        next_gateway_tls_certificate: None,
        active_gateway_certificate_fingerprint: pq,
        next_gateway_certificate: Some(gateway_leaf(anchored, epoch)),
        window: TransitionWindow::new(1_000, 3_000, 5_000).expect("window"),
        reason: RotationReason::Scheduled,
        ca_signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
    }
    .sign(&anchored.ca_private)
    .expect("signing");
    TrustUpdateObject::GatewayIdentityTransition(Box::new(object))
}

pub(super) fn gateway_abort(
    anchored: &Anchored,
    transition: &TrustUpdateObject,
    aborted_at: u64,
) -> TrustUpdateObject {
    use aether::certificates::gateway::{AbortReason, GatewayTransitionAbort};

    let TrustUpdateObject::GatewayIdentityTransition(cancelled) = transition else {
        panic!("not a gateway transition");
    };
    let object = GatewayTransitionAbort {
        format_version: CERTIFICATE_FORMAT_VERSION,
        protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: anchored.registry.state().trust_domain_id,
        ca_epoch: 1,
        gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
        server_name: "gateway.example".into(),
        gateway_identity_epoch: cancelled.gateway_identity_epoch,
        gateway_transition_fingerprint: cancelled.fingerprint().expect("fingerprint"),
        aborted_at,
        reason: AbortReason::OperatorCancelled,
        campaign_fingerprint: Fingerprint::of(b"campaign"),
        ca_signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
    }
    .sign(&anchored.ca_private)
    .expect("signing");
    TrustUpdateObject::GatewayTransitionAbort(Box::new(object))
}

/// A gateway revocation belongs to the **revocation** family, not to
/// the gateway-identity one: it withdraws a leaf, it does not move an
/// identity forward, and the two refuse each other's objects.
pub(super) fn gateway_revocation_campaign(
    epoch: u64,
    tls: Fingerprint,
    pq: Fingerprint,
) -> aether::certificates::status::AstraRotationCampaign {
    campaign(
        aether::certificates::status::CampaignScope::EmergencyRevocation,
        vec![aether::certificates::status::CampaignTarget {
            certificate_kind: aether::certificates::status::CertificateKind::GatewayPq,
            identity_key: WireGuardKey::from_bytes([1; 32]),
            epoch,
            generation: epoch,
            active_tls_certificate_fingerprint: tls,
            active_pq_certificate_fingerprint: pq,
        }],
    )
}

pub(super) fn gateway_revocation(
    anchored: &Anchored,
    revocation_epoch: u64,
    tls: Fingerprint,
    pq: Fingerprint,
    effective_at: u64,
) -> TrustUpdateObject {
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };

    let object = EmergencyCertificateRevocation {
        format_version: CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: anchored.registry.state().trust_domain_id,
        ca_epoch: 1,
        scope: RevocationScope::Gateway,
        identity_key: WireGuardKey::from_bytes([1; 32]),
        server_name: Some("gateway.example".into()),
        revocation_epoch,
        revoked_tls_fingerprint: Some(tls),
        revoked_tls_not_after: Some(200_000),
        revoked_pq_fingerprint: Some(pq),
        revoked_pq_not_after: Some(300_000),
        effective_at,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
    }
    .sign(&anchored.ca_private)
    .expect("signing");
    TrustUpdateObject::CertificateRevocation(Box::new(object))
}

/// The gateway's leaves were never recorded here, so the campaign is
/// the only place their state is pinned — as for a transition.
#[test]
fn a_gateway_revocation_is_stored_against_the_campaign_that_froze_it() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let object = gateway_revocation(&anchored, 5, tls, pq, 2_000);

    assert_eq!(
        anchored
            .registry
            .accept_transitions(
                &gateway_revocation_campaign(4, tls, pq),
                &[object],
                None,
                2_000,
            )
            .expect("accepted"),
        1
    );
    assert_eq!(anchored.registry.state().transitions.len(), 1);
}

/// A leaf the operator never read, under a signature that verifies.
#[test]
fn a_gateway_revocation_over_another_leaf_is_refused() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let elsewhere = gateway_revocation(&anchored, 5, tls, Fingerprint::of(b"another leaf"), 2_000);

    assert!(anchored
        .registry
        .accept_transitions(
            &gateway_revocation_campaign(4, tls, pq),
            &[elsewhere],
            None,
            2_000,
        )
        .is_err());
    assert!(anchored.registry.state().transitions.is_empty());
}

/// The two gateway families refuse each other: withdrawing a leaf and
/// moving an identity forward are not the same decision, and one
/// approved text must not authorise the other.
#[test]
fn a_gateway_revocation_under_an_identity_campaign_is_refused() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let object = gateway_revocation(&anchored, 5, tls, pq, 2_000);

    assert!(anchored
        .registry
        .accept_transitions(&gateway_campaign(4, tls, pq), &[object], None, 2_000)
        .is_err());
}

/// §10.2: a consumed counter never comes back down.
#[test]
fn a_gateway_revocation_replaying_a_counter_is_refused() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let replayed = gateway_revocation(&anchored, 4, tls, pq, 2_000);

    assert!(anchored
        .registry
        .accept_transitions(
            &gateway_revocation_campaign(4, tls, pq),
            &[replayed],
            None,
            2_000,
        )
        .is_err());
}

/// Decision of 27 December 2026 (spec §10.2): the first gateway revocation at a
/// counter stands. A different one at that counter or below is refused and
/// changes nothing; the same bytes are taken again, and the next counter is
/// free.
#[test]
fn a_second_gateway_revocation_at_a_held_counter_is_refused() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let first = gateway_revocation(&anchored, 5, tls, pq, 2_000);
    let campaign = gateway_revocation_campaign(4, tls, pq);
    let mut accept = |campaign: &_, object: &TrustUpdateObject| {
        anchored
            .registry
            .accept_transitions(campaign, std::slice::from_ref(object), None, 2_500)
    };
    assert_eq!(accept(&campaign, &first).expect("the first"), 1);

    // Signed again: only its date differs.
    let again = gateway_revocation(&anchored, 5, tls, pq, 2_400);
    let below = gateway_revocation(&anchored, 4, tls, pq, 2_400);
    let next = gateway_revocation(&anchored, 6, tls, pq, 2_400);
    let before = anchored.registry.state().clone();
    let mut accept = |campaign: &_, object: &TrustUpdateObject| {
        anchored
            .registry
            .accept_transitions(campaign, std::slice::from_ref(object), None, 2_500)
    };
    assert!(matches!(
        accept(&campaign, &again),
        Err(RegistryError::GatewayRevocationHeld {
            held: 5,
            offered: 5
        })
    ));
    assert!(matches!(
        accept(&gateway_revocation_campaign(3, tls, pq), &below),
        Err(RegistryError::GatewayRevocationHeld {
            held: 5,
            offered: 4
        })
    ));
    assert_eq!(accept(&campaign, &first).expect("the same bytes"), 0);
    assert_eq!(anchored.registry.state(), &before);

    let following = gateway_revocation_campaign(5, tls, pq);
    let accepted = anchored
        .registry
        .accept_transitions(&following, &[next], None, 2_500)
        .expect("the next counter");
    assert_eq!(accepted, 1);
}

/// Two decisions at one counter in the same deposit: neither is kept.
#[test]
fn two_gateway_revocations_of_one_counter_in_a_deposit_are_refused() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let batch = [
        gateway_revocation(&anchored, 5, tls, pq, 2_000),
        gateway_revocation(&anchored, 5, tls, pq, 2_400),
    ];
    assert!(matches!(
        anchored.registry.accept_transitions(
            &gateway_revocation_campaign(4, tls, pq),
            &batch,
            None,
            2_500
        ),
        Err(RegistryError::GatewayRevocationHeld { .. })
    ));
    assert!(anchored.registry.state().transitions.is_empty());
}

/// A decision dated in the future is not this authority's to hold.
#[test]
fn a_gateway_revocation_that_is_not_yet_effective_is_refused() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let later = gateway_revocation(&anchored, 5, tls, pq, 9_000);

    assert!(anchored
        .registry
        .accept_transitions(
            &gateway_revocation_campaign(4, tls, pq),
            &[later],
            None,
            2_000,
        )
        .is_err());
}

/// This authority holds no gateway leaf, so the approved text is the
/// only place the state a decision was taken against is pinned.
#[test]
fn a_gateway_transition_is_stored_against_the_campaign_that_froze_it() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let object = gateway_transition(&anchored, 5, tls, pq);

    assert_eq!(
        anchored
            .registry
            .accept_transitions(&gateway_campaign(4, tls, pq), &[object], None, 2_000)
            .expect("accepted"),
        1
    );
    assert_eq!(anchored.registry.state().transitions.len(), 1);
}

/// A leaf the operator never read, under a signature that verifies.
#[test]
fn a_gateway_transition_over_another_leaf_in_service_is_refused() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let elsewhere = gateway_transition(&anchored, 5, tls, Fingerprint::of(b"another leaf"));

    assert!(anchored
        .registry
        .accept_transitions(&gateway_campaign(4, tls, pq), &[elsewhere], None, 2_000)
        .is_err());
    assert!(anchored.registry.state().transitions.is_empty());
}

/// An abort is verified against the exact document it cancels, so that
/// document has to be here — not promised for later.
#[test]
fn an_abort_without_its_transition_is_refused() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let transition = gateway_transition(&anchored, 5, tls, pq);
    let abort = gateway_abort(&anchored, &transition, 2_100);

    assert!(anchored
        .registry
        .accept_transitions(&gateway_campaign(5, tls, pq), &[abort], None, 2_200)
        .is_err());
}

/// §6.3, at the authority: past the publication no abort is
/// legitimate, because a client may already hold the decision.
#[test]
fn an_abort_is_refused_once_the_transition_has_been_published() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let transition = gateway_transition(&anchored, 5, tls, pq);
    anchored
        .registry
        .accept_transitions(
            &gateway_campaign(4, tls, pq),
            std::slice::from_ref(&transition),
            None,
            2_000,
        )
        .expect("staged");
    anchored
        .registry
        .publish_gateway_transition(5, &transition.fingerprint().expect("fingerprint"), 2_050)
        .expect("published");
    let abort = gateway_abort(&anchored, &transition, 2_100);

    assert!(anchored
        .registry
        .accept_transitions(&gateway_campaign(5, tls, pq), &[abort], None, 2_200)
        .is_err());
}

/// ECA-55: a transition never published is cancelled whatever the clock. The
/// sweep does not forget it: a gateway may still be stuck on it. A second abort
/// of it, after a lost answer, is taken too.
#[test]
fn an_unpublished_transition_is_still_aborted_after_its_activation() {
    // Inside the overlap, then past `not_after`.
    for now in [4_000, 100_000] {
        let mut anchored = anchored();
        let tls = Fingerprint::of(b"gateway tls in service");
        let pq = Fingerprint::of(b"gateway pq in service");
        let transition = gateway_transition(&anchored, 5, tls, pq);
        let TrustUpdateObject::GatewayIdentityTransition(held) = &transition else {
            panic!("a gateway transition");
        };
        let window = held.window;
        let fingerprint = held.fingerprint().expect("fingerprint");
        anchored
            .registry
            .accept_transitions(
                &gateway_campaign(4, tls, pq),
                std::slice::from_ref(&transition),
                None,
                2_000,
            )
            .expect("staged");
        assert_eq!(window.not_after, 5_000);
        let late = now;
        anchored
            .registry
            .forget_expired_transitions(late)
            .expect("sweep");
        let abort = gateway_abort(&anchored, &transition, late);

        assert_eq!(
            anchored
                .registry
                .accept_transitions(&gateway_campaign(5, tls, pq), &[abort], None, late)
                .expect("nobody was given this transition"),
            1
        );
        anchored
            .registry
            .forget_expired_transitions(late)
            .expect("sweep");
        let again = gateway_abort(&anchored, &transition, late + 600);
        assert_eq!(
            anchored
                .registry
                .accept_transitions(&gateway_campaign(5, tls, pq), &[again], None, late + 600)
                .expect("redone after a lost answer"),
            1
        );
        // Aborted, and said so even once expired.
        assert!(matches!(
            anchored
                .registry
                .publish_gateway_transition(5, &fingerprint, late),
            Err(RegistryError::Transition(_))
        ));
    }
}

/// Kept to be cancelled, not to be published: past `not_after` it moves nobody.
/// The next decision takes its place.
#[test]
fn an_expired_transition_kept_for_its_abort_is_not_published() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let transition = gateway_transition(&anchored, 5, tls, pq);
    let fingerprint = transition.fingerprint().expect("fingerprint");
    anchored
        .registry
        .accept_transitions(&gateway_campaign(4, tls, pq), &[transition], None, 2_000)
        .expect("staged");

    assert_eq!(
        anchored
            .registry
            .forget_expired_transitions(5_000)
            .expect("sweep"),
        0
    );
    assert!(matches!(
        anchored
            .registry
            .publish_gateway_transition(5, &fingerprint, 5_000),
        Err(RegistryError::GatewayTransitionExpired)
    ));

    let next = gateway_transition(&anchored, 6, tls, pq);
    anchored
        .registry
        .accept_transitions(&gateway_campaign(5, tls, pq), &[next], None, 5_001)
        .expect("the next decision");
    assert_eq!(anchored.registry.state().transitions.len(), 1);
}

/// A cancelled decision never becomes publishable again.
#[test]
fn an_aborted_transition_is_not_published_afterwards() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let transition = gateway_transition(&anchored, 5, tls, pq);
    anchored
        .registry
        .accept_transitions(
            &gateway_campaign(4, tls, pq),
            std::slice::from_ref(&transition),
            None,
            2_000,
        )
        .expect("staged");
    let abort = gateway_abort(&anchored, &transition, 2_100);
    anchored
        .registry
        .accept_transitions(&gateway_campaign(5, tls, pq), &[abort], None, 2_200)
        .expect("cancelled");

    assert!(anchored
        .registry
        .publish_gateway_transition(5, &transition.fingerprint().expect("fingerprint"), 2_300)
        .is_err());
}

#[test]
fn an_abort_cancels_the_transition_already_stored() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let transition = gateway_transition(&anchored, 5, tls, pq);
    anchored
        .registry
        .accept_transitions(
            &gateway_campaign(4, tls, pq),
            std::slice::from_ref(&transition),
            None,
            2_000,
        )
        .expect("staged");
    let abort = gateway_abort(&anchored, &transition, 2_100);

    assert_eq!(
        anchored
            .registry
            .accept_transitions(&gateway_campaign(5, tls, pq), &[abort], None, 2_200)
            .expect("cancelled"),
        1
    );
    assert_eq!(anchored.registry.state().transitions.len(), 2);
}

/// The authority persists an accepted abort as an unpublished tombstone, and
/// a restart must preserve that decision and keep its transition unpublishable.
#[test]
fn an_accepted_abort_stays_unpublished_after_reload_and_blocks_publication() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let transition = gateway_transition(&anchored, 5, tls, pq);
    anchored
        .registry
        .accept_transitions(
            &gateway_campaign(4, tls, pq),
            std::slice::from_ref(&transition),
            None,
            2_000,
        )
        .expect("stage transition");
    let abort = gateway_abort(&anchored, &transition, 2_100);
    anchored
        .registry
        .accept_transitions(&gateway_campaign(5, tls, pq), &[abort], None, 2_200)
        .expect("accept abort");

    let path = anchored._directory.path().join("astra.json");
    let mut restored = AstraRegistry::load(&path, None).expect("reload accepted abort");
    let stored_abort = restored
        .state()
        .transitions
        .iter()
        .find(|stored| matches!(&stored.object, TrustUpdateObject::GatewayTransitionAbort(_)))
        .expect("persisted abort tombstone");
    assert!(!stored_abort.published);

    assert!(restored
        .publish_gateway_transition(5, &transition.fingerprint().expect("fingerprint"), 2_300)
        .is_err());
}

/// The ceiling refuses rather than evicting: dropping the oldest would
/// drop the one a lagging peer is still missing.
#[test]
fn the_store_refuses_rather_than_dropping_what_a_peer_still_needs() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    for index in 0..MAX_STORED_TRANSITIONS {
        let active_epoch = index as u64 + 1;
        let object = gateway_transition(&anchored, active_epoch + 1, tls, pq);
        anchored
            .registry
            .accept_transitions(
                &gateway_campaign(active_epoch, tls, pq),
                &[object],
                None,
                2_000 + index as u64,
            )
            .expect("accepted");
    }
    let active_epoch = MAX_STORED_TRANSITIONS as u64 + 1;
    let overflow = gateway_transition(&anchored, active_epoch + 1, tls, pq);
    assert!(matches!(
        anchored.registry.accept_transitions(
            &gateway_campaign(active_epoch, tls, pq),
            &[overflow],
            None,
            3_000,
        ),
        Err(RegistryError::TransitionStoreFull { .. })
    ));
    assert_eq!(
        anchored.registry.state().transitions.len(),
        MAX_STORED_TRANSITIONS
    );
}

/// One epoch-5 transition, deposited then cancelled before its activation.
fn cancelled_transition(
    anchored: &mut Anchored,
    tls: Fingerprint,
    pq: Fingerprint,
) -> TrustUpdateObject {
    let transition = gateway_transition(anchored, 5, tls, pq);
    anchored
        .registry
        .accept_transitions(
            &gateway_campaign(4, tls, pq),
            std::slice::from_ref(&transition),
            None,
            2_000,
        )
        .expect("staged");
    let abort = gateway_abort(anchored, &transition, 2_100);
    anchored
        .registry
        .accept_transitions(&gateway_campaign(5, tls, pq), &[abort], None, 2_200)
        .expect("cancelled");
    transition
}

/// The sweep runs every few seconds: the tombstone is the guard against
/// publishing what it cancelled, so it lasts as long as that transition.
#[test]
fn an_aborted_transition_stays_unpublishable_after_the_sweep() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let transition = cancelled_transition(&mut anchored, tls, pq);
    let fingerprint = transition.fingerprint().expect("fingerprint");

    anchored
        .registry
        .forget_expired_transitions(2_202)
        .expect("sweep");

    assert_eq!(
        anchored
            .registry
            .accept_transitions(&gateway_campaign(4, tls, pq), &[transition], None, 2_300)
            .expect("identical re-deposit"),
        0
    );
    assert!(matches!(
        anchored
            .registry
            .publish_gateway_transition(5, &fingerprint, 2_300),
        Err(RegistryError::Transition(_))
    ));
    anchored
        .registry
        .forget_expired_transitions(4_999)
        .expect("sweep");
    assert!(matches!(
        anchored
            .registry
            .publish_gateway_transition(5, &fingerprint, 4_999),
        Err(RegistryError::Transition(_))
    ));
}

/// A later deposit prunes the store too. It keeps the guard, and the guard
/// does not reach the next decision.
#[test]
fn a_later_deposit_keeps_the_guard_without_blocking_the_next_decision() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let cancelled = cancelled_transition(&mut anchored, tls, pq);
    let next = gateway_transition(&anchored, 6, tls, pq);
    anchored
        .registry
        .accept_transitions(
            &gateway_campaign(5, tls, pq),
            std::slice::from_ref(&next),
            None,
            2_300,
        )
        .expect("next decision");

    assert!(anchored
        .registry
        .publish_gateway_transition(5, &cancelled.fingerprint().expect("fingerprint"), 2_400)
        .is_err());
    anchored
        .registry
        .publish_gateway_transition(6, &next.fingerprint().expect("fingerprint"), 2_400)
        .expect("the next decision is not cancelled");
}

/// Past the cancelled transition's `not_after` there is nothing left to guard.
/// The highest consumed epoch is remembered for good: past the cancelled
/// transition's `not_after`, no other decision takes it.
#[test]
fn the_highest_abort_tombstone_outlives_its_transition() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    cancelled_transition(&mut anchored, tls, pq);

    anchored
        .registry
        .forget_expired_transitions(5_000)
        .expect("sweep");
    let replacement = gateway_transition(&anchored, 5, tls, pq);
    assert!(matches!(
        anchored.registry.accept_transitions(
            &gateway_campaign(4, tls, pq),
            &[replacement],
            None,
            6_000,
        ),
        Err(RegistryError::Transition(_))
    ));
    // The deposit of the next decision prunes the store and keeps it too.
    let next = gateway_transition(&anchored, 6, tls, pq);
    anchored
        .registry
        .accept_transitions(&gateway_campaign(5, tls, pq), &[next], None, 2_300)
        .expect("the next decision");
    let fingerprint_of_the_next = anchored
        .registry
        .state()
        .transitions
        .last()
        .map(|stored| stored.object.fingerprint().expect("fingerprint"));
    anchored
        .registry
        .forget_expired_transitions(5_000)
        .expect("sweep");
    let transitions: Vec<_> = anchored
        .registry
        .state()
        .transitions
        .iter()
        .filter(|stored| {
            matches!(
                stored.object,
                TrustUpdateObject::GatewayIdentityTransition(_)
            )
        })
        .map(|stored| stored.object.fingerprint().expect("fingerprint"))
        .collect();
    assert_eq!(transitions, Vec::from_iter(fingerprint_of_the_next));
    assert!(anchored
        .registry
        .state()
        .transitions
        .iter()
        .any(|stored| matches!(stored.object, TrustUpdateObject::GatewayTransitionAbort(_))));
}

/// A later abort takes over that memory: the earlier tombstone then leaves with
/// its transition.
#[test]
fn an_earlier_abort_tombstone_leaves_with_the_transition_it_cancels() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    cancelled_transition(&mut anchored, tls, pq);
    let later = gateway_transition(&anchored, 6, tls, pq);
    anchored
        .registry
        .accept_transitions(
            &gateway_campaign(5, tls, pq),
            std::slice::from_ref(&later),
            None,
            2_300,
        )
        .expect("staged");
    let abort = gateway_abort(&anchored, &later, 2_400);
    anchored
        .registry
        .accept_transitions(&gateway_campaign(6, tls, pq), &[abort], None, 2_400)
        .expect("cancelled");

    anchored
        .registry
        .forget_expired_transitions(5_000)
        .expect("sweep");

    let epochs: Vec<u64> = anchored
        .registry
        .state()
        .transitions
        .iter()
        .filter_map(|stored| match &stored.object {
            TrustUpdateObject::GatewayTransitionAbort(abort) => Some(abort.gateway_identity_epoch),
            _ => None,
        })
        .collect();
    assert_eq!(epochs, [6]);
}

/// The remembered tombstone takes none of the store's places.
#[test]
fn the_remembered_tombstone_is_outside_the_store_ceiling() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    cancelled_transition(&mut anchored, tls, pq);
    // The cancelled transition holds one place.
    for index in 1..MAX_STORED_TRANSITIONS as u64 {
        let object = gateway_transition(&anchored, index + 5, tls, pq);
        anchored
            .registry
            .accept_transitions(
                &gateway_campaign(index + 4, tls, pq),
                &[object],
                None,
                2_300,
            )
            .expect("accepted");
    }
    let overflow_epoch = MAX_STORED_TRANSITIONS as u64 + 5;
    let overflow = gateway_transition(&anchored, overflow_epoch, tls, pq);
    assert!(matches!(
        anchored.registry.accept_transitions(
            &gateway_campaign(overflow_epoch - 1, tls, pq),
            &[overflow],
            None,
            2_300,
        ),
        Err(RegistryError::TransitionStoreFull { .. })
    ));
}

/// The highest abort takes no place, so a full store still takes it: its
/// transition is the one an operator has to be able to cancel.
#[test]
fn a_full_store_still_takes_the_highest_abort() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    let mut last = None;
    for index in 0..MAX_STORED_TRANSITIONS as u64 {
        let object = gateway_transition(&anchored, index + 5, tls, pq);
        anchored
            .registry
            .accept_transitions(
                &gateway_campaign(index + 4, tls, pq),
                std::slice::from_ref(&object),
                None,
                2_000,
            )
            .expect("accepted");
        last = Some(object);
    }
    let abort = gateway_abort(&anchored, &last.expect("a transition"), 2_100);

    anchored
        .registry
        .accept_transitions(
            &gateway_campaign(MAX_STORED_TRANSITIONS as u64 + 4, tls, pq),
            &[abort],
            None,
            2_200,
        )
        .expect("the abort is taken");
}

/// Transitions kept past their `not_after` give their places back: preparations
/// never installed, at one epoch, do not close it.
#[test]
fn expired_transitions_kept_for_their_abort_do_not_fill_the_store() {
    let mut anchored = anchored();
    let tls = Fingerprint::of(b"gateway tls in service");
    let pq = Fingerprint::of(b"gateway pq in service");
    for index in 0..MAX_STORED_TRANSITIONS as u64 {
        // Signed anew each time: another document at the same epoch.
        let object = gateway_transition(&anchored, 5, tls, pq);
        anchored
            .registry
            .accept_transitions(
                &gateway_campaign(4, tls, pq),
                &[object],
                None,
                2_000 + index,
            )
            .expect("accepted");
    }
    let one_more = gateway_transition(&anchored, 5, tls, pq);
    assert!(matches!(
        anchored.registry.accept_transitions(
            &gateway_campaign(4, tls, pq),
            std::slice::from_ref(&one_more),
            None,
            3_000,
        ),
        Err(RegistryError::TransitionStoreFull { .. })
    ));

    anchored
        .registry
        .accept_transitions(&gateway_campaign(4, tls, pq), &[one_more], None, 5_000)
        .expect("the expired ones make room");
}
