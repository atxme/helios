//! An abort reaches a client whether or not it ever held the transition it
//! cancels (spec §6.3): the epoch is consumed, and the next rotation follows.

use super::*;
use crate::test_domain::{domain, domain_id, gateway_key, store, Domain, NOW, SERVER_NAME};
use aether::certificates::authority::RotationReason;
use aether::certificates::encoding::TrustDomainId;
use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
use aether::certificates::gateway::{AbortReason, GatewayTransitionAbort};
use aether::certificates::window::TransitionWindow;
use aether::certificates::{CERTIFICATE_FORMAT_VERSION, CERTIFICATE_PROTOCOL_VERSION};

/// The abort of the transition at `epoch`, which the client never saw.
fn unsigned(epoch: u64) -> GatewayTransitionAbort {
    GatewayTransitionAbort {
        format_version: CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: domain_id(),
        ca_epoch: 1,
        gateway_wg_public_key: gateway_key(),
        server_name: SERVER_NAME.into(),
        gateway_identity_epoch: epoch,
        gateway_transition_fingerprint: Fingerprint::of(b"never received"),
        aborted_at: NOW,
        reason: AbortReason::OperatorCancelled,
        campaign_fingerprint: Fingerprint::of(b"campaign"),
        ca_signature: MlDsa87Signature::placeholder(),
    }
}

fn signed(domain: &Domain, abort: GatewayTransitionAbort) -> TrustUpdateObject {
    let abort = abort.sign(&domain.ca_pq_private).expect("abort");
    TrustUpdateObject::GatewayTransitionAbort(Box::new(abort))
}

fn next_rotation(trust: &TrustStore, domain: &Domain, epoch: u64) -> TrustUpdateObject {
    let gateway = &trust.state().gateway;
    let mut leaf = domain.gateway_leaf.clone();
    leaf.serial = [7; 16];
    leaf.ml_dsa_87_signature.clear();
    let leaf = aether::key_negotiation::issue_pq_certificate(leaf, &domain.ca_pq_private)
        .expect("next leaf");
    let transition = GatewayIdentityTransition {
        format_version: CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: domain_id(),
        ca_epoch: 1,
        gateway_identity_epoch: epoch,
        gateway_wg_public_key: gateway_key(),
        server_name: SERVER_NAME.into(),
        active_gateway_tls_certificate_fingerprint: gateway.active_tls_fingerprint(),
        next_gateway_tls_certificate: None,
        active_gateway_certificate_fingerprint: gateway.active_pq_fingerprint().expect("leaf"),
        next_gateway_certificate: Some(leaf),
        window: TransitionWindow::new(NOW - 60, NOW + 3_600, NOW + 86_400).expect("window"),
        reason: RotationReason::Scheduled,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&domain.ca_pq_private)
    .expect("transition");
    TrustUpdateObject::GatewayIdentityTransition(Box::new(transition))
}

#[test]
fn an_abort_of_a_transition_never_held_consumes_its_epoch() {
    let directory = tempfile::tempdir().expect("directory");
    let domain = domain();
    let mut trust = store(directory.path(), &domain);
    trust.save().expect("persisted");
    let abort = signed(&domain, unsigned(2));

    assert_eq!(
        trust
            .apply(std::slice::from_ref(&abort), NOW)
            .expect("abort"),
        1
    );
    assert_eq!(trust.state().gateway.gateway_decision_epoch, 2);
    assert_eq!(trust.state().gateway.active_gateway_identity_epoch, 1);
    // Offered again, it changes nothing.
    assert_eq!(trust.apply(&[abort], NOW).expect("replay"), 0);

    // No transition takes the consumed epoch back; the next one follows.
    let reused = next_rotation(&trust, &domain, 2);
    assert!(trust.apply(&[reused], NOW).is_err());
    let next = next_rotation(&trust, &domain, 3);
    assert_eq!(trust.apply(&[next], NOW).expect("next rotation"), 1);
    assert_eq!(trust.state().gateway.next_gateway_identity_epoch, Some(3));
}

#[test]
fn an_abort_that_is_not_the_next_decision_or_not_ours_is_refused() {
    let directory = tempfile::tempdir().expect("directory");
    let domain = domain();
    let mut trust = store(directory.path(), &domain);
    trust.save().expect("persisted");
    let (stranger, _) = generate_ml_dsa_87_keypair().expect("keygen");
    let edited = |edit: fn(&mut GatewayTransitionAbort)| {
        let mut abort = unsigned(2);
        edit(&mut abort);
        signed(&domain, abort)
    };
    let refused = [
        (
            "forged",
            TrustUpdateObject::GatewayTransitionAbort(Box::new(
                unsigned(2).sign(&stranger).expect("abort"),
            )),
        ),
        (
            "forged, current epoch",
            TrustUpdateObject::GatewayTransitionAbort(Box::new(
                unsigned(1).sign(&stranger).expect("abort"),
            )),
        ),
        (
            "domain",
            edited(|abort| {
                abort.trust_domain_id = TrustDomainId::new([2; 16]).expect("domain");
            }),
        ),
        ("skipped epoch", signed(&domain, unsigned(3))),
        ("server", edited(|abort| abort.server_name = "other".into())),
        (
            "gateway",
            edited(|abort| abort.gateway_wg_public_key = WireGuardKey::from_bytes([8; 32])),
        ),
        ("anchor", edited(|abort| abort.ca_epoch = 2)),
        ("format", edited(|abort| abort.format_version += 1)),
    ];
    let before = trust.state().clone();

    for (name, object) in refused {
        assert!(trust.apply(&[object], NOW).is_err(), "{name}");
        assert_eq!(trust.state().gateway, before.gateway, "{name}");
    }
}

/// A client enrolled or reseeded after an abort stands at or past its epoch
/// with no record of it: the signed object is accepted and moves nothing.
#[test]
fn an_abort_of_a_decision_already_taken_changes_nothing() {
    let directory = tempfile::tempdir().expect("directory");
    let domain = domain();
    let mut trust = store(directory.path(), &domain);
    trust.save().expect("persisted");
    let before = trust.state().clone();

    for epoch in [1, 0] {
        let applied = trust.apply(&[signed(&domain, unsigned(epoch))], NOW);
        assert!(matches!(applied, Ok(0)), "{epoch}: {applied:?}");
        assert_eq!(trust.state().gateway, before.gateway, "{epoch}");
    }
}

/// The abort of a later decision leaves the transition the client holds, which
/// it does not name, staged as it was.
#[test]
fn an_abort_of_another_transition_leaves_the_staged_one() {
    let directory = tempfile::tempdir().expect("directory");
    let domain = domain();
    let mut trust = store(directory.path(), &domain);
    trust.save().expect("persisted");
    let held = next_rotation(&trust, &domain, 2);
    trust.apply(&[held], NOW).expect("staged");
    let staged = trust.state().staged_gateway_transition.clone();
    assert!(staged.is_some());

    let applied = trust.apply(&[signed(&domain, unsigned(3))], NOW);

    assert!(matches!(applied, Ok(1)), "{applied:?}");
    assert_eq!(trust.state().gateway.gateway_decision_epoch, 3);
    assert_eq!(trust.state().gateway.next_gateway_identity_epoch, Some(2));
    assert_eq!(trust.state().staged_gateway_transition, staged);
}

/// A revoked gateway identity may wait for a replacement that comes after an
/// aborted decision: consuming that epoch lifts nothing.
#[test]
fn a_revoked_identity_consumes_an_aborted_epoch_and_stays_revoked() {
    let directory = tempfile::tempdir().expect("directory");
    let domain = domain();
    let mut state = store(directory.path(), &domain).state().clone();
    state.gateway.revoked = true;
    state.gateway.revocation_epoch = 1;
    state.gateway.awaited_replacement = Some(Fingerprint::of(b"named replacement"));
    let mut trust = TrustStore::new(directory.path().join("trust.json"), state.clone());
    trust.save().expect("persisted");

    let applied = trust.apply(&[signed(&domain, unsigned(2))], NOW);

    assert!(matches!(applied, Ok(1)), "{applied:?}");
    let mut expected = state.gateway.clone();
    expected.gateway_decision_epoch = 2;
    expected.last_aborted_transition = trust.state().gateway.last_aborted_transition.clone();
    assert_eq!(trust.state().gateway, expected);
    // Still nothing but the named document.
    let other = next_rotation(&trust, &domain, 3);
    assert!(trust.apply(&[other], NOW).is_err());
}
