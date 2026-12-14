//! What a client trusts of the gateway is read from the trust state after the
//! promotion due at the same instant, and only the leaves that state allows
//! at that instant are returned (formal records D-42 and D-55).

use aether::certificates::encoding::DerCertificate;
use aether::certificates::state::GatewayCertificateState;
use aether::key_negotiation::{issue_pq_certificate, PqCertificate};

use crate::certificate_renewal::promotion::gateway_trust_after_refresh;
use crate::certificates::TrustStore;
use crate::key_negotiation::{GatewayPair, GatewayTrust, GATEWAY_CLOCK_DRIFT_SECS};
use crate::test_domain::{domain, store, Domain, NOW};

const ACTIVATION_AT: u64 = NOW + 3_600;
const NOT_AFTER: u64 = NOW + 7_200;

fn der(byte: u8) -> DerCertificate {
    DerCertificate::new(vec![byte; 64]).expect("der")
}

fn next_pq(domain: &Domain) -> PqCertificate {
    let mut leaf = domain.gateway_leaf.clone();
    leaf.serial = [7; 16];
    leaf.ml_dsa_87_signature.clear();
    issue_pq_certificate(leaf, &domain.ca_pq_private).expect("next gateway leaf")
}

/// Which halves of the identity the committed transition replaces.
#[derive(Clone, Copy)]
enum Replaces {
    Tls,
    Pq,
    Both,
}

struct Fixture {
    _directory: tempfile::TempDir,
    store: TrustStore,
    domain: Domain,
    /// The one next PQ leaf of the fixture: issuing is randomised, so a second
    /// issue would not be equal.
    next_pq: PqCertificate,
}

fn fixture(replaces: Option<Replaces>) -> Fixture {
    let directory = tempfile::tempdir().expect("temp dir");
    let domain = domain();
    let next_pq = next_pq(&domain);
    let mut state = store(directory.path(), &domain).state().clone();
    if let Some(replaces) = replaces {
        let gateway = &mut state.gateway;
        gateway.next_gateway_identity_epoch = Some(2);
        gateway.activation_at = Some(ACTIVATION_AT);
        gateway.retire_active_at = Some(NOT_AFTER);
        if matches!(replaces, Replaces::Tls | Replaces::Both) {
            gateway.next_gateway_tls_certificate = Some(der(2));
        }
        if matches!(replaces, Replaces::Pq | Replaces::Both) {
            gateway.next_gateway_certificate = Some(next_pq.clone());
        }
    }
    Fixture {
        store: TrustStore::new(directory.path().join("trust.json"), state),
        _directory: directory,
        domain,
        next_pq,
    }
}

fn read(fixture: &mut Fixture, now: u64) -> GatewayTrust {
    gateway_trust_after_refresh(&mut fixture.store, now).expect("trust state")
}

fn active(fixture: &Fixture) -> GatewayPair {
    GatewayPair {
        tls_der: der(1).as_bytes().to_vec(),
        pq_certificate: fixture.domain.gateway_leaf.clone(),
    }
}

#[test]
fn only_the_active_pair_is_trusted_without_a_transition() {
    let mut fixture = fixture(None);
    let trust = read(&mut fixture, NOW);
    assert_eq!(trust.pairs, vec![active(&fixture)]);
    assert_eq!(trust.tls_roots(), vec![der(1).as_bytes().to_vec()]);
    assert_eq!(trust.transition_activation_at, None);
    assert!(!trust.clock_window_open(NOW));
}

#[test]
fn the_next_pair_is_trusted_from_activation_at_and_not_before() {
    let mut fixture = fixture(Some(Replaces::Both));
    let before = read(&mut fixture, ACTIVATION_AT - 1);
    assert_eq!(before.pairs, vec![active(&fixture)]);
    assert_eq!(before.tls_roots().len(), 1);

    let at = read(&mut fixture, ACTIVATION_AT);
    assert_eq!(at.pairs.len(), 2);
    assert_eq!(at.pairs[0], active(&fixture));
    assert_eq!(at.pairs[1].tls_der, der(2).as_bytes().to_vec());
    assert_eq!(at.pairs[1].pq_certificate, fixture.next_pq);
    assert_eq!(
        at.tls_roots(),
        vec![der(1).as_bytes().to_vec(), der(2).as_bytes().to_vec()]
    );
}

#[test]
fn a_tls_only_rotation_pairs_the_next_tls_with_the_active_pq() {
    let mut fixture = fixture(Some(Replaces::Tls));
    let trust = read(&mut fixture, ACTIVATION_AT);
    assert_eq!(trust.pairs.len(), 2);
    assert_eq!(trust.pairs[1].tls_der, der(2).as_bytes().to_vec());
    assert_eq!(
        trust.pairs[1].pq_certificate, fixture.domain.gateway_leaf,
        "the half the transition leaves alone is the active one"
    );
    assert_eq!(trust.tls_roots().len(), 2);
}

#[test]
fn a_pq_only_rotation_shares_the_tls_root_between_both_pairs() {
    let mut fixture = fixture(Some(Replaces::Pq));
    let trust = read(&mut fixture, ACTIVATION_AT);
    assert_eq!(trust.pairs.len(), 2);
    assert_eq!(trust.pairs[1].tls_der, der(1).as_bytes().to_vec());
    assert_eq!(trust.pairs[1].pq_certificate, fixture.next_pq);
    assert_eq!(
        trust.tls_roots(),
        vec![der(1).as_bytes().to_vec()],
        "one root, deduplicated"
    );
}

/// The overlap ends at `not_after`: the state is read after the promotion, so
/// the retired leaves are never returned from that instant on.
#[test]
fn the_retired_leaves_are_never_returned_from_not_after() {
    let mut fixture = fixture(Some(Replaces::Both));
    let before = read(&mut fixture, NOT_AFTER - 1);
    assert_eq!(before.pairs.len(), 2);
    assert_eq!(before.pairs[0], active(&fixture));

    for now in [NOT_AFTER, NOT_AFTER + 1] {
        let mut fixture = self::fixture(Some(Replaces::Both));
        let promoted_pair = GatewayPair {
            tls_der: der(2).as_bytes().to_vec(),
            pq_certificate: fixture.next_pq.clone(),
        };
        let trust = read(&mut fixture, now);
        assert_eq!(trust.pairs, vec![promoted_pair], "at {now}");
        assert_eq!(trust.tls_roots(), vec![der(2).as_bytes().to_vec()]);
        assert_eq!(trust.transition_activation_at, None);
    }
}

#[test]
fn a_pq_only_promotion_keeps_the_unchanged_tls_leaf() {
    let mut fixture = fixture(Some(Replaces::Pq));
    let trust = read(&mut fixture, NOT_AFTER);
    assert_eq!(
        trust.pairs,
        vec![GatewayPair {
            tls_der: der(1).as_bytes().to_vec(),
            pq_certificate: fixture.next_pq,
        }]
    );
}

#[test]
fn a_revoked_state_trusts_nothing() {
    let mut fixture = fixture(Some(Replaces::Both));
    let mut state = fixture.store.state().clone();
    state.gateway.revoked = true;
    fixture.store = TrustStore::new(fixture._directory.path().join("trust.json"), state);
    let trust = read(&mut fixture, ACTIVATION_AT);
    assert!(trust.pairs.is_empty());
    assert!(trust.tls_roots().is_empty());
    assert!(!trust.clock_window_open(ACTIVATION_AT));
}

/// A reading that skipped the promotion must not hand back the retired leaf.
#[test]
fn a_state_read_before_its_due_promotion_is_refused() {
    let fixture = fixture(Some(Replaces::Both));
    let gateway: &GatewayCertificateState = &fixture.store.state().gateway;
    assert!(GatewayTrust::from_state(gateway, NOT_AFTER).is_err());
    assert!(GatewayTrust::from_state(gateway, NOT_AFTER - 1).is_ok());
}

/// The clock tolerance exists only around a committed transition, and ends 30
/// seconds after `activation_at`.
#[test]
fn the_clock_window_spans_a_committed_transition_until_activation_plus_the_drift() {
    assert_eq!(GATEWAY_CLOCK_DRIFT_SECS, 30);
    let mut fixture = fixture(Some(Replaces::Tls));
    let trust = read(&mut fixture, NOW);
    assert_eq!(trust.transition_activation_at, Some(ACTIVATION_AT));
    assert!(trust.clock_window_open(NOW));
    assert!(trust.clock_window_open(ACTIVATION_AT + 29));
    assert!(!trust.clock_window_open(ACTIVATION_AT + 30));
    assert!(!trust.clock_window_open(ACTIVATION_AT + 31));
}
