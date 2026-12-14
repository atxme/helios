//! What a client trusts of the gateway is read from the trust state after the
//! promotion due at the same instant, and only the leaves that state allows
//! at that instant are returned (formal records D-42 and D-55).

use aether::certificates::encoding::DerCertificate;
use aether::certificates::state::GatewayCertificateState;
use aether::key_negotiation::{issue_pq_certificate, PqCertificate};

use crate::certificate_renewal::promotion::gateway_trust_after_refresh;
use crate::certificate_renewal::read_gateway_trust;
use crate::certificates::TrustStore;
use crate::identity_store::ProtectedIdentityStore;
use crate::key_negotiation::{
    GatewayPair, GatewayTrust, IdentityProvider as _, GATEWAY_CLOCK_DRIFT_SECS,
};
use crate::test_domain::{domain, settings, store, Domain, NOW};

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

/// The CA-PQ anchors in force are carried with the trust: the next one only
/// from `ca_activation_at`, like every other acceptance of the state.
#[test]
fn the_next_ca_pq_anchor_is_carried_from_ca_activation_at_and_not_before() {
    const CA_ACTIVATION_AT: u64 = NOW + 600;
    let mut fixture = fixture(None);
    let (_, next_ca) = aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("CA");
    let mut state = fixture.store.state().clone();
    state.gateway.next_ca_public_key = Some(next_ca.clone());
    state.gateway.ca_activation_at = Some(CA_ACTIVATION_AT);
    state.gateway.ca_retire_active_at = Some(CA_ACTIVATION_AT + 3_600);
    fixture.store = TrustStore::new(fixture._directory.path().join("trust.json"), state);
    let current = fixture.domain.ca_pq_public.as_bytes().to_vec();

    assert_eq!(
        read(&mut fixture, CA_ACTIVATION_AT - 1).ca_pq_anchors,
        vec![current.clone()]
    );
    assert_eq!(
        read(&mut fixture, CA_ACTIVATION_AT).ca_pq_anchors,
        vec![current.clone(), next_ca.as_bytes().to_vec()]
    );
    // Promoted at the end of the overlap: the next anchor is the only one.
    assert_eq!(
        read(&mut fixture, CA_ACTIVATION_AT + 3_600).ca_pq_anchors,
        vec![next_ca.as_bytes().to_vec()]
    );
}

fn empty_store() -> (tempfile::TempDir, ProtectedIdentityStore) {
    let directory = tempfile::tempdir().expect("identity dir");
    let identities = ProtectedIdentityStore::at(directory.path().to_path_buf());
    (directory, identities)
}

/// A profile that keeps no trust state has none to read: the enrolment pins
/// stand, and no store is opened to say so.
#[test]
fn a_profile_without_a_trust_block_has_no_trust_state() {
    let (_directory, identities) = empty_store();
    let mut profile = settings(&domain());
    profile.trust = None;
    // The identity is not even looked at: it names nothing sealed.
    profile.identity = "identity-not-sealed-here".into();

    assert_eq!(
        read_gateway_trust(&profile, &identities, NOW).expect("no trust block, no state"),
        None
    );
}

/// With a trust block, a state that cannot be read is an error, and never the
/// absence of a state: the caller would fall back to the enrolment pins.
#[test]
fn an_unreadable_trust_state_is_an_error_and_not_an_absent_one() {
    let (_directory, identities) = empty_store();
    let domain = domain();

    let mut unnamed = settings(&domain);
    unnamed.identity = "  ".into();
    let error = read_gateway_trust(&unnamed, &identities, NOW)
        .expect_err("a profile that names no identity cannot open its state");
    assert!(
        format!("{error:#}").contains("names no protected identity"),
        "{error:#}"
    );

    let mut absent = settings(&domain);
    absent.identity = "identity-not-sealed-here".into();
    assert!(
        read_gateway_trust(&absent, &identities, NOW).is_err(),
        "an identity missing from the protected store is an error"
    );
}

/// The provider method maps those answers onto the connection path: `None`
/// only for a profile without trust state, an error otherwise.
#[tokio::test]
async fn the_protected_store_answers_none_only_for_a_profile_without_trust_state() {
    let (_directory, identities) = empty_store();
    let domain = domain();

    let no_settings = crate::ClientProfile::default();
    assert_eq!(
        identities.gateway_trust(&no_settings, NOW).await.unwrap(),
        None
    );

    let mut unmanaged = settings(&domain);
    unmanaged.trust = None;
    let profile = crate::ClientProfile {
        key_negotiation: Some(unmanaged),
        ..crate::ClientProfile::default()
    };
    assert_eq!(identities.gateway_trust(&profile, NOW).await.unwrap(), None);

    let mut managed = settings(&domain);
    managed.identity = "identity-not-sealed-here".into();
    let profile = crate::ClientProfile {
        key_negotiation: Some(managed),
        ..crate::ClientProfile::default()
    };
    let error = identities
        .gateway_trust(&profile, NOW)
        .await
        .expect_err("an unreadable state refuses");
    assert!(
        format!("{error:#}").contains("reading the gateway trust state"),
        "{error:#}"
    );
}
