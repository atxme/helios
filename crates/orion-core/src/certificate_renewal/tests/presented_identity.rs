//! Which client PQ leaf a negotiation would present is read from the trust
//! state without promoting anything (formal record D-37): a committed next
//! identity counts from its `activation_at`, a request still pending never.

use aether::certificates::encoding::WireGuardKey;

use crate::certificate_renewal::promotion::presented_after_due_promotion;
use crate::certificates::TrustState;
use crate::identity_store::{ClientIdentityBundle, ProtectedIdentityStore};
use crate::key_negotiation::IdentityProvider as _;
use crate::test_domain::{bundle, bundle_for_client_key, domain, settings, store, NOW};

const ACTIVATION_AT: u64 = NOW + 3_600;
const RETIRE_AT: u64 = NOW + 7_200;

struct Fixture {
    _directory: tempfile::TempDir,
    /// What the store holds under the candidate's name, if anything.
    candidate: Option<ClientIdentityBundle>,
    state: TrustState,
    served: ClientIdentityBundle,
    active_fingerprint: String,
    candidate_fingerprint: String,
}

fn fingerprint(bundle: &ClientIdentityBundle) -> String {
    crate::certificate_renewal::trust_store::client_pq_leaf(bundle)
        .expect("leaf")
        .fingerprint()
        .expect("fingerprint")
}

/// An active identity sealed under its name, a candidate with another PQ leaf
/// sealed under `<name>-next`, and a state that may or may not commit it.
fn fixture(commit_next: bool) -> Fixture {
    let directory = tempfile::tempdir().expect("temp dir");
    let domain = domain();
    let served = bundle(&domain);
    let candidate = ClientIdentityBundle {
        identity: crate::certificate_renewal::candidate_identity_of(&served.identity),
        ..bundle_for_client_key(&domain, WireGuardKey::from_bytes([5; 32]))
    };
    let mut state = store(directory.path(), &domain).state().clone();
    if commit_next {
        let mut next = state.certificates.active.clone();
        next.generation += 1;
        state.certificates.next = Some(next);
        state.certificates.activation_at = Some(ACTIVATION_AT);
        state.certificates.retire_active_at = Some(RETIRE_AT);
    }
    let active_fingerprint = fingerprint(&served);
    let candidate_fingerprint = fingerprint(&candidate);
    assert_ne!(active_fingerprint, candidate_fingerprint);
    Fixture {
        _directory: directory,
        candidate: Some(candidate),
        state,
        served,
        active_fingerprint,
        candidate_fingerprint,
    }
}

fn presented(fixture: &Fixture, now: u64) -> anyhow::Result<String> {
    presented_after_due_promotion(&fixture.state, &fixture.served, now, || {
        fixture
            .candidate
            .as_ref()
            .map(ClientIdentityBundle::duplicate)
            .ok_or_else(|| anyhow::anyhow!("no candidate sealed"))
    })
}

#[test]
fn a_committed_next_identity_is_presented_from_its_activation_and_not_before() {
    let fixture = fixture(true);
    assert_eq!(
        presented(&fixture, ACTIVATION_AT - 1).unwrap(),
        fixture.active_fingerprint
    );
    assert_eq!(
        presented(&fixture, ACTIVATION_AT).unwrap(),
        fixture.candidate_fingerprint
    );
    assert_eq!(
        presented(&fixture, ACTIVATION_AT + 60).unwrap(),
        fixture.candidate_fingerprint
    );
}

/// A candidate sealed locally without a committed transition in the state is
/// a request still pending: it is never presented, whatever the date.
#[test]
fn a_pending_request_is_never_presented() {
    let fixture = fixture(false);
    assert_eq!(
        presented(&fixture, ACTIVATION_AT + 86_400).unwrap(),
        fixture.active_fingerprint
    );

    // A next generation whose window was never committed is no promotion either.
    let mut half = fixture;
    let mut next = half.state.certificates.active.clone();
    next.generation += 1;
    half.state.certificates.next = Some(next);
    assert_eq!(
        presented(&half, ACTIVATION_AT + 86_400).unwrap(),
        half.active_fingerprint
    );
}

#[test]
fn reading_changes_nothing_in_the_state() {
    let fixture = fixture(true);
    let before = fixture.state.clone();
    presented(&fixture, ACTIVATION_AT + 60).unwrap();
    assert_eq!(fixture.state, before);
}

#[test]
fn a_due_promotion_without_its_candidate_is_an_error_not_a_guess() {
    let mut fixture = fixture(true);
    fixture.candidate = None;
    assert!(presented(&fixture, ACTIVATION_AT).is_err());
    assert!(
        presented(&fixture, ACTIVATION_AT - 1).is_ok(),
        "before activation_at the candidate is not needed"
    );
}

/// The provider method of the protected store, on what a Linux host can
/// reach (the sealed store itself exists on Windows only): no negotiation
/// settings, nothing to present; an identity that cannot be read is an error.
#[tokio::test]
async fn the_protected_store_method_answers_none_without_settings_and_errs_on_an_unread_identity() {
    let directory = tempfile::tempdir().expect("identity dir");
    let identities = ProtectedIdentityStore::at(directory.path().to_path_buf());
    assert_eq!(
        identities
            .presented_client_pq_fingerprint(&crate::ClientProfile::default(), NOW)
            .await
            .unwrap(),
        None
    );

    let mut unmanaged = settings(&domain());
    unmanaged.trust = None;
    unmanaged.identity = "identity-not-sealed-here".into();
    let profile = crate::ClientProfile {
        key_negotiation: Some(unmanaged),
        ..crate::ClientProfile::default()
    };
    let error = identities
        .presented_client_pq_fingerprint(&profile, NOW)
        .await
        .expect_err("an unreadable identity is not an absent one");
    assert!(
        format!("{error:#}").contains("would be presented"),
        "{error:#}"
    );
}
