//! The real sealed store, end to end: [`ProtectedIdentityStore`] writes and
//! opens the records (DPAPI on Windows, the process test sealing elsewhere with
//! the `headless` feature), and the trust state is the file the client reads.
//!
//! Every test runs in its own child process: the configuration and identity
//! directories are process-wide variables, and the test sealing is installed
//! once per process while other unit tests rely on it being absent.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aether::certificates::client::ClientCertificateRotationGrant;
use aether::certificates::encoding::{DerCertificate, Fingerprint};
use aether::certificates::window::TransitionWindow;
use aether::key_negotiation::issue_pq_certificate;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use super::fixtures::{grant, session};
use crate::certificate_renewal::{
    candidate_identity_of, prepare_identity_for_connection, rollback_to_previous, trust_store_path,
};
use crate::certificates::{TrustState, TrustStore};
use crate::identity_store::{
    ClientIdentityBundle, PreviousIdentityPhase, PreviousIdentityStatus, ProtectedIdentityStore,
    SEALED_SUFFIX,
};
use crate::key_negotiation::{GatewayTrust, IdentityProvider as _};
use crate::test_domain::{
    bundle, client_key, domain, domain_id, settings, store, Domain, NOW, SUBJECT,
};
use crate::{ClientProfile, KeyNegotiationSettings};

const CHILD: &str = "ORION_SEALED_STORE_CHILD";
const CHILD_DEADLINE: Duration = Duration::from_secs(120);

/// Runs `test` in a child of this test binary, over directories of its own.
///
/// Returns `true` in the child, which then does the work, and `false` in the
/// parent, once the child has succeeded and has left the proof that the named
/// test really ran: a filter that matched nothing also exits successfully.
fn in_child(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        #[cfg(not(windows))]
        crate::identity_store::install_test_sealing(zeroize::Zeroizing::new([7; 32]))
            .expect("first installation in this process");
        return true;
    }
    let directory = tempfile::tempdir().expect("machine directory");
    let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            &format!("certificate_renewal::tests::sealed_store::{test}"),
            "--nocapture",
        ])
        .env(CHILD, directory.path())
        .env("ORION_CONFIG", directory.path().join("profiles.toml"))
        .env("ORION_IDENTITY_DIR", directory.path().join("identities"))
        .spawn()
        .expect("spawn the isolated test");
    let status = wait_bounded(&mut child, test);
    assert!(status.success(), "isolated test {test} failed: {status}");
    assert!(
        directory.path().join(test).exists(),
        "the filter did not run {test}"
    );
    false
}

/// Waits for the child, and kills it at the deadline: a blocked one must fail
/// this test rather than run into the limit of the CI job.
fn wait_bounded(child: &mut std::process::Child, test: &str) -> std::process::ExitStatus {
    let deadline = Instant::now() + CHILD_DEADLINE;
    loop {
        if let Some(status) = child.try_wait().expect("state of the isolated test") {
            return status;
        }
        if Instant::now() >= deadline {
            child.kill().expect("kill the isolated test");
            child.wait().expect("reap the isolated test");
            panic!("isolated test {test} still running after {CHILD_DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn child_ran(test: &str) {
    let directory = PathBuf::from(std::env::var_os(CHILD).expect("child process"));
    std::fs::write(directory.join(test), b"").expect("proof of the run");
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// The fingerprint a negotiation records for the leaf of `bundle`.
fn fingerprint(bundle: &ClientIdentityBundle) -> String {
    let raw = STANDARD
        .decode(bundle.pq_certificate.trim())
        .expect("sealed leaf is base64");
    crate::key_negotiation::pq_leaf_fingerprint(&raw).expect("fingerprint")
}

/// An enrolled machine: the active identity sealed, its trust state on disk.
struct Machine {
    identities: ProtectedIdentityStore,
    settings: KeyNegotiationSettings,
    profile: ClientProfile,
    domain: Domain,
    state: TrustState,
    now: u64,
    active_fingerprint: String,
}

fn machine() -> Machine {
    // Checked before anything is written: a build that ignores the overrides
    // would reach the user's own configuration.
    let directory = PathBuf::from(std::env::var_os(CHILD).expect("child process"));
    assert_eq!(
        crate::config::ClientConfig::path().expect("config path"),
        directory.join("profiles.toml")
    );
    let identities = ProtectedIdentityStore::for_current_user().expect("identity store");
    assert_eq!(identities.directory(), directory.join("identities"));

    let domain = domain();
    let now = unix_now();
    let active = bundle(&domain);
    identities.store(&active).expect("seal the active identity");

    let mut state = store(&directory, &domain).state().clone();
    let generation = &mut state.certificates.active;
    generation.tls_certificate_fingerprint = domain.active_client_tls.fingerprint();
    generation.not_before = now - 3_600;
    generation.not_after = now + 86_400;

    let settings = settings(&domain);
    let profile = ClientProfile {
        key_negotiation: Some(settings.clone()),
        ..ClientProfile::default()
    };
    let machine = Machine {
        identities,
        settings,
        profile,
        now,
        active_fingerprint: fingerprint(&active),
        domain,
        state,
    };
    machine.save_state();
    machine
}

impl Machine {
    fn save_state(&self) {
        let path = trust_store_path(&domain_id(), &client_key()).expect("trust store path");
        TrustStore::new(path, self.state.clone())
            .save()
            .expect("trust state");
    }

    fn trust_store(&self) -> TrustStore {
        let path = trust_store_path(&domain_id(), &client_key()).expect("trust store path");
        TrustStore::load(&path)
            .expect("readable trust state")
            .expect("saved trust state")
    }

    /// Seals the candidate of a request the way the exchange does, from the
    /// grant answering it; the trust state does not know it yet.
    fn seal_candidate(&self, window: TransitionWindow) -> (String, ClientCertificateRotationGrant) {
        let session = session(&self.trust_store(), &self.domain);
        let grant = grant(&self.domain, &session, window);
        let candidate = session
            .candidate_bundle(&candidate_identity_of(SUBJECT), &grant)
            .expect("candidate bundle");
        self.identities
            .store(&candidate)
            .expect("seal the candidate");
        (fingerprint(&candidate), grant)
    }

    /// Seals a candidate, then stages and commits its grant in the trust
    /// store. Returns the fingerprint of the renewed identity.
    fn commit_next(&mut self, activation_at: u64, retire_at: u64) -> String {
        let (renewed, grant) = self.seal_candidate(TransitionWindow {
            not_before: activation_at - 60,
            activation_at,
            not_after: retire_at,
        });
        assert_ne!(renewed, self.active_fingerprint);
        let mut trust = self.trust_store();
        // `NOW` is the clock of the fixture grant's stage lease; the window
        // it commits is the caller's, on the real clock.
        trust
            .stage_verified_grant(&grant, NOW)
            .expect("stage the grant");
        trust
            .commit_staged_candidate(
                &grant.stage_receipt.stage_id,
                &Fingerprint::of(b"commit"),
                NOW,
            )
            .expect("commit the candidate");
        self.state = trust.state().clone();
        renewed
    }

    /// The previous slot of the sealed record, as read at `now_unix`.
    fn previous_at(&self, now_unix: u64) -> PreviousIdentityStatus {
        self.identities
            .snapshot_at(SUBJECT, now_unix)
            .expect("sealed record")
            .previous
            .expect("previous slot")
    }

    /// What the controller's renewal poll asks of the store.
    async fn predicted(&self) -> String {
        self.identities
            .presented_client_pq_fingerprint(&self.profile, self.now)
            .await
            .expect("prediction")
            .expect("a negotiating profile presents an identity")
    }

    /// The identity a connection really obtains: prepare, then load.
    fn connect(&self) -> String {
        prepare_identity_for_connection(&self.settings, &self.identities, self.now)
            .expect("prepare the identity");
        fingerprint(&self.identities.load(SUBJECT).expect("load the identity"))
    }

    /// The prediction, made before anything moves, names the identity the
    /// connection obtains, which is `expected`; it still does afterwards.
    async fn assert_presents(&self, expected: &str, state: &str) {
        let before = self.predicted().await;
        let obtained = self.connect();
        assert_eq!(obtained, expected, "{state}: identity obtained");
        assert_eq!(before, obtained, "{state}: prediction before connecting");
        assert_eq!(
            self.predicted().await,
            obtained,
            "{state}: prediction once connected"
        );
    }
}

#[tokio::test]
async fn a_never_rotated_identity_is_predicted_as_obtained() {
    const TEST: &str = "a_never_rotated_identity_is_predicted_as_obtained";
    if !in_child(TEST) {
        return;
    }
    let machine = machine();
    machine
        .assert_presents(&machine.active_fingerprint, "never rotated")
        .await;
    child_ran(TEST);
}

#[tokio::test]
async fn a_waiting_rotation_is_predicted_as_obtained() {
    const TEST: &str = "a_waiting_rotation_is_predicted_as_obtained";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    machine.seal_candidate(TransitionWindow {
        not_before: machine.now - 60,
        activation_at: machine.now + 3_600,
        not_after: machine.now + 7_200,
    });
    machine
        .assert_presents(&machine.active_fingerprint, "request pending")
        .await;
    machine.commit_next(machine.now + 3_600, machine.now + 7_200);
    machine
        .assert_presents(&machine.active_fingerprint, "committed, not yet active")
        .await;
    child_ran(TEST);
}

#[tokio::test]
async fn a_confirmed_rotation_is_predicted_as_obtained() {
    const TEST: &str = "a_confirmed_rotation_is_predicted_as_obtained";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    let renewed = machine.commit_next(machine.now - 60, machine.now + 3_600);
    machine
        .assert_presents(&renewed, "activation reached")
        .await;
    child_ran(TEST);
}

#[tokio::test]
async fn a_rotation_whose_overlap_ended_is_predicted_as_obtained() {
    const TEST: &str = "a_rotation_whose_overlap_ended_is_predicted_as_obtained";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    let renewed = machine.commit_next(machine.now - 7_200, machine.now - 60);
    machine
        .assert_presents(&renewed, "overlap ended before the promotion")
        .await;
    child_ran(TEST);
}

/// The record was promoted during the overlap, which has ended since.
#[tokio::test]
async fn a_promoted_rotation_whose_overlap_ended_is_predicted_as_obtained() {
    const TEST: &str = "a_promoted_rotation_whose_overlap_ended_is_predicted_as_obtained";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    let renewed = machine.commit_next(machine.now - 7_200, machine.now - 60);
    let during = machine.now - 3_600;
    prepare_identity_for_connection(&machine.settings, &machine.identities, during)
        .expect("promotion during the overlap");
    let previous = machine.previous_at(during);
    assert_eq!(previous.phase, PreviousIdentityPhase::Available);
    machine
        .assert_presents(&renewed, "promoted, then overlap ended")
        .await;
    child_ran(TEST);
}

/// A rollback lapses with its window: the renewed identity is served again.
#[tokio::test]
async fn a_lapsed_rollback_is_predicted_as_obtained() {
    const TEST: &str = "a_lapsed_rollback_is_predicted_as_obtained";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    let renewed = machine.commit_next(machine.now - 7_200, machine.now - 60);
    let during = machine.now - 3_600;
    prepare_identity_for_connection(&machine.settings, &machine.identities, during)
        .expect("promotion during the overlap");
    rollback_to_previous(&machine.settings, during).expect("rollback during the overlap");
    assert!(machine.previous_at(during).selected, "rolled back");
    machine
        .assert_presents(&renewed, "rolled back, then overlap ended")
        .await;
    let previous = machine.previous_at(machine.now);
    assert_eq!(previous.phase, PreviousIdentityPhase::Expired);
    assert!(!previous.selected);
    child_ran(TEST);
}

#[tokio::test]
async fn a_rollback_is_predicted_as_obtained() {
    const TEST: &str = "a_rollback_is_predicted_as_obtained";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    let renewed = machine.commit_next(machine.now - 60, machine.now + 3_600);
    machine
        .assert_presents(&renewed, "before the rollback")
        .await;
    rollback_to_previous(&machine.settings, machine.now).expect("rollback during the overlap");
    machine
        .assert_presents(&machine.active_fingerprint, "rolled back")
        .await;
    child_ran(TEST);
}

/// The leaf the store hands out once prepared, which is the one a receipt
/// records. This repeats the connection path's order, prepare then load: it
/// does not prove that a negotiation is wired that way (`activation.rs` drives
/// the negotiation from the controller, with a provider of its own).
async fn negotiated(machine: &Machine) -> String {
    machine
        .identities
        .prepare_for_profile(&machine.profile)
        .await
        .expect("prepare the identity");
    let loaded = crate::key_negotiation::IdentityProvider::load(&machine.identities, SUBJECT)
        .await
        .expect("identity of a negotiation");
    crate::key_negotiation::pq_leaf_fingerprint(&loaded.pq_certificate).expect("fingerprint")
}

/// The sealed record as another launch of the client opens it: which leaf it
/// serves and whether the outgoing identity is selected.
fn reopened(machine: &Machine) -> (String, PreviousIdentityPhase, bool) {
    let snapshot = ProtectedIdentityStore::at(machine.identities.directory().to_path_buf())
        .snapshot_at(SUBJECT, machine.now)
        .expect("reopen the sealed record");
    let previous = snapshot.previous.expect("previous slot");
    (
        fingerprint(&snapshot.served),
        previous.phase,
        previous.selected,
    )
}

/// The connection path of a rotation then of a rollback, on the sealed record:
/// what each step leaves is what the next launch opens, and what is presented.
#[tokio::test]
async fn a_rotation_then_a_rollback_persist_and_present_the_served_identity() {
    const TEST: &str = "a_rotation_then_a_rollback_persist_and_present_the_served_identity";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    let renewed = machine.commit_next(machine.now - 60, machine.now + 3_600);

    assert_eq!(negotiated(&machine).await, renewed);
    assert_eq!(machine.predicted().await, renewed);
    assert_eq!(
        reopened(&machine),
        (renewed.clone(), PreviousIdentityPhase::Available, false)
    );

    rollback_to_previous(&machine.settings, machine.now).expect("rollback during the overlap");
    // A later connection must not undo the selection.
    assert_eq!(negotiated(&machine).await, machine.active_fingerprint);
    assert_eq!(machine.predicted().await, machine.active_fingerprint);
    assert_eq!(
        reopened(&machine),
        (
            machine.active_fingerprint.clone(),
            PreviousIdentityPhase::Available,
            true
        )
    );
    child_ran(TEST);
}

impl Machine {
    async fn gateway_trust(&self) -> anyhow::Result<Option<GatewayTrust>> {
        self.identities.gateway_trust(&self.profile, self.now).await
    }
}

/// The gateway pairs a connection trusts are read from the trust state through
/// the sealed identity (D-42, D-55). A client rotation and its rollback leave
/// them unchanged: both identities share the WireGuard key, hence the state
/// file, so those reads do not tell which identity designated it. What shows
/// that the sealed record is opened is the last step: once tampered with, the
/// reading fails instead of falling back to the enrolment pins.
#[tokio::test]
async fn the_gateway_trust_is_read_through_the_sealed_identity() {
    const TEST: &str = "the_gateway_trust_is_read_through_the_sealed_identity";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    let next_tls = DerCertificate::new(vec![2; 64]).expect("der");
    let mut next_pq = machine.domain.gateway_leaf.clone();
    next_pq.serial = [7; 16];
    next_pq.ml_dsa_87_signature.clear();
    let next_pq = issue_pq_certificate(next_pq, &machine.domain.ca_pq_private).expect("next leaf");
    let gateway = &mut machine.state.gateway;
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.activation_at = Some(machine.now - 60);
    gateway.retire_active_at = Some(machine.now + 3_600);
    gateway.next_gateway_tls_certificate = Some(next_tls.clone());
    gateway.next_gateway_certificate = Some(next_pq.clone());
    machine.save_state();
    machine.commit_next(machine.now - 60, machine.now + 3_600);

    let active_tls = machine
        .state
        .gateway
        .active_gateway_tls_certificate
        .as_bytes()
        .to_vec();
    let expected = vec![
        (active_tls, machine.domain.gateway_leaf.clone()),
        (next_tls.as_bytes().to_vec(), next_pq),
    ];
    let pairs = |trust: Option<GatewayTrust>| {
        trust
            .expect("a profile with a trust block")
            .pairs
            .into_iter()
            .map(|pair| (pair.tls_der, pair.pq_certificate))
            .collect::<Vec<_>>()
    };

    assert_eq!(
        pairs(machine.gateway_trust().await.expect("before")),
        expected
    );
    machine.connect();
    assert_eq!(
        pairs(machine.gateway_trust().await.expect("rotated")),
        expected
    );
    rollback_to_previous(&machine.settings, machine.now).expect("rollback during the overlap");
    assert_eq!(
        pairs(machine.gateway_trust().await.expect("rolled back")),
        expected
    );

    let sealed = machine
        .identities
        .directory()
        .join(format!("{SUBJECT}{SEALED_SUFFIX}"));
    let mut bytes = std::fs::read(&sealed).expect("sealed identity");
    *bytes.last_mut().expect("non-empty blob") ^= 0x80;
    std::fs::write(&sealed, bytes).expect("tamper");
    let error = machine
        .gateway_trust()
        .await
        .expect_err("an unopened identity is not an absent trust state");
    assert!(
        format!("{error:#}").contains("reading the gateway trust state"),
        "{error:#}"
    );
    child_ran(TEST);
}

/// Every change of a sealed record reads it, then writes it back: one that
/// landed in between would be undone, and a retired private key would return.
#[test]
fn a_retirement_cannot_land_inside_a_selection() {
    if !in_child("a_retirement_cannot_land_inside_a_selection") {
        return;
    }
    let identities = ProtectedIdentityStore::for_current_user().expect("identity store");
    let domain = domain();
    let outgoing = bundle(&domain);
    let mut incoming = outgoing.duplicate();
    incoming.pq_private_key = STANDARD.encode([9u8; 64]).into();
    identities.store(&outgoing).expect("outgoing identity");
    identities
        .promote_with_previous(SUBJECT, &incoming, NOW, NOW + 100)
        .expect("promotion");

    let (done, finished) = std::sync::mpsc::channel();
    let mut retirement = None;
    identities
        .select_previous(SUBJECT, NOW, |_, _| {
            let identities = identities.clone();
            retirement = Some(std::thread::spawn(move || {
                let retired = identities.retire_previous(SUBJECT, NOW + 100);
                // The receiver is gone once the selection stopped waiting.
                let _ = done.send(());
                retired
            }));
            // Long enough for a retirement that nothing holds back.
            let _ = finished.recv_timeout(Duration::from_millis(500));
            Ok(())
        })
        .expect("selection");
    let retired = retirement
        .expect("started inside the selection")
        .join()
        .expect("retirement thread")
        .expect("retirement");
    assert!(retired);

    let snapshot = identities.snapshot_at(SUBJECT, NOW).expect("snapshot");
    assert_eq!(
        snapshot.previous.expect("retired window").phase,
        PreviousIdentityPhase::Expired,
        "the retired identity is back"
    );
    child_ran("a_retirement_cannot_land_inside_a_selection");
}

/// Another holder of the trust file committed a candidate, already due, since
/// this copy was read: the sealed keys move with the state that names them.
#[test]
fn a_promotion_decides_what_is_due_on_the_file_not_on_its_copy() {
    if !in_child("a_promotion_decides_what_is_due_on_the_file_not_on_its_copy") {
        return;
    }
    let identities = ProtectedIdentityStore::for_current_user().expect("identity store");
    let directory = tempfile::tempdir().expect("trust directory");
    let domain = domain();
    let mut state = store(directory.path(), &domain).state().clone();
    let path = directory.path().join("trust.json");
    let mut stale = TrustStore::new(path.clone(), state.clone());
    let outgoing = bundle(&domain);
    identities.store(&outgoing).expect("outgoing identity");
    let mut incoming = outgoing.duplicate();
    incoming.identity = candidate_identity_of(SUBJECT);
    incoming.pq_private_key = STANDARD.encode([9u8; 64]).into();
    identities.store(&incoming).expect("candidate identity");

    let mut next = state.certificates.active.clone();
    next.generation += 1;
    state.certificates.next = Some(next);
    state.certificates.activation_at = Some(NOW + 3_600);
    state.certificates.retire_active_at = Some(NOW + 7_200);
    TrustStore::new(path, state)
        .create()
        .expect("committed file");

    assert!(
        crate::certificate_renewal::promote_due(&mut stale, &identities, SUBJECT, NOW + 3_600)
            .expect("promotion")
    );
    let served = identities
        .load_at(SUBJECT, NOW + 3_600)
        .expect("served identity");
    assert!(
        served.pq_private_key.expose() == incoming.pq_private_key.expose(),
        "the state was promoted without its keys"
    );
    child_ran("a_promotion_decides_what_is_due_on_the_file_not_on_its_copy");
}

/// D-152: two callers opened the trust state before either promoted. By the time
/// the second one runs, the overlap is over and the next renewal has sealed its
/// own candidate under the same name: the old copy must not install it.
#[test]
fn a_promotion_decided_on_an_old_copy_installs_nothing() {
    let test = "a_promotion_decided_on_an_old_copy_installs_nothing";
    if !in_child(test) {
        return;
    }
    let mut machine = machine();
    let candidate = machine.commit_next(machine.now - 3_600, machine.now - 1);
    let mut first = machine.trust_store();
    let mut late = machine.trust_store();
    let promote = |store: &mut TrustStore| {
        crate::certificate_renewal::promote_due(store, &machine.identities, SUBJECT, machine.now)
    };
    assert!(promote(&mut first).expect("the first promotes"));
    assert!(first.state().certificates.next.is_none());
    let (uncommitted, _) = machine.seal_candidate(TransitionWindow {
        not_before: machine.now + 3_540,
        activation_at: machine.now + 3_600,
        not_after: machine.now + 7_200,
    });
    assert_ne!(uncommitted, candidate);

    assert!(!promote(&mut late).expect("nothing is left to promote"));

    let served = machine.identities.load(SUBJECT).expect("still promoted");
    assert_eq!(fingerprint(&served), candidate);
    assert_eq!(late.state(), first.state());
    child_ran(test);
}

/// The screen shows the gateway identity this machine trusts now, which after
/// a rotation or an emergency replacement is no longer the profile's pin, and
/// shows none once it is revoked or unreadable. Reading the state writes
/// nothing.
#[test]
fn the_inventory_shows_the_gateway_identity_the_trust_state_holds() {
    const TEST: &str = "the_inventory_shows_the_gateway_identity_the_trust_state_holds";
    if !in_child(TEST) {
        return;
    }
    let mut machine = machine();
    let pin = |leaf: &aether::key_negotiation::PqCertificate| {
        Some(leaf.fingerprint().expect("fingerprint"))
    };
    let shown = |machine: &Machine| {
        let found = crate::certificate_inventory::inventory(Some(&machine.settings), machine.now);
        (
            found.gateway_pq.map(|facts| facts.fingerprint),
            found.gateway_ca_tls.map(|facts| facts.fingerprint),
            found.faults,
        )
    };
    let tls = aether::certificates::test_x509::client_material("gateway").leaf;
    let mut next_pq = machine.domain.gateway_leaf.clone();
    next_pq.serial = [7; 16];
    next_pq.ml_dsa_87_signature.clear();
    let next_pq = issue_pq_certificate(next_pq, &machine.domain.ca_pq_private).expect("next leaf");
    let gateway = &mut machine.state.gateway;
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.activation_at = Some(machine.now - 60);
    gateway.retire_active_at = Some(machine.now + 60);
    gateway.next_gateway_tls_certificate = Some(tls.clone());
    gateway.next_gateway_certificate = Some(next_pq.clone());
    machine.save_state();
    assert_eq!(shown(&machine).0, pin(&machine.domain.gateway_leaf));

    // The overlap has ended, and nothing has refreshed the file since.
    machine.now += 60;
    let path = trust_store_path(&domain_id(), &client_key()).expect("trust store path");
    let before = std::fs::read(&path).expect("trust file");
    let (pq, ca_tls, _) = shown(&machine);
    assert_eq!(pq, pin(&next_pq));
    assert_eq!(ca_tls, Some(tls.fingerprint().to_hex()));
    assert_eq!(std::fs::read(&path).expect("trust file"), before);

    machine.state.gateway.revoked = true;
    machine.save_state();
    let (pq, ca_tls, faults) = shown(&machine);
    assert_eq!((pq, ca_tls), (None, None));
    assert!(
        faults.iter().any(|fault| fault.contains("révoquée")),
        "{faults:?}"
    );

    // Unreadable: nothing says the profile's pins still hold, and a
    // connection refuses. Absent: a connection starts from those pins.
    std::fs::write(&path, b"{").expect("damage the trust file");
    let (pq, ca_tls, faults) = shown(&machine);
    assert_eq!((pq, ca_tls), (None, None));
    assert!(
        faults
            .iter()
            .any(|fault| fault.contains("magasin de confiance")),
        "{faults:?}"
    );
    std::fs::remove_file(&path).expect("remove the trust file");
    assert_eq!(shown(&machine).0, pin(&machine.domain.gateway_leaf));
    child_ran(TEST);
}
