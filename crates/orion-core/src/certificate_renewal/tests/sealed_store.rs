//! The real sealed store, end to end: [`ProtectedIdentityStore`] writes and
//! opens the records (DPAPI on Windows, the process test sealing elsewhere with
//! the `headless` feature), and the trust state is the file the client reads.
//!
//! Every test runs in its own child process: the configuration and identity
//! directories are process-wide variables, and the test sealing is installed
//! once per process while other unit tests rely on it being absent.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aether::certificates::client::ClientCertificateGeneration;
use aether::certificates::encoding::{generate_ml_dsa_87_keypair, DerCertificate};
use aether::certificates::gateway::pq_certificate_fingerprint;
use aether::key_negotiation::{issue_pq_certificate, PqCertificate};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose};

use crate::certificate_renewal::{
    candidate_identity_of, prepare_identity_for_connection, rollback_to_previous, trust_store_path,
};
use crate::certificates::{TrustState, TrustStore};
use crate::identity_store::{
    ClientIdentityBundle, PreviousIdentityPhase, ProtectedIdentityStore, SEALED_SUFFIX,
};
use crate::key_negotiation::{GatewayTrust, IdentityProvider as _};
use crate::test_domain::{
    bundle, client_key, domain, domain_id, name, settings, store, Domain, SUBJECT,
};
use crate::{ClientProfile, KeyNegotiationSettings};

const CHILD: &str = "ORION_SEALED_STORE_CHILD";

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
    let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            &format!("certificate_renewal::tests::sealed_store::{test}"),
            "--nocapture",
        ])
        .env(CHILD, directory.path())
        .env("ORION_CONFIG", directory.path().join("profiles.toml"))
        .env("ORION_IDENTITY_DIR", directory.path().join("identities"))
        .status()
        .expect("spawn the isolated test");
    assert!(status.success(), "isolated test {test} failed: {status}");
    assert!(
        directory.path().join(test).exists(),
        "the filter did not run {test}"
    );
    false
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

/// A renewed identity of the same client: same WireGuard key, other TLS and PQ
/// leaves, sealed under the candidate's name.
fn renewed_bundle(domain: &Domain) -> (ClientIdentityBundle, DerCertificate, PqCertificate) {
    let (private, public) = generate_ml_dsa_87_keypair().expect("renewed client key");
    let mut leaf = domain.active_client_leaf.clone();
    leaf.serial = [3; 16];
    leaf.ml_dsa_87_public_key = STANDARD.encode(public.as_bytes());
    leaf.ml_dsa_87_signature.clear();
    let leaf = issue_pq_certificate(leaf, &domain.ca_pq_private).expect("renewed leaf");

    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.distinguished_name = name(SUBJECT);
    let tls = DerCertificate::new(
        params
            .signed_by(
                &KeyPair::generate().expect("leaf key"),
                &Issuer::from_ca_cert_der(domain.tls_ca.der(), &domain.tls_ca_key)
                    .expect("CA-TLS issuer"),
            )
            .expect("renewed TLS leaf")
            .der()
            .to_vec(),
    )
    .expect("der");

    let renewed = ClientIdentityBundle {
        identity: candidate_identity_of(SUBJECT),
        certificate_chain: vec![STANDARD.encode(tls.as_bytes())],
        private_key: STANDARD.encode([8u8; 64]).into(),
        pq_certificate: STANDARD.encode(serde_json::to_vec(&leaf).expect("leaf encoding")),
        pq_private_key: STANDARD.encode(private.as_slice()).into(),
    };
    (renewed, tls, leaf)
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

    /// Seals the candidate of a request; the trust state does not know it yet.
    fn seal_candidate(&self) -> (String, DerCertificate, PqCertificate) {
        let (renewed, tls, leaf) = renewed_bundle(&self.domain);
        self.identities.store(&renewed).expect("seal the candidate");
        (fingerprint(&renewed), tls, leaf)
    }

    /// Seals a candidate and commits it in the trust state with this window.
    /// Returns the fingerprint of the renewed identity.
    fn commit_next(&mut self, activation_at: u64, retire_at: u64) -> String {
        let (renewed, tls, leaf) = self.seal_candidate();
        assert_ne!(renewed, self.active_fingerprint);
        let certificates = &mut self.state.certificates;
        certificates.next = Some(ClientCertificateGeneration {
            generation: certificates.active.generation + 1,
            tls_certificate_fingerprint: tls.fingerprint(),
            pq_certificate_fingerprint: pq_certificate_fingerprint(&leaf).expect("fingerprint"),
            ..certificates.active.clone()
        });
        certificates.activation_at = Some(activation_at);
        certificates.retire_active_at = Some(retire_at);
        self.save_state();
        renewed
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
    machine.seal_candidate();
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
    machine.assert_presents(&renewed, "overlap ended").await;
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

/// The leaf the connection path hands to a negotiation, which is the one its
/// receipt records.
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

/// The gateway pairs a connection trusts come from the trust state that the
/// sealed identity designates (D-42, D-55), before and after a client rotation
/// and its rollback; an identity that cannot be opened refuses the reading
/// instead of falling back to the enrolment pins.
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
