//! The restart notice through the daemon's own path: a real start, the real
//! maintenance sweep, the view the console reads and the journal.
//!
//! The leaves a start records are process-wide: each scenario runs in a process
//! of its own.

use std::sync::{Arc, Mutex as StdMutex};

use super::super::*;
use super::fixtures::*;
use super::server_startup::gateway_state;
use crate::certificates::{CertificateService, StageReceiptSigner};
use aether::certificates::encoding::DerCertificate;
use helios_provisioning::certificates::CertificateRegistry;

const CHILD: &str = "HELIOS_TEST_RESTART_WIRING_CHILD";
const OUT_OF_DATE: &str = "the key-negotiation identity in service is out of date";

/// Runs `test` again in a child process; `true` in that child.
pub(super) fn in_child(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([test, "--exact", "--test-threads=1", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .expect("child test");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

#[derive(Clone, Default)]
struct Journal(Arc<StdMutex<Vec<u8>>>);

impl Journal {
    fn taken(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().expect("journal"))).expect("UTF-8")
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Daemon {
    registry: Arc<tokio::sync::Mutex<CertificateRegistry>>,
    service: CertificateService,
    _directory: tempfile::TempDir,
}

/// A daemon started now, in dry-run, before the activation of a transition
/// that replaces the TLS leaf and is published. With `records`, the leaves of
/// that slot are recorded first, as a start on it would: the dry-run cannot
/// open a sealed candidate.
async fn daemon(now: u64, records: Option<ServedIdentitySlot>) -> Daemon {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().expect("temporary directory");
    let tls = rcgen::generate_simple_self_signed(vec!["gateway.example".into()]).expect("TLS");
    let ca = rcgen::generate_simple_self_signed(vec!["ca.example".into()]).expect("CA");
    let fixture = pq_fixture();
    let engine = base64::engine::general_purpose::STANDARD;
    let key = directory.path().join("dev-key.json");
    let stored = StoredPrivateIdentity {
        tls_private_key: engine.encode(tls.signing_key.serialize_der()),
        pq_private_key: engine.encode(&fixture.gateway_private_key),
    };
    std::fs::write(&key, serde_json::to_vec(&stored).expect("identity")).expect("dev key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("mode");
    for (anchor, bytes) in [
        (CLIENT_CA_PATH, ca.cert.der().to_vec()),
        (CLIENT_PQ_CA_PATH, fixture.client_ca_public_key.to_vec()),
    ] {
        let name = std::path::Path::new(anchor).file_name().expect("file name");
        std::fs::write(directory.path().join(name), bytes).expect("client anchor");
    }
    // Alone in this process: see `in_child`.
    std::env::set_var("HELIOS_KEY_NEGO_DEV_KEY_DER", &key);
    std::env::set_var("HELIOS_TEST_LISTENER_ANCHORS", directory.path());

    let mut state = crate::certificates::tests::state();
    let mut gateway = gateway_state();
    gateway.trust_domain_id = state.trust_domain_id;
    gateway.active_gateway_tls_certificate =
        DerCertificate::new(tls.cert.der().to_vec()).expect("TLS leaf");
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.next_gateway_tls_certificate =
        Some(DerCertificate::new(vec![2; 64]).expect("next TLS leaf"));
    gateway.activation_at = Some(now + 1_000);
    gateway.retire_active_at = Some(now + 2_000);
    gateway.published = true;
    if let Some(slot) = records {
        let leaves = ServedLeaves::of_slot(&gateway, slot).expect("leaves");
        SERVED_LEAVES.set(leaves).expect("nothing recorded yet");
    }
    state.gateway = gateway;
    let registry = Arc::new(tokio::sync::Mutex::new(
        CertificateRegistry::bootstrap(directory.path().join("certificates.json"), state)
            .expect("registry"),
    ));

    let network = NetworkConfig {
        wg_private_key: SecretString::new(GATEWAY_KEY),
        key_negotiation_port: Some(0),
        ..NetworkConfig::default()
    };
    let (psk_tx, _psk_rx) = mpsc::channel(1);
    let (handshake_tx, _handshake_rx) = mpsc::channel(1);
    let handler = start(
        Arc::new(RwLock::new(network)),
        psk_tx,
        helios_api::AdmissionEpochs::default(),
        handshake_tx,
        Arc::new(RwLock::new(Vec::new())),
        Some(Arc::clone(&registry)),
        &BootDecision::Disabled,
        true,
        CeilingFeed::of(&helios_api::ConsoleFeeds::default()),
    )
    .await
    .expect("start")
    .expect("a listener");
    let service = CertificateService::new(
        Arc::clone(&registry),
        handler as Arc<dyn StageReceiptSigner>,
    );
    Daemon {
        registry,
        service,
        _directory: directory,
    }
}

impl Daemon {
    async fn published(&self, at: u64) -> Option<String> {
        let registry = self.registry.lock().await;
        crate::certificates::domain_view(registry.state(), at).gateway_restart_due
    }
}

#[tokio::test]
async fn the_sweep_and_the_view_say_that_a_promoted_leaf_needs_a_restart() {
    if !in_child(
        "key_negotiation::tests::wiring::\
         the_sweep_and_the_view_say_that_a_promoted_leaf_needs_a_restart",
    ) {
        return;
    }
    let journal = Journal::default();
    let writer = journal.clone();
    let _capture = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let now = unix_time_now().expect("clock");
    let daemon = daemon(now, None).await;

    daemon.service.maintain(now).await.expect("sweep");
    assert_eq!(daemon.published(now).await, None);
    assert!(!journal.taken().contains(OUT_OF_DATE));

    assert!(daemon
        .registry
        .lock()
        .await
        .promote_gateway_if_due(now + 2_000)
        .expect("promotion"));
    for at in [now + 2_060, now + 2_120] {
        daemon.service.maintain(at).await.expect("sweep");
        let reason = daemon.published(at).await.expect("a published reason");
        assert!(
            reason.contains("still negotiates under that leaf"),
            "{reason}"
        );
        let said = journal.taken();
        assert!(said.contains(OUT_OF_DATE), "{said}");
        assert!(said.contains("still negotiates under that leaf"), "{said}");
    }
}

/// From `not_after` the sweep promotes before it compares: a start would do the
/// same, so a daemon serving the successor is told nothing.
#[tokio::test]
async fn the_sweep_that_promotes_says_nothing_to_a_daemon_serving_the_successor() {
    if !in_child(
        "key_negotiation::tests::wiring::\
         the_sweep_that_promotes_says_nothing_to_a_daemon_serving_the_successor",
    ) {
        return;
    }
    let journal = Journal::default();
    let writer = journal.clone();
    let _capture = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let now = unix_time_now().expect("clock");
    let daemon = daemon(now, Some(ServedIdentitySlot::Candidate { epoch: 2 })).await;

    daemon
        .service
        .sweep(now + 2_000, |registry| {
            Ok(registry.promote_gateway_if_due(now + 2_000)?)
        })
        .await
        .expect("sweep");

    let said = journal.taken();
    assert!(!said.contains(OUT_OF_DATE), "{said}");
    assert_eq!(daemon.published(now + 2_000).await, None);
}

/// A promotion that fails is returned by the sweep, after the notice.
#[tokio::test]
async fn a_failed_promotion_is_returned_after_the_notice() {
    if !in_child("key_negotiation::tests::wiring::a_failed_promotion_is_returned_after_the_notice")
    {
        return;
    }
    let journal = Journal::default();
    let writer = journal.clone();
    let _capture = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let now = unix_time_now().expect("clock");
    let daemon = daemon(now, None).await;
    assert!(daemon
        .registry
        .lock()
        .await
        .promote_gateway_if_due(now + 2_000)
        .expect("promotion"));
    journal.taken();

    let swept = daemon
        .service
        .sweep(now + 2_060, |_| anyhow::bail!("the promotion failed"))
        .await;

    assert!(swept.is_err());
    let said = journal.taken();
    assert!(said.contains(OUT_OF_DATE), "{said}");
}

/// A step that cannot write stops neither the promotion of the gateway identity
/// nor the notice, and no failure is lost.
#[tokio::test]
async fn an_earlier_failed_step_stops_neither_the_promotion_nor_the_notice() {
    use aether::certificates::encoding::{Fingerprint, Id16};
    use aether::certificates::state::{ClientCertificatePendingStage, PendingStageState};
    use aether::certificates::window::TransitionWindow;

    if !in_child(
        "key_negotiation::tests::wiring::\
         an_earlier_failed_step_stops_neither_the_promotion_nor_the_notice",
    ) {
        return;
    }
    let journal = Journal::default();
    let writer = journal.clone();
    let _capture = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let now = unix_time_now().expect("clock");
    let daemon = daemon(now, None).await;
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("certificates.json");
    {
        let mut registry = daemon.registry.lock().await;
        assert!(registry
            .promote_gateway_if_due(now + 2_000)
            .expect("promotion"));
        // A lease to purge and a client anchor to promote, both to be written.
        let mut state = registry.state().clone();
        let mut peer = crate::certificates::tests::peer();
        let mut candidate = peer.state.active.clone();
        candidate.generation += 1;
        peer.state.pending = Some(ClientCertificatePendingStage {
            stage_id: Id16::new([4; 16]).expect("stage"),
            authorization_fingerprint: Fingerprint::of(b"authorization"),
            request_fingerprint: Fingerprint::of(b"request"),
            candidate,
            state: PendingStageState::PendingGrant,
            stage_expires_at: now,
            window: TransitionWindow {
                not_before: now,
                activation_at: now + 1,
                not_after: now + 2,
            },
        });
        state.peers.insert(CLIENT_KEY.into(), peer);
        state.client_tls_ca.next_client_tls_ca_certificate =
            Some(state.client_tls_ca.active_client_tls_ca_certificate.clone());
        state.client_tls_ca.retire_active_at = Some(now);
        *registry = CertificateRegistry::bootstrap(path.clone(), state).expect("registry");
    }
    // Nothing can be renamed over a directory, whoever runs the test.
    std::fs::remove_file(&path).expect("registry file");
    std::fs::create_dir(&path).expect("blocker");
    journal.taken();

    let mut promotion_tried = false;
    let swept = daemon
        .service
        .sweep(now + 2_060, |_| {
            promotion_tried = true;
            Ok(false)
        })
        .await;

    let error = format!("{:#}", swept.expect_err("the writes failed"));
    assert!(error.contains("purging"), "{error}");
    assert!(promotion_tried);
    let said = journal.taken();
    assert!(said.contains(OUT_OF_DATE), "{said}");
    assert!(said.contains("promoting"), "{said}");
}

/// The sweep of the daemon promotes the gateway identity itself: what it cannot
/// read there is its failure.
#[tokio::test]
async fn the_sweep_of_the_daemon_runs_the_gateway_promotion() {
    if !in_child(
        "key_negotiation::tests::wiring::the_sweep_of_the_daemon_runs_the_gateway_promotion",
    ) {
        return;
    }
    let now = unix_time_now().expect("clock");
    let daemon = daemon(now, None).await;
    let directory = tempfile::tempdir().expect("temporary directory");
    let transition = directory.path().join("transition.json");
    std::fs::write(&transition, b"not a transition").expect("damaged transition");
    std::env::set_var("HELIOS_GATEWAY_TRANSITION", &transition);

    assert!(daemon.service.maintain(now).await.is_err());
}
