//! The restart notice through the daemon's own path: a real start, the real
//! maintenance sweep, the view the console reads and the journal.
//!
//! The leaves a start records are process-wide: each scenario runs in a process
//! of its own.

use std::sync::{Arc, Mutex as StdMutex};

use super::super::*;
use super::fixtures::*;
use super::interop::emergency_replacement;
use super::server_startup::gateway_state;
use crate::certificates::{CertificateService, StageReceiptSigner};
use aether::certificates::encoding::DerCertificate;
use helios_provisioning::certificates::CertificateRegistry;

const CHILD: &str = "HELIOS_TEST_RESTART_WIRING_CHILD";
const OUT_OF_DATE: &str = "the key-negotiation identity in service is out of date";

/// Runs `test` again in a child process; `true` in that child.
pub(crate) fn in_child(test: &str) -> bool {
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
    ca_private: Zeroizing<Vec<u8>>,
    _directory: tempfile::TempDir,
}

/// The private identity and client anchors a dry-run start reads, in
/// `directory`. Returns the TLS leaf it serves.
fn dev_identity(directory: &std::path::Path) -> rcgen::CertifiedKey<rcgen::KeyPair> {
    use std::os::unix::fs::PermissionsExt as _;

    let tls = rcgen::generate_simple_self_signed(vec!["gateway.example".into()]).expect("TLS");
    let ca = rcgen::generate_simple_self_signed(vec!["ca.example".into()]).expect("CA");
    let fixture = pq_fixture();
    let engine = base64::engine::general_purpose::STANDARD;
    let key = directory.join("dev-key.json");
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
        std::fs::write(directory.join(name), bytes).expect("client anchor");
    }
    // Alone in this process: see `in_child`.
    std::env::set_var("HELIOS_KEY_NEGO_DEV_KEY_DER", &key);
    std::env::set_var("HELIOS_TEST_LISTENER_ANCHORS", directory);
    tls
}

/// For a daemon test outside this module: the dev identity of a dry-run start
/// in `directory`, and on its first call there the gateway state that serves it.
pub(crate) fn dev_gateway(
    directory: &std::path::Path,
) -> Option<aether::certificates::state::GatewayCertificateState> {
    if directory.join("dev-key.json").exists() {
        // Alone in this process: the caller is a child of its test.
        std::env::set_var(
            "HELIOS_KEY_NEGO_DEV_KEY_DER",
            directory.join("dev-key.json"),
        );
        std::env::set_var("HELIOS_TEST_LISTENER_ANCHORS", directory);
        return None;
    }
    let tls = dev_identity(directory);
    let mut gateway = gateway_state();
    gateway.active_gateway_tls_certificate =
        DerCertificate::new(tls.cert.der().to_vec()).expect("TLS leaf");
    Some(gateway)
}

/// A daemon started now, in dry-run, before the activation of a transition
/// that replaces the TLS leaf and is published. With `records`, the leaves of
/// that slot are recorded first, as a start on it would: the dry-run cannot
/// open a sealed candidate.
async fn daemon(now: u64, records: Option<ServedIdentitySlot>) -> Daemon {
    let directory = tempfile::tempdir().expect("temporary directory");
    let tls = dev_identity(directory.path());

    let mut state = crate::certificates::tests::state();
    let mut gateway = gateway_state();
    gateway.trust_domain_id = state.trust_domain_id;
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("CA key");
    gateway.current_ca_public_key =
        aether::certificates::encoding::MlDsa87PublicKey::new(ca_public).expect("CA public key");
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
        None,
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
        ca_private,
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

/// D-198, spec §10.2: the order and the delay after a revocation, from the
/// authority's signed document to the journal and the view. The replacement
/// arrives before the next sweep, which then finds nothing revoked.
#[tokio::test]
async fn a_revoked_identity_is_said_with_its_order_and_its_delay() {
    if !in_child(
        "key_negotiation::tests::wiring::a_revoked_identity_is_said_with_its_order_and_its_delay",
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
    let state = daemon.registry.lock().await.state().clone();
    let replacement =
        emergency_replacement(&state.gateway, &daemon.ca_private, now).expect("replacement");
    let mut revocation = crate::certificates::tests::gateway_revocation(
        &state,
        &daemon.ca_private,
        state.gateway.revocation_epoch + 1,
        state.gateway.active_pq_fingerprint().expect("PQ leaf"),
    );
    revocation.replacement_transition_fingerprint =
        Some(replacement.fingerprint().expect("fingerprint"));
    let revocation = revocation.sign(&daemon.ca_private).expect("signed");

    astra_channel::AstraChannelHandler::revoke(&daemon.service, Box::new(revocation))
        .await
        .expect("revoked");

    let said = journal.taken();
    assert!(said.contains("do not restart before"), "{said}");
    assert!(said.contains("within 24 hours"), "{said}");
    let reason = daemon.published(now).await.expect("a published reason");
    assert!(reason.starts_with("a restart would refuse"), "{reason}");

    daemon
        .registry
        .lock()
        .await
        .install_gateway_transition(&replacement, now)
        .expect("replacement installed");
    for (at, overdue) in [(now, false), (now + 25 * 3_600, true)] {
        let reason = daemon.published(at).await.expect("a published reason");
        assert!(
            reason.starts_with("this process is serving a revoked gateway leaf"),
            "{reason}"
        );
        assert!(reason.contains("First publish the replacement"), "{reason}");
        assert_eq!(reason.ends_with("OVERDUE"), overdue, "{reason}");
    }
    daemon.service.maintain(now).await.expect("sweep");
    assert!(journal.taken().contains("First publish the replacement"));
}

/// Only the successor is revoked, and this process already serves it: a restart
/// serves the active identity again, with nothing to publish first.
#[tokio::test]
async fn a_revoked_successor_already_served_asks_for_a_plain_restart() {
    if !in_child(
        "key_negotiation::tests::wiring::a_revoked_successor_already_served_asks_for_a_plain_restart",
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
    let state = daemon.registry.lock().await.state().clone();
    let successor = state
        .gateway
        .next_gateway_tls_certificate
        .as_ref()
        .expect("a successor")
        .fingerprint();
    let mut revocation = crate::certificates::tests::gateway_revocation(
        &state,
        &daemon.ca_private,
        state.gateway.revocation_epoch + 1,
        successor,
    );
    revocation.revoked_tls_not_after = revocation.revoked_pq_not_after.take();
    revocation.revoked_tls_fingerprint = revocation.revoked_pq_fingerprint.take();
    let revocation = revocation.sign(&daemon.ca_private).expect("signed");

    astra_channel::AstraChannelHandler::revoke(&daemon.service, Box::new(revocation))
        .await
        .expect("revoked");

    let said = journal.taken();
    assert!(said.contains("and this process serves it"), "{said}");
    let reason = daemon.published(now).await.expect("a published reason");
    assert!(reason.contains("the registry has retired"), "{reason}");
    assert!(!reason.contains("ublish the"), "{reason}");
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

/// Starts the daemon as `heliosd run --dev` does. A start that is still
/// serving when the delay ends succeeded.
async fn start_daemon(network: NetworkConfig) -> Result<(), String> {
    use crate::orchestrator::{guard_startup, DataPlane, FirewallMode};

    let plane = DataPlane::for_mode(true, FirewallMode::Enforced);
    let run = guard_startup(&plane, Default::default, async |kill_switch| {
        crate::daemon::run(
            network,
            None,
            true,
            FirewallMode::Enforced,
            kill_switch,
            |_| Ok(BootDecision::Disabled),
        )
        .await
    });
    match tokio::time::timeout(std::time::Duration::from_secs(3), run).await {
        Err(_) => Ok(()),
        Ok(Ok(())) => Err("the daemon stopped".into()),
        Ok(Err(error)) => Err(format!("{error:#}")),
    }
}

/// A transition staged, never published, and past its instants (spec §6.3): the
/// daemon starts and serves its identity, the transition stays to cancel, and
/// the late abort command cancels it.
async fn starts_on_its_identity(activation_in: i64, not_after_in: i64) {
    use aether::certificates::authority::RotationReason;
    use aether::certificates::encoding::{Fingerprint, MlDsa87Signature};
    use aether::certificates::gateway::{
        AbortReason, GatewayIdentityTransition, GatewayTransitionAbort,
    };
    use aether::certificates::window::TransitionWindow;
    use aether::certificates::{CERTIFICATE_FORMAT_VERSION, CERTIFICATE_PROTOCOL_VERSION};

    let directory = tempfile::tempdir().expect("temporary directory");
    let root = directory.path();
    let tls = dev_identity(root);
    let now = unix_time_now().expect("clock");
    let (ca_private, ca_public) =
        aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("CA key");
    let mut state = crate::certificates::tests::state();
    let mut gateway = gateway_state();
    gateway.trust_domain_id = state.trust_domain_id;
    gateway.current_ca_public_key = ca_public;
    gateway.active_gateway_tls_certificate =
        DerCertificate::new(tls.cert.der().to_vec()).expect("TLS leaf");
    let at = |offset: i64| now.checked_add_signed(offset).expect("instant");
    let next = rcgen::generate_simple_self_signed(vec!["gateway.example".into()]).expect("TLS");
    let transition = GatewayIdentityTransition {
        format_version: CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: gateway.trust_domain_id,
        ca_epoch: 1,
        gateway_identity_epoch: 2,
        gateway_wg_public_key: gateway.gateway_wg_public_key,
        server_name: gateway.server_name.clone(),
        active_gateway_tls_certificate_fingerprint: gateway.active_tls_fingerprint(),
        next_gateway_tls_certificate: Some(
            DerCertificate::new(next.cert.der().to_vec()).expect("next TLS leaf"),
        ),
        active_gateway_certificate_fingerprint: gateway.active_pq_fingerprint().expect("PQ"),
        next_gateway_certificate: None,
        window: TransitionWindow::new(at(-3_000), at(activation_in), at(not_after_in))
            .expect("window"),
        reason: RotationReason::Scheduled,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&ca_private)
    .expect("sign the transition");
    let abort = GatewayTransitionAbort {
        format_version: CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: gateway.trust_domain_id,
        ca_epoch: 1,
        gateway_wg_public_key: gateway.gateway_wg_public_key,
        server_name: gateway.server_name.clone(),
        gateway_identity_epoch: 2,
        gateway_transition_fingerprint: transition.fingerprint().expect("fingerprint"),
        aborted_at: now,
        reason: AbortReason::OperatorCancelled,
        campaign_fingerprint: Fingerprint::of(b"campaign"),
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&ca_private)
    .expect("sign the abort");
    gateway.gateway_decision_epoch = 2;
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.next_transition_fingerprint = Some(transition.fingerprint().expect("fingerprint"));
    gateway.next_gateway_tls_certificate = transition.next_gateway_tls_certificate.clone();
    gateway.activation_at = Some(transition.window.activation_at);
    gateway.retire_active_at = Some(transition.window.not_after);
    let former = DerCertificate::new(tls.cert.der().to_vec()).expect("TLS leaf");
    state.gateway = gateway;
    let registry_path = root.join("certificates.json");
    CertificateRegistry::bootstrap(registry_path.clone(), state).expect("registry");
    std::fs::write(
        root.join("staged.json"),
        serde_json::to_vec(&transition).expect("JSON"),
    )
    .expect("staged document");
    let abort_path = root.join("abort.json");
    std::fs::write(&abort_path, serde_json::to_vec(&abort).expect("JSON")).expect("abort");
    // Alone in this process: see `in_child`.
    for (name, file) in [
        ("HELIOS_CERTIFICATE_REGISTRY", "certificates.json"),
        ("HELIOS_GATEWAY_TRANSITION", "staged.json"),
        ("HELIOS_GATEWAY_REQUEST", "request.json"),
        ("HELIOS_KEY_NEGO_NEXT_CERT", "candidate.der"),
        ("HELIOS_KEY_NEGO_NEXT_KEY", "candidate.sealed"),
        ("HELIOS_NETWORK_CONFIG", "network.toml"),
    ] {
        std::env::set_var(name, root.join(file));
    }
    std::env::set_var("HELIOS_IDENTITY_DIR", root);
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|socket| socket.local_addr())
        .expect("a free port")
        .port();
    let network = NetworkConfig {
        wg_private_key: SecretString::new(GATEWAY_KEY),
        wg_address: "100.64.1.1/24".into(),
        wan_ifaces: vec!["wan-test".into()],
        key_negotiation_port: Some(port),
        ..NetworkConfig::default()
    };
    network.save_for_development().expect("network.toml");

    start_daemon(network).await.expect("starts");
    let gateway = || {
        let registry = CertificateRegistry::load(&registry_path)
            .expect("load")
            .expect("registry");
        registry.state().gateway.clone()
    };
    let kept = gateway();
    assert_eq!(kept.next_gateway_identity_epoch, Some(2));
    assert_eq!(kept.active_gateway_identity_epoch, 1);
    assert_eq!(kept.active_gateway_tls_certificate, former);
    let served = SERVED_LEAVES.get().expect("a listener");
    assert_eq!(
        *served,
        ServedLeaves::of_slot(&kept, ServedIdentitySlot::Active).expect("leaves")
    );

    crate::commands::trust::abort_gateway_transition(&abort_path).expect("late abort");

    let cancelled = gateway();
    assert!(cancelled.next_gateway_identity_epoch.is_none());
    assert_eq!(cancelled.active_gateway_tls_certificate, former);
}

#[tokio::test]
async fn a_start_past_the_activation_of_an_unpublished_transition_keeps_the_identity() {
    if in_child(
        "key_negotiation::tests::wiring::\
         a_start_past_the_activation_of_an_unpublished_transition_keeps_the_identity",
    ) {
        starts_on_its_identity(-600, 900).await;
    }
}

#[tokio::test]
async fn a_start_past_the_end_of_an_unpublished_transition_keeps_the_identity() {
    if in_child(
        "key_negotiation::tests::wiring::\
         a_start_past_the_end_of_an_unpublished_transition_keeps_the_identity",
    ) {
        starts_on_its_identity(-600, -60).await;
    }
}
