use super::*;
use helios_api::{AdmissionEpochs, AppState};
use helios_firewall::FirewallCapabilities;
use std::sync::atomic::AtomicUsize;

mod ceiling;
mod freshness;
mod keyless;
mod lifecycle;
mod publication;
mod sealed_psk;

struct ObservedPeersBackend {
    peers: Option<Vec<PeerStatus>>,
}

#[async_trait::async_trait]
impl WireguardBackend for ObservedPeersBackend {
    async fn up(&self, _: &InterfaceConfig, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected up".into()))
    }
    async fn down(&self) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected down".into()))
    }
    async fn sync_peers(&self, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected sync".into()))
    }
    async fn configure_peer(&self, _: &PeerConfig) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected peer configuration".into()))
    }
    async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
        self.peers
            .clone()
            .ok_or_else(|| WgError::Unavailable("peer read failed".into()))
    }
    fn is_up(&self) -> bool {
        true
    }
    fn kind(&self) -> &'static str {
        "test"
    }
}

/// D-117: the kernel reports keys in base64, whichever form declared the peer.
#[tokio::test]
async fn a_peer_declared_in_hexadecimal_is_observed() {
    let mut observed = connected_peer("127.0.0.1:1234");
    observed.public_key = vec![0xab; 32];
    observed.last_handshake = Some(std::time::UNIX_EPOCH + Duration::from_secs(12345));
    let backend = ObservedPeersBackend {
        peers: Some(vec![observed.clone()]),
    };
    let declared: aether::WgPeer = serde_json::from_value(serde_json::json!({
        "name": "alice",
        "public_key": "ab".repeat(32),
        "address": "100.64.1.2/32",
    }))
    .expect("peer");
    let (reply, response) = tokio::sync::oneshot::channel();

    observe_peer_handshake(
        ObserveHandshakeRequest {
            public_key: declared.public_key,
            reply,
        },
        &backend,
    )
    .await;

    let seen = response.await.expect("observation reply").expect("read");
    assert_eq!(seen.last_handshake, observed.last_handshake);
}

#[tokio::test]
async fn handshake_observation_distinguishes_peer_absence_from_backend_failure() {
    async fn observe(
        backend: &ObservedPeersBackend,
        key: &str,
    ) -> Result<aether::PeerObservation, String> {
        let (reply, response) = tokio::sync::oneshot::channel();
        observe_peer_handshake(
            ObserveHandshakeRequest {
                public_key: key.into(),
                reply,
            },
            backend,
        )
        .await;
        response.await.expect("observation reply")
    }
    async fn handshake(
        backend: &ObservedPeersBackend,
        key: &str,
    ) -> Result<Option<std::time::SystemTime>, String> {
        observe(backend, key).await.map(|seen| seen.last_handshake)
    }
    let mut observed = connected_peer("127.0.0.1:1234");
    let handshake_at = std::time::UNIX_EPOCH + Duration::from_secs(12345);
    observed.last_handshake = Some(handshake_at);
    observed.rx_bytes = 7;
    observed.tx_bytes = 5;
    let backend = ObservedPeersBackend {
        peers: Some(vec![observed.clone()]),
    };
    assert_eq!(
        handshake(&backend, PEER_KEY).await.expect("read"),
        Some(handshake_at)
    );
    assert_eq!(
        observe(&backend, PEER_KEY)
            .await
            .expect("read")
            .transfer_bytes,
        Some(observed.rx_bytes + observed.tx_bytes),
        "the counters the commit takes as its byte baseline"
    );
    assert_eq!(handshake(&backend, PRIVATE_KEY).await.expect("read"), None);
    observed.last_handshake = None;
    let without_handshake = ObservedPeersBackend {
        peers: Some(vec![observed]),
    };
    assert_eq!(
        handshake(&without_handshake, PEER_KEY).await.expect("read"),
        None
    );
    let failed = ObservedPeersBackend { peers: None };
    assert!(observe(&failed, PEER_KEY)
        .await
        .expect_err("read failure must not be a handshake")
        .contains("peer read failed"));
}

const PRIVATE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const PEER_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

struct UnsupportedMssFirewall {
    applied: AtomicBool,
}

struct TransitionFirewall {
    states: std::sync::Mutex<Vec<TunnelState>>,
    refuse_state: Option<TunnelState>,
}

#[async_trait::async_trait]
impl FirewallBackend for TransitionFirewall {
    fn capabilities(&self) -> FirewallCapabilities {
        FirewallCapabilities::default()
    }

    async fn apply(&self, _policy: &FirewallPolicy, state: TunnelState) -> aether::Result<()> {
        self.states
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(state);
        if self.refuse_state == Some(state) {
            Err(aether::HeliosError::Firewall("test refusal".into()))
        } else {
            Ok(())
        }
    }

    async fn teardown(&self) -> aether::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn transition_updates_state_broadcasts_and_applies_the_matching_policy_state() {
    let state = Arc::new(RwLock::new(TunnelState::Down));
    let (event_tx, mut events) = broadcast::channel(4);
    let firewall = TransitionFirewall {
        states: std::sync::Mutex::new(Vec::new()),
        refuse_state: None,
    };
    let policy = configured_network().firewall_policy();

    transition(&state, &event_tx, TunnelState::Up, &firewall, &policy)
        .await
        .expect("firewall accepts the transition");

    assert_eq!(*state.read().await, TunnelState::Up);
    assert!(matches!(
        events.try_recv(),
        Ok(HeliosEvent::StateChanged {
            state: TunnelState::Up
        })
    ));
    assert_eq!(
        *firewall
            .states
            .lock()
            .unwrap_or_else(|error| error.into_inner()),
        [TunnelState::Up]
    );
}

#[tokio::test]
async fn transition_propagates_firewall_refusal() {
    let state = Arc::new(RwLock::new(TunnelState::Down));
    let (event_tx, _events) = broadcast::channel(4);
    let firewall = TransitionFirewall {
        states: std::sync::Mutex::new(Vec::new()),
        refuse_state: Some(TunnelState::Up),
    };
    let policy = configured_network().firewall_policy();

    let error = transition(&state, &event_tx, TunnelState::Up, &firewall, &policy)
        .await
        .expect_err("firewall refusal must propagate");

    assert!(format!("{error:#}").contains("applying the firewall"));
    assert_eq!(
        *firewall
            .states
            .lock()
            .unwrap_or_else(|error| error.into_inner()),
        [TunnelState::Up]
    );
}

#[test]
fn emitted_logs_preserve_level_and_message_in_the_event_stream() {
    let (tx, mut events) = broadcast::channel(4);

    for (level, message) in [
        ("error", "failed"),
        ("warn", "degraded"),
        ("info", "ready"),
        ("other", "default level"),
    ] {
        emit_log(&tx, level, message);
        assert!(matches!(
            events.try_recv(),
            Ok(HeliosEvent::Log {
                level: event_level,
                message: event_message
            }) if event_level == level && event_message == message
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn api_readiness_stays_pending_until_the_listener_signals_ready() {
    let ready = AtomicBool::new(false);
    let waiting = wait_api_ready(&ready);
    tokio::pin!(waiting);

    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(waiting.as_mut(), &mut context).is_pending());
    tokio::time::advance(Duration::from_millis(249)).await;
    assert!(std::future::Future::poll(waiting.as_mut(), &mut context).is_pending());
    ready.store(true, Ordering::Release);
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .expect("readiness wait must notice the signal")
        .expect("API becomes ready on the next check");
}

#[tokio::test(start_paused = true)]
async fn api_readiness_reports_a_listener_that_never_binds() {
    let started = tokio::time::Instant::now();
    let ready = AtomicBool::new(false);
    let error = tokio::time::timeout(Duration::from_secs(11), wait_api_ready(&ready))
        .await
        .expect("API readiness wait must have its own deadline")
        .expect_err("unavailable listener must prevent readiness");

    assert!(error
        .to_string()
        .contains("API did not reach its ready state"));
    assert_eq!(started.elapsed(), Duration::from_secs(10));
}

/// A teardown observes what the firewall and public state had reached before
/// WireGuard removal. There is no real backend in this test.
struct TeardownProbe<'a> {
    firewall: &'a TransitionFirewall,
    shared_state: &'a Arc<RwLock<TunnelState>>,
    called: AtomicBool,
    refuse: bool,
}

#[async_trait::async_trait]
impl WireguardBackend for TeardownProbe<'_> {
    async fn up(&self, _: &InterfaceConfig, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
        panic!("shutdown must not bring up WireGuard");
    }

    async fn down(&self) -> helios_wireguard::Result<()> {
        assert!(!self.called.swap(true, Ordering::SeqCst));
        assert_eq!(*self.shared_state.read().await, TunnelState::Down);
        assert_eq!(
            *self.firewall.states.lock().expect("firewall calls"),
            [TunnelState::Down],
            "shutdown must attempt the down firewall posture before removing WireGuard"
        );
        if self.refuse {
            return Err(WgError::Unavailable("teardown refused".into()));
        }
        Ok(())
    }

    async fn sync_peers(&self, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
        panic!("shutdown must not sync peers");
    }

    async fn configure_peer(&self, _: &PeerConfig) -> helios_wireguard::Result<()> {
        panic!("shutdown must not configure peers");
    }

    async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
        panic!("shutdown must not read peers");
    }

    fn is_up(&self) -> bool {
        !self.called.load(Ordering::Acquire)
    }

    fn kind(&self) -> &'static str {
        "teardown-test"
    }
}

#[tokio::test]
async fn shutdown_applies_the_down_posture_before_removing_wireguard_even_on_errors() {
    for (mode, refuse_firewall, refuse_wireguard) in [
        (FirewallMode::Enforced, false, false),
        (FirewallMode::Enforced, true, false),
        (FirewallMode::DisabledForMaintenance, true, true),
    ] {
        let state = Arc::new(RwLock::new(TunnelState::Up));
        let (event_tx, mut events) = broadcast::channel(4);
        let firewall = TransitionFirewall {
            states: std::sync::Mutex::new(Vec::new()),
            refuse_state: refuse_firewall.then_some(TunnelState::Down),
        };
        let wg = TeardownProbe {
            firewall: &firewall,
            shared_state: &state,
            called: AtomicBool::new(false),
            refuse: refuse_wireguard,
        };

        stop_data_plane(
            &state,
            &event_tx,
            &firewall,
            &configured_network().firewall_policy(),
            mode,
            &wg,
        )
        .await;

        assert!(wg.called.load(Ordering::Acquire));
        assert_eq!(*state.read().await, TunnelState::Down);
        assert!(matches!(
            events.try_recv(),
            Ok(HeliosEvent::StateChanged {
                state: TunnelState::Down
            })
        ));
    }
}

fn run_readiness_test_child(test_name: &str, path: &std::path::Path) {
    let config = tempfile::tempdir().expect("isolated configuration directory");
    let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", test_name, "--nocapture"])
        .env("HELIOS_TEST_READY_CHILD", "1")
        .env("HELIOS_READY_PATH", path)
        .env("HELIOS_NETWORK_CONFIG", config.path().join("network.toml"))
        .status()
        .expect("isolated readiness test starts");
    assert!(status.success(), "isolated readiness test must succeed");
}

#[test]
fn readiness_marker_reports_real_dry_run_and_maintenance_modes() {
    const CHILD: &str = "HELIOS_TEST_READY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary readiness directory");
        run_readiness_test_child(
            "orchestrator::tests::readiness_marker_reports_real_dry_run_and_maintenance_modes",
            &directory.path().join("nested/ready"),
        );
        return;
    }

    let path = std::path::PathBuf::from(
        std::env::var_os("HELIOS_READY_PATH").expect("child readiness path"),
    );

    publish_readiness(true, FirewallMode::Enforced).expect("publish dry-run readiness");
    let dry_run = std::fs::read_to_string(&path).expect("dry-run marker");
    assert!(dry_run.contains("mode_reel=false\n"));
    assert!(dry_run.contains("firewall_enforced=false\n"));

    publish_readiness(false, FirewallMode::Enforced).expect("publish real readiness");
    let enforced = std::fs::read_to_string(&path).expect("enforced marker");
    assert!(enforced.contains("mode_reel=true\n"));
    assert!(enforced.contains("firewall_enforced=true\n"));

    publish_readiness(false, FirewallMode::DisabledForMaintenance)
        .expect("publish maintenance readiness");
    let maintenance = std::fs::read_to_string(&path).expect("maintenance marker");
    assert!(maintenance.contains("mode_reel=true\n"));
    assert!(maintenance.contains("firewall_enforced=false\n"));
    assert!(!path.with_extension("tmp").exists());
}

#[test]
fn readiness_marker_refuses_parent_creation_errors_without_a_partial_marker() {
    const CHILD: &str = "HELIOS_TEST_READY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary readiness directory");
        let parent = directory.path().join("not-a-directory");
        std::fs::write(&parent, b"blocker").expect("create parent blocker");
        run_readiness_test_child(
            "orchestrator::tests::readiness_marker_refuses_parent_creation_errors_without_a_partial_marker",
            &parent.join("ready"),
        );
        return;
    }

    let path = std::path::PathBuf::from(
        std::env::var_os("HELIOS_READY_PATH").expect("child readiness path"),
    );
    let parent = path.parent().expect("parent blocker path");

    let result = publish_readiness(false, FirewallMode::Enforced);

    assert!(result.is_err());
    assert!(!path.exists());
    assert_eq!(std::fs::read(parent).expect("blocker remains"), b"blocker");
}

#[tokio::test(start_paused = true)]
async fn api_readiness_wait_returns_when_ready_and_fails_after_its_deadline() {
    let ready = AtomicBool::new(true);
    wait_api_ready(&ready)
        .await
        .expect("a ready API releases the daemon immediately");

    let unavailable = AtomicBool::new(false);
    let error = wait_api_ready(&unavailable)
        .await
        .expect_err("the daemon must not report ready when its API never starts");
    assert!(error.to_string().contains("did not reach its ready state"));
}

#[tokio::test]
async fn update_status_prints_the_persisted_release_and_activation_state() {
    const CHILD: &str = "HELIOS_TEST_UPDATE_STATUS_CHILD";
    if std::env::var_os(CHILD).is_some() {
        check_update(false)
            .await
            .expect("read the isolated update status");
        return;
    }

    let directory = tempfile::tempdir().expect("temporary update staging directory");
    let staging = directory.path();
    std::fs::create_dir_all(staging.join("14")).expect("create staged release");
    std::fs::write(
        staging.join("state.json"),
        serde_json::to_vec(&helios_update::UpdateState {
            highest_confirmed_sequence: 13,
            active_version: Some("3.4.2".into()),
        })
        .expect("encode update state"),
    )
    .expect("write update state");
    std::fs::write(
        staging.join("14/finalized.json"),
        serde_json::to_vec(&helios_update::FinalizedRelease {
            release_sequence: 14,
            version: "3.4.3".into(),
            sha256: "a".repeat(64),
        })
        .expect("encode staged release"),
    )
    .expect("write staged release");
    std::fs::write(
        staging.join("activate.json"),
        serde_json::to_vec(&helios_update::ActivationRequest {
            release_sequence: 14,
            requested_at_unix: 1_000,
            delay_seconds: 2,
        })
        .expect("encode activation request"),
    )
    .expect("write activation request");

    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "orchestrator::tests::update_status_prints_the_persisted_release_and_activation_state",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("HELIOS_UPDATE_STAGING", staging)
        .env("HELIOS_UPDATE_CHANNEL", "test-channel")
        .output()
        .expect("isolated update status test starts");

    assert!(
        output.status.success(),
        "isolated update status command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("channel          : test-channel"),
        "{stdout}"
    );
    assert!(stdout.contains("active sequence  : 13"), "{stdout}");
    assert!(stdout.contains("confirmed version: 3.4.2"), "{stdout}");
    assert!(stdout.contains("staged releases  : 1"), "{stdout}");
    assert!(
        stdout.contains("activation       : sequence 14 pending"),
        "{stdout}"
    );
}

#[async_trait::async_trait]
impl FirewallBackend for UnsupportedMssFirewall {
    fn capabilities(&self) -> FirewallCapabilities {
        FirewallCapabilities::default()
    }

    async fn apply(&self, _policy: &FirewallPolicy, _state: TunnelState) -> aether::Result<()> {
        self.applied.store(true, Ordering::Relaxed);
        Ok(())
    }

    async fn teardown(&self) -> aether::Result<()> {
        Ok(())
    }
}

fn configured_network() -> NetworkConfig {
    NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        wg_iface: "helios0".into(),
        wg_private_key: PRIVATE_KEY.into(),
        wg_address: "100.64.0.1/10".into(),
        wg_listen_port: WG_LISTEN_PORT,
        peers: vec![aether::WgPeer {
            name: "poste-test".into(),
            public_key: PEER_KEY.into(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: false,
            preshared_key: Some("psk-test".into()),
            key_negotiation_certificate_sha256: None,
            key_negotiation_pq_certificate_sha256: None,
            minimum_key_negotiation_mode: None,
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }],
        ..NetworkConfig::default()
    }
}

/// What this thread writes to the journal while the guard is held.
#[derive(Clone, Default)]
struct Journal(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Journal {
    fn count(&self, text: &str) -> usize {
        String::from_utf8_lossy(&self.0.lock().expect("journal"))
            .matches(text)
            .count()
    }
}

fn captured_journal() -> (Journal, tracing::subscriber::DefaultGuard) {
    let journal = Journal::default();
    let writer = journal.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (journal, tracing::subscriber::set_default(subscriber))
}

/// Exercise the file watcher in a child process: its configuration path is a
/// process-wide environment variable and must not affect concurrent tests.
#[tokio::test(start_paused = true)]
async fn network_watcher_keeps_runtime_secrets_and_refuses_invalid_changes() {
    const CHILD: &str = "HELIOS_TEST_NETWORK_WATCHER_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::network_watcher_keeps_runtime_secrets_and_refuses_invalid_changes",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("HELIOS_NETWORK_CONFIG", directory.path().join("network.toml"))
            .status()
            .expect("isolated watcher test starts");
        assert!(status.success(), "isolated watcher test must succeed");
        return;
    }

    let (journal, _capture) = captured_journal();
    let running = configured_network();
    running.save_redacted().expect("initial public config");
    let path = NetworkConfig::path();
    let initial_file = std::fs::read_to_string(&path).expect("public config");
    assert!(!initial_file.contains(PRIVATE_KEY));
    assert!(!initial_file.contains("psk-test"));
    let shared = Arc::new(RwLock::new(running));
    let (sender, mut received) = mpsc::channel(4);
    let epochs = AdmissionEpochs::default();
    // A removal published before the file changes: the reload must say so.
    epochs.advance(&[PEER_KEY.to_string()]);
    spawn_network_config_watcher(Arc::clone(&shared), epochs.clone(), sender, config_stamp());
    tokio::task::yield_now().await;

    std::fs::write(&path, "invalid = [").expect("invalid config");
    time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(
        received.try_recv().is_err(),
        "invalid TOML must not be applied"
    );
    assert_eq!(
        journal.count("network.toml changed but is unusable"),
        1,
        "SRS-TUN-019: the refusal is written once, with its cause"
    );

    let mut incompatible = shared.read().await.duplicate();
    incompatible.wg_address_v6 = Some("fd3c:91a2:7e04::1/64".parse().expect("prefix"));
    incompatible
        .save_redacted()
        .expect("config with changed prefix");
    let loaded = NetworkConfig::load().expect("changed prefix is valid on disk");
    assert!(loaded.check_hot_reload(&*shared.read().await).is_err());
    time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(
        received.try_recv().is_err(),
        "a new tunnel prefix requires restart"
    );
    assert_eq!(
        journal.count("wg_address_v6 changes from"),
        1,
        "SRS-TUN-019: the refusal names the field"
    );

    let mut updated = shared.read().await.duplicate();
    updated.peers[0].name = "renamed workstation".into();
    updated.save_redacted().expect("changed public config");
    time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let command = received.try_recv().expect("reload command");
    let OrchestratorCmd::LoadNetworkConfig(config, basis) = command else {
        panic!("expected a network reload");
    };
    assert_eq!(config.peers[0].name, "renamed workstation");
    assert_eq!(
        basis.admission_epochs,
        epochs.snapshot(),
        "the reload must carry the epochs of the configuration it read"
    );
    assert_eq!(config.wg_private_key.expose(), PRIVATE_KEY);
    assert_eq!(
        config.peers[0]
            .preshared_key
            .as_ref()
            .expect("runtime PSK")
            .expose(),
        "psk-test"
    );
    assert!(
        basis.supplied_psks.is_empty(),
        "the file supplies no PSK: the adopted one is not the operator's"
    );
    *shared.write().await = *config;
    time::advance(Duration::from_secs(4)).await;
    tokio::task::yield_now().await;
    assert!(
        received.try_recv().is_err(),
        "unchanged config must not reload twice"
    );

    // A static PSK written in the file by the operator is told apart from
    // the adopted ones, and travels with the write count it was read under.
    epochs.record_psk_write(PEER_KEY);
    std::fs::write(
        &path,
        std::fs::read_to_string(&path)
            .expect("public config")
            .replace(
                &format!("public_key = \"{PEER_KEY}\""),
                &format!("public_key = \"{PEER_KEY}\"\npreshared_key = \"KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCg=\""),
            ),
    )
    .expect("edited config");
    time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let OrchestratorCmd::LoadNetworkConfig(_, basis) = received.try_recv().expect("reload command")
    else {
        panic!("expected a network reload");
    };
    assert_eq!(
        basis.supplied_psks,
        std::collections::HashSet::from([PEER_KEY.to_string()])
    );
    assert_eq!(basis.psk_writes.get(PEER_KEY), Some(&1));
}

/// The poller must **not** write the state itself: it holds neither the
/// firewall backend nor the policy, and a direct write would leave the
/// ruleset frozen on the previous state. Since forward only exists in
/// states where traffic is allowed, it would never be applied — an "up"
/// tunnel that routes nothing, with nothing in the logs to explain it.
#[tokio::test]
async fn handshake_promotion_goes_through_the_main_loop() {
    let network = Arc::new(RwLock::new(configured_network()));
    let wireguard = Arc::new(helios_wireguard::DryRunBackend::with_handshakes());
    let (iface, peers) =
        wg_config(&*network.read().await, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    wireguard
        .up(&iface, &peers)
        .await
        .expect("dry-run bring-up");

    let state = Arc::new(RwLock::new(TunnelState::Connecting));
    let (event_tx, _rx) = broadcast::channel(16);
    let (internal_tx, mut internal_rx) = mpsc::channel(8);

    spawn_handshake_poller(
        wireguard,
        Arc::clone(&state),
        Arc::clone(&network),
        Arc::new(RwLock::new(Vec::new())),
        helios_api::PeerFreshness::default(),
        event_tx,
        internal_tx,
        false,
    );

    let received = time::timeout(Duration::from_secs(5), internal_rx.recv())
        .await
        .expect("the poller must signal the promotion");
    assert!(
        matches!(
            received,
            Some(OrchestratorCmd::TunnelStateInferred(TunnelState::Up))
        ),
        "unexpected command: {received:?}"
    );
    assert_eq!(
        *state.read().await,
        TunnelState::Connecting,
        "the poller wrote the state without going through firewall reapplication"
    );
}

/// A peer that speaks while the wall clock reads an hour ahead of its stamps:
/// the second reading carries a later handshake, still an hour old.
struct SteppedClockBackend {
    reads: AtomicUsize,
    origin: std::time::SystemTime,
}

#[async_trait::async_trait]
impl WireguardBackend for SteppedClockBackend {
    async fn up(&self, _: &InterfaceConfig, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected up".into()))
    }
    async fn down(&self) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected down".into()))
    }
    async fn sync_peers(&self, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected sync".into()))
    }
    async fn configure_peer(&self, _: &PeerConfig) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected peer configuration".into()))
    }
    async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
        let age = match self.reads.fetch_add(1, Ordering::SeqCst) {
            0 => Duration::from_secs(3660),
            _ => Duration::from_secs(3600),
        };
        let mut peer = connected_peer("192.0.2.1:51820");
        peer.last_handshake = Some(self.origin - age);
        Ok(vec![peer])
    }
    fn is_up(&self) -> bool {
        true
    }
    fn kind(&self) -> &'static str {
        "test"
    }
}

/// D-83: the poller keeps what it saw from one round to the next, which is
/// what lets a change of value outweigh the wall clock.
#[tokio::test(start_paused = true)]
async fn the_poller_remembers_a_peer_from_one_round_to_the_next() {
    let (internal_tx, mut internal_rx) = mpsc::channel(8);
    let published = Arc::new(RwLock::new(Vec::new()));
    let verdicts = helios_api::PeerFreshness::default();
    spawn_handshake_poller(
        Arc::new(SteppedClockBackend {
            reads: AtomicUsize::new(0),
            origin: std::time::SystemTime::now(),
        }),
        Arc::new(RwLock::new(TunnelState::Connecting)),
        Arc::new(RwLock::new(configured_network())),
        Arc::clone(&published),
        Arc::clone(&verdicts),
        broadcast::channel(16).0,
        internal_tx,
        false,
    );

    let received = time::timeout(Duration::from_secs(60), internal_rx.recv())
        .await
        .expect("a later handshake is fresh however far the wall clock was stepped");
    assert!(matches!(
        received,
        Some(OrchestratorCmd::TunnelStateInferred(TunnelState::Up))
    ));
    // D-89: what made the state `Up` is published with the snapshot, although
    // that handshake reads an hour old on the wall clock.
    let published = published.read().await;
    let peer = published.first().expect("the snapshot is published");
    assert_eq!(verdicts.read().await.get(&peer.public_key), Some(&true));
}

/// A data plane whose first reading succeeds and every later one fails, and
/// whose interface a test can take down.
struct OneReadingBackend {
    reads: AtomicUsize,
    up: AtomicBool,
}

#[async_trait::async_trait]
impl WireguardBackend for OneReadingBackend {
    async fn up(&self, _: &InterfaceConfig, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected up".into()))
    }
    async fn down(&self) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected down".into()))
    }
    async fn sync_peers(&self, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected sync".into()))
    }
    async fn configure_peer(&self, _: &PeerConfig) -> helios_wireguard::Result<()> {
        Err(WgError::Unavailable("unexpected peer configuration".into()))
    }
    async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
        if self.reads.fetch_add(1, Ordering::SeqCst) > 0 {
            return Err(WgError::Unavailable("unreadable".into()));
        }
        let mut peer = connected_peer("192.0.2.1:51820");
        peer.last_handshake = Some(std::time::SystemTime::now());
        Ok(vec![peer])
    }
    fn is_up(&self) -> bool {
        self.up.load(Ordering::SeqCst)
    }
    fn kind(&self) -> &'static str {
        "test"
    }
}

/// Runs the poller over one successful reading, applies `then`, and returns
/// the number of peers and of verdicts published a round later.
async fn published_after_one_reading(then: impl FnOnce(&OneReadingBackend)) -> (usize, usize) {
    let backend = Arc::new(OneReadingBackend {
        reads: AtomicUsize::new(0),
        up: AtomicBool::new(true),
    });
    let published = Arc::new(RwLock::new(Vec::new()));
    let verdicts = helios_api::PeerFreshness::default();
    let (internal_tx, mut internal_rx) = mpsc::channel(8);
    spawn_handshake_poller(
        Arc::clone(&backend) as Arc<dyn WireguardBackend>,
        Arc::new(RwLock::new(TunnelState::Connecting)),
        Arc::new(RwLock::new(configured_network())),
        Arc::clone(&published),
        Arc::clone(&verdicts),
        broadcast::channel(16).0,
        internal_tx,
        false,
    );
    // The promotion is sent once the first reading is published.
    time::timeout(Duration::from_secs(5), internal_rx.recv())
        .await
        .expect("the first reading promotes the tunnel");
    assert_eq!(published.read().await.len(), 1);
    assert_eq!(verdicts.read().await.len(), 1);

    then(&backend);
    time::sleep(Duration::from_secs(15)).await;

    let counts = (published.read().await.len(), verdicts.read().await.len());
    counts
}

/// D-89: a verdict that can no longer be renewed is withdrawn, so that the
/// clients judge the age again. The snapshot stays for its other readers.
#[tokio::test(start_paused = true)]
async fn a_failed_reading_withdraws_the_verdicts() {
    assert_eq!(published_after_one_reading(|_| {}).await, (1, 0));
}

#[tokio::test(start_paused = true)]
async fn an_interface_down_empties_the_snapshot_and_the_verdicts() {
    let counts =
        published_after_one_reading(|backend| backend.up.store(false, Ordering::SeqCst)).await;
    assert_eq!(counts, (0, 0));
}

/// D-83: a peer that left the data plane comes back as a first sighting.
#[tokio::test]
async fn a_readmitted_peer_is_seen_for_the_first_time_again() {
    let network = Arc::new(RwLock::new(configured_network()));
    let (event_tx, mut events) = broadcast::channel(16);
    let mut memory = PeerMemory::default();
    let mut peer = connected_peer("192.0.2.1:51820");
    let now = std::time::SystemTime::now();

    peer.last_handshake = Some(now);
    assert!(
        log_peer_transitions(
            &[peer.clone()],
            Clocks::read().boot,
            &network,
            &mut memory,
            &event_tx
        )
        .await
    );
    assert!(events.try_recv().is_ok(), "connected");

    log_peer_transitions(&[], Clocks::read().boot, &network, &mut memory, &event_tx).await;
    assert!(
        log_peer_transitions(
            &[peer.clone()],
            Clocks::read().boot,
            &network,
            &mut memory,
            &event_tx
        )
        .await
    );
    let message = match events.try_recv() {
        Ok(HeliosEvent::Log { message, .. }) => message,
        other => panic!("expected a connection log, got {other:?}"),
    };
    assert!(message.contains("connected from"), "message: {message}");

    // Seen with an old handshake, removed, then back with a later one that is
    // still past the threshold: only a first sighting is judged on that age.
    log_peer_transitions(&[], Clocks::read().boot, &network, &mut memory, &event_tx).await;
    peer.last_handshake = Some(now - Duration::from_secs(300));
    assert!(
        !log_peer_transitions(
            &[peer.clone()],
            Clocks::read().boot,
            &network,
            &mut memory,
            &event_tx
        )
        .await
    );
    log_peer_transitions(&[], Clocks::read().boot, &network, &mut memory, &event_tx).await;
    peer.last_handshake = Some(now - Duration::from_secs(200));
    assert!(
        !log_peer_transitions(
            &[peer],
            Clocks::read().boot,
            &network,
            &mut memory,
            &event_tx
        )
        .await
    );
}

fn connected_peer(endpoint: &str) -> helios_wireguard::PeerStatus {
    helios_wireguard::PeerStatus {
        public_key: base64::Engine::decode(&base64::engine::general_purpose::STANDARD, PEER_KEY)
            .unwrap(),
        allowed_ips: vec!["100.64.1.2/32".into()],
        last_handshake: Some(std::time::SystemTime::now()),
        endpoint: Some(endpoint.into()),
        rx_bytes: 0,
        tx_bytes: 0,
    }
}

/// The trace that lets us assert that it really is `heliosd` holding the
/// tunnel, and distinguish a classic session from a protected one.
#[tokio::test]
async fn a_peer_connection_is_logged_only_once() {
    let network = Arc::new(RwLock::new(configured_network()));
    let (event_tx, mut events) = broadcast::channel(16);
    let mut seen = PeerMemory::default();
    let peers = vec![helios_wireguard::PeerStatus {
        public_key: base64::Engine::decode(&base64::engine::general_purpose::STANDARD, PEER_KEY)
            .unwrap(),
        allowed_ips: vec!["100.64.1.2/32".into()],
        last_handshake: Some(std::time::SystemTime::now()),
        endpoint: Some("203.0.113.7:51820".into()),
        rx_bytes: 0,
        tx_bytes: 0,
    }];

    log_peer_transitions(&peers, Clocks::read().boot, &network, &mut seen, &event_tx).await;
    let message = match events.try_recv() {
        Ok(HeliosEvent::Log { message, .. }) => message,
        other => panic!("unexpected event: {other:?}"),
    };
    assert!(message.contains("poste-test"), "message: {message}");
    assert!(message.contains("203.0.113.7:51820"), "message: {message}");
    assert!(
        message.contains("post-quantum"),
        "the peer carries a PSK, the protection must be reported: {message}"
    );

    // Second round, same state: nothing new to report. Without this
    // deduplication, the log would repeat the line every ten seconds.
    log_peer_transitions(&peers, Clocks::read().boot, &network, &mut seen, &event_tx).await;
    assert!(events.try_recv().is_err(), "connection logged twice");
}

/// A client that reactivates within the staleness window stays "fresh"
/// from one round to the next: without endpoint monitoring, its return
/// would be completely silent. This is what gave the impression that
/// the gateway saw nothing — and that an old session was resumed.
#[tokio::test]
async fn a_reconnection_within_the_staleness_window_is_visible() {
    let network = Arc::new(RwLock::new(configured_network()));
    let (event_tx, mut events) = broadcast::channel(16);
    let mut seen = PeerMemory::default();

    let mut peers = vec![connected_peer("192.168.1.41:58466")];
    log_peer_transitions(&peers, Clocks::read().boot, &network, &mut seen, &event_tx).await;
    assert!(matches!(events.try_recv(), Ok(HeliosEvent::Log { .. })));

    // Same peer, still fresh, new source port: the Windows client
    // destroyed its interface and reopened a socket. This is a new
    // session, not the resumption of the old one.
    peers[0].endpoint = Some("192.168.1.41:56776".into());
    peers[0].last_handshake = Some(std::time::SystemTime::now());
    log_peer_transitions(&peers, Clocks::read().boot, &network, &mut seen, &event_tx).await;

    let message = match events.try_recv() {
        Ok(HeliosEvent::Log { message, .. }) => message,
        other => panic!("the reconnection must be logged, got: {other:?}"),
    };
    assert!(message.contains("reconnected"), "message: {message}");
    assert!(message.contains("56776"), "message: {message}");
}

/// Without a PSK, the session is up on Curve25519 alone. Saying so
/// avoids believing a session is post-quantum protected when it is not
/// — this is step 1 of the ADR-001 sequence, not a flaw.
#[tokio::test]
async fn a_session_without_psk_is_reported_as_classic() {
    let network = Arc::new(RwLock::new(network_without_psk()));
    let (event_tx, mut events) = broadcast::channel(16);
    let mut seen = PeerMemory::default();
    let peers = vec![helios_wireguard::PeerStatus {
        public_key: base64::Engine::decode(&base64::engine::general_purpose::STANDARD, PEER_KEY)
            .unwrap(),
        allowed_ips: vec!["100.64.1.2/32".into()],
        last_handshake: Some(std::time::SystemTime::now()),
        endpoint: None,
        rx_bytes: 0,
        tx_bytes: 0,
    }];

    log_peer_transitions(&peers, Clocks::read().boot, &network, &mut seen, &event_tx).await;
    let message = match events.try_recv() {
        Ok(HeliosEvent::Log { message, .. }) => message,
        other => panic!("unexpected event: {other:?}"),
    };
    assert!(message.contains("classic"), "message: {message}");
}

/// With the static-PSK table unread, a peer without a PSK is kept out: the
/// journal must not call that a classic session (D-107).
#[tokio::test]
async fn a_peer_blocked_by_an_unread_table_is_not_reported_as_classic() {
    let network = Arc::new(RwLock::new(network_without_psk()));
    let (event_tx, mut events) = broadcast::channel(16);
    let mut seen = PeerMemory::new(true);
    let peers = vec![helios_wireguard::PeerStatus {
        public_key: base64::Engine::decode(&base64::engine::general_purpose::STANDARD, PEER_KEY)
            .unwrap(),
        allowed_ips: vec!["100.64.1.2/32".into()],
        last_handshake: Some(std::time::SystemTime::now()),
        endpoint: None,
        rx_bytes: 0,
        tx_bytes: 0,
    }];

    log_peer_transitions(&peers, Clocks::read().boot, &network, &mut seen, &event_tx).await;
    let message = match events.try_recv() {
        Ok(HeliosEvent::Log { message, .. }) => message,
        other => panic!("unexpected event: {other:?}"),
    };
    assert!(!message.contains("classic"), "message: {message}");
    assert!(message.contains("blocked"), "message: {message}");
}

#[test]
fn wireguard_projection_keeps_the_interface_and_required_secrets() {
    let network = configured_network();

    let (iface, peers) = wg_config(&network, &Ipv6TunnelStatus::NotConfigured).expect("projection");

    assert_eq!(iface.name, "helios0");
    assert_eq!(iface.private_key.as_str(), PRIVATE_KEY);
    assert_eq!(iface.listen_port, WG_LISTEN_PORT);
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].allowed_ips, ["100.64.1.2/32"]);
    assert_eq!(
        peers[0].preshared_key.as_ref().map(|psk| psk.as_str()),
        Some("psk-test")
    );
}

#[test]
fn reading_proc_net_dev_recognizes_interface_and_counters() {
    let proc_net_dev = "Inter-|   Receive                                                |  Transmit\n\
                         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
                           eth0: 42 3 1 0 0 0 0 0 84 4 2 0 0 0 0 0\n";

    assert_eq!(
        parse_proc_net_dev(proc_net_dev, "eth0"),
        Some((42, 84, 3, 4))
    );
    assert_eq!(parse_proc_net_dev(proc_net_dev, "eth1"), None);
}

#[test]
fn proc_net_dev_requires_the_exact_interface_and_complete_counters() {
    let content = "eth01: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n\
                       eth0: 100 invalid 7 0 0 0 0 0 200 9\n\
                       short: 1 2 3\n\
                       malformed without colon\n";

    assert_eq!(parse_proc_net_dev(content, "eth01"), Some((1, 9, 2, 10)));
    assert_eq!(
        parse_proc_net_dev(content, "eth0"),
        None,
        "a malformed counter must not shift every following column"
    );
    assert_eq!(parse_proc_net_dev(content, "short"), None);
    assert_eq!(parse_proc_net_dev(content, "eth"), None);
}

#[test]
fn proc_net_dev_refuses_invalid_values_in_each_consumed_counter_column() {
    for index in [0, 1, 8, 9] {
        let mut counters = ["0"; 16];
        counters[index] = "18446744073709551616";
        let content = format!("helios0: {}", counters.join(" "));
        assert_eq!(parse_proc_net_dev(&content, "helios0"), None);
    }
}

#[tokio::test]
async fn mtu_probe_stays_silent_until_the_tunnel_is_up() {
    let (event_tx, mut events) = broadcast::channel(2);
    let (internal_tx, mut commands) = mpsc::channel(2);
    let state = Arc::new(RwLock::new(TunnelState::Down));

    for inactive in [
        TunnelState::Down,
        TunnelState::Connecting,
        TunnelState::Failed,
        TunnelState::CaptivePortal,
    ] {
        *state.write().await = inactive;
        spawn_mtu_probe_if_up(
            "unused",
            true,
            &state,
            &ConsoleFeeds::default(),
            &event_tx,
            &internal_tx,
        )
        .await;
    }
    drop(event_tx);
    drop(internal_tx);
    assert!(matches!(
        events.recv().await,
        Err(broadcast::error::RecvError::Closed)
    ));
    assert!(commands.recv().await.is_none());
}

async fn assert_probe_reports_fallback_mtu(iface: &str, dry_run: bool) {
    let (event_tx, mut events) = broadcast::channel(2);
    let (internal_tx, mut commands) = mpsc::channel(2);
    let state = Arc::new(RwLock::new(TunnelState::Up));

    spawn_mtu_probe_if_up(
        iface,
        dry_run,
        &state,
        &ConsoleFeeds::default(),
        &event_tx,
        &internal_tx,
    )
    .await;
    drop(event_tx);
    drop(internal_tx);
    time::timeout(Duration::from_secs(2), async {
        assert!(matches!(
            events.recv().await,
            Ok(HeliosEvent::MtuDiscovered {
                mtu: 1420,
                mss: 1380,
            })
        ));
        assert!(matches!(
            commands.recv().await,
            Some(OrchestratorCmd::SetMssClamp(1380))
        ));
        assert!(matches!(
            events.recv().await,
            Err(broadcast::error::RecvError::Closed)
        ));
        assert!(commands.recv().await.is_none());
    })
    .await
    .expect("the MTU probe reports once to both channels and exits");
}

#[tokio::test]
async fn dry_run_mtu_probe_uses_the_default_transport_and_requests_the_matching_clamp() {
    assert_probe_reports_fallback_mtu("unused", true).await;
}

#[tokio::test]
async fn missing_wan_mtu_uses_the_default_transport_and_requests_the_matching_clamp() {
    // Linux interface names have at most 15 bytes.
    assert_probe_reports_fallback_mtu("helios-cannot-be-a-kernel-interface", false).await;
}

fn first_sight_is_fresh(peer: &PeerStatus) -> bool {
    HandshakeWatch::default().is_fresh(peer, Clocks::read())
}

#[test]
fn handshake_freshness_covers_absent_recent_stale_and_future_timestamps() {
    let mut peer = connected_peer("192.0.2.1:51820");
    peer.last_handshake = None;
    assert!(!first_sight_is_fresh(&peer));

    peer.last_handshake = Some(std::time::SystemTime::now());
    assert!(first_sight_is_fresh(&peer));

    peer.last_handshake = Some(std::time::SystemTime::now() - HANDSHAKE_STALE_AFTER);
    assert!(!first_sight_is_fresh(&peer));

    peer.last_handshake = Some(std::time::SystemTime::now() + Duration::from_secs(10));
    assert!(!first_sight_is_fresh(&peer));
}

#[tokio::test]
async fn stale_peers_are_silent_until_they_disconnect_after_being_fresh() {
    let network = Arc::new(RwLock::new(configured_network()));
    let (event_tx, mut events) = broadcast::channel(16);
    let mut seen = PeerMemory::default();
    let mut peer = connected_peer("192.0.2.1:51820");
    peer.last_handshake = Some(std::time::SystemTime::now() - Duration::from_secs(300));

    log_peer_transitions(
        &[peer.clone()],
        Clocks::read().boot,
        &network,
        &mut seen,
        &event_tx,
    )
    .await;
    assert!(
        events.try_recv().is_err(),
        "never-connected peers stay silent"
    );

    peer.last_handshake = Some(std::time::SystemTime::now());
    log_peer_transitions(
        &[peer.clone()],
        Clocks::read().boot,
        &network,
        &mut seen,
        &event_tx,
    )
    .await;
    assert!(matches!(events.try_recv(), Ok(HeliosEvent::Log { .. })));

    peer.last_handshake = Some(std::time::SystemTime::now() - Duration::from_secs(300));
    log_peer_transitions(&[peer], Clocks::read().boot, &network, &mut seen, &event_tx).await;
    let message = match events.try_recv() {
        Ok(HeliosEvent::Log { message, .. }) => message,
        other => panic!("expected disconnection log, got {other:?}"),
    };
    assert!(message.contains("inactive"), "message: {message}");
}

#[tokio::test]
async fn dry_run_mtu_probe_publishes_matching_event_and_command() {
    let state = Arc::new(RwLock::new(TunnelState::Up));
    let (event_tx, mut events) = broadcast::channel(4);
    let (command_tx, mut commands) = mpsc::channel(4);

    spawn_mtu_probe_if_up(
        "missing",
        true,
        &state,
        &ConsoleFeeds::default(),
        &event_tx,
        &command_tx,
    )
    .await;

    let event = time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        event,
        HeliosEvent::MtuDiscovered {
            mtu: 1420,
            mss: 1380
        }
    ));
    assert!(matches!(
        commands.recv().await,
        Some(OrchestratorCmd::SetMssClamp(1380))
    ));

    *state.write().await = TunnelState::Down;
    spawn_mtu_probe_if_up(
        "missing",
        true,
        &state,
        &ConsoleFeeds::default(),
        &event_tx,
        &command_tx,
    )
    .await;
    tokio::task::yield_now().await;
    assert!(events.try_recv().is_err());
    assert!(commands.try_recv().is_err());
}

#[tokio::test]
async fn dry_run_mtu_probe_publishes_the_measurement_to_the_console_feed() {
    let state = Arc::new(RwLock::new(TunnelState::Up));
    let feeds = ConsoleFeeds::default();
    let (event_tx, mut events) = broadcast::channel(4);
    let (command_tx, _commands) = mpsc::channel(4);
    assert!(feeds.mtu.read().await.is_none());

    spawn_mtu_probe_if_up("missing", true, &state, &feeds, &event_tx, &command_tx).await;

    // The feed is written before the event, so it is in place once it arrives.
    time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    let observed = feeds
        .mtu
        .read()
        .await
        .clone()
        .expect("the probe published its measurement");
    assert_eq!(observed.wan_iface, "missing");
    assert_eq!(
        u32::from(observed.transport_mtu),
        aether::mtu::MTU_TRANSPORT_DEFAUT
    );
    assert_eq!(observed.tunnel_mtu, 1420);
    assert_eq!(observed.mss, 1380);

    // A later simulated bring-up that finds the tunnel down leaves the last
    // measurement in place.
    *state.write().await = TunnelState::Down;
    spawn_mtu_probe_if_up("missing", true, &state, &feeds, &event_tx, &command_tx).await;
    tokio::task::yield_now().await;
    assert_eq!(feeds.mtu.read().await.clone(), Some(observed));
}

#[tokio::test]
async fn unsupported_mss_clamp_does_not_mutate_policy_or_reapply_firewall() {
    let firewall = UnsupportedMssFirewall {
        applied: AtomicBool::new(false),
    };
    let mut policy = configured_network().firewall_policy();

    let accepted = apply_mss_clamp(&firewall, &mut policy, TunnelState::Up, 1380)
        .await
        .unwrap();

    assert!(!accepted);
    assert_eq!(policy.mss_clamp, None);
    assert!(!firewall.applied.load(Ordering::Relaxed));
}

#[test]
fn an_unreadable_wan_falls_back_to_ethernet() {
    assert_eq!(
        mtu_transport("interface-that-does-not-exist"),
        aether::mtu::MTU_TRANSPORT_DEFAUT
    );
    if std::path::Path::new("/sys/class/net/lo/mtu").exists() {
        let loopback_mtu: u32 = std::fs::read_to_string("/sys/class/net/lo/mtu")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(mtu_transport("lo"), loopback_mtu);
    }
}

#[test]
fn the_probe_derives_the_mss_from_the_interface_mtu_per_family() {
    // Ethernet. The probe used to subtract a 60-byte IPv4 outer overhead
    // (1500 − 100 = 1400) while the interface is sized with 80: a clamp at
    // 1400 announced segments of 1440 bytes into a 1420-byte interface.
    assert_eq!(
        tunnel_mss(1500),
        TunnelMss {
            tunnel_mtu: 1420,
            ipv4: 1380,
            ipv6: Some(1360),
        }
    );
    // PPPoE still carries IPv6.
    assert_eq!(
        tunnel_mss(1492),
        TunnelMss {
            tunnel_mtu: 1412,
            ipv4: 1372,
            ipv6: Some(1352),
        }
    );
    // WSL2: the tunnel is IPv4-only, so there is no IPv6 MSS.
    assert_eq!(
        tunnel_mss(1280),
        TunnelMss {
            tunnel_mtu: 1200,
            ipv4: 1160,
            ipv6: None,
        }
    );
}

#[test]
fn the_probe_and_the_interface_agree_on_the_tunnel_mtu() {
    // The clamp must fit the MTU `wg_config` sets, for any transport.
    for transport in [0, 576, 1280, 1359, 1360, 1492, 1500, 9000, 65536] {
        let probed = tunnel_mss(transport);
        assert_eq!(
            u32::from(probed.tunnel_mtu),
            aether::mtu::tunnel_mtu(transport)
        );
        assert!(
            u32::from(probed.ipv4) + aether::mtu::TCP_IPV4_HEADERS <= u32::from(probed.tunnel_mtu)
        );
        if let Some(ipv6) = probed.ipv6 {
            assert!(
                u32::from(ipv6) + aether::mtu::TCP_IPV6_HEADERS <= u32::from(probed.tunnel_mtu)
            );
        }
    }
}

/// Network whose peer has no PSK yet: the starting state of a client
/// that just brought up its classic tunnel.
fn network_without_psk() -> NetworkConfig {
    let mut network = configured_network();
    network.peers[0].preshared_key = None;
    network
}

async fn request_installation(
    shared: &Arc<RwLock<NetworkConfig>>,
    wg: &dyn WireguardBackend,
    public_key: &str,
) -> Result<(), String> {
    request_installation_with(shared, wg, public_key, Ipv6TunnelStatus::NotConfigured).await
}

async fn request_installation_with(
    shared: &Arc<RwLock<NetworkConfig>>,
    wg: &dyn WireguardBackend,
    public_key: &str,
    ipv6: Ipv6TunnelStatus,
) -> Result<(), String> {
    let (events, _) = broadcast::channel(8);
    let (reply, response) = tokio::sync::oneshot::channel();
    install_peer_psk(
        InstallPskRequest {
            public_key: public_key.into(),
            admission_epoch: 0,
            address: "100.64.1.2/32".into(),
            psk: Some(aether::SecretString::new("psk-from-ml-kem")),
            restoration: false,
            reply,
        },
        shared,
        &AdmissionEpochs::default(),
        wg,
        &Arc::new(RwLock::new(ipv6)),
        &events,
    )
    .await;
    response
        .await
        .expect("the orchestrator must always acknowledge")
}

#[tokio::test]
async fn provisioned_psk_is_applied_to_the_data_plane() {
    let shared = Arc::new(RwLock::new(network_without_psk()));
    let wireguard = helios_wireguard::DryRunBackend::new();

    request_installation(&shared, &wireguard, PEER_KEY)
        .await
        .expect("the installation must succeed");

    // The in-memory config carries the PSK…
    assert_eq!(
        shared.read().await.peers[0]
            .preshared_key
            .as_ref()
            .map(aether::SecretString::expose),
        Some("psk-from-ml-kem")
    );
    // …and so does the data plane: it is what actually protects it.
    let peers = wireguard.peers().await.unwrap();
    assert_eq!(peers.len(), 1, "the peer must be present on the interface");
}

/// The peers one synchronization asked for, each with its PSK.
type SyncedPeers = Vec<(String, Option<String>)>;

/// Counts what `install_peer_psk` asks of the data plane.
#[derive(Default)]
struct RecordingWireguard {
    inner: helios_wireguard::DryRunBackend,
    syncs: AtomicUsize,
    /// Each synchronization: the peers asked for, with their PSK.
    synced: std::sync::Mutex<Vec<SyncedPeers>>,
    /// The synchronization to refuse, counted from 1; 0 refuses none.
    refused_sync: AtomicUsize,
    configured: std::sync::Mutex<Vec<String>>,
    /// The PSK of each single-peer write.
    configured_psks: std::sync::Mutex<Vec<Option<String>>>,
    /// The single-peer write to refuse, counted from 1; 0 refuses none.
    refused_configure: AtomicUsize,
    /// The peers of the last bring-up, with their PSK.
    brought_up_with: std::sync::Mutex<SyncedPeers>,
    /// A configuration whose first peer gets the `ml_kem` floor during a
    /// synchronization, as a commit running meanwhile would raise it.
    floor_raised_during_sync: std::sync::OnceLock<Arc<RwLock<NetworkConfig>>>,
    /// A publication built during a single-peer write, as the file watcher
    /// could while the backend is awaited.
    read_during_configure: std::sync::OnceLock<(Arc<RwLock<NetworkConfig>>, AdmissionEpochs)>,
    published_during_configure: std::sync::Mutex<Option<(NetworkConfig, aether::PublicationBasis)>>,
}

#[async_trait::async_trait]
impl WireguardBackend for RecordingWireguard {
    async fn up(
        &self,
        config: &InterfaceConfig,
        peers: &[PeerConfig],
    ) -> helios_wireguard::Result<()> {
        *self.brought_up_with.lock().expect("recorded bring-up") = peers
            .iter()
            .map(|peer| {
                let psk = peer.preshared_key.as_ref().map(|psk| psk.to_string());
                (peer.public_key.clone(), psk)
            })
            .collect();
        self.inner.up(config, peers).await
    }
    async fn down(&self) -> helios_wireguard::Result<()> {
        self.inner.down().await
    }
    async fn sync_peers(&self, peers: &[PeerConfig]) -> helios_wireguard::Result<()> {
        let call = self.syncs.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if let Some(network) = self.floor_raised_during_sync.get() {
            network.write().await.peers[0].minimum_key_negotiation_mode =
                Some(aether::key_negotiation::ProtectionMode::MlKem);
        }
        self.synced.lock().expect("recorded syncs").push(
            peers
                .iter()
                .map(|peer| {
                    let psk = peer.preshared_key.as_ref().map(|psk| psk.to_string());
                    (peer.public_key.clone(), psk)
                })
                .collect(),
        );
        if self.refused_sync.load(Ordering::Relaxed) == call {
            return Err(WgError::Unavailable("synchronization refused".into()));
        }
        self.inner.sync_peers(peers).await
    }
    async fn configure_peer(&self, peer: &PeerConfig) -> helios_wireguard::Result<()> {
        let call = {
            let mut configured = self.configured.lock().expect("recorded peers");
            configured.push(peer.public_key.clone());
            configured.len()
        };
        self.configured_psks
            .lock()
            .expect("recorded PSKs")
            .push(peer.preshared_key.as_ref().map(|psk| psk.to_string()));
        if let Some((network, epochs)) = self.read_during_configure.get() {
            let running = network.read().await;
            *self
                .published_during_configure
                .lock()
                .expect("recorded publication") = Some((
                running.duplicate(),
                epochs.publication_basis(&running, None),
            ));
        }
        if self.refused_configure.load(Ordering::Relaxed) == call {
            return Err(WgError::Unavailable("peer write refused".into()));
        }
        self.inner.configure_peer(peer).await
    }
    async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
        self.inner.peers().await
    }
    fn is_up(&self) -> bool {
        self.inner.is_up()
    }
    fn kind(&self) -> &'static str {
        "recording-test"
    }
}

/// A PSK concerns one peer: the installation writes that peer only, never
/// the whole interface (audit C1). A full synchronization read every peer
/// and rewrote each of them.
#[tokio::test]
async fn psk_installation_and_clearing_write_only_the_concerned_peer() {
    let shared = Arc::new(RwLock::new(network_without_psk()));
    let wireguard = RecordingWireguard::default();

    request_installation(&shared, &wireguard, PEER_KEY)
        .await
        .expect("the installation must succeed");

    let (events, _) = broadcast::channel(8);
    let (reply, response) = tokio::sync::oneshot::channel();
    install_peer_psk(
        InstallPskRequest {
            public_key: PEER_KEY.into(),
            admission_epoch: 0,
            address: "100.64.1.2/32".into(),
            psk: None,
            restoration: false,
            reply,
        },
        &shared,
        &AdmissionEpochs::default(),
        &wireguard,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &events,
    )
    .await;
    response.await.expect("acknowledged").expect("cleared");

    assert_eq!(wireguard.syncs.load(Ordering::Relaxed), 0);
    assert_eq!(
        *wireguard.configured.lock().expect("recorded peers"),
        [PEER_KEY, PEER_KEY]
    );
    assert_eq!(shared.read().await.peers[0].preshared_key, None);
}

/// If the data plane refuses, the in-memory config must not stay ahead
/// of it: it would announce a PSK the interface does not carry, and a
/// later reconnection would apply it while the client has already
/// forgotten it.
#[tokio::test]
async fn data_plane_failure_rolls_back_the_in_memory_psk() {
    let shared = Arc::new(RwLock::new(network_without_psk()));
    let wireguard = helios_wireguard::DryRunBackend::failing_sync();

    let result = request_installation(&shared, &wireguard, PEER_KEY).await;

    assert!(result.is_err(), "the failure must propagate to the caller");
    assert_eq!(
        shared.read().await.peers[0].preshared_key,
        None,
        "INVARIANT VIOLATED: the config keeps a PSK the data plane \
             refused — the next handshake would fail with no explanation"
    );
}

/// The old PSK must be restored, not merely erased: a failed rotation
/// must not degrade a peer that was already protected.
#[tokio::test]
async fn failed_rotation_restores_the_previous_psk() {
    // `configured_network` starts with a PSK already in place.
    let shared = Arc::new(RwLock::new(configured_network()));
    let wireguard = helios_wireguard::DryRunBackend::failing_sync();

    let result = request_installation(&shared, &wireguard, PEER_KEY).await;

    assert!(result.is_err());
    assert_eq!(
        shared.read().await.peers[0]
            .preshared_key
            .as_ref()
            .map(aether::SecretString::expose),
        Some("psk-test"),
        "a failed rotation must return the peer to its prior state"
    );
}

/// The endpoint already verifies admission, but the orchestrator must
/// not rely on a caller: a peer absent from the config is refused.
#[tokio::test]
async fn a_peer_absent_from_the_configuration_is_refused() {
    let shared = Arc::new(RwLock::new(network_without_psk()));
    let wireguard = helios_wireguard::DryRunBackend::new();

    let result = request_installation(
        &shared,
        &wireguard,
        "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    )
    .await;

    assert!(result.is_err(), "an undeclared peer must not be applied");
    assert_eq!(
        shared.read().await.peers[0].preshared_key,
        None,
        "the legitimate peer must not have been touched"
    );
}

#[tokio::test]
async fn dry_run_connection_stays_blocked_until_handshake() {
    let network = configured_network();
    let state = Arc::new(RwLock::new(TunnelState::Down));
    let (events, _) = broadcast::channel(8);
    let firewall = DryRunBackend;
    let wireguard = helios_wireguard::DryRunBackend::new();

    do_connect(
        &network,
        &wireguard,
        &state,
        &events,
        &firewall,
        &network.firewall_policy(),
        true,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
    )
    .await
    .unwrap();

    assert!(wireguard.is_up());
    assert_eq!(*state.read().await, TunnelState::Connecting);
    assert!(state.read().await.kill_switch_engaged());
}

#[tokio::test]
async fn startup_firewall_refusal_prevents_wireguard_bring_up() {
    let network = configured_network();
    let state = Arc::new(RwLock::new(TunnelState::Down));
    let (events, _) = broadcast::channel(8);
    let firewall = TransitionFirewall {
        states: std::sync::Mutex::new(Vec::new()),
        refuse_state: Some(TunnelState::Connecting),
    };
    let wireguard = helios_wireguard::DryRunBackend::new();
    let policy = network.firewall_policy();

    // `run` establishes the fail-closed Down posture before it attempts the
    // tunnel bring-up. Refuse the subsequent Connecting rules to prove the
    // wireguard backend is not touched when that policy cannot be installed.
    transition(&state, &events, TunnelState::Down, &firewall, &policy)
        .await
        .expect("the initial kill-switch posture is accepted");
    let error = do_connect(
        &network,
        &wireguard,
        &state,
        &events,
        &firewall,
        &policy,
        true,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
    )
    .await
    .expect_err("startup must fail when the Connecting firewall posture is refused");

    assert!(format!("{error:#}").contains("test refusal"));
    assert_eq!(
        *firewall
            .states
            .lock()
            .unwrap_or_else(|error| error.into_inner()),
        [TunnelState::Down, TunnelState::Connecting]
    );
    assert!(
        !wireguard.is_up(),
        "WireGuard must not start without policy"
    );
    assert!(
        state.read().await.kill_switch_engaged(),
        "the refusal must not expose an Up state"
    );
    assert!(wireguard
        .peers()
        .await
        .expect("backend peer snapshot")
        .is_empty());
}

#[tokio::test]
async fn disconnection_tears_down_wireguard_and_re_engages_the_kill_switch() {
    let network = configured_network();
    let shared_network = Arc::new(RwLock::new(network.duplicate()));
    let state = Arc::new(RwLock::new(TunnelState::Up));
    let policy = Arc::new(RwLock::new(network.firewall_policy()));
    let (events, _) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);
    let firewall = DryRunBackend;
    let wireguard = helios_wireguard::DryRunBackend::new();
    let (iface, peers) = wg_config(&network, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    wireguard.up(&iface, &peers).await.unwrap();
    let mut current_policy = network.firewall_policy();
    current_policy.mss_clamp = Some(1380);

    handle_external_cmd(
        OrchestratorCmd::Disconnect,
        &shared_network,
        true,
        &wireguard,
        &state,
        &events,
        &firewall,
        &mut current_policy,
        &internal_tx,
        &policy,
        // TPM disabled: this test does not perform a key rotation.
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await
    .unwrap();

    assert!(!wireguard.is_up());
    assert_eq!(*state.read().await, TunnelState::Down);
    assert!(state.read().await.kill_switch_engaged());
    assert_eq!(policy.read().await.mss_clamp, None);
}

/// A failed firewall transition must not prevent an explicit disconnect from
/// tearing down WireGuard. The command still reports the firewall failure.
#[tokio::test]
async fn disconnect_firewall_refusal_still_tears_down_wireguard() {
    let network = configured_network();
    let shared_network = Arc::new(RwLock::new(network.duplicate()));
    let state = Arc::new(RwLock::new(TunnelState::Up));
    let shared_policy = Arc::new(RwLock::new(network.firewall_policy()));
    let mut current_policy = network.firewall_policy();
    let (events, mut received) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);
    let wireguard = helios_wireguard::DryRunBackend::new();
    let (iface, peers) = wg_config(&network, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    wireguard
        .up(&iface, &peers)
        .await
        .expect("initial interface");

    let result = handle_external_cmd(
        OrchestratorCmd::Disconnect,
        &shared_network,
        true,
        &wireguard,
        &state,
        &events,
        &RefusingFirewall,
        &mut current_policy,
        &internal_tx,
        &shared_policy,
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await;

    assert!(
        result.is_err(),
        "the refused firewall transition propagates"
    );
    assert_eq!(*state.read().await, TunnelState::Down);
    assert!(
        !wireguard.is_up(),
        "the explicit disconnect must tear down WireGuard despite the firewall error"
    );
    assert_eq!(*shared_policy.read().await, network.firewall_policy());
    let emitted: Vec<_> = std::iter::from_fn(|| received.try_recv().ok()).collect();
    assert!(emitted.iter().any(|event| matches!(
        event,
        HeliosEvent::StateChanged {
            state: TunnelState::Down
        }
    )));
}

#[tokio::test]
async fn disconnect_wireguard_teardown_failure_is_reported() {
    let network = configured_network();
    let shared_network = Arc::new(RwLock::new(network.duplicate()));
    let state = Arc::new(RwLock::new(TunnelState::Up));
    let shared_policy = Arc::new(RwLock::new(network.firewall_policy()));
    let mut current_policy = network.firewall_policy();
    let (events, _received) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);
    let wireguard = PartiallyFailingWireguard::new(true, None);
    let (iface, peers) = wg_config(&network, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    wireguard
        .up(&iface, &peers)
        .await
        .expect("initial interface");

    let error = handle_external_cmd(
        OrchestratorCmd::Disconnect,
        &shared_network,
        true,
        &wireguard,
        &state,
        &events,
        &TrackingFirewall::accepting(),
        &mut current_policy,
        &internal_tx,
        &shared_policy,
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await
    .expect_err("a failed interface teardown must be reported");

    assert!(error.to_string().contains("WireGuard teardown refused"));
    assert_eq!(wireguard.down_attempts(), 1);
    assert!(wireguard.is_up());
}

#[tokio::test]
async fn disconnect_reports_both_firewall_and_wireguard_teardown_failures() {
    let network = configured_network();
    let shared_network = Arc::new(RwLock::new(network.duplicate()));
    let state = Arc::new(RwLock::new(TunnelState::Up));
    let shared_policy = Arc::new(RwLock::new(network.firewall_policy()));
    let mut current_policy = network.firewall_policy();
    let (events, _received) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);
    let wireguard = PartiallyFailingWireguard::new(true, None);
    let (iface, peers) = wg_config(&network, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    wireguard
        .up(&iface, &peers)
        .await
        .expect("initial interface");

    let error = handle_external_cmd(
        OrchestratorCmd::Disconnect,
        &shared_network,
        true,
        &wireguard,
        &state,
        &events,
        &TrackingFirewall::refuses_down(),
        &mut current_policy,
        &internal_tx,
        &shared_policy,
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await
    .expect_err("both cleanup failures must be reported");

    let message = format!("{error:#}");
    assert!(message.contains("firewall down refused"), "{message}");
    assert!(message.contains("WireGuard teardown refused"), "{message}");
    assert_eq!(wireguard.down_attempts(), 1);
    assert!(wireguard.is_up());
}

/// Hands `incoming` to the orchestrator as a reload, the way the API and the
/// `network.toml` watcher both do, and returns the events it emitted.
async fn reload(
    shared_network: &Arc<RwLock<NetworkConfig>>,
    incoming: NetworkConfig,
) -> Vec<HeliosEvent> {
    let running = shared_network.read().await.duplicate();
    let state = Arc::new(RwLock::new(TunnelState::Down));
    let policy = Arc::new(RwLock::new(running.firewall_policy()));
    let mut current_policy = running.firewall_policy();
    let (events, mut received) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);
    let wireguard = helios_wireguard::DryRunBackend::new();

    handle_external_cmd(
        OrchestratorCmd::LoadNetworkConfig(Box::new(incoming), Default::default()),
        shared_network,
        true,
        &wireguard,
        &state,
        &events,
        &DryRunBackend,
        &mut current_policy,
        &internal_tx,
        &policy,
        // TPM disabled: a reload performs no key rotation.
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await
    .unwrap();

    let mut emitted = Vec::new();
    while let Ok(event) = received.try_recv() {
        emitted.push(event);
    }
    emitted
}

/// Exercise a reload while the data plane is already up. The regular `reload`
/// helper deliberately uses a down interface, so it does not reach the live
/// peer synchronization branch.
async fn reload_on_live_tunnel(
    shared_network: &Arc<RwLock<NetworkConfig>>,
    incoming: NetworkConfig,
    wireguard: &dyn WireguardBackend,
    firewall: &dyn FirewallBackend,
) -> (
    anyhow::Result<()>,
    Vec<HeliosEvent>,
    FirewallPolicy,
    Arc<RwLock<TunnelState>>,
    Arc<RwLock<FirewallPolicy>>,
) {
    let running = shared_network.read().await.duplicate();
    let state = Arc::new(RwLock::new(TunnelState::Up));
    let shared_policy = Arc::new(RwLock::new(running.firewall_policy()));
    let mut current_policy = running.firewall_policy();
    let (events, mut received) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);

    let result = handle_external_cmd(
        OrchestratorCmd::LoadNetworkConfig(Box::new(incoming), Default::default()),
        shared_network,
        true,
        wireguard,
        &state,
        &events,
        firewall,
        &mut current_policy,
        &internal_tx,
        &shared_policy,
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await;
    let mut emitted = Vec::new();
    while let Ok(event) = received.try_recv() {
        emitted.push(event);
    }
    (result, emitted, current_policy, state, shared_policy)
}

fn two_peer_test_network() -> NetworkConfig {
    let mut network = configured_network();
    network.peers.push(aether::WgPeer {
        name: "second workstation".into(),
        public_key: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [2u8; 32]),
        address: "100.64.1.3/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: Some(aether::SecretString::new("second-psk")),
        key_negotiation_certificate_sha256: None,
        key_negotiation_pq_certificate_sha256: None,
        minimum_key_negotiation_mode: None,
        admission_id: None,
        persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    });
    network
}

fn duplicate_peer_config_for_test(peer: &PeerConfig) -> PeerConfig {
    PeerConfig {
        public_key: peer.public_key.clone(),
        allowed_ips: peer.allowed_ips.clone(),
        preshared_key: peer
            .preshared_key
            .as_ref()
            .map(|key| Zeroizing::new(key.to_string())),
        persistent_keepalive_secs: peer.persistent_keepalive_secs,
    }
}

/// A live reload synchronizes the actual peer table after the policy and
/// configuration have been accepted.
#[tokio::test]
async fn an_accepted_live_reload_synchronizes_wireguard_peers() {
    let running = configured_network();
    let shared_network = Arc::new(RwLock::new(running.duplicate()));
    let wireguard = helios_wireguard::DryRunBackend::new();
    let (iface, peers) = wg_config(&running, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    wireguard
        .up(&iface, &peers)
        .await
        .expect("initial interface");

    let mut incoming = running.duplicate();
    let added_key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [2u8; 32]);
    let added = aether::WgPeer {
        name: "second workstation".into(),
        public_key: added_key.clone(),
        address: "100.64.1.3/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: None,
        key_negotiation_certificate_sha256: None,
        key_negotiation_pq_certificate_sha256: None,
        minimum_key_negotiation_mode: None,
        admission_id: None,
        persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    };
    incoming.peers.push(added);

    let (result, events, _, _, _) =
        reload_on_live_tunnel(&shared_network, incoming, &wireguard, &DryRunBackend).await;

    result.expect("the compatible reload applies");
    assert_eq!(shared_network.read().await.peers.len(), 2);
    let installed = wireguard.peers().await.expect("read live peers");
    assert_eq!(installed.len(), 2);
    assert!(installed.iter().any(|peer| peer.public_key
        == base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &added_key,)
            .expect("added public key")));
    assert!(events.iter().any(|event| matches!(
        event,
        HeliosEvent::Log { level, message }
            if level == "info" && message == "Network configuration applied"
    )));
}

/// A failed, partially mutating peer synchronization must keep the running
/// configuration and secrets, apply the fail-closed firewall state, and tear
/// down the interface before returning the error.
#[tokio::test]
async fn failed_live_reload_sync_preserves_config_and_closes_the_data_plane() {
    let running = two_peer_test_network();
    let shared_network = Arc::new(RwLock::new(running.duplicate()));
    let (iface, peers) = wg_config(&running, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    let revoked_key = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, PEER_KEY)
        .expect("revoked fixture key");
    let wireguard =
        PartiallyFailingWireguard::new(false, Some(duplicate_peer_config_for_test(&peers[0])));
    wireguard
        .up(&iface, &peers)
        .await
        .expect("initial interface");
    let mut incoming = running.duplicate();
    incoming.peers.remove(0);
    incoming.peers[0].address = "100.64.1.4/32".into();
    let firewall = TrackingFirewall::accepting();

    let (result, events, policy, state, shared_policy) =
        reload_on_live_tunnel(&shared_network, incoming, &wireguard, &firewall).await;

    let error = result.expect_err("a failed synchronization is reported");
    assert!(error.to_string().contains("partial peer synchronization"));
    assert_eq!(
        *shared_network.read().await,
        running,
        "retain secrets/config"
    );
    assert_eq!(
        shared_network.read().await.peers[0]
            .preshared_key
            .as_ref()
            .map(aether::SecretString::expose),
        Some("psk-test"),
        "the revoked peer's PSK remains in the retained running configuration"
    );
    assert_eq!(policy, running.firewall_policy());
    assert_eq!(*shared_policy.read().await, running.firewall_policy());
    assert_eq!(*state.read().await, TunnelState::Down);
    assert!(
        !wireguard.is_up(),
        "the interface is closed after sync failure"
    );
    let closed_peers = wireguard.peers().await.expect("closed peer table");
    assert!(closed_peers.is_empty());
    assert!(!closed_peers
        .iter()
        .any(|peer| peer.public_key == revoked_key));
    assert_eq!(
        firewall.applied_states(),
        [TunnelState::Up, TunnelState::Down]
    );
    assert!(!events.iter().any(|event| matches!(
        event,
        HeliosEvent::Log { message, .. } if message == "Network configuration applied"
    )));
}

/// If both cleanup backends fail after partial peer mutation, surface all
/// failures and preserve the old configuration rather than claiming success.
#[tokio::test]
async fn failed_live_reload_reports_firewall_and_wireguard_teardown_errors() {
    let running = two_peer_test_network();
    let shared_network = Arc::new(RwLock::new(running.duplicate()));
    let (iface, peers) = wg_config(&running, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    let revoked_key = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, PEER_KEY)
        .expect("revoked fixture key");
    let wireguard =
        PartiallyFailingWireguard::new(true, Some(duplicate_peer_config_for_test(&peers[0])));
    wireguard
        .up(&iface, &peers)
        .await
        .expect("initial interface");
    let mut incoming = running.duplicate();
    incoming.peers.remove(0);
    incoming.peers[0].address = "100.64.1.4/32".into();
    let firewall = TrackingFirewall::refuses_down();

    let (result, events, policy, state, shared_policy) =
        reload_on_live_tunnel(&shared_network, incoming, &wireguard, &firewall).await;

    let error = result.expect_err("cleanup failures are returned");
    let message = format!("{error:#}");
    assert!(
        message.contains("partial peer synchronization"),
        "{message}"
    );
    assert!(message.contains("firewall down refused"), "{message}");
    assert!(message.contains("WireGuard teardown refused"), "{message}");
    assert_eq!(
        *shared_network.read().await,
        running,
        "retain secrets/config"
    );
    assert_eq!(
        shared_network.read().await.peers[0]
            .preshared_key
            .as_ref()
            .map(aether::SecretString::expose),
        Some("psk-test")
    );
    assert_eq!(policy, running.firewall_policy());
    assert_eq!(*shared_policy.read().await, running.firewall_policy());
    assert_eq!(*state.read().await, TunnelState::Down);
    assert_eq!(wireguard.down_attempts(), 1, "teardown was attempted");
    assert!(
        wireguard.is_up(),
        "the fake refuses to remove the interface"
    );
    let installed = wireguard.peers().await.expect("partially changed peers");
    assert_eq!(installed.len(), 2);
    let retained_key = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [2u8; 32]),
    )
    .expect("retained peer key");
    assert!(installed.iter().any(|peer| peer.public_key == revoked_key));
    assert!(installed
        .iter()
        .any(|peer| { peer.public_key == retained_key && peer.allowed_ips == ["100.64.1.4/32"] }));
    assert!(!events.iter().any(|event| matches!(
        event,
        HeliosEvent::Log { message, .. } if message == "Network configuration applied"
    )));
}

fn dual_stack_network() -> NetworkConfig {
    let mut network = configured_network();
    network.wg_address_v6 = Some("fd3c:91a2:7e04::1/64".parse().unwrap());
    network.peers[0].address_v6 = Some("fd3c:91a2:7e04::2".parse().unwrap());
    network
}

/// A peer's IPv6 VIP is part of the peer table: it reloads live
/// (`ADRESSAGE-IPV6.md` §5.4).
#[tokio::test]
async fn a_peer_ipv6_vip_change_is_applied_live() {
    let shared_network = Arc::new(RwLock::new(dual_stack_network()));
    let mut incoming = dual_stack_network();
    incoming.peers[0].address_v6 = Some("fd3c:91a2:7e04::3".parse().unwrap());

    reload(&shared_network, incoming).await;

    assert_eq!(
        shared_network.read().await.peers[0].address_v6,
        Some("fd3c:91a2:7e04::3".parse().unwrap())
    );
}

/// The tunnel prefix is applied at startup only: a reload that changes it is
/// not applied at all — not even its other changes — and says so on the
/// event stream the console reads.
#[tokio::test]
async fn a_tunnel_prefix_change_is_refused_until_restart() {
    let shared_network = Arc::new(RwLock::new(dual_stack_network()));
    let mut incoming = dual_stack_network();
    incoming.wg_address_v6 = Some("fd00:1:2::1/64".parse().unwrap());
    incoming.peers[0].address_v6 = Some("fd00:1:2::2".parse().unwrap());
    incoming.peers[0].name = "renamed".into();

    let events = reload(&shared_network, incoming).await;

    assert_eq!(*shared_network.read().await, dual_stack_network());
    let message = match events.as_slice() {
        [HeliosEvent::Log { level, message }] if level == "warn" => message,
        other => panic!("expected one warning, got {other:?}"),
    };
    assert!(message.contains("wg_address_v6"), "{message}");
    assert!(message.contains("restart"), "{message}");
}

// ─── Refused policy mutations ────────────────────────────────────────────────

/// A backend that refuses every ruleset, as the kernel refuses a batch.
struct RefusingFirewall;

#[async_trait::async_trait]
impl FirewallBackend for RefusingFirewall {
    fn capabilities(&self) -> FirewallCapabilities {
        FirewallCapabilities::default()
    }

    async fn apply(&self, _policy: &FirewallPolicy, _state: TunnelState) -> aether::Result<()> {
        Err(aether::HeliosError::Firewall(
            "transaction refused by the test backend".into(),
        ))
    }

    async fn teardown(&self) -> aether::Result<()> {
        Ok(())
    }
}

struct TrackingFirewall {
    applied: std::sync::Mutex<Vec<TunnelState>>,
    refuse_down: bool,
}

impl TrackingFirewall {
    fn accepting() -> Self {
        Self {
            applied: std::sync::Mutex::new(Vec::new()),
            refuse_down: false,
        }
    }

    fn refuses_down() -> Self {
        Self {
            applied: std::sync::Mutex::new(Vec::new()),
            refuse_down: true,
        }
    }

    fn applied_states(&self) -> Vec<TunnelState> {
        self.applied
            .lock()
            .expect("recorded firewall states")
            .clone()
    }
}

#[async_trait::async_trait]
impl FirewallBackend for TrackingFirewall {
    fn capabilities(&self) -> FirewallCapabilities {
        FirewallCapabilities::default()
    }

    async fn apply(&self, _policy: &FirewallPolicy, state: TunnelState) -> aether::Result<()> {
        self.applied
            .lock()
            .expect("record firewall state")
            .push(state);
        if self.refuse_down && state == TunnelState::Down {
            return Err(aether::HeliosError::Firewall(
                "firewall down refused".into(),
            ));
        }
        Ok(())
    }

    async fn teardown(&self) -> aether::Result<()> {
        Ok(())
    }
}

struct PartiallyFailingWireguard {
    inner: helios_wireguard::DryRunBackend,
    fail_down: bool,
    retained_peer: std::sync::Mutex<Option<PeerConfig>>,
    down_attempts: AtomicUsize,
}

impl PartiallyFailingWireguard {
    fn new(fail_down: bool, retained_peer: Option<PeerConfig>) -> Self {
        Self {
            inner: helios_wireguard::DryRunBackend::new(),
            fail_down,
            retained_peer: std::sync::Mutex::new(retained_peer),
            down_attempts: AtomicUsize::new(0),
        }
    }

    fn down_attempts(&self) -> usize {
        self.down_attempts.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl WireguardBackend for PartiallyFailingWireguard {
    async fn up(
        &self,
        config: &InterfaceConfig,
        peers: &[PeerConfig],
    ) -> helios_wireguard::Result<()> {
        self.inner.up(config, peers).await
    }

    async fn down(&self) -> helios_wireguard::Result<()> {
        self.down_attempts.fetch_add(1, Ordering::Relaxed);
        if self.fail_down {
            return Err(WgError::Unavailable("WireGuard teardown refused".into()));
        }
        self.inner.down().await
    }

    async fn sync_peers(&self, peers: &[PeerConfig]) -> helios_wireguard::Result<()> {
        let mut partially_applied: Vec<_> =
            peers.iter().map(duplicate_peer_config_for_test).collect();
        if let Some(stale_peer) = self.retained_peer.lock().expect("stale test peer").take() {
            partially_applied.push(stale_peer);
        }
        self.inner.sync_peers(&partially_applied).await?;
        Err(WgError::Unavailable(
            "partial peer synchronization refused".into(),
        ))
    }

    async fn configure_peer(&self, peer: &PeerConfig) -> helios_wireguard::Result<()> {
        self.inner.configure_peer(peer).await
    }

    async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
        self.inner.peers().await
    }

    fn is_up(&self) -> bool {
        self.inner.is_up()
    }

    fn kind(&self) -> &'static str {
        "partial-failure-test"
    }
}

/// What the main loop sees of one external command: its result — an `Err`
/// is what stops the loop — and the events it emitted.
async fn run_command(
    cmd: OrchestratorCmd,
    fw: &dyn FirewallBackend,
    state: TunnelState,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    policy: &mut FirewallPolicy,
    shared_policy: &Arc<RwLock<FirewallPolicy>>,
) -> (anyhow::Result<()>, Vec<HeliosEvent>) {
    run_command_with_mode(cmd, true, fw, state, shared_network, policy, shared_policy).await
}

async fn run_command_with_mode(
    cmd: OrchestratorCmd,
    dry_run: bool,
    fw: &dyn FirewallBackend,
    state: TunnelState,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    policy: &mut FirewallPolicy,
    shared_policy: &Arc<RwLock<FirewallPolicy>>,
) -> (anyhow::Result<()>, Vec<HeliosEvent>) {
    let (events, mut received) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);
    let wg = helios_wireguard::DryRunBackend::new();
    let shared_state = Arc::new(RwLock::new(state));
    let result = handle_external_cmd(
        cmd,
        shared_network,
        dry_run,
        &wg,
        &shared_state,
        &events,
        fw,
        policy,
        &internal_tx,
        shared_policy,
        // TPM disabled: none of these commands rotates the gateway key.
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await;
    let mut emitted = Vec::new();
    while let Ok(event) = received.try_recv() {
        emitted.push(event);
    }
    (result, emitted)
}

async fn run_observed_command(
    cmd: OrchestratorCmd,
    state: TunnelState,
    network: &Arc<RwLock<NetworkConfig>>,
    firewall: &dyn FirewallBackend,
    policy: &mut FirewallPolicy,
    shared_policy: &Arc<RwLock<FirewallPolicy>>,
) -> (
    anyhow::Result<()>,
    Vec<HeliosEvent>,
    Arc<RwLock<TunnelState>>,
    helios_wireguard::DryRunBackend,
) {
    let (events, mut received) = broadcast::channel(16);
    let (internal_tx, _internal_rx) = mpsc::channel(4);
    let wireguard = helios_wireguard::DryRunBackend::new();
    let shared_state = Arc::new(RwLock::new(state));
    let result = handle_external_cmd(
        cmd,
        network,
        true,
        &wireguard,
        &shared_state,
        &events,
        firewall,
        policy,
        &internal_tx,
        shared_policy,
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await;
    let mut emitted = Vec::new();
    while let Ok(event) = received.try_recv() {
        emitted.push(event);
    }
    (result, emitted, shared_state, wireguard)
}

#[tokio::test]
async fn connect_command_applies_connecting_firewall_state_while_wireguard_starts() {
    let network = Arc::new(RwLock::new(configured_network()));
    let mut policy = network.read().await.firewall_policy();
    let shared_policy = Arc::new(RwLock::new(policy.clone()));
    let firewall = TransitionFirewall {
        states: std::sync::Mutex::new(Vec::new()),
        refuse_state: None,
    };

    let (result, events, state, wireguard) = run_observed_command(
        OrchestratorCmd::Connect,
        TunnelState::Down,
        &network,
        &firewall,
        &mut policy,
        &shared_policy,
    )
    .await;

    result.expect("connection command succeeds in dry-run");
    assert!(wireguard.is_up());
    assert_eq!(*state.read().await, TunnelState::Connecting);
    assert!(state.read().await.kill_switch_engaged());
    assert_eq!(
        *firewall
            .states
            .lock()
            .unwrap_or_else(|error| error.into_inner()),
        [TunnelState::Connecting],
        "the firewall backend must receive the fail-closed connecting state"
    );
    assert!(events.iter().any(|event| matches!(
        event,
        HeliosEvent::Log { message, .. }
            if message == "Connection requested via the web interface"
    )));
}

#[tokio::test]
async fn captive_portal_acknowledgement_is_noop_unless_the_portal_is_active() {
    let network = Arc::new(RwLock::new(configured_network()));
    let mut policy = network.read().await.firewall_policy();
    policy.captive_portal_gateway = Some("192.0.2.1".into());
    let shared_policy = Arc::new(RwLock::new(policy.clone()));

    let (result, events, state, wireguard) = run_observed_command(
        OrchestratorCmd::AcknowledgeCaptivePortal,
        TunnelState::Down,
        &network,
        &DryRunBackend,
        &mut policy,
        &shared_policy,
    )
    .await;
    result.expect("acknowledging an absent portal is harmless");
    assert_eq!(*state.read().await, TunnelState::Down);
    assert!(!wireguard.is_up());
    assert!(events.is_empty());

    let mut policy = network.read().await.firewall_policy();
    policy.captive_portal_gateway = Some("192.0.2.1".into());
    let shared_policy = Arc::new(RwLock::new(policy.clone()));
    let (result, events, state, wireguard) = run_observed_command(
        OrchestratorCmd::AcknowledgeCaptivePortal,
        TunnelState::CaptivePortal,
        &network,
        &DryRunBackend,
        &mut policy,
        &shared_policy,
    )
    .await;

    result.expect("active portal acknowledgement reconnects");
    assert_eq!(*state.read().await, TunnelState::Connecting);
    assert!(state.read().await.kill_switch_engaged());
    assert!(wireguard.is_up());
    assert_eq!(policy.captive_portal_gateway, None);
    assert!(events.iter().any(|event| matches!(
        event,
        HeliosEvent::Log { message, .. }
            if message == "Captive portal acknowledged — attempting to reconnect…"
    )));
}

#[tokio::test]
async fn gateway_key_rotation_refusal_keeps_the_running_identity() {
    let network = Arc::new(RwLock::new(configured_network()));
    let original_key = network.read().await.wg_private_key.expose().to_string();
    let mut policy = network.read().await.firewall_policy();
    let shared_policy = Arc::new(RwLock::new(policy.clone()));
    let new_key = aether::SecretString::new(PRIVATE_KEY);

    let (result, events) = run_command(
        OrchestratorCmd::UpdateGatewayKey(new_key),
        &DryRunBackend,
        TunnelState::Down,
        &network,
        &mut policy,
        &shared_policy,
    )
    .await;

    result.expect("rotation refusal is reported without stopping the command loop");
    assert_eq!(network.read().await.wg_private_key.expose(), original_key);
    assert!(matches!(
        events.as_slice(),
        [HeliosEvent::Log { level, message }]
            if level == "error" && message.contains("no TPM secret available")
    ));
}

#[tokio::test]
async fn set_mss_clamp_command_syncs_only_when_the_backend_accepts_it() {
    let network = Arc::new(RwLock::new(configured_network()));
    let mut policy = network.read().await.firewall_policy();
    policy.mss_clamp = None;
    let shared_policy = Arc::new(RwLock::new(policy.clone()));

    let (result, events) = run_command(
        OrchestratorCmd::SetMssClamp(1380),
        &DryRunBackend,
        TunnelState::Up,
        &network,
        &mut policy,
        &shared_policy,
    )
    .await;
    result.expect("capable dry-run backend accepts clamp");
    assert_eq!(policy.mss_clamp, Some(1380));
    assert_eq!(shared_policy.read().await.mss_clamp, Some(1380));
    assert!(events.is_empty());

    let running = policy.clone();
    let shared_policy = Arc::new(RwLock::new(running.clone()));
    let unsupported = UnsupportedMssFirewall {
        applied: AtomicBool::new(false),
    };
    let (result, events) = run_command(
        OrchestratorCmd::SetMssClamp(1360),
        &unsupported,
        TunnelState::Up,
        &network,
        &mut policy,
        &shared_policy,
    )
    .await;
    result.expect("unsupported clamp is a reported no-op");
    assert_eq!(policy, running);
    assert_eq!(*shared_policy.read().await, running);
    assert!(matches!(
        events.as_slice(),
        [HeliosEvent::Log { level, message }]
            if level == "warn" && message.contains("does not support clamping")
    ));
    assert!(!unsupported.applied.load(Ordering::Relaxed));
}

/// The one error log the refusal emitted, and nothing else: in particular no
/// `SplitTunnelChanged` announcing a list that is not in force.
fn single_error(events: &[HeliosEvent]) -> &str {
    match events {
        [HeliosEvent::Log { level, message }] if level == "error" => message,
        other => panic!("expected one error log, got {other:?}"),
    }
}

fn policy_with_split_tunnel(cidrs: &[&str]) -> FirewallPolicy {
    let mut policy = configured_network().firewall_policy();
    policy.split_tunnel_cidrs = cidrs.iter().map(|cidr| cidr.to_string()).collect();
    policy
}

/// An invalid CIDR is refused in every state, not only in `Up` where the
/// ruleset reads it: accepted while down, it would stop the orchestrator at
/// the next promotion instead.
#[tokio::test]
async fn an_invalid_split_tunnel_cidr_keeps_the_running_policy() {
    for state in [TunnelState::Up, TunnelState::Down] {
        let running = policy_with_split_tunnel(&["192.168.1.0/24"]);
        let mut policy = running.clone();
        let shared_policy = Arc::new(RwLock::new(running.clone()));
        let shared_network = Arc::new(RwLock::new(configured_network()));

        let (result, events) = run_command(
            OrchestratorCmd::SetSplitTunnel(vec!["192.168.1.0/24".into(), "fd00::/129".into()]),
            &DryRunBackend,
            state,
            &shared_network,
            &mut policy,
            &shared_policy,
        )
        .await;

        result.unwrap_or_else(|error| panic!("{state:?}: the loop must continue: {error:#}"));
        assert_eq!(policy, running, "{state:?}");
        assert_eq!(*shared_policy.read().await, running, "{state:?}");
        let message = single_error(&events);
        assert!(message.contains("split_tunnel_cidrs[1]"), "{message}");
    }
}

/// The backend refusing a valid list leaves the previous one in force, and the
/// orchestrator still takes the next command.
#[tokio::test]
async fn a_split_tunnel_list_the_backend_refuses_keeps_the_running_policy() {
    let running = policy_with_split_tunnel(&["192.168.1.0/24"]);
    let mut policy = running.clone();
    let shared_policy = Arc::new(RwLock::new(running.clone()));
    let shared_network = Arc::new(RwLock::new(configured_network()));
    let requested = vec!["10.0.0.0/8".to_string(), "fd00:1::/64".to_string()];

    let (result, events) = run_command(
        OrchestratorCmd::SetSplitTunnel(requested.clone()),
        &RefusingFirewall,
        TunnelState::Up,
        &shared_network,
        &mut policy,
        &shared_policy,
    )
    .await;

    result.expect("the loop must continue");
    assert_eq!(policy, running);
    assert_eq!(*shared_policy.read().await, running);
    let message = single_error(&events);
    assert!(message.contains("refused by the test backend"), "{message}");

    let (result, events) = run_command(
        OrchestratorCmd::SetSplitTunnel(requested.clone()),
        &DryRunBackend,
        TunnelState::Up,
        &shared_network,
        &mut policy,
        &shared_policy,
    )
    .await;

    result.expect("a valid list applies");
    assert_eq!(policy.split_tunnel_cidrs, requested);
    assert_eq!(shared_policy.read().await.split_tunnel_cidrs, requested);
    assert!(matches!(
        events.as_slice(),
        [HeliosEvent::SplitTunnelChanged { cidrs }] if *cidrs == requested
    ));
}

/// A reload whose policy the firewall refuses is not applied at all — neither
/// the policy nor the rest of the configuration — and the loop continues.
#[tokio::test]
async fn a_reload_the_firewall_refuses_keeps_the_running_configuration() {
    // Refused by the kernel, whose transaction leaves the former rules: the
    // state is not announced again, so nothing else is asked of it either.
    let shared_network = Arc::new(RwLock::new(configured_network()));
    let running = configured_network().firewall_policy();
    let mut policy = running.clone();
    let shared_policy = Arc::new(RwLock::new(running.clone()));
    let mut incoming = configured_network();
    incoming.split_tunnel_cidrs = vec!["10.0.0.0/8".into()];
    incoming.peers[0].name = "renamed".into();
    let (result, events) = run_command(
        OrchestratorCmd::LoadNetworkConfig(Box::new(incoming), Default::default()),
        &RefusingFirewall,
        TunnelState::Up,
        &shared_network,
        &mut policy,
        &shared_policy,
    )
    .await;
    result.expect("the loop must continue");
    assert_eq!(*shared_network.read().await, configured_network());
    assert_eq!(policy, running);
    assert_eq!(*shared_policy.read().await, running);
    let message = single_error(&events);
    assert!(message.contains("refused by the test backend"), "{message}");

    // Refused before the kernel is asked anything.
    let mut incoming = configured_network();
    incoming.split_tunnel_cidrs = vec!["10.0.0.0/33".into()];
    incoming.peers[0].name = "renamed".into();
    let firewall = TransitionFirewall {
        states: std::sync::Mutex::new(Vec::new()),
        refuse_state: None,
    };

    let (result, events) = run_command(
        OrchestratorCmd::LoadNetworkConfig(Box::new(incoming), Default::default()),
        &firewall,
        TunnelState::Down,
        &shared_network,
        &mut policy,
        &shared_policy,
    )
    .await;

    result.expect("the loop must continue");
    assert_eq!(*shared_network.read().await, configured_network());
    assert_eq!(policy, running);
    assert_eq!(*shared_policy.read().await, running);
    // The only event: a state change would be another one.
    let message = single_error(&events);
    assert!(message.contains("split_tunnel_cidrs[0]"), "{message}");
    assert!(
        firewall
            .states
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_empty(),
        "the kernel was given rules for a refused configuration"
    );
}

#[tokio::test]
async fn reloading_local_services_adds_and_removes_rules_while_the_tunnel_stays_up() {
    let running = configured_network();
    let shared_network = Arc::new(RwLock::new(running.duplicate()));
    let wireguard = helios_wireguard::DryRunBackend::new();
    let (iface, peers) = wg_config(&running, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    wireguard
        .up(&iface, &peers)
        .await
        .expect("initial interface");

    let service = aether::LocalService {
        name: "operator-vault".into(),
        iface: "vault0".into(),
        host: "10.88.7.17".parse().unwrap(),
        peer: "10.88.7.18".parse().unwrap(),
        port: 9443,
    };
    for expected in [vec![service], Vec::new()] {
        let mut incoming = running.duplicate();
        incoming.local_services.clone_from(&expected);
        let (result, events, policy, state, shared_policy) =
            reload_on_live_tunnel(&shared_network, incoming, &wireguard, &DryRunBackend).await;

        result.expect("local services can be reloaded on a live tunnel");
        assert_eq!(shared_network.read().await.local_services, expected);
        let mut expected_policy = running.firewall_policy();
        expected_policy.local_services = expected;
        assert_eq!(policy, expected_policy);
        assert_eq!(*shared_policy.read().await, expected_policy);
        assert_eq!(*state.read().await, TunnelState::Up);
        assert_eq!(
            wireguard.peers().await.unwrap()[0].public_key_b64(),
            PEER_KEY
        );
        assert!(wireguard.is_up());
        assert!(matches!(
            events.as_slice(),
            [HeliosEvent::Log { level, message }]
                if level == "info" && message == "Network configuration applied"
        ));
    }
}

// ─── IPv6 on the data plane (`ADRESSAGE-IPV6.md` §6.1, §6.2) ─────────────────

const PREFIX: &str = "fd3c:91a2:7e04::1/64";
const PEER_VIP_V6: &str = "fd3c:91a2:7e04::2/128";

fn addresses_and_allowed_ips(
    network: &NetworkConfig,
    ipv6: &Ipv6TunnelStatus,
) -> (Vec<String>, Vec<String>) {
    let (iface, peers) = wg_config(network, ipv6).expect("projection");
    (iface.addresses, peers[0].allowed_ips.clone())
}

/// Criterion 6: without `wg_address_v6`, nothing changes — whatever the
/// status says, since no status can conjure a prefix the file does not have.
#[test]
fn a_gateway_without_a_prefix_projects_exactly_the_ipv4_data_plane() {
    let network = configured_network();
    for ipv6 in [
        Ipv6TunnelStatus::NotConfigured,
        Ipv6TunnelStatus::Installed,
        Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::TunnelMtuTooSmall {
            tunnel_mtu: 1200,
            minimum: 1280,
        }),
    ] {
        let (iface, peers) = wg_config(&network, &ipv6).expect("projection");
        assert_eq!(iface.addresses, ["100.64.0.1/10"], "{ipv6:?}");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].allowed_ips, ["100.64.1.2/32"], "{ipv6:?}");
    }
    assert_eq!(
        ipv6_installability(&network, 576, std::path::Path::new("/nonexistent")),
        Ipv6TunnelStatus::NotConfigured,
        "a gateway without a prefix is not degraded, and nothing is read for it"
    );
}

/// Criterion 7: exactly `{v4/32, v6/128}` per peer and `[wg_address,
/// prefix::1/64]` on the interface.
#[test]
fn an_installed_prefix_adds_exactly_one_host_per_family() {
    let (addresses, allowed) =
        addresses_and_allowed_ips(&dual_stack_network(), &Ipv6TunnelStatus::Installed);
    assert_eq!(addresses, ["100.64.0.1/10", PREFIX]);
    assert_eq!(allowed, ["100.64.1.2/32", PEER_VIP_V6]);
}

/// A peer admitted before the gateway had a prefix keeps its IPv4 alone
/// (§8): the projection adds nothing it was not given.
#[test]
fn a_peer_without_an_ipv6_vip_keeps_its_ipv4_alone() {
    let mut network = dual_stack_network();
    network.peers[0].address_v6 = None;
    let (addresses, allowed) = addresses_and_allowed_ips(&network, &Ipv6TunnelStatus::Installed);
    assert_eq!(addresses, ["100.64.0.1/10", PREFIX]);
    assert_eq!(allowed, ["100.64.1.2/32"]);
}

/// Criterion 8, projection half: unavailable means absent from the interface
/// *and* from every `AllowedIPs`, or the data plane would contradict itself.
#[test]
fn an_unavailable_prefix_is_neither_on_the_interface_nor_in_allowed_ips() {
    let unavailable = Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::DisabledByKernel {
        setting: "net.ipv6.conf.all.disable_ipv6".into(),
    });
    let (addresses, allowed) = addresses_and_allowed_ips(&dual_stack_network(), &unavailable);
    assert_eq!(addresses, ["100.64.0.1/10"]);
    assert_eq!(allowed, ["100.64.1.2/32"]);
}

/// The VIP routing receives the prefix — and so runs `ip -6` at all — only
/// when the bring-up installed it.
#[test]
fn only_an_installed_prefix_reaches_the_vip_routing() {
    let network = dual_stack_network();
    assert_eq!(
        installed_prefix(&network, &Ipv6TunnelStatus::Installed),
        network.wg_address_v6
    );
    assert_eq!(
        installed_prefix(&network, &Ipv6TunnelStatus::NotConfigured),
        None
    );
    assert_eq!(
        installed_prefix(
            &network,
            &Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::NoKernelSupport {
                path: "/proc/sys/net/ipv6/conf/all/disable_ipv6".into(),
            })
        ),
        None
    );
    assert_eq!(
        installed_prefix(&configured_network(), &Ipv6TunnelStatus::Installed),
        None
    );
}

/// A kernel `conf` directory with the two settings the decision reads.
fn ipv6_conf(all: &str, default: &str) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("tempdir");
    for (scope, value) in [("all", all), ("default", default)] {
        std::fs::create_dir(directory.path().join(scope)).expect("scope directory");
        std::fs::write(directory.path().join(scope).join("disable_ipv6"), value).expect("setting");
    }
    directory
}

#[test]
fn ipv6_is_installable_on_a_wide_enough_tunnel_with_ipv6_enabled() {
    let conf = ipv6_conf("0\n", "0\n");
    assert_eq!(
        ipv6_installability(&dual_stack_network(), 1420, conf.path()),
        Ipv6TunnelStatus::Installed
    );
    assert_eq!(
        ipv6_installability(&dual_stack_network(), 1280, conf.path()),
        Ipv6TunnelStatus::Installed,
        "1280 is the IPv6 minimum itself, not below it"
    );
}

#[test]
fn a_tunnel_below_1280_bytes_cannot_carry_ipv6() {
    let conf = ipv6_conf("0\n", "0\n");
    assert_eq!(
        ipv6_installability(&dual_stack_network(), 1279, conf.path()),
        Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::TunnelMtuTooSmall {
            tunnel_mtu: 1279,
            minimum: 1280,
        })
    );
}

#[test]
fn disable_ipv6_for_new_or_all_interfaces_is_named() {
    for (all, default, scope) in [("1\n", "0\n", "all"), ("0\n", "1\n", "default")] {
        let conf = ipv6_conf(all, default);
        assert_eq!(
            ipv6_installability(&dual_stack_network(), 1420, conf.path()),
            Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::DisabledByKernel {
                setting: format!("net.ipv6.conf.{scope}.disable_ipv6"),
            })
        );
    }
}

#[test]
fn a_kernel_without_an_ipv6_stack_is_named() {
    let directory = tempfile::tempdir().expect("tempdir");
    let status = ipv6_installability(&dual_stack_network(), 1420, directory.path());
    assert!(
        matches!(
            &status,
            Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::NoKernelSupport { path })
                if path.ends_with("disable_ipv6")
        ),
        "{status:?}"
    );
}

/// What a bring-up left behind: the interface, the peers, the published
/// status and the events.
struct BringUp {
    wireguard: helios_wireguard::DryRunBackend,
    state: Arc<RwLock<TunnelState>>,
    ipv6: Ipv6TunnelStatus,
    events: Vec<HeliosEvent>,
}

async fn bring_up(
    network: &NetworkConfig,
    candidate: Ipv6TunnelStatus,
    wireguard: helios_wireguard::DryRunBackend,
) -> anyhow::Result<BringUp> {
    let state = Arc::new(RwLock::new(TunnelState::Down));
    let shared_ipv6 = Arc::new(RwLock::new(Ipv6TunnelStatus::default()));
    let (event_tx, mut received) = broadcast::channel(32);
    connect_with_ipv6(
        network,
        candidate,
        &wireguard,
        &state,
        &event_tx,
        &DryRunBackend,
        &network.firewall_policy(),
        true,
        &shared_ipv6,
    )
    .await?;
    let mut events = Vec::new();
    while let Ok(event) = received.try_recv() {
        events.push(event);
    }
    let ipv6 = shared_ipv6.read().await.clone();
    Ok(BringUp {
        wireguard,
        state,
        ipv6,
        events,
    })
}

fn warnings(events: &[HeliosEvent]) -> Vec<&str> {
    events
        .iter()
        .filter_map(|event| match event {
            HeliosEvent::Log { level, message } if level == "warn" => Some(message.as_str()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn an_installed_prefix_reaches_the_interface_and_the_peers() {
    let up = bring_up(
        &dual_stack_network(),
        Ipv6TunnelStatus::Installed,
        helios_wireguard::DryRunBackend::new(),
    )
    .await
    .unwrap();

    assert_eq!(
        up.wireguard.interface_addresses(),
        ["100.64.0.1/10", PREFIX]
    );
    assert_eq!(
        up.wireguard.peers().await.unwrap()[0].allowed_ips,
        ["100.64.1.2/32", PEER_VIP_V6]
    );
    assert_eq!(up.ipv6, Ipv6TunnelStatus::Installed);
    assert!(warnings(&up.events).is_empty(), "{:?}", up.events);
}

/// Criterion 8: a prefix that cannot be installed leaves an IPv4-only
/// gateway, says why on the event stream, and publishes the reason.
#[tokio::test]
async fn a_tunnel_too_narrow_for_ipv6_starts_ipv4_only_and_says_so() {
    let reason = Ipv6Unavailable::TunnelMtuTooSmall {
        tunnel_mtu: 1200,
        minimum: 1280,
    };
    let up = bring_up(
        &dual_stack_network(),
        Ipv6TunnelStatus::Unavailable(reason.clone()),
        helios_wireguard::DryRunBackend::new(),
    )
    .await
    .unwrap();

    assert_eq!(up.wireguard.interface_addresses(), ["100.64.0.1/10"]);
    assert_eq!(
        up.wireguard.peers().await.unwrap()[0].allowed_ips,
        ["100.64.1.2/32"]
    );
    assert_eq!(up.ipv6, Ipv6TunnelStatus::Unavailable(reason));
    let warned = warnings(&up.events);
    assert!(
        warned
            .iter()
            .any(|message| message.contains("IPv6 not installed") && message.contains("1280")),
        "{warned:?}"
    );
    assert!(up.state.read().await.kill_switch_engaged());
}

/// Criterion 8, kernel half: the address the pre-checks could not foresee is
/// refused at bring-up; the half-configured interface is replaced by an
/// IPv4-only one, and the refusal is published verbatim.
#[tokio::test]
async fn a_kernel_refusing_the_ipv6_address_leaves_an_ipv4_only_gateway() {
    let up = bring_up(
        &dual_stack_network(),
        Ipv6TunnelStatus::Installed,
        helios_wireguard::DryRunBackend::without_ipv6(),
    )
    .await
    .unwrap();

    assert!(up.wireguard.is_up());
    assert_eq!(up.wireguard.interface_addresses(), ["100.64.0.1/10"]);
    assert_eq!(
        up.wireguard.peers().await.unwrap()[0].allowed_ips,
        ["100.64.1.2/32"]
    );
    match &up.ipv6 {
        Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::AddressRefused { address, detail }) => {
            assert_eq!(address, PREFIX);
            assert!(detail.contains("IPv6 is disabled"), "{detail}");
        }
        other => panic!("expected AddressRefused, got {other:?}"),
    }
    assert!(
        warnings(&up.events)
            .iter()
            .any(|message| message.contains("IPv6 not installed")),
        "{:?}",
        up.events
    );
    assert!(up.state.read().await.kill_switch_engaged());
}

/// If the kernel also refuses the IPv4-only retry, startup fails closed and
/// retains both failures in the diagnostic instead of reporting degradation.
#[tokio::test]
async fn a_failed_ipv4_only_retry_keeps_the_kill_switch_engaged() {
    let network = dual_stack_network();
    let wireguard = helios_wireguard::DryRunBackend::without_ipv6_or_retry();
    let state = Arc::new(RwLock::new(TunnelState::Down));
    let ipv6 = Arc::new(RwLock::new(Ipv6TunnelStatus::default()));
    let (events, _) = broadcast::channel(16);

    let error = connect_with_ipv6(
        &network,
        Ipv6TunnelStatus::Installed,
        &wireguard,
        &state,
        &events,
        &DryRunBackend,
        &network.firewall_policy(),
        true,
        &ipv6,
    )
    .await
    .expect_err("a refused IPv4-only retry must fail startup");

    let message = format!("{error:#}");
    assert!(message.contains("IPv4-only retry refused"), "{message}");
    assert!(message.contains("IPv6 is disabled"), "{message}");
    assert!(state.read().await.kill_switch_engaged());
    assert_eq!(*ipv6.read().await, Ipv6TunnelStatus::default());
}

/// Only a kernel-side refusal is retried: a configuration the backend
/// refuses before touching anything fails the start, as it always did.
#[tokio::test]
async fn a_refusal_that_is_not_the_kernels_is_not_retried_without_ipv6() {
    let mut network = dual_stack_network();
    network.peers[0].public_key = "AAAA".into();

    let error = bring_up(
        &network,
        Ipv6TunnelStatus::Installed,
        helios_wireguard::DryRunBackend::new(),
    )
    .await
    .err()
    .expect("an invalid peer key must fail the bring-up");

    assert!(
        error
            .to_string()
            .contains("bringing up the WireGuard interface"),
        "{error:#}"
    );
    assert!(!format!("{error:#}").contains("without IPv6"), "{error:#}");
}

/// The PSK path projects the peers again: it must keep the families the
/// bring-up installed, no more and no fewer.
#[tokio::test]
async fn a_psk_installation_keeps_the_installed_families() {
    for (ipv6, expected) in [
        (
            Ipv6TunnelStatus::Installed,
            vec!["100.64.1.2/32", PEER_VIP_V6],
        ),
        (
            Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::DisabledByKernel {
                setting: "net.ipv6.conf.all.disable_ipv6".into(),
            }),
            vec!["100.64.1.2/32"],
        ),
    ] {
        let mut network = dual_stack_network();
        network.peers[0].preshared_key = None;
        let shared = Arc::new(RwLock::new(network));
        let wireguard = helios_wireguard::DryRunBackend::new();

        request_installation_with(&shared, &wireguard, PEER_KEY, ipv6.clone())
            .await
            .expect("the installation must succeed");

        assert_eq!(
            wireguard.peers().await.unwrap()[0].allowed_ips,
            expected,
            "{ipv6:?}"
        );
    }
}

/// `heliosd status` names the prefix and, when it cannot be installed here,
/// the degraded start and its reason.
#[test]
fn the_status_command_describes_the_ipv6_outcome() {
    assert_eq!(
        describe_ipv6(&configured_network(), Ipv6TunnelStatus::NotConfigured),
        "not configured"
    );
    assert_eq!(
        describe_ipv6(&dual_stack_network(), Ipv6TunnelStatus::Installed),
        format!("{PREFIX} (installable on this host)")
    );
    let degraded = describe_ipv6(
        &dual_stack_network(),
        Ipv6TunnelStatus::Unavailable(Ipv6Unavailable::TunnelMtuTooSmall {
            tunnel_mtu: 1200,
            minimum: 1280,
        }),
    );
    assert!(degraded.starts_with(PREFIX), "{degraded}");
    assert!(degraded.contains("IPv4-only"), "{degraded}");
    assert!(degraded.contains("1200"), "{degraded}");
}

/// A `network.toml` the `Down` ruleset accepts but `Up` would refuse stops
/// the start, naming the entry, instead of the first promotion.
#[test]
fn a_policy_that_does_not_compile_refuses_the_start() {
    let mut network = dual_stack_network();
    network.split_tunnel_cidrs = vec!["192.168.10.0/24".into(), "fd12:3456:789a::/48".into()];
    check_startup_policy(&network).unwrap();

    network.split_tunnel_cidrs.push("10.0.0.0/33".into());
    let refusal = format!("{:#}", check_startup_policy(&network).unwrap_err());
    assert!(refusal.contains("split_tunnel_cidrs[2]"), "{refusal}");

    let mut network = configured_network();
    network.allow_ssh_from = vec!["fd00::/129".into()];
    let refusal = format!("{:#}", check_startup_policy(&network).unwrap_err());
    assert!(refusal.contains("allow_ssh_from[0]"), "{refusal}");
}

// ─── `wan_iface = "auto"` following the kernel (`uplinks`) ───────────────────

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| name.to_string()).collect()
}

/// An adapter plugged in after startup is proposed once, and adopted as the
/// running set once applied; nothing is proposed while the kernel agrees.
#[test]
fn a_new_uplink_is_proposed_once_then_owned() {
    let mut tracker = UplinkTracker::new(names(&["eth0"]));
    let running = names(&["eth0"]);
    assert_eq!(
        tracker.step(&running, Some(names(&["eth0"]))),
        UplinkStep::Unchanged
    );

    let grown = names(&["eth0", "usb0"]);
    assert_eq!(
        tracker.step(&running, Some(grown.clone())),
        UplinkStep::Propose(grown.clone())
    );
    // Pending: not sent a second time.
    assert_eq!(
        tracker.step(&running, Some(grown.clone())),
        UplinkStep::Unchanged
    );
    // Applied by the main loop: it is now the watcher's own list.
    assert_eq!(
        tracker.step(&grown, Some(grown.clone())),
        UplinkStep::Unchanged
    );
    // Unplugged again: the set shrinks the same way.
    assert_eq!(
        tracker.step(&grown, Some(names(&["eth0"]))),
        UplinkStep::Propose(names(&["eth0"]))
    );
}

/// The kernel reordering two admitted links changes no rule: nothing is sent.
#[test]
fn a_preference_change_alone_rebuilds_nothing() {
    let running = names(&["eth0", "wlan0"]);
    let mut tracker = UplinkTracker::new(running.clone());
    assert_eq!(
        tracker.step(&running, Some(names(&["wlan0", "eth0"]))),
        UplinkStep::Unchanged
    );
}

/// Every cable out: the running set stays, it is not emptied.
#[test]
fn no_usable_uplink_keeps_the_running_set() {
    let running = names(&["eth0"]);
    let mut tracker = UplinkTracker::new(running.clone());
    assert_eq!(tracker.step(&running, None), UplinkStep::Unchanged);
}

/// A list the firewall refused is not proposed again on every tick, but a
/// different one is, and the kernel going back to the running set clears it.
#[test]
fn a_refused_set_is_not_retried_until_the_kernel_moves() {
    let running = names(&["eth0"]);
    let mut tracker = UplinkTracker::new(running.clone());
    let refused = names(&["eth0", "usb0"]);
    assert_eq!(
        tracker.step(&running, Some(refused.clone())),
        UplinkStep::Propose(refused.clone())
    );
    assert_eq!(
        tracker.step(&running, Some(refused.clone())),
        UplinkStep::Unchanged
    );
    assert_eq!(
        tracker.step(&running, Some(names(&["eth0"]))),
        UplinkStep::Unchanged
    );
    assert_eq!(
        tracker.step(&running, Some(refused.clone())),
        UplinkStep::Propose(refused)
    );
}

/// The operator naming the interfaces explicitly takes the list over.
#[test]
fn an_explicit_list_set_since_startup_stops_the_watcher() {
    let mut tracker = UplinkTracker::new(names(&["eth0"]));
    assert_eq!(
        tracker.step(&names(&["enp3s0"]), Some(names(&["eth0", "usb0"]))),
        UplinkStep::Relinquish
    );
}

async fn refresh(
    previous: &[&str],
    next: &[&str],
    fw: &dyn FirewallBackend,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    policy: &mut FirewallPolicy,
    shared_policy: &Arc<RwLock<FirewallPolicy>>,
) -> Vec<HeliosEvent> {
    let (events, mut received) = broadcast::channel(8);
    refresh_wan_ifaces(
        names(previous),
        names(next),
        shared_network,
        &Arc::new(RwLock::new(TunnelState::Up)),
        &events,
        fw,
        policy,
        shared_policy,
    )
    .await;
    let mut emitted = Vec::new();
    while let Ok(event) = received.try_recv() {
        emitted.push(event);
    }
    emitted
}

/// An accepted refresh moves the configuration, the policy and its published
/// copy together.
#[tokio::test]
async fn a_refreshed_uplink_set_is_applied_to_the_firewall() {
    let shared_network = Arc::new(RwLock::new(configured_network()));
    let mut policy = configured_network().firewall_policy();
    let shared_policy = Arc::new(RwLock::new(policy.clone()));

    let events = refresh(
        &["eth0"],
        &["eth0", "usb0"],
        &DryRunBackend,
        &shared_network,
        &mut policy,
        &shared_policy,
    )
    .await;

    let expected = names(&["eth0", "usb0"]);
    assert_eq!(shared_network.read().await.wan_ifaces, expected);
    assert_eq!(policy.wan_ifaces, expected);
    assert_eq!(shared_policy.read().await.wan_ifaces, expected);
    assert!(matches!(
        events.as_slice(),
        [HeliosEvent::Log { level, .. }] if level == "info"
    ));
}

/// A ruleset the firewall refuses leaves the running one, and its interfaces,
/// in force.
#[tokio::test]
async fn a_refused_uplink_set_keeps_the_running_firewall() {
    let shared_network = Arc::new(RwLock::new(configured_network()));
    let running = configured_network().firewall_policy();
    let mut policy = running.clone();
    let shared_policy = Arc::new(RwLock::new(running.clone()));

    let events = refresh(
        &["eth0"],
        &["eth0", "usb0"],
        &RefusingFirewall,
        &shared_network,
        &mut policy,
        &shared_policy,
    )
    .await;

    assert_eq!(*shared_network.read().await, configured_network());
    assert_eq!(policy, running);
    assert_eq!(*shared_policy.read().await, running);
    let message = single_error(&events);
    assert!(message.contains("refused by the test backend"), "{message}");
}

/// A reload that changed the list between the observation and the apply wins:
/// the refresh is dropped, not written over it.
#[tokio::test]
async fn a_refresh_based_on_a_stale_list_is_dropped() {
    // `NetworkConfig` is not `Clone` (it carries secrets): built twice.
    let network = || {
        let mut network = configured_network();
        network.wan_ifaces = names(&["enp3s0"]);
        network
    };
    let shared_network = Arc::new(RwLock::new(network()));
    let running = network().firewall_policy();
    let mut policy = running.clone();
    let shared_policy = Arc::new(RwLock::new(running.clone()));

    let events = refresh(
        &["eth0"],
        &["eth0", "usb0"],
        &DryRunBackend,
        &shared_network,
        &mut policy,
        &shared_policy,
    )
    .await;

    assert_eq!(*shared_network.read().await, network());
    assert_eq!(policy, running);
    assert!(events.is_empty());
}

/// The API path cannot reach it: only the uplink watcher, in-process, sends it.
#[tokio::test]
async fn an_uplink_refresh_on_the_external_channel_is_ignored() {
    let shared_network = Arc::new(RwLock::new(configured_network()));
    let running = configured_network().firewall_policy();
    let mut policy = running.clone();
    let shared_policy = Arc::new(RwLock::new(running.clone()));

    let (result, _) = run_command(
        OrchestratorCmd::RefreshWanIfaces {
            previous: names(&["eth0"]),
            next: names(&["eth0", "usb0"]),
        },
        &DryRunBackend,
        TunnelState::Up,
        &shared_network,
        &mut policy,
        &shared_policy,
    )
    .await;

    result.expect("the loop must continue");
    assert_eq!(*shared_network.read().await, configured_network());
    assert_eq!(policy, running);
}

/// The handshake poller is the only source allowed to promote the state; an
/// API-originated copy of the internal command cannot change it.
#[tokio::test]
async fn an_inferred_tunnel_state_on_the_external_channel_is_ignored() {
    let network = configured_network();
    let shared_network = Arc::new(RwLock::new(network.duplicate()));
    let state = Arc::new(RwLock::new(TunnelState::Connecting));
    let running = network.firewall_policy();
    let mut policy = running.clone();
    let shared_policy = Arc::new(RwLock::new(running.clone()));
    let (events, mut received) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);

    handle_external_cmd(
        OrchestratorCmd::TunnelStateInferred(TunnelState::Up),
        &shared_network,
        true,
        &helios_wireguard::DryRunBackend::new(),
        &state,
        &events,
        &DryRunBackend,
        &mut policy,
        &internal_tx,
        &shared_policy,
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await
    .expect("an untrusted internal command is ignored");

    assert_eq!(*state.read().await, TunnelState::Connecting);
    assert_eq!(policy, running);
    assert_eq!(*shared_policy.read().await, running);
    assert!(
        received.try_recv().is_err(),
        "the ignored internal command emits no state event"
    );
}

/// Hands the main loop the poller's inference while the gateway is in `state`
/// over `wg`. Returns what the state became and the states the firewall was
/// given.
async fn infer(
    state: TunnelState,
    inferred: TunnelState,
    wg: &dyn WireguardBackend,
) -> (TunnelState, Vec<TunnelState>) {
    let shared = Arc::new(RwLock::new(state));
    let firewall = TrackingFirewall::accepting();
    let applied = apply_inferred_state(
        inferred,
        wg,
        &shared,
        &broadcast::channel(8).0,
        &firewall,
        &configured_network().firewall_policy(),
    )
    .await
    .expect("an inference is applied or set aside");
    let reached = *shared.read().await;
    assert_eq!(applied, reached != state, "{state:?}: {inferred:?}");
    (reached, firewall.applied_states())
}

async fn interface_with(handshakes: bool) -> helios_wireguard::DryRunBackend {
    let wg = if handshakes {
        helios_wireguard::DryRunBackend::with_handshakes()
    } else {
        helios_wireguard::DryRunBackend::new()
    };
    let (iface, peers) =
        wg_config(&configured_network(), &Ipv6TunnelStatus::NotConfigured).expect("projection");
    wg.up(&iface, &peers).await.expect("dry-run bring-up");
    wg
}

/// The poller's inference waits in a queue: a disconnection handled first left
/// it to promote a gateway that has no tunnel any more, with the relay open and
/// nothing left to observe that would close it.
#[tokio::test]
async fn an_inference_overtaken_by_another_state_is_set_aside() {
    let wg = interface_with(true).await;
    for state in [
        TunnelState::Down,
        TunnelState::Failed,
        TunnelState::CaptivePortal,
    ] {
        for inferred in [TunnelState::Up, TunnelState::Connecting] {
            assert_eq!(
                infer(state, inferred, &wg).await,
                (state, Vec::new()),
                "{state:?}: {inferred:?}"
            );
        }
    }
    // Nor does it ever carry a state no handshake can lead to.
    for inferred in [
        TunnelState::Down,
        TunnelState::Failed,
        TunnelState::CaptivePortal,
    ] {
        assert_eq!(
            infer(TunnelState::Connecting, inferred, &wg).await,
            (TunnelState::Connecting, Vec::new()),
            "{inferred:?}"
        );
    }
}

/// A disconnection then a connection: the state is `connecting` again, but the
/// handshake that was seen belongs to an interface that no longer exists.
#[tokio::test]
async fn an_inference_from_a_previous_interface_does_not_promote_the_next_one() {
    let connecting = (TunnelState::Connecting, Vec::new());
    let anew = interface_with(false).await;
    assert_eq!(
        infer(TunnelState::Connecting, TunnelState::Up, &anew).await,
        connecting
    );
    let gone = interface_with(true).await;
    gone.down().await.expect("dry-run teardown");
    assert_eq!(
        infer(TunnelState::Connecting, TunnelState::Up, &gone).await,
        connecting
    );
    // What cannot be read is no handshake.
    let unread = ObservedPeersBackend { peers: None };
    assert_eq!(
        infer(TunnelState::Connecting, TunnelState::Up, &unread).await,
        connecting
    );
}

/// The two transitions of SDD-ETA-01 the poller drives.
#[tokio::test]
async fn an_inference_the_running_state_admits_is_applied_to_the_firewall() {
    let wg = interface_with(true).await;
    assert_eq!(
        infer(TunnelState::Connecting, TunnelState::Up, &wg).await,
        (TunnelState::Up, vec![TunnelState::Up])
    );
    // Closing asks nothing of the data plane.
    let silent = ObservedPeersBackend { peers: None };
    assert_eq!(
        infer(TunnelState::Up, TunnelState::Connecting, &silent).await,
        (TunnelState::Connecting, vec![TunnelState::Connecting])
    );
}

fn new_clock() -> Arc<std::sync::Mutex<Option<(TunnelState, Instant)>>> {
    Arc::new(std::sync::Mutex::new(None))
}

fn held_state(clock: &std::sync::Mutex<Option<(TunnelState, Instant)>>) -> Option<TunnelState> {
    clock.lock().unwrap().map(|(state, _)| state)
}

async fn settle_until(
    clock: &std::sync::Mutex<Option<(TunnelState, Instant)>>,
    expected: TunnelState,
) {
    for _ in 0..200 {
        if held_state(clock) == Some(expected) {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the clock never held {expected:?}");
}

#[test]
fn record_state_stamps_a_change_and_keeps_a_repeat() {
    let clock = new_clock();
    record_state(&clock, TunnelState::Down);

    record_state(&clock, TunnelState::Up);
    let up = clock.lock().unwrap().unwrap().1;
    assert_eq!(held_state(&clock), Some(TunnelState::Up));

    // Up -> Up: the first stamp of the period is what the uptime counts from.
    record_state(&clock, TunnelState::Up);
    assert_eq!(clock.lock().unwrap().unwrap().1, up);

    // Up -> Down restamps.
    record_state(&clock, TunnelState::Down);
    assert_eq!(held_state(&clock), Some(TunnelState::Down));
    assert!(clock.lock().unwrap().unwrap().1 >= up);
}

#[tokio::test]
async fn state_clock_follows_the_announced_transitions() {
    let (event_tx, _) = broadcast::channel::<HeliosEvent>(8);
    let shared = Arc::new(RwLock::new(TunnelState::Down));
    let clock = new_clock();
    spawn_state_clock(&event_tx, Arc::clone(&shared), Arc::clone(&clock));

    event_tx
        .send(HeliosEvent::StateChanged {
            state: TunnelState::Down,
        })
        .unwrap();
    settle_until(&clock, TunnelState::Down).await;

    event_tx
        .send(HeliosEvent::StateChanged {
            state: TunnelState::Up,
        })
        .unwrap();
    settle_until(&clock, TunnelState::Up).await;

    event_tx
        .send(HeliosEvent::StateChanged {
            state: TunnelState::Down,
        })
        .unwrap();
    settle_until(&clock, TunnelState::Down).await;
}

#[tokio::test]
async fn state_clock_reads_the_shared_state_after_a_lag() {
    // Capacity 1: the second send overwrites the first before the task runs,
    // so the task sees `Lagged` and must take the state from the shared lock.
    let (event_tx, _) = broadcast::channel::<HeliosEvent>(1);
    let shared = Arc::new(RwLock::new(TunnelState::Up));
    let clock = new_clock();
    spawn_state_clock(&event_tx, Arc::clone(&shared), Arc::clone(&clock));

    for _ in 0..3 {
        let _ = event_tx.send(HeliosEvent::Log {
            level: "info".into(),
            message: "filler".into(),
        });
    }
    settle_until(&clock, TunnelState::Up).await;
}

/// D-17: a publication retires exactly the peers it takes off the data plane.
#[test]
fn a_publication_retires_only_the_peers_it_drops() {
    let running = configured_network();
    let mut without = configured_network();
    without.peers.clear();

    assert_eq!(
        commands::dropped_peers(&running, &without),
        vec![PEER_KEY.to_string()],
        "a removal retires the peer"
    );
    assert!(
        commands::dropped_peers(&without, &running).is_empty(),
        "a readmission retires nothing"
    );
    assert!(
        commands::dropped_peers(&running, &running).is_empty(),
        "an unchanged configuration retires nothing"
    );
}

/// Publishes `network` through the command handler, against a data plane that
/// is down: only the publication itself is under test.
async fn publish(
    network: NetworkConfig,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
    negotiation: Option<&crate::key_negotiation::GatewayHandler>,
) {
    let published: Vec<String> = network
        .peers
        .iter()
        .map(|peer| peer.public_key.clone())
        .collect();
    // Read before the call: the publication takes the write lock.
    let basis = admission_epochs.publication_basis(&*shared_network.read().await, None);
    within(publish_over(
        &helios_wireguard::DryRunBackend::new(),
        &Arc::new(RwLock::new(TunnelState::Down)),
        (network, basis),
        shared_network,
        admission_epochs,
        negotiation,
    ))
    .await
    .expect("publication");
    let running: Vec<String> = shared_network
        .read()
        .await
        .peers
        .iter()
        .map(|peer| peer.public_key.clone())
        .collect();
    assert_eq!(running, published, "the configuration must be published");
}

/// Applies one publication, a configuration with the epochs its sender saw,
/// against `wg`.
async fn publish_over(
    wg: &dyn WireguardBackend,
    state: &Arc<RwLock<TunnelState>>,
    (network, basis): (NetworkConfig, aether::PublicationBasis),
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
    negotiation: Option<&crate::key_negotiation::GatewayHandler>,
) -> anyhow::Result<()> {
    let (events, _) = broadcast::channel(8);
    publish_logged(
        wg,
        state,
        (network, basis),
        shared_network,
        admission_epochs,
        negotiation,
        &events,
    )
    .await
}

/// [`publish_over`], with the events it emits sent to `events`.
async fn publish_logged(
    wg: &dyn WireguardBackend,
    state: &Arc<RwLock<TunnelState>>,
    (network, basis): (NetworkConfig, aether::PublicationBasis),
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
    negotiation: Option<&crate::key_negotiation::GatewayHandler>,
    events: &broadcast::Sender<HeliosEvent>,
) -> anyhow::Result<()> {
    let (internal_tx, _internal_rx) = mpsc::channel(1);
    let mut policy = shared_network.read().await.firewall_policy();
    let shared_policy = Arc::new(RwLock::new(policy.clone()));
    handle_external_cmd(
        OrchestratorCmd::LoadNetworkConfig(Box::new(network), basis),
        shared_network,
        true,
        wg,
        state,
        events,
        &DryRunBackend,
        &mut policy,
        &internal_tx,
        &shared_policy,
        &helios_tpm::BootDecision::Disabled,
        &helios_tpm::TpmSettings::default(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &ConsoleFeeds::default(),
        admission_epochs,
        negotiation,
        &mut Default::default(),
    )
    .await
}

/// §11.1 priority 1 (D-72): the publication that drops a peer records its
/// retirement, so a readmission published right after it starts from an empty
/// slot even though no sweep ran in between.
#[tokio::test]
async fn a_published_removal_retires_the_peer_before_its_readmission() {
    let gateway = within(crate::key_negotiation::tests::CommittedGateway::new()).await;
    let shared_network = gateway.network();
    let mut removal = shared_network.read().await.duplicate();
    let mut readmission = removal.duplicate();
    removal.peers.clear();
    readmission.peers[0].preshared_key = None;

    within(publish(
        removal,
        &shared_network,
        gateway.epochs(),
        Some(gateway.handler()),
    ))
    .await;
    within(publish(
        readmission,
        &shared_network,
        gateway.epochs(),
        Some(gateway.handler()),
    ))
    .await;

    assert!(
        within(gateway.sweep_leaves_an_empty_slot()).await,
        "the committed slot of the old admission survived its removal"
    );
}

/// Fails the test, instead of hanging it, when an expected step never comes:
/// a refused write can make the handler send a request nobody serves.
async fn within<T>(step: impl std::future::Future<Output = T>) -> T {
    time::timeout(Duration::from_secs(10), step)
        .await
        .expect("the expected step must complete")
}

/// Publishes a removal and a readmission, then applies `request`, as the
/// unbiased `select!` may order them. The readmitted peer must be untouched.
async fn assert_refused_after_readmission(
    gateway: &crate::key_negotiation::tests::InterceptedGateway,
    request: InstallPskRequest,
) {
    let shared_network = gateway.network();
    let mut removal = shared_network.read().await.duplicate();
    let mut readmission = removal.duplicate();
    removal.peers.clear();
    readmission.peers[0].preshared_key = None;
    publish(
        removal,
        &shared_network,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;
    publish(
        readmission,
        &shared_network,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;

    let wireguard = RecordingWireguard::default();
    let (events, _) = broadcast::channel(8);
    within(install_peer_psk(
        request,
        &shared_network,
        gateway.epochs(),
        &wireguard,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &events,
    ))
    .await;

    assert_eq!(
        shared_network.read().await.peers[0].preshared_key,
        None,
        "the readmitted peer received a PSK of its old admission"
    );
    assert!(
        wireguard
            .configured
            .lock()
            .expect("recorded peers")
            .is_empty(),
        "a PSK of the old admission reached the data plane"
    );
}

#[tokio::test]
async fn a_candidate_of_a_retired_admission_is_refused() {
    let mut gateway = crate::key_negotiation::tests::InterceptedGateway::new();
    let preparation = gateway.spawn_prepare();
    let candidate = within(gateway.installs.recv())
        .await
        .expect("candidate request");

    assert_refused_after_readmission(&gateway, candidate).await;
    assert!(!within(preparation).await.expect("preparation task"));
}

#[tokio::test]
async fn a_restore_of_a_retired_admission_is_refused() {
    let mut gateway = crate::key_negotiation::tests::InterceptedGateway::new();
    let preparation = gateway.spawn_prepare();
    let candidate = within(gateway.installs.recv())
        .await
        .expect("candidate request");
    let (events, _) = broadcast::channel(8);
    within(install_peer_psk(
        candidate,
        &gateway.network(),
        gateway.epochs(),
        &helios_wireguard::DryRunBackend::new(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &events,
    ))
    .await;
    assert!(within(preparation).await.expect("preparation task"));
    let rollback = gateway.spawn_rollback();
    let restore = within(gateway.installs.recv())
        .await
        .expect("restore request");

    assert_refused_after_readmission(&gateway, restore).await;
    within(rollback).await.expect("rollback task");
}

/// An API state over `network`, with the PSK requests handed to the test.
fn provisioning_state(network: NetworkConfig) -> (AppState, mpsc::Receiver<InstallPskRequest>) {
    let policy = network.firewall_policy();
    let (events, _) = broadcast::channel(8);
    let (commands, _) = mpsc::channel(1);
    let (installs, requests) = mpsc::channel(8);
    let state = AppState::new(
        Arc::new(RwLock::new(network)),
        true,
        Arc::new(RwLock::new(TunnelState::Connecting)),
        events,
        commands,
        installs,
        Arc::new(RwLock::new(policy)),
    );
    (state, requests)
}

/// Runs the provisioning route for the test peer, as Orion calls it.
fn spawn_provisioning(state: &AppState) -> tokio::task::JoinHandle<Result<(), u16>> {
    use aether::enroll::{ProvisionRequest, NONCE_LEN, PROTOCOL_VERSION};
    use aether::pq::{Kem as _, MlKem1024Kem};

    let (_, kem_public_key) = MlKem1024Kem::generate().expect("client KEM key");
    let request = ProvisionRequest {
        protocol_version: PROTOCOL_VERSION,
        client_wg_public_key: PEER_KEY.into(),
        kem_public_key,
        client_nonce: [42; NONCE_LEN],
    };
    let state = state.clone();
    tokio::spawn(async move {
        helios_api::provision::provision(
            axum::extract::State(state),
            None,
            helios_api::body::SafeJson(request),
        )
        .await
        .map(drop)
        .map_err(|(status, _)| status.as_u16())
    })
}

async fn apply_request(
    request: InstallPskRequest,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
) {
    let (events, _) = broadcast::channel(8);
    within(install_peer_psk(
        request,
        shared_network,
        admission_epochs,
        &helios_wireguard::DryRunBackend::new(),
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &events,
    ))
    .await;
}

async fn remove_and_readmit(
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
    negotiation: Option<&crate::key_negotiation::GatewayHandler>,
) {
    let mut removal = shared_network.read().await.duplicate();
    let mut readmission = removal.duplicate();
    removal.peers.clear();
    readmission.peers[0].preshared_key = None;
    publish(removal, shared_network, admission_epochs, negotiation).await;
    publish(readmission, shared_network, admission_epochs, negotiation).await;
}

/// §11.1: the other sender of PSK requests. This gateway runs no negotiation
/// service, so the admission must be tracked without one.
#[tokio::test]
async fn a_provisioning_request_of_a_retired_admission_is_refused() {
    let (state, mut requests) = provisioning_state(network_without_psk());
    let provisioning = spawn_provisioning(&state);
    let request = within(requests.recv()).await.expect("provisioning request");

    remove_and_readmit(&state.network, &state.admission_epochs, None).await;
    apply_request(request, &state.network, &state.admission_epochs).await;

    assert_eq!(
        state.network.read().await.peers[0].preshared_key,
        None,
        "the readmitted peer received a PSK of its old admission"
    );
    assert_eq!(
        within(provisioning).await.expect("provisioning task"),
        Err(503)
    );
}

#[tokio::test]
async fn a_readmitted_peer_is_provisioned_again() {
    let (state, mut requests) = provisioning_state(network_without_psk());
    remove_and_readmit(&state.network, &state.admission_epochs, None).await;

    let provisioning = spawn_provisioning(&state);
    let request = within(requests.recv()).await.expect("provisioning request");
    apply_request(request, &state.network, &state.admission_epochs).await;

    assert_eq!(
        within(provisioning).await.expect("provisioning task"),
        Ok(())
    );
    assert!(state.network.read().await.peers[0].preshared_key.is_some());
}

/// A restore carries the epoch of its reservation. The epoch moves here with
/// no retirement mark, so the rollback still runs and emits its request.
#[tokio::test]
async fn a_restore_carries_the_epoch_of_its_reservation() {
    let mut gateway = crate::key_negotiation::tests::InterceptedGateway::new();
    let preparation = gateway.spawn_prepare();
    let candidate = within(gateway.installs.recv())
        .await
        .expect("candidate request");
    let reserved = candidate.admission_epoch;
    apply_request(candidate, &gateway.network(), gateway.epochs()).await;
    assert!(within(preparation).await.expect("preparation task"));

    gateway
        .epochs()
        .advance(&[crate::key_negotiation::tests::client_key().to_string()]);
    let rollback = gateway.spawn_rollback();
    let restore = within(gateway.installs.recv())
        .await
        .expect("restore request");

    assert_eq!(restore.admission_epoch, reserved);
    drop(restore);
    within(rollback).await.expect("rollback task");
}

#[tokio::test]
async fn a_readmitted_peer_negotiates_again() {
    let mut gateway = crate::key_negotiation::tests::InterceptedGateway::new();
    let shared_network = gateway.network();
    remove_and_readmit(&shared_network, gateway.epochs(), Some(gateway.handler())).await;

    let preparation = gateway.spawn_prepare();
    let candidate = within(gateway.installs.recv())
        .await
        .expect("candidate request");
    apply_request(candidate, &shared_network, gateway.epochs()).await;

    assert!(within(preparation).await.expect("preparation task"));
    assert!(shared_network.read().await.peers[0].preshared_key.is_some());
}

/// A change made while the daemon loads the file is older than nothing: the
/// stamp the watcher starts from is the one taken before the load (D-107).
#[test]
fn the_stamp_is_taken_before_the_load() {
    let directory = tempfile::tempdir().expect("temporary configuration directory");
    let path = directory.path().join("network.toml");
    crate::with_network_config_test(&path, || {
        std::fs::write(&path, "before").expect("network.toml");

        let (stamp, ()) = behind_stamp(|| {
            std::fs::write(&path, "changed during the load").expect("rewrite");
        });

        assert_ne!(stamp, config_stamp());
    });
}

/// A removal, or the retirement of an identity, does not wait for the
/// firewall: what else the publication changes stays unapplied.
#[tokio::test]
async fn a_removal_is_applied_when_the_firewall_refuses_the_publication() {
    for identity_change in [false, true] {
        let shared = Arc::new(RwLock::new(configured_network()));
        let epochs = AdmissionEpochs::default();
        let wireguard = RecordingWireguard::default();
        let (iface, peers) =
            wg_config(&*shared.read().await, &Ipv6TunnelStatus::NotConfigured).expect("projection");
        wireguard
            .up(&iface, &peers)
            .await
            .expect("dry-run bring-up");
        let mut published = shared.read().await.duplicate();
        let key = published.peers[0].public_key.clone();
        let basis = epochs.publication_basis(&published, None);
        if identity_change {
            published.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));
        } else {
            published.peers.clear();
        }
        let internet = published.allow_client_internet;
        published.allow_client_internet = !internet;
        let mut policy = shared.read().await.firewall_policy();
        let shared_policy = Arc::new(RwLock::new(policy.clone()));
        let in_force = policy.clone();
        let (events, _) = broadcast::channel(8);
        let (internal_tx, _internal_rx) = mpsc::channel(1);

        handle_external_cmd(
            OrchestratorCmd::LoadNetworkConfig(Box::new(published), basis),
            &shared,
            true,
            &wireguard,
            &Arc::new(RwLock::new(TunnelState::Connecting)),
            &events,
            &RefusingFirewall,
            &mut policy,
            &internal_tx,
            &shared_policy,
            &helios_tpm::BootDecision::Disabled,
            &helios_tpm::TpmSettings::default(),
            &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
            &ConsoleFeeds::default(),
            &epochs,
            None,
            &mut Default::default(),
        )
        .await
        .expect("publication");

        let synced = wireguard.synced.lock().expect("recorded syncs").clone();
        assert_eq!(synced.last().map(Vec::len), Some(0), "{identity_change}");
        let running = shared.read().await;
        assert!(running.peers.is_empty(), "{identity_change}");
        assert_eq!(running.allow_client_internet, internet);
        assert_eq!(epochs.current(&key), 1, "{identity_change}");
        assert_eq!(policy, in_force, "{identity_change}");
        assert_eq!(*shared_policy.read().await, in_force, "{identity_change}");
    }
}
