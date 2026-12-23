//! The sealed static-PSK table follows the admission of the peers (D-76).

use super::*;
use aether::key_negotiation::ProtectionMode;
use std::path::Path;

const OLD_PSK: &str = "psk-of-the-old-admission";
const SCENARIO: &str = "HELIOSD_SEALED_PSK_SCENARIO";

/// The network file and the identity directory are process-wide environment
/// variables: each scenario runs in its own child process.
fn run_isolated(name: &str) -> bool {
    if std::env::var(SCENARIO).as_deref() == Ok(name) {
        return false;
    }
    let directory = tempfile::tempdir().expect("temporary directory");
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            &format!("orchestrator::tests::sealed_psk::{name}"),
            "--nocapture",
        ])
        .env(SCENARIO, name)
        .env(
            "HELIOS_NETWORK_CONFIG",
            directory.path().join("network.toml"),
        )
        .env("HELIOS_IDENTITY_DIR", directory.path().join("identity"))
        .output()
        .expect("isolated scenario starts");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("running 1 test"),
        "isolated {name} failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

/// A running gateway whose only peer has a static PSK, in memory and sealed.
struct Gateway {
    running: Arc<RwLock<NetworkConfig>>,
    epochs: AdmissionEpochs,
    wireguard: RecordingWireguard,
}

impl Gateway {
    fn new(mut network: NetworkConfig) -> Self {
        network.peers[0].preshared_key = Some(OLD_PSK.into());
        network.save_redacted().expect("network.toml");
        let mut table = crate::static_psk::StaticPskMap::default();
        table.insert(PEER_KEY, OLD_PSK.into());
        crate::static_psk::store(&table_path(), PRIVATE_KEY, &table).expect("sealed table");
        Self {
            running: Arc::new(RwLock::new(network)),
            epochs: AdmissionEpochs::default(),
            wireguard: RecordingWireguard::default(),
        }
    }

    /// A copy of the running configuration, as the API builds its publications.
    async fn copy(&self) -> NetworkConfig {
        self.running.read().await.duplicate()
    }

    /// What the watcher publishes for the file as it stands.
    async fn merged_from_file(&self) -> NetworkConfig {
        let mut merged = NetworkConfig::load().expect("network.toml");
        merged.adopt_runtime_secrets_from(&*self.running.read().await);
        merged
    }

    /// Persists and applies a publication; returns the error events.
    async fn publish(&self, network: NetworkConfig) -> Vec<String> {
        network.save_redacted().expect("network.toml");
        let (events, mut received) = broadcast::channel(32);
        let (internal_tx, _internal_rx) = mpsc::channel(1);
        let mut policy = self.running.read().await.firewall_policy();
        let shared_policy = Arc::new(RwLock::new(policy.clone()));
        within(handle_external_cmd(
            OrchestratorCmd::LoadNetworkConfig(Box::new(network), self.epochs.snapshot()),
            &self.running,
            true,
            &self.wireguard,
            &Arc::new(RwLock::new(TunnelState::Connecting)),
            &events,
            &DryRunBackend,
            &mut policy,
            &internal_tx,
            &shared_policy,
            &helios_tpm::BootDecision::Disabled,
            &helios_tpm::TpmSettings::default(),
            &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
            &ConsoleFeeds::default(),
            &self.epochs,
            None,
        ))
        .await
        .expect("publication");
        let mut errors = Vec::new();
        while let Ok(event) = received.try_recv() {
            if let HeliosEvent::Log { level, message } = event {
                if level == "error" {
                    errors.push(message);
                }
            }
        }
        errors
    }

    /// Admits the removed peer again, without a static PSK.
    async fn readmit(&self, peer: &aether::WgPeer) -> Vec<String> {
        let mut network = self.copy().await;
        let mut peer = peer.duplicate();
        peer.preshared_key = None;
        network.peers.push(peer);
        self.publish(network).await
    }
}

fn table_path() -> std::path::PathBuf {
    crate::static_psk::default_path()
}

fn sealed_psk() -> Option<String> {
    crate::static_psk::load(&table_path(), PRIVATE_KEY)
        .expect("sealed table")
        .get(PEER_KEY)
        .map(|psk| psk.expose().to_string())
}

/// What a restart puts in the slot of the peer, from the file and the table.
fn psk_after_restart() -> Option<String> {
    let mut network = NetworkConfig::load().expect("network.toml");
    network.wg_private_key = PRIVATE_KEY.into();
    crate::static_psk::adopt_from_config(&mut network, &table_path(), PRIVATE_KEY)
        .expect("startup adoption");
    network.peers[0]
        .preshared_key
        .as_ref()
        .map(|psk| psk.expose().to_string())
}

#[tokio::test]
async fn a_removal_by_any_entry_never_gives_the_old_psk_back() {
    if run_isolated("a_removal_by_any_entry_never_gives_the_old_psk_back") {
        return;
    }
    for entry in ["api", "cli", "file"] {
        let gateway = Gateway::new(configured_network());
        let peer = gateway.copy().await.peers[0].duplicate();
        let removal = match entry {
            "api" => {
                let mut network = gateway.copy().await;
                helios_provisioning::revoke(&mut network, &peer.name).expect("revocation");
                network
            }
            "cli" => {
                crate::commands::peer::peer_command(
                    NetworkConfig::load().expect("network.toml"),
                    crate::PeerCommand::Remove {
                        name: peer.name.clone(),
                    },
                )
                .expect("peer remove");
                gateway.merged_from_file().await
            }
            _ => {
                let mut network = NetworkConfig::load().expect("network.toml");
                network.peers.clear();
                network.save_redacted().expect("network.toml");
                gateway.merged_from_file().await
            }
        };

        assert!(gateway.publish(removal).await.is_empty(), "{entry}");
        assert_eq!(sealed_psk(), None, "{entry}: purged at the removal");
        gateway.readmit(&peer).await;

        assert_eq!(psk_after_restart(), None, "{entry}");
    }
}

#[tokio::test]
async fn a_removal_made_while_the_daemon_was_stopped_is_purged_at_startup() {
    if run_isolated("a_removal_made_while_the_daemon_was_stopped_is_purged_at_startup") {
        return;
    }
    drop(Gateway::new(configured_network()));
    let mut network = NetworkConfig::load().expect("network.toml");
    let peer = network.peers.remove(0);
    network.save_redacted().expect("network.toml");
    let mut restarted = network.duplicate();

    crate::static_psk::adopt_from_config(&mut restarted, &table_path(), PRIVATE_KEY)
        .expect("startup adoption");
    network.peers.push(peer);
    network.save_redacted().expect("network.toml");

    assert_eq!(sealed_psk(), None);
    assert_eq!(psk_after_restart(), None);
}

/// An absent file is not an admission list: it removes nobody.
#[test]
fn an_absent_network_file_purges_nothing() {
    if run_isolated("an_absent_network_file_purges_nothing") {
        return;
    }
    let mut table = crate::static_psk::StaticPskMap::default();
    table.insert(PEER_KEY, OLD_PSK.into());
    crate::static_psk::store(&table_path(), PRIVATE_KEY, &table).expect("sealed table");
    let mut network = NetworkConfig::load().expect("default configuration");

    crate::static_psk::adopt_from_config(&mut network, &table_path(), PRIVATE_KEY)
        .expect("startup adoption");

    assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK));
}

/// Both admission pins, so that a modification of either can be tried.
fn pinned() -> NetworkConfig {
    let mut network = configured_network();
    network.peers[0].key_negotiation_certificate_sha256 = Some("a".repeat(64));
    network.peers[0].key_negotiation_pq_certificate_sha256 = Some("b".repeat(64));
    network.peers[0].minimum_key_negotiation_mode = Some(ProtectionMode::StaticPsk);
    network
}

#[tokio::test]
async fn a_modified_pin_purges_the_sealed_psk() {
    if run_isolated("a_modified_pin_purges_the_sealed_psk") {
        return;
    }
    for pq in [false, true] {
        let gateway = Gateway::new(pinned());
        let mut network = gateway.copy().await;
        let peer = &mut network.peers[0];
        if pq {
            peer.key_negotiation_pq_certificate_sha256 = Some("c".repeat(64));
        } else {
            peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
        }

        gateway.publish(network).await;

        assert_eq!(sealed_psk(), None, "pq: {pq}");
        assert_eq!(psk_after_restart(), None, "pq: {pq}");
    }
}

/// Added pins and other settings keep the operator's static PSK: purging it
/// would destroy it without return.
#[tokio::test]
async fn a_change_that_modifies_no_pin_keeps_the_sealed_psk() {
    if run_isolated("a_change_that_modifies_no_pin_keeps_the_sealed_psk") {
        return;
    }
    for added_pins in [false, true] {
        let gateway = Gateway::new(configured_network());
        let mut network = gateway.copy().await;
        if added_pins {
            network.peers[0] = pinned().peers[0].duplicate();
        } else {
            network.peers[0].name = "renamed".into();
        }

        gateway.publish(network).await;

        assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "{added_pins}");
    }
}

/// The removal stands when the table cannot be written, the failure is
/// reported, and the next publication purges the entry.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_purge_is_reported_and_retried_at_the_readmission() {
    use std::os::unix::fs::PermissionsExt as _;

    if run_isolated("a_failed_purge_is_reported_and_retried_at_the_readmission") {
        return;
    }
    let gateway = Gateway::new(configured_network());
    let peer = gateway.copy().await.peers[0].duplicate();
    let directory = table_path()
        .parent()
        .map(Path::to_path_buf)
        .expect("identity directory");
    let mode = |mode| std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode));
    mode(0o500).expect("read-only directory");
    let mut removal = gateway.copy().await;
    removal.peers.clear();

    let errors = gateway.publish(removal).await;

    assert!(
        errors.iter().any(|error| error.contains("static PSK")),
        "{errors:?}"
    );
    assert!(errors.iter().all(|error| !error.contains(OLD_PSK)));
    assert!(gateway.running.read().await.peers.is_empty());
    assert_eq!(gateway.epochs.current(PEER_KEY), 1);
    assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "the write failed");
    // A restart before any repair refills nobody: the peer is not admitted.
    let mut restarted = NetworkConfig::load().expect("network.toml");
    crate::static_psk::adopt_from_config(&mut restarted, &table_path(), PRIVATE_KEY)
        .expect("a failed purge does not stop the adoption");

    mode(0o700).expect("writable directory");
    assert!(gateway.readmit(&peer).await.is_empty());

    assert_eq!(sealed_psk(), None);
    assert_eq!(psk_after_restart(), None);
}
