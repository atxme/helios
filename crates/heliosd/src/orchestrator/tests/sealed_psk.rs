//! The sealed static-PSK table follows the admission of the peers (D-76).

use super::*;
use aether::key_negotiation::ProtectionMode;
use std::path::{Path, PathBuf};

const OLD_PSK: &str = "cHNrLW9mLXRoZS1vbGQtYWRtaXNzaW9uLi4uLi4uLi4=";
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
    debts: SealedPskDebts,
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
            debts: Default::default(),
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
    async fn publish(&mut self, network: NetworkConfig) -> Vec<String> {
        self.publish_through(network, &DryRunBackend).await
    }

    /// As `publish`, under the firewall `firewall`.
    async fn publish_through(
        &mut self,
        network: NetworkConfig,
        firewall: &dyn FirewallBackend,
    ) -> Vec<String> {
        network.save_redacted().expect("network.toml");
        let (events, mut received) = broadcast::channel(32);
        let (internal_tx, _internal_rx) = mpsc::channel(1);
        let mut policy = self.running.read().await.firewall_policy();
        let shared_policy = Arc::new(RwLock::new(policy.clone()));
        let basis = self
            .epochs
            .publication_basis(&*self.running.read().await, None);
        within(handle_external_cmd(
            OrchestratorCmd::LoadNetworkConfig(Box::new(network), basis),
            &self.running,
            true,
            &self.wireguard,
            &Arc::new(RwLock::new(TunnelState::Connecting)),
            &events,
            firewall,
            &mut policy,
            &internal_tx,
            &shared_policy,
            &helios_tpm::BootDecision::Disabled,
            &helios_tpm::TpmSettings::default(),
            &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
            &ConsoleFeeds::default(),
            &self.epochs,
            None,
            &mut self.debts,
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
    async fn readmit(&mut self, peer: &aether::WgPeer) -> Vec<String> {
        let mut network = self.copy().await;
        let mut peer = peer.duplicate();
        peer.preshared_key = None;
        network.peers.push(peer);
        self.publish(network).await
    }
}

/// The table's lock as another writer holds it, taken without the code under
/// test.
fn lock_of_the_table() -> std::fs::File {
    let mut name = table_path().into_os_string();
    name.push(".lock");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(name)
        .expect("lock file");
    file.try_lock().expect("free");
    file
}

/// A purge that cannot have the table to itself writes nothing, keeps the
/// removal, and is retried by the next publication (D-98).
#[tokio::test]
async fn a_purge_of_a_locked_table_is_reported_and_retried() {
    if run_isolated("a_purge_of_a_locked_table_is_reported_and_retried") {
        return;
    }
    let mut gateway = Gateway::new(configured_network());
    let held = lock_of_the_table();
    let mut removal = gateway.copy().await;
    removal.peers.clear();

    let errors = gateway.publish(removal).await;

    assert!(
        errors
            .iter()
            .any(|error| error.contains("table not purged")),
        "{errors:?}"
    );
    assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK));
    assert!(gateway.running.read().await.peers.is_empty());

    drop(held);
    let unchanged = gateway.copy().await;
    assert!(gateway.publish(unchanged).await.is_empty());
    assert_eq!(sealed_psk(), None);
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
    crate::static_psk::adopt_from_config(
        &mut network,
        &table_path(),
        PRIVATE_KEY,
        &Default::default(),
    )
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
        let mut gateway = Gateway::new(configured_network());
        let peer = gateway.copy().await.peers[0].duplicate();
        let removal = match entry {
            "api" => {
                let mut network = gateway.copy().await;
                helios_provisioning::revoke(&mut network, &peer.name).expect("revocation");
                network
            }
            "cli" => {
                crate::commands::peer::peer_command(crate::PeerCommand::Remove {
                    name: peer.name.clone(),
                })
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

/// A start reads the file as it stands, which may be empty, misspelt or an old
/// backup: it removes nothing from the table.
#[test]
fn a_start_purges_nothing_from_the_sealed_table() {
    if run_isolated("a_start_purges_nothing_from_the_sealed_table") {
        return;
    }
    let mut table = crate::static_psk::StaticPskMap::default();
    table.insert(PEER_KEY, OLD_PSK.into());
    crate::static_psk::store(&table_path(), PRIVATE_KEY, &table).expect("sealed table");
    let misspelt = format!("[[peer]]\nname = \"poste-test\"\npublic_key = \"{PEER_KEY}\"\n");
    for file in [None, Some(""), Some("# no peer\n"), Some(misspelt.as_str())] {
        if let Some(content) = file {
            std::fs::write(NetworkConfig::path(), content).expect("network.toml");
        }
        let mut network = NetworkConfig::load().expect("network.toml");
        assert!(network.peers.is_empty(), "{file:?}");

        crate::static_psk::adopt_from_config(
            &mut network,
            &table_path(),
            PRIVATE_KEY,
            &Default::default(),
        )
        .expect("startup adoption");

        assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "{file:?}");
    }
}

/// Only a removal the daemon saw purges: an entry whose peer is in neither
/// configuration stays, whatever else the publication removes.
#[tokio::test]
async fn an_entry_of_neither_configuration_is_kept() {
    if run_isolated("an_entry_of_neither_configuration_is_kept") {
        return;
    }
    for removes in [false, true] {
        let mut gateway = Gateway::new(configured_network());
        let mut table = crate::static_psk::load(&table_path(), PRIVATE_KEY).expect("table");
        table.insert("never-seen", "psk-of-never-seen".into());
        crate::static_psk::store(&table_path(), PRIVATE_KEY, &table).expect("sealed table");
        let mut network = gateway.copy().await;
        if removes {
            network.peers.clear();
        } else {
            network.peers[0].name = "renamed".into();
        }

        gateway.publish(network).await;

        let table = crate::static_psk::load(&table_path(), PRIVATE_KEY).expect("table");
        assert!(table.get("never-seen").is_some(), "removes: {removes}");
        assert_eq!(table.get(PEER_KEY).is_none(), removes);
    }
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
        let mut gateway = Gateway::new(pinned());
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
/// would destroy it without return. So do added pins in a publication the
/// firewall refuses, which takes the peer off until the next one.
#[tokio::test]
async fn a_change_that_modifies_no_pin_keeps_the_sealed_psk() {
    if run_isolated("a_change_that_modifies_no_pin_keeps_the_sealed_psk") {
        return;
    }
    for (added_pins, refused) in [(false, false), (true, false), (true, true)] {
        let mut gateway = Gateway::new(configured_network());
        let mut network = gateway.copy().await;
        if added_pins {
            network.peers[0] = pinned().peers[0].duplicate();
        } else {
            network.peers[0].name = "renamed".into();
        }

        if refused {
            gateway.publish_through(network, &RefusingFirewall).await;
            assert!(gateway.running.read().await.peers.is_empty());
        } else {
            gateway.publish(network).await;
        }

        assert_eq!(
            sealed_psk().as_deref(),
            Some(OLD_PSK),
            "{added_pins} {refused}"
        );
    }
}

/// A modified pin in a publication the firewall refuses still purges: the
/// peer is removed, and readmitted under other certificates.
#[tokio::test]
async fn a_modified_pin_the_firewall_refuses_purges_the_sealed_psk() {
    if run_isolated("a_modified_pin_the_firewall_refuses_purges_the_sealed_psk") {
        return;
    }
    let mut gateway = Gateway::new(pinned());
    let mut network = gateway.copy().await;
    network.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));

    gateway.publish_through(network, &RefusingFirewall).await;

    assert!(gateway.running.read().await.peers.is_empty());
    assert_eq!(sealed_psk(), None);
}

/// The peer a refused firewall took off for added pins is in no running
/// configuration any more: its entry still follows what the operator asks next.
#[tokio::test]
async fn a_peer_set_aside_for_added_pins_is_purged_once_removed_or_repinned() {
    if run_isolated("a_peer_set_aside_for_added_pins_is_purged_once_removed_or_repinned") {
        return;
    }
    for next in ["same", "refused again", "repinned", "removed"] {
        let mut gateway = Gateway::new(configured_network());
        let mut asked = gateway.copy().await;
        asked.peers[0] = pinned().peers[0].duplicate();
        gateway
            .publish_through(asked.duplicate(), &RefusingFirewall)
            .await;
        assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "{next}");

        match next {
            "same" => {
                gateway.publish(asked.duplicate()).await;
                assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "{next}");
                // In service again: a removal is seen as any other.
                asked.peers.clear();
            }
            "refused again" => {
                gateway
                    .publish_through(asked.duplicate(), &RefusingFirewall)
                    .await;
                assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "{next}");
                asked.peers.clear();
            }
            "repinned" => {
                asked.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));
            }
            _ => asked.peers.clear(),
        }
        gateway.publish(asked).await;

        assert_eq!(sealed_psk(), None, "{next}");
    }
}

/// Neither waits for a firewall that still refuses.
#[tokio::test]
async fn a_peer_set_aside_is_purged_although_the_firewall_still_refuses() {
    if run_isolated("a_peer_set_aside_is_purged_although_the_firewall_still_refuses") {
        return;
    }
    for removed in [false, true] {
        let mut gateway = Gateway::new(configured_network());
        let mut asked = gateway.copy().await;
        asked.peers[0] = pinned().peers[0].duplicate();
        gateway
            .publish_through(asked.duplicate(), &RefusingFirewall)
            .await;
        assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK));
        if removed {
            asked.peers.clear();
        } else {
            asked.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));
        }

        gateway.publish_through(asked, &RefusingFirewall).await;

        assert_eq!(sealed_psk(), None, "removed: {removed}");
    }
}

/// A file may omit the admission identifier and the pins: the ones in use are
/// then kept, for a peer set aside as for any other.
#[tokio::test]
async fn a_peer_set_aside_keeps_its_psk_when_its_file_omits_its_admission() {
    const ADMISSION: &str = "0123456789abcdef0123456789abcdef";
    if run_isolated("a_peer_set_aside_keeps_its_psk_when_its_file_omits_its_admission") {
        return;
    }
    let mut network = configured_network();
    network.peers[0].admission_id = Some(ADMISSION.into());
    let mut gateway = Gateway::new(network);
    let mut asked = gateway.copy().await;
    asked.peers[0].admission_id = None;
    let without_pins = asked.duplicate();
    asked.peers[0] = pinned().peers[0].duplicate();
    gateway
        .publish_through(asked.duplicate(), &RefusingFirewall)
        .await;
    assert!(gateway.running.read().await.peers.is_empty());

    gateway.publish_through(asked, &RefusingFirewall).await;
    assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "the same file");

    gateway.publish(without_pins).await;
    assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "without the pins");
    let running = gateway.running.read().await;
    assert_eq!(running.peers[0].admission_id.as_deref(), Some(ADMISSION));
    // Refused, then taken out of the file: never in force.
    assert_eq!(running.peers[0].key_negotiation_certificate_sha256, None);
    assert_eq!(running.peers[0].key_negotiation_pq_certificate_sha256, None);
}

/// The refused pins may be moved to another peer: only one of the two holds
/// them (spec §3.3).
#[tokio::test]
async fn refused_pins_moved_to_another_peer_do_not_come_back() {
    const OTHER_KEY: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
    if run_isolated("refused_pins_moved_to_another_peer_do_not_come_back") {
        return;
    }
    let mut gateway = Gateway::new(configured_network());
    let without_pins = gateway.copy().await;
    let mut asked = without_pins.duplicate();
    asked.peers[0] = pinned().peers[0].duplicate();
    gateway.publish_through(asked, &RefusingFirewall).await;
    let mut moved = without_pins.duplicate();
    let mut other = pinned().peers[0].duplicate();
    other.name = "other".into();
    other.public_key = OTHER_KEY.into();
    other.address = "100.64.1.3/32".into();
    moved.peers.push(other);

    gateway.publish(moved).await;

    let running = gateway.running.read().await;
    let holders: Vec<_> = running
        .peers
        .iter()
        .filter(|peer| peer.key_negotiation_certificate_sha256.is_some())
        .map(|peer| peer.public_key.as_str())
        .collect();
    assert_eq!(running.peers.len(), 2);
    assert_eq!(holders, [OTHER_KEY]);
}

/// The removal stands when the table cannot be written, the failure is
/// reported, and the purge is retried even after the peer is admitted again.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_purge_is_reported_and_retried_after_the_readmission() {
    use std::os::unix::fs::PermissionsExt as _;

    if run_isolated("a_failed_purge_is_reported_and_retried_after_the_readmission") {
        return;
    }
    let mut gateway = Gateway::new(configured_network());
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
    // The readmission is applied although the purge still fails.
    assert!(!gateway.readmit(&peer).await.is_empty());
    assert_eq!(gateway.running.read().await.peers.len(), 1);
    assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK), "the write failed");

    mode(0o700).expect("writable directory");
    let mut next = gateway.copy().await;
    next.peers[0].name = "renamed".into();
    assert!(gateway.publish(next).await.is_empty());
    assert!(
        gateway.debts.unpurged.is_empty(),
        "a success settles the retry"
    );

    assert_eq!(sealed_psk(), None);
    assert_eq!(psk_after_restart(), None);
}

/// The file as `peer remove` then `peer add` leave it: the same key, name and
/// certificates, admitted again.
fn readmitted_in(network: &NetworkConfig) -> NetworkConfig {
    let mut network = network.duplicate();
    let peer = network.peers[0].duplicate();
    helios_provisioning::revoke(&mut network, &peer.name).expect("revocation");
    helios_provisioning::admit_with_key_negotiation(
        &mut network,
        &[],
        &peer.name,
        &peer.public_key,
        peer.admin,
        peer.key_negotiation_certificate_sha256.as_deref(),
        peer.key_negotiation_pq_certificate_sha256.as_deref(),
        ProtectionMode::MlKem,
    )
    .expect("admission");
    network
}

/// ECA-25: nothing purged the table while heliosd was stopped, and the peer is
/// back under the same certificates. Its old PSK is not.
#[test]
fn a_readmission_while_the_daemon_was_stopped_does_not_give_the_old_psk_back() {
    if run_isolated("a_readmission_while_the_daemon_was_stopped_does_not_give_the_old_psk_back") {
        return;
    }
    let gateway = Gateway::new(pinned());
    drop(gateway);
    assert_eq!(psk_after_restart().as_deref(), Some(OLD_PSK), "bound");
    let network = NetworkConfig::load().expect("network.toml");
    readmitted_in(&network)
        .save_redacted()
        .expect("network.toml");

    let psk = psk_after_restart().expect("not posed without a PSK");

    assert_ne!(psk, OLD_PSK);
    assert_eq!(
        sealed_psk().as_deref(),
        Some(OLD_PSK),
        "nothing is destroyed"
    );
}

/// The removal and the readmission seen by one look of the watcher: the
/// identifier tells them from a file that did not change.
#[tokio::test]
async fn a_removal_and_readmission_read_at_once_drop_the_old_psk() {
    if run_isolated("a_removal_and_readmission_read_at_once_drop_the_old_psk") {
        return;
    }
    let mut gateway = Gateway::new(pinned());
    let network = NetworkConfig::load().expect("network.toml");
    readmitted_in(&network)
        .save_redacted()
        .expect("network.toml");

    let merged = gateway.merged_from_file().await;
    assert!(gateway.publish(merged).await.is_empty());

    assert!(gateway.running.read().await.peers[0]
        .preshared_key
        .is_none());
    assert_eq!(gateway.epochs.current(PEER_KEY), 1, "a new admission");
    assert_eq!(sealed_psk(), None);
    assert_eq!(psk_after_restart(), None);
}

/// A file that omits the identifier says nothing about it, like one that omits
/// a pin: redeploying an older copy retires no peer.
#[tokio::test]
async fn a_file_without_the_identifier_changes_no_admission() {
    if run_isolated("a_file_without_the_identifier_changes_no_admission") {
        return;
    }
    let mut network = pinned();
    network.peers[0].admission_id = Some("0123456789abcdef".repeat(2));
    let mut gateway = Gateway::new(network);
    let mut file = NetworkConfig::load().expect("network.toml");
    assert!(file.peers[0].admission_id.is_some(), "persisted");
    file.peers[0].admission_id = None;
    file.save_redacted().expect("network.toml");

    let merged = gateway.merged_from_file().await;
    assert!(gateway.publish(merged).await.is_empty());

    let running = gateway.copy().await;
    assert!(running.peers[0].admission_id.is_some());
    assert_eq!(
        running.peers[0]
            .preshared_key
            .as_ref()
            .map(|psk| psk.expose()),
        Some(OLD_PSK)
    );
    assert_eq!(gateway.epochs.current(PEER_KEY), 0);
    assert_eq!(sealed_psk().as_deref(), Some(OLD_PSK));
}

/// D-140: a rotation seals the new identity, and the API must then take the
/// copy of the former one out of `network.toml`.
#[tokio::test]
async fn a_rotation_hands_the_identity_to_the_vault() {
    if run_isolated("a_rotation_hands_the_identity_to_the_vault") {
        return;
    }
    let directory = PathBuf::from(std::env::var_os("HELIOS_IDENTITY_DIR").expect("directory"));
    std::fs::create_dir_all(&directory).expect("identity directory");
    let inside = |name: &str| directory.join(name).to_string_lossy().into_owned();
    let settings = helios_tpm::TpmSettings {
        enabled: true,
        allow_provisioning: true,
        device: inside("no-tpm-device"),
        sealed_blob_path: inside("tpm-sealed.key"),
        ticket_path: inside("reseal-ticket.json"),
        update_window_marker_path: inside("update-window.marker"),
        simulated_counter_path: inside("simulated-nv-counter"),
        counter_status_path: inside("anti-rollback.json"),
        ..helios_tpm::TpmSettings::default()
    };
    #[cfg(feature = "tpm")]
    let Some(emulator) = crate::swtpm::Swtpm::start().expect("start isolated software TPM") else {
        eprintln!("[out of scope] missing swtpm or loopback for the rotation");
        return;
    };
    #[cfg(feature = "tpm")]
    let settings = helios_tpm::TpmSettings {
        device: emulator.tcti().to_owned(),
        ..settings
    };
    let boot = helios_tpm::BootController::unlock(&settings).expect("isolated TPM boot");
    let new_key = aether::wg::generate_keypair().expect("keypair").private_key;
    let running = Arc::new(RwLock::new(configured_network()));
    let mut policy = running.read().await.firewall_policy();
    let shared_policy = Arc::new(RwLock::new(policy.clone()));
    let (events, _received) = broadcast::channel(8);
    let (internal_tx, _internal_rx) = mpsc::channel(1);
    let feeds = ConsoleFeeds::default();

    handle_external_cmd(
        OrchestratorCmd::UpdateGatewayKey(new_key.duplicate()),
        &running,
        true,
        &helios_wireguard::DryRunBackend::new(),
        &Arc::new(RwLock::new(TunnelState::Down)),
        &events,
        &DryRunBackend,
        &mut policy,
        &internal_tx,
        &shared_policy,
        &boot,
        &settings,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &feeds,
        &AdmissionEpochs::default(),
        None,
        &mut Default::default(),
    )
    .await
    .expect("rotation");

    assert!(
        running.read().await.wg_private_key == new_key,
        "not rotated"
    );
    assert_eq!(feeds.identity_custody(), helios_api::IdentityCustody::Vault);
}
