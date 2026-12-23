//! What a publication does to the secrets and the admission of the peers it
//! carries (V5 spec §11.1).

use super::*;
use std::collections::HashMap;

/// A publication: the configuration and the epochs its sender saw.
type Publication = (NetworkConfig, HashMap<String, u64>);

/// A publication built now from the running configuration.
async fn built_from(
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
) -> Publication {
    let running = shared_network.read().await;
    (running.duplicate(), admission_epochs.snapshot())
}

/// A data plane that is up and carries the running peers.
async fn brought_up(shared_network: &Arc<RwLock<NetworkConfig>>) -> RecordingWireguard {
    let wireguard = RecordingWireguard::default();
    // The interface of a complete configuration, the peers under test: the
    // negotiation fixtures declare no interface of their own.
    let (iface, _) = wg_config(&configured_network(), &Ipv6TunnelStatus::NotConfigured);
    let (_, peers) = wg_config(
        &*shared_network.read().await,
        &Ipv6TunnelStatus::NotConfigured,
    );
    wireguard
        .up(&iface, &peers)
        .await
        .expect("dry-run bring-up");
    wireguard
}

async fn apply(
    wireguard: &RecordingWireguard,
    publication: Publication,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
    negotiation: Option<&crate::key_negotiation::GatewayHandler>,
) {
    within(publish_over(
        wireguard,
        &Arc::new(RwLock::new(TunnelState::Connecting)),
        publication,
        shared_network,
        admission_epochs,
        negotiation,
    ))
    .await
    .expect("publication");
}

fn synced(wireguard: &RecordingWireguard) -> Vec<Vec<(String, Option<String>)>> {
    wireguard.synced.lock().expect("recorded syncs").clone()
}

fn carried(psk: Option<&str>) -> Vec<(String, Option<String>)> {
    vec![(PEER_KEY.to_string(), psk.map(str::to_string))]
}

async fn running_psk(shared_network: &Arc<RwLock<NetworkConfig>>) -> Option<String> {
    shared_network.read().await.peers[0]
        .preshared_key
        .as_ref()
        .map(|psk| psk.expose().to_string())
}

/// A removal and a readmission still queued behind it: the readmission was
/// built from a configuration that held the old PSK, either copied whole (the
/// peer routes) or adopted over the file's view (the route and the watcher).
#[tokio::test]
async fn a_stale_publication_does_not_restore_a_retired_psk() {
    for adopted in [false, true] {
        let shared = Arc::new(RwLock::new(configured_network()));
        let epochs = AdmissionEpochs::default();
        let wireguard = brought_up(&shared).await;
        let (mut removal, seen) = built_from(&shared, &epochs).await;
        removal.peers.clear();
        let (mut readmission, _) = built_from(&shared, &epochs).await;
        if adopted {
            readmission.peers[0].preshared_key = None;
            readmission.adopt_runtime_secrets_from(&*shared.read().await);
        }
        assert!(readmission.peers[0].preshared_key.is_some());

        apply(&wireguard, (removal, seen.clone()), &shared, &epochs, None).await;
        apply(&wireguard, (readmission, seen), &shared, &epochs, None).await;

        assert_eq!(running_psk(&shared).await, None, "adopted: {adopted}");
        assert_eq!(synced(&wireguard).last(), Some(&carried(None)));
    }
}

/// A stale publication does not displace the PSK of the current admission
/// either.
#[tokio::test]
async fn a_stale_publication_keeps_the_psk_of_the_current_admission() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let stale = built_from(&shared, &epochs).await;
    let (mut removal, seen) = built_from(&shared, &epochs).await;
    removal.peers.clear();
    let (mut readmission, _) = built_from(&shared, &epochs).await;
    readmission.peers[0].preshared_key = None;
    apply(&wireguard, (removal, seen), &shared, &epochs, None).await;
    let fresh = (readmission, epochs.snapshot());
    apply(&wireguard, fresh, &shared, &epochs, None).await;
    shared.write().await.peers[0].preshared_key = Some("psk-of-the-new-admission".into());

    apply(&wireguard, stale, &shared, &epochs, None).await;

    let current = Some("psk-of-the-new-admission");
    assert_eq!(running_psk(&shared).await.as_deref(), current);
    assert_eq!(synced(&wireguard).last(), Some(&carried(current)));
}
