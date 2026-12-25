//! A peer whose floor is `ml_kem` and that holds no PSK is unreachable with
//! its WireGuard key alone (V5 spec §11.1, ECA-53).

use super::*;
use aether::key_negotiation::ProtectionMode;
use base64::Engine as _;

const PSK: &str = "cHNrLW9mLWEtbmVnb3RpYXRpb24tb2YtdGhlLXRlc3Q=";

/// `posed` is a well-formed key that is not the null one.
pub(super) fn assert_withheld(posed: Option<&str>, case: &str) {
    let posed = posed.unwrap_or_else(|| panic!("{case}: posed without a PSK"));
    let key = base64::engine::general_purpose::STANDARD
        .decode(posed)
        .unwrap_or_else(|_| panic!("{case}: not base64"));
    assert_eq!(key.len(), 32, "{case}");
    assert_ne!(key, [0u8; 32], "{case}: the null key is no PSK");
}

/// One peer with this floor and this PSK.
fn network(floor: Option<ProtectionMode>, psk: Option<&str>) -> NetworkConfig {
    let mut network = configured_network();
    network.peers[0].minimum_key_negotiation_mode = floor;
    network.peers[0].preshared_key = psk.map(Into::into);
    network
}

fn posed(network: &NetworkConfig) -> Option<String> {
    let (_, peers) = wg_config(network, &Ipv6TunnelStatus::NotConfigured).expect("projection");
    peers[0].preshared_key.as_ref().map(|psk| psk.to_string())
}

/// Asks for `psk`, or for none, as the negotiation does.
async fn write_psk(
    shared: &Arc<RwLock<NetworkConfig>>,
    wireguard: &RecordingWireguard,
    psk: Option<&str>,
    restoration: bool,
) -> Result<(), String> {
    let (events, _) = broadcast::channel(8);
    let (reply, response) = tokio::sync::oneshot::channel();
    install_peer_psk(
        InstallPskRequest {
            public_key: PEER_KEY.into(),
            admission_epoch: 0,
            address: "100.64.1.2/32".into(),
            psk: psk.map(Into::into),
            restoration,
            reply,
        },
        shared,
        &AdmissionEpochs::default(),
        wireguard,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &events,
    )
    .await;
    response.await.expect("acknowledged")
}

fn last_write(wireguard: &RecordingWireguard) -> Option<String> {
    let writes = wireguard.configured_psks.lock().expect("recorded PSKs");
    writes.last().expect("a single-peer write").clone()
}

/// Only a peer that must negotiate, and has not, is withheld.
#[test]
fn only_an_ml_kem_peer_without_a_psk_is_posed_under_a_blocking_key() {
    let ml_kem = Some(ProtectionMode::MlKem);
    for (psk, case) in [(None, "none"), (Some(""), "empty"), (Some("  "), "blank")] {
        assert_withheld(posed(&network(ml_kem, psk)).as_deref(), case);
    }
    assert_eq!(posed(&network(ml_kem, Some(PSK))).as_deref(), Some(PSK));
    for floor in [None, Some(ProtectionMode::StaticPsk)] {
        assert_eq!(posed(&network(floor, None)), None, "{floor:?}");
        assert_eq!(posed(&network(floor, Some(PSK))).as_deref(), Some(PSK));
    }
}

/// The key is not a constant someone could learn once.
#[test]
fn a_blocking_key_is_drawn_again_at_each_write() {
    let network = network(Some(ProtectionMode::MlKem), None);
    assert_ne!(posed(&network), posed(&network));
}

/// After a restart of the gateway: `network.toml` holds no negotiated PSK.
#[tokio::test]
async fn an_ml_kem_peer_is_withheld_from_the_bring_up() {
    let network = network(Some(ProtectionMode::MlKem), None);
    let wireguard = RecordingWireguard::default();
    let (events, _) = broadcast::channel(8);

    do_connect(
        &network,
        &wireguard,
        &Arc::new(RwLock::new(TunnelState::Down)),
        &events,
        &DryRunBackend,
        &network.firewall_policy(),
        true,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
    )
    .await
    .expect("bring-up");

    let peers = wireguard.brought_up_with.lock().expect("bring-up").clone();
    assert_withheld(peers[0].1.as_deref(), "bring-up");
}

/// A withdrawal, at its deadline or on a release: memory holds no PSK, the
/// interface a key nobody holds, and the next negotiation is posed over it.
#[tokio::test]
async fn a_withdrawn_psk_leaves_a_blocking_key_until_the_next_negotiation() {
    let shared = Arc::new(RwLock::new(network(Some(ProtectionMode::MlKem), Some(PSK))));
    let wireguard = RecordingWireguard::default();

    write_psk(&shared, &wireguard, None, false)
        .await
        .expect("withdrawn");

    let withheld = last_write(&wireguard);
    assert_withheld(withheld.as_deref(), "withdrawal");
    assert_ne!(withheld.as_deref(), Some(PSK));
    assert_eq!(shared.read().await.peers[0].preshared_key, None);

    write_psk(&shared, &wireguard, Some(PSK), false)
        .await
        .expect("negotiated again");
    assert_eq!(last_write(&wireguard).as_deref(), Some(PSK));
}

/// A first negotiation that fails puts back what was there: nothing usable.
#[tokio::test]
async fn a_rolled_back_first_candidate_leaves_a_blocking_key() {
    let shared = Arc::new(RwLock::new(network(Some(ProtectionMode::MlKem), None)));
    let wireguard = RecordingWireguard::default();
    write_psk(&shared, &wireguard, Some(PSK), false)
        .await
        .expect("candidate");

    write_psk(&shared, &wireguard, None, true)
        .await
        .expect("restored");

    let withheld = last_write(&wireguard);
    assert_withheld(withheld.as_deref(), "rollback");
    assert_ne!(withheld.as_deref(), Some(PSK));
}
