use std::{sync::Arc, time::Duration};

use aether::{NetworkConfig, OrchestratorCmd, TunnelState, WgPeer};
use async_trait::async_trait;
use axum::extract::State;
use tokio::sync::{broadcast, mpsc, RwLock};

use super::*;
use crate::key_negotiation::{PskSlotKind, PskSlotView, PskTelemetry, RotationSummary};
use crate::MtuObservation;

const PRIVATE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const PEER_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn network() -> NetworkConfig {
    NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        lan_ifaces: vec!["lan0".into()],
        admin_iface: Some("helios0".into()),
        wg_private_key: PRIVATE_KEY.into(),
        wg_address: "100.64.0.1/10".into(),
        wg_listen_port: 51820,
        key_negotiation_port: Some(51821),
        peers: vec![WgPeer {
            name: "test-workstation".into(),
            public_key: PEER_KEY.into(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: true,
            preshared_key: Some("pq-secret-must-not-leak".into()),
            key_negotiation_certificate_sha256: None,
            key_negotiation_pq_certificate_sha256: Some("aa".repeat(32)),
            minimum_key_negotiation_mode: Some(ProtectionMode::MlKem),
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }],
        ..NetworkConfig::default()
    }
}

fn app_state(state: TunnelState) -> (AppState, mpsc::Receiver<OrchestratorCmd>) {
    let network = network();
    let (event_tx, _) = broadcast::channel(8);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let policy = network.firewall_policy();
    (
        AppState::new(
            Arc::new(RwLock::new(network)),
            true,
            Arc::new(RwLock::new(state)),
            event_tx,
            cmd_tx,
            // These tests don't touch provisioning: a channel that's
            // never served is enough.
            mpsc::channel(1).0,
            Arc::new(RwLock::new(policy)),
        ),
        cmd_rx,
    )
}

/// SRS-FW-028: without its firewall, the gateway must not let its policy pass
/// for applied. Simulation is not enforcement either.
#[tokio::test]
async fn the_status_and_the_rules_say_whether_the_firewall_is_enforced() {
    for (dry_run, disabled, enforced) in [
        (false, false, true),
        (false, true, false),
        (true, false, false),
    ] {
        let (mut app, _rx) = app_state(TunnelState::Up);
        app.dry_run = dry_run;
        app.firewall_enforced = !dry_run;
        if disabled {
            app = app.with_firewall_disabled();
        }
        let status = serde_json::to_value(status(State(app.clone())).await.0).unwrap();
        assert_eq!(
            status["firewall_enforced"], enforced,
            "{dry_run} {disabled}"
        );
        let rules = firewall_rules_get(State(app)).await.unwrap().0;
        let rules = serde_json::to_value(rules).unwrap();
        assert_eq!(rules["firewall_enforced"], enforced, "{dry_run} {disabled}");
    }
}

/// A data-plane observation, keyed like the peer the fixture configures.
fn observed(public_key_b64: &str, age: Duration) -> PeerStatus {
    use base64::Engine as _;
    PeerStatus {
        public_key: base64::engine::general_purpose::STANDARD
            .decode(public_key_b64)
            .unwrap(),
        allowed_ips: vec!["100.64.1.2/32".into()],
        last_handshake: Some(SystemTime::now() - age),
        endpoint: Some("203.0.113.9:51820".into()),
        rx_bytes: 4_096,
        tx_bytes: 8_192,
    }
}

#[tokio::test]
async fn status_attaches_the_runtime_observed_on_the_data_plane() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    *app.peer_runtime.write().await = vec![observed(PEER_KEY, Duration::from_secs(30))];

    let response = status(State(app)).await.0;

    let peer = &response.peers[0];
    assert_eq!(peer.endpoint.as_deref(), Some("203.0.113.9:51820"));
    assert_eq!(peer.rx_bytes, Some(4_096));
    assert_eq!(peer.tx_bytes, Some(8_192));
    let age = peer.last_handshake_age_seconds.expect("handshake observed");
    assert!((30..=31).contains(&age), "unexpected age: {age}");
}

#[tokio::test]
async fn status_reports_no_runtime_when_the_data_plane_was_not_observed() {
    let (app, _cmd_rx) = app_state(TunnelState::Down);

    let response = status(State(app)).await.0;

    // Absent, not zeroed: "never observed" and "transferred nothing" are
    // different facts, and the console renders them differently.
    let peer = &response.peers[0];
    assert_eq!(peer.rx_bytes, None);
    assert_eq!(peer.tx_bytes, None);
    assert_eq!(peer.last_handshake_age_seconds, None);
    assert_eq!(peer.endpoint, None);
}

#[tokio::test]
async fn runtime_is_matched_by_public_key_and_never_by_name() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    // Same peer name, a different key: this is what a stale observation
    // looks like after a client rotated its identity. Attaching it would
    // credit one client's traffic to another's row.
    let mut stale = observed(PEER_KEY, Duration::from_secs(10));
    stale.public_key = vec![0x42; 32];
    *app.peer_runtime.write().await = vec![stale];

    let response = status(State(app)).await.0;

    assert_eq!(response.peers[0].endpoint, None);
    assert_eq!(response.peers[0].rx_bytes, None);
}

#[tokio::test]
async fn a_handshake_dated_in_the_future_is_reported_as_unknown() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    let mut skewed = observed(PEER_KEY, Duration::from_secs(0));
    skewed.last_handshake = Some(SystemTime::now() + Duration::from_secs(3_600));
    *app.peer_runtime.write().await = vec![skewed];

    let response = status(State(app)).await.0;

    // Clocks disagree. Reporting the negative age as an unsigned number
    // would show the peer as dead for 584 942 years.
    assert_eq!(response.peers[0].last_handshake_age_seconds, None);
}

#[tokio::test]
async fn status_reports_the_daemon_verdict_across_a_forward_wall_clock_step() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    // The poller still counts the peer as fresh: its handshake only reads an
    // hour old because the wall clock was stepped.
    let peer = observed(PEER_KEY, Duration::from_secs(3_600));
    app.peer_freshness
        .write()
        .await
        .insert(peer.public_key.clone(), true);
    *app.peer_runtime.write().await = vec![peer];

    let response = status(State(app)).await.0;

    let peer = &response.peers[0];
    assert_eq!(peer.handshake_fresh, Some(true));
    let age = peer.last_handshake_age_seconds.expect("handshake observed");
    assert!(age >= 3_600, "the age keeps its meaning: {age}");
}

#[tokio::test]
async fn status_omits_the_verdict_of_a_peer_that_was_not_judged() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    *app.peer_runtime.write().await = vec![observed(PEER_KEY, Duration::from_secs(30))];

    let response = status(State(app)).await.0;

    let peer = serde_json::to_value(&response.peers[0]).unwrap();
    assert!(peer.get("handshake_fresh").is_none(), "{peer}");
}

#[tokio::test]
async fn status_publishes_the_freshness_threshold_it_is_judged_by() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);

    let response = status(State(app)).await.0;

    assert_eq!(
        response.handshake_stale_after_seconds,
        helios_wireguard::HANDSHAKE_STALE_AFTER_SECS
    );
}

#[tokio::test]
async fn a_gateway_without_ipv6_reports_it_as_not_configured() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert_eq!(response["ipv6"], serde_json::json!("not_configured"));
}

/// The degraded IPv4-only start of `ADRESSAGE-IPV6.md` §6.2 must be visible
/// from the API, with the reason the orchestrator published.
#[tokio::test]
async fn status_exposes_an_unavailable_ipv6_with_its_reason() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    *app.ipv6.write().await = aether::net::Ipv6TunnelStatus::Unavailable(
        aether::net::Ipv6Unavailable::DisabledByKernel {
            setting: "net.ipv6.conf.all.disable_ipv6".into(),
        },
    );

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert_eq!(
        response["ipv6"],
        serde_json::json!({
            "unavailable": {
                "reason": "disabled_by_kernel",
                "setting": "net.ipv6.conf.all.disable_ipv6"
            }
        })
    );
}

/// The console shows a client's IPv6 VIP next to its IPv4 one, from the row
/// it already polls: `null` without one, the persisted `/128` form with one.
#[tokio::test]
async fn status_carries_each_peer_ipv6_vip() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    let response = serde_json::to_value(status(State(app.clone())).await.0).unwrap();
    assert!(response["peers"][0]["address_v6"].is_null());

    app.network.write().await.peers[0].address_v6 =
        Some("fd3c:91a2:7e04:0:8a1f:3b2c:9d40:e517".parse().unwrap());
    let response = serde_json::to_value(status(State(app)).await.0).unwrap();
    assert_eq!(
        response["peers"][0]["address_v6"],
        serde_json::json!("fd3c:91a2:7e04:0:8a1f:3b2c:9d40:e517/128")
    );
}

#[tokio::test]
async fn status_reports_the_last_mtu_observation() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    *app.feeds.mtu.write().await = Some(MtuObservation {
        wan_iface: "eth0".into(),
        transport_mtu: 1500,
        tunnel_mtu: 1420,
        mss: 1380,
    });

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert_eq!(response["mtu"]["wan_iface"], "eth0");
    assert_eq!(response["mtu"]["transport_mtu"], 1500);
    assert_eq!(response["mtu"]["tunnel_mtu"], 1420);
    assert_eq!(response["mtu"]["mss"], 1380);
}

#[tokio::test]
async fn status_mtu_is_null_before_any_probe() {
    let (app, _cmd_rx) = app_state(TunnelState::Down);

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert!(response["mtu"].is_null());
}

#[tokio::test]
async fn status_exposes_useful_data_without_the_psk() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);

    let response = status(State(app)).await.0;

    assert_eq!(response.state, "up");
    assert_eq!(response.wg_listen_port, Some(51820));
    assert_eq!(response.peers.len(), 1);
    assert_eq!(response.peers[0].name, "test-workstation");
    assert!(response.peers[0].post_quantum);
    // Both ports are published: they are redirected together on the box,
    // and the UI states what the operator has to open.
    assert_eq!(response.key_negotiation_port, Some(51821));
    // The floor travels with the peer: the screen shows what this peer
    // can no longer fall back to.
    assert_eq!(
        response.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::MlKem)
    );
    let payload = serde_json::to_string(&response).unwrap();
    assert!(!payload.contains("pq-secret-must-not-leak"));
}

/// Answers the PSK telemetry from fixed snapshots.
struct FakePskTelemetry {
    slots: Vec<PskSlotView>,
    rotations: RotationSummary,
}

#[async_trait]
impl PskTelemetry for FakePskTelemetry {
    async fn slots(&self) -> Vec<PskSlotView> {
        self.slots.clone()
    }

    async fn rotations(&self) -> RotationSummary {
        self.rotations
    }
}

fn committed(public_key: &str, generation: u64, baseline: u64) -> PskSlotView {
    PskSlotView {
        public_key: public_key.into(),
        slot: PskSlotKind::Committed,
        generation,
        age_seconds: Some(3_600),
        bytes_baseline: Some(baseline),
    }
}

#[tokio::test]
async fn status_attaches_psk_by_public_key() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    // A slot for another key comes first: the match is by key, not position.
    let other = PskSlotView {
        public_key: "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUU=".into(),
        ..committed("", 3, 0)
    };
    let mut runtime = observed(PEER_KEY, Duration::from_secs(30));
    runtime.rx_bytes = 1_500;
    runtime.tx_bytes = 700;
    *app.peer_runtime.write().await = vec![runtime];
    let app = app.with_psk_telemetry(Arc::new(FakePskTelemetry {
        slots: vec![other, committed(PEER_KEY, 7, 1_000)],
        rotations: RotationSummary::default(),
    }));

    let response = status(State(app)).await.0;

    let psk = response.peers[0].psk.as_ref().expect("slot for this key");
    assert_eq!(psk.slot, PskSlotKind::Committed);
    assert_eq!(psk.generation, 7);
    assert_eq!(psk.age_seconds, Some(3_600));
    assert_eq!(psk.bytes_carried, Some(1_200));
    assert_eq!(psk.lifetime_seconds, Some(86_400));
    assert_eq!(
        psk.byte_limit,
        Some(aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT)
    );
}

#[tokio::test]
async fn bytes_below_baseline_read_as_unknown() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    let mut runtime = observed(PEER_KEY, Duration::from_secs(30));
    // The data-plane counters were reset under the PSK: 100 bytes now, 5 000
    // when it took effect.
    runtime.rx_bytes = 60;
    runtime.tx_bytes = 40;
    *app.peer_runtime.write().await = vec![runtime];
    let app = app.with_psk_telemetry(Arc::new(FakePskTelemetry {
        slots: vec![committed(PEER_KEY, 2, 5_000)],
        rotations: RotationSummary::default(),
    }));

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert!(response["peers"][0]["psk"]["bytes_carried"].is_null());
}

#[tokio::test]
async fn static_slot_has_no_lifetime() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    let static_slot = PskSlotView {
        slot: PskSlotKind::Static,
        ..committed(PEER_KEY, 1, 0)
    };
    let app = app.with_psk_telemetry(Arc::new(FakePskTelemetry {
        slots: vec![static_slot],
        rotations: RotationSummary::default(),
    }));

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    let psk = &response["peers"][0]["psk"];
    assert_eq!(psk["slot"], serde_json::json!("static"));
    assert!(psk["lifetime_seconds"].is_null());
    assert!(psk["byte_limit"].is_null());
    assert!(psk["bytes_carried"].is_null());
}

#[tokio::test]
async fn status_without_negotiation_has_null_psk() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert!(response["peers"][0]["psk"].is_null());
}

#[tokio::test]
async fn supervision_reports_rotations_or_null() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    let without =
        serde_json::to_value(crate::supervision::supervision(State(app.clone())).await.0).unwrap();
    assert!(without["rotations"].is_null());

    let rotations = RotationSummary {
        window_seconds: 600,
        committed: 2,
        rolled_back: 1,
        expired: 0,
    };
    let app = app.with_psk_telemetry(Arc::new(FakePskTelemetry {
        slots: Vec::new(),
        rotations,
    }));
    let with = serde_json::to_value(crate::supervision::supervision(State(app)).await.0).unwrap();
    assert_eq!(
        with["rotations"],
        serde_json::json!({
            "window_seconds": 600,
            "committed": 2,
            "rolled_back": 1,
            "expired": 0,
        })
    );
}

#[tokio::test]
async fn read_configuration_never_serializes_secrets() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);

    let response = network_get(State(app)).await.unwrap().1 .0;
    let payload = serde_json::to_string(&response).unwrap();

    assert!(response.wg_private_key_configured);
    assert!(response.peers[0].preshared_key_configured);
    assert!(!payload.contains(PRIVATE_KEY));
    assert!(!payload.contains("pq-secret-must-not-leak"));
    assert!(!payload.contains("wg_private_key\""));
    assert!(!payload.contains("preshared_key\""));
}

/// The IPv6 addresses are public configuration: the view carries them,
/// in their persisted text form, and `null` where there are none.
#[tokio::test]
async fn read_configuration_exposes_the_ipv6_addresses() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    let response = network_get(State(app.clone())).await.unwrap().1 .0;
    assert_eq!(response.wg_address_v6, None);
    assert_eq!(response.peers[0].address_v6, None);
    let payload = serde_json::to_value(&response).unwrap();
    assert!(payload["wg_address_v6"].is_null());
    assert!(payload["peers"][0]["address_v6"].is_null());

    {
        let mut network = app.network.write().await;
        network.wg_address_v6 = Some("FD3C:91A2:7E04::1/64".parse().unwrap());
        network.peers[0].address_v6 = Some("fd3c:91a2:7e04:0:8a1f:3b2c:9d40:e517".parse().unwrap());
    }
    let response = network_get(State(app)).await.unwrap().1 .0;
    assert_eq!(
        response.wg_address_v6.as_deref(),
        Some("fd3c:91a2:7e04::1/64")
    );
    assert_eq!(
        response.peers[0].address_v6.as_deref(),
        Some("fd3c:91a2:7e04:0:8a1f:3b2c:9d40:e517/128")
    );
    let payload = serde_json::to_string(&response).unwrap();
    assert!(!payload.contains(PRIVATE_KEY));
    assert!(!payload.contains("pq-secret-must-not-leak"));
}

#[tokio::test]
async fn trust_publishes_the_required_hybrid_and_never_a_full_key() {
    let response = trust().await.0;

    // The UI must be able to assert "both, or reject": if someone ever
    // removes ML-DSA from REQUIRED_ALGS, this test breaks.
    assert_eq!(response.required_algs, vec!["ed25519", "ml-dsa-65"]);
    assert!(!response.publisher_keys.is_empty());
    assert_eq!(response.reseal_domain, "helios-tpm-reseal-v3");

    // A fingerprint truncated to 128 bits, not the key.
    let payload = serde_json::to_string(&response).unwrap();
    for keys in aether::sig::PUBLISHER_KEYS {
        assert_eq!(keys.fingerprint().len(), 32);
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(keys.ml_dsa_65);
        assert!(!payload.contains(&encoded));
    }
}

#[tokio::test]
async fn command_routes_forward_the_exact_intent() {
    let (app, mut cmd_rx) = app_state(TunnelState::Down);

    assert!(tunnel_start(State(app.clone())).await.0.ok);
    assert!(matches!(
        cmd_rx.recv().await,
        Some(OrchestratorCmd::Connect)
    ));

    assert!(
        split_tunnel_set(
            State(app.clone()),
            SafeJson(SplitTunnelRequest {
                cidrs: vec!["10.0.0.0/8".into()]
            }),
        )
        .await
        .unwrap()
        .0
        .ok
    );
    match cmd_rx.recv().await {
        Some(OrchestratorCmd::SetSplitTunnel(cidrs)) => assert_eq!(cidrs, ["10.0.0.0/8"]),
        other => panic!("unexpected command: {other:?}"),
    }

    assert!(tunnel_stop(State(app)).await.0.ok);
    assert!(matches!(
        cmd_rx.recv().await,
        Some(OrchestratorCmd::Disconnect)
    ));
}

async fn set_split_tunnel(
    app: &AppState,
    cidrs: &[&str],
) -> Result<Json<CmdResponse>, (StatusCode, String)> {
    split_tunnel_set(
        State(app.clone()),
        SafeJson(SplitTunnelRequest {
            cidrs: cidrs.iter().map(|cidr| cidr.to_string()).collect(),
        }),
    )
    .await
}

/// A CIDR the ruleset compiler would refuse is answered `400`, naming its
/// position, and never reaches the orchestrator — which has no way to report it back.
#[tokio::test]
async fn an_invalid_split_tunnel_cidr_is_refused_before_the_orchestrator() {
    let (app, mut cmd_rx) = app_state(TunnelState::Up);

    for (cidrs, refused) in [
        (vec!["10.0.0.0/33"], "cidrs[0]"),
        (vec!["fd00::/129"], "cidrs[0]"),
        (
            vec!["192.168.1.0/24", "not-a-cidr", "fd00::/64"],
            "cidrs[1]",
        ),
    ] {
        let (status, message) = set_split_tunnel(&app, &cidrs)
            .await
            .err()
            .unwrap_or_else(|| panic!("{cidrs:?} must be refused"));
        assert_eq!(status, StatusCode::BAD_REQUEST, "{cidrs:?}");
        assert!(message.contains(refused), "{cidrs:?}: {message}");
    }

    assert!(
        cmd_rx.try_recv().is_err(),
        "a refused list must send nothing to the orchestrator"
    );
}

#[tokio::test]
async fn a_valid_dual_stack_split_tunnel_list_is_sent_unchanged() {
    let (app, mut cmd_rx) = app_state(TunnelState::Up);
    let cidrs = [
        "192.168.1.0/24",
        "10.0.0.0/8",
        "fd00:1::/64",
        "2001:db8::/32",
    ];

    assert!(set_split_tunnel(&app, &cidrs).await.unwrap().0.ok);

    match cmd_rx.try_recv() {
        Ok(OrchestratorCmd::SetSplitTunnel(sent)) => assert_eq!(sent, cidrs),
        other => panic!("unexpected command: {other:?}"),
    }
}

#[tokio::test]
async fn firewall_rendering_stays_fail_closed_outside_an_active_tunnel() {
    let (app, _cmd_rx) = app_state(TunnelState::Down);

    let response = firewall_rules_get(State(app)).await.unwrap().0;

    assert_eq!(response.default_verdict, "drop");
    assert!(response.rules.contains("udp dport 51820 accept"));
    assert!(!response.rules.contains("pq-secret-must-not-leak"));
}

/// The console shows the masquerade the Netlink backend applies, IPv4 guard
/// included: an unguarded line would describe an `inet` NAT that also
/// rewrites IPv6.
#[tokio::test]
async fn firewall_rendering_shows_the_ipv4_only_masquerade() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    app.policy.write().await.allow_client_internet = true;

    let response = firewall_rules_get(State(app)).await.unwrap().0;

    assert!(
        response
            .rules
            .contains("    meta nfproto ipv4 oifname \"eth0\" masquerade  #"),
        "{}",
        response.rules
    );
    assert!(!response.rules.contains("    oifname \"eth0\" masquerade"));
}

/// The console shows the `prerouting` chain the Netlink backend applies,
/// with its own `accept` policy: shown under the ruleset's `drop` default, it
/// would describe a gateway that cuts every packet before routing.
#[tokio::test]
async fn firewall_rendering_shows_the_prerouting_rejection_under_an_accept_policy() {
    let (app, _cmd_rx) = app_state(TunnelState::Down);

    let response = firewall_rules_get(State(app)).await.unwrap().0;

    assert_eq!(response.default_verdict, "drop");
    assert!(
        response.rules.contains(
            "  chain prerouting {\n    type filter hook prerouting priority filter; policy accept;\n"
        ),
        "{}",
        response.rules
    );
    assert!(
        response.rules.contains(
            "    meta nfproto ipv6 iifname \"helios0\" fib daddr oifname \"eth0\" \
             reject with icmpx admin-prohibited  #"
        ),
        "{}",
        response.rules
    );
}

#[tokio::test]
async fn firewall_rendering_describes_family_scoped_tunnel_mss_rules() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    app.policy.write().await.mss_clamp = Some(1240);

    let response = firewall_rules_get(State(app.clone())).await.unwrap().0;
    assert!(response
        .rules
        .contains("type filter hook forward priority mangle;"));
    assert!(response.rules.contains(
        "iifname \"helios0\" meta nfproto ipv4 meta l4proto tcp tcp flags & syn == syn tcp option maxseg size set 1240"
    ));
    assert!(response.rules.contains(
        "oifname \"helios0\" meta nfproto ipv6 meta l4proto tcp tcp flags & syn == syn tcp option maxseg size set 1220"
    ));

    app.policy.write().await.mss_clamp = Some(1239);
    let response = firewall_rules_get(State(app.clone())).await.unwrap().0;
    assert!(response
        .rules
        .contains("meta nfproto ipv4 meta l4proto tcp"));
    assert!(!response
        .rules
        .contains("meta nfproto ipv6 meta l4proto tcp"));

    app.policy.write().await.wg_iface.clear();
    let response = firewall_rules_get(State(app)).await.unwrap().0;
    assert!(!response.rules.contains("chain mss"));
}

#[tokio::test]
async fn explicit_error_if_orchestrator_is_absent() {
    let (app, cmd_rx) = app_state(TunnelState::Down);
    drop(cmd_rx);

    let response = tunnel_start(State(app)).await.0;

    assert!(!response.ok);
    assert_eq!(response.error.as_deref(), Some("orchestrator unreachable"));
}

mod key_negotiation_route_tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use base64::Engine as _;
    use tower::ServiceExt as _;

    fn certificate() -> aether::key_negotiation::PqCertificate {
        aether::key_negotiation::PqCertificate {
            version: aether::key_negotiation::PQ_CERTIFICATE_VERSION,
            serial: [0x21; aether::key_negotiation::KEY_NEGOTIATION_NONCE_LEN],
            subject: "gateway.example.test".into(),
            issuer: "Helios test CA".into(),
            role: aether::key_negotiation::PqCertificateRole::Gateway,
            wireguard_public_key: super::PEER_KEY.into(),
            // fingerprint() checks the canonical public-key length, not its signature.
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD
                .encode(vec![4; aether::key_negotiation::ML_DSA_87_PUBLIC_KEY_LEN]),
            not_before_unix: 100,
            not_after_unix: 200,
            ml_dsa_87_signature: base64::engine::general_purpose::STANDARD
                .encode(vec![0; aether::key_negotiation::ML_DSA_87_SIGNATURE_LEN]),
        }
    }

    async fn get_key_negotiation(state: AppState) -> axum::response::Response {
        crate::router(state)
            .oneshot(
                Request::get("/api/key-negotiation")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("router response")
    }

    #[tokio::test]
    async fn key_negotiation_route_distinguishes_an_absent_service() {
        let (state, _commands) = super::app_state(TunnelState::Up);
        let response = get_key_negotiation(state).await;

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let message = String::from_utf8(body.to_vec()).expect("UTF-8 error");
        assert!(message.contains("runs no key-negotiation service"));
        assert!(!message.contains("null"));
    }

    #[tokio::test]
    async fn key_negotiation_route_reports_unreadable_certificate_without_echoing_disk_bytes() {
        let (state, _commands) = super::app_state(TunnelState::Up);
        let marker = b"private fixture bytes must not be returned";
        let state = state.with_key_negotiation(crate::KeyNegotiationMaterial {
            certificate_der: vec![0x30, 0x01],
            pq_certificate_json: marker.to_vec(),
        });

        let response = get_key_negotiation(state).await;
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let message = String::from_utf8(body.to_vec()).expect("UTF-8 error");
        assert!(message.contains("PQ certificate on disk is unreadable"));
        assert!(!message.contains(std::str::from_utf8(marker).expect("marker UTF-8")));
    }

    #[tokio::test]
    async fn key_negotiation_route_exports_only_the_expected_public_profile_material() {
        let (state, _commands) = super::app_state(TunnelState::Up);
        let certificate = certificate();
        let pq_json = serde_json::to_vec(&certificate).expect("certificate JSON");
        let expected_fingerprint = certificate.fingerprint().expect("fingerprint");
        let der = vec![0x30, 0x03, 0x01, 0x02, 0x03];
        let state = state.with_key_negotiation(crate::KeyNegotiationMaterial {
            certificate_der: der.clone(),
            pq_certificate_json: pq_json.clone(),
        });

        let response = get_key_negotiation(state).await;
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let text = String::from_utf8(body.to_vec()).expect("UTF-8 JSON");
        let json: serde_json::Value = serde_json::from_str(&text).expect("response JSON");

        assert_eq!(json["port"], 51821);
        assert_eq!(json["server_name"], "gateway.example.test");
        assert_eq!(
            json["gateway_ca_der"],
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        assert_eq!(
            json["gateway_pq_certificate"],
            base64::engine::general_purpose::STANDARD.encode(&pq_json)
        );
        assert_eq!(json["pq_certificate_sha256"], expected_fingerprint);
        assert_eq!(json["wireguard_public_key"], super::PEER_KEY);
        assert!(!text.contains(super::PRIVATE_KEY));
        assert!(!text.contains("pq-secret-must-not-leak"));
        assert!(!text.contains("private_key"));
    }

    #[tokio::test]
    async fn key_negotiation_route_rejects_a_certificate_that_cannot_be_fingerprinted() {
        let (state, _commands) = super::app_state(TunnelState::Up);
        let mut certificate = certificate();
        certificate.ml_dsa_87_signature.clear();
        let pq_json = serde_json::to_vec(&certificate).expect("certificate JSON");
        let state = state.with_key_negotiation(crate::KeyNegotiationMaterial {
            certificate_der: vec![0x30, 0x01],
            pq_certificate_json: pq_json,
        });

        let response = get_key_negotiation(state).await;
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let message = String::from_utf8(body.to_vec()).expect("UTF-8 error");
        assert!(message.contains("PQ certificate cannot be fingerprinted"));
        assert!(!message.contains("signature"));
        assert!(!message.contains("private"));
    }
}

fn stamp_tunnel_since(app: &AppState, state: TunnelState, age: Duration) {
    let since = std::time::Instant::now()
        .checked_sub(age)
        .expect("the monotonic clock is older than the test age");
    *app.feeds.tunnel_since.lock().unwrap() = Some((state, since));
}

#[tokio::test]
async fn status_reports_how_long_the_clock_has_held_the_state_read() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    stamp_tunnel_since(&app, TunnelState::Up, Duration::from_secs(120));

    let response = status(State(app)).await.0;

    let seconds = response.state_since_seconds.expect("a stamp was set");
    assert!((120..=121).contains(&seconds), "got {seconds}");
}

#[tokio::test]
async fn status_hides_the_duration_when_the_clock_saw_another_state() {
    // A transition happened between the state read and the clock: no duration
    // is better than the duration of the previous state.
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    stamp_tunnel_since(&app, TunnelState::Down, Duration::from_secs(120));

    let response = status(State(app)).await.0;

    assert_eq!(response.state_since_seconds, None);
}

#[tokio::test]
async fn status_has_no_duration_before_the_clock_saw_a_transition() {
    let (app, _cmd_rx) = app_state(TunnelState::Down);

    let response = status(State(app)).await.0;

    assert_eq!(response.state_since_seconds, None);
}

/// The running configuration with a negotiating peer at the `static_psk`
/// floor.
async fn negotiating_state() -> (AppState, mpsc::Receiver<OrchestratorCmd>) {
    let (state, commands) = app_state(TunnelState::Down);
    {
        let mut running = state.network.write().await;
        let peer = &mut running.peers[0];
        peer.key_negotiation_certificate_sha256 = Some("bb".repeat(32));
        peer.minimum_key_negotiation_mode = Some(ProtectionMode::StaticPsk);
    }
    (state, commands)
}

/// The copy a route edits, with what it was built from.
async fn edit_of(state: &AppState) -> (NetworkConfig, network::EditBasis) {
    let running = state.network.read().await;
    (
        running.duplicate(),
        network::EditBasis::new(&running, Default::default()),
    )
}

fn floor_after_a_restart() -> Option<ProtectionMode> {
    NetworkConfig::load().expect("network.toml loads").peers[0].minimum_key_negotiation_mode
}

/// V5 spec §14: a publication built before a commit raised a floor is written
/// with the raised floor, and with the change it carries.
#[tokio::test]
async fn a_publication_built_before_a_floor_raise_does_not_lower_it_on_disk() {
    let (_lock, _path) = crate::security_tests::isolated_config().await;
    let (state, mut commands) = negotiating_state().await;
    {
        // A peer the request removes must not come back with the floor.
        let mut running = state.network.write().await;
        let mut removed = running.peers[0].duplicate();
        removed.name = "removed".into();
        removed.public_key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into();
        removed.address = "100.64.1.3/32".into();
        running.peers.push(removed);
    }
    let (mut updated, basis) = edit_of(&state).await;
    updated.peers[0].name = "renamed".into();
    updated.peers.truncate(1);
    // What a commit does between the request's read and its write.
    state.network.write().await.peers[0].minimum_key_negotiation_mode = Some(ProtectionMode::MlKem);

    network::apply_network(&state, updated, basis)
        .await
        .expect("publication");

    assert_eq!(floor_after_a_restart(), Some(ProtectionMode::MlKem));
    let written = NetworkConfig::load().expect("network.toml loads");
    assert_eq!(written.peers.len(), 1);
    assert_eq!(written.peers[0].name, "renamed");
    let Some(OrchestratorCmd::LoadNetworkConfig(published, _)) = commands.recv().await else {
        panic!("expected a network reload");
    };
    assert_eq!(
        published.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::MlKem)
    );
}

/// The same for the certificate pins. Those a peer received since are written
/// with the publication; where the publication carries the former ones, nothing
/// is written.
#[tokio::test]
async fn a_publication_built_before_the_pins_changed_does_not_bring_the_former_back() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands) = negotiating_state().await;
    let (tls, pq) = (Some("c".repeat(64)), Some("d".repeat(64)));
    let repin = |peer: &mut aether::WgPeer| {
        peer.key_negotiation_certificate_sha256.clone_from(&tls);
        peer.key_negotiation_pq_certificate_sha256.clone_from(&pq);
    };

    let (mut outdated, basis) = edit_of(&state).await;
    outdated.peers[0].name = "renamed".into();
    assert!(outdated.peers[0]
        .key_negotiation_certificate_sha256
        .is_some());
    repin(&mut state.network.write().await.peers[0]);
    let before = std::fs::read(&path).ok();
    let (status, _) = network::apply_network(&state, outdated, basis)
        .await
        .expect_err("former pins");
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(std::fs::read(&path).ok(), before, "nothing is written");
    assert!(commands.try_recv().is_err(), "nothing is published");

    {
        let peer = &mut state.network.write().await.peers[0];
        peer.key_negotiation_certificate_sha256 = None;
        peer.key_negotiation_pq_certificate_sha256 = None;
    }
    let (mut updated, basis) = edit_of(&state).await;
    updated.peers[0].name = "renamed".into();
    repin(&mut state.network.write().await.peers[0]);
    // The file as the change of pins left it.
    state.network.read().await.save_redacted().expect("file");
    network::apply_network(&state, updated, basis)
        .await
        .expect("publication");
    let written = NetworkConfig::load().expect("network.toml loads");
    assert_eq!(written.peers[0].name, "renamed");
    assert_eq!(written.peers[0].key_negotiation_certificate_sha256, tls);
    assert_eq!(written.peers[0].key_negotiation_pq_certificate_sha256, pq);
}

/// A commit holds the network write guard while it edits the file: the API
/// writes it only after, so neither overwrites the other.
#[tokio::test]
async fn a_publication_is_not_written_while_a_commit_persists_its_floor() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, _commands) = negotiating_state().await;
    let (updated, basis) = edit_of(&state).await;
    let mut commit = state.network.write().await;

    let publisher = state.clone();
    let publication =
        tokio::spawn(async move { network::apply_network(&publisher, updated, basis).await });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    assert!(!path.exists(), "written under the commit's guard");
    commit.peers[0].minimum_key_negotiation_mode = Some(ProtectionMode::MlKem);
    drop(commit);
    publication
        .await
        .expect("publication task")
        .expect("publication");
    assert_eq!(floor_after_a_restart(), Some(ProtectionMode::MlKem));
}

/// The API writes `network.toml` only once no other writer holds it (D-96).
#[tokio::test]
async fn a_publication_waits_for_the_writer_that_holds_the_file() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, _commands) = negotiating_state().await;
    let (updated, basis) = edit_of(&state).await;
    let mut name = path.clone().into_os_string();
    name.push(".lock");
    let held = std::fs::File::create(name).expect("lock file");
    held.try_lock().expect("free");

    let publisher = state.clone();
    let publication =
        tokio::spawn(async move { network::apply_network(&publisher, updated, basis).await });
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(!path.exists(), "written beside the holder");
    drop(held);
    publication
        .await
        .expect("publication task")
        .expect("publication");
    assert!(path.exists());
}

/// A revocation is applied even when another writer keeps the lock of the
/// file, and the answer says so.
#[tokio::test]
async fn a_revocation_is_applied_past_a_kept_file_lock() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands) = negotiating_state().await;
    let name = state.network.read().await.peers[0].name.clone();
    let mut lock = path.clone().into_os_string();
    lock.push(".lock");
    let held = std::fs::File::create(lock).expect("lock file");
    held.try_lock().expect("free");

    let response = peers::peer_revoke(
        State(state),
        SafeJson(serde_json::from_value(serde_json::json!({ "name": name })).expect("request")),
    )
    .await
    .unwrap_or_else(|(status, message)| panic!("{status}: {message}"));

    let body = serde_json::to_value(&response.0).expect("body");
    assert_eq!(body["name"], name.as_str());
    assert!(
        body["warning"]
            .as_str()
            .is_some_and(|warning| warning.contains("network.toml was written without its lock")),
        "{body}"
    );
    assert!(NetworkConfig::load()
        .expect("network.toml")
        .peers
        .is_empty());
    let Some(OrchestratorCmd::LoadNetworkConfig(published, _)) = commands.recv().await else {
        panic!("expected a network reload");
    };
    assert!(published.peers.is_empty());
}

/// An unread static-PSK table is told apart from a gateway whose peers have no
/// PSK (D-107): the fields appear, and name the peers it keeps out.
#[tokio::test]
async fn status_publishes_an_unread_static_psk_table_and_the_peers_it_blocks() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    app.feeds
        .static_psk_table_unread
        .store(true, std::sync::atomic::Ordering::Release);
    {
        let mut network = app.network.write().await;
        let mut keyed = network.peers[0].duplicate();
        keyed.name = "keyed".into();
        keyed.public_key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into();
        keyed.address = "100.64.1.3/32".into();
        keyed.preshared_key = Some("Hx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8=".into());
        network.peers[0].preshared_key = None;
        network.peers.push(keyed);
    }

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert_eq!(response["static_psk_table_unread"], true, "{response}");
    assert_eq!(response["peers"][0]["psk_blocked"], true, "{response}");
    assert_eq!(response["peers"][1]["psk_blocked"], false, "{response}");
    assert!(!response.to_string().contains("Hx8fHx8f"), "{response}");
}

/// A healthy gateway answers as before: neither field is served.
#[tokio::test]
async fn status_serves_no_static_psk_field_when_the_table_was_read() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert!(
        response.get("static_psk_table_unread").is_none(),
        "{response}"
    );
    assert!(
        response["peers"][0].get("psk_blocked").is_none(),
        "{response}"
    );
}

const OTHER_KEY: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

/// Takes the lock of `network.toml`, as another process does.
fn hold_the_file(path: &std::path::Path) -> std::fs::File {
    let mut name = path.to_owned().into_os_string();
    name.push(".lock");
    let held = std::fs::File::create(name).expect("lock file");
    held.try_lock().expect("free");
    held
}

/// The names `network.toml` admits.
fn admitted_on_disk() -> Vec<String> {
    let file = NetworkConfig::load().expect("network.toml loads");
    file.peers.into_iter().map(|peer| peer.name).collect()
}

/// A daemon whose file and running configuration hold `test-workstation` and
/// `other`, and the text of the file once `other` is removed.
async fn two_peers_on_disk(
    path: &std::path::Path,
) -> (AppState, mpsc::Receiver<OrchestratorCmd>, String) {
    let (state, commands) = negotiating_state().await;
    let mut running = state.network.write().await;
    running.save_redacted().expect("network.toml");
    let without_other = std::fs::read_to_string(path).expect("network.toml");
    let mut other = running.peers[0].duplicate();
    other.name = "other".into();
    other.public_key = OTHER_KEY.into();
    other.address = "100.64.1.3/32".into();
    other.key_negotiation_certificate_sha256 = Some("cc".repeat(32));
    other.key_negotiation_pq_certificate_sha256 = Some("dd".repeat(32));
    running.peers.push(other);
    running.save_redacted().expect("network.toml");
    drop(running);
    (state, commands, without_other)
}

/// Sends an administrator's request through the router: the body, or the
/// refusal.
async fn post(state: AppState, uri: &str, body: &str) -> Result<serde_json::Value, StatusCode> {
    use tower::ServiceExt as _;

    let request = crate::security_tests::current_request(&state, uri, body).await;
    let response = crate::router(state)
        .oneshot(request)
        .await
        .expect("response");
    if response.status() != StatusCode::OK {
        return Err(response.status());
    }
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    Ok(serde_json::from_slice(&body).expect("JSON"))
}

/// Admits `laptop`.
async fn admit_laptop(state: AppState) -> Result<serde_json::Value, StatusCode> {
    let request = serde_json::json!({
        "name": "laptop",
        "public_key": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
        "key_negotiation_certificate_sha256": "ee".repeat(32),
        "key_negotiation_pq_certificate_sha256": "ff".repeat(32),
    });
    post(state, "/api/peers", &request.to_string()).await
}

async fn revoke(state: &AppState, name: &str) -> Result<serde_json::Value, StatusCode> {
    let request = serde_json::json!({ "name": name });
    post(state.clone(), "/api/peers/revoke", &request.to_string()).await
}

fn published(commands: &mut mpsc::Receiver<OrchestratorCmd>) -> Vec<String> {
    match commands.try_recv().expect("a publication") {
        OrchestratorCmd::LoadNetworkConfig(config, _) => {
            config.peers.into_iter().map(|peer| peer.name).collect()
        }
        _ => panic!("expected a network reload"),
    }
}

/// D-81: `other` is removed while an admission, already built from the older
/// configuration, waits for the file. `applied` tells whether the daemon has
/// applied the removal (another request) or not read it yet (the CLI).
async fn a_removal_overtakes_an_admission(applied: bool) {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands, without_other) = two_peers_on_disk(&path).await;
    let held = hold_the_file(&path);
    let admission = tokio::spawn(admit_laptop(state.clone()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!admission.is_finished(), "it waits for the file");

    std::fs::write(&path, without_other).expect("the removal");
    if applied {
        state.network.write().await.peers.truncate(1);
    }
    drop(held);

    let outcome = admission.await.expect("task");
    assert_eq!(admitted_on_disk(), ["test-workstation"]);
    assert_eq!(outcome.expect_err("overtaken"), StatusCode::CONFLICT);
    assert!(commands.try_recv().is_err(), "nothing is published");
}

#[tokio::test]
async fn an_admission_does_not_undo_a_removal_applied_meanwhile() {
    a_removal_overtakes_an_admission(true).await;
}

#[tokio::test]
async fn an_admission_does_not_undo_a_removal_not_read_yet() {
    a_removal_overtakes_an_admission(false).await;
}

/// A revocation is not refused, and undoes no other one either.
#[tokio::test]
async fn a_revocation_keeps_a_removal_not_read_yet() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands, without_other) = two_peers_on_disk(&path).await;
    std::fs::write(&path, without_other).expect("the removal by the CLI");

    revoke(&state, "test-workstation").await.expect("revoked");

    assert!(admitted_on_disk().is_empty());
    assert!(published(&mut commands).is_empty());
}

/// A file the daemon refuses is edited, not replaced: what it declares is
/// kept. The running configuration is what gets published.
#[tokio::test]
async fn a_revocation_edits_a_file_that_cannot_be_applied() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands, _) = two_peers_on_disk(&path).await;
    let raw = std::fs::read_to_string(&path).expect("network.toml");
    let refused = raw.replace("100.64.1.3/32", "not-an-address");
    assert_ne!(raw, refused);
    std::fs::write(&path, refused).expect("network.toml");

    revoke(&state, "test-workstation").await.expect("revoked");

    let written = std::fs::read_to_string(&path).expect("network.toml");
    assert!(!written.contains(PEER_KEY));
    assert!(written.contains("not-an-address"));
    assert_eq!(published(&mut commands), ["other"]);
}

/// A peer the file admits and the daemon does not run, not read yet or refused
/// by it, is revoked like any other.
#[tokio::test]
async fn a_revocation_takes_out_a_peer_only_the_file_admits() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands, _) = two_peers_on_disk(&path).await;
    state
        .network
        .write()
        .await
        .peers
        .retain(|peer| peer.name != "other");

    let answer = revoke(&state, "other").await.expect("revoked");

    assert_eq!(answer["name"], "other");
    assert_eq!(admitted_on_disk(), ["test-workstation"]);
    assert_eq!(published(&mut commands), ["test-workstation"]);
}

/// A name neither the daemon nor the file knows stays unknown.
#[tokio::test]
async fn a_revocation_of_an_unknown_name_writes_nothing() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands, _) = two_peers_on_disk(&path).await;
    let before = std::fs::read(&path).expect("network.toml");

    assert_eq!(revoke(&state, "nobody").await, Err(StatusCode::NOT_FOUND));

    assert_eq!(std::fs::read(&path).expect("network.toml"), before);
    assert!(commands.try_recv().is_err());
}

/// A file that is not TOML cannot be edited: it is replaced, so that no
/// restart brings the peer back.
#[tokio::test]
async fn a_revocation_replaces_a_file_that_is_not_toml() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands, _) = two_peers_on_disk(&path).await;
    std::fs::write(&path, "peers = [").expect("network.toml");

    revoke(&state, "test-workstation").await.expect("revoked");

    assert_eq!(admitted_on_disk(), ["other"]);
    assert_eq!(published(&mut commands), ["other"]);
}

/// An edit made while the previous one is being applied waits for it.
#[tokio::test]
async fn an_admission_waits_for_the_change_the_daemon_is_applying() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands, without_other) = two_peers_on_disk(&path).await;
    std::fs::write(&path, without_other).expect("the removal by the CLI");

    let admission = tokio::spawn(admit_laptop(state.clone()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!admission.is_finished(), "it waits for the daemon");
    state.network.write().await.peers.truncate(1);

    admission.await.expect("task").expect("admitted");
    assert_eq!(admitted_on_disk(), ["test-workstation", "laptop"]);
    assert_eq!(published(&mut commands), ["test-workstation", "laptop"]);
}

/// The daemon follows the uplinks without rewriting the file: names that
/// differ from it are not a change to wait for.
#[tokio::test]
async fn an_uplink_the_daemon_followed_does_not_block_an_admission() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, _commands, _) = two_peers_on_disk(&path).await;
    state.network.write().await.wan_ifaces = vec!["wlan0".into()];

    admit_laptop(state).await.expect("admitted");
}

/// The body a client posts for the gateway of [`negotiating_state`], with the
/// identity it names, if it names one.
async fn posted_network(state: &AppState, identity: Option<&str>) -> NetworkConfig {
    let running = state.network.read().await;
    let peer = &running.peers[0];
    let mut body = serde_json::json!({
        "wan_iface": ["eth0"],
        "lan_ifaces": ["lan0"],
        "admin_iface": "helios0",
        "wg_address": "100.64.0.1/10",
        "wg_listen_port": 51820,
        "key_negotiation_port": 51821,
        "peers": [{
            "name": peer.name,
            "public_key": peer.public_key,
            "address": peer.address,
            "admin": peer.admin,
            "key_negotiation_certificate_sha256": peer.key_negotiation_certificate_sha256,
            "key_negotiation_pq_certificate_sha256": peer.key_negotiation_pq_certificate_sha256,
            "minimum_key_negotiation_mode": peer.minimum_key_negotiation_mode,
        }],
    });
    if let Some(identity) = identity {
        body["wg_private_key"] = identity.into();
    }
    serde_json::from_value(body).expect("a network body")
}

async fn post_network(
    state: &AppState,
    identity: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    let body = posted_network(state, identity).await;
    let mut headers = axum::http::HeaderMap::new();
    let version = network::version_of(&*state.network.read().await)?;
    headers.insert(axum::http::header::IF_MATCH, version.parse().unwrap());
    network::network_set(State(state.clone()), headers, SafeJson(body))
        .await
        .map(|_| ())
}

/// D-118: a body naming another identity is refused before anything is written.
/// Accepted, a `--dev` gateway wrote it and took it at its next start, where the
/// sealed static-PSK table no longer opens.
#[tokio::test]
async fn a_network_post_naming_another_identity_is_refused_and_writes_nothing() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands) = negotiating_state().await;
    NetworkConfig::lock()
        .expect("lock")
        .save_for_development(&*state.network.read().await)
        .expect("seed network.toml");
    let seeded = std::fs::read(&path).expect("network.toml");

    for other in [
        "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".to_string(),
        "07".repeat(32),
    ] {
        let (status, message) = post_network(&state, Some(&other))
            .await
            .expect_err("another identity");
        assert_eq!(status, StatusCode::CONFLICT, "{message}");
        assert!(message.contains("/api/gateway/wireguard-key"), "{message}");
        assert!(!message.contains(&other), "{message}");
        assert_eq!(std::fs::read(&path).expect("network.toml"), seeded);
        assert!(commands.try_recv().is_err(), "published");
    }
}

/// D-118: what the console and `helios network load` send stays accepted: no
/// identity, an empty one, or the one in use under either spelling.
#[tokio::test]
async fn a_network_post_without_another_identity_is_accepted() {
    for identity in [
        None,
        Some(String::new()),
        Some(PRIVATE_KEY.to_string()),
        Some("00".repeat(32)),
    ] {
        let (_lock, _path) = crate::security_tests::isolated_config().await;
        let (state, _commands) = negotiating_state().await;
        post_network(&state, identity.as_deref())
            .await
            .unwrap_or_else(|(status, message)| panic!("{identity:?}: {status} {message}"));
    }
}

/// ECA-73: an SSH source inside the tunnel network that the start kept, as the
/// only SSH way in, may be posted back while it stays the only one. A new one,
/// one the start set aside, or the kept one beside another way in, is refused,
/// named, and nothing is written.
#[tokio::test]
async fn a_network_post_refuses_a_new_ssh_source_inside_the_tunnel() {
    const KEPT: &str = "100.102.179.1/32";
    const SET_ASIDE: &str = "100.102.179.2/32";
    for (source, overlay, accepted) in [
        (KEPT, false, true),
        (KEPT, true, false),
        ("100.70.0.9/32", false, false),
        (SET_ASIDE, false, false),
    ] {
        let (_lock, path) = crate::security_tests::isolated_config().await;
        let (state, _commands) = negotiating_state().await;
        {
            let mut running = state.network.write().await;
            running.allow_ssh_from = vec![KEPT.into()];
            running.ssh_sources_kept_in_tunnel = vec![KEPT.into()];
            running.ssh_sources_set_aside = vec![SET_ASIDE.into()];
        }
        let mut body = posted_network(&state, None).await;
        body.allow_ssh_from = vec![source.into()];
        if overlay {
            body.admin_ifaces = vec!["ts0".into()];
        }
        let mut headers = axum::http::HeaderMap::new();
        let version = network::version_of(&*state.network.read().await).expect("version");
        headers.insert(axum::http::header::IF_MATCH, version.parse().unwrap());
        let outcome = network::network_set(State(state.clone()), headers, SafeJson(body))
            .await
            .map(|_| ());
        if accepted {
            outcome.unwrap_or_else(|(status, message)| panic!("{source}: {status} {message}"));
        } else {
            let (status, message) = outcome.expect_err(source);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
            assert!(message.contains(source), "{message}");
            assert!(!path.exists(), "{source}: written");
        }
    }
}

#[tokio::test]
async fn a_network_post_provisions_a_first_identity() {
    let (_lock, _path) = crate::security_tests::isolated_config().await;
    let (state, mut commands) = negotiating_state().await;
    state.network.write().await.wg_private_key = Default::default();

    post_network(&state, Some(PRIVATE_KEY))
        .await
        .unwrap_or_else(|(status, message)| panic!("{status} {message}"));

    let Some(OrchestratorCmd::LoadNetworkConfig(published, _)) = commands.recv().await else {
        panic!("expected a network reload");
    };
    assert_eq!(published.wg_private_key.expose(), PRIVATE_KEY);
}

/// D-118: the rotation route reads the two spellings the gateway reads, and
/// hands over one.
#[tokio::test]
async fn a_hexadecimal_gateway_key_is_rotated_in_as_base64() {
    let (state, mut commands) = app_state(TunnelState::Down);
    let body = serde_json::from_value(serde_json::json!({ "private_key": "ab".repeat(32) }))
        .expect("request");

    let _ = network::gateway_key_set(State(state), SafeJson(body))
        .await
        .unwrap_or_else(|(status, message)| panic!("{status} {message}"));

    let Some(OrchestratorCmd::UpdateGatewayKey(key)) = commands.recv().await else {
        panic!("expected a key rotation");
    };
    assert_eq!(key.expose(), "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=");
}

/// What overtakes a request between the copy it edits and its write.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Overtaken {
    Not,
    InMemory,
    OnDisk,
}

/// D-81: a request refused with `409` writes nothing, and records nothing. The
/// `preshared_key` written by hand for a peer the request supplies another PSK
/// for must stay one the watcher can apply.
#[tokio::test]
async fn an_overtaken_request_holds_no_psk_of_the_file() {
    const IN_FILE: &str = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=";
    const SUPPLIED: &str = "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=";

    for case in [Overtaken::Not, Overtaken::InMemory, Overtaken::OnDisk] {
        let (_lock, path) = crate::security_tests::isolated_config().await;
        let (state, mut commands, _) = two_peers_on_disk(&path).await;
        let key_line = format!("public_key = \"{OTHER_KEY}\"\n");
        let raw = std::fs::read_to_string(&path).expect("network.toml");
        assert!(raw.contains(&key_line));
        let by_hand = raw.replace(
            &key_line,
            &format!("{key_line}preshared_key = \"{IN_FILE}\"\n"),
        );
        std::fs::write(&path, &by_hand).expect("network.toml");

        let (mut updated, _) = edit_of(&state).await;
        updated.peers[1].preshared_key = Some(SUPPLIED.into());
        let basis = {
            let running = state.network.read().await;
            network::EditBasis::new(
                &running,
                state
                    .admission_epochs
                    .publication_basis(&running, Some(&updated)),
            )
        };
        match case {
            Overtaken::Not => {}
            Overtaken::InMemory => state.network.write().await.peers[0].name = "renamed".into(),
            Overtaken::OnDisk => {
                let renamed = by_hand.replace("test-workstation", "renamed");
                std::fs::write(&path, renamed).expect("network.toml");
            }
        }

        let outcome = network::apply_network(&state, updated, basis).await;

        let held = state
            .admission_epochs
            .has_held_psk(OTHER_KEY, &IN_FILE.into());
        if case == Overtaken::Not {
            // The same request, not refused, does hold it.
            outcome.expect("written");
            assert!(held, "{case:?}");
        } else {
            let refused = outcome.expect_err("overtaken").0;
            assert_eq!(refused, StatusCode::CONFLICT, "{case:?}");
            assert!(!held, "{case:?}");
            assert!(commands.try_recv().is_err(), "{case:?}: nothing published");
        }
    }
}

/// D-141: a peer posed under a blocking key is told apart from a keyed one,
/// although the static-PSK table was read, until another PSK is posed for it.
/// A peer cut at its PSK ceiling is announced as blocked, like a peer posed
/// under a key nobody holds.
#[tokio::test]
async fn a_peer_cut_at_its_ceiling_is_served_as_blocked() {
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    app.feeds.ceiling.set_applied([PEER_KEY.to_string()].into());

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert_eq!(response["peers"][0]["psk_blocked"], true, "{response}");
    assert_eq!(response["peers"][0]["post_quantum"], false, "{response}");
}

#[tokio::test]
async fn status_publishes_a_peer_blocked_by_its_sealed_value_until_a_psk_replaces_it() {
    const BLOCKING: &str = "Hx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8=";
    let (app, _cmd_rx) = app_state(TunnelState::Up);
    let blocking = aether::SecretString::new(BLOCKING);
    app.feeds.blocked_psks.record(PEER_KEY, &blocking);
    app.network.write().await.peers[0].preshared_key = Some(blocking);

    let response = serde_json::to_value(status(State(app.clone())).await.0).unwrap();

    assert_eq!(response["peers"][0]["psk_blocked"], true, "{response}");
    // Nobody holds that key: the peer is protected by nothing it can use.
    assert_eq!(response["peers"][0]["post_quantum"], false, "{response}");
    assert!(
        response.get("static_psk_table_unread").is_none(),
        "{response}"
    );
    assert!(!response.to_string().contains("Hx8fHx8f"), "{response}");

    app.network.write().await.peers[0].preshared_key =
        Some("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".into());

    let response = serde_json::to_value(status(State(app)).await.0).unwrap();

    assert!(
        response["peers"][0].get("psk_blocked").is_none(),
        "{response}"
    );
}

/// V5 spec §11.2: a request built before the uplinks changed would write the
/// former ones back: it is refused, and writes nothing.
#[tokio::test]
async fn a_publication_built_before_an_uplink_change_is_refused() {
    let (_lock, path) = crate::security_tests::isolated_config().await;
    let (state, mut commands) = negotiating_state().await;
    let (updated, basis) = edit_of(&state).await;
    // What another request, or the uplink follower, does in between.
    state.network.write().await.wan_ifaces = vec!["wan-new".into()];

    let refused = network::apply_network(&state, updated, basis).await;

    assert!(
        matches!(refused, Err((StatusCode::CONFLICT, _))),
        "{refused:?}"
    );
    assert!(!path.exists(), "a refused request writes nothing");
    assert!(commands.try_recv().is_err());
}
