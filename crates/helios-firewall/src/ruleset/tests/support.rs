//! Shared fixtures for ruleset renderer tests.

use super::super::*;
use aether::PolicyMode;

pub(super) fn policy() -> FirewallPolicy {
    FirewallPolicy {
        blocked_peers: Vec::new(),
        wan_ifaces: vec!["eth0".into()],
        lan_ifaces: vec!["eth1".into()],
        wg_peers: vec!["203.0.113.10".into()],
        wg_listen_port: Some(51820),
        key_negotiation_port: Some(51821),
        enrolment_port: None,
        mode: PolicyMode::FailClosed,
        allow_ssh_from: vec![],
        admin_ifaces: vec![],
        allow_dhcp_on_wan: false,
        allow_client_internet: false,
        allow_tunnel_icmp: false,
        allow_gateway_egress: false,
        allow_ssh_over_tunnel: false,
        iperf_port: None,
        wg_iface: "helios0".into(),
        admin_port: None,
        admin_iface: None,
        split_tunnel_cidrs: vec![],
        mss_clamp: None,
        captive_portal_gateway: None,
        nordvpn_meshnet: None,
        local_services: vec![],
    }
}

/// Valid fixtures are expected to compile; individual refusal tests call the
/// fallible renderer directly.
pub(super) fn render(policy: &FirewallPolicy, state: TunnelState) -> Ruleset {
    super::super::render(policy, state).expect("valid firewall test policy")
}

/// Textual rendering of a chain, for readable assertions.
pub(super) fn text(rs: &Ruleset, kind: ChainKind) -> Vec<String> {
    rs.chain(kind).map(|r| r.to_string()).collect()
}

/// Every tunnel state. The `match` has no wildcard: a new state fails to
/// compile here instead of silently escaping the invariants swept over it.
pub(super) fn every_state() -> [TunnelState; 5] {
    let _exhaustive = |state: TunnelState| match state {
        TunnelState::Down
        | TunnelState::Connecting
        | TunnelState::Up
        | TunnelState::Failed
        | TunnelState::CaptivePortal => {}
    };
    [
        TunnelState::Down,
        TunnelState::Connecting,
        TunnelState::Up,
        TunnelState::Failed,
        TunnelState::CaptivePortal,
    ]
}
