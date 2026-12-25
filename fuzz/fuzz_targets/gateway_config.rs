#![no_main]

use aether::{key_negotiation::ProtectionMode, NetworkConfig, SecretString, TunnelState, WgPeer};
use helios_firewall::ruleset::{self, ChainKind, Match, Verdict};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    exercise(structured_config(data));
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(config) = toml::from_str::<NetworkConfig>(text) else {
        return;
    };
    if config.validate().is_ok() {
        exercise(config);
    }
});

fn structured_config(data: &[u8]) -> NetworkConfig {
    let byte = |index: usize| data.get(index).copied().unwrap_or(index as u8);
    let enabled = |bit: u8| byte(0) & bit != 0;
    let mut config = NetworkConfig::default();
    config.wan_ifaces = if enabled(1) {
        vec!["eth0".into(), "wlan0".into()]
    } else {
        vec!["eth0".into()]
    };
    config.lan_ifaces = if enabled(2) {
        vec!["lan0".into()]
    } else {
        Vec::new()
    };
    config.allow_ssh_from = if enabled(4) {
        vec!["192.0.2.0/24".into(), "2001:db8::/32".into()]
    } else {
        Vec::new()
    };
    config.admin_ifaces = if enabled(8) {
        vec!["tailscale0".into()]
    } else {
        Vec::new()
    };
    config.allow_dhcp_on_wan = enabled(16);
    config.allow_client_internet = enabled(32);
    config.allow_gateway_egress = byte(1) & 1 != 0;
    config.allow_ssh_over_tunnel = byte(1) & 2 != 0;
    config.allow_tunnel_icmp = byte(1) & 4 != 0;
    config.iperf_port = (byte(1) & 8 != 0).then(|| 1024 + u16::from(byte(2)));
    config.admin_iface = (byte(1) & 16 != 0).then(|| config.wg_iface.clone());
    config.split_tunnel_cidrs = match byte(2) % 4 {
        0 => Vec::new(),
        1 => vec!["10.0.0.0/8".into()],
        2 => vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
        _ => vec!["203.0.113.7/32".into()],
    };
    const KEYS: [&str; 3] = [
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    ];
    config.peers = (0..usize::from(byte(3) % 4))
        .map(|index| {
            let negotiates = byte(4 + index) & 1 != 0;
            WgPeer {
                name: format!("peer-{index}"),
                public_key: KEYS[index].into(),
                address: format!("100.64.1.{}/32", index + 2),
                address_v6: None,
                admin: byte(4 + index) & 2 != 0,
                preshared_key: None,
                key_negotiation_certificate_sha256: negotiates
                    .then(|| format!("{:064x}", index + 1)),
                key_negotiation_pq_certificate_sha256: negotiates
                    .then(|| format!("{:064x}", index + 17)),
                minimum_key_negotiation_mode: negotiates.then_some(ProtectionMode::MlKem),
                persistent_keepalive_secs: if negotiates {
                    1 + u16::from(byte(8 + index))
                } else {
                    u16::from(byte(8 + index))
                },
                admission_id: None,
            }
        })
        .collect();
    config.key_negotiation_port = config
        .peers
        .iter()
        .any(|peer| peer.minimum_key_negotiation_mode.is_some())
        .then_some(51821);
    config
}

fn exercise(config: NetworkConfig) {
    config
        .validate()
        .expect("the structured configuration generator must stay valid");
    exercise_runtime_adoption(&config);
    let policy = config.firewall_policy();
    for state in [
        TunnelState::Down,
        TunnelState::Connecting,
        TunnelState::Up,
        TunnelState::Failed,
        TunnelState::CaptivePortal,
    ] {
        let rules = ruleset::render(&policy, state)
            .expect("a validated configuration must render a firewall policy");
        if policy.is_fail_closed() {
            assert_eq!(rules.default_verdict, ruleset::DefaultVerdict::Drop);
        }
        if state != TunnelState::Up {
            assert!(rules.masquerade_out.is_empty());
            let tunnel = Match::InIface(policy.wg_iface.clone());
            assert!(
                !rules
                    .chain(ChainKind::Forward)
                    .any(|rule| rule.matches.contains(&tunnel) && rule.verdict == Verdict::Accept),
                "forwarding from the tunnel interface opened in state {state:?}"
            );
        }
        for rule in rules.rules {
            let _ = rule.to_string();
        }
    }
}

fn exercise_runtime_adoption(config: &NetworkConfig) {
    const SYNTHETIC_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    let mut current = config.duplicate();
    current.wg_private_key = SecretString::new(SYNTHETIC_KEY);
    for peer in &mut current.peers {
        peer.preshared_key = Some(SecretString::new(SYNTHETIC_KEY));
    }
    let mut incoming = config.duplicate();
    for peer in &mut incoming.peers {
        peer.preshared_key = None;
        if peer.minimum_key_negotiation_mode.is_some() {
            peer.minimum_key_negotiation_mode = None;
        }
    }
    incoming.adopt_runtime_secrets_from(&current);
    assert_eq!(incoming.wg_private_key.expose(), SYNTHETIC_KEY);
    for peer in &incoming.peers {
        assert_eq!(
            peer.preshared_key.as_ref().map(SecretString::expose),
            Some(SYNTHETIC_KEY)
        );
        let current_floor = current
            .peers
            .iter()
            .find(|known| known.public_key == peer.public_key)
            .and_then(|known| known.minimum_key_negotiation_mode);
        assert_eq!(peer.minimum_key_negotiation_mode, current_floor);
    }
}
