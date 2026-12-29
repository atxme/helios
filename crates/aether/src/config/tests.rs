use super::*;

mod error_values;
mod ipv6;
mod local_services;
mod wg_key_form;
mod wg_shape;

/// A configuration reloaded from disk carries no secret — by design.
///
/// This is the accident the merge exists to prevent: `network.toml` is
/// written without the sealed private key and without the negotiated
/// PSKs, so applying it as-is would take the gateway's identity away and
/// leave every peer with a PSK slot filled on one side only. Every
/// handshake would then fail, with no recovery channel.
#[test]
fn a_reloaded_config_keeps_the_secrets_the_file_never_held() {
    let running = NetworkConfig {
        wg_private_key: "SECRET-DE-LA-GATEWAY".into(),
        key_negotiation_port: Some(51821),
        peers: vec![WgPeer {
            name: "poste".into(),
            public_key: "CLE-PUBLIQUE-DU-POSTE".into(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: false,
            preshared_key: Some("PSK-NEGOCIE".into()),
            key_negotiation_certificate_sha256: Some("empreinte-tls".into()),
            key_negotiation_pq_certificate_sha256: Some("empreinte-pq".into()),
            minimum_key_negotiation_mode: Some(crate::key_negotiation::ProtectionMode::MlKem),
            admission_id: None,
            persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }],
        ..NetworkConfig::default()
    };

    // What `heliosd peer add` leaves on disk: the same peer, a new one,
    // and nothing secret.
    let mut from_disk = NetworkConfig {
        peers: vec![
            WgPeer {
                preshared_key: None,
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                // A file that asks for less than what was reached: the
                // floor must not follow it down.
                minimum_key_negotiation_mode: None,
                admission_id: None,
                persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
                ..running.peers[0].duplicate()
            },
            WgPeer {
                name: "nouveau".into(),
                public_key: "CLE-DU-NOUVEAU".into(),
                address: "100.64.1.3/32".into(),
                address_v6: None,
                admin: false,
                preshared_key: None,
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                minimum_key_negotiation_mode: Some(crate::key_negotiation::ProtectionMode::MlKem),
                admission_id: None,
                persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            },
        ],
        ..NetworkConfig::default()
    };

    from_disk.adopt_runtime_secrets_from(&running);

    assert_eq!(from_disk.wg_private_key.expose(), "SECRET-DE-LA-GATEWAY");
    assert_eq!(from_disk.key_negotiation_port, Some(51821));
    assert_eq!(
        from_disk.peers[0]
            .preshared_key
            .as_ref()
            .map(SecretString::expose),
        Some("PSK-NEGOCIE"),
        "the negotiated PSK must survive a reload"
    );
    assert_eq!(
        from_disk.peers[0]
            .key_negotiation_certificate_sha256
            .as_deref(),
        Some("empreinte-tls")
    );
    assert_eq!(
        from_disk.peers[0].minimum_key_negotiation_mode,
        Some(crate::key_negotiation::ProtectionMode::MlKem),
        "the anti-downgrade floor only ever goes up"
    );

    // And the point of the whole exercise: the new peer is there.
    assert_eq!(from_disk.peers.len(), 2);
    assert_eq!(from_disk.peers[1].name, "nouveau");
    assert_eq!(from_disk.peers[1].preshared_key, None);
}

/// The `Debug` of the running configuration must not print the gateway
/// identity nor a peer PSK.
///
/// This is the derive, not a hand-written impl: it stays safe because the
/// two fields are `SecretString`. The test is what fails if one of them
/// ever goes back to a bare `String` (ADR-006 §5).
#[test]
fn the_debug_of_a_running_configuration_reveals_no_secret() {
    const KEY: &str = "cle-privee-de-la-gateway";
    const PSK: &str = "psk-negocie-du-pair";

    let mut config = NetworkConfig {
        wg_private_key: KEY.into(),
        ..NetworkConfig::default()
    };
    config.peers.push(WgPeer {
        name: "alice".into(),
        public_key: "CLE-PUBLIQUE-ALICE".into(),
        address: "100.64.1.2/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: Some(PSK.into()),
        key_negotiation_certificate_sha256: None,
        key_negotiation_pq_certificate_sha256: None,
        minimum_key_negotiation_mode: Some(crate::key_negotiation::ProtectionMode::MlKem),
        admission_id: None,
        persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    });

    let rendered = format!("{config:?}");
    assert!(!rendered.contains(KEY), "the identity leaked: {rendered}");
    assert!(!rendered.contains(PSK), "a PSK leaked: {rendered}");
    // The rest must stay readable, or the redaction would have cost the
    // diagnostic the `Debug` exists for.
    assert!(rendered.contains("alice"));
    assert!(rendered.contains("100.64.1.2/32"));
}

/// Duplication is named, and it really does copy the secrets.
///
/// Both halves matter: a `duplicate` that dropped them would silently
/// disarm the hot reload, which is what `adopt_runtime_secrets_from`
/// relies on.
#[test]
fn duplicating_a_configuration_carries_the_secrets_independently() {
    let mut original = NetworkConfig {
        wg_private_key: "identite".into(),
        ..NetworkConfig::default()
    };
    original.peers.push(WgPeer {
        name: "alice".into(),
        public_key: "CLE-PUBLIQUE-ALICE".into(),
        address: "100.64.1.2/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: Some("psk".into()),
        key_negotiation_certificate_sha256: None,
        key_negotiation_pq_certificate_sha256: None,
        minimum_key_negotiation_mode: Some(crate::key_negotiation::ProtectionMode::MlKem),
        admission_id: None,
        persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    });

    let copy = original.duplicate();
    assert_eq!(copy.wg_private_key.expose(), "identite");
    assert_eq!(
        copy.peers[0]
            .preshared_key
            .as_ref()
            .map(SecretString::expose),
        Some("psk")
    );
    assert_eq!(copy, original);

    // Independent: mutating one must not reach the other.
    original.wg_private_key = "autre".into();
    assert_eq!(copy.wg_private_key.expose(), "identite");
}

#[test]
fn config_empty_by_default() {
    let cfg = NetworkConfig::default();
    assert!(cfg.peers.is_empty());
    assert!(cfg.wan_ifaces.is_empty());
    assert!(
        !cfg.wireguard_ready(),
        "without a private key, nothing should come up"
    );
}

#[test]
fn deserializes_gateway_config() {
    let toml = r#"
            wan_iface = "eth0"
            lan_ifaces = ["eth1"]
            admin_iface = "helios0"
            wg_private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

            [[peers]]
            name = "workstation-peer"
            public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
            address = "100.64.1.2/32"
            admin = true
        "#;
    let cfg: NetworkConfig = toml::from_str(toml).unwrap();
    assert_eq!(cfg.wan_ifaces, vec!["eth0".to_string()]);
    // WireGuard defaults apply without being written.
    assert_eq!(cfg.wg_iface, "helios0");
    assert_eq!(cfg.wg_listen_port, 51820);
    assert_eq!(cfg.wg_address, "100.64.0.1/10");
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].address, "100.64.1.2/32");
    assert!(cfg.peers[0].admin);
    assert!(cfg.wireguard_ready());

    let policy = cfg.firewall_policy();
    assert!(policy.is_fail_closed());
    // Server role: the listen port must be open inbound, otherwise no
    // client can handshake.
    assert_eq!(policy.wg_listen_port, Some(51820));
    assert!(policy.wg_peers.is_empty(), "road-warrior: no outbound peer");
    // ICMP on the tunnel is the one opening that does not have to be
    // asked for: it routes nothing and only lets the gateway answer for
    // itself, to peers WireGuard has already authenticated.
    assert!(policy.allow_tunnel_icmp, "absent means open, for this one");
    assert!(
        !policy.allow_ssh_over_tunnel,
        "administrative access is never opened by omission"
    );
}

/// The tunnel openings are worth nothing until the interface can exist.
#[test]
fn the_tunnel_openings_follow_wireguard_readiness() {
    let toml = r#"
            wan_iface = "eth0"
            allow_ssh_over_tunnel = true
            iperf_port = 5202
        "#;
    let mut cfg: NetworkConfig = toml::from_str(toml).unwrap();
    assert!(
        !cfg.wireguard_ready(),
        "no private key: the interface cannot come up"
    );
    let policy = cfg.firewall_policy();
    assert!(!policy.allow_tunnel_icmp);
    assert!(!policy.allow_ssh_over_tunnel);
    assert_eq!(policy.iperf_port, None);

    cfg.wg_private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
    let policy = cfg.firewall_policy();
    assert!(policy.allow_tunnel_icmp);
    assert!(policy.allow_ssh_over_tunnel);
    assert_eq!(policy.iperf_port, Some(5202));
}

/// An out-of-band overlay is not gated on the tunnel it exists to survive.
#[test]
fn admin_ifaces_do_not_follow_wireguard_readiness() {
    let toml = r#"
            wan_iface = "eth0"
            admin_ifaces = ["tailscale0", "nordlynx"]
        "#;
    let cfg: NetworkConfig = toml::from_str(toml).unwrap();
    assert!(!cfg.wireguard_ready());
    assert_eq!(
        cfg.firewall_policy().admin_ifaces,
        vec!["tailscale0".to_string(), "nordlynx".to_string()],
        "the recovery path must not need the tunnel to be up"
    );
}

/// The tunnel interface is `allow_ssh_over_tunnel`'s business, not this list's.
#[test]
fn admin_ifaces_refuse_the_tunnel_and_the_wan() {
    for (field, value) in [("admin_ifaces", "helios0"), ("admin_ifaces", "eth0")] {
        let toml = format!(
            r#"
                wan_iface = "eth0"
                {field} = ["{value}"]
            "#
        );
        let cfg: NetworkConfig = toml::from_str(&toml).unwrap();
        let refusal = cfg
            .validate()
            .expect_err("not an out-of-band administration interface")
            .to_string();
        assert!(
            refusal.contains("admin_ifaces[0]") && refusal.contains(value),
            "the refusal must name the interface: {refusal}"
        );
    }
}

/// The exact configuration that locked the gateway out on 2026-09-01.
///
/// A deployment running through the tunnel read its own source address —
/// the peer VIP `100.89.226.187` — and pinned SSH to it. The rule held
/// until `heliosd` restarted, then the tunnel went away and took the only
/// permitted SSH source with it.
#[test]
fn allow_ssh_from_refuses_an_address_inside_the_tunnel() {
    let toml = r#"
            wan_iface = "eth0"
            wg_address = "100.64.0.1/10"
            wg_private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allow_ssh_from = ["100.89.226.187/32"]
        "#;
    let cfg: NetworkConfig = toml::from_str(toml).unwrap();
    let error = cfg.validate().unwrap_err().to_string();
    assert!(
        error.contains("100.89.226.187/32") && error.contains("admin_ifaces"),
        "the refusal must name the offending source and the way out: {error}"
    );

    // A LAN source is the shape that legitimately survives a tunnel
    // outage, and it must keep working.
    let toml = toml.replace("100.89.226.187/32", "192.168.1.41/32");
    let cfg: NetworkConfig = toml::from_str(&toml).unwrap();
    assert!(
        cfg.validate().is_ok(),
        "a LAN source is a valid way back in"
    );
}

/// The same lockout through the IPv6 address of the tunnel, whichever of the two
/// loads judges the file.
#[test]
fn allow_ssh_from_refuses_an_ipv6_address_inside_the_tunnel() {
    let file = |source: &str| {
        format!(
            "wan_iface = \"eth0\"\nwg_address = \"100.64.0.1/10\"\n\
             wg_address_v6 = \"fd00:1234:5678::1/64\"\n\
             wg_private_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n\
             allow_ssh_from = [\"{source}\"]\n"
        )
    };
    for source in [
        "fd00:1234:5678::2",
        "fd00:1234:5678::2/128",
        "fd00:1234:5678::/64",
    ] {
        let cfg: NetworkConfig = toml::from_str(&file(source)).unwrap();
        let error = cfg.validate().expect_err(source).to_string();
        assert!(
            error.contains(source) && error.contains("fd00:1234:5678::1/64"),
            "the refusal must name the source and the tunnel network: {error}"
        );
        let beside_an_overlay = format!("{}admin_ifaces = [\"ts0\"]\n", file(source));
        assert!(
            NetworkConfig::recovery_from_toml(&beside_an_overlay, &[], None)
                .allow_ssh_from
                .is_empty(),
            "{source}: kept for the recovery policy"
        );
    }
    let outside = file("fd00:1234:5678:1::2");
    let cfg: NetworkConfig = toml::from_str(&outside).unwrap();
    cfg.validate().expect("another network is a way back in");
    let kept = |raw: &str| NetworkConfig::recovery_from_toml(raw, &[], None).allow_ssh_from;
    assert_eq!(kept(&outside), ["fd00:1234:5678:1::2"]);
    // A prefix nobody can read leaves the rule without its data: no source
    // passes it, and the only SSH way in is kept, as the load keeps it.
    let unread = outside.replace("5678::1/64", "5678::1/x");
    assert_ne!(unread, outside);
    assert_eq!(kept(&unread), ["fd00:1234:5678:1::2"]);
    assert!(kept(&format!("{unread}admin_ifaces = [\"ts0\"]\n")).is_empty());
}

/// Containment, both directions, so the refusal cannot be stepped around.
#[test]
fn cidr_containment_handles_widths_and_families() {
    assert!(NetworkConfig::cidr_contains(
        "100.64.0.1/10",
        "100.89.226.187"
    ));
    assert!(NetworkConfig::cidr_contains(
        "100.64.0.1/10",
        "100.64.0.0/10"
    ));
    assert!(!NetworkConfig::cidr_contains(
        "100.64.0.1/10",
        "192.168.1.41"
    ));
    // Wider than the network: must not pass as « outside » on a technicality.
    assert!(!NetworkConfig::cidr_contains("100.64.0.1/10", "0.0.0.0/0"));
    // Mixed families never contain one another.
    assert!(!NetworkConfig::cidr_contains("100.64.0.1/10", "fd7a::1"));
    // Unparseable input backs a refusal, so it answers false.
    assert!(!NetworkConfig::cidr_contains("100.64.0.1/10", "not-an-ip"));
}

/// A diagnostic, so it is absent unless asked for by name.
#[test]
fn iperf_is_absent_from_a_default_configuration() {
    let cfg = NetworkConfig::default();
    assert_eq!(cfg.iperf_port, None);
    assert_eq!(cfg.firewall_policy().iperf_port, None);
}

/// Unlike the two tunnel openings, this one is scoped to the WAN and must
/// survive a gateway whose interface cannot come up: an operator upgrades
/// a gateway precisely when its tunnel is down.
#[test]
fn gateway_egress_is_opt_in_and_ignores_wireguard_readiness() {
    let cfg = NetworkConfig::default();
    assert!(
        !cfg.firewall_policy().allow_gateway_egress,
        "the gateway's own egress is never opened by omission"
    );

    let toml = r#"
            wan_iface = "eth0"
            allow_gateway_egress = true
        "#;
    let cfg: NetworkConfig = toml::from_str(toml).unwrap();
    assert!(!cfg.wireguard_ready());
    assert!(cfg.firewall_policy().allow_gateway_egress);
}

#[test]
fn meshnet_config_projects_explicit_peer_and_service_limits() {
    let toml = r#"
            wan_iface = "eth0"
            allow_gateway_egress = true

            [nordvpn_meshnet]
            peer_cidrs = ["100.113.254.10/32"]
            traffic_routing_peer_cidrs = ["100.113.254.10/32"]
            inbound_tcp_ports = [22, 9100]
        "#;
    let cfg: NetworkConfig = toml::from_str(toml).unwrap();
    cfg.validate().unwrap();

    let meshnet = cfg.firewall_policy().nordvpn_meshnet.unwrap();
    assert_eq!(meshnet.iface, "nordlynx");
    assert_eq!(meshnet.fwmark, 0xe1f1);
    assert_eq!(meshnet.peer_cidrs, ["100.113.254.10/32"]);
    assert_eq!(meshnet.traffic_routing_peer_cidrs, ["100.113.254.10/32"]);
    assert!(meshnet.local_network_peer_cidrs.is_empty());
    assert_eq!(meshnet.inbound_tcp_ports, [22, 9100]);
    assert!(meshnet.inbound_udp_ports.is_empty());
    assert!(meshnet.allow_icmp);
}

#[test]
fn meshnet_rejects_ambiguous_or_unbounded_configuration() {
    let valid = NordvpnMeshnetConfig {
        peer_cidrs: vec!["100.113.254.10/32".into()],
        ..NordvpnMeshnetConfig::default()
    };
    let mut cfg = NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        nordvpn_meshnet: Some(valid),
        ..NetworkConfig::default()
    };

    assert!(cfg.validate().is_err(), "HTTPS control egress is required");
    cfg.allow_gateway_egress = true;
    assert!(cfg.validate().is_ok());

    cfg.nordvpn_meshnet.as_mut().unwrap().iface = "eth0".into();
    assert!(cfg.validate().is_err(), "the overlay cannot also be a WAN");
    cfg.nordvpn_meshnet.as_mut().unwrap().iface = "nordlynx".into();
    cfg.nordvpn_meshnet.as_mut().unwrap().peer_cidrs = vec!["100.113.254.10/99".into()];
    assert!(cfg.validate().is_err(), "invalid CIDRs must fail closed");
    cfg.nordvpn_meshnet.as_mut().unwrap().peer_cidrs = vec!["100.113.254.10/32".into()];
    cfg.nordvpn_meshnet.as_mut().unwrap().inbound_tcp_ports = vec![22, 22];
    assert!(
        cfg.validate().is_err(),
        "duplicate ports are configuration errors"
    );
    cfg.nordvpn_meshnet.as_mut().unwrap().inbound_tcp_ports = vec![API_PORT];
    assert!(
        cfg.validate().is_err(),
        "the administration API must remain exclusive to the Helios tunnel"
    );
    cfg.nordvpn_meshnet
        .as_mut()
        .unwrap()
        .inbound_tcp_ports
        .clear();
    cfg.nordvpn_meshnet
        .as_mut()
        .unwrap()
        .traffic_routing_peer_cidrs = vec!["100.70.36.213/32".into()];
    assert!(
        cfg.validate().is_err(),
        "routing permission must not name an undeclared peer"
    );
    cfg.nordvpn_meshnet
        .as_mut()
        .unwrap()
        .traffic_routing_peer_cidrs = vec!["100.113.254.10/32".into()];
    cfg.nordvpn_meshnet
        .as_mut()
        .unwrap()
        .local_network_peer_cidrs = vec!["100.70.36.213/32".into()];
    assert!(
        cfg.validate().is_err(),
        "local-network permission must be a subset of routing peers"
    );
}

/// IPv6 Meshnet peers stay refused: NordVPN hands out IPv4 Meshnet
/// addresses, and the firewall's IPv6 Meshnet rules are only reachable from a
/// policy built in code until accepting them is decided.
#[test]
fn meshnet_refuses_ipv6_peer_cidrs() {
    let mut cfg = NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        allow_gateway_egress: true,
        nordvpn_meshnet: Some(NordvpnMeshnetConfig {
            peer_cidrs: vec!["100.113.254.10/32".into()],
            ..NordvpnMeshnetConfig::default()
        }),
        ..NetworkConfig::default()
    };
    assert!(cfg.validate().is_ok());

    let meshnet = cfg.nordvpn_meshnet.as_mut().unwrap();
    meshnet.peer_cidrs = vec!["100.113.254.10/32".into(), "2001:db8::5/128".into()];
    meshnet.traffic_routing_peer_cidrs = vec!["2001:db8::5/128".into()];
    assert!(cfg.validate().is_err(), "an IPv6 peer CIDR is refused");

    let meshnet = cfg.nordvpn_meshnet.as_mut().unwrap();
    meshnet.peer_cidrs = vec!["2001:db8::/64".into()];
    meshnet.traffic_routing_peer_cidrs.clear();
    assert!(cfg.validate().is_err(), "an IPv6 peer network is refused");
}

#[test]
fn repository_network_example_is_valid() {
    let cfg: NetworkConfig = toml::from_str(include_str!("../../../../config/network.toml"))
        .expect("the shipped network configuration must deserialize");
    cfg.validate()
        .expect("the shipped network configuration must validate");
}

/// Closing ICMP stays possible: the default is a choice, not a fixture.
#[test]
fn tunnel_icmp_can_be_closed_explicitly() {
    let toml = r#"
            wan_iface = "eth0"
            allow_tunnel_icmp = false
            wg_private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        "#;
    let cfg: NetworkConfig = toml::from_str(toml).unwrap();
    assert!(!cfg.firewall_policy().allow_tunnel_icmp);
}

#[test]
fn identities_require_unique_host_vips() {
    let peer = |name: &str, key: &str, address: &str| WgPeer {
        name: name.into(),
        public_key: key.into(),
        address: address.into(),
        address_v6: None,
        admin: false,
        preshared_key: None,
        key_negotiation_certificate_sha256: None,
        key_negotiation_pq_certificate_sha256: None,
        minimum_key_negotiation_mode: None,
        admission_id: None,
        persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    };
    let mut cfg = NetworkConfig {
        peers: vec![
            peer("a", "cle-a", "100.64.1.2/32"),
            peer("b", "cle-b", "100.64.1.2/32"),
        ],
        ..NetworkConfig::default()
    };
    assert!(cfg.validate_peer_identities().is_err());

    cfg.peers[1].address = "100.64.1.3/24".into();
    assert!(cfg.validate_peer_identities().is_err());

    cfg.peers[1].address = "100.64.1.3/32".into();
    assert!(cfg.validate_peer_identities().is_ok());
}

/// §3.3: a client TLS or PQ fingerprint belongs to one peer only. Loading
/// and hot reload refuse a table that shares one, designating both entries and
/// repeating neither key of a refused table (D-101).
#[test]
fn identities_require_unique_negotiation_certificates() {
    let peer = |name: &str, key: &str, address: &str, tls: char, pq: char| WgPeer {
        name: name.into(),
        public_key: key.into(),
        address: address.into(),
        address_v6: None,
        admin: false,
        preshared_key: None,
        key_negotiation_certificate_sha256: Some(tls.to_string().repeat(64)),
        key_negotiation_pq_certificate_sha256: Some(pq.to_string().repeat(64)),
        minimum_key_negotiation_mode: Some(crate::key_negotiation::ProtectionMode::MlKem),
        admission_id: None,
        persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    };
    let mut cfg = NetworkConfig {
        peers: vec![
            peer("a", "cle-a", "100.64.1.2/32", 'a', 'b'),
            peer("b", "cle-b", "100.64.1.3/32", 'c', 'd'),
        ],
        ..NetworkConfig::default()
    };
    cfg.validate_peer_identities()
        .expect("distinct certificates are accepted");

    for (tls, pq, kind) in [('a', 'd', "TLS"), ('c', 'b', "PQ")] {
        cfg.peers[1] = peer("b", "cle-b", "100.64.1.3/32", tls, pq);
        let refusal = cfg
            .validate_peer_identities()
            .expect_err("a shared certificate is refused")
            .to_string();
        assert!(
            refusal.contains(kind)
                && refusal.contains("peers[0] (a)")
                && refusal.contains("peers[1] (b)")
                && !refusal.contains("cle-a")
                && !refusal.contains("cle-b"),
            "{refusal}"
        );
    }
}

#[test]
fn key_negotiation_requires_a_distinct_nonzero_udp_port() {
    let mut config = NetworkConfig {
        key_negotiation_port: Some(0),
        ..NetworkConfig::default()
    };
    assert!(config.validate().is_err());
    config.key_negotiation_port = Some(config.wg_listen_port);
    assert!(config.validate().is_err());
    config.key_negotiation_port = Some(51821);
    assert!(config.validate().is_ok());
}

#[test]
fn configured_services_cannot_claim_the_builtin_speedtest_port() {
    let mut config = NetworkConfig {
        key_negotiation_port: Some(SPEEDTEST_PORT),
        ..NetworkConfig::default()
    };
    assert!(config.validate().is_err());

    config.key_negotiation_port = Some(51821);
    config.wg_listen_port = SPEEDTEST_PORT;
    assert!(config.validate().is_err());

    config.wg_listen_port = 51820;
    config.iperf_port = Some(SPEEDTEST_PORT);
    assert!(config.validate().is_err());

    config.iperf_port = Some(5201);
    assert!(config.validate().is_ok());
}

/// The API must listen on the tunnel address. On `127.0.0.1`, no Orion
/// client could reach provisioning, and the firewall rule filtering on
/// `admin_iface` could never apply.
#[test]
fn the_api_listens_on_the_tunnel_address() {
    let cfg = NetworkConfig {
        wg_private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        wg_address: "100.64.0.1/10".into(),
        ..NetworkConfig::default()
    };
    let bind = cfg.api_bind().expect("an IPv4 VIP is a bind address");
    assert_eq!(
        bind,
        "100.64.0.1:8080".parse::<SocketAddr>().expect("literal")
    );
    assert_eq!(bind.port(), API_PORT);
    assert_ne!(
        bind, API_BIND_LOOPBACK,
        "on loopback, provisioning would be unreachable"
    );
}

#[test]
fn the_raw_speedtest_uses_the_fixed_in_tunnel_port() {
    let cfg = NetworkConfig {
        wg_private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        wg_address: "100.64.0.1/10".into(),
        ..NetworkConfig::default()
    };
    let bind = cfg.speedtest_bind().expect("an IPv4 VIP is a bind address");
    assert_eq!(
        bind,
        "100.64.0.1:55182".parse::<SocketAddr>().expect("literal")
    );
    assert_eq!(bind.port(), SPEEDTEST_PORT);
    assert_eq!(
        NetworkConfig::default().speedtest_bind().expect("loopback"),
        "127.0.0.1:55182".parse::<SocketAddr>().expect("literal")
    );
    assert_eq!(SPEEDTEST_BIND_LOOPBACK.port(), SPEEDTEST_PORT);
}

/// Without a configured gateway, no reason to expose the API: loopback.
#[test]
fn falls_back_to_loopback_without_a_gateway() {
    assert_eq!(
        NetworkConfig::default().api_bind().expect("loopback"),
        API_BIND_LOOPBACK
    );
    assert_eq!(
        API_BIND_LOOPBACK,
        "127.0.0.1:8080".parse::<SocketAddr>().expect("literal")
    );

    // A tunnel address, but no identity: the interface is not brought up,
    // so there is no VIP to listen on yet.
    let cfg = NetworkConfig {
        wg_address: "100.64.0.1/10".into(),
        ..NetworkConfig::default()
    };
    assert!(!cfg.wireguard_ready());
    assert_eq!(cfg.api_bind().expect("loopback"), API_BIND_LOOPBACK);
    assert_eq!(
        cfg.speedtest_bind().expect("loopback"),
        SPEEDTEST_BIND_LOOPBACK
    );
}

/// The prefix is the data plane's business: a bare host still names the VIP.
#[test]
fn a_wg_address_without_prefix_still_names_the_vip() {
    let cfg = NetworkConfig {
        wg_private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        wg_address: " 100.64.0.1 ".into(),
        ..NetworkConfig::default()
    };
    assert_eq!(
        cfg.api_bind().expect("a bare IPv4 host is a bind address"),
        "100.64.0.1:8080".parse::<SocketAddr>().expect("literal")
    );
}

/// A configured gateway whose `wg_address` names no IPv4 host is refused,
/// not quietly moved to loopback: the tunnel could come up with its API out
/// of every client's reach. IPv6 is refused too, because the control plane
/// listens on the IPv4 VIP only (`ADRESSAGE-IPV6.md` §2.6).
#[test]
fn a_wg_address_without_an_ipv4_host_is_refused() {
    for wg_address in ["/10", "gateway/10", "100.64.0/10", "fd00::1/64", "fd00::1"] {
        let cfg = NetworkConfig {
            wg_private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            wg_address: wg_address.into(),
            ..NetworkConfig::default()
        };
        assert!(cfg.wireguard_ready(), "{wg_address}");
        for bind in [cfg.api_bind(), cfg.speedtest_bind()] {
            match bind {
                Err(HeliosError::Config(message)) => {
                    // Repeated only when it is an address; the length otherwise.
                    let shown = if wg_address == "fd00::1/64" {
                        wg_address.to_string()
                    } else {
                        format!("{} characters", wg_address.len())
                    };
                    assert!(message.contains("wg_address"), "{message}");
                    assert!(message.contains(&shown), "{message}");
                }
                other => panic!("{wg_address}: expected a config error, got {other:?}"),
            }
        }
    }
}

/// Serialises the tests that drive `HELIOS_NETWORK_CONFIG`.
///
/// The variable is **process-wide**, so two tests setting it run into each
/// other under the default parallel harness — one pointing the other's
/// `save()` at its own directory. A single test could ignore this; a second
/// one cannot, and adding a third without this lock would resurrect it.
#[cfg(unix)]
static NETWORK_CONFIG_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Production persistence never lets a runtime secret reach `network.toml`.
///
/// The projection is an allow-list, so a field added later stays off disk
/// until it is classified explicitly. This test complements that structural
/// guarantee by scanning the produced bytes for today's secrets themselves.
///
/// It scans the temporary files too — a secret written and renamed away is
/// still a secret that touched the disk.
#[cfg(unix)]
#[test]
fn production_save_excludes_runtime_secrets_and_development_keeps_only_identity() {
    let _guard = NETWORK_CONFIG_ENV.lock().unwrap_or_else(|e| e.into_inner());
    const PRIVATE_KEY: &str = "MOTIFCLEPRIVEEGATEWAYANEJAMAISECRIRE0000000=";
    const PSK: &str = "MOTIF-PSK-NEGOCIE-A-NE-JAMAIS-ECRIRE";

    let dir = std::env::temp_dir().join(format!(
        "aether-network-secrets-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test directory");
    let path = dir.join("network.toml");
    std::env::set_var("HELIOS_NETWORK_CONFIG", &path);

    // Hand `save` the complete runtime value on purpose: the persistence
    // boundary, rather than each caller, owns the public projection.
    let mut cfg = NetworkConfig {
        wg_private_key: PRIVATE_KEY.into(),
        wg_address: "100.64.0.1/10".into(),
        ..NetworkConfig::default()
    };
    cfg.peers.push(WgPeer {
        name: "poste".into(),
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        address: "100.64.1.2/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: Some(PSK.into()),
        key_negotiation_certificate_sha256: None,
        key_negotiation_pq_certificate_sha256: None,
        minimum_key_negotiation_mode: None,
        admission_id: None,
        persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    });

    let error = cfg.save().expect_err("secret-bearing save must fail");
    assert!(error
        .to_string()
        .contains("refusing to persist runtime secrets"));
    assert!(!path.exists(), "a refused save must not touch the file");

    cfg.save_redacted().expect("redacted save");

    for entry in std::fs::read_dir(&dir).expect("read_dir") {
        let entry = entry.expect("entry");
        let bytes = std::fs::read(entry.path()).expect("read");
        for (label, secret) in [("private key", PRIVATE_KEY), ("PSK", PSK)] {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "the {label} appears in {}",
                entry.path().display()
            );
        }
    }

    let persisted = NetworkConfig::load().expect("reload persisted config");
    assert!(persisted.wg_private_key.is_empty());
    assert_eq!(persisted.peers.len(), 1);
    assert_eq!(persisted.peers[0].name, "poste");
    assert_eq!(persisted.peers[0].preshared_key, None);

    // The dry-run exception is deliberately narrower than "save all": it
    // retains the simulated gateway identity and still excludes peer PSKs.
    cfg.save_for_development().expect("development save");
    let development = std::fs::read_to_string(&path).expect("development config");
    assert!(development.contains(PRIVATE_KEY));
    assert!(!development.contains(PSK));

    std::env::remove_var("HELIOS_NETWORK_CONFIG");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `network.toml` must never become world-readable, and above all not on a
/// **rewrite**.
///
/// This is the regression ADR-006 opens on: `save()` used to write its
/// temporary file with a plain `std::fs::write`, whose mode came from the
/// umask — 0644 for a daemon running as root. The `rename` carried that
/// mode onto the final file, silently undoing the `chmod 600` applied by
/// `scripts/target-bootstrap.sh`. The gateway lost it at its first peer
/// admission, and nothing said so.
///
/// Goes through `HELIOS_NETWORK_CONFIG`, which no other test in this crate
/// touches: there is nothing here to race against.
#[cfg(unix)]
#[test]
fn the_network_config_stays_private_across_rewrites() {
    use std::os::unix::fs::PermissionsExt as _;

    let _guard = NETWORK_CONFIG_ENV.lock().unwrap_or_else(|e| e.into_inner());

    let dir = std::env::temp_dir().join(format!(
        "aether-network-mode-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test directory");
    let path = dir.join("network.toml");
    std::env::set_var("HELIOS_NETWORK_CONFIG", &path);

    let cfg = NetworkConfig {
        wg_private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        wg_address: "100.64.0.1/10".into(),
        ..NetworkConfig::default()
    };
    cfg.save_redacted().expect("first save");
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600, "mode after the first save");

    cfg.save_redacted().expect("rewrite");
    assert_eq!(mode(&path), 0o600, "mode after a rewrite");

    std::env::remove_var("HELIOS_NETWORK_CONFIG");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn port_not_opened_if_the_gateway_is_not_ready() {
    // No private key -> we don't open a port with nothing behind it.
    let cfg = NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        ..NetworkConfig::default()
    };
    assert_eq!(cfg.firewall_policy().wg_listen_port, None);
}
/// `auto` states an intent, and the daemon resolved it against the kernel
/// at startup. A reload must not put the marker back: every egress rule
/// and the masquerade would then be bound to an interface literally named
/// `auto`, and the gateway would drop its own traffic.
#[test]
fn a_reload_keeps_the_resolved_uplink_rather_than_the_marker() {
    let mut from_disk = NetworkConfig {
        wan_ifaces: vec!["auto".into()],
        ..NetworkConfig::default()
    };
    let running = NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        ..NetworkConfig::default()
    };
    from_disk.adopt_runtime_secrets_from(&running);
    assert_eq!(from_disk.wan_ifaces, vec!["eth0".to_string()]);
    assert!(!from_disk.wan_iface_is_auto());
}

/// An operator who names an interface in the file gets that interface,
/// even if the running one was resolved: the file is the intent.
#[test]
fn a_reload_that_names_an_interface_replaces_the_resolved_one() {
    let mut from_disk = NetworkConfig {
        wan_ifaces: vec!["eth1".into()],
        ..NetworkConfig::default()
    };
    let running = NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        ..NetworkConfig::default()
    };
    from_disk.adopt_runtime_secrets_from(&running);
    assert_eq!(from_disk.wan_ifaces, vec!["eth1".to_string()]);
}

/// The marker is recognised however it is spelled and spaced, because a
/// missed one is a ruleset built around a device that does not exist.
#[test]
fn the_auto_marker_is_recognised_regardless_of_case_and_spacing() {
    for spelling in ["auto", "AUTO", " Auto ", "aUtO"] {
        let config = NetworkConfig {
            wan_ifaces: vec![spelling.into()],
            ..NetworkConfig::default()
        };
        assert!(config.wan_iface_is_auto(), "« {spelling} » is the marker");
    }
    let named = NetworkConfig {
        wan_ifaces: vec!["auto0".into()],
        ..NetworkConfig::default()
    };
    assert!(
        !named.wan_iface_is_auto(),
        "« auto0 » is a real interface name on some boards, not the marker"
    );
}

/// Runs `body` with `HELIOS_NETWORK_CONFIG` pointing at a fresh `network.toml`
/// holding `content`, or at a path that does not exist when `content` is `None`.
#[cfg(unix)]
fn with_network_file<T>(
    tag: &str,
    content: Option<&str>,
    body: impl FnOnce(&std::path::Path) -> T,
) -> T {
    let _guard = NETWORK_CONFIG_ENV.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!(
        "aether-legacy-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test directory");
    let path = dir.join("network.toml");
    if let Some(content) = content {
        std::fs::write(&path, content).expect("seed network.toml");
    }
    std::env::set_var("HELIOS_NETWORK_CONFIG", &path);
    let outcome = body(&path);
    std::env::remove_var("HELIOS_NETWORK_CONFIG");
    let _ = std::fs::remove_dir_all(&dir);
    outcome
}

/// A pre-v5 `network.toml`: one plain peer and one negotiating peer, both
/// still carrying `minimum_key_negotiation_mode = "classic"`.
#[cfg(unix)]
const LEGACY_CLASSIC_FILE: &str = r#"
wg_address = "100.64.0.1/10"
wg_private_key = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="

[[peers]]
name = "poste"
public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
address = "100.64.1.2/32"
minimum_key_negotiation_mode = "classic"
persistent_keepalive_secs = 0

[[peers]]
name = "negocie"
public_key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
address = "100.64.1.3/32"
key_negotiation_certificate_sha256 = "f1130fef349e6cc814e7cb3bb7805efe8a2939442c1f0dee6770e3843a20c7e0"
key_negotiation_pq_certificate_sha256 = "90177e19c0082f497f3b2b388630d45c1241639b212f4da2a9ad97e94e36bbee"
minimum_key_negotiation_mode = "classic"
persistent_keepalive_secs = 25
"#;

#[cfg(unix)]
#[test]
fn a_legacy_classic_floor_is_refused_at_load_and_names_the_peers() {
    with_network_file("refused", Some(LEGACY_CLASSIC_FILE), |_| {
        let error = NetworkConfig::load().expect_err("a classic floor must not load");
        let message = error.to_string();
        assert!(message.contains("poste"), "{message}");
        assert!(message.contains("negocie"), "{message}");
        assert!(
            message.contains("rewrites network.toml at startup"),
            "{message}"
        );
    });
}

#[cfg(unix)]
#[test]
fn a_legacy_classic_floor_is_migrated_per_peer_identity() {
    with_network_file("migrated", Some(LEGACY_CLASSIC_FILE), |path| {
        let migrated = NetworkConfig::migrate_legacy_classic_floor().expect("migration");
        assert_eq!(
            migrated,
            vec![
                LegacyFloorMigration {
                    peer: "poste".into(),
                    floor: None,
                },
                LegacyFloorMigration {
                    peer: "negocie".into(),
                    floor: Some(crate::key_negotiation::ProtectionMode::MlKem),
                },
            ]
        );

        let rewritten = std::fs::read_to_string(path).expect("read the migrated file");
        assert!(
            rewritten.contains("CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="),
            "the migration must not drop the rest of the file"
        );
        assert!(!rewritten.contains("\"classic\""), "{rewritten}");

        let loaded = NetworkConfig::load().expect("the migrated file loads");
        assert_eq!(loaded.peers[0].minimum_key_negotiation_mode, None);
        assert_eq!(
            loaded.peers[1].minimum_key_negotiation_mode,
            Some(crate::key_negotiation::ProtectionMode::MlKem)
        );
        assert!(
            NetworkConfig::migrate_legacy_classic_floor()
                .expect("second migration")
                .is_empty(),
            "a migrated file has nothing left to migrate"
        );
    });
}

/// Before v5 a PQ peer written without a floor defaulted to `classic`. With
/// that value gone, the same file failed startup ("no security floor") where
/// an explicit `classic` was migrated.
#[cfg(unix)]
#[test]
fn a_pq_peer_without_a_floor_is_migrated_like_a_legacy_classic_one() {
    let file = "wg_address = \"100.64.0.1/10\"\n\n[[peers]]\nname = \"negocie\"\npublic_key = \"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\"\naddress = \"100.64.1.3/32\"\nkey_negotiation_certificate_sha256 = \"f1130fef349e6cc814e7cb3bb7805efe8a2939442c1f0dee6770e3843a20c7e0\"\nkey_negotiation_pq_certificate_sha256 = \"90177e19c0082f497f3b2b388630d45c1241639b212f4da2a9ad97e94e36bbee\"\npersistent_keepalive_secs = 25\n";
    with_network_file("floorless", Some(file), |_| {
        let migrated = NetworkConfig::migrate_legacy_classic_floor().expect("migration");
        assert_eq!(
            migrated,
            vec![LegacyFloorMigration {
                peer: "negocie".into(),
                floor: Some(crate::key_negotiation::ProtectionMode::MlKem),
            }]
        );
        let loaded = NetworkConfig::load().expect("the migrated file loads");
        assert_eq!(
            loaded.peers[0].minimum_key_negotiation_mode,
            Some(crate::key_negotiation::ProtectionMode::MlKem)
        );
    });
}

#[cfg(unix)]
#[test]
fn nothing_to_migrate_leaves_the_file_byte_identical() {
    let current = "wg_address = \"100.64.0.1/10\"\n\n[[peers]]\nname = \"poste\"\npublic_key = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"\naddress = \"100.64.1.2/32\"\npersistent_keepalive_secs = 0\n";
    with_network_file("untouched", Some(current), |path| {
        let migrated = NetworkConfig::migrate_legacy_classic_floor().expect("migration");
        assert!(migrated.is_empty());
        assert_eq!(std::fs::read_to_string(path).expect("read"), current);
    });
}

#[cfg(unix)]
#[test]
fn a_missing_network_file_has_nothing_to_migrate() {
    with_network_file("missing", None, |path| {
        assert!(NetworkConfig::migrate_legacy_classic_floor()
            .expect("migration")
            .is_empty());
        assert!(!path.exists(), "a migration must not create the file");
    });
}

/// A floor raise rewrites one value of the document: a removed peer is not
/// brought back, another peer's PSK and the gateway identity stay, and a floor
/// is never lowered.
#[cfg(unix)]
#[test]
fn a_floor_raise_edits_one_value_of_the_file() {
    use crate::key_negotiation::ProtectionMode;
    let file = LEGACY_CLASSIC_FILE
        .replace("\"classic\"", "\"static_psk\"")
        .replace(
            "name = \"poste\"",
            "name = \"poste\"\npreshared_key = \"PSK-NOT-YET-READ\"",
        );
    // `poste` has no PQ identity: its floor is not one a negotiation raises.
    with_network_file("raise", Some(&file), |path| {
        let raised = raise_floor(
            "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            ProtectionMode::MlKem,
        )
        .expect("raise");
        assert!(raised);
        let mut expected: toml::Value = toml::from_str(&file).expect("seed parses");
        expected["peers"][1]["minimum_key_negotiation_mode"] = "ml_kem".into();
        let written = std::fs::read_to_string(path).expect("read");
        assert_eq!(
            written,
            toml::to_string_pretty(&expected).expect("serialize")
        );
        assert!(written.contains("PSK-NOT-YET-READ"), "{written}");

        assert!(raise_floor(
            "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            ProtectionMode::StaticPsk
        )
        .expect("no lowering"));
        for absent in [
            "CLE-RETIREE",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        ] {
            assert!(
                !raise_floor(absent, ProtectionMode::MlKem).expect("absent"),
                "{absent}"
            );
        }
        assert_eq!(std::fs::read_to_string(path).expect("read"), written);
    });
}

/// The typed validation is not run: a file it already refuses is edited, and
/// stays refused.
#[cfg(unix)]
#[test]
fn a_floor_raise_edits_a_file_the_typed_load_refuses() {
    use crate::key_negotiation::ProtectionMode;
    let file = LEGACY_CLASSIC_FILE
        .replace("\"classic\"", "\"static_psk\"")
        .replace(
            "persistent_keepalive_secs = 25",
            "persistent_keepalive_secs = 0",
        );
    with_network_file("invalid", Some(&file), |_| {
        NetworkConfig::load().expect_err("a negotiating peer without keep-alives");
        assert!(raise_floor(
            "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            ProtectionMode::MlKem
        )
        .expect("raise"));
        NetworkConfig::load().expect_err("still refused");
    });
}

/// The error of an unreadable file must not quote it: it may hold secrets.
#[cfg(unix)]
#[test]
fn a_floor_raise_refuses_an_unreadable_file_without_quoting_it() {
    use crate::key_negotiation::ProtectionMode;
    let file = "[[peers]]\npreshared_key = \"PSK-SECRET\" trailing\n";
    with_network_file("unreadable", Some(file), |path| {
        let error = raise_floor("CLE", ProtectionMode::MlKem).expect_err("unreadable");
        assert!(!error.to_string().contains("PSK-SECRET"), "{error}");
        assert_eq!(std::fs::read_to_string(path).expect("read"), file);
    });
}

/// Every path that parses `network.toml` reports where it failed, never what
/// the line holds: the error reaches the journal and the operator's terminal.
#[test]
fn a_parse_error_gives_its_position_and_never_quotes_the_file() {
    use crate::key_negotiation::ProtectionMode;
    let peer = "[[peers]]\nname = \"a\"\npublic_key = \"CLE\"\n";
    // The file, the position and key expected, and whether it parses as TOML.
    let files = [
        (
            format!("{peer}preshared_key = \"SECRET-SENTINEL\n"),
            "line 4",
            "preshared_key",
            false,
        ),
        (
            "wg_private_key = SECRET-SENTINEL\n".to_string(),
            "line 1",
            "wg_private_key",
            false,
        ),
        (
            "wg_listen_port = \"SECRET-SENTINEL\"\n".to_string(),
            "line 1",
            "wg_listen_port",
            true,
        ),
        (
            "wg_address = \"100.64.0.1/10\"\nwg_private_key = 8675309\n".to_string(),
            "line 2",
            "wg_private_key",
            true,
        ),
        // The address refusals are kept, but not for what is no address.
        (
            "wg_address_v6 = \"SECRET-SENTINEL\"\n".to_string(),
            "line 1",
            "wg_address_v6",
            true,
        ),
        // A value alone on its line must not pass for a key.
        (
            "wg_address = \"100.64.0.1/10\"\nSECRET-SENTINEL=\n".to_string(),
            "line 2",
            "TOML parse error",
            false,
        ),
    ];
    for (file, position, key, is_toml) in files {
        with_network_file("parse-error", Some(&file), |_| {
            let mut errors = vec![NetworkConfig::load().expect_err("refused")];
            if !is_toml {
                errors.push(
                    NetworkConfig::migrate_legacy_classic_floor().expect_err("refused at startup"),
                );
                errors.push(
                    raise_floor("CLE", ProtectionMode::MlKem).expect_err("refused at commit"),
                );
            }
            for error in errors {
                for text in [error.to_string(), format!("{error:?}")] {
                    assert!(!text.contains("SENTINEL"), "{text}");
                    assert!(!text.contains("8675309"), "{text}");
                    assert!(text.contains(position), "{file}: {text}");
                    assert!(text.contains(key), "{file}: {text}");
                }
            }
        });
    }
}

/// What is kept of an error must not carry a secret pasted where it does not
/// belong, through any of the ways an error is printed.
#[test]
fn a_parse_error_never_carries_a_misplaced_secret() {
    let peer = "[[peers]]\nname = \"a\"\npublic_key = \"CLE\"\naddress = \"100.64.1.2/32\"\n";
    let files = [
        format!("{peer}address_v6 = \"admin:SENTINEL\"\n"),
        "wg_address_v6 = \"aaaa.SENTINEL\"\n".to_string(),
        // Lines of a multi-line string, not keys of the file.
        "note = \"\"\"\nsentinel_secret = \\q\n\"\"\"\n".to_string(),
        "note = '''\nsentinel_secret = \u{1}\n'''\n".to_string(),
        // Quotes that a count of delimiters takes for a closed string.
        "note = \"\"\"\n\\\"\"\"\nsentinel_secret = \\q\n\"\"\"\n".to_string(),
        "# \"\"\"\nnote = \"\"\"\nsentinel_secret = \\q\n\"\"\"\n".to_string(),
        "x = '\"\"\"'\nnote = \"\"\"\nsentinel_secret = \\q\n\"\"\"\n".to_string(),
    ];
    for file in files {
        with_network_file("misplaced", Some(&file), |_| {
            let error = NetworkConfig::load().expect_err("refused");
            let mut texts = vec![error.to_string(), format!("{error:?}")];
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                texts.push(cause.to_string());
                source = cause.source();
            }
            for text in texts {
                assert!(!text.to_lowercase().contains("sentinel"), "{file}: {text}");
                assert!(text.contains("line "), "{file}: {text}");
            }
        });
    }
}

/// The field names serde knows of `T`, aliases included.
fn serde_fields<T: for<'de> serde::Deserialize<'de>>() -> &'static [&'static str] {
    use serde::de::{value::Error, Error as _, Visitor};

    struct Fields<'a>(&'a mut &'static [&'static str]);

    impl<'de> serde::Deserializer<'de> for Fields<'_> {
        type Error = Error;

        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> std::result::Result<V::Value, Error> {
            Err(Error::custom("not a structure"))
        }

        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> std::result::Result<V::Value, Error> {
            *self.0 = fields;
            Err(Error::custom("fields recorded"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map enum identifier ignored_any
        }
    }

    let mut fields: &'static [&'static str] = &[];
    assert!(T::deserialize(Fields(&mut fields)).is_err());
    assert!(!fields.is_empty(), "a structure with fields");
    fields
}

/// A parse error only names the keys of this list.
#[test]
fn every_configuration_field_is_a_key_an_error_may_name() {
    for field in [
        serde_fields::<NetworkConfig>(),
        serde_fields::<WgPeer>(),
        serde_fields::<NordvpnMeshnetConfig>(),
        serde_fields::<crate::policy::LocalService>(),
    ]
    .concat()
    {
        assert!(
            crate::error::CONFIGURATION_KEYS.contains(&field),
            "{field} is missing from CONFIGURATION_KEYS"
        );
    }
}

#[test]
fn client_dns_refuses_private_and_ipv6_entries() {
    let toml = r#"
            wan_iface = "eth0"
            wg_private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            client_dns = ["192.168.1.1"]
        "#;
    let cfg: NetworkConfig = toml::from_str(toml).unwrap();
    let error = cfg.validate().unwrap_err().to_string();
    assert!(
        error.contains("client_dns") && error.contains("192.168.1.1"),
        "the refusal must name the field and the address: {error}"
    );

    let toml = toml.replace("192.168.1.1", "2001:db8::1");
    assert!(
        toml::from_str::<NetworkConfig>(&toml).is_err(),
        "an IPv6 resolver does not deserialize"
    );
}

#[test]
fn proposal_follows_config_and_internet_flag() {
    use crate::client_dns::DEFAULT_CLIENT_DNS;
    use std::net::Ipv4Addr;

    let proposal = |toml: &str| {
        let cfg: NetworkConfig = toml::from_str(toml).unwrap();
        cfg.client_dns_proposal().servers
    };
    let defaults = DEFAULT_CLIENT_DNS.to_vec();

    assert_eq!(proposal("allow_client_internet = true"), defaults);
    assert_eq!(
        proposal("allow_client_internet = true\nclient_dns = [\"1.1.1.1\"]"),
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );
    assert!(proposal("allow_client_internet = true\nclient_dns = []").is_empty());
    assert!(proposal("allow_client_internet = false\nclient_dns = [\"1.1.1.1\"]").is_empty());
}

#[test]
fn client_dns_is_written_back_only_when_set() {
    let set = NetworkConfig {
        client_dns: Some(vec![Ipv4Addr::new(1, 1, 1, 1)]),
        ..NetworkConfig::default()
    };
    let raw = toml::to_string_pretty(&PersistedNetworkConfig::new(&set, false)).unwrap();
    assert!(raw.contains("client_dns = [\"1.1.1.1\"]"), "{raw}");

    let unset = NetworkConfig::default();
    let raw = toml::to_string_pretty(&PersistedNetworkConfig::new(&unset, false)).unwrap();
    assert!(!raw.contains("client_dns"), "{raw}");
}

fn recovery(raw: &str) -> NetworkConfig {
    NetworkConfig::recovery_from_toml(raw, &["wan-auto".into()], Some(&["eth-phys".into()]))
}

#[test]
fn recovery_keeps_only_the_administration_openings_of_a_refused_file() {
    let recovery = recovery(
        "wg_iface = \"wg-test\"\nwan_iface = [\"wan-test\"]\nadmin_iface_extra = [\"tailscale0\"]\n\
         allow_ssh_from = [\"192.0.2.0/24\"]\nallow_dhcp_on_wan = true\n\
         allow_gateway_egress = true\nlan_ifaces = [\"lan0\"]\nallow_client_internet = true\n\
         wg_listen_port = \"not a port\"\n[nordvpn_meshnet]\n\
         peer_cidrs = [\"0.0.0.0/0\"]\ninbound_tcp_ports = [22]\ninbound_udp_ports = [53]\n\
         traffic_routing_peer_cidrs = [\"100.64.0.0/10\"]\n\
         local_network_peer_cidrs = [\"100.64.0.0/10\"]\n",
    );

    assert_eq!(recovery.wg_iface, "wg-test");
    assert_eq!(recovery.wan_ifaces, ["wan-test"]);
    assert_eq!(recovery.admin_ifaces, ["tailscale0"]);
    assert_eq!(recovery.allow_ssh_from, ["192.0.2.0/24"]);
    assert!(recovery.allow_dhcp_on_wan && recovery.allow_gateway_egress);
    assert!(recovery.lan_ifaces.is_empty() && !recovery.allow_client_internet);
    assert!(recovery.peers.is_empty() && !recovery.wireguard_ready());
    let meshnet = recovery.nordvpn_meshnet.expect("meshnet transport");
    assert!(meshnet.peer_cidrs.is_empty());
    assert!(meshnet.inbound_tcp_ports.is_empty() && meshnet.inbound_udp_ports.is_empty());
    assert!(meshnet.traffic_routing_peer_cidrs.is_empty());
    assert!(meshnet.local_network_peer_cidrs.is_empty());
}

#[test]
fn recovery_from_a_file_that_is_not_toml_is_the_closed_default() {
    assert_eq!(
        recovery("admin_ifaces = [\"tailscale0\"\n"),
        NetworkConfig::default()
    );
}

#[test]
fn recovery_never_opens_ssh_on_a_wan_interface() {
    let recovery = recovery("wan_iface = \"eth0\"\nadmin_ifaces = [\"eth0\", \"tailscale0\"]\n");
    assert_eq!(recovery.admin_ifaces, ["tailscale0"]);
}

#[test]
fn recovery_drops_a_meshnet_the_normal_load_refuses() {
    let probe = "wan_iface = \"eth0\"\nallow_gateway_egress = true\n[nordvpn_meshnet]\n\
                 iface = \"eth0\"\nfwmark = 0\npeer_cidrs = [\"0.0.0.0/0\"]\n\
                 inbound_tcp_ports = [22, 8080]\n";
    assert_eq!(recovery(probe).nordvpn_meshnet, None);

    for (egress, table) in [
        (true, "fwmark = 0"),
        (true, "iface = \"\""),
        (true, "iface = \"helios0\""),
        (true, "iface = \"eth0\""),
        (true, "iface = \"an-interface-too-long\""),
        (true, "fwmark = \"mark\""),
        (false, "fwmark = 1"),
    ] {
        let raw = format!(
            "wan_iface = \"eth0\"\nallow_gateway_egress = {egress}\n[nordvpn_meshnet]\n{table}\n"
        );
        assert_eq!(recovery(&raw).nordvpn_meshnet, None, "{raw}");
    }
}

/// One refused value per key read back: each closes what depends on it.
#[test]
fn recovery_closes_what_depends_on_a_refused_or_unreadable_value() {
    for raw in [
        "wg_iface = 5\nadmin_ifaces = [\"tailscale0\"]\n",
        "wg_iface = \"\"\nadmin_ifaces = [\"tailscale0\"]\n",
        "wan_iface = \"eth0\"\nadmin_ifaces = [\"\"]\n",
        "wan_iface = \"eth0\"\nadmin_ifaces = [\"helios0\"]\n",
        "wan_iface = \"eth0\"\nadmin_ifaces = [\"an-interface-too-long\"]\n",
        "wan_iface = \"eth0\"\nadmin_ifaces = \"tailscale0\"\n",
        "wan_iface = \"eth0\"\nadmin_ifaces = [\"a0\"]\nadmin_iface_extra = [\"b0\"]\n",
        "admin_ifaces = [\"eth-phys\"]\n",
        "wan_iface = 12\nadmin_ifaces = [\"eth-phys\"]\n",
        "wan_iface = \"auto\"\nadmin_ifaces = [\"wan-auto\", \"eth-phys\"]\n",
        "wan_iface = [\"auto\", \"eth0\"]\nadmin_ifaces = [\"eth-phys\"]\n",
    ] {
        assert!(recovery(raw).admin_ifaces.is_empty(), "{raw}");
    }
    for raw in [
        "wan_iface = [\"auto\", \"eth0\"]\n",
        "wan_iface = [\"eth0\", \"\"]\n",
        "wan_iface = 12\n",
        "wan_iface = \"a0\"\nwan_ifaces = [\"b0\"]\n",
    ] {
        assert!(recovery(raw).wan_ifaces.is_empty(), "{raw}");
    }
    let flags = recovery(
        "wan_iface = \"eth0\"\nallow_dhcp_on_wan = \"yes\"\nallow_gateway_egress = 1\n\
         allow_ssh_from = \"192.0.2.1\"\n",
    );
    assert!(!flags.allow_dhcp_on_wan && !flags.allow_gateway_egress);
    assert!(flags.allow_ssh_from.is_empty());
    // Nothing tells the host's uplinks apart: no interface can be validated.
    let blind = NetworkConfig::recovery_from_toml("admin_ifaces = [\"tailscale0\"]\n", &[], None);
    assert!(blind.admin_ifaces.is_empty());
}

/// Every opening of a policy, as comparable strings.
fn openings(config: &NetworkConfig) -> std::collections::BTreeSet<String> {
    let policy = config.firewall_policy();
    let mut set = std::collections::BTreeSet::new();
    set.extend(policy.admin_ifaces.iter().map(|i| format!("admin {i}")));
    set.extend(policy.allow_ssh_from.iter().map(|s| format!("ssh {s}")));
    set.extend(policy.lan_ifaces.iter().map(|i| format!("lan {i}")));
    set.extend(policy.wg_peers.iter().map(|p| format!("peer {p}")));
    set.extend(
        policy
            .split_tunnel_cidrs
            .iter()
            .map(|c| format!("split {c}")),
    );
    set.extend(
        policy
            .local_services
            .iter()
            .map(|s| format!("service {s:?}")),
    );
    set.extend(policy.wg_listen_port.map(|p| format!("listen {p}")));
    set.extend(policy.allow_client_internet.then(|| "internet".to_string()));
    for wan in &policy.wan_ifaces {
        if policy.allow_dhcp_on_wan {
            set.insert(format!("dhcp {wan}"));
        }
        if policy.allow_gateway_egress {
            set.insert(format!("egress {wan}"));
        }
        if let Some(mesh) = &policy.nordvpn_meshnet {
            set.insert(format!("mesh-transport {wan} {}", mesh.fwmark));
        }
    }
    if let Some(mesh) = &policy.nordvpn_meshnet {
        for peer in &mesh.peer_cidrs {
            set.insert(format!("mesh-peer {} {peer}", mesh.iface));
        }
        for port in mesh.inbound_tcp_ports.iter().chain(&mesh.inbound_udp_ports) {
            set.insert(format!("mesh-port {} {port}", mesh.iface));
        }
    }
    set
}

#[test]
fn recovery_opens_nothing_a_valid_file_with_the_same_keys_could_not() {
    let base = "wan_iface = \"eth0\"\n";
    let port = "wg_listen_port";
    let mesh = "allow_gateway_egress = true\n[nordvpn_meshnet]\n";
    for (refused, valid) in [
        (
            "admin_ifaces = [\"eth0\", \"ts0\"]\n".to_string(),
            "admin_ifaces = [\"ts0\"]\n".to_string(),
        ),
        (
            "admin_ifaces = [\"helios0\", \"ts0\"]\n".to_string(),
            "admin_ifaces = [\"ts0\"]\n".to_string(),
        ),
        (
            "admin_ifaces = [\" \", \"ts0\"]\n".to_string(),
            "admin_ifaces = [\"ts0\"]\n".to_string(),
        ),
        (
            format!("allow_dhcp_on_wan = true\n{port} = \"x\"\n"),
            format!("allow_dhcp_on_wan = true\n{port} = 51820\n"),
        ),
        (
            format!("{mesh}peer_cidrs = [\"0.0.0.0/0\", \"x\"]\ninbound_tcp_ports = [8080]\n"),
            format!("{mesh}peer_cidrs = [\"100.64.0.0/10\"]\ninbound_tcp_ports = []\n"),
        ),
        (format!("{mesh}fwmark = 0\n"), format!("{mesh}fwmark = 1\n")),
        (
            format!("{mesh}iface = \"eth0\"\n"),
            format!("{mesh}iface = \"nordlynx\"\n"),
        ),
    ] {
        check_included(&format!("{base}{refused}"), &format!("{base}{valid}"));
    }
}

/// Every key of a file, those of its tables included.
fn keys(raw: &str) -> std::collections::BTreeSet<String> {
    let document: toml::Value = toml::from_str(raw).expect(raw);
    let mut keys = std::collections::BTreeSet::new();
    for (name, value) in document.as_table().expect("table") {
        keys.insert(name.clone());
        for inner in value.as_table().into_iter().flat_map(|table| table.keys()) {
            keys.insert(format!("{name}.{inner}"));
        }
    }
    keys
}

fn check_included(refused: &str, valid: &str) {
    assert_eq!(keys(refused), keys(valid), "{refused}");
    assert!(NetworkConfig::from_toml(refused).is_err(), "{refused}");
    let allowed = openings(&NetworkConfig::from_toml(valid).expect(valid));
    let recovered = openings(&recovery(refused));
    let extra: Vec<_> = recovered.difference(&allowed).collect();
    assert!(extra.is_empty(), "{refused} opens {extra:?}");
}

/// ECA-73: the recovery opens the SSH sources the load would open, key in the
/// file or not: those inside the tunnel are set aside beside another way in,
/// and kept when they are the only one.
#[test]
fn recovery_applies_the_tunnel_rule_to_ssh_sources() {
    let tunnel = "wan_iface = \"eth0\"\nwg_address = \"100.64.0.1/10\"\n";
    for key in [
        "",
        "wg_private_key = \"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=\"\n",
    ] {
        for (sources, expected) in [
            (
                "allow_ssh_from = [\"100.64.1.2\", \"192.0.2.1\"]\n",
                vec!["192.0.2.1"],
            ),
            (
                "allow_ssh_from = [\"100.64.1.2\"]\nadmin_ifaces = [\"ts0\"]\n",
                vec![],
            ),
            ("allow_ssh_from = [\"100.64.1.2\"]\n", vec!["100.64.1.2"]),
        ] {
            let raw = format!("{tunnel}{key}{sources}");
            let loaded = NetworkConfig::from_toml(&raw).expect(&raw);
            assert_eq!(loaded.allow_ssh_from, expected, "{raw}");
            assert_eq!(recovery(&raw).allow_ssh_from, expected, "{raw}");
            let extra: Vec<_> = openings(&recovery(&raw))
                .difference(&openings(&loaded))
                .cloned()
                .collect();
            assert!(extra.is_empty(), "{raw} opens {extra:?}");
        }
    }
    // The default tunnel address applies to a file that names none.
    let defaulted = "allow_ssh_from = [\"100.64.1.2\", \"192.0.2.1\"]\n";
    assert_eq!(recovery(defaulted).allow_ssh_from, ["192.0.2.1"]);
    // An address that cannot be read: nothing can be checked, and the only
    // way in is kept.
    for raw in [
        "wg_address = 5\nallow_ssh_from = [\"192.0.2.1\"]\n",
        "wg_private_key = 7\nwg_address = 5\nallow_ssh_from = [\"192.0.2.1\"]\n",
    ] {
        assert_eq!(recovery(raw).allow_ssh_from, ["192.0.2.1"], "{raw}");
        let beside = format!("{raw}admin_ifaces = [\"ts0\"]\n");
        assert!(recovery(&beside).allow_ssh_from.is_empty(), "{beside}");
    }
}

/// ECA-73: a file written before the rule, its key sealed and so absent from
/// it, still loads. Its source inside the tunnel is set aside beside another
/// SSH way in, kept as the only one, and named either way.
#[test]
fn the_load_sets_aside_an_ssh_source_inside_the_tunnel_or_keeps_the_only_way_in() {
    let tunnel = "wan_iface = \"eth0\"\nwg_address = \"100.64.0.1/10\"\n";
    let inside = "100.102.179.1/32";
    for key in [
        "",
        "wg_private_key = \"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=\"\n",
    ] {
        for (other, set_aside) in [("admin_ifaces = [\"nordlynx\"]\n", true), ("", false)] {
            let raw = format!("{tunnel}{key}{other}allow_ssh_from = [\"{inside}\"]\n");
            let loaded = NetworkConfig::from_toml(&raw).expect(&raw);
            let ssh = openings(&loaded)
                .iter()
                .any(|opening| opening.contains(inside));
            if set_aside {
                assert!(loaded.allow_ssh_from.is_empty(), "{raw}");
                assert_eq!(loaded.ssh_sources_set_aside, [inside], "{raw}");
                assert!(loaded.ssh_sources_kept_in_tunnel.is_empty(), "{raw}");
                assert!(!ssh, "{raw}");
            } else {
                assert_eq!(loaded.allow_ssh_from, [inside], "{raw}");
                assert_eq!(loaded.ssh_sources_kept_in_tunnel, [inside], "{raw}");
                assert!(loaded.ssh_sources_set_aside.is_empty(), "{raw}");
                assert!(ssh, "{raw}");
            }
            loaded.validate().expect("what the load kept stays valid");
            if !set_aside {
                // Spared only while it is the only way in.
                let mut beside = loaded.duplicate();
                beside.admin_ifaces = vec!["ts0".into()];
                assert!(beside.validate().is_err(), "{raw}");
            }
        }
    }
}

/// ECA-73: a source inside the tunnel that the load did not keep is refused,
/// key in the file or not, and named: the API and the reload take this path.
#[test]
fn a_new_ssh_source_inside_the_tunnel_is_refused_without_a_key_in_the_file() {
    let raw = "wan_iface = \"eth0\"\nwg_address = \"100.64.0.1/10\"\n\
               allow_ssh_from = [\"100.102.179.1/32\"]\n";
    let posted: NetworkConfig = toml::from_str(raw).unwrap();
    let error = posted.validate().expect_err("a new source").to_string();
    assert!(error.contains("100.102.179.1/32"), "{error}");

    // Neither one the load set aside, put back.
    let beside = format!("{raw}admin_ifaces = [\"nordlynx\"]\n");
    let mut loaded = NetworkConfig::from_toml(&beside).expect("loads");
    loaded.allow_ssh_from.push("100.102.179.1/32".into());
    assert!(loaded.validate().is_err());
    // A reload finds it new only if the start did not find it.
    let again = NetworkConfig::from_toml(&beside).expect("loads");
    assert!(again.finds_new_ssh_sources_in_tunnel(&again).is_empty());
    let added = beside.replace(
        "[\"100.102.179.1/32\"]",
        "[\"100.102.179.1/32\", \"100.70.0.9/32\"]",
    );
    let added = NetworkConfig::from_toml(&added).expect("loads");
    assert_eq!(
        again.finds_new_ssh_sources_in_tunnel(&added),
        ["100.70.0.9/32"]
    );
    assert!(added.finds_new_ssh_sources_in_tunnel(&again).is_empty());
}

/// An address that does not read as one keeps the sources the file declares:
/// dropping them would lock a remote operator out of a gateway to be repaired.
#[test]
fn recovery_keeps_the_ssh_sources_beside_an_unreadable_tunnel_address() {
    let raw = "wg_private_key = \"k\"\nwg_address = \"100.64.0.1/33\"\n\
               allow_ssh_from = [\"100.64.1.2\", \"192.0.2.1\"]\n";
    assert_eq!(recovery(raw).allow_ssh_from, ["100.64.1.2", "192.0.2.1"]);
}

#[test]
fn overlay_interfaces_are_named_even_in_a_refused_file() {
    assert_eq!(
        NetworkConfig::overlay_ifaces_in_toml(
            "wg_iface = \"ts0\"\nadmin_ifaces = [\"ts0\", 4]\nadmin_iface_extra = [\"wt0\"]\n\
             [nordvpn_meshnet]\nfwmark = 0\n"
        ),
        ["ts0", "wt0", "nordlynx"]
    );
}

/// The lock of `network.toml` as another writer holds it, taken without the
/// code under test.
#[cfg(unix)]
fn another_writer(path: &std::path::Path) -> std::fs::File {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let file = std::fs::File::create(name).expect("lock file");
    file.try_lock().expect("free");
    file
}

#[cfg(unix)]
fn writers_file(peers: usize) -> String {
    (0..peers)
        .map(|index| {
            format!(
                "[[peers]]\nname = \"p{index}\"\npublic_key = \"KEY-{index}\"\n\
                 address = \"100.64.1.{}/32\"\n",
                index + 2
            )
        })
        .collect()
}

/// A writer that read the file before a removal, and writes after it, would
/// bring the removed peer back: the removal waits for it (D-96).
#[cfg(unix)]
#[test]
fn a_removal_is_not_overwritten_by_the_writer_that_holds_the_file() {
    let file = writers_file(2);
    with_network_file("holder", Some(&file), |path| {
        let held = another_writer(path);
        let read = std::fs::read_to_string(path).expect("the holder's read");
        let removal = std::thread::spawn(|| NetworkConfig::remove_peer_on_disk("p0"));
        std::thread::sleep(std::time::Duration::from_millis(200));
        std::fs::write(path, read.replace("\"p1\"", "\"renamed\"")).expect("the holder's write");
        drop(held);
        removal.join().expect("thread").expect("removal");

        let written = std::fs::read_to_string(path).expect("read");
        assert!(
            !written.contains("CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo="),
            "{written}"
        );
        assert!(written.contains("renamed"), "{written}");
    });
}

/// A revocation is never held back by a writer that keeps the file: past the
/// bound it is written without the lock.
#[cfg(unix)]
#[test]
fn a_removal_is_applied_past_the_bound_of_a_kept_lock() {
    with_network_file("kept", Some(&writers_file(2)), |path| {
        let _held = another_writer(path);

        let removal = NetworkConfig::remove_peer_on_disk("p0")
            .expect("removal")
            .expect("p0 was admitted");

        assert_eq!(removal.removed, ["p0"]);
        assert!(removal.unlocked.is_some_and(|why| why.contains("locked")));
        let written = std::fs::read_to_string(path).expect("read");
        assert!(
            !written.contains("CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo="),
            "{written}"
        );
    });
}

#[cfg(unix)]
#[test]
fn concurrent_removals_do_not_lose_each_other() {
    const PEERS: usize = 16;
    for _ in 0..8 {
        with_network_file("concurrent", Some(&writers_file(PEERS)), |path| {
            std::thread::scope(|scope| {
                for index in 0..PEERS {
                    scope.spawn(move || {
                        NetworkConfig::remove_peer_on_disk(&format!("p{index}")).expect("removal")
                    });
                }
            });
            let written = std::fs::read_to_string(path).expect("read");
            assert!(!written.contains("KEY-"), "{written}");
        });
    }
}

/// A floor raise as the daemon does it: under the lock of the file.
fn raise_floor(
    public_key: &str,
    mode: crate::key_negotiation::ProtectionMode,
) -> crate::Result<bool> {
    NetworkConfig::lock()?.raise_peer_floor(public_key, mode, |_, _| true)
}

/// D-106: a `preshared_key` still in the file may be attested nowhere else (the
/// static-PSK table was not written). A redacted save keeps it for a peer kept
/// under the same identity, and writes no other PSK.
#[test]
fn a_redacted_save_keeps_the_psk_the_file_still_holds() {
    let pins = |byte: char| byte.to_string().repeat(64);
    let file = format!(
        "[[peers]]\nname = \"kept\"\npublic_key = \"CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo=\"\naddress = \"100.64.1.2/32\"\n\
         preshared_key = \"FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ=\"\n\
         [[peers]]\nname = \"repinned\"\npublic_key = \"CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=\"\naddress = \"100.64.1.3/32\"\n\
         preshared_key = \"FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=\"\nkey_negotiation_certificate_sha256 = \"{}\"\n\
         key_negotiation_pq_certificate_sha256 = \"{}\"\nminimum_key_negotiation_mode = \"ml_kem\"\n\
         persistent_keepalive_secs = 25\n\
         [[peers]]\nname = \"gone\"\npublic_key = \"DAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw=\"\naddress = \"100.64.1.4/32\"\n\
         preshared_key = \"FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhY=\"\n",
        pins('a'),
        pins('b'),
    );
    with_network_file("kept-psk", Some(&file), |path| {
        let mut running = NetworkConfig::load().expect("load");
        running.peers.pop();
        running.peers[0].preshared_key = Some("RUNTIME-PSK".into());
        running.peers[1].key_negotiation_certificate_sha256 = Some(pins('c'));

        running.save_redacted().expect("save");

        let written = std::fs::read_to_string(path).expect("read");
        assert!(
            written.contains("FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ="),
            "{written}"
        );
        for absent in [
            "RUNTIME-PSK",
            "FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=",
            "FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhY=",
        ] {
            assert!(!written.contains(absent), "{absent}: {written}");
        }
        NetworkConfig::load().expect("the written file loads");
    });
}

/// A value the typed read refuses, written by hand, must not make the file
/// lose the `preshared_key` it holds.
#[test]
fn a_redacted_save_keeps_the_psk_of_a_file_the_typed_read_refuses() {
    let file = "[[peers]]\nname = \"kept\"\npublic_key = \"CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo=\"\naddress = \"100.64.1.2/32\"\n\
                preshared_key = \"FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ=\"\n";
    let refused = format!("{file}minimum_key_negotiation_mode = \"unknown\"\n");
    with_network_file("refused-psk", Some(file), |path| {
        let running = NetworkConfig::load().expect("load");
        std::fs::write(path, &refused).expect("hand edit");

        running.save_redacted().expect("save");

        let written = std::fs::read_to_string(path).expect("read");
        assert!(
            written.contains("FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ="),
            "{written}"
        );
    });
}

/// The door opens only served, and a taken default port keeps it shut without
/// refusing a configuration that was already valid.
#[test]
fn the_enrolment_door_port_follows_its_settings() {
    let mut config = NetworkConfig {
        key_negotiation_port: Some(51821),
        ..NetworkConfig::default()
    };
    assert!(config.enrolment_door && config.enrolment_served.is_none());
    assert_eq!(config.enrolment_door_port(), Some(51822));
    assert_eq!(config.firewall_policy().enrolment_port, None);
    config.wg_listen_port = 51822;
    assert_eq!(config.enrolment_door_port(), None);
    config.wg_listen_port = 51820;
    config.enrolment_door = false;
    assert_eq!(config.enrolment_door_port(), None);
    config.enrolment_door = true;
    config.key_negotiation_port = None;
    assert_eq!(config.enrolment_door_port(), None);
}

#[test]
fn the_firewall_opens_only_the_door_port_that_is_listened_on() {
    let mut config = NetworkConfig {
        key_negotiation_port: Some(51821),
        ..NetworkConfig::default()
    };
    config.wg_private_key = crate::wg::generate_keypair().expect("keys").private_key;
    config.enrolment_served = Some(51822);
    assert_eq!(config.firewall_policy().enrolment_port, Some(51822));
    // A reload names another port: nothing of ours listens there.
    config.enrolment_port = Some(40000);
    assert_eq!(config.firewall_policy().enrolment_port, None);
    config.enrolment_port = None;
    config.enrolment_door = false;
    assert_eq!(config.firewall_policy().enrolment_port, None);
}
