//! A refused policy never repeats the value it refused (D-101).

use aether::config::NordvpnMeshnetConfig;

use super::super::{check_policy, parse_network};
use super::support::policy;

/// The shape of a 32-byte base64 key: what a PSK or a private key looks like.
const WITNESS: &str = "D101+Witness/SecretKeyMaterialDoNotPrint012=";

fn assert_silent(error: &aether::HeliosError, field: &str) {
    let text = format!("{error} {error:#} {error:?}");
    assert!(!text.contains("SecretKeyMaterial"), "{field}: {text}");
    assert!(text.contains(field), "{field}: {text}");
    assert!(text.contains("44 characters"), "{field}: {text}");
}

#[test]
fn the_public_parser_never_repeats_what_it_refuses() {
    let error = parse_network(WITNESS).expect_err("not a network");
    assert_silent(&error, "invalid IP network");
}

#[test]
fn a_policy_check_names_the_field_and_position_only() {
    let meshnet = || NordvpnMeshnetConfig {
        peer_cidrs: vec!["100.70.0.1/32".into()],
        ..NordvpnMeshnetConfig::default()
    };
    for field in [
        "split_tunnel_cidrs[1]",
        "allow_ssh_from[1]",
        "static_peer_addrs[0]",
        "nordvpn_meshnet.peer_cidrs[1]",
        "nordvpn_meshnet.traffic_routing_peer_cidrs[0]",
    ] {
        let mut p = policy();
        match field {
            "split_tunnel_cidrs[1]" => {
                p.split_tunnel_cidrs = vec!["192.168.1.0/24".into(), WITNESS.into()];
            }
            "allow_ssh_from[1]" => {
                p.allow_ssh_from = vec!["192.168.1.0/24".into(), WITNESS.into()];
            }
            "static_peer_addrs[0]" => p.wg_peers = vec![WITNESS.into()],
            "nordvpn_meshnet.peer_cidrs[1]" => {
                let mut meshnet = meshnet();
                meshnet.peer_cidrs.push(WITNESS.into());
                p.nordvpn_meshnet = Some((&meshnet).into());
            }
            _ => {
                let mut meshnet = meshnet();
                meshnet.traffic_routing_peer_cidrs = vec![WITNESS.into()];
                p.nordvpn_meshnet = Some((&meshnet).into());
            }
        }
        let error = check_policy(&p).expect_err(field);
        assert_silent(&error, field);
    }
}
