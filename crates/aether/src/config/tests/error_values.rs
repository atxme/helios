//! A refusal never repeats a value it refused: a secret pasted in the wrong
//! field must not reach the journal, the terminal or an API answer (D-101).

use super::*;

/// The shape of a 32-byte base64 key: what a PSK or a private key looks like.
const WITNESS: &str = "D101+Witness/SecretKeyMaterialDoNotPrint012=";

const FINGERPRINT_A: &str = "f1130fef349e6cc814e7cb3bb7805efe8a2939442c1f0dee6770e3843a20c7e0";
const FINGERPRINT_B: &str = "90177e19c0082f497f3b2b388630d45c1241639b212f4da2a9ad97e94e36bbee";

fn peer(name: &str, public_key: &str, address: &str) -> WgPeer {
    WgPeer {
        name: name.into(),
        public_key: public_key.into(),
        address: address.into(),
        address_v6: None,
        admin: false,
        preshared_key: None,
        key_negotiation_certificate_sha256: None,
        key_negotiation_pq_certificate_sha256: None,
        minimum_key_negotiation_mode: None,
        admission_id: None,
        persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    }
}

fn gateway() -> NetworkConfig {
    NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        allow_gateway_egress: true,
        peers: vec![
            peer("laptop", "key-a", "100.64.1.2/32"),
            peer("phone", "key-b", "100.64.1.3/32"),
        ],
        ..NetworkConfig::default()
    }
}

fn assert_silent(error: &HeliosError, expected: &[&str], case: &str) {
    for text in [
        format!("{error}"),
        format!("{error:#}"),
        format!("{error:?}"),
    ] {
        assert!(!text.contains(WITNESS), "{case}: {text}");
        // Nor the part before the padding or a base64 symbol.
        assert!(!text.contains("SecretKeyMaterial"), "{case}: {text}");
    }
    let text = error.to_string();
    for part in expected {
        assert!(text.contains(part), "{case}: `{part}` is missing: {text}");
    }
}

fn refused(change: impl FnOnce(&mut NetworkConfig), expected: &[&str], case: &str) {
    let mut config = gateway();
    change(&mut config);
    let error = config.validate().expect_err(case);
    assert_silent(&error, expected, case);
}

#[test]
fn a_refused_peer_field_is_never_repeated() {
    refused(
        |c| c.peers[1].address = WITNESS.into(),
        &["peers[1] (phone)", "/32", "44 characters"],
        "address without prefix",
    );
    refused(
        |c| c.peers[1].address = format!("{WITNESS}/32"),
        &["peers[1] (phone)", "/32", "characters"],
        "address with a prefix",
    );
    refused(
        |c| {
            c.peers[1].name = WITNESS.into();
            c.peers[1].address = "nonsense".into();
        },
        &["peers[1]", "/32"],
        "name of a refused entry",
    );
    refused(
        |c| c.peers[1].admission_id = Some(WITNESS.into()),
        &["peers[1] (phone)", "admission_id", "32"],
        "admission identifier",
    );
    refused(
        |c| {
            c.peers[0].public_key = WITNESS.into();
            c.peers[1].public_key = WITNESS.into();
        },
        &["peers[1] (phone)", "duplicate WireGuard public key"],
        "duplicate public key",
    );
    refused(
        |c| {
            for (peer, key) in c.peers.iter_mut().zip([WITNESS, "key-b"]) {
                peer.public_key = key.into();
                peer.key_negotiation_certificate_sha256 = Some(FINGERPRINT_A.into());
                peer.key_negotiation_pq_certificate_sha256 = Some(FINGERPRINT_B.into());
                peer.minimum_key_negotiation_mode =
                    Some(crate::key_negotiation::ProtectionMode::MlKem);
            }
        },
        &["peers[0] (laptop)", "peers[1] (phone)", "TLS"],
        "shared fingerprint",
    );
    refused(
        |c| {
            c.peers[0].name = WITNESS.into();
            c.peers[0].address_v6 = Some("fd12:3456:789a::2".parse().expect("address"));
        },
        &["peers[0]", "address_v6", "wg_address_v6"],
        "IPv6 VIP without a tunnel prefix",
    );
}

#[test]
fn a_refused_network_field_is_never_repeated() {
    let meshnet = || NordvpnMeshnetConfig {
        peer_cidrs: vec!["100.70.0.1/32".into()],
        ..NordvpnMeshnetConfig::default()
    };
    for (field, list) in [
        ("nordvpn_meshnet.peer_cidrs[1]", 0),
        ("nordvpn_meshnet.traffic_routing_peer_cidrs[0]", 1),
        ("nordvpn_meshnet.local_network_peer_cidrs[0]", 2),
    ] {
        refused(
            |c| {
                let mut meshnet = meshnet();
                match list {
                    0 => meshnet.peer_cidrs.push(WITNESS.into()),
                    1 => meshnet.traffic_routing_peer_cidrs.push(WITNESS.into()),
                    _ => meshnet.local_network_peer_cidrs.push(WITNESS.into()),
                }
                c.nordvpn_meshnet = Some(meshnet);
            },
            &[field, "44 characters"],
            field,
        );
    }
    refused(
        |c| {
            c.wg_iface = WITNESS.into();
            c.admin_ifaces = vec![WITNESS.into()];
        },
        &["admin_ifaces[0]", "tunnel interface", "44 characters"],
        "admin interface naming the tunnel",
    );
    refused(
        |c| {
            c.wan_ifaces = vec![WITNESS.into()];
            c.admin_ifaces = vec![WITNESS.into()];
        },
        &["admin_ifaces[0]", "WAN interface"],
        "admin interface naming an uplink",
    );
    refused(
        |c| {
            c.wg_iface = WITNESS.into();
            c.nordvpn_meshnet = Some(NordvpnMeshnetConfig {
                iface: WITNESS.into(),
                ..meshnet()
            });
        },
        &["nordvpn_meshnet.iface", "44 characters"],
        "meshnet on the tunnel interface",
    );
    refused(
        |c| {
            c.wan_ifaces = vec![WITNESS.into()];
            c.nordvpn_meshnet = Some(NordvpnMeshnetConfig {
                iface: WITNESS.into(),
                ..meshnet()
            });
        },
        &["nordvpn_meshnet.iface", "WAN"],
        "meshnet on an uplink",
    );
}

#[test]
fn a_refused_local_service_is_never_repeated() {
    let service = |name: &str, iface: &str| LocalService {
        name: name.into(),
        iface: iface.into(),
        host: Ipv4Addr::new(10, 88, 9, 17),
        peer: Ipv4Addr::new(10, 88, 9, 18),
        port: 9443,
    };
    refused(
        |c| c.local_services = vec![service(WITNESS, "vault0")],
        &["local_services[0]", "name", "44 characters"],
        "service name",
    );
    refused(
        |c| c.local_services = vec![service("vault", WITNESS)],
        &["local_services[0]", "iface", "44 characters"],
        "service interface",
    );
}

#[test]
fn an_unbindable_wg_address_is_never_repeated() {
    let mut config = gateway();
    config.wg_private_key = "key".into();
    config.wg_address = WITNESS.into();
    let error = config.api_bind().expect_err("no IPv4 host");
    assert_silent(&error, &["wg_address", "44 characters"], "wg_address");
}

#[test]
fn a_refused_file_never_repeats_an_address_or_a_legacy_name() {
    for (file, expected) in [
        (format!("wg_address_v6 = \"{WITNESS}\"\n"), "wg_address_v6"),
        (
            format!(
                "[[peers]]\nname = \"p\"\npublic_key = \"k\"\naddress = \"100.64.1.2/32\"\n\
                 address_v6 = \"{WITNESS}\"\n"
            ),
            "address_v6",
        ),
        (
            format!(
                "[[peers]]\nname = \"{WITNESS}\"\nminimum_key_negotiation_mode = \"classic\"\n"
            ),
            "peers[0]",
        ),
    ] {
        let error = NetworkConfig::from_toml(&file).expect_err("refused file");
        assert_silent(&error, &[expected], &file);
    }
}

/// The reason an API answer is built from: `serde_json` keeps the message of
/// the address deserializers.
#[test]
fn an_address_refusal_from_json_never_repeats_the_value() {
    for value in [
        WITNESS.to_string(),
        format!("{WITNESS}/64"),
        format!("fd00::1%{WITNESS}"),
    ] {
        for body in [
            serde_json::json!({ "wg_address_v6": value }),
            serde_json::json!({ "peers": [{
                "name": "p", "public_key": "k", "address": "100.64.1.2/32",
                "address_v6": value,
            }]}),
        ] {
            let Err(error) = serde_json::from_value::<NetworkConfig>(body) else {
                panic!("{value} must be refused");
            };
            let text = format!("{error} {error:?}");
            assert!(!text.contains("SecretKeyMaterial"), "{text}");
            assert!(text.contains("address_v6"), "{text}");
        }
    }
}

#[test]
fn a_long_all_hexadecimal_name_is_not_quoted() {
    use crate::error::{entry_label, quotable_name};
    let key = "d101d101d101d101d101d101d101d101";
    assert_eq!(quotable_name(key), None);
    assert_eq!(entry_label("peers", 3, key), "peers[3]");
    assert!(quotable_name(&key[1..]).is_some());
    assert!(quotable_name("gateway-paris-01.example_lab").is_some());
}
