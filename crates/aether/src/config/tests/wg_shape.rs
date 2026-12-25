//! The shape of the WireGuard keys and of `wg_address` (D-108): `validate`
//! refuses what the data plane refuses, and nothing else.

use super::*;

const PEER_B64: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const OTHER_B64: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const PEER_HEX: &str = "abababababababababababababababababababababababababababababababab";

/// Key shapes the kernel backend refuses.
fn refused_keys() -> Vec<String> {
    vec![
        String::new(),
        "not-a-key".into(),
        // 31 and 33 bytes.
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ==".into(),
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB".into(),
        // Padding left out, then trailing bits set.
        PEER_B64.trim_end_matches('=').into(),
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF=".into(),
        format!(" {PEER_B64}"),
        format!("{PEER_B64}\n"),
        format!("{PEER_HEX} "),
        PEER_HEX.replacen('a', "g", 1),
        PEER_HEX[1..].into(),
    ]
}

fn gateway(peers: &[&str]) -> NetworkConfig {
    NetworkConfig {
        wg_address: "100.64.0.1/10".into(),
        peers: peers
            .iter()
            .enumerate()
            .map(|(index, key)| WgPeer {
                name: format!("peer-{index}"),
                public_key: (*key).into(),
                address: format!("100.64.1.{}/32", index + 2),
                address_v6: None,
                admin: false,
                preshared_key: None,
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                minimum_key_negotiation_mode: None,
                admission_id: None,
                persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            })
            .collect(),
        ..NetworkConfig::default()
    }
}

fn refusal(config: &NetworkConfig, value: &str) -> String {
    let message = config
        .validate()
        .expect_err(&format!("refused: {value:?}"))
        .to_string();
    if value.trim().len() > 3 {
        assert!(!message.contains(value.trim()), "{message}");
    }
    message
}

#[test]
fn a_public_key_the_data_plane_cannot_read_is_refused_by_position() {
    for key in refused_keys() {
        let message = refusal(&gateway(&[PEER_B64, &key]), &key);
        assert!(
            message.contains("peers[1] (peer-1): public_key"),
            "{message}"
        );
    }
}

#[test]
fn every_key_form_the_data_plane_reads_is_accepted() {
    let upper = PEER_HEX.to_ascii_uppercase().replace("AB", "CD");
    gateway(&[PEER_B64, OTHER_B64, PEER_HEX, &upper])
        .validate()
        .expect("base64 and hexadecimal public keys");
}

#[test]
fn the_private_key_is_judged_as_the_daemon_reads_it() {
    let mut config = gateway(&[PEER_B64]);
    // Empty: the identity is in the sealed vault. The daemon trims the
    // plaintext one before using it.
    for accepted in [
        "".to_string(),
        "  ".to_string(),
        PEER_B64.to_string(),
        PEER_HEX.to_string(),
        format!(" {PEER_B64}\n"),
    ] {
        config.wg_private_key = accepted.as_str().into();
        config
            .check_private_key_shape()
            .unwrap_or_else(|e| panic!("{accepted:?}: {e}"));
    }
    for refused in refused_keys() {
        if refused.trim() != refused || refused.is_empty() {
            continue;
        }
        config.wg_private_key = refused.as_str().into();
        let message = config
            .check_private_key_shape()
            .expect_err(&format!("refused: {refused:?}"))
            .to_string();
        if refused.len() > 3 {
            assert!(!message.contains(&refused), "{message}");
        }
        config.validate().expect("not a rule of the file");
        assert!(message.contains("wg_private_key"), "{message}");
    }
}

#[test]
fn wg_address_is_an_ipv4_address_the_api_and_the_data_plane_both_read() {
    let mut config = gateway(&[PEER_B64]);
    // Empty: the gateway is not configured.
    for accepted in ["", " ", "100.64.0.1", "100.64.0.1/10", "10.0.0.1/32"] {
        config.wg_address = accepted.into();
        config
            .validate()
            .unwrap_or_else(|e| panic!("{accepted:?}: {e}"));
    }
    for refused in [
        "100.64.0.1/33",
        "100.64.0.1/",
        "100.64.0.1/abc",
        " 100.64.0.1/10",
        "100.64.0.1/10 ",
        "100.64.0.1 /10",
        "gateway/10",
        "100.64.0/10",
        "fd00::1/64",
        PEER_B64,
    ] {
        config.wg_address = refused.into();
        let message = refusal(&config, refused);
        assert!(message.contains("wg_address"), "{message}");
    }
}

fn file(first: &str, second: &str) -> String {
    format!(
        "wg_address = \"100.64.0.1/10\"\n\n\
         [[peers]]\nname = \"alice\"\npublic_key = \"{first}\"\naddress = \"100.64.1.2/32\"\n\n\
         [[peers]]\nname = \"bob\"\npublic_key = \"{second}\"\naddress = \"100.64.1.3/32\"\n"
    )
}

#[cfg(unix)]
#[test]
fn a_file_with_a_malformed_public_key_is_refused_at_load() {
    let raw = file(PEER_B64, "malformed-key");
    with_network_file("shape-load", Some(&raw), |_| {
        let message = NetworkConfig::load().expect_err("refused").to_string();
        assert!(message.contains("peers[1] (bob): public_key"), "{message}");
        assert!(!message.contains("malformed-key"), "{message}");
    });
}

/// A revocation is never held back (D-92): neither by the entry it removes
/// nor by another one.
#[cfg(unix)]
#[test]
fn a_peer_is_removed_whatever_the_shape_of_the_keys() {
    let raw = file("malformed-key", "other-malformed-key");
    with_network_file("shape-remove", Some(&raw), |path| {
        let removal = NetworkConfig::remove_peer_on_disk("alice")
            .expect("removal")
            .expect("alice is in the file");
        assert_eq!(removal.removed, ["alice"]);
        let refused = removal.still_refused.expect("bob is still malformed");
        assert!(refused.contains("public_key"), "{refused}");
        assert!(!refused.contains("malformed"), "{refused}");
        let written = std::fs::read_to_string(path).expect("rewritten");
        assert!(!written.contains("\"malformed-key\""), "{written}");

        let removal = NetworkConfig::remove_peer_on_disk("bob")
            .expect("removal")
            .expect("bob is in the file");
        assert_eq!(removal.still_refused, None);
    });
}

/// With a sealed identity the daemon never reads the file's `wg_private_key`:
/// a leftover there must not keep a working gateway from starting.
#[cfg(unix)]
#[test]
fn a_file_whose_unused_private_key_is_junk_still_loads() {
    let raw = format!(
        "wg_private_key = \"moved-to-the-vault\"\n{}",
        file(PEER_B64, OTHER_B64)
    );
    with_network_file("shape-unused-key", Some(&raw), |_| {
        NetworkConfig::load().expect("loads");
    });
}

fn file_with_psk(psk: &str) -> String {
    file(PEER_B64, OTHER_B64).replace(
        "name = \"bob\"\n",
        &format!("name = \"bob\"\npreshared_key = \"{psk}\"\n"),
    )
}

/// The data plane refuses such a PSK when it installs the peers, which stops
/// the gateway: the file is refused instead (spec V5 §9.1).
#[cfg(unix)]
#[test]
fn a_static_psk_the_data_plane_cannot_read_is_refused_at_load() {
    for psk in refused_keys() {
        // Blank is no PSK; a newline cannot be written in a basic string.
        if psk.trim().is_empty() || psk.contains('\n') {
            continue;
        }
        with_network_file("shape-psk", Some(&file_with_psk(&psk)), |_| {
            let message = NetworkConfig::load().expect_err(&psk).to_string();
            assert!(message.contains("peers[1].preshared_key"), "{message}");
            assert!(!message.contains(psk.trim()), "{message}");
        });
    }
}

#[cfg(unix)]
#[test]
fn every_static_psk_the_data_plane_installs_loads() {
    for psk in ["", "  ", PEER_B64, PEER_HEX] {
        with_network_file("shape-psk-ok", Some(&file_with_psk(psk)), |_| {
            NetworkConfig::load().unwrap_or_else(|e| panic!("{psk:?}: {e}"));
        });
    }
}

#[cfg(unix)]
#[test]
fn a_peer_with_a_malformed_static_psk_can_be_removed() {
    with_network_file("shape-psk-remove", Some(&file_with_psk("short")), |_| {
        let removal = NetworkConfig::remove_peer_on_disk("bob")
            .expect("removal")
            .expect("bob is in the file");
        assert_eq!(removal.still_refused, None);
    });
}

/// The entry left behind does not hold the revocation of another peer back,
/// and the refusal that remains names it without its value.
#[cfg(unix)]
#[test]
fn another_peer_is_removed_beside_a_malformed_static_psk() {
    let raw = file_with_psk("short");
    with_network_file("shape-psk-remove-other", Some(&raw), |path| {
        let removal = NetworkConfig::remove_peer_on_disk("alice")
            .expect("removal")
            .expect("alice is in the file");
        let written = std::fs::read_to_string(path).expect("rewritten");
        assert!(!written.contains("alice"), "{written}");
        let refused = removal.still_refused.expect("bob keeps the malformed PSK");
        assert!(refused.contains("peers[0].preshared_key"), "{refused}");
        assert!(!refused.contains("short"), "{refused}");
    });
}
