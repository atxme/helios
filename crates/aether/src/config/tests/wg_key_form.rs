//! One form per WireGuard peer key (D-117): the hexadecimal and base64
//! spellings of one key are one peer, wherever it is compared.

use super::*;
use base64::Engine as _;

const HEX: &str = "abababababababababababababababababababababababababababababababab";
const PSK: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
const PQ_PIN: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// The base64 spelling of the key [`HEX`] writes.
fn b64() -> String {
    base64::engine::general_purpose::STANDARD.encode([0xab; 32])
}

fn entry(name: &str, key: &str, host: u8, extra: &str) -> String {
    format!(
        "\n[[peers]]\nname = \"{name}\"\npublic_key = \"{key}\"\naddress = \"100.64.1.{host}/32\"\n{extra}"
    )
}

fn file(entries: &[String]) -> String {
    format!("wg_address = \"100.64.0.1/10\"\n{}", entries.concat())
}

#[test]
fn a_hexadecimal_peer_key_is_read_under_its_base64_form() {
    for spelling in [HEX.to_string(), HEX.to_ascii_uppercase(), b64()] {
        let content = file(&[entry("alice", &spelling, 2, "")]);
        with_network_file("key-form-read", Some(&content), |_| {
            let config = NetworkConfig::load().expect("an accepted key");
            assert_eq!(config.peers[0].public_key, b64());
        });
        let body = serde_json::json!({ "peers": [
            { "name": "alice", "public_key": spelling, "address": "100.64.1.2/32" }
        ] });
        let posted: NetworkConfig = serde_json::from_value(body).expect("an API body");
        assert_eq!(posted.peers[0].public_key, b64());
    }
}

#[test]
fn one_peer_written_in_both_forms_is_refused_as_a_duplicate() {
    let content = file(&[entry("alice", &b64(), 2, ""), entry("bob", HEX, 3, "")]);
    with_network_file("key-form-twice", Some(&content), |_| {
        let refusal = NetworkConfig::load()
            .expect_err("one key admitted twice")
            .to_string();
        assert!(refusal.contains("public key"), "{refusal}");
        assert!(
            !refusal.contains(HEX) && !refusal.contains(&b64()),
            "{refusal}"
        );
    });
}

#[test]
fn a_revocation_takes_out_the_entry_written_in_the_other_form() {
    // The name moved in the file: only the key still designates the peer.
    let content = file(&[entry("renamed", HEX, 2, "")]);
    with_network_file("key-form-revoke", Some(&content), |_| {
        let file = NetworkConfig::lock().expect("lock");
        assert!(file.remove_peer("alice", &b64()).expect("edit"));
        let left = NetworkConfig::load().expect("the edited file");
        assert!(left.peers.is_empty(), "the revoked key is still declared");
    });
}

#[test]
fn a_removal_on_disk_takes_every_spelling_and_names_the_canonical_key() {
    for (first, second) in [(HEX.to_string(), b64()), (b64(), HEX.to_string())] {
        let content = file(&[entry("alice", &first, 2, ""), entry("copy", &second, 3, "")]);
        with_network_file("key-form-disk", Some(&content), |_| {
            let removal = NetworkConfig::remove_peer_on_disk("alice")
                .expect("edit")
                .expect("an entry named alice");
            assert_eq!(removal.removed, ["alice", "copy"]);
            // What the sealed static-PSK table is purged by.
            assert_eq!(removal.public_key, Some(b64()));
            assert!(removal.still_refused.is_none());
        });
    }
}

#[test]
fn a_floor_is_raised_on_the_entry_written_in_hexadecimal() {
    let pin = format!("key_negotiation_pq_certificate_sha256 = \"{PQ_PIN}\"\n");
    let content = file(&[entry("alice", HEX, 2, &pin)]);
    with_network_file("key-form-floor", Some(&content), |path| {
        let raised = NetworkConfig::lock()
            .expect("lock")
            .raise_peer_floor(
                &b64(),
                crate::key_negotiation::ProtectionMode::MlKem,
                |_, _| true,
            )
            .expect("edit");
        assert!(raised, "the floor was not written");
        let written = std::fs::read_to_string(path).expect("network.toml");
        assert!(written.contains("minimum_key_negotiation_mode"));
    });
}

#[test]
fn a_redacted_save_keeps_the_psk_of_a_peer_written_in_hexadecimal() {
    let psk = format!("preshared_key = \"{PSK}\"\n");
    let content = file(&[entry("alice", HEX, 2, &psk)]);
    with_network_file("key-form-psk", Some(&content), |_| {
        let config = NetworkConfig::load().expect("load");
        let file = NetworkConfig::lock().expect("lock");
        let held = file.file_static_psks(&config).expect("read");
        assert_eq!(held.len(), 1, "the file's PSK is not tied to its peer");
        assert_eq!(held[0].0, b64());
        file.save_redacting_psks(&config, &|_, _| true)
            .expect("write");
        let written = NetworkConfig::load().expect("the written file");
        assert_eq!(
            written.peers[0]
                .preshared_key
                .as_ref()
                .map(SecretString::expose),
            Some(PSK),
            "the only copy of the PSK was dropped"
        );
    });
}

/// D-118: the identity is read in one form too. Hexadecimal is what the kernel
/// accepts and what the rest of the gateway cannot derive a public key from; a
/// spaced value passes the check of a supplied key, and the kernel refuses it.
#[test]
fn a_private_key_is_read_under_its_base64_form() {
    for spelling in [
        HEX.to_string(),
        format!("  {}\n", b64()),
        format!(" {HEX} "),
        b64(),
    ] {
        let posted: NetworkConfig =
            serde_json::from_value(serde_json::json!({ "wg_private_key": spelling }))
                .expect("an API body");
        assert_eq!(posted.wg_private_key.expose(), b64());
    }
    // What is no key stays as written, for the checks to refuse.
    let posted: NetworkConfig =
        serde_json::from_value(serde_json::json!({ "wg_private_key": " no-key " }))
            .expect("an API body");
    assert_eq!(posted.wg_private_key.expose(), " no-key ");
}

/// D-118: a removal hands the file's identity to the purge of the sealed table.
#[test]
fn a_removal_on_disk_hands_the_identity_over_in_base64() {
    let content = format!(
        "wg_private_key = \"{HEX}\"\n{}",
        file(&[entry("alice", &b64(), 2, "")])
    );
    with_network_file("key-form-identity", Some(&content), |_| {
        let removal = NetworkConfig::remove_peer_on_disk("alice")
            .expect("edit")
            .expect("an entry named alice");
        assert_eq!(removal.identity.expose(), b64());
    });
}
