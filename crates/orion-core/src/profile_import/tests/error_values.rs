//! A refused document is described without repeating what it holds: a key
//! pasted in the wrong place must not reach the screen or a log (D-101).

use super::fixtures::v5_document;
use crate::profile_import::parse_profile_import;

/// The shape of a 32-byte base64 key.
const WITNESS: &str = "D101+Witness/SecretKeyMaterialDoNotPrint012=";

fn refusal(contents: &str, file_name: &str) -> String {
    let error = match parse_profile_import(contents, file_name) {
        Ok(_) => panic!("must be refused: {contents}"),
        Err(error) => error,
    };
    for text in [
        format!("{error}"),
        format!("{error:#}"),
        format!("{error:?}"),
    ] {
        // The INI reader lowercases the names it reads.
        let lowered = text.to_ascii_lowercase();
        assert!(!lowered.contains("secretkey"), "{contents}: {text}");
    }
    format!("{error:#}")
}

fn v1(profile: &str) -> String {
    format!(r#"{{"format":"orion-profile","version":1,"profile":{profile}}}"#)
}

#[test]
fn a_refused_json_document_keeps_its_position_and_no_value() {
    for document in [
        format!(r#"{{"format":"{WITNESS}","version":1,"profile":{{}}}}"#),
        format!(r#"{{"format":"orion-profile","version":"{WITNESS}"}}"#),
        format!(r#""{WITNESS}""#),
        v1(&format!(
            r#"{{"name":"p","persistent_keepalive":"{WITNESS}"}}"#
        )),
        v1(&format!(r#"{{"name":"p","type":"{WITNESS}"}}"#)),
        v1(&format!(r#"{{"name":"p","{WITNESS}":1}}"#)),
        v5_document(serde_json::json!({ "name": "p", "persistent_keepalive": WITNESS })),
        v5_document(serde_json::json!({ "name": "p", WITNESS: 1 })),
    ] {
        refusal(&document, "profile.json");
    }

    let text = refusal(
        &v1(r#"{"name":"p","persistent_keepalive":"often"}"#),
        "profile.json",
    );
    assert!(text.contains("ligne 1, colonne "), "{text}");
    let text = refusal(&v1(r#"{"name":"p","dns":"1.1.1.1"}"#), "profile.json");
    assert!(text.contains("`dns`"), "{text}");
    let text = refusal(&v1("{}"), "profile.json");
    assert!(text.contains("`name`"), "{text}");
}

#[test]
fn a_refused_wireguard_file_keeps_its_line_and_no_value() {
    let file = |interface: &str| {
        format!("[Interface]\nPrivateKey = a\n{interface}\n[Peer]\nPublicKey = b\nEndpoint = h:1\n")
    };
    for (contents, expected) in [
        (
            file(&format!("Address = 10.0.0.1/32, {WITNESS}")),
            "Address",
        ),
        (
            file(&format!("Address = 10.0.0.1/{WITNESS}, 10.0.0.2/32")),
            "Address",
        ),
        (format!("[{WITNESS}]\n"), "ligne 1"),
        (file(WITNESS), "[Interface]"),
        (file(&format!("{WITNESS}\n{WITNESS}")), "ligne 4"),
    ] {
        let text = refusal(&contents, "site.conf");
        assert!(text.contains(expected), "{expected}: {text}");
    }
}

#[test]
fn an_unrecognized_file_holding_only_a_key_is_not_quoted() {
    let text = refusal(WITNESS, "cle.txt");
    assert!(text.contains("cle.txt"), "{text}");
}
