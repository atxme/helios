//! Batch B41 (formal task RUST-01): the frame bound and the strict envelope
//! (FIL-01-P01, FIL-01-P02, spec §4.1 and §5.1).

use std::time::Duration;

use aether::key_negotiation::MAX_KEY_NEGOTIATION_MESSAGE_BYTES;

use super::fixtures::{bench, test_pki};
use crate::framing::{ClientMessage, ServerMessage};

/// Only the four length bytes are sent: a gateway that allocated and read
/// before judging the length would wait for a payload that never comes.
#[tokio::test]
async fn rust01_the_frame_length_is_judged_before_the_payload() {
    let pki = test_pki();
    let (_handler, task, client, server_addr) = bench(&pki);
    let cases = [
        (0, true),
        (MAX_KEY_NEGOTIATION_MESSAGE_BYTES + 1, true),
        (MAX_KEY_NEGOTIATION_MESSAGE_BYTES, false),
    ];
    for (length, refused_at_once) in cases {
        let connection = client
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(&u32::try_from(length).unwrap().to_be_bytes())
            .await
            .unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), connection.closed())
            .await
            .is_ok();
        assert_eq!(closed, refused_at_once, "announced length {length}");
        connection.close(0u32.into(), b"case complete");
    }
    client.close(0u32.into(), b"test complete");
    task.abort();
}

#[test]
fn rust01_the_envelope_refuses_unknown_and_duplicated_members() {
    let client = r#"{"type":"challenge_request","protocol_version":5}"#;
    assert!(serde_json::from_str::<ClientMessage>(client).is_ok());
    for refused in [
        r#"{"type":"challenge_request","protocol_version":5,"extra":1}"#,
        r#"{"type":"challenge_request","protocol_version":5,"protocol_version":5}"#,
        r#"{"type":"challenge_request","type":"challenge_request","protocol_version":5}"#,
        r#"{"type":"release","protocol_version":5}"#,
    ] {
        assert!(
            serde_json::from_str::<ClientMessage>(refused).is_err(),
            "{refused}"
        );
    }
    let server = r#"{"type":"error","error":{"code":"rejected"}}"#;
    assert!(serde_json::from_str::<ServerMessage>(server).is_ok());
    for refused in [
        r#"{"type":"error","error":{"code":"rejected"},"extra":1}"#,
        r#"{"type":"error","error":{"code":"rejected"},"error":{"code":"rejected"}}"#,
        r#"{"type":"error","type":"error","error":{"code":"rejected"}}"#,
    ] {
        assert!(
            serde_json::from_str::<ServerMessage>(refused).is_err(),
            "{refused}"
        );
    }
}

/// Gap recorded as it stands: `PublicError` does not refuse unknown members,
/// against spec §4.1, although its envelope does.
#[test]
fn rust01_the_public_error_currently_accepts_an_unknown_member() {
    let nested = r#"{"type":"error","error":{"code":"rejected","extra":1}}"#;
    assert!(serde_json::from_str::<ServerMessage>(nested).is_ok());
}
