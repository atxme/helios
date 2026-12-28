//! What a refused request is answered with: no value of its body, which may
//! be the gateway's private key or a PSK (D-101).

use std::sync::Arc;

use aether::{NetworkConfig, OrchestratorCmd, TunnelState, WgPeer};
use axum::{body::Body, http::Request, routing::post, Router};
use tokio::sync::{broadcast, mpsc, RwLock};
use tower::ServiceExt as _;

use super::*;

/// The shape of a 32-byte base64 key.
const WITNESS: &str = "D101+Witness/SecretKeyMaterialDoNotPrint012=";
const PEER_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn app() -> (Router, AppState, mpsc::Receiver<OrchestratorCmd>) {
    let network = NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        wg_address: "100.64.0.1/10".into(),
        peers: vec![WgPeer {
            name: "test-workstation".into(),
            public_key: PEER_KEY.into(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: true,
            preshared_key: None,
            key_negotiation_certificate_sha256: None,
            key_negotiation_pq_certificate_sha256: None,
            minimum_key_negotiation_mode: None,
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }],
        ..NetworkConfig::default()
    };
    let policy = network.firewall_policy();
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let state = AppState::new(
        Arc::new(RwLock::new(network)),
        true,
        Arc::new(RwLock::new(TunnelState::Up)),
        broadcast::channel(8).0,
        cmd_tx,
        mpsc::channel(1).0,
        Arc::new(RwLock::new(policy)),
    );
    let router = Router::new()
        .route("/key", post(gateway_key_set))
        .route("/network", post(network_set))
        .route("/split", post(split_tunnel_set))
        .route("/revoke", post(peer_revoke))
        .with_state(state.clone());
    (router, state, cmd_rx)
}

async fn send(router: Router, state: &AppState, path: &str, body: &str) -> (StatusCode, String) {
    let version = version_of(&*state.network.read().await).expect("version");
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header("if-match", version)
        .body(Body::from(body.to_string()))
        .expect("request");
    let response = router.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, String::from_utf8(bytes.to_vec()).expect("UTF-8"))
}

/// What the gateway writes to its journal while a request is handled.
#[derive(Clone, Default)]
struct Journal(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Journal {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("journal").clone()).expect("UTF-8")
    }
}

/// Sends `body`, expects `status`, and returns the refusal once it is known
/// not to hold the witness.
///
/// The journal says the same thing, once, and holds the witness no more than
/// the answer does (SRS-TUN-019).
async fn refusal(path: &str, body: &str, status: StatusCode) -> String {
    let (router, state, mut commands) = app();
    let journal = Journal::default();
    let writer = journal.clone();
    let subscriber = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    // While a single subscriber is registered, `tracing` asks the thread that
    // reaches an event first whether anyone wants it: another test, with none,
    // would switch the event off for this one too. A second one lifts that.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let capture = tracing::dispatcher::set_default(&subscriber);
    let (answered, text) = send(router, &state, path, body).await;
    drop(capture);
    let written = journal.text();
    assert_eq!(written.matches(&text).count(), 1, "{body}: {written}");
    assert!(written.contains(" WARN "), "{body}: {written}");
    assert!(!written.contains("SecretKeyMaterial"), "{body}: {written}");
    assert_eq!(answered, status, "{body}: {text}");
    assert!(!text.contains("SecretKeyMaterial"), "{body}: {text}");
    assert!(commands.try_recv().is_err(), "{body}: nothing may be sent");
    text
}

#[tokio::test]
async fn a_rejected_body_is_answered_with_a_position_and_no_value() {
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
    let bare = format!("\"{WITNESS}\"");
    let text = refusal("/key", &bare, unprocessable).await;
    assert!(text.contains("line 1"), "{text}");

    for (body, field) in [
        (
            format!(r#"{{"wg_listen_port":"{WITNESS}"}}"#),
            "wg_listen_port",
        ),
        (
            format!(r#"{{"wg_address_v6":"{WITNESS}"}}"#),
            "wg_address_v6",
        ),
        (
            format!(
                r#"{{"peers":[{{"name":"p","public_key":"k","address":"a",
                "minimum_key_negotiation_mode":"{WITNESS}"}}]}}"#
            ),
            "peers[0].minimum_key_negotiation_mode",
        ),
        (
            r#"{"peers":[{"name":"p"}]}"#.to_string(),
            "missing field `public_key`",
        ),
    ] {
        let text = refusal("/network", &body, unprocessable).await;
        assert!(text.contains(field), "{field}: {text}");
        assert!(text.contains("line "), "{field}: {text}");
        assert!(text.contains("column "), "{field}: {text}");
    }

    // A value of a map key or of broken JSON.
    let text = refusal(
        "/key",
        &format!(r#"{{"private_key": {WITNESS}}}"#),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert!(text.contains("line 1"), "{text}");
}

#[tokio::test]
async fn an_undecodable_gateway_key_is_not_described_by_its_content() {
    let text = refusal(
        "/key",
        &format!(r#"{{"private_key":"{WITNESS}!"}}"#),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert!(text.contains("undecodable key"), "{text}");
    assert!(!text.contains("symbol"), "{text}");
}

#[tokio::test]
async fn a_refused_value_of_a_well_formed_body_is_never_repeated() {
    let text = refusal(
        "/split",
        &format!(r#"{{"cidrs":["10.0.0.0/8","{WITNESS}"]}}"#),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert!(text.contains("cidrs[1]"), "{text}");

    let text = refusal(
        "/network",
        &format!(r#"{{"wg_address":"100.64.0.1/10","allow_ssh_from":["{WITNESS}"]}}"#),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert!(text.contains("allow_ssh_from[0]"), "{text}");

    let text = refusal(
        "/revoke",
        &format!(r#"{{"name":"{WITNESS}"}}"#),
        StatusCode::NOT_FOUND,
    )
    .await;
    assert!(text.contains("44 characters"), "{text}");
}

/// The refusal of a PSK held before names the entry of the unvalidated body by
/// its position, never by its name or key when they could be a secret.
#[tokio::test]
async fn a_refused_psk_designates_the_body_entry_without_its_key() {
    let (router, state, _commands) = app();
    let psk = aether::SecretString::from("held-before");
    state
        .admission_epochs
        .record_replaced_psk(PEER_KEY, &psk, false);
    let body = serde_json::json!({
        "wg_address": "100.64.0.1/10",
        "peers": [{
            "name": WITNESS,
            "public_key": PEER_KEY,
            "address": "100.64.1.2/32",
            "preshared_key": "held-before",
        }],
    });
    let (status, text) = send(router, &state, "/network", &body.to_string()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert!(text.contains("peers[0]"), "{text}");
    assert!(!text.contains("SecretKeyMaterial"), "{text}");
    assert!(!text.contains(PEER_KEY), "{text}");
    assert!(!text.contains("held-before"), "{text}");
}

/// What `validate` refuses is a `400`, decided before anything is written
/// (D-108), and names the position without the value.
#[tokio::test]
async fn a_body_the_configuration_rules_refuse_is_a_400() {
    let peer =
        |key: &str, vip: &str| serde_json::json!({"name": "p", "public_key": key, "address": vip});
    for (body, named) in [
        (
            serde_json::json!({
                "wg_address": "100.64.0.1/10",
                "peers": [peer(WITNESS.trim_end_matches('='), "100.64.1.2/32")],
            }),
            "peers[0] (p): public_key",
        ),
        (
            serde_json::json!({"wg_address": "100.64.0.1/10", "wg_private_key": "SecretKeyMaterial"}),
            "wg_private_key",
        ),
        (
            serde_json::json!({
                "wg_address": "100.64.0.1/10",
                "peers": [{"name": "p", "public_key": PEER_KEY, "address": "100.64.1.2/32",
                    "preshared_key": "SecretKeyMaterial"}],
            }),
            "peers[0].preshared_key",
        ),
        (serde_json::json!({"wg_address": WITNESS}), "wg_address"),
        (
            serde_json::json!({
                "wg_address": "100.64.0.1/10",
                "peers": [peer(PEER_KEY, "100.64.1.2/32"), peer(PEER_KEY, "100.64.1.3/32")],
            }),
            "peers[1] (p)",
        ),
    ] {
        let text = refusal("/network", &body.to_string(), StatusCode::BAD_REQUEST).await;
        assert!(text.contains(named), "{named}: {text}");
    }
}
