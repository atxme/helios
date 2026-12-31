use super::*;
use crate::IdentityCustody;
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Request},
};
use std::net::SocketAddr;
use tower::ServiceExt;

const PRIVATE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const PEER_PSK: &str = "Hx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8=";

fn state() -> (AppState, mpsc::Receiver<OrchestratorCmd>) {
    state_with_mode(true)
}

/// Same state, but in real mode: secret persistence there does not follow
/// the same rules as in dry-run, where the TPM is absent.
fn state_real() -> (AppState, mpsc::Receiver<OrchestratorCmd>) {
    state_with_mode(false)
}

fn state_with_mode(dry_run: bool) -> (AppState, mpsc::Receiver<OrchestratorCmd>) {
    let network = NetworkConfig {
        wan_ifaces: vec!["eth0".into()],
        admin_iface: Some("helios0".into()),
        wg_private_key: PRIVATE_KEY.into(),
        peers: vec![aether::WgPeer {
            name: "workstation".into(),
            public_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: true,
            preshared_key: Some(PEER_PSK.into()),
            key_negotiation_certificate_sha256: None,
            key_negotiation_pq_certificate_sha256: None,
            minimum_key_negotiation_mode: None,
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }],
        ..NetworkConfig::default()
    };
    let policy = network.firewall_policy();
    let (event_tx, _) = broadcast::channel(8);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    (
        AppState::new(
            Arc::new(RwLock::new(network)),
            dry_run,
            Arc::new(RwLock::new(TunnelState::Down)),
            event_tx,
            cmd_tx,
            auto_ack_psk_channel(),
            Arc::new(RwLock::new(policy)),
        ),
        cmd_rx,
    )
}

/// Serializes tests that persist `network.toml` and redirects the system
/// path to a disposable file.
///
/// `HELIOS_NETWORK_CONFIG` is process-wide state: without this lock, two
/// parallel tests would read each other's file and fail intermittently,
/// which is worse than a missing test.
pub(crate) async fn isolated_config() -> (tokio::sync::MutexGuard<'static, ()>, std::path::PathBuf)
{
    // Async lock: the tests that take it cross `await` points, which a
    // `std::sync::Mutex` cannot hold safely.
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let guard = LOCK.lock().await;
    let path = std::env::temp_dir().join(format!("helios-api-network-{}.toml", std::process::id()));
    std::env::set_var("HELIOS_NETWORK_CONFIG", &path);
    let _ = std::fs::remove_file(&path);
    (guard, path)
}

/// Admin request authenticated by the VIP of peer `workstation`, who is `admin`.
pub(crate) fn admin_request(uri: &str, body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    request
}

/// [`admin_request`] prepared from the configuration in use, whose version
/// `POST /api/network` requires. The other routes ignore it.
pub(crate) async fn current_request(state: &AppState, uri: &str, body: &str) -> Request<Body> {
    let version = crate::routes::version_of(&*state.network.read().await).unwrap();
    let mut request = admin_request(uri, body);
    request
        .headers_mut()
        .insert(header::IF_MATCH, version.parse().unwrap());
    request
}

/// Simulated orchestrator that acknowledges every PSK installation.
///
/// These tests exercise the router and the redaction of secrets, not the
/// data plane: without this sink, the channel would be closed and
/// provisioning would fail for a reason unrelated to what they verify.
fn auto_ack_psk_channel() -> mpsc::Sender<InstallPskRequest> {
    let (tx, mut rx) = mpsc::channel::<InstallPskRequest>(8);
    tokio::spawn(async move {
        while let Some(request) = rx.recv().await {
            let _ = request.reply.send(Ok(()));
        }
    });
    tx
}

/// The operator campaign sits on the admin surface, not the peer one.
///
/// Three probes of the same route, in the real router: a source tied to no
/// admitted peer, a browser origin that is not this host, and — in the
/// third — an admitted administrator whose gateway simply has no authority
/// to relay to. The first two must not be told the route exists; the third
/// is told the authority is missing, which is the one answer §8.5 allows
/// to be specific.
#[tokio::test]
async fn the_operator_campaign_routes_live_behind_the_admin_barrier() {
    const URI: &str = "/api/certificates/operator/operations/07070707070707070707070707070707";

    let (unknown_state, _cmd_rx) = state();
    let mut unknown = Request::builder().uri(URI).body(Body::empty()).unwrap();
    unknown.extensions_mut().insert(ConnectInfo(
        "100.64.9.9:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(unknown_state).oneshot(unknown).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "a source tied to no admitted peer must not reach a campaign"
    );

    let (cross_state, _cmd_rx) = state();
    let mut cross_origin = Request::builder()
        .uri(URI)
        .header(header::HOST, "100.64.0.1:8080")
        .header(header::ORIGIN, "https://hostile.example")
        .body(Body::empty())
        .unwrap();
    cross_origin.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(cross_state).oneshot(cross_origin).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "an inconsistent browser origin is refused before the caller is resolved"
    );

    let (admin_state, _cmd_rx) = state();
    let mut administrator = Request::builder().uri(URI).body(Body::empty()).unwrap();
    administrator.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(admin_state).oneshot(administrator).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the administrator is admitted; what is missing is the private channel"
    );
}

/// The status read sits on the admin surface like the rest of the campaign.
#[tokio::test]
async fn the_operator_status_is_an_admin_read() {
    const URI: &str = "/api/certificates/operator/status";

    let (unknown_state, _cmd_rx) = state();
    let mut unknown = Request::builder().uri(URI).body(Body::empty()).unwrap();
    unknown.extensions_mut().insert(ConnectInfo(
        "100.64.9.9:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(unknown_state).oneshot(unknown).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let (admin_state, _cmd_rx) = state();
    let mut administrator = Request::builder().uri(URI).body(Body::empty()).unwrap();
    administrator.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(admin_state).oneshot(administrator).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Every read of the gateway's state is an administrator's.
///
/// The API listens on the tunnel, where every admitted peer reaches it. These
/// routes list every peer with its endpoint and traffic, or stream the
/// journal that names them as they connect: a peer that is not an
/// administrator must learn nothing of its neighbours there.
#[tokio::test]
async fn every_state_read_requires_an_admin_peer() {
    const READS: &[&str] = &[
        "/api/status",
        "/api/trust",
        "/api/health",
        "/api/network",
        "/api/key-negotiation",
        "/api/key-negotiation/trust-enrolment/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "/api/certificates",
        "/api/firewall/rules",
        "/api/supervision",
        "/api/throughput",
        "/ws",
    ];
    fn read(uri: &str, source: &str) -> Request<Body> {
        let mut request = Request::builder().uri(uri).body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(source.parse::<SocketAddr>().unwrap()));
        request
    }

    for uri in READS {
        let (unknown, _cmd_rx) = state();
        let response = router(unknown)
            .oneshot(read(uri, "100.64.9.9:4242"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");

        let (non_admin, _cmd_rx) = state();
        non_admin.network.write().await.peers[0].admin = false;
        let response = router(non_admin)
            .oneshot(read(uri, "100.64.1.2:4242"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");

        let (admin, _cmd_rx) = state();
        let response = router(admin)
            .oneshot(read(uri, "100.64.1.2:4242"))
            .await
            .unwrap();
        assert!(
            ![StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&response.status()),
            "{uri}: {}",
            response.status()
        );
    }
}

/// Operator results have their own 64 KiB contract.
///
/// The trust-update protocol is chunked and uses a smaller 32 KiB request
/// bound. Reusing that constant here would make the tunnel reject a result
/// which Astra's public operator origin accepts. Invalid JSON below lets us
/// distinguish "the route read it" (`400`) from "the body limit stopped it"
/// (`413`) without constructing a signed authority result.
#[tokio::test]
async fn operator_results_use_the_operator_body_bound() {
    const URI: &str = "/api/certificates/operator/signer-results/07070707070707070707070707070707";

    let (within_state, _cmd_rx) = state();
    let within = " ".repeat(40 * 1024);
    let mut request = admin_request(URI, &within);
    request.headers_mut().insert(
        header::AUTHORIZATION,
        "Bearer invalid".parse().expect("header"),
    );
    let response = router(within_state).oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "a body above the trust-update bound but within the operator bound must reach the parser"
    );

    let (oversized_state, _cmd_rx) = state();
    let oversized = " ".repeat(astra_channel::MAX_OPERATOR_REQUEST_BYTES + 1);
    let mut request = admin_request(URI, &oversized);
    request.headers_mut().insert(
        header::AUTHORIZATION,
        "Bearer invalid".parse().expect("header"),
    );
    let response = router(oversized_state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// The vault copy has a bound of its own: a vault is larger than an operator
/// result, and the 64 KiB bound would refuse every real one.
#[tokio::test]
async fn vault_copy_route_refuses_a_non_admin_and_an_oversized_body() {
    const URI: &str = "/api/certificates/operator/vault-copy";
    const BODY: &str = r#"{"vault_base64":"e30="}"#;

    let (non_admin_state, _cmd_rx) = state();
    non_admin_state.network.write().await.peers[0].admin = false;
    let response = router(non_admin_state)
        .oneshot(admin_request(URI, BODY))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (within_state, _cmd_rx) = state();
    let within = " ".repeat(astra_channel::MAX_OPERATOR_REQUEST_BYTES + 1024);
    let response = router(within_state)
        .oneshot(admin_request(URI, &within))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "above the operator result bound, within the vault copy bound: the parser is reached"
    );

    let (oversized_state, _cmd_rx) = state();
    let oversized = " ".repeat(astra_channel::MAX_OPERATOR_VAULT_COPY_BODY_BYTES + 1);
    let response = router(oversized_state)
        .oneshot(admin_request(URI, &oversized))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let (admin_state, _cmd_rx) = state();
    let response = router(admin_state)
        .oneshot(admin_request(URI, BODY))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the administrator is admitted; what is missing is the private channel"
    );
}

/// The gateway publication is an administrative mutation: refused to a peer
/// that is not an administrator, and admitted to one, whatever the authority
/// behind it says.
#[tokio::test]
async fn publish_is_refused_to_a_non_admin() {
    const URI: &str = "/api/certificates/operator/gateway-identity/publish";
    const BODY: &str = r#"{"epoch":5,"transition_fingerprint":"0000000000000000000000000000000000000000000000000000000000000000"}"#;

    let (non_admin_state, _cmd_rx) = state();
    non_admin_state.network.write().await.peers[0].admin = false;
    let response = router(non_admin_state)
        .oneshot(admin_request(URI, BODY))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (admin_state, _cmd_rx) = state();
    let response = router(admin_state)
        .oneshot(admin_request(URI, BODY))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the administrator is admitted; what is missing is the private channel"
    );
}

/// Opening a campaign is an administrative mutation like any other.
///
/// Mounted beside the signer results, it inherits the same barriers in the
/// real router: an inconsistent browser origin is refused, a form post is
/// refused, the operator body bound holds, and an administrator whose gateway
/// has no authority is told only that.
#[tokio::test]
async fn an_operator_opening_is_an_administrative_mutation() {
    const URI: &str = "/api/certificates/operator/campaigns";
    const BODY: &str = r#"{"action":"fleet_leafs","reason":"r","requested_by":"alice"}"#;

    let (cross_state, _cmd_rx) = state();
    let mut cross_origin = admin_request(URI, BODY);
    cross_origin
        .headers_mut()
        .insert(header::HOST, "100.64.0.1:8080".parse().expect("header"));
    cross_origin.headers_mut().insert(
        header::ORIGIN,
        "https://hostile.example".parse().expect("header"),
    );
    let response = router(cross_state).oneshot(cross_origin).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (form_state, _cmd_rx) = state();
    let mut form = admin_request(URI, BODY);
    form.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse().expect("header"),
    );
    let response = router(form_state).oneshot(form).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let (oversized_state, _cmd_rx) = state();
    let oversized = " ".repeat(astra_channel::MAX_OPERATOR_REQUEST_BYTES + 1);
    let response = router(oversized_state)
        .oneshot(admin_request(URI, &oversized))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let (admin_state, _cmd_rx) = state();
    let response = router(admin_state)
        .oneshot(admin_request(URI, BODY))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the administrator is admitted; what is missing is the private channel"
    );
}

#[tokio::test]
async fn orion_cannot_relay_astra_stage_authorizations() {
    let (state, _cmd_rx) = state();
    let response = router(state)
        .oneshot(admin_request("/api/key-negotiation/stage", "{}"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn get_network_is_redacted_in_the_real_router() {
    let (state, _cmd_rx) = state();
    let response = router(state)
        .oneshot(
            Request::builder()
                .uri("/api/network")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(json["wg_private_key_configured"], true);
    assert_eq!(json["peers"][0]["preshared_key_configured"], true);
    assert!(!text.contains(PRIVATE_KEY));
    assert!(!text.contains(PEER_PSK));
    // The public half, on the other hand, must come out: it is the
    // `peer_public_key` the operator puts into client profiles.
    assert_eq!(
        json["wg_public_key"],
        aether::wg::public_from_private(PRIVATE_KEY).unwrap()
    );
}

/// The resolver proposal is served to admitted peers only.
#[tokio::test]
async fn client_dns_is_refused_to_an_unknown_source() {
    const URI: &str = "/api/client/dns";

    let (unknown_state, _cmd_rx) = state();
    let mut unknown = Request::builder().uri(URI).body(Body::empty()).unwrap();
    unknown.extensions_mut().insert(ConnectInfo(
        "100.64.9.9:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(unknown_state).oneshot(unknown).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_dns_serves_the_default_to_a_peer() {
    const URI: &str = "/api/client/dns";

    let (app_state, _cmd_rx) = state();
    app_state.network.write().await.allow_client_internet = true;
    let mut request = Request::builder().uri(URI).body(Body::empty()).unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(app_state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"servers": ["86.54.11.100", "86.54.11.200"]})
    );
}

#[tokio::test]
async fn client_dns_is_empty_without_client_internet() {
    const URI: &str = "/api/client/dns";

    let (app_state, _cmd_rx) = state();
    let mut request = Request::builder().uri(URI).body(Body::empty()).unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(app_state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json, serde_json::json!({"servers": []}));
}

#[tokio::test]
async fn network_view_shows_client_dns() {
    let (app_state, _cmd_rx) = state();
    app_state.network.write().await.client_dns = Some(vec![std::net::Ipv4Addr::new(1, 1, 1, 1)]);
    let response = router(app_state)
        .oneshot(
            Request::builder()
                .uri("/api/network")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["client_dns"], serde_json::json!(["1.1.1.1"]));
}

#[tokio::test]
async fn mutations_refuse_form_posts_and_posts_without_json_type() {
    for content_type in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
    ] {
        let (state, mut cmd_rx) = state();
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/api/tunnel/start");
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        let response = router(state)
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(cmd_rx.try_recv().is_err());
    }
}

#[tokio::test]
async fn speedtest_upload_accepts_a_bounded_binary_body_only_for_a_peer() {
    let (app_state, _cmd_rx) = state();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/api/speedtest/upload?bytes=4")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, "4")
        .body(Body::from("test"))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(app_state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let (app_state, _cmd_rx) = state_real();
    let response = router(app_state)
        .oneshot(
            Request::builder()
                .uri("/api/speedtest/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn speedtest_download_is_bounded_and_returns_the_requested_size() {
    let (app_state, _cmd_rx) = state();
    let mut request = Request::builder()
        .uri("/api/speedtest/download?bytes=32")
        .body(Body::empty())
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(app_state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64).await.unwrap();
    assert_eq!(body.len(), 32);

    let (app_state, _cmd_rx) = state();
    let uri = format!(
        "/api/speedtest/download?bytes={}",
        speedtest::MAX_TRANSFER_BYTES + 1
    );
    let mut request = Request::builder().uri(uri).body(Body::empty()).unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(app_state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn spoofed_proxy_headers_cannot_authorize_an_admin_mutation() {
    let (app_state, mut commands) = state_real();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/tunnel/start")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "100.64.1.2")
        .header("x-real-ip", "100.64.1.2")
        .header("forwarded", "for=100.64.1.2")
        .body(Body::from("{}"))
        .expect("request");
    let response = router(app_state).oneshot(request).await.expect("router");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        commands.try_recv().is_err(),
        "a spoofed source must not reach the orchestrator"
    );
}

#[tokio::test]
async fn mutation_requires_the_admin_peer_identified_by_its_vip() {
    let (non_admin_state, mut cmd_rx) = state();
    non_admin_state.network.write().await.peers[0].admin = false;
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/api/tunnel/start")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(non_admin_state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(cmd_rx.try_recv().is_err());

    let (state, mut cmd_rx) = state();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/api/tunnel/start")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(matches!(
        cmd_rx.recv().await,
        Some(OrchestratorCmd::Connect)
    ));
}

/// Test public key, distinct from the already-admitted peer's.
const NEW_KEY: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
/// Ce que la v5 exige de toute admission : les deux empreintes.
///
/// Un pair sans identité PQ est refusé, et le plancher `ml_kem` est
/// imposé — le défaut v4, qui retombait sur `classic` en l'absence de
/// certificat, produisait des pairs au premier handshake nu.
const ADMIT_IDENTITY: &str = concat!(
    r#""key_negotiation_certificate_sha256":"#,
    r#""aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","#,
    r#""key_negotiation_pq_certificate_sha256":"#,
    r#""bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb""#
);

/// Every administrative mutation, from every source, origin and admin flag.
///
/// The `gateway_api` fuzz target samples this matrix at random; here every
/// combination is checked once, deterministically, with its label in the
/// failure message. Authorized ⇔ admin, a known source, and no `Origin` or
/// a same-origin one.
#[tokio::test]
async fn every_admin_mutation_requires_an_admin_peer_a_known_source_and_a_matching_origin() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Origin {
        Absent,
        Same,
        Other,
    }

    // (label, peer address, known source)
    const SOURCES: [(&str, &str, bool); 4] = [
        ("known", "100.64.1.2:4242", true),
        ("unknown", "100.64.1.3:4242", false),
        ("known-mapped", "[::ffff:100.64.1.2]:4242", true),
        ("unknown-v6", "[2001:db8::2]:4242", false),
    ];
    const ORIGINS: [Origin; 3] = [Origin::Absent, Origin::Same, Origin::Other];
    // (uri, valid JSON body, the only command an authorized call may emit)
    type Expected = fn(&OrchestratorCmd) -> bool;
    let actions: [(&str, &str, Expected); 4] = [
        ("/api/tunnel/start", "{}", |c| {
            matches!(c, OrchestratorCmd::Connect)
        }),
        ("/api/tunnel/stop", "{}", |c| {
            matches!(c, OrchestratorCmd::Disconnect)
        }),
        ("/api/captive-portal/release", "{}", |c| {
            matches!(c, OrchestratorCmd::AcknowledgeCaptivePortal)
        }),
        (
            "/api/split-tunnel",
            r#"{"cidrs":["192.0.2.0/24","2001:db8::/32"]}"#,
            |c| matches!(c, OrchestratorCmd::SetSplitTunnel(_)),
        ),
    ];

    for admin in [true, false] {
        for (source_label, source, known) in SOURCES {
            for origin in ORIGINS {
                for (uri, body, expected) in actions {
                    let label =
                        format!("admin={admin} source={source_label} origin={origin:?} uri={uri}");
                    let (app_state, mut commands) = state();
                    app_state.network.write().await.peers[0].admin = admin;

                    let mut builder = Request::builder()
                        .method(Method::POST)
                        .uri(uri)
                        .header(header::CONTENT_TYPE, "application/json");
                    match origin {
                        Origin::Absent => {}
                        Origin::Same => {
                            builder = builder
                                .header(header::HOST, "gateway.invalid")
                                .header(header::ORIGIN, "https://gateway.invalid");
                        }
                        Origin::Other => {
                            builder = builder
                                .header(header::HOST, "gateway.invalid")
                                .header(header::ORIGIN, "https://other.invalid");
                        }
                    }
                    let mut request = builder.body(Body::from(body)).unwrap();
                    request
                        .extensions_mut()
                        .insert(ConnectInfo(source.parse::<SocketAddr>().unwrap()));

                    let response = router(app_state).oneshot(request).await.unwrap();
                    let status = response.status();
                    let authorized = admin && known && origin != Origin::Other;
                    if authorized {
                        assert_eq!(status, StatusCode::OK, "{label}: refused");
                        let command = commands
                            .try_recv()
                            .unwrap_or_else(|_| panic!("{label}: no command emitted"));
                        assert!(expected(&command), "{label}: wrong command variant");
                        assert!(
                            commands.try_recv().is_err(),
                            "{label}: more than one command"
                        );
                    } else {
                        assert!(
                            matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
                            "{label}: expected 401 or 403, got {status}"
                        );
                        assert!(commands.try_recv().is_err(), "{label}: command leaked");
                    }
                }
            }
        }
    }
}

/// A gateway holding a trust domain, for the two admission refusals below.
struct RecordingTrustHandler {
    contradiction: certificates::PinsContradiction,
    admitted: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl certificates::TrustUpdateHandler for RecordingTrustHandler {
    async fn withdraw_admission(&self, peer_wg_public_key: &str) {
        self.admitted
            .lock()
            .unwrap()
            .retain(|key| key != peer_wg_public_key);
    }

    async fn holds_record(&self, peer_wg_public_key: &str) -> bool {
        self.admitted
            .lock()
            .unwrap()
            .iter()
            .any(|key| key == peer_wg_public_key)
    }

    async fn pins_contradiction(
        &self,
        _peer: &aether::WgPeer,
    ) -> Option<certificates::PinsContradiction> {
        Some(self.contradiction)
    }

    async fn trust_enrolment(
        &self,
        _peer_wg_public_key: &str,
    ) -> Result<certificates::TrustEnrolmentView, certificates::TrustUpdateRefusal> {
        Err(certificates::TrustUpdateRefusal::Rejected)
    }

    async fn domain(
        &self,
    ) -> Result<certificates::CertificateDomainView, certificates::TrustUpdateRefusal> {
        Err(certificates::TrustUpdateRefusal::Rejected)
    }

    async fn admit_peer(
        &self,
        _name: &str,
        peer_wg_public_key: &str,
        _tls_certificate: aether::certificates::encoding::DerCertificate,
        _pq_certificate: Box<aether::key_negotiation::PqCertificate>,
    ) -> Result<(), certificates::TrustUpdateRefusal> {
        self.admitted
            .lock()
            .unwrap()
            .push(peer_wg_public_key.to_string());
        Ok(())
    }

    async fn trust_update(
        &self,
        _caller_wg_public_key: &str,
        _request: aether::certificates::transport::AuthenticatedTrustUpdateRequest,
    ) -> Result<certificates::TrustUpdateResponse, certificates::TrustUpdateRefusal> {
        Err(certificates::TrustUpdateRefusal::Rejected)
    }

    async fn stage_commit(
        &self,
        _caller_wg_public_key: &str,
        _request: Box<certificates::StageCommitRequest>,
    ) -> Result<(), certificates::TrustUpdateRefusal> {
        Err(certificates::TrustUpdateRefusal::Rejected)
    }
}

/// A gateway that holds a trust domain records the **leaves**, not their
/// digests. An admission that carries only the fingerprints would produce
/// a peer with no registry row: a client that connects and can never renew,
/// and nothing would say so until 80 % of its leaf's life.
#[tokio::test]
async fn admission_into_a_trust_domain_refuses_fingerprints_alone() {
    let (_lock, _path) = isolated_config().await;
    let (mut state, _cmd_rx) = state();
    state.trust_update = Some(Arc::new(RecordingTrustHandler {
        contradiction: certificates::PinsContradiction::OtherCertificates,
        admitted: Default::default(),
    }));

    let response = router(state)
        .oneshot(admin_request(
            "/api/peers",
            &format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let message = String::from_utf8_lossy(&body);
    assert!(
        message.contains("certificates"),
        "the refusal names what is missing: {message}"
    );
}

/// An admission of `NEW_KEY` with two leaves and the pins that name them.
fn laptop_admission(extra: &str) -> Request<Body> {
    use base64::Engine as _;

    // Sized like a real leaf: the route reads it, the stand-in registry
    // verifies nothing.
    let zeros = |length| base64::engine::general_purpose::STANDARD.encode(vec![0u8; length]);
    let pq = aether::key_negotiation::PqCertificate {
        version: aether::key_negotiation::PQ_CERTIFICATE_VERSION,
        serial: [3; 16],
        subject: "laptop".into(),
        issuer: "CA-PQ".into(),
        role: aether::key_negotiation::PqCertificateRole::Client,
        wireguard_public_key: NEW_KEY.into(),
        ml_dsa_87_public_key: zeros(2592),
        not_before_unix: 1,
        not_after_unix: 86_400,
        ml_dsa_87_signature: zeros(4627),
    };
    let tls = aether::certificates::encoding::DerCertificate::new(vec![0; 3]).expect("TLS leaf");
    let tls_pin = tls.fingerprint().to_hex();
    let pq_pin = aether::certificates::gateway::pq_certificate_fingerprint(&pq)
        .expect("PQ fingerprint")
        .to_hex();
    let pq =
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&pq).expect("PQ leaf"));
    admin_request(
        "/api/peers",
        &format!(
            r#"{{"name":"laptop","public_key":"{NEW_KEY}","key_negotiation_certificate_sha256":"{tls_pin}","key_negotiation_pq_certificate_sha256":"{pq_pin}","key_negotiation_certificate":"AAAA","key_negotiation_pq_certificate":"{pq}"{extra}}}"#
        ),
    )
}

/// D-210: a key the registry has a row for and the table no longer declares
/// was removed. The route brings it back only when asked to by name.
#[tokio::test]
async fn a_removed_key_is_admitted_again_only_when_asked_for() {
    let (_lock, path) = isolated_config().await;
    let (mut state, _cmd_rx) = state();
    state.trust_update = Some(Arc::new(RecordingTrustHandler {
        contradiction: certificates::PinsContradiction::OtherCertificates,
        admitted: std::sync::Mutex::new(vec![NEW_KEY.to_string()]),
    }));
    let app = router(state);

    let response = app.clone().oneshot(laptop_admission("")).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(!path.exists(), "nothing is written");

    let response = app
        .oneshot(laptop_admission(r#","allow_readmission":true"#))
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

/// D-210: an admission that wrote no configuration leaves no row behind, so
/// the same request asked again is not taken for a removed key.
#[tokio::test]
async fn a_failed_first_admission_can_be_asked_again() {
    let (_lock, path) = isolated_config().await;
    let handler = Arc::new(RecordingTrustHandler {
        contradiction: certificates::PinsContradiction::OtherCertificates,
        admitted: Default::default(),
    });
    let (mut unreachable, cmd_rx) = state();
    unreachable.trust_update = Some(handler.clone());
    drop(cmd_rx);

    let response = router(unreachable)
        .oneshot(laptop_admission(""))
        .await
        .unwrap();
    assert!(response.status().is_server_error());
    assert!(!path.exists(), "nothing is written");
    assert!(handler.admitted.lock().unwrap().is_empty());

    let (mut state, _cmd_rx) = state_with_mode(true);
    state.trust_update = Some(handler.clone());
    let response = router(state).oneshot(laptop_admission("")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(*handler.admitted.lock().unwrap(), [NEW_KEY]);
}

/// D-78: new pins for a peer the registry has another record of are refused
/// before anything is written; the same pins are not a change.
#[tokio::test]
async fn a_config_reload_with_pins_the_registry_contradicts_is_refused() {
    let (_lock, path) = isolated_config().await;
    let (mut state, mut cmd_rx) = state();
    state.trust_update = Some(Arc::new(RecordingTrustHandler {
        contradiction: certificates::PinsContradiction::OtherCertificates,
        admitted: Default::default(),
    }));
    let pins = |digit: &str| {
        let pin = digit.repeat(64);
        format!(
            r#"{{"wan_iface":"eth1","peers":[{{"name":"workstation",
                "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "address":"100.64.1.2/32","admin":true,
                "key_negotiation_certificate_sha256":"{pin}",
                "key_negotiation_pq_certificate_sha256":"{pin}",
                "minimum_key_negotiation_mode":"ml_kem"}}]}}"#
        )
    };
    {
        let mut running = state.network.write().await;
        running.peers[0].key_negotiation_certificate_sha256 = Some("a".repeat(64));
        running.peers[0].key_negotiation_pq_certificate_sha256 = Some("a".repeat(64));
    }

    let request = current_request(&state, "/api/network", &pins("b")).await;
    let changed = router(state.clone()).oneshot(request).await.unwrap();
    assert_eq!(changed.status(), StatusCode::CONFLICT);
    let body = to_bytes(changed.into_body(), usize::MAX).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains("renew its certificate"));
    assert!(!path.exists(), "nothing is written");
    assert!(cmd_rx.try_recv().is_err(), "nothing is published");
    let request = current_request(&state, "/api/network", &pins("a")).await;

    let unchanged = router(state).oneshot(request).await.unwrap();
    assert_eq!(unchanged.status(), StatusCode::OK);
    let _ = std::fs::remove_file(&path);
}

/// The record of a key outlives the removal of its peer: a peer the request
/// adds is compared with it too (V5 spec §11.1).
#[tokio::test]
async fn a_config_reload_adding_a_peer_the_registry_contradicts_is_refused() {
    let (_lock, path) = isolated_config().await;
    let (mut state, mut cmd_rx) = state();
    state.trust_update = Some(Arc::new(RecordingTrustHandler {
        contradiction: certificates::PinsContradiction::OtherCertificates,
        admitted: Default::default(),
    }));
    let pins = |digit: &str| {
        let pin = digit.repeat(64);
        format!(
            r#""key_negotiation_certificate_sha256":"{pin}",
               "key_negotiation_pq_certificate_sha256":"{pin}",
               "minimum_key_negotiation_mode":"ml_kem""#
        )
    };
    {
        let mut running = state.network.write().await;
        running.peers[0].key_negotiation_certificate_sha256 = Some("a".repeat(64));
        running.peers[0].key_negotiation_pq_certificate_sha256 = Some("a".repeat(64));
    }
    let (kept, new) = (pins("a"), pins("b"));
    let body = format!(
        r#"{{"wan_iface":"eth1","peers":[
            {{"name":"workstation","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
              "address":"100.64.1.2/32","admin":true,{kept}}},
            {{"name":"returning","public_key":"{NEW_KEY}","address":"100.64.1.9/32",{new}}}]}}"#
    );

    let request = current_request(&state, "/api/network", &body).await;

    let added = router(state).oneshot(request).await.unwrap();

    assert_eq!(added.status(), StatusCode::CONFLICT);
    let message = to_bytes(added.into_body(), usize::MAX).await.unwrap();
    let message = String::from_utf8_lossy(&message);
    assert!(message.contains("returning"), "{message}");
    assert!(!path.exists(), "nothing is written");
    assert!(cmd_rx.try_recv().is_err(), "nothing is published");
}

/// A revoked record accepts no pins: the refusal does not ask for the former
/// ones.
#[tokio::test]
async fn a_refusal_under_a_revoked_record_does_not_ask_for_pins() {
    let (_lock, _path) = isolated_config().await;
    let (mut state, _cmd_rx) = state();
    state.trust_update = Some(Arc::new(RecordingTrustHandler {
        contradiction: certificates::PinsContradiction::Revoked,
        admitted: Default::default(),
    }));
    let pin = "b".repeat(64);
    let body = format!(
        r#"{{"wan_iface":"eth1","peers":[{{"name":"workstation",
            "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "address":"100.64.1.2/32","admin":true,
            "key_negotiation_certificate_sha256":"{pin}",
            "key_negotiation_pq_certificate_sha256":"{pin}",
            "minimum_key_negotiation_mode":"ml_kem"}}]}}"#
    );
    let request = current_request(&state, "/api/network", &body).await;

    let refused = router(state).oneshot(request).await.unwrap();

    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let message = to_bytes(refused.into_body(), usize::MAX).await.unwrap();
    let message = String::from_utf8_lossy(&message);
    assert!(message.contains("revoked"), "{message}");
    assert!(message.contains("new certificates"), "{message}");
    assert!(!message.contains("send the pins"), "{message}");
}

/// The peer table pins digests and the registry records objects. If the
/// two disagree, the gateway would hold two answers about which
/// certificate belongs to this peer — so the admission is refused rather
/// than resolved in favour of either.
#[tokio::test]
async fn admission_refuses_a_certificate_that_contradicts_its_pin() {
    use base64::Engine as _;
    let (_lock, _path) = isolated_config().await;
    let (mut state, _cmd_rx) = state();
    let handler = Arc::new(RecordingTrustHandler {
        contradiction: certificates::PinsContradiction::OtherCertificates,
        admitted: Default::default(),
    });
    state.trust_update = Some(handler.clone());

    let encoder = base64::engine::general_purpose::STANDARD;
    let certificate = encoder.encode(vec![9u8; 64]);
    let pq = encoder.encode(
        serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "serial": vec![0u8; 16],
            "subject": "laptop",
            "issuer": "CA-PQ",
            "role": "client",
            "wireguard_public_key": NEW_KEY,
            "ml_dsa_87_public_key": "cHVibGlj",
            "not_before_unix": 0,
            "not_after_unix": 1_000_000,
            "ml_dsa_87_signature": "c2ln",
        }))
        .unwrap(),
    );

    let body = format!(
        r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY},"key_negotiation_certificate":"{certificate}","key_negotiation_pq_certificate":"{pq}"}}"#
    );
    let response = router(state)
        .oneshot(admin_request("/api/peers", &body))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        handler.admitted.lock().unwrap().is_empty(),
        "nothing reaches the registry when the two halves disagree"
    );
}

#[tokio::test]
async fn admission_allocates_a_vip_and_notifies_the_orchestrator() {
    let (_lock, _path) = isolated_config().await;
    let (state, mut cmd_rx) = state();

    let response = router(state)
        .oneshot(admin_request(
            "/api/peers",
            &format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["name"], "laptop");
    assert_eq!(json["admin"], false);
    assert_eq!(
        json["post_quantum"], false,
        "admission does not install a PSK"
    );
    let address = json["address"].as_str().expect("address");
    assert!(address.ends_with("/32"), "address: {address}");
    assert!(address.starts_with("100."), "outside CGNAT: {address}");

    match cmd_rx.recv().await {
        Some(OrchestratorCmd::LoadNetworkConfig(config, _)) => {
            assert_eq!(config.peers.len(), 2);
            assert_eq!(
                config.wg_private_key.expose(),
                PRIVATE_KEY,
                "the orchestrator must keep the resolved identity"
            );
            assert_eq!(
                config.peers[0]
                    .preshared_key
                    .as_ref()
                    .map(aether::SecretString::expose),
                Some(PEER_PSK),
                "the existing peer's PSK must survive admission"
            );
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

/// In real mode, the key comes from the sealed vault: rewriting it into
/// `network.toml` would undo the sealing. PSKs, meanwhile, are never
/// persisted, regardless of the mode.
#[tokio::test]
async fn real_persistence_contains_neither_private_key_nor_psk() {
    let (_lock, path) = isolated_config().await;
    let (state, mut cmd_rx) = state_real();

    let response = router(state)
        .oneshot(admin_request(
            "/api/peers",
            &format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let _ = cmd_rx.recv().await;

    let persisted = std::fs::read_to_string(&path).expect("network.toml written");
    assert!(
        persisted.contains("laptop"),
        "the admitted peer must be persisted: {persisted}"
    );
    assert!(
        !persisted.contains(PRIVATE_KEY),
        "private key written in clear: {persisted}"
    );
    assert!(
        !persisted.contains(PEER_PSK),
        "PSK persisted to disk: {persisted}"
    );
}

/// In dry-run there is no TPM vault: `network.toml` is the only place
/// where the identity can live. Erasing it would make a `--dev` daemon
/// lose its identity on the first `peer add`, breaking the dev bench
/// without any message tying the failure to its cause.
#[tokio::test]
async fn dry_run_persistence_keeps_the_identity_but_not_the_psks() {
    let (_lock, path) = isolated_config().await;
    let (state, mut cmd_rx) = state();

    let response = router(state)
        .oneshot(admin_request(
            "/api/peers",
            &format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let _ = cmd_rx.recv().await;

    let persisted = std::fs::read_to_string(&path).expect("network.toml written");
    assert!(
        persisted.contains(PRIVATE_KEY),
        "the --dev daemon lost its identity while admitting a peer: {persisted}"
    );
    assert!(
        !persisted.contains(PEER_PSK),
        "a PSK must never reach disk, even in dry-run: {persisted}"
    );
}

#[tokio::test]
async fn duplicate_admission_is_a_conflict() {
    let (_lock, _path) = isolated_config().await;

    for (body, expected) in [
        (
            format!(r#"{{"name":"workstation","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#),
            StatusCode::CONFLICT,
        ),
        (
            format!(
                r#"{{"name":"other","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",{ADMIT_IDENTITY}}}"#
            ),
            StatusCode::CONFLICT,
        ),
        (
            format!(r#"{{"name":"other","public_key":"not-a-key",{ADMIT_IDENTITY}}}"#),
            StatusCode::BAD_REQUEST,
        ),
        // Nouveau en v5 : une admission sans identité PQ est refusée, et
        // c'est une erreur d'entrée, pas un conflit d'état.
        (
            format!(r#"{{"name":"nu","public_key":"{NEW_KEY}"}}"#),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (state, mut cmd_rx) = state();
        let response = router(state)
            .oneshot(admin_request("/api/peers", &body))
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "body: {body}");
        assert!(
            cmd_rx.try_recv().is_err(),
            "a refusal must send nothing to the orchestrator"
        );
    }
}

/// The remote admission path hands the live WireGuard table to the
/// collision view: a peer the data plane carries holds its address even
/// when `network.toml` does not declare it (`ADRESSAGE-IPV6.md` §3 bis.2).
#[tokio::test]
async fn admission_avoids_an_address_held_in_the_live_table() {
    let (_lock, _path) = isolated_config().await;
    let (state, mut cmd_rx) = state();
    let natural = helios_provisioning::derive_cgnat_ip(&[2u8; 32], 0);
    state.peer_runtime.write().await.push(PeerStatus {
        public_key: vec![9u8; 32],
        allowed_ips: vec![format!("{natural}/32")],
        last_handshake: None,
        endpoint: None,
        rx_bytes: 0,
        tx_bytes: 0,
    });

    let response = router(state)
        .oneshot(admin_request(
            "/api/peers",
            &format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let probed = helios_provisioning::derive_cgnat_ip(&[2u8; 32], 1);
    assert_eq!(json["address"], format!("{probed}/32"));
    let _ = cmd_rx.recv().await;
}

/// §9 criterion 12 through the API: readmitting the same identity answers
/// with the same address and writes nothing; once the gateway has a tunnel
/// prefix, readmission declares the IPv6 VIP alone.
#[tokio::test]
async fn readmission_keeps_the_vip_and_only_adds_the_ipv6_one() {
    let (_lock, _path) = isolated_config().await;
    let (state, mut cmd_rx) = state();
    let body = format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#);
    let admit = |state: AppState| {
        let request = admin_request("/api/peers", &body);
        async move { router(state).oneshot(request).await.unwrap() }
    };

    assert_eq!(admit(state.clone()).await.status(), StatusCode::OK);
    let admitted = match cmd_rx.recv().await {
        Some(OrchestratorCmd::LoadNetworkConfig(config, _)) => config,
        other => panic!("unexpected command: {other:?}"),
    };
    let address = admitted.peers[1].address.clone();
    // What the orchestrator would do with it.
    *state.network.write().await = *admitted;

    let again = admit(state.clone()).await;
    assert_eq!(again.status(), StatusCode::OK);
    let body_again = to_bytes(again.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body_again).unwrap();
    assert_eq!(json["address"], address.as_str());
    assert!(
        cmd_rx.try_recv().is_err(),
        "an unchanged readmission has nothing to apply"
    );

    let prefix: aether::net::TunnelPrefixV6 = "fd3c:91a2:7e04::1/64".parse().unwrap();
    {
        // The prefix comes with a restart: from the file.
        let mut restarted = state.network.write().await;
        restarted.wg_address_v6 = Some(prefix);
        restarted.save_for_development().expect("network.toml");
    }
    assert_eq!(admit(state.clone()).await.status(), StatusCode::OK);
    match cmd_rx.recv().await {
        Some(OrchestratorCmd::LoadNetworkConfig(config, _)) => {
            let laptop = &config.peers[1];
            assert_eq!(laptop.address, address, "the IPv4 VIP is untouched");
            let iid = helios_provisioning::derive_ula_iid(&[2u8; 32], 0);
            assert_eq!(
                laptop.address_v6,
                Some(std::net::Ipv6Addr::from(
                    u128::from(prefix.network()) | u128::from(iid)
                ))
            );
            assert_eq!(
                config.peers[0]
                    .preshared_key
                    .as_ref()
                    .map(aether::SecretString::expose),
                Some(PEER_PSK),
                "the other peer's PSK survives the readmission"
            );
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[tokio::test]
async fn revocation_removes_the_peer_and_refuses_an_unknown_one() {
    let (_lock, _path) = isolated_config().await;

    let (first_state, mut cmd_rx) = state();
    let response = router(first_state)
        .oneshot(admin_request(
            "/api/peers/revoke",
            r#"{"name":"workstation"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    match cmd_rx.recv().await {
        Some(OrchestratorCmd::LoadNetworkConfig(config, _)) => assert!(config.peers.is_empty()),
        other => panic!("unexpected command: {other:?}"),
    }

    let (fresh_state, mut cmd_rx) = state();
    let response = router(fresh_state)
        .oneshot(admin_request("/api/peers/revoke", r#"{"name":"ghost"}"#))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(cmd_rx.try_recv().is_err());
}

/// Admission mutates the control plane: it must require the admin role,
/// like other mutations (ADR-003 §3).
#[tokio::test]
async fn admission_requires_the_admin_role() {
    let (_lock, _path) = isolated_config().await;
    let (state, mut cmd_rx) = state();
    state.network.write().await.peers[0].admin = false;

    let response = router(state)
        .oneshot(admin_request(
            "/api/peers",
            &format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(cmd_rx.try_recv().is_err());
}

/// The ADR-004 §4 trap, on the full-reload side: a configuration read
/// back and reposted comes back without secrets, and must not erase them.
#[tokio::test]
async fn a_config_reload_loses_neither_identity_nor_psk() {
    let (_lock, _path) = isolated_config().await;
    let (state, mut cmd_rx) = state();
    let request = current_request(
        &state,
        "/api/network",
        r#"{"wan_iface":"eth1","peers":[{"name":"workstation",
                    "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "address":"100.64.1.2/32","admin":true}]}"#,
    )
    .await;

    let response = router(state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    match cmd_rx.recv().await {
        Some(OrchestratorCmd::LoadNetworkConfig(config, _)) => {
            assert_eq!(
                config.wan_ifaces,
                vec!["eth1".to_string()],
                "the requested setting applies"
            );
            assert_eq!(
                config.wg_private_key.expose(),
                PRIVATE_KEY,
                "the gateway's identity was erased by a plain setting change"
            );
            assert_eq!(
                config.peers[0]
                    .preshared_key
                    .as_ref()
                    .map(aether::SecretString::expose),
                Some(PEER_PSK),
                "the negotiated PSK was erased by a plain setting change"
            );
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

/// The tunnel prefix applies at startup only (`ADRESSAGE-IPV6.md` §5.4): a
/// full reload that changes it — here, one that simply lacks the key — is
/// refused before anything is written, so the next start does not quietly
/// lose the prefix either.
#[tokio::test]
async fn a_config_reload_cannot_change_the_tunnel_prefix() {
    const PEER: &str = r#"{"name":"workstation",
        "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "address":"100.64.1.2/32","address_v6":"fd3c:91a2:7e04::2/128","admin":true}"#;
    let (_lock, path) = isolated_config().await;

    let (state, mut cmd_rx) = state();
    {
        let mut network = state.network.write().await;
        network.wg_address_v6 = Some("fd3c:91a2:7e04::1/64".parse().unwrap());
        network.peers[0].address_v6 = Some("fd3c:91a2:7e04::2".parse().unwrap());
    }
    let request = current_request(
        &state,
        "/api/network",
        &format!(r#"{{"wan_iface":"eth1","peers":[{PEER}]}}"#),
    )
    .await;
    let response = router(state.clone()).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let message = String::from_utf8(body.to_vec()).unwrap();
    assert!(message.contains("wg_address_v6"), "{message}");
    assert!(
        cmd_rx.try_recv().is_err(),
        "nothing reaches the orchestrator"
    );
    assert!(!path.exists(), "nothing is written");

    // The same body with the running prefix is an ordinary reload, and the
    // peer's IPv6 VIP goes through it.
    let body = format!(
        r#"{{"wan_iface":"eth1","wg_address_v6":"fd3c:91a2:7e04::1/64",
            "peers":[{PEER}]}}"#
    );
    let request = current_request(&state, "/api/network", &body).await;
    let response = router(state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    match cmd_rx.recv().await {
        Some(OrchestratorCmd::LoadNetworkConfig(config, _)) => assert_eq!(
            config.peers[0].address_v6,
            Some("fd3c:91a2:7e04::2".parse().unwrap())
        ),
        other => panic!("unexpected command: {other:?}"),
    }
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(
        written.contains("address_v6 = \"fd3c:91a2:7e04::2/128\""),
        "{written}"
    );
    assert!(!written.contains(PEER_PSK));
    let _ = std::fs::remove_file(&path);
}

/// ECA-47: a body prepared before a removal would admit the peer again, and
/// one prepared before a change of uplink would undo it. `POST` therefore
/// requires the version `GET` gave when the body was prepared (V5 §11.2).
#[tokio::test]
async fn a_network_body_prepared_from_an_older_configuration_is_refused() {
    const BODY: &str = r#"{"wan_iface":"eth0","peers":[
        {"name":"workstation","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
         "address":"100.64.1.2/32","admin":true},
        {"name":"laptop","public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
         "address":"100.64.1.3/32"}]}"#;
    let (_lock, path) = isolated_config().await;
    let (state, mut cmd_rx) = state();
    let laptop = serde_json::from_str::<NetworkConfig>(BODY).unwrap().peers;
    state
        .network
        .write()
        .await
        .peers
        .extend(laptop.into_iter().skip(1));
    async fn read(state: &AppState) -> axum::http::HeaderValue {
        let request = Request::builder().uri("/api/network").body(Body::empty());
        let response = router(state.clone()).oneshot(request.unwrap()).await;
        response.unwrap().headers()[header::ETAG].clone()
    }
    async fn post(
        state: &AppState,
        version: Option<axum::http::HeaderValue>,
    ) -> (StatusCode, String) {
        let mut request = admin_request("/api/network", BODY);
        if let Some(version) = version {
            request.headers_mut().insert(header::IF_MATCH, version);
        }
        let response = router(state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    let (status, message) = post(&state, None).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{message}");
    assert!(message.contains("ETag"), "{message}");
    // `*` matches any version: it would lift the check.
    let (status, _) = post(&state, Some("*".parse().unwrap())).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A negotiated PSK is the gateway's own business: same version.
    let first = read(&state).await;
    state.network.write().await.peers[0].preshared_key = None;
    assert_eq!(read(&state).await, first);

    // An uplink, then a removal: each alone makes the version read before it
    // too old.
    state.network.write().await.wan_ifaces = vec!["eth9".into()];
    let (status, message) = post(&state, Some(first)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{message}");
    assert!(message.contains("has changed"), "{message}");
    let second = read(&state).await;
    state.network.write().await.peers.truncate(1);
    let (status, message) = post(&state, Some(second)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{message}");
    assert!(message.contains("has changed"), "{message}");
    assert!(!path.exists(), "nothing is written");
    assert!(cmd_rx.try_recv().is_err(), "nothing is published");

    let current = read(&state).await;
    let (status, message) = post(&state, Some(current)).await;
    assert_eq!(status, StatusCode::OK, "{message}");
    let _ = std::fs::remove_file(&path);
}

/// A full reload carrying an address the firewall would refuse is answered
/// `400`, naming it, before anything is written or sent: the orchestrator
/// would keep the running configuration anyway.
#[tokio::test]
async fn a_config_reload_with_an_invalid_firewall_address_is_refused() {
    let (_lock, path) = isolated_config().await;
    let (state, mut cmd_rx) = state();

    for (field, entry) in [
        (
            r#""split_tunnel_cidrs":["192.168.1.0/24","fd00::/129"]"#,
            "split_tunnel_cidrs[1]",
        ),
        (r#""allow_ssh_from":["fd00::/129"]"#, "allow_ssh_from[0]"),
    ] {
        let request = current_request(
            &state,
            "/api/network",
            &format!(r#"{{"wan_iface":"eth1",{field}}}"#),
        )
        .await;
        let response = router(state.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let message = String::from_utf8(body.to_vec()).unwrap();
        assert!(message.contains(entry), "{message}");
    }
    assert!(
        cmd_rx.try_recv().is_err(),
        "nothing reaches the orchestrator"
    );
    assert!(!path.exists(), "nothing is written");
}

#[tokio::test]
async fn cross_origin_json_mutation_is_refused_without_cors() {
    let (state, mut cmd_rx) = state();
    let response = router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/tunnel/start")
                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                .header(header::ORIGIN, "https://malicious-site.invalid")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());
    assert!(cmd_rx.try_recv().is_err());
}

/// ADR-003, amendment of 3 October 2026: the local socket serves only the
/// callers its policy admits, as administrators, and closes on the others
/// before reading a request.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_local_socket_admits_by_kernel_credentials_only() {
    use crate::local::{serve_local, AdminPolicy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn exchange(path: &std::path::Path, request: &str) -> String {
        for _ in 0..100 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
        // A refused connection may already be closed: the write can fail.
        let _ = stream.write_all(request.as_bytes()).await;
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response).await;
        String::from_utf8_lossy(&response).into_owned()
    }

    let dir = std::env::temp_dir().join(format!("helios-local-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // SAFETY: getuid takes no arguments, has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    // SAFETY: getgid takes no arguments, has no preconditions and cannot fail.
    let gid = unsafe { libc::getgid() };

    let admitted = dir.join("admitted.sock");
    let (state, _commands) = state_real();
    let policy = AdminPolicy {
        admin_gid: Some(gid),
    };
    let path = admitted.clone();
    tokio::spawn(async move { serve_local(state, &path, policy).await });
    let status = exchange(
        &admitted,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    let admin = exchange(
        &admitted,
        "POST /api/tunnel/stop HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(!admin.starts_with("HTTP/1.1 401"), "{admin}");
    assert!(!admin.starts_with("HTTP/1.1 403"), "{admin}");
    let mode = std::fs::metadata(&admitted).unwrap().permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
        0o666
    );

    if uid != 0 {
        let refused = dir.join("refused.sock");
        let (state, _commands) = state_real();
        let path = refused.clone();
        let policy = AdminPolicy { admin_gid: None };
        tokio::spawn(async move { serve_local(state, &path, policy).await });
        let response = exchange(
            &refused,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.is_empty(), "a refused caller got: {response}");
    }

    let occupied = dir.join("occupied.sock");
    std::fs::write(&occupied, b"not a socket").unwrap();
    let (state, _commands) = state_real();
    let error = serve_local(state, &occupied, AdminPolicy { admin_gid: None })
        .await
        .expect_err("a non-socket file must never be replaced");
    assert!(format!("{error:#}").contains("not a socket"), "{error:#}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `/api/status` reports the daemon's release, not this crate's version:
/// the console and the operator terminal both label it `heliosd`.
#[tokio::test]
async fn status_reports_the_daemon_version() {
    let (state, _commands) = state_real();
    let mut request = Request::builder()
        .uri("/api/status")
        .body(Body::empty())
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:4242".parse::<SocketAddr>().unwrap(),
    ));
    let response = router(state.with_daemon_version("9.9.9"))
        .oneshot(request)
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status["version"], "9.9.9");
}

/// The CA-TLS rotation moves the anchor every client chain is judged against:
/// an admitted peer that is not an administrator must not even reach the
/// handler.
#[tokio::test]
async fn client_tls_ca_route_refuses_a_non_admin() {
    let (non_admin_state, _cmd_rx) = state();
    non_admin_state.network.write().await.peers[0].admin = false;

    let response = router(non_admin_state)
        .oneshot(admin_request(
            "/api/certificates/client-tls-ca-transition",
            "{}",
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// A body that is not a transition stops at the extractor: the gateway never
/// guesses what an unreadable document meant.
#[tokio::test]
async fn client_tls_ca_route_refuses_an_unreadable_body() {
    let (admin_state, _cmd_rx) = state();

    let response = router(admin_state)
        .oneshot(admin_request(
            "/api/certificates/client-tls-ca-transition",
            r#"{"not":"a transition"}"#,
        ))
        .await
        .unwrap();

    assert!(
        matches!(
            response.status(),
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "got {}",
        response.status()
    );
}

/// Each route that publishes sends the admission epochs of the configuration it
/// read, so that the orchestrator can tell a stale secret (spec §11.1).
#[tokio::test]
async fn every_publishing_route_carries_the_admission_epochs() {
    let (_lock, path) = isolated_config().await;
    let network = r#"{"wan_iface":"eth1","peers":[{"name":"workstation",
        "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "address":"100.64.1.2/32","admin":true}]}"#;
    let admission = format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#);
    for (uri, body) in [
        ("/api/network", network),
        ("/api/peers", admission.as_str()),
        ("/api/peers/revoke", r#"{"name":"workstation"}"#),
    ] {
        // Another daemon each time: not the file of the previous one.
        let _ = std::fs::remove_file(&path);
        let (state, mut cmd_rx) = state();
        state
            .admission_epochs
            .advance(&["removed-earlier".to_string()]);
        let expected = state.admission_epochs.snapshot();
        state.admission_epochs.record_psk_write("written-earlier");
        let request = current_request(&state, uri, body).await;

        let response = router(state).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        match tokio::time::timeout(std::time::Duration::from_secs(10), cmd_rx.recv()).await {
            Ok(Some(OrchestratorCmd::LoadNetworkConfig(_, seen))) => {
                assert_eq!(seen.admission_epochs, expected, "{uri}");
                assert_eq!(seen.psk_writes.get("written-earlier"), Some(&1), "{uri}");
            }
            other => panic!("{uri}: unexpected command: {other:?}"),
        }
    }
}

/// The orchestrator keeps the running PSK over a publication built before it
/// was written, except one the request itself supplies: the route tells the
/// two apart before it adopts the runtime secrets.
#[tokio::test]
async fn a_config_reload_names_the_psks_the_request_supplies() {
    let (_lock, path) = isolated_config().await;
    let supplied = format!(
        r#","preshared_key":"{}""#,
        "Hh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4="
    );
    let repeated = format!(r#","preshared_key":"{PEER_PSK}""#);
    for (psk, expected) in [(supplied.as_str(), 1), (repeated.as_str(), 0), ("", 0)] {
        let _ = std::fs::remove_file(&path);
        let (state, mut cmd_rx) = state();
        state
            .admission_epochs
            .record_psk_write("peer-written-earlier");
        let body = format!(
            r#"{{"wan_iface":"eth1","peers":[{{"name":"workstation",
                "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "address":"100.64.1.2/32","admin":true{psk}}}]}}"#
        );
        let request = current_request(&state, "/api/network", &body).await;

        let response = router(state).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        match cmd_rx.recv().await {
            Some(OrchestratorCmd::LoadNetworkConfig(_, basis)) => {
                assert_eq!(basis.supplied_psks.len(), expected, "{psk}");
                assert_eq!(basis.psk_writes.get("peer-written-earlier"), Some(&1));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
    let _ = std::fs::remove_file(&path);
}

/// Whether a peer was admitted again is the gateway's to say: a body keeps the
/// identifier of a known peer whatever it carries, and a new peer gets its own.
#[tokio::test]
async fn a_config_reload_never_chooses_an_admission_identifier() {
    let (_lock, path) = isolated_config().await;
    let (known, claimed) = ("0123456789abcdef".repeat(2), "f".repeat(32));
    for field in [String::new(), format!(r#","admission_id":"{claimed}""#)] {
        let _ = std::fs::remove_file(&path);
        let (state, mut cmd_rx) = state();
        state.network.write().await.peers[0].admission_id = Some(known.clone());
        let body = format!(
            r#"{{"wan_iface":"eth1","peers":[{{"name":"workstation",
                "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "address":"100.64.1.2/32","admin":true{field}}},
                {{"name":"new","public_key":"{NEW_KEY}",
                "address":"100.64.1.9/32"{field}}}]}}"#
        );
        let request = current_request(&state, "/api/network", &body).await;

        let response = router(state).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let Some(OrchestratorCmd::LoadNetworkConfig(published, _)) = cmd_rx.recv().await else {
            panic!("a publication");
        };
        assert_eq!(published.peers[0].admission_id.as_ref(), Some(&known));
        let drawn = published.peers[1].admission_id.as_deref().expect("drawn");
        assert_eq!(drawn.len(), 32);
        assert_ne!(drawn, claimed);
    }
    let _ = std::fs::remove_file(&path);
}

/// The digests a source is checked against are bounded, and what the operator
/// could supply again outlasts any number of negotiations.
#[test]
fn a_replaced_static_psk_outlasts_the_negotiated_ones() {
    let psks = crate::AdmissionEpochs::default();
    let psk = |name: &str| aether::SecretString::new(name);
    psks.record_replaced_psk("peer", &psk("static-at-start"), false);
    psks.record_operator_psk("peer", &psk("supplied"));
    psks.record_replaced_psk("peer", &psk("displaced-by-a-publication"), true);
    for rotation in 0..=64 {
        psks.record_replaced_psk("peer", &psk(&format!("negotiated-{rotation}")), false);
    }

    for kept in [
        "static-at-start",
        "supplied",
        "displaced-by-a-publication",
        "negotiated-1",
        "negotiated-64",
    ] {
        assert!(psks.has_held_psk("peer", &psk(kept)), "{kept}");
    }
    assert!(!psks.has_held_psk("peer", &psk("negotiated-0")));
    assert!(!psks.has_held_psk("peer", &psk("never-held")));
    assert!(!psks.has_held_psk("another-peer", &psk("static-at-start")));
}

/// A PSK the peer held before would be set aside by the orchestrator: the
/// route refuses it instead of answering "ok", and writes nothing.
#[tokio::test]
async fn a_config_reload_with_a_psk_held_before_is_refused() {
    const HELD: &str = "psk-held-before";
    let (_lock, path) = isolated_config().await;
    let _ = std::fs::remove_file(&path);
    // The admin's own entry, and a peer the running table no longer holds.
    for readmitted in [false, true] {
        let (state, mut cmd_rx) = state();
        let admin = state.network.read().await.peers[0].public_key.clone();
        let (public_key, removed) = if readmitted {
            let entry = format!(
                r#",{{"name":"laptop","public_key":"{NEW_KEY}",
                    "address":"100.64.1.3/32","preshared_key":"{HELD}"}}"#
            );
            (NEW_KEY.to_string(), entry)
        } else {
            (admin.clone(), String::new())
        };
        state.admission_epochs.record_replaced_psk(
            &public_key,
            &aether::SecretString::new(HELD),
            true,
        );
        let psk = if readmitted {
            String::new()
        } else {
            format!(r#","preshared_key":"{HELD}""#)
        };
        let body = format!(
            r#"{{"wan_iface":"eth1","peers":[{{"name":"workstation",
                "public_key":"{admin}","address":"100.64.1.2/32","admin":true{psk}}}{removed}]}}"#
        );
        let request = current_request(&state, "/api/network", &body).await;

        let response = router(state).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::CONFLICT, "{readmitted}");
        let answer = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let answer = String::from_utf8(answer.to_vec()).unwrap();
        let entry = if readmitted {
            "peers[1] (laptop)"
        } else {
            "peers[0] (workstation)"
        };
        assert!(answer.contains(entry), "{answer}");
        assert!(!answer.contains(&public_key), "{answer}");
        assert!(answer.contains("supply a new one"), "{answer}");
        assert!(!answer.contains(HELD), "{answer}");
        assert!(!path.exists(), "nothing is written");
        assert!(cmd_rx.try_recv().is_err(), "nothing is published");
    }
}

/// A master file reloaded after a negotiation repeats the static PSK last
/// supplied: it asks for nothing, and the rest of it applies.
#[tokio::test]
async fn a_config_reload_repeating_the_static_psk_is_accepted() {
    let (_lock, path) = isolated_config().await;
    let (state, mut cmd_rx) = state();
    let admin = state.network.read().await.peers[0].public_key.clone();
    state
        .admission_epochs
        .record_static_bases(&*state.network.read().await);
    state
        .admission_epochs
        .record_replaced_psk(&admin, &aether::SecretString::new(PEER_PSK), false);
    state.network.write().await.peers[0].preshared_key = Some("psk-negotiated".into());
    let body = format!(
        r#"{{"wan_iface":"eth1","peers":[{{"name":"workstation",
            "public_key":"{admin}","address":"100.64.1.2/32","admin":true,
            "preshared_key":"{PEER_PSK}"}},
            {{"name":"laptop","public_key":"{NEW_KEY}","address":"100.64.1.3/32"}}]}}"#
    );
    let request = current_request(&state, "/api/network", &body).await;

    let response = router(state).oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains("laptop"), "{written}");
    assert!(!written.contains(PEER_PSK), "{written}");
    assert!(matches!(
        cmd_rx.recv().await,
        Some(OrchestratorCmd::LoadNetworkConfig(config, _)) if config.peers.len() == 2
    ));
    let _ = std::fs::remove_file(&path);
}

/// The static PSK last supplied asks for nothing only under the identity it
/// was supplied for: with new pins it is one the peer held before.
#[tokio::test]
async fn a_config_reload_repeating_the_static_psk_under_new_pins_is_refused() {
    let (_lock, path) = isolated_config().await;
    let _ = std::fs::remove_file(&path);
    let (state, mut cmd_rx) = state();
    let admin = state.network.read().await.peers[0].public_key.clone();
    state
        .admission_epochs
        .record_static_bases(&*state.network.read().await);
    state
        .admission_epochs
        .record_replaced_psk(&admin, &aether::SecretString::new(PEER_PSK), false);
    state.network.write().await.peers[0].preshared_key = Some("psk-negotiated".into());
    let (pin, pq_pin) = ("c".repeat(64), "d".repeat(64));
    let body = format!(
        r#"{{"wan_iface":"eth1","peers":[{{"name":"workstation",
            "public_key":"{admin}","address":"100.64.1.2/32","admin":true,
            "key_negotiation_certificate_sha256":"{pin}",
            "key_negotiation_pq_certificate_sha256":"{pq_pin}",
            "minimum_key_negotiation_mode":"ml_kem",
            "preshared_key":"{PEER_PSK}"}}]}}"#
    );
    let request = current_request(&state, "/api/network", &body).await;

    let response = router(state).oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(!path.exists(), "nothing is written");
    assert!(cmd_rx.try_recv().is_err(), "nothing is published");
}

/// A `preshared_key` written by hand and never applied stays in the file the API
/// rewrites: once the API supplies another for that peer, the file's value is
/// held, so that the watcher's next reading does not put it back (D-107).
#[tokio::test]
async fn a_supplied_psk_marks_the_value_the_file_holds_as_already_held() {
    const PEER: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const BY_HAND: &str = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=";
    const SUPPLIED: &str = "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY=";
    let (_guard, path) = isolated_config().await;
    let file = format!(
        "wg_address = \"100.64.0.1/10\"\n[[peers]]\nname = \"workstation\"\n\
         public_key = \"{PEER}\"\naddress = \"100.64.1.2/32\"\nadmin = true\n\
         preshared_key = \"{BY_HAND}\"\n"
    );
    let body = |psk: Option<&str>| {
        let mut peer = serde_json::json!({
            "name": "workstation", "public_key": PEER, "address": "100.64.1.2/32", "admin": true,
        });
        if let Some(psk) = psk {
            peer["preshared_key"] = psk.into();
        }
        serde_json::json!({
            "wg_address": "100.64.0.1/10", "admin_iface": "helios0", "peers": [peer],
        })
        .to_string()
    };
    for supplied in [None, Some(SUPPLIED)] {
        std::fs::write(&path, &file).unwrap();
        let (state, mut commands) = state();
        let epochs = state.admission_epochs.clone();
        // The gateway runs what the file declares, the hand-written PSK not
        // applied: nothing else is waiting, so the edit is not refused (D-81).
        *state.network.write().await = aether::NetworkConfig::load()
            .expect("network.toml")
            .without_secrets();
        let request = current_request(&state, "/api/network", &body(supplied)).await;

        let response = router(state).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(commands.try_recv().is_ok(), "published");
        let held = |psk: &str| epochs.has_held_psk(PEER, &psk.into());
        assert_eq!(held(BY_HAND), supplied.is_some(), "{supplied:?}");
        assert!(!held(SUPPLIED), "the supplied PSK is the new one");
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains(BY_HAND), "kept in the file: {written}");
    }
    let _ = std::fs::remove_file(&path);
}

/// The identity of [`state_real`], spelled as an operator may have written it.
const WRITTEN_IDENTITY: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// A `network.toml` declaring what [`state_real`] runs.
fn declared_file(identity: &str) -> String {
    format!(
        "wan_iface = [\"eth0\"]\nadmin_iface = \"helios0\"\nwg_private_key = \"{identity}\"\n\
         [[peers]]\nname = \"workstation\"\n\
         public_key = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"\n\
         address = \"100.64.1.2/32\"\nadmin = true\n"
    )
}

/// The `wg_private_key` text the file holds.
fn file_identity(path: &std::path::Path) -> String {
    std::fs::read_to_string(path)
        .expect("network.toml")
        .lines()
        .find_map(|line| line.strip_prefix("wg_private_key = "))
        .expect("a wg_private_key line")
        .trim_matches('"')
        .to_string()
}

/// Every route that writes `network.toml`, with a body it accepts.
fn file_writing_requests() -> [(&'static str, String); 3] {
    [
        (
            "/api/network",
            r#"{"wan_iface":["eth0"],"admin_iface":"helios0","peers":[{"name":"workstation",
                "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "address":"100.64.1.2/32","admin":true}]}"#
                .to_string(),
        ),
        (
            "/api/peers",
            format!(r#"{{"name":"laptop","public_key":"{NEW_KEY}",{ADMIT_IDENTITY}}}"#),
        ),
        ("/api/peers/revoke", r#"{"name":"workstation"}"#.to_string()),
    ]
}

/// Seeds the file with `identity`, sends the request to `state`, and returns
/// the identity the file holds afterwards.
async fn identity_after(
    path: &std::path::Path,
    (state, mut commands): (AppState, mpsc::Receiver<OrchestratorCmd>),
    identity: &str,
    (route, body): (&str, &str),
) -> String {
    std::fs::write(path, declared_file(identity)).expect("seed network.toml");
    let request = current_request(&state, route, body).await;
    let response = router(state).oneshot(request).await.unwrap();
    let status = response.status();
    let answer = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{route}: {answer:?}");
    let _ = commands.recv().await;
    file_identity(path)
}

/// D-140: without a vault that holds it, the file is the only copy of the
/// identity. Every route that rewrites the file leaves the value as written,
/// and the next start reads it.
#[tokio::test]
async fn an_unsealed_identity_stays_in_the_file_as_written() {
    let (_lock, path) = isolated_config().await;
    let mut lost = Vec::new();
    for (route, body) in file_writing_requests() {
        let after = identity_after(&path, state_real(), WRITTEN_IDENTITY, (route, &body)).await;
        let reloaded = aether::NetworkConfig::load().expect("the next start");
        if after != WRITTEN_IDENTITY || reloaded.wg_private_key.expose() != PRIVATE_KEY {
            lost.push(route);
        }
    }

    assert!(lost.is_empty(), "identity lost by {lost:?}");
}

/// D-140: nothing is added to a file that no longer carries the identity.
#[tokio::test]
async fn a_redacted_file_is_given_no_identity() {
    let (_lock, path) = isolated_config().await;
    for (route, body) in file_writing_requests() {
        let after = identity_after(&path, state_real(), "", (route, &body)).await;

        assert_eq!(after, "", "{route}");
    }
}

/// [`state_real`] whose identity is held as `custody` says.
fn state_held(custody: IdentityCustody) -> (AppState, mpsc::Receiver<OrchestratorCmd>) {
    let (state, commands) = state_real();
    state.feeds.set_identity_custody(custody);
    (state, commands)
}

/// D-140: a vault that holds the identity makes the copy in the file redundant.
#[tokio::test]
async fn a_sealed_identity_is_taken_out_of_the_file() {
    let (_lock, path) = isolated_config().await;
    let requests = file_writing_requests();
    // A revocation edits the file as it stands; only the others rewrite it.
    for (route, body) in &requests[..2] {
        let state = state_held(IdentityCustody::Vault);
        let after = identity_after(&path, state, WRITTEN_IDENTITY, (route, body)).await;

        assert_eq!(after, "", "{route}");
    }
}

/// D-140: a revocation writes the whole file when the one there is not TOML.
/// The identity goes back only if the start read it from that file.
#[tokio::test]
async fn a_revocation_over_an_unreadable_file_writes_back_only_what_it_held() {
    let (_lock, path) = isolated_config().await;
    for (custody, content, expected) in [
        (
            IdentityCustody::File,
            Some("wg_private_key = "),
            PRIVATE_KEY,
        ),
        (IdentityCustody::Unknown, Some("wg_private_key = "), ""),
        (IdentityCustody::Vault, Some("wg_private_key = "), ""),
        // No file carries no key.
        (IdentityCustody::File, None, ""),
    ] {
        let _ = std::fs::remove_file(&path);
        if let Some(content) = content {
            std::fs::write(&path, content).expect("seed network.toml");
        }
        let (state, _commands) = state_held(custody);

        let response = router(state)
            .oneshot(admin_request(
                "/api/peers/revoke",
                r#"{"name":"workstation"}"#,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(file_identity(&path), expected, "{custody:?} {content:?}");
    }
}

/// A real-mode state and a `network.toml` that admit, besides the admin, the
/// peers `names`.
async fn admit_peers(
    path: &std::path::Path,
    names: &[String],
) -> (AppState, mpsc::Receiver<OrchestratorCmd>) {
    use base64::Engine as _;

    let (state, commands) = state_real();
    let mut network = state.network.write().await;
    for (index, name) in names.iter().enumerate() {
        let mut peer = network.peers[0].duplicate();
        peer.name.clone_from(name);
        peer.public_key = base64::engine::general_purpose::STANDARD
            .encode([u8::try_from(index).unwrap() + 40; 32]);
        peer.address = format!("100.64.1.{}/32", index + 10);
        peer.admin = false;
        peer.preshared_key = None;
        network.peers.push(peer);
    }
    network.save_redacted().expect("seed network.toml");
    assert!(path.exists());
    drop(network);
    (state, commands)
}

/// Waits for `future`, long enough for any revocation, never for ever.
async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(std::time::Duration::from_secs(30), future)
        .await
        .expect("still waiting after 30 s")
}

/// The next publication the orchestrator receives.
async fn next_publication(commands: &mut mpsc::Receiver<OrchestratorCmd>) -> Box<NetworkConfig> {
    loop {
        match bounded(commands.recv()).await {
            Some(OrchestratorCmd::LoadNetworkConfig(config, _)) => return config,
            Some(_) => {}
            None => panic!("the command channel closed"),
        }
    }
}

/// Revokes `name` and returns the answer.
async fn revoke(state: AppState, name: String) -> serde_json::Value {
    let request = router(state).oneshot(admin_request(
        "/api/peers/revoke",
        &format!(r#"{{"name":"{name}"}}"#),
    ));
    let response = bounded(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{name}");
    let answer = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&answer).unwrap()
}

fn peer_names(network: &NetworkConfig) -> Vec<&str> {
    network
        .peers
        .iter()
        .map(|peer| peer.name.as_str())
        .collect()
}

/// The peers of the publication the orchestrator would apply last.
fn last_published(commands: &mut mpsc::Receiver<OrchestratorCmd>) -> Vec<String> {
    let mut last = None;
    while let Ok(command) = commands.try_recv() {
        if let OrchestratorCmd::LoadNetworkConfig(config, _) = command {
            last = Some(config);
        }
    }
    let last = last.expect("a publication");
    peer_names(&last).into_iter().map(str::to_owned).collect()
}

/// D-147: revocations written without the lock of `network.toml` still exclude
/// each other: none puts back the peer another one removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_revocations_under_a_kept_lock_all_stand() {
    let (_lock, path) = isolated_config().await;
    for count in [2, 7] {
        let names: Vec<String> = (0..count).map(|index| format!("peer-{index}")).collect();
        let (state, mut commands) = admit_peers(&path, &names).await;
        let holder = NetworkConfig::lock().expect("hold the lock");

        let requests: Vec<_> = names
            .iter()
            .map(|name| tokio::spawn(revoke(state.clone(), name.clone())))
            .collect();
        for request in requests {
            let answer = bounded(request).await.unwrap();
            assert!(answer["warning"].is_string(), "{answer}");
        }
        drop(holder);

        let file = NetworkConfig::load().expect("the file");
        assert_eq!(peer_names(&file), ["workstation"]);
        assert_eq!(last_published(&mut commands), ["workstation"]);
    }
    let _ = std::fs::remove_file(&path);
}

/// D-147: a file the gateway cannot apply live does not bring back, in a later
/// publication, a peer revoked and not yet taken out of the running
/// configuration.
#[tokio::test]
async fn a_revocation_over_an_inapplicable_file_publishes_no_revoked_peer() {
    let (_lock, path) = isolated_config().await;
    for order in [["laptop", "phone"], ["phone", "laptop"]] {
        let names = order.map(str::to_owned);
        let (state, mut commands) = admit_peers(&path, &names).await;
        let written = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!("wg_address_v6 = \"fd12:3456:789a::1/64\"\n{written}"),
        )
        .unwrap();
        let declared = NetworkConfig::load().expect("the file loads");
        assert!(declared
            .check_hot_reload(&*state.network.read().await)
            .is_err());

        for name in names {
            revoke(state.clone(), name).await;
        }

        assert_eq!(last_published(&mut commands), ["workstation"], "{order:?}");
    }
    let _ = std::fs::remove_file(&path);
}

/// D-147: with a full command queue, a revocation that started later may be
/// sent first. No publication sent after it brings its peer back.
#[tokio::test]
async fn revocations_sent_out_of_order_publish_no_revoked_peer() {
    let (_lock, path) = isolated_config().await;
    let names = ["laptop", "phone"].map(str::to_owned);
    let (state, mut commands) = admit_peers(&path, &names).await;
    while state.cmd_tx.try_send(OrchestratorCmd::Connect).is_ok() {}
    let pause = std::time::Duration::from_secs(1);

    let first = tokio::spawn(revoke(state.clone(), "laptop".into()));
    tokio::time::sleep(pause).await;
    let second = tokio::spawn(revoke(state.clone(), "phone".into()));
    // The first has given up its reservation, written the file and waits to
    // send; the second still waits for its reservation, ahead of it.
    tokio::time::sleep(pause + pause / 2).await;
    let _ = bounded(commands.recv()).await;

    // Both publications first: a late machine must not leave a revocation
    // waiting for room that this test alone can make.
    let _ = next_publication(&mut commands).await;
    let last = next_publication(&mut commands).await;
    bounded(second).await.unwrap();
    bounded(first).await.unwrap();

    assert_eq!(peer_names(&last), ["workstation"]);
    let _ = std::fs::remove_file(&path);
}

/// D-147: a revocation waits for no reader of the running configuration, which
/// the orchestrator holds while it brings the tunnel up.
#[tokio::test]
async fn a_revocation_does_not_wait_for_a_reader_of_the_configuration() {
    let (_lock, path) = isolated_config().await;
    let names = ["laptop".to_owned()];
    let (state, _commands) = admit_peers(&path, &names).await;
    let reader = state.network.clone().read_owned().await;

    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        revoke(state.clone(), "laptop".into()),
    )
    .await
    .expect("the revocation waits for the reader");

    drop(reader);
    let _ = std::fs::remove_file(&path);
}

/// Rewrites `network.toml` through `edit`.
fn edit_file(path: &std::path::Path, edit: impl FnOnce(String) -> String) {
    let written = std::fs::read_to_string(path).unwrap();
    std::fs::write(path, edit(written)).unwrap();
}

/// D-147: a file that does not load brings back no revoked peer that is not
/// yet taken out of the running configuration.
#[tokio::test]
async fn a_revocation_over_an_unloadable_file_publishes_no_revoked_peer() {
    let (_lock, path) = isolated_config().await;
    let names = ["laptop", "phone"].map(str::to_owned);
    let (state, mut commands) = admit_peers(&path, &names).await;
    edit_file(&path, |written| {
        written.replacen(
            "name = \"workstation\"",
            "name = \"workstation\"\nminimum_key_negotiation_mode = \"classic\"",
            1,
        )
    });
    assert!(NetworkConfig::load().is_err());

    for name in names {
        revoke(state.clone(), name).await;
    }

    assert_eq!(last_published(&mut commands), ["workstation"]);
    let _ = std::fs::remove_file(&path);
}

/// D-147: a file that is not TOML is written again from the running
/// configuration, without a peer revoked and not yet taken out of it.
#[tokio::test]
async fn a_file_written_again_holds_no_revoked_peer() {
    let (_lock, path) = isolated_config().await;
    let names = ["laptop", "phone"].map(str::to_owned);
    let (state, mut commands) = admit_peers(&path, &names).await;

    revoke(state.clone(), "laptop".into()).await;
    std::fs::write(&path, "peers = ").unwrap();
    revoke(state.clone(), "phone".into()).await;

    let file = NetworkConfig::load().expect("the file");
    assert_eq!(peer_names(&file), ["workstation"]);
    assert_eq!(last_published(&mut commands), ["workstation"]);
    let _ = std::fs::remove_file(&path);
}

/// D-147: once the orchestrator has applied a revocation, the same peer
/// admitted again is published by the revocations that follow.
#[tokio::test]
async fn a_peer_admitted_again_is_published_by_a_later_revocation() {
    let (_lock, path) = isolated_config().await;
    let names = ["laptop", "phone"].map(str::to_owned);
    let (state, mut commands) = admit_peers(&path, &names).await;
    let admitted = state.network.read().await.duplicate();

    revoke(state.clone(), "laptop".into()).await;
    let applied = next_publication(&mut commands).await;
    let key = admitted.peers[1].public_key.clone();
    *state.network.write().await = *applied;
    state.admission_epochs.advance(&[key]);
    // The operator admits it again, the same key.
    admitted.save_redacted().unwrap();
    *state.network.write().await = admitted;
    revoke(state.clone(), "phone".into()).await;

    assert_eq!(last_published(&mut commands), ["workstation", "laptop"]);
    // The applied one is forgotten: what is kept does not outgrow the peers.
    assert_eq!(state.revocations.lock().await.len(), 1);
    let _ = std::fs::remove_file(&path);
}

/// D-147: a publication that waited for room in the queue is built and sent in
/// a turn, so that no other revocation falls between the two.
#[tokio::test]
async fn a_delayed_publication_is_sent_in_a_turn() {
    let (_lock, path) = isolated_config().await;
    let names = ["laptop".to_owned()];
    let (state, mut commands) = admit_peers(&path, &names).await;
    while state.cmd_tx.try_send(OrchestratorCmd::Connect).is_ok() {}

    let revocation = tokio::spawn(revoke(state.clone(), "laptop".into()));
    bounded(async {
        while std::fs::read_to_string(&path).unwrap().contains("laptop") {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    // Taken once the revocation has left its first turn.
    let turn = bounded(state.revocations.lock()).await;
    while commands.try_recv().is_ok() {}
    let early = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        next_publication(&mut commands),
    )
    .await;
    assert!(early.is_err(), "sent while another revocation had the turn");
    drop(turn);

    assert_eq!(
        peer_names(&*next_publication(&mut commands).await),
        ["workstation"]
    );
    bounded(revocation).await.unwrap();
    let _ = std::fs::remove_file(&path);
}

/// The ruleset is computed from the configuration. Posting rules used to
/// answer success and apply none: the route is gone, for an administrator too.
#[tokio::test]
async fn posting_firewall_rules_is_refused_rather_than_ignored() {
    let (app_state, mut commands) = state();
    app_state.network.write().await.peers[0].admin = true;
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/api/firewall/rules")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"rules":"add rule"}"#))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "100.64.1.2:50000".parse::<SocketAddr>().unwrap(),
    ));

    let response = router(app_state).oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(commands.try_recv().is_err());
}
