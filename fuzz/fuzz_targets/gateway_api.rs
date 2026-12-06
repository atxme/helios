#![no_main]

use std::{cell::RefCell, net::SocketAddr, sync::Arc};

use aether::{InstallPskRequest, NetworkConfig, OrchestratorCmd, TunnelState, WgPeer};
use axum::{body::Body, extract::ConnectInfo, http, Router};
use helios_api::{router, AppState};
use tokio::sync::{broadcast, mpsc, RwLock};
use tower::ServiceExt;

struct Fixture {
    app: Router,
    network: Arc<RwLock<NetworkConfig>>,
    commands: mpsc::Receiver<OrchestratorCmd>,
    psks: mpsc::Receiver<InstallPskRequest>,
}

impl Fixture {
    fn new() -> Self {
        let network = Arc::new(RwLock::new(NetworkConfig {
            peers: vec![WgPeer {
                name: "fuzz-admin".into(),
                public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                address: "100.64.1.2/32".into(),
                address_v6: None,
                admin: true,
                preshared_key: None,
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                minimum_key_negotiation_mode: None,
                persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            }],
            ..NetworkConfig::default()
        }));
        let policy = network.blocking_read().firewall_policy();
        let (commands, command_rx) = mpsc::channel(8);
        let (psks, psk_rx) = mpsc::channel(8);
        let state = AppState::new(
            Arc::clone(&network),
            false,
            Arc::new(RwLock::new(TunnelState::Down)),
            broadcast::channel(1).0,
            commands,
            psks,
            Arc::new(RwLock::new(policy)),
        );
        Self {
            app: router(state),
            network,
            commands: command_rx,
            psks: psk_rx,
        }
    }

    async fn exercise(&mut self, data: &[u8]) {
        let mut request = http::Request::builder()
            .method(http::Method::POST)
            .uri("/api/peers")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(data.to_vec()))
            .expect("fixed HTTP request metadata must be valid");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 4242))));
        if let Ok(origin) = http::HeaderValue::from_bytes(&data[..data.len().min(4096)]) {
            request.headers_mut().insert(http::header::ORIGIN, origin);
        }
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("axum router is infallible");
        assert!(matches!(
            response.status(),
            http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN
        ));
        assert!(self.commands.try_recv().is_err());
        assert!(self.psks.try_recv().is_err());
        for control in data.iter().copied().take(64) {
            self.exercise_admin_step(control).await;
        }
    }

    async fn exercise_admin_step(&mut self, control: u8) {
        let admin = control & 0x20 != 0;
        self.network.write().await.peers[0].admin = admin;
        let (source, known_source): (SocketAddr, bool) = match control >> 6 {
            0 => (([100, 64, 1, 2], 4242).into(), true),
            1 => (([100, 64, 1, 3], 4242).into(), false),
            2 => (
                "[::ffff:100.64.1.2]:4242".parse().expect("fixed address"),
                true,
            ),
            _ => ("[2001:db8::2]:4242".parse().expect("fixed address"), false),
        };
        let action = control % 5;
        let (uri, body) = match action {
            0 => ("/api/tunnel/start", b"{}".to_vec()),
            1 => ("/api/tunnel/stop", b"{}".to_vec()),
            2 => ("/api/captive-portal/release", b"{}".to_vec()),
            3 => (
                "/api/split-tunnel",
                br#"{"cidrs":["192.0.2.0/24","2001:db8::/32"]}"#.to_vec(),
            ),
            _ => (
                "/api/firewall/rules",
                serde_json::to_vec(
                    &serde_json::json!({"rules": format!("# synthetic fuzz rule {control}")}),
                )
                .expect("synthetic JSON must encode"),
            ),
        };
        let mut builder = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/json");
        let has_origin = control & 0x08 != 0;
        let same_origin = control & 0x10 == 0;
        if has_origin {
            builder = builder
                .header(http::header::HOST, "gateway.invalid")
                .header(
                    http::header::ORIGIN,
                    if same_origin {
                        "https://gateway.invalid"
                    } else {
                        "https://other.invalid"
                    },
                );
        }
        let mut request = builder
            .body(Body::from(body))
            .expect("fixed HTTP request metadata must be valid");
        request.extensions_mut().insert(ConnectInfo(source));
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("axum router is infallible");
        let authorized = admin && known_source && (!has_origin || same_origin);
        if !authorized {
            assert!(matches!(
                response.status(),
                http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN
            ));
            assert!(self.commands.try_recv().is_err());
            return;
        }
        assert_eq!(response.status(), http::StatusCode::OK);
        let command = self
            .commands
            .try_recv()
            .expect("an accepted administrative mutation must emit one command");
        assert!(matches!(
            (action, command),
            (0, OrchestratorCmd::Connect)
                | (1, OrchestratorCmd::Disconnect)
                | (2, OrchestratorCmd::AcknowledgeCaptivePortal)
                | (3, OrchestratorCmd::SetSplitTunnel(_))
                | (4, OrchestratorCmd::ApplyFirewallRules(_))
        ));
        assert!(self.commands.try_recv().is_err());
        assert!(self.psks.try_recv().is_err());
    }
}

thread_local! { static FIXTURE: RefCell<Fixture> = RefCell::new(Fixture::new()); }

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    FIXTURE.with_borrow_mut(|fixture| helios_fuzz::block_on(fixture.exercise(data)));
});
