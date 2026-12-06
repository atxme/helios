#![no_main]

use std::{cell::RefCell, net::SocketAddr, sync::Arc};

use aether::{InstallPskRequest, NetworkConfig, OrchestratorCmd, TunnelState, WgPeer};
use axum::{body::Body, extract::ConnectInfo, http, Router};
use helios_api::{router, AppState};
use tokio::sync::{broadcast, mpsc, RwLock};
use tower::ServiceExt;

/// Administrator peer, reachable from `ADMIN_SOURCE` through the tunnel.
const ADMIN_SOURCE: ([u8; 4], u16) = ([100, 64, 1, 2], 4242);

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
        self.exercise_authorized_body(data).await;
    }

    /// The first byte selects the administrative route, the rest is the body
    /// sent by the known administrator, without `Origin`. Only the routes
    /// that take a JSON body and touch no filesystem, network or real
    /// orchestrator are listed here; the others are excluded for their side
    /// effects. The `every_admin_mutation_*` unit test checks the shared
    /// `require_admin` barrier through five representative routes; the other
    /// administrative routes share that layer without being enumerated.
    async fn exercise_authorized_body(&mut self, data: &[u8]) {
        let Some((&selector, body)) = data.split_first() else {
            return;
        };
        self.network.write().await.peers[0].admin = true;
        let (uri, expected): (&str, fn(&OrchestratorCmd) -> bool) = match selector % 3 {
            0 => ("/api/split-tunnel", |c| {
                matches!(c, OrchestratorCmd::SetSplitTunnel(_))
            }),
            1 => ("/api/firewall/rules", |c| {
                matches!(c, OrchestratorCmd::ApplyFirewallRules(_))
            }),
            _ => ("/api/gateway/wireguard-key", |c| {
                matches!(c, OrchestratorCmd::UpdateGatewayKey(_))
            }),
        };
        let mut request = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_vec()))
            .expect("fixed HTTP request metadata must be valid");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((
                ADMIN_SOURCE.0,
                ADMIN_SOURCE.1,
            ))));
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("axum router is infallible");
        let status = response.status();
        assert!(!status.is_server_error(), "{uri} answered {status}");
        if status.is_success() {
            let command = self
                .commands
                .try_recv()
                .expect("an accepted administrative body must emit one command");
            assert!(expected(&command), "{uri} emitted the wrong command");
        } else {
            assert!(
                status.is_client_error(),
                "{uri} answered unexpected status {status}"
            );
            assert!(self.commands.try_recv().is_err());
        }
        assert!(self.commands.try_recv().is_err());
        assert!(self.psks.try_recv().is_err());
    }
}

thread_local! { static FIXTURE: RefCell<Fixture> = RefCell::new(Fixture::new()); }

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    FIXTURE.with_borrow_mut(|fixture| helios_fuzz::block_on(fixture.exercise(data)));
});
