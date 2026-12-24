//! Identity and authorization of the calling WireGuard peer.
//!
//! WireGuard authenticates the source against `AllowedIPs`. The API therefore
//! ties the socket's real source address to the configuration's single `/32`
//! VIP. No proxy header is ever consulted.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::AppState;

/// Authenticated identity of an API caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub source: IpAddr,
    pub name: String,
    pub public_key: Option<String>,
    pub admin: bool,
    pub dev_loopback: bool,
    /// Accepted on the local administration socket: no WireGuard identity.
    pub local: bool,
}

impl Caller {
    fn dev() -> Self {
        Self {
            source: IpAddr::V4(Ipv4Addr::LOCALHOST),
            name: "dev-loopback".into(),
            public_key: None,
            admin: true,
            dev_loopback: true,
            local: false,
        }
    }

    #[cfg(target_os = "linux")]
    fn local(local: crate::local::LocalAdmin) -> Self {
        Self {
            source: IpAddr::V4(Ipv4Addr::LOCALHOST),
            name: format!("local:uid={}", local.uid),
            public_key: None,
            admin: true,
            dev_loopback: false,
            local: true,
        }
    }
}

/// Requires a known WireGuard peer. In `--dev`, the loopback address stands in
/// as an explicit simulated identity so the UI and campaigns stay usable.
pub async fn require_peer(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    match caller_of(&state, local_of(&request), source_of(&request)).await {
        Some(caller) => {
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        None => {
            // A refusal is the only actionable trace of an access attempt: the
            // WireGuard kernel module rejects unknown handshakes without
            // reporting anything back up. Without this line, the operator
            // would see nothing at all.
            tracing::warn!(
                source = ?source_of(&request),
                uri = %request.uri(),
                "access denied: source address not tied to an admitted peer"
            );
            StatusCode::UNAUTHORIZED.into_response()
        }
    }
}

/// Resolves the source of a raw socket service to an admitted WireGuard peer.
///
/// Raw TCP/UDP speedtest connections do not carry HTTP's `ConnectInfo`, so
/// they use the same source-VIP lookup directly. Keeping this lookup here
/// prevents the socket service from growing a second, weaker identity table.
pub async fn resolve_source(state: &AppState, source: IpAddr) -> Option<Caller> {
    resolve(state, Some(source)).await
}

/// Additionally requires the `admin` permission and a consistent browser origin.
pub async fn require_admin(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    if !same_origin(&request) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match caller_of(&state, local_of(&request), source_of(&request)).await {
        // A command is journaled; a read is not, at `info`: the console polls
        // the status every few seconds and would bury the commands.
        Some(caller) if caller.admin && request.method().is_safe() => {
            tracing::debug!(
                caller = %caller.name,
                uri = %request.uri(),
                "admin read authenticated"
            );
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Some(caller) if caller.admin => {
            if caller.local {
                tracing::info!(
                    caller = %caller.name,
                    uri = %request.uri(),
                    "admin command authenticated by the local socket's kernel credentials"
                );
            } else {
                tracing::info!(
                    pair = %caller.name,
                    source = %caller.source,
                    "admin command authenticated via WireGuard"
                );
            }
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Some(caller) => {
            tracing::warn!(
                pair = %caller.name,
                source = %caller.source,
                uri = %request.uri(),
                "admin request denied: peer admitted but not an administrator"
            );
            StatusCode::FORBIDDEN.into_response()
        }
        None => {
            tracing::warn!(
                source = ?source_of(&request),
                uri = %request.uri(),
                "admin request denied: source address not tied to an admitted peer"
            );
            StatusCode::UNAUTHORIZED.into_response()
        }
    }
}

fn source_of(request: &Request) -> Option<IpAddr> {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip())
}

/// The local socket's marker, inserted by its listener only, comes first:
/// such a request has no network source to resolve.
async fn caller_of(
    state: &AppState,
    local: Option<Caller>,
    source: Option<IpAddr>,
) -> Option<Caller> {
    match local {
        Some(caller) => Some(caller),
        None => resolve(state, source).await,
    }
}

#[cfg(target_os = "linux")]
fn local_of(request: &Request) -> Option<Caller> {
    request
        .extensions()
        .get::<crate::local::LocalAdmin>()
        .map(|local| Caller::local(*local))
}

#[cfg(not(target_os = "linux"))]
fn local_of(_: &Request) -> Option<Caller> {
    None
}

/// Canonicalized before anything reads it: a dual-stack `[::]` socket reports
/// an IPv4 peer as `::ffff:a.b.c.d`, which would match no `/32` VIP and turn
/// `::ffff:127.0.0.1` into a non-loopback address. A native IPv6 source stays
/// IPv6 and therefore resolves to nobody: the IPv4 VIP is the only identity.
async fn resolve(state: &AppState, source: Option<IpAddr>) -> Option<Caller> {
    let source = source.map(|ip| ip.to_canonical());
    if state.dry_run && source.is_none_or(|ip| ip.is_loopback()) {
        return Some(Caller::dev());
    }
    let source = source?;
    let network = state.network.read().await;
    let mut matching = network
        .peers
        .iter()
        .filter(|peer| peer_vip(&peer.address).is_some_and(|vip| IpAddr::V4(vip) == source));
    let peer = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(Caller {
        source,
        name: peer.name.clone(),
        public_key: Some(peer.public_key.clone()),
        admin: peer.admin,
        dev_loopback: false,
        local: false,
    })
}

/// The host of a peer's identity VIP, only when it is a single `/32` IPv4.
///
/// Anything broader, or any other family, is not an identity and matches no
/// source.
fn peer_vip(address: &str) -> Option<Ipv4Addr> {
    let (host, prefix) = address.split_once('/')?;
    if prefix != "32" {
        return None;
    }
    host.parse().ok()
}

/// For a browser request, the origin must exactly match the `Host`
/// authority. Native clients without `Origin` remain admitted.
fn same_origin(request: &Request) -> bool {
    let Some(origin) = request.headers().get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    let Some(host) = request.headers().get(header::HOST) else {
        return false;
    };
    let Ok(host) = host.to_str() else {
        return false;
    };
    origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .is_some_and(|authority| authority == host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether::{NetworkConfig, TunnelState, WgPeer};
    use axum::body::Body;
    use tokio::sync::{broadcast, mpsc, RwLock};

    fn peer(name: &str, address: &str, admin: bool) -> WgPeer {
        WgPeer {
            name: name.into(),
            public_key: format!("{name}-public-key"),
            address: address.into(),
            address_v6: None,
            admin,
            preshared_key: None,
            key_negotiation_certificate_sha256: None,
            key_negotiation_pq_certificate_sha256: None,
            minimum_key_negotiation_mode: None,
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }
    }

    fn state(admin: bool, dry_run: bool) -> AppState {
        state_with(vec![peer("workstation", "100.64.1.2/32", admin)], dry_run)
    }

    fn state_with(peers: Vec<WgPeer>, dry_run: bool) -> AppState {
        let network = NetworkConfig {
            peers,
            ..NetworkConfig::default()
        };
        let policy = network.firewall_policy();
        let (event_tx, _) = broadcast::channel(1);
        let (cmd_tx, _) = mpsc::channel(1);
        let (psk_tx, _) = mpsc::channel(1);
        AppState::new(
            std::sync::Arc::new(RwLock::new(network)),
            dry_run,
            std::sync::Arc::new(RwLock::new(TunnelState::Down)),
            event_tx,
            cmd_tx,
            psk_tx,
            std::sync::Arc::new(RwLock::new(policy)),
        )
    }

    fn request(source: &str) -> Request {
        let mut request = Request::new(Body::empty());
        request.extensions_mut().insert(ConnectInfo(
            source.parse::<SocketAddr>().expect("test address"),
        ));
        request
    }

    #[tokio::test]
    async fn ties_the_vip_to_the_wireguard_key() {
        let caller = resolve(&state(true, false), source_of(&request("100.64.1.2:4242")))
            .await
            .expect("expected peer");
        assert_eq!(caller.public_key.as_deref(), Some("workstation-public-key"));
        assert!(caller.admin);
    }

    #[tokio::test]
    async fn unknown_peer_and_real_loopback_are_refused() {
        assert!(
            resolve(&state(true, false), source_of(&request("100.64.1.3:4242")))
                .await
                .is_none()
        );
        assert!(
            resolve(&state(true, false), source_of(&request("127.0.0.1:4242")))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn dev_loopback_is_a_simulated_admin() {
        let caller = resolve(&state(false, true), source_of(&request("127.0.0.1:4242")))
            .await
            .expect("dev identity");
        assert!(caller.admin);
        assert!(caller.dev_loopback);
    }

    #[tokio::test]
    async fn a_server_inserted_local_admin_is_an_administrator_without_a_peer_key() {
        let mut request = Request::new(Body::empty());
        request
            .extensions_mut()
            .insert(crate::local::LocalAdmin { uid: 1000, pid: 42 });
        let caller = caller_of(
            &state(false, false),
            local_of(&request),
            source_of(&request),
        )
        .await
        .expect("local admin");
        assert!(caller.admin && caller.local && !caller.dev_loopback);
        assert_eq!(caller.public_key, None);
        assert_eq!(caller.name, "local:uid=1000");
    }

    #[tokio::test]
    async fn without_the_listener_marker_a_socket_request_has_no_identity() {
        let request = Request::new(Body::empty());
        assert!(
            caller_of(&state(true, false), local_of(&request), source_of(&request))
                .await
                .is_none()
        );
    }

    /// A dual-stack `[::]` socket reports the peer as `::ffff:100.64.1.2`. It is
    /// the same IPv4 VIP and must resolve to the same peer.
    #[tokio::test]
    async fn an_ipv4_mapped_source_resolves_to_its_vip() {
        let caller = resolve(
            &state(true, false),
            source_of(&request("[::ffff:100.64.1.2]:4242")),
        )
        .await
        .expect("expected peer");
        assert_eq!(caller.name, "workstation");
        assert_eq!(caller.source, IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)));
        assert!(caller.admin);
    }

    /// The IPv4 VIP is the only identity (ADRESSAGE-IPV6 §2.6): no native
    /// IPv6 source is ever a caller, whatever its bits.
    #[tokio::test]
    async fn a_native_ipv6_source_resolves_to_nobody() {
        for source in [
            "[fd00::100.64.1.2]:4242",
            "[64:ff9b::100.64.1.2]:4242",
            "[::100.64.1.2]:4242",
            "[::1]:4242",
        ] {
            assert!(
                resolve(&state(true, false), source_of(&request(source)))
                    .await
                    .is_none(),
                "{source} must not resolve to a peer"
            );
        }
    }

    #[tokio::test]
    async fn an_ambiguous_vip_resolves_to_nobody() {
        let duplicated = state_with(
            vec![
                peer("first", "100.64.1.2/32", true),
                peer("second", "100.64.1.2/32", false),
            ],
            false,
        );
        for source in ["100.64.1.2:4242", "[::ffff:100.64.1.2]:4242"] {
            assert!(
                resolve(&duplicated, source_of(&request(source)))
                    .await
                    .is_none(),
                "two peers claiming {source} must resolve to neither"
            );
        }
    }

    /// Only a single `/32` IPv4 VIP is an identity; a broader prefix or an
    /// IPv6 entry matches no source.
    #[tokio::test]
    async fn only_a_single_ipv4_host_vip_is_an_identity() {
        let broad = state_with(
            vec![
                peer("broad", "100.64.1.2/10", true),
                peer("ipv6", "::ffff:100.64.1.3/32", true),
                peer("ipv6-host", "fd00::1/128", true),
            ],
            false,
        );
        for source in [
            "100.64.1.2:4242",
            "100.64.1.3:4242",
            "[::ffff:100.64.1.3]:4242",
            "[fd00::1]:4242",
        ] {
            assert!(
                resolve(&broad, source_of(&request(source))).await.is_none(),
                "{source} must not resolve to a peer"
            );
        }
    }

    #[tokio::test]
    async fn a_mapped_loopback_is_the_dev_identity_only_in_dry_run() {
        let caller = resolve(
            &state(false, true),
            source_of(&request("[::ffff:127.0.0.1]:4242")),
        )
        .await
        .expect("dev identity");
        assert!(caller.dev_loopback);
        assert!(resolve(
            &state(true, false),
            source_of(&request("[::ffff:127.0.0.1]:4242"))
        )
        .await
        .is_none());
    }

    #[test]
    fn browser_origins_require_the_exact_host_and_port() {
        for (origin, host, admitted) in [
            (None, None, true),
            (Some("http://gateway:8080"), Some("gateway:8080"), true),
            (Some("https://gateway:8080"), Some("gateway:8080"), true),
            (Some("https://gateway"), Some("gateway:8080"), false),
            (
                Some("https://gateway:8080.attacker"),
                Some("gateway:8080"),
                false,
            ),
            (
                Some("https://gateway:8080/path"),
                Some("gateway:8080"),
                false,
            ),
            (Some("null"), Some("gateway:8080"), false),
            (Some("https://gateway:8080"), None, false),
        ] {
            let mut builder = Request::builder();
            if let Some(origin) = origin {
                builder = builder.header(header::ORIGIN, origin);
            }
            if let Some(host) = host {
                builder = builder.header(header::HOST, host);
            }
            let request = builder.body(Body::empty()).expect("request");
            assert_eq!(
                same_origin(&request),
                admitted,
                "origin {origin:?}, host {host:?}"
            );
        }
    }

    #[test]
    fn cross_origin_is_refused() {
        let request = Request::builder()
            .header(header::HOST, "100.64.0.1:8080")
            .header(header::ORIGIN, "https://hostile.example")
            .body(Body::empty())
            .unwrap();
        assert!(!same_origin(&request));
    }
}
