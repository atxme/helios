use super::tunnel_routed_address;
use aether::key_negotiation::{KEY_NEGOTIATION_NONCE_LEN, KEY_NEGOTIATION_VERSION};

const TUNNEL: &str = "100.64.0.0/10, 192.168.1.0/24";

fn target(url: &str) -> String {
    tunnel_routed_address(url, TUNNEL).unwrap().to_string()
}

/// The release only ever goes to a literal address the tunnel routes.
#[test]
fn a_release_target_must_be_a_literal_inside_the_tunnel() {
    assert_eq!(
        target("http://100.64.0.1:8080"),
        "http://100.64.0.1:8080/api/key-negotiation/release"
    );
    // A trailing slash is the same origin, not a second one.
    assert_eq!(
        target("http://100.64.0.1:8080/"),
        "http://100.64.0.1:8080/api/key-negotiation/release"
    );
}

/// The check has to run on the parse the request is built from.
///
/// `http://100.64.0.1:8080@evil.example` reads as an address and a port to
/// a hand-written splitter, and as userinfo followed by the host
/// `evil.example` to every RFC 3986 parser — which is the one the HTTP
/// client uses. Validating the first and contacting the second is the
/// whole bug.
#[test]
fn a_url_carrying_userinfo_is_refused() {
    for url in [
        "http://100.64.0.1:8080@evil.example",
        "http://100.64.0.1:8080@evil.example/",
        "http://user@100.64.0.1:8080",
        "http://100.64.0.1@100.64.0.1:8080",
    ] {
        let outcome = tunnel_routed_address(url, TUNNEL);
        assert!(outcome.is_err(), "{url} must be refused: {outcome:?}");
    }
}

/// A path, a query or a fragment either aims at something other than this
/// endpoint, or would push the request onto the SPA fallback — which
/// answers `200` with HTML and no handler behind it.
#[test]
fn a_url_that_is_not_a_bare_origin_is_refused() {
    for url in [
        "http://100.64.0.1:8080/ui",
        "http://100.64.0.1:8080/?a=b",
        "http://100.64.0.1:8080/#fragment",
    ] {
        let outcome = tunnel_routed_address(url, TUNNEL);
        assert!(outcome.is_err(), "{url} must be refused: {outcome:?}");
    }
}

/// A name would mean a DNS lookup, and Orion's DNS is not tunnelled: the
/// query would leave in clear and the answer could point the release
/// anywhere.
#[test]
fn a_hostname_is_refused_before_anything_is_signed() {
    assert!(tunnel_routed_address("http://gateway.example:8080", TUNNEL).is_err());
    // Including one that merely looks like an address.
    assert!(tunnel_routed_address("http://100.64.0.1.example:8080", TUNNEL).is_err());
}

/// Anything but `http`/`https` never reaches a client that speaks neither.
#[test]
fn a_foreign_scheme_is_refused() {
    assert!(tunnel_routed_address("file:///etc/passwd", TUNNEL).is_err());
    assert!(tunnel_routed_address("ftp://100.64.0.1:8080", TUNNEL).is_err());
}

/// Outside `AllowedIPs` the request leaves through the physical
/// interface, in clear, to whoever holds that address.
#[test]
fn an_address_outside_the_allowed_ips_is_refused() {
    assert!(tunnel_routed_address("http://203.0.113.9:8080", TUNNEL).is_err());
    assert!(tunnel_routed_address("http://192.168.1.44:8080", TUNNEL).is_ok());
}

// --- Transport ---
//
// What follows is not about the URL any more: the address is already
// approved, and these are the ways the request could still leave the
// tunnel or come back meaning something else.

use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// A one-shot HTTP server. Returns its origin and what it was asked for.
async fn release_server(response: String) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local listener");
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = vec![0u8; 8192];
            let read = stream.read(&mut request).await.unwrap_or(0);
            recorded.lock().unwrap().push(
                String::from_utf8_lossy(&request[..read])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string(),
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    (origin, seen)
}

/// A syntactically complete release. Nothing here verifies its signature:
/// these tests are about where the bytes go and what an answer means.
fn signed_release() -> aether::key_negotiation::AuthenticatedPskRelease {
    use aether::key_negotiation::{
        AuthenticatedPskRelease, PqCertificate, PqCertificateRole, PskRelease,
    };

    AuthenticatedPskRelease {
        release: PskRelease {
            protocol_version: KEY_NEGOTIATION_VERSION,
            installed_transaction_id: [9; KEY_NEGOTIATION_NONCE_LEN],
            client_wg_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            gateway_wg_public_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        },
        certificate: PqCertificate {
            version: aether::key_negotiation::PQ_CERTIFICATE_VERSION,
            serial: [3; KEY_NEGOTIATION_NONCE_LEN],
            subject: "orion".into(),
            issuer: "operator".into(),
            role: PqCertificateRole::Client,
            wireguard_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            ml_dsa_87_public_key: String::new(),
            not_before_unix: 0,
            not_after_unix: u64::MAX,
            ml_dsa_87_signature: String::new(),
        },
        ml_dsa_87_signature: String::new(),
    }
}

fn loopback_target(origin: &str) -> reqwest::Url {
    tunnel_routed_address(origin, "127.0.0.0/8").expect("loopback stands in for the tunnel")
}

/// `204` and only `204` is a release the gateway actually applied.
#[tokio::test]
async fn a_two_hundred_from_the_spa_fallback_is_not_a_release() {
    let body = "<!doctype html><title>Orion</title>";
    let (origin, seen) = release_server(format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
        body.len()
    ))
    .await;

    let outcome = super::post_release(
        &super::release_client().unwrap(),
        loopback_target(&origin),
        &signed_release(),
    )
    .await;

    assert!(
        outcome.is_err(),
        "the static handler answers 200 without the state machine ever seeing the release"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_two_hundred_and_four_is_accepted() {
    let (origin, seen) = release_server(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    )
    .await;

    super::post_release(
        &super::release_client().unwrap(),
        loopback_target(&origin),
        &signed_release(),
    )
    .await
    .expect("204 is the one success shape");

    assert_eq!(
        seen.lock().unwrap().first().map(String::as_str),
        Some("POST /api/key-negotiation/release HTTP/1.1")
    );
}

/// A redirect lets whoever answered choose the next hop, which would undo
/// the address check: the second hop is never validated against
/// `AllowedIPs` and can sit outside the tunnel entirely.
#[tokio::test]
async fn a_redirect_is_never_followed() {
    let (elsewhere, followed) = release_server(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    )
    .await;
    let (origin, seen) = release_server(format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {elsewhere}/api/key-negotiation/release\
             \r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ))
    .await;

    let outcome = super::post_release(
        &super::release_client().unwrap(),
        loopback_target(&origin),
        &signed_release(),
    )
    .await;

    assert!(outcome.is_err(), "a 3xx is not a release");
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(
        followed.lock().unwrap().is_empty(),
        "the redirect target must never be contacted"
    );
}

/// An environment proxy would send the release to a host the profile
/// never named, in clear on the physical interface.
///
/// A dedicated subprocess isolates proxy variables from concurrent HTTP tests.
#[tokio::test]
async fn an_environment_proxy_is_ignored() {
    const CHILD: &str = "HELIOS_TEST_RELEASE_PROXY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "key_negotiation::tests::an_environment_proxy_is_ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .expect("isolated proxy test starts");
        assert!(status.success(), "isolated proxy test must succeed");
        return;
    }
    let (proxy, proxied) = release_server(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    )
    .await;
    let (origin, seen) = release_server(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    )
    .await;
    std::env::set_var("HTTP_PROXY", &proxy);
    std::env::set_var("http_proxy", &proxy);

    let outcome = super::post_release(
        &super::release_client().unwrap(),
        loopback_target(&origin),
        &signed_release(),
    )
    .await;

    std::env::remove_var("HTTP_PROXY");
    std::env::remove_var("http_proxy");

    outcome.expect("the request must reach the gateway directly");
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(
        proxied.lock().unwrap().is_empty(),
        "the release must not be handed to a proxy the profile never named"
    );
}

/// `0.0.0.0/0` is an ordinary full-tunnel entry, and its mask is the one
/// case a naive shift gets wrong.
#[test]
fn a_default_route_carries_every_address() {
    assert!(tunnel_routed_address("http://203.0.113.9:8080", "0.0.0.0/0").is_ok());
    assert!(tunnel_routed_address("http://[fd00::1]:8080", "0.0.0.0/0").is_err());
    assert_eq!(
        tunnel_routed_address("http://[fd00::1]:8080", "fd00::/8")
            .unwrap()
            .to_string(),
        "http://[fd00::1]:8080/api/key-negotiation/release"
    );
}

// ---- In-tunnel renewal route ------------------------------------------------

use super::renewal_route;
use crate::config::{ClientProfile, KeyNegotiationSettings, ProfileKind};
use aether::key_negotiation::ProtectionMode;

fn renewal_profile() -> ClientProfile {
    ClientProfile {
        name: "poste".into(),
        endpoint: "gateway.example:51820".into(),
        private_key: "cHJpdmF0ZQ==".into(),
        peer_public_key: "cHVibGlj".into(),
        profile_type: Some(ProfileKind::HeliosKeyNegotiation),
        heliosd_url: Some("http://100.64.0.1:8080".into()),
        allowed_ips: "0.0.0.0/0, ::/0".into(),
        address: Some("100.64.1.2/32".into()),
        address_v6: Some("fd00::2/128".into()),
        key_negotiation: Some(KeyNegotiationSettings {
            mode: ProtectionMode::MlKem,
            minimum_mode: ProtectionMode::MlKem,
            endpoint: "gateway.example:51821".into(),
            server_name: "gw.example".into(),
            gateway_ca_der: "MIIB".into(),
            gateway_pq_certificate: "e30=".into(),
            identity: "orion-poste".into(),
            trust: None,
        }),
        ..ClientProfile::default()
    }
}

#[test]
fn a_renewal_dials_the_gateway_inside_the_tunnel_from_the_vip() {
    let route = renewal_route(&renewal_profile()).unwrap();
    assert_eq!(route.remote, "100.64.0.1:51821".parse().unwrap());
    assert_eq!(
        route.local_vip,
        "100.64.1.2".parse::<std::net::IpAddr>().unwrap()
    );
}

#[test]
fn an_ipv6_gateway_address_takes_the_ipv6_vip() {
    let mut profile = renewal_profile();
    profile.heliosd_url = Some("http://[fd00::1]:8080".into());
    let route = renewal_route(&profile).unwrap();
    assert_eq!(route.remote, "[fd00::1]:51821".parse().unwrap());
    assert_eq!(
        route.local_vip,
        "fd00::2".parse::<std::net::IpAddr>().unwrap()
    );
}

#[test]
fn a_renewal_route_is_refused_rather_than_guessed() {
    let mut missing = renewal_profile();
    missing.heliosd_url = None;
    assert!(renewal_route(&missing).is_err(), "no internal URL");

    let mut named = renewal_profile();
    named.heliosd_url = Some("http://helios.lan:8080".into());
    assert!(
        renewal_route(&named).is_err(),
        "a name would be resolved in clear"
    );

    let mut outside = renewal_profile();
    outside.allowed_ips = "10.0.0.0/8".into();
    assert!(
        renewal_route(&outside).is_err(),
        "outside AllowedIPs leaves in clear"
    );

    let mut no_vip = renewal_profile();
    no_vip.address = None;
    assert!(
        renewal_route(&no_vip).is_err(),
        "no VIP of the gateway's family"
    );
}

struct NeverReadIdentity;

#[async_trait::async_trait]
impl crate::key_negotiation::IdentityProvider for NeverReadIdentity {
    async fn load(
        &self,
        _identity: &str,
    ) -> anyhow::Result<crate::key_negotiation::ClientIdentity> {
        panic!("an invalid renewal route must fail before reading a protected identity")
    }
}

/// A profile renewal cannot fall back to the public negotiation endpoint when
/// its tunnel route is missing or would leave the tunnel.
#[tokio::test]
async fn profile_renewal_refuses_an_invalid_tunnel_route_before_reading_identity() {
    let identities = NeverReadIdentity;
    let mut no_gateway = renewal_profile();
    no_gateway.heliosd_url = None;
    let error = match super::prepare_renewal_for_profile(&no_gateway, &identities).await {
        Err(error) => error,
        Ok(_) => panic!("missing internal gateway URL was accepted"),
    };
    assert!(error.to_string().contains("no internal Helios URL"));

    let mut outside_tunnel = renewal_profile();
    outside_tunnel.allowed_ips = "10.0.0.0/8".into();
    let error = match super::prepare_renewal_for_profile(&outside_tunnel, &identities).await {
        Err(error) => error,
        Ok(_) => panic!("gateway outside the tunnel routes was accepted"),
    };
    assert!(error.to_string().contains("tunnel"));
}

#[test]
fn the_tunnel_socket_is_bound_to_the_given_source() {
    let socket = crate::net_pin::tunnel_socket("127.0.0.1".parse().unwrap()).unwrap();
    assert_eq!(
        socket.local_addr().unwrap().ip(),
        std::net::Ipv4Addr::LOCALHOST
    );
}
struct ReleaseIdentity {
    certificate: Vec<u8>,
    private_key: zeroize::Zeroizing<Vec<u8>>,
}

#[async_trait::async_trait]
impl super::IdentityProvider for ReleaseIdentity {
    /// The release is bounded to two seconds: it must never read the trust
    /// state.
    async fn gateway_trust(
        &self,
        _profile: &ClientProfile,
        _now_unix: u64,
    ) -> anyhow::Result<Option<super::GatewayTrust>> {
        panic!("a release must not read the gateway trust state")
    }

    async fn load(&self, identity: &str) -> anyhow::Result<super::ClientIdentity> {
        anyhow::ensure!(identity == "orion-poste", "no identity for {identity}");
        Ok(super::ClientIdentity {
            certificate_chain: Vec::new(),
            private_key: Vec::new(),
            pq_certificate: self.certificate.clone(),
            pq_private_key: self.private_key.to_vec(),
        })
    }
}

#[tokio::test]
async fn release_signs_the_installed_transaction_with_the_profile_identity() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;
    use aether::key_negotiation::{issue_pq_certificate, AuthenticatedPskRelease};
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    let mut profile = renewal_profile();
    let client = aether::wg::generate_keypair().unwrap();
    profile.private_key = client.private_key;
    profile.peer_public_key = aether::wg::generate_keypair().unwrap().public_key;
    profile.allowed_ips = "127.0.0.1/32".into();

    let (issuer_private, issuer_public) = generate_ml_dsa_87_keypair().unwrap();
    let (client_private, client_public) = generate_ml_dsa_87_keypair().unwrap();
    let mut leaf = signed_release().certificate;
    leaf.wireguard_public_key = client.public_key.clone();
    leaf.ml_dsa_87_public_key = client_public.to_base64();
    leaf.not_before_unix = 100;
    leaf.not_after_unix = 300;
    let certificate = issue_pq_certificate(leaf, &issuer_private).unwrap();
    let identity = ReleaseIdentity {
        certificate: serde_json::to_vec(&certificate).unwrap(),
        private_key: client_private,
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    profile.heliosd_url = Some(format!("http://{}", listener.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut http = BufReader::new(stream);
        let mut line = String::new();
        http.read_line(&mut line).await.unwrap();
        assert_eq!(line, "POST /api/key-negotiation/release HTTP/1.1\r\n");
        let mut content_length = None;
        loop {
            line.clear();
            assert_ne!(http.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
        }
        let length = content_length.expect("JSON request has a Content-Length");
        assert!(length < 64 * 1024);
        let mut body = vec![0u8; length];
        http.read_exact(&mut body).await.unwrap();
        let request = serde_json::from_slice::<AuthenticatedPskRelease>(&body).unwrap();
        http.get_mut()
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        request
    });

    let installed = [9; KEY_NEGOTIATION_NONCE_LEN];
    super::release_for_profile(&profile, Arc::new(identity), installed)
        .await
        .expect("gateway acknowledges the tunneled release");
    let request = server.await.unwrap();
    request
        .verify(
            issuer_public.as_bytes(),
            &certificate.fingerprint().unwrap(),
            200,
        )
        .expect("gateway verifies the signature against the admitted client leaf");
    assert_eq!(request.release.installed_transaction_id, installed);
    assert_eq!(request.release.client_wg_public_key, client.public_key);
    assert_eq!(
        request.release.gateway_wg_public_key,
        profile.peer_public_key
    );
}

#[tokio::test]
async fn release_keeps_missing_profile_settings_and_identity_errors_local() {
    let installed = [9; KEY_NEGOTIATION_NONCE_LEN];
    let mut profile = renewal_profile();
    profile.key_negotiation = None;
    let error = super::release_for_profile(&profile, Arc::new(NeverReadIdentity), installed)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no key-negotiation settings"));

    let mut profile = renewal_profile();
    profile.heliosd_url = None;
    let error = super::release_for_profile(&profile, Arc::new(NeverReadIdentity), installed)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no internal Helios URL"));

    let mut profile = renewal_profile();
    profile.private_key = aether::wg::generate_keypair().unwrap().private_key;
    profile.key_negotiation.as_mut().unwrap().identity = "missing".into();
    let identity = ReleaseIdentity {
        certificate: Vec::new(),
        private_key: zeroize::Zeroizing::new(Vec::new()),
    };
    let error = super::release_for_profile(&profile, Arc::new(identity), installed)
        .await
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("loading key-negotiation identity missing"));
}

/// A prefix wider than the address has no mask: it contains nothing instead of panicking.
#[test]
fn a_prefix_wider_than_the_address_contains_nothing() {
    let network = "10.0.0.0".parse().unwrap();
    let address = "10.0.0.1".parse().unwrap();
    assert!(!super::prefix_contains(network, 33, address));
    assert!(super::prefix_contains(network, 8, address));
}

/// An identity store that never answers within the release bound.
struct HangingIdentity;

#[async_trait::async_trait]
impl super::IdentityProvider for HangingIdentity {
    async fn load(&self, _identity: &str) -> anyhow::Result<super::ClientIdentity> {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        anyhow::bail!("the identity answered after the release had given up")
    }
}

/// The two-second bound covers the whole release attempt, not only the HTTP
/// request: a hanging identity load must not hold up the disconnection. Real
/// time: the preparation runs on the blocking pool, which holds tokio's paused
/// clock still.
#[tokio::test]
async fn a_release_whose_identity_load_hangs_gives_up_after_two_seconds() {
    let mut profile = renewal_profile();
    profile.private_key = aether::wg::generate_keypair().unwrap().private_key;
    let started = std::time::Instant::now();
    let error = super::release_for_profile(
        &profile,
        Arc::new(HangingIdentity),
        [9; KEY_NEGOTIATION_NONCE_LEN],
    )
    .await
    .unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        error.to_string().contains("two-second bound"),
        "unexpected error: {error:#}"
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(2),
        "the release gave up before its two-second envelope: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "the release waited {elapsed:?} instead of two seconds"
    );
}

/// An identity store whose load blocks its thread, the way a synchronous
/// provider would, before answering.
struct BlockingIdentity {
    delay: std::time::Duration,
    identity: ReleaseIdentity,
}

#[async_trait::async_trait]
impl super::IdentityProvider for BlockingIdentity {
    async fn load(&self, identity: &str) -> anyhow::Result<super::ClientIdentity> {
        std::thread::sleep(self.delay);
        self.identity.load(identity).await
    }
}

/// A profile and an identity from which a complete release can be signed, and
/// the listener the release would be posted to.
fn releasable() -> (ClientProfile, ReleaseIdentity, std::net::TcpListener) {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;
    use aether::key_negotiation::issue_pq_certificate;

    let mut profile = renewal_profile();
    let client = aether::wg::generate_keypair().unwrap();
    profile.private_key = client.private_key;
    profile.peer_public_key = aether::wg::generate_keypair().unwrap().public_key;
    profile.allowed_ips = "127.0.0.1/32".into();

    let (issuer_private, _) = generate_ml_dsa_87_keypair().unwrap();
    let (client_private, client_public) = generate_ml_dsa_87_keypair().unwrap();
    let mut leaf = signed_release().certificate;
    leaf.wireguard_public_key = client.public_key;
    leaf.ml_dsa_87_public_key = client_public.to_base64();
    leaf.not_before_unix = 100;
    leaf.not_after_unix = 300;
    let certificate = issue_pq_certificate(leaf, &issuer_private).unwrap();
    let identity = ReleaseIdentity {
        certificate: serde_json::to_vec(&certificate).unwrap(),
        private_key: client_private,
    };

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    profile.heliosd_url = Some(format!("http://{}", listener.local_addr().unwrap()));
    (profile, identity, listener)
}

/// §12.2: the two seconds also bound a step that never yields. Real time: a
/// blocked thread is invisible to tokio's paused clock.
#[tokio::test]
async fn a_release_whose_identity_load_blocks_gives_up_after_two_seconds() {
    let (profile, identity, _listener) = releasable();
    let provider = BlockingIdentity {
        delay: std::time::Duration::from_secs(8),
        identity,
    };

    let started = std::time::Instant::now();
    let error =
        super::release_for_profile(&profile, Arc::new(provider), [9; KEY_NEGOTIATION_NONCE_LEN])
            .await
            .unwrap_err();
    let elapsed = started.elapsed();

    assert!(
        error.to_string().contains("two-second bound"),
        "unexpected error: {error:#}"
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(2),
        "the release gave up before its two-second envelope: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(6),
        "the release waited {elapsed:?} instead of two seconds"
    );
}

/// An abandoned attempt sends nothing: by the time its identity answers, the
/// tunnel it was meant to travel in may be gone.
#[tokio::test]
async fn an_abandoned_release_never_posts() {
    let (profile, identity, listener) = releasable();
    let provider = Arc::new(BlockingIdentity {
        delay: std::time::Duration::from_secs(3),
        identity,
    });
    // The preparation holds the only strong reference left: it is gone once the
    // abandoned attempt has run to its end, whatever it did on the way.
    let preparation = Arc::downgrade(&provider);

    super::release_for_profile(&profile, provider, [9; KEY_NEGOTIATION_NONCE_LEN])
        .await
        .expect_err("the attempt is abandoned after two seconds");
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while preparation.strong_count() > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the abandoned preparation ends");

    let connection = listener.accept();
    assert!(
        matches!(&connection, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "the abandoned release reached the gateway: {connection:?}"
    );
}

/// Counts its loads and refuses them all.
struct CountingIdentity(Arc<std::sync::atomic::AtomicUsize>);

#[async_trait::async_trait]
impl super::IdentityProvider for CountingIdentity {
    async fn load(&self, _identity: &str) -> anyhow::Result<super::ClientIdentity> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        anyhow::bail!("identity store unavailable in this test")
    }
}

/// A preparation abandoned before it could start does not read the identity.
/// Repeated: an unordered choice between the two would pass one time in two.
#[test]
fn a_preparation_abandoned_before_it_starts_reads_no_identity() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut profile = renewal_profile();
        profile.private_key = aether::wg::generate_keypair().unwrap().private_key;
        let loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // Holds the only blocking thread, so every preparation waits in line.
        let (free, held) = std::sync::mpsc::channel::<()>();
        let holder = tokio::task::spawn_blocking(move || held.recv());

        for _ in 0..20 {
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                super::release_for_profile(
                    &profile,
                    Arc::new(CountingIdentity(Arc::clone(&loads))),
                    [9; KEY_NEGOTIATION_NONCE_LEN],
                ),
            )
            .await
            .expect_err("the preparation cannot start yet");
        }

        free.send(()).unwrap();
        holder.await.unwrap().unwrap();
        // The pool is first in, first out: this one runs after all the others.
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert_eq!(loads.load(std::sync::atomic::Ordering::SeqCst), 0);
    });
}

mod gateway_trust;
mod targeting;
