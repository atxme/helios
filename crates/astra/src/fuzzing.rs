//! The fixtures of the fuzz harnesses: the public, private and door routers.
//!
//! `fuzz/` drives [`crate::service::router`] with attacker-controlled bytes,
//! one fresh authority per input. The fields of [`AstraService`] are private to
//! the crate, and the only builder that sets them all lives in the test suite
//! (`door/tests.rs`), so this module builds the same authority for the fuzz
//! crate behind the `fuzzing` feature. It mirrors that builder with three
//! differences: the key pairs are drawn once per process, the timestamps follow
//! the real clock so that the peers' certificates are valid while the fuzzer
//! runs, and nothing in it depends on the bytes it is handed.
//!
//! Nothing here is reachable from the product binary: the module is compiled
//! only with `--features fuzzing`.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_in_result,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "test support: compiled only for tests or the `fuzzing` feature, which no shipped build enables"
)]

use std::path::Path;
use std::sync::{Arc, LazyLock, RwLock};

use aether::certificates::approval::{AstraIssuancePolicy, CredentialRegistry};
use aether::certificates::capability::CapabilityTokens;
use aether::certificates::client::ClientCertificateGeneration;
use aether::certificates::encoding::{
    generate_ml_dsa_87_keypair, Fingerprint, MlDsa87PublicKey, TrustDomainId, WireGuardKey,
};
use aether::key_negotiation::{PqCertificate, PqCertificateRole, PQ_CERTIFICATE_VERSION};
use axum::{Extension, Router};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::door::local;
use crate::door::{DoorConnector, VolumeWrites};
use crate::registry::{AstraRegistry, AstraState, ChallengeStore, PeerRecord};
use crate::service::{self, ApprovalCredentials, AstraService, SourceBudget, MAX_LIVE_CHALLENGES};
use crate::AuditEvent;

const DAY: u64 = 86_400;

/// Long enough that the peers' certificates stay valid for the whole campaign.
const TEN_YEARS: u64 = 10 * 365 * DAY;

/// The two admitted workstations of the fixture, by name and seed.
const PEERS: [(&str, u8); 2] = [("workstation", 2), ("laptop", 3)];

/// The key material of the fixture, drawn once per process.
///
/// Only public halves of `CA-PQ` are kept: the fixture never signs under it.
struct Keys {
    ca_public_key: MlDsa87PublicKey,
    service_private_key: Zeroizing<Vec<u8>>,
    service_public_key: MlDsa87PublicKey,
}

static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let (_, ca_public_key) = generate_ml_dsa_87_keypair().expect("CA-PQ keypair");
    let (service_private_key, service_public_key) =
        generate_ml_dsa_87_keypair().expect("service keypair");
    Keys {
        ca_public_key,
        service_private_key,
        service_public_key,
    }
});

/// Builds a fresh public router over a freshly built authority in `state_dir`.
///
/// `state_dir` is deleted and recreated first, so every call starts from an
/// empty directory and two calls on the same path yield independent services.
/// Pass a dedicated scratch path: anything already inside it is lost.
pub fn public_router(state_dir: &Path) -> Router {
    service::router(fresh_service(state_dir))
}

/// Builds a fresh private router over a freshly built authority in `state_dir`.
///
/// The same reset as [`public_router`]: `state_dir` is emptied first.
pub fn private_router(state_dir: &Path) -> Router {
    crate::renewal::router::router(fresh_service(state_dir))
}

/// Builds a fresh door router over a freshly built authority in `state_dir`.
///
/// The console connector is layered on as [`crate::door::local::serve`] does
/// for each connection, with uid `0`. The same reset as [`public_router`]
/// applies to `state_dir`.
pub fn door_router(state_dir: &Path) -> Router {
    local::router(fresh_service(state_dir)).layer(Extension(DoorConnector::Console { uid: 0 }))
}

/// Empties `state_dir`, recreates it, and builds the authority inside it.
fn fresh_service(state_dir: &Path) -> Arc<AstraService> {
    let _ = std::fs::remove_dir_all(state_dir);
    std::fs::create_dir_all(state_dir).expect("fixture state directory");
    Arc::new(build_service(state_dir, now_unix()))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn peer_key(seed: u8) -> WireGuardKey {
    WireGuardKey::from_bytes([seed; 32])
}

fn generation(now: u64, seed: u8) -> ClientCertificateGeneration {
    ClientCertificateGeneration {
        generation: 4,
        ca_tls_epoch: 1,
        tls_ca_certificate_fingerprint: Fingerprint::of(b"client tls ca"),
        tls_certificate_fingerprint: Fingerprint::of(&[seed, 1]),
        pq_certificate_fingerprint: Fingerprint::of(&[seed, 2]),
        not_before: now.saturating_sub(DAY),
        not_after: now + TEN_YEARS,
    }
}

fn peer(now: u64, name: &str, seed: u8) -> PeerRecord {
    let key = peer_key(seed);
    PeerRecord {
        name: name.into(),
        client_wg_public_key: key,
        active: generation(now, seed),
        active_pq_certificate: PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [seed; 16],
            subject: name.into(),
            issuer: "CA-PQ".into(),
            role: PqCertificateRole::Client,
            wireguard_public_key: key.to_base64(),
            ml_dsa_87_public_key: String::new(),
            not_before_unix: now.saturating_sub(DAY),
            not_after_unix: now + TEN_YEARS,
            ml_dsa_87_signature: String::new(),
        },
        pending: None,
        revoked: false,
        revocation_epoch: 0,
        admission_pq_ca: None,
    }
}

fn build_service(dir: &Path, now: u64) -> AstraService {
    let keys = &*KEYS;
    let trust_domain_id = TrustDomainId::new([1; 16]).expect("domain");
    let gateway_wg_public_key = WireGuardKey::from_bytes([1; 32]);
    let astra_policy_fingerprint = AstraIssuancePolicy::standard(
        trust_domain_id,
        gateway_wg_public_key,
        "gateway.example".into(),
    )
    .pin()
    .expect("policy pin");
    let state = AstraState {
        trust_domain_id,
        gateway_wg_public_key,
        server_name: "gateway.example".into(),
        authority_url: "https://astra.example".into(),
        webauthn_rp_id: "astra.example".into(),
        astra_policy_fingerprint,
        credential_registry_epoch: 1,
        ca_epoch: 1,
        ca_public_key: keys.ca_public_key.clone(),
        ca_rotation: None,
        ca_tls_epoch: 1,
        ca_tls_fingerprint: None,
        ca_tls_rotation: None,
        astra_service_key_epoch: 1,
        astra_service_public_key: keys.service_public_key.clone(),
        issuer: None,
        transitions: Vec::new(),
        promoted_credentials: None,
        peers: Default::default(),
        status_epochs: Default::default(),
        audit: Default::default(),
    };
    let mut registry = AstraRegistry::new(dir.join("registry.json"), state);
    registry
        .record(AuditEvent::DomainBootstrapped, now - 100)
        .expect("bootstrap");
    for (name, seed) in PEERS {
        registry
            .admit(peer(now, name, seed), now - 80)
            .expect("admit");
    }
    let issuer_seal_key = dir.join("issuer-seal.key");
    std::fs::write(&issuer_seal_key, [7_u8; 32]).expect("issuer seal key");
    AstraService {
        state_dir: dir.to_path_buf(),
        registry: Mutex::new(registry),
        issuer: RwLock::new(None),
        issuer_seal: crate::issuer::seal::IssuerSeal::new(issuer_seal_key),
        challenges: Mutex::new(ChallengeStore::with_capacity(MAX_LIVE_CHALLENGES)),
        budgets: Mutex::new(SourceBudget::default()),
        service_private_key: keys.service_private_key.clone(),
        service_public_key: keys.service_public_key.clone(),
        operations: Mutex::new(crate::operations::OperationStore::new()),
        // Drawn per call: `K_capability` is a process-lifetime secret that is
        // neither clonable nor cheap to share, and drawing it is a single
        // random read.
        capabilities: Mutex::new(CapabilityTokens::new().expect("capability key")),
        // A credential document, with no bindings, is served, as a real deployment
        // does (see `daemon.rs`). Without it every token-bound route refuses.
        approval_credentials: RwLock::new(Arc::new(ApprovalCredentials::from_document(Box::new(
            CredentialRegistry {
                trust_domain_id,
                gateway_wg_public_key,
                ca_epoch: 1,
                credential_registry_epoch: 1,
                bindings: Vec::new(),
            },
        )))),
        signing: Mutex::new(crate::signing::SigningOperationStore::new()),
        recoveries: Mutex::new(crate::recovery::RecoveryStore::new()),
        reconciliation: Mutex::new(()),
        batches_before_abort: Default::default(),
        encrypted_vault: RwLock::new(Some(Arc::new(b"placeholder encrypted vault".to_vec()))),
        gateway: None,
        volume_writes: VolumeWrites::new(),
    }
}

#[cfg(test)]
#[cfg(feature = "fuzzing")]
mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use axum::http::StatusCode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use aether::certificates::transport::{
        OperatorOpenAction, OperatorOpenRequest, OperatorOpened,
    };
    use astra_channel::{
        OperatorIdentity, RelayedOperatorCampaign, RelayedOperatorOpen, OPERATOR_OPEN_ROUTE,
        OPERATOR_OPERATION_ROUTE, OPERATOR_SIGNER_REQUEST_ROUTE,
    };

    use super::*;
    use crate::door::local::DOOR_ROUTE;
    use crate::door::{DoorRequest, OpeningText, VaultBytes};
    use crate::service::{ChallengeResponse, BUDGET_WINDOW_SECS, SOURCE_BUDGET};
    use crate::signing::SigningOperationView;

    const CHALLENGE: &str = "/v1/status/challenge";

    /// Serves `router` on a loopback listener, as the daemon does, and returns its address.
    async fn serve(router: Router) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener");
        let address = listener.local_addr().expect("listener address");
        let app = router.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        address
    }

    /// One JSON POST over a fresh loopback connection: the status and the body.
    async fn post(address: SocketAddr, uri: &str, body: &str) -> (StatusCode, Vec<u8>) {
        post_with_headers(address, uri, "", body).await
    }

    /// As [`post`], with `headers` added to the request, each line ending in `\r\n`.
    async fn post_with_headers(
        address: SocketAddr,
        uri: &str,
        headers: &str,
        body: &str,
    ) -> (StatusCode, Vec<u8>) {
        let response = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = TcpStream::connect(address).await.expect("connect");
            let request = format!(
                "POST {uri} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(request.as_bytes())
                .await
                .expect("write request");
            let mut response = Vec::new();
            stream
                .read_to_end(&mut response)
                .await
                .expect("read response");
            response
        })
        .await
        .expect("HTTP request timed out");
        let separator = response
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .expect("HTTP headers");
        let head = String::from_utf8_lossy(&response[..separator]);
        let code: u16 = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .expect("status line")
            .parse()
            .expect("numeric status");
        let status = StatusCode::from_u16(code).expect("valid status");
        (status, response[separator + 4..].to_vec())
    }

    /// Waits out the rest of the budget window when it is nearly over, so that
    /// the requests of a test all fall in one window and a refill cannot hide a
    /// spent budget.
    async fn room_in_budget_window() {
        let window_millis = u128::from(BUDGET_WINDOW_SECS) * 1_000;
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_millis();
        let left = window_millis - since_epoch % window_millis;
        if left < 5_000 {
            tokio::time::sleep(Duration::from_millis(left as u64)).await;
        }
    }

    #[tokio::test]
    async fn public_router_answers_a_challenge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let address = serve(public_router(dir.path())).await;
        let (status, body) = post(address, CHALLENGE, "{}").await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice::<ChallengeResponse>(&body).expect("challenge response");
    }

    #[tokio::test]
    async fn a_second_service_starts_with_its_own_source_budget() {
        let dir = tempfile::tempdir().expect("tempdir");
        room_in_budget_window().await;

        let first = serve(public_router(dir.path())).await;
        for _ in 0..SOURCE_BUDGET {
            let (status, _) = post(first, CHALLENGE, "{}").await;
            assert_eq!(status, StatusCode::OK, "the budget is spent, not exceeded");
        }
        let (status, _) = post(first, CHALLENGE, "{}").await;
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "the first service's budget is spent for this source"
        );

        // Same directory, same loopback source: only a budget kept per service
        // lets the second one answer.
        let second = serve(public_router(dir.path())).await;
        let (status, body) = post(second, CHALLENGE, "{}").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the second service has its own budget"
        );
        serde_json::from_slice::<ChallengeResponse>(&body).expect("challenge response");
    }

    /// The opening text of the door's own requests.
    fn opening_text() -> OpeningText {
        OpeningText {
            reason: "quarterly rotation".into(),
            requested_by: "alice".into(),
            window_secs: 300,
        }
    }

    /// A campaign-scoped relay body for the development loopback administrator.
    fn relayed_campaign() -> String {
        serde_json::to_string(&RelayedOperatorCampaign {
            operator: OperatorIdentity::DevLoopback,
        })
        .expect("relayed campaign")
    }

    #[tokio::test]
    async fn the_private_router_opens_a_campaign_and_mints_its_tokens() {
        let dir = tempfile::tempdir().expect("tempdir");
        let address = serve(private_router(dir.path())).await;

        let opening = serde_json::to_string(&RelayedOperatorOpen {
            operator: OperatorIdentity::DevLoopback,
            request: OperatorOpenRequest {
                action: OperatorOpenAction::FleetLeafs,
                reason: "quarterly rotation".into(),
                requested_by: "alice".into(),
                // The wire default of an opening window: five minutes.
                window_secs: 300,
            },
        })
        .expect("relayed opening");
        let (status, body) = post(address, OPERATOR_OPEN_ROUTE, &opening).await;
        assert_eq!(status, StatusCode::OK);
        let opened: OperatorOpened = serde_json::from_slice(&body).expect("operator opened");

        let operation =
            OPERATOR_OPERATION_ROUTE.replace("{operation}", &opened.operation_id.to_string());
        let (status, body) = post(address, &operation, &relayed_campaign()).await;
        assert_eq!(status, StatusCode::OK);
        let view: SigningOperationView = serde_json::from_slice(&body).expect("operation view");
        let token = view.signer_request_token.expect("signer request token");

        let signer_request =
            OPERATOR_SIGNER_REQUEST_ROUTE.replace("{operation}", &opened.operation_id.to_string());
        let (status, _) = post_with_headers(
            address,
            &signer_request,
            &format!("Authorization: Bearer {token}\r\n"),
            &relayed_campaign(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_door_router_answers_the_console() {
        let dir = tempfile::tempdir().expect("tempdir");
        let address = serve(door_router(dir.path())).await;

        let fleet_leafs = serde_json::to_string(&DoorRequest::FleetLeafs {
            text: opening_text(),
        })
        .expect("door request");
        let (status, _) = post(address, DOOR_ROUTE, &fleet_leafs).await;
        assert_eq!(status, StatusCode::OK);

        // The console does not copy the vault: the door refuses it as not
        // allowed here, before anything is written.
        let vault_copy = serde_json::to_string(&DoorRequest::VaultCopy {
            vault: VaultBytes::from(b"placeholder encrypted vault".to_vec()),
            credentials: None,
            replace_newer: false,
        })
        .expect("door request");
        let (status, _) = post(address, DOOR_ROUTE, &vault_copy).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn an_unknown_private_route_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let address = serve(private_router(dir.path())).await;
        let (status, _) = post(address, CHALLENGE, "{}").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
