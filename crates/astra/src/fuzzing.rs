//! The public-origin fixture of the fuzz harnesses.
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

use std::path::Path;
use std::sync::{Arc, LazyLock, RwLock};

use aether::certificates::approval::AstraIssuancePolicy;
use aether::certificates::capability::CapabilityTokens;
use aether::certificates::client::ClientCertificateGeneration;
use aether::certificates::encoding::{
    generate_ml_dsa_87_keypair, Fingerprint, MlDsa87PublicKey, TrustDomainId, WireGuardKey,
};
use aether::key_negotiation::{PqCertificate, PqCertificateRole, PQ_CERTIFICATE_VERSION};
use axum::Router;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::door::VolumeWrites;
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

/// The WireGuard keys of the two admitted peers, for seeding `status/query`.
pub fn admitted_peers() -> [WireGuardKey; 2] {
    PEERS.map(|(_, seed)| peer_key(seed))
}

/// Builds a fresh public router over a freshly built authority in `state_dir`.
///
/// `state_dir` is deleted and recreated first, so every call starts from an
/// empty directory and two calls on the same path yield independent services.
/// Pass a dedicated scratch path: anything already inside it is lost.
pub fn public_router(state_dir: &Path) -> Router {
    let _ = std::fs::remove_dir_all(state_dir);
    std::fs::create_dir_all(state_dir).expect("fixture state directory");
    service::router(Arc::new(build_service(state_dir, now_unix())))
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
    AstraService {
        state_dir: dir.to_path_buf(),
        registry: Mutex::new(registry),
        issuer: RwLock::new(None),
        challenges: Mutex::new(ChallengeStore::with_capacity(MAX_LIVE_CHALLENGES)),
        budgets: Mutex::new(SourceBudget::default()),
        service_private_key: keys.service_private_key.clone(),
        service_public_key: keys.service_public_key.clone(),
        operations: Mutex::new(crate::operations::OperationStore::new()),
        // Drawn per call: `K_capability` is a process-lifetime secret that is
        // neither clonable nor cheap to share, and drawing it is a single
        // random read.
        capabilities: Mutex::new(CapabilityTokens::new().expect("capability key")),
        approval_credentials: RwLock::new(Arc::new(ApprovalCredentials {
            ids: Vec::new(),
            epoch: 1,
            registry: None,
        })),
        signing: Mutex::new(crate::signing::SigningOperationStore::new()),
        recoveries: Mutex::new(crate::recovery::RecoveryStore::new()),
        reconciliation: Mutex::new(()),
        encrypted_vault: RwLock::new(Some(Arc::new(b"placeholder encrypted vault".to_vec()))),
        gateway: None,
        volume_writes: VolumeWrites::new(),
    }
}

#[cfg(all(test, feature = "fuzzing"))]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use aether::certificates::encoding::{Id16, MlDsa87Signature};
    use axum::body::{to_bytes, Body};
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    use super::*;
    use crate::service::{ChallengeResponse, StatusQuery};

    /// An ML-DSA-87 signature (FIPS 204); the query is refused before it is checked.
    const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

    async fn post(router: &Router, uri: &str, body: String) -> (StatusCode, Vec<u8>) {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .expect("request");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000))));
        let response = router.clone().oneshot(request).await.expect("infallible");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, bytes.to_vec())
    }

    async fn challenge(router: &Router) -> [u8; 32] {
        let (status, body) = post(router, "/v1/status/challenge", "{}".into()).await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice::<ChallengeResponse>(&body)
            .expect("challenge response")
            .astra_challenge
    }

    #[tokio::test]
    async fn public_router_answers_a_challenge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let router = public_router(dir.path());
        challenge(&router).await;
    }

    #[tokio::test]
    async fn two_calls_on_one_directory_are_independent_services() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = public_router(dir.path());
        let issued = challenge(&first).await;

        let second = public_router(dir.path());
        let now = now_unix();
        let query = StatusQuery {
            astra_challenge: issued,
            request_id: Id16::new([7; 16]).expect("request id"),
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            gateway_wg_public_key: WireGuardKey::from_bytes([1; 32]),
            client_wg_public_key: admitted_peers()[0],
            certificate_fingerprint: Fingerprint::of(b"certificate"),
            certificate: peer(now, "workstation", 2).active_pq_certificate,
            signature: MlDsa87Signature::new(vec![0; ML_DSA_87_SIGNATURE_LEN]).expect("signature"),
        };
        let body = serde_json::to_string(&query).expect("query json");
        let (status, _) = post(&second, "/v1/status/query", body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}
