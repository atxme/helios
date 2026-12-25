//! After a restart the engine holds no session: it sends the commit kept on
//! disk before it opens anything (spec §7.3).
//!
//! Each test runs in its own child process: the configuration and identity
//! directories are process-wide variables, and the test sealing is installed
//! once per process.

use super::*;

use aether::certificates::client::ClientCertificateStageCommit;
use aether::certificates::encoding::{Fingerprint, Id16, MlDsa87Signature, TrustDomainId};
use aether::certificates::state::{ClientCertificatePendingStage, PendingStageState};
use aether::certificates::transport::{ExpiredRecoveryOperationView, ExpiredRecoveryState};
use aether::certificates::window::TransitionWindow;
use aether::key_negotiation::{PqCertificate, PqCertificateRole, PQ_CERTIFICATE_VERSION};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use orion_core::certificates::TrustStore;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

const CHILD: &str = "ORION_RESTART_CHILD";
const OPERATION: [u8; 16] = [0x42; 16];

/// Runs `name` again in a child with its own directories. `None` in the
/// parent, once the child has succeeded.
fn in_child(name: &str) -> Option<PathBuf> {
    if let Some(directory) = std::env::var_os(CHILD) {
        return Some(directory.into());
    }
    let scratch = Scratch::new(&format!("restart-{name}"));
    let full = format!("service::certificates::tests::lifecycle::restart::{name}");
    let output = std::process::Command::new(std::env::current_exe().expect("binary"))
        .args(["--exact", &full, "--nocapture"])
        .env(CHILD, &scratch.0)
        .env("ORION_CONFIG", scratch.0.join("profiles.toml"))
        .env("ORION_IDENTITY_DIR", scratch.0.join("identities"))
        .output()
        .expect("run the isolated test");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(scratch.0.join("ran").exists(), "the filter ran");
    None
}

/// Answers one call with `body`.
async fn answer_once(listener: TcpListener, status: u16, body: Vec<u8>) {
    let (mut stream, _) = listener.accept().await.expect("accept");
    let mut request = Vec::new();
    loop {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await.expect("read");
        assert_ne!(read, 0, "complete request");
        request.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&request);
        let Some((head, sent)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length = head
            .to_ascii_lowercase()
            .lines()
            .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
            .unwrap_or(0usize);
        if sent.len() >= length {
            break;
        }
    }
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.expect("head");
    stream.write_all(&body).await.expect("body");
}

/// What a process stopped on a lost answer leaves on disk: the sealed active
/// identity, the pending candidate and the commit file.
fn left_on_disk(
    directory: &Path,
    authority_url: &str,
    recovery: serde_json::Value,
) -> (orion_core::KeyNegotiationSettings, PathBuf) {
    #[cfg(not(windows))]
    orion_core::identity_store::install_test_sealing(zeroize::Zeroizing::new([7; 32]))
        .expect("first installation in this process");
    let mut state = prepared_renewal_store(directory.join("unused.json"))
        .state()
        .clone();
    let leaf = PqCertificate {
        version: PQ_CERTIFICATE_VERSION,
        serial: [8; 16],
        subject: "CN=orion-test".into(),
        issuer: "CN=CA-PQ".into(),
        role: PqCertificateRole::Client,
        wireguard_public_key: state.client_wg_public_key.to_base64(),
        ml_dsa_87_public_key: state.gateway.current_ca_public_key.to_base64(),
        not_before_unix: 1,
        not_after_unix: u64::MAX,
        ml_dsa_87_signature: String::new(),
    };
    orion_core::ProtectedIdentityStore::for_current_user()
        .expect("identity store")
        .store(&orion_core::ClientIdentityBundle {
            identity: "sealed-identity".into(),
            certificate_chain: vec![STANDARD.encode([9u8; 64])],
            private_key: STANDARD.encode([1u8; 32]).into(),
            pq_certificate: STANDARD.encode(serde_json::to_vec(&leaf).expect("leaf")),
            pq_private_key: STANDARD.encode([2u8; 32]).into(),
        })
        .expect("sealed identity");

    let now = now_unix();
    let window = TransitionWindow {
        not_before: now - 60,
        activation_at: now + 3_600,
        not_after: now + 30 * 86_400,
    };
    let mut candidate = state.certificates.active.clone();
    candidate.generation += 1;
    let commit = ClientCertificateStageCommit {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: state.trust_domain_id,
        stage_id: Id16::new([4; 16]).expect("stage id"),
        grant_fingerprint: Fingerprint::of(b"grant"),
        stage_receipt_fingerprint: Fingerprint::of(b"receipt"),
        gateway_wg_public_key: state.gateway.gateway_wg_public_key,
        client_wg_public_key: state.client_wg_public_key,
        active_generation: state.certificates.active.generation,
        staged_generation: candidate.generation,
        staged_tls_certificate_fingerprint: candidate.tls_certificate_fingerprint,
        staged_pq_certificate_fingerprint: candidate.pq_certificate_fingerprint,
        stage_expires_at: now + 900,
        committed_at: now,
        active_pq_signature: MlDsa87Signature::placeholder(),
        staged_pq_signature: MlDsa87Signature::placeholder(),
    };
    state.certificates.pending = Some(ClientCertificatePendingStage {
        stage_id: commit.stage_id,
        authorization_fingerprint: Fingerprint::of(b"authorization"),
        request_fingerprint: Fingerprint::of(b"request"),
        candidate,
        state: PendingStageState::PendingCommit,
        stage_expires_at: commit.stage_expires_at,
        window,
    });
    state.astra.authority_url = authority_url.to_string();
    let domain: TrustDomainId = state.trust_domain_id;
    let path =
        orion_core::certificate_renewal::trust_store_path(&domain, &state.client_wg_public_key)
            .expect("trust store path");
    TrustStore::new(path.clone(), state)
        .save()
        .expect("trust state");
    let kept = path.with_extension("commit.json");
    std::fs::write(
        &kept,
        serde_json::to_vec(&serde_json::json!({
            "format_version": 1,
            "expires_at": now + 300,
            "body": serde_json::json!({ "commit": commit }).to_string(),
            "recovery": recovery,
        }))
        .expect("kept commit"),
    )
    .expect("write");

    let mut settings = key_negotiation("sealed-identity");
    settings.trust = Some(orion_core::TrustMaterial {
        trust_domain_id: domain.to_hex(),
        ca_epoch: 1,
        ca_pq_public_key: String::new(),
        ca_tls_epoch: 1,
        client_tls_ca_der: String::new(),
        client_generation: 4,
        active_gateway_identity_epoch: 1,
        gateway_decision_epoch: 1,
        astra_authority_url: authority_url.into(),
        webauthn_rp_id: String::new(),
        astra_policy_fingerprint: String::new(),
        credential_registry_epoch: 1,
        astra_credential_bindings: Vec::new(),
        astra_service_key_epoch: 1,
        astra_service_public_key: String::new(),
    });
    (settings, kept)
}

async fn loopback() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    (listener, url)
}

#[tokio::test]
async fn a_renewal_sends_the_kept_commit_before_opening_anything() {
    let Some(directory) = in_child("a_renewal_sends_the_kept_commit_before_opening_anything")
    else {
        return;
    };
    let (listener, url) = loopback().await;
    let (settings, kept) = left_on_disk(&directory, &url, serde_json::Value::Null);
    let server = tokio::spawn(answer_once(listener, 204, Vec::new()));
    let renewals = Arc::new(Mutex::new(std::collections::HashMap::new()));

    let progress = drive_renewal_in_map(&renewals, "bureau", settings, url)
        .await
        .expect("the kept commit is confirmed");

    assert_eq!(progress, RenewalProgress::Committed { generation: 5 });
    assert!(renewals.lock().await.is_empty());
    assert!(!kept.exists());
    server.await.expect("gateway");
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

#[tokio::test]
async fn a_recovery_sends_the_kept_commit_before_opening_anything() {
    let Some(directory) = in_child("a_recovery_sends_the_kept_commit_before_opening_anything")
    else {
        return;
    };
    let (listener, url) = loopback().await;
    let request = Fingerprint::of(b"recovery request");
    let operation = Id16::new(OPERATION).expect("operation");
    let (settings, kept) = left_on_disk(
        &directory,
        &url,
        serde_json::json!({ "operation_id": operation, "request_fingerprint": request }),
    );
    let view = ExpiredRecoveryOperationView {
        operation_id: operation,
        state: ExpiredRecoveryState::Committed,
        client_wg_public_key: aether::certificates::encoding::WireGuardKey::from_bytes([3; 32]),
        request_fingerprint: request,
        created_at: 1,
        expires_at: u64::MAX,
        request: None,
        receipt: None,
        gateway_pq_certificate: None,
        grant: None,
    };
    let server = tokio::spawn(answer_once(
        listener,
        200,
        serde_json::to_vec(&view).expect("view"),
    ));
    let scratch = Scratch::new("restart-recovery-service");
    let service = service(&scratch);

    let progress = service
        .drive_recovery("bureau", Some(settings))
        .await
        .expect("the kept commit is confirmed");

    assert!(
        matches!(progress, RenewalProgress::Recovered { generation: 5, .. }),
        "{progress:?}"
    );
    assert!(service.recoveries.lock().await.is_empty());
    assert!(!kept.exists());
    server.await.expect("authority");
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}
