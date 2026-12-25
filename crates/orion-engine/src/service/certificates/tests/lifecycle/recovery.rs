//! When the engine retires a §7.5 recovery, and when it keeps it.

use super::*;

use crate::service::InFlightRecovery;
use aether::certificates::approval::{AstraCredentialBinding, CredentialState};
use aether::certificates::encoding::{
    generate_ml_dsa_87_keypair, DerCertificate, Id16, MlDsa87Signature,
};
use aether::certificates::transport::{ExpiredRecoveryOperationView, ExpiredRecoveryState};
use aether::certificates::CERTIFICATE_FORMAT_VERSION;
use aether::key_negotiation::{PqCertificate, PqCertificateRole, PQ_CERTIFICATE_VERSION};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

/// An opening far enough ahead that the request never expires in a test run.
const NEVER_EXPIRES: u64 = 4_000_000_000;
/// An opening whose five-minute request is long over.
const LONG_AGO: u64 = 1_700_000_000;
const OPERATION: [u8; 16] = [0x42; 16];

/// An authority that opens one recovery, then answers every later call with
/// `later`, or closes the connection when `later` is `None`.
pub(super) async fn authority(later: Option<u16>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let mut calls = 0;
        loop {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut bytes = Vec::new();
            let body = loop {
                let mut chunk = [0u8; 4096];
                let read = stream.read(&mut chunk).await.expect("read");
                assert_ne!(read, 0, "complete request");
                bytes.extend_from_slice(&chunk[..read]);
                let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .map(|value| value.trim().parse::<usize>().expect("length"))
                    .unwrap_or_default();
                if bytes.len() >= end + 4 + length {
                    break bytes[end + 4..].to_vec();
                }
            };
            calls += 1;
            let (status, answer) = match (calls, later) {
                (1, _) => (
                    200,
                    serde_json::to_vec(&serde_json::json!({ "astra_challenge": vec![7u8; 32] }))
                        .expect("challenge"),
                ),
                (2, _) => (200, opened(&body)),
                (_, Some(status)) => (status, Vec::new()),
                (_, None) => continue,
            };
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                answer.len()
            );
            stream.write_all(head.as_bytes()).await.expect("head");
            stream.write_all(&answer).await.expect("body");
        }
    });
    format!("http://{address}")
}

fn opened(body: &[u8]) -> Vec<u8> {
    let request: aether::certificates::client::ExpiredCertificateRecoveryRequest =
        serde_json::from_slice(body).expect("recovery request");
    serde_json::to_vec(&ExpiredRecoveryOperationView {
        operation_id: Id16::new(OPERATION).expect("operation"),
        state: ExpiredRecoveryState::AwaitingOperator,
        client_wg_public_key: request.client_wg_public_key,
        request_fingerprint: request.fingerprint(),
        created_at: request.created_at,
        expires_at: request.expires_at,
        request: None,
        receipt: None,
        gateway_pq_certificate: None,
        grant: None,
    })
    .expect("view")
}

/// Leaves one opened recovery for «bureau» in the engine's map.
pub(super) async fn open_recovery(
    scratch: &Scratch,
    service: &EngineService,
    url: &str,
    opened_at: u64,
) {
    let (private, public) = generate_ml_dsa_87_keypair().expect("client key");
    let leaf = PqCertificate {
        version: PQ_CERTIFICATE_VERSION,
        serial: [8; 16],
        subject: "CN=orion-test".into(),
        issuer: "CN=CA-PQ".into(),
        role: PqCertificateRole::Client,
        wireguard_public_key: aether::certificates::encoding::WireGuardKey::from_bytes([3; 32])
            .to_base64(),
        ml_dsa_87_public_key: public.to_base64(),
        not_before_unix: 1,
        not_after_unix: 2,
        ml_dsa_87_signature: String::new(),
    };
    let bundle = orion_core::ClientIdentityBundle {
        identity: "sealed-identity".into(),
        certificate_chain: vec![
            STANDARD.encode(DerCertificate::new(vec![9; 64]).expect("DER").as_bytes())
        ],
        private_key: STANDARD.encode([1u8; 32]).into(),
        pq_certificate: STANDARD.encode(serde_json::to_vec(&leaf).expect("leaf")),
        pq_private_key: STANDARD.encode(private.as_slice()).into(),
    };
    let mut state = prepared_renewal_store(scratch.0.join("trust.json"))
        .state()
        .clone();
    state.astra.authority_url = url.to_string();
    state.astra.credential_bindings.insert(
        "operator".into(),
        AstraCredentialBinding {
            format_version: CERTIFICATE_FORMAT_VERSION,
            credential_id: vec![0xAB],
            credential_public_key: vec![1; 32],
            aaguid: [0; 16],
            trust_domain_id: state.trust_domain_id,
            gateway_wg_public_key: state.gateway.gateway_wg_public_key,
            state: CredentialState::Active,
            credential_epoch: 1,
            credential_registry_epoch: 1,
            ca_epoch: 1,
            created_at: 1,
            ca_pq_signature: MlDsa87Signature::placeholder(),
        },
    );
    let (session, _) =
        orion_core::certificate_recovery::begin_with_material(&bundle, &state, opened_at)
            .await
            .expect("opened recovery");
    service.recoveries.lock().await.insert(
        "bureau".to_string(),
        InFlightRecovery {
            session,
            settings: key_negotiation(""),
        },
    );
}

#[tokio::test]
async fn a_refused_recovery_is_retired() {
    let scratch = Scratch::new("recovery-refused");
    let service = service(&scratch);
    let url = authority(Some(403)).await;
    open_recovery(&scratch, &service, &url, NEVER_EXPIRES).await;

    let error = service
        .drive_recovery("bureau", Some(key_negotiation("")))
        .await
        .expect_err("the refusal is reported");

    assert!(error.contains("403"), "{error}");
    assert!(service.recoveries.lock().await.is_empty());
}

#[tokio::test]
async fn a_passing_failure_keeps_the_recovery() {
    for later in [Some(429), Some(500), Some(200), None] {
        let scratch = Scratch::new(&format!("recovery-passing-{later:?}"));
        let service = service(&scratch);
        let url = authority(later).await;
        open_recovery(&scratch, &service, &url, NEVER_EXPIRES).await;

        service
            .drive_recovery("bureau", Some(key_negotiation("")))
            .await
            .expect_err("the failure is reported");

        assert!(
            service.recoveries.lock().await.contains_key("bureau"),
            "{later:?}"
        );
    }
}

#[tokio::test]
async fn an_expired_recovery_is_retired_and_a_new_one_is_opened() {
    let scratch = Scratch::new("recovery-expired");
    let service = service(&scratch);
    // The authority would still answer 500: it must not even be asked.
    let url = authority(Some(500)).await;
    open_recovery(&scratch, &service, &url, LONG_AGO).await;

    let error = service
        .drive_recovery("bureau", Some(key_negotiation("")))
        .await
        .expect_err("the new opening stops on its unnamed identity");

    assert!(
        error.contains("ce profil ne nomme aucune identité protégée"),
        "{error}"
    );
    assert!(service.recoveries.lock().await.is_empty());
}

#[tokio::test]
async fn a_resumed_ceremony_retires_a_refused_recovery() {
    let scratch = Scratch::new("recovery-resume-refused");
    let service = service(&scratch);
    let url = authority(Some(403)).await;
    open_recovery(&scratch, &service, &url, NEVER_EXPIRES).await;

    let error = service
        .resume_certificate_recovery(Id16::new(OPERATION).expect("operation").to_hex())
        .await
        .expect_err("the refusal is reported");

    assert!(error.contains("403"), "{error}");
    assert!(service.recoveries.lock().await.is_empty());
}

#[tokio::test]
async fn a_resumed_ceremony_never_opens_a_recovery_in_place_of_an_expired_one() {
    let scratch = Scratch::new("recovery-resume-expired");
    let service = service(&scratch);
    let url = authority(Some(500)).await;
    open_recovery(&scratch, &service, &url, LONG_AGO).await;

    let error = service
        .resume_certificate_recovery(Id16::new(OPERATION).expect("operation").to_hex())
        .await
        .expect_err("an expired operation cannot be resumed");

    assert!(error.contains("échu"), "{error}");
    assert!(service.recoveries.lock().await.is_empty());
    assert_eq!(
        service.last_certificate_error("bureau".into()).await,
        Some(error)
    );
}
