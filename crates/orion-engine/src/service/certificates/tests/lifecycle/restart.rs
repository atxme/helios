//! After a restart the engine holds no session: it sends the commit kept on
//! disk before it opens anything (spec §7.3).
//!
//! Each test runs in its own child process: the configuration and identity
//! directories are process-wide variables, and the test sealing is installed
//! once per process.

use super::*;

use crate::serve::Engine as _;

use aether::certificates::client::ClientCertificateStageCommit;
use aether::certificates::encoding::{Fingerprint, Id16, MlDsa87Signature, TrustDomainId};
use aether::certificates::state::{ClientCertificatePendingStage, PendingStageState};
use aether::certificates::transport::{
    ClientRenewalOperationState, ClientRenewalOperationView, ExpiredRecoveryOperationView,
    ExpiredRecoveryState,
};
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
    answer(&listener, status, body).await;
}

/// Answers the next call on `listener`.
async fn answer(listener: &TcpListener, status: u16, body: Vec<u8>) {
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
    expires_in: i64,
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
            "expires_at": now.saturating_add_signed(expires_in),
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

/// A call that never comes fails the test instead of hanging it.
async fn served<T>(server: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("the call was made")
        .expect("server")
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
    let (settings, kept) = left_on_disk(&directory, &url, serde_json::Value::Null, 300);
    let server = tokio::spawn(answer_once(listener, 204, Vec::new()));
    let renewals = Arc::new(Mutex::new(std::collections::HashMap::new()));

    let progress = drive_renewal_in_map(&renewals, "bureau", settings, url)
        .await
        .expect("the kept commit is confirmed");

    assert_eq!(progress, RenewalProgress::Committed { generation: 5 });
    assert!(renewals.lock().await.is_empty());
    assert!(!kept.exists());
    served(server).await;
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
        300,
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
    served(server).await;
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// A recovery commit left on disk by a process that stopped, and the answer of
/// an authority that took it.
fn kept_recovery(
    directory: &Path,
    url: &str,
    expires_in: i64,
) -> (orion_core::KeyNegotiationSettings, PathBuf, Vec<u8>) {
    let request = Fingerprint::of(b"recovery request");
    let operation = Id16::new(OPERATION).expect("operation");
    let (settings, kept) = left_on_disk(
        directory,
        url,
        serde_json::json!({ "operation_id": operation, "request_fingerprint": request }),
        expires_in,
    );
    let view = serde_json::to_vec(&ExpiredRecoveryOperationView {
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
    })
    .expect("view");
    (settings, kept, view)
}

/// An engine that has just started on a profile «bureau».
async fn started(
    scratch: &Scratch,
    settings: orion_core::KeyNegotiationSettings,
) -> Arc<EngineService> {
    let service = service(scratch);
    let mut bureau = profile("bureau", ProfileKind::HeliosKeyNegotiation);
    bureau.key_negotiation = Some(settings);
    service.config.lock().await.profiles.push(bureau);
    service
}

/// Waits for the background task to have done with the file.
async fn gone(kept: &Path) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while kept.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the kept commit is dealt with");
}

fn adopted(kept: &Path) -> Option<u64> {
    let state = kept.to_string_lossy().replace(".commit.json", ".json");
    TrustStore::load(Path::new(&state))
        .expect("readable state")
        .expect("saved state")
        .state()
        .certificates
        .next
        .as_ref()
        .map(|next| next.generation)
}

#[tokio::test]
async fn the_engine_replays_a_kept_recovery_commit_when_it_starts() {
    let Some(directory) = in_child("the_engine_replays_a_kept_recovery_commit_when_it_starts")
    else {
        return;
    };
    let (listener, url) = loopback().await;
    let (settings, kept, view) = kept_recovery(&directory, &url, 300);
    let server = tokio::spawn(answer_once(listener, 200, view));
    let scratch = Scratch::new("restart-startup");
    let service = started(&scratch, settings).await;

    let (queue, _events) = crate::events::EventQueue::new();
    service.session_opened(&queue);

    served(server).await;
    gone(&kept).await;
    assert_eq!(adopted(&kept), Some(5));
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

#[tokio::test]
async fn a_passing_failure_at_start_is_tried_again() {
    let Some(directory) = in_child("a_passing_failure_at_start_is_tried_again") else {
        return;
    };
    let (listener, url) = loopback().await;
    let (settings, kept, view) = kept_recovery(&directory, &url, 300);
    let server = tokio::spawn(async move {
        answer(&listener, 500, Vec::new()).await;
        answer(&listener, 429, Vec::new()).await;
        answer(&listener, 200, view).await;
    });
    let scratch = Scratch::new("restart-retry");
    let service = started(&scratch, settings).await;

    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        replay_kept_recoveries(
            Arc::clone(&service.config),
            Arc::clone(&service.recoveries),
            std::time::Duration::from_millis(10),
        ),
    )
    .await
    .expect("ends once nothing is left to try");

    served(server).await;
    assert!(!kept.exists());
    assert_eq!(adopted(&kept), Some(5));
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

#[tokio::test]
async fn an_expired_kept_commit_is_removed_at_start_and_nothing_is_adopted() {
    let Some(directory) =
        in_child("an_expired_kept_commit_is_removed_at_start_and_nothing_is_adopted")
    else {
        return;
    };
    let (listener, url) = loopback().await;
    let (settings, kept, _) = kept_recovery(&directory, &url, -1);
    let scratch = Scratch::new("restart-expired");
    let service = started(&scratch, settings).await;

    let (queue, _events) = crate::events::EventQueue::new();
    service.session_opened(&queue);

    gone(&kept).await;
    assert_eq!(adopted(&kept), None);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "nothing is sent"
    );
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// A start with nothing kept opens no identity and seeds no trust store.
#[tokio::test]
async fn a_start_with_nothing_kept_does_nothing() {
    let Some(directory) = in_child("a_start_with_nothing_kept_does_nothing") else {
        return;
    };
    let (settings, kept, _) = kept_recovery(&directory, "http://127.0.0.1:1", 300);
    let state = PathBuf::from(kept.to_string_lossy().replace(".commit.json", ".json"));
    std::fs::remove_file(&kept).expect("no kept commit");
    std::fs::remove_file(&state).expect("no trust store");
    let scratch = Scratch::new("restart-nothing");
    let service = started(&scratch, settings).await;

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        replay_kept_recoveries(
            Arc::clone(&service.config),
            Arc::clone(&service.recoveries),
            std::time::Duration::from_millis(10),
        ),
    )
    .await
    .expect("nothing to try again");

    assert!(!state.exists());
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// A recovery the user opened in this session is its own sender.
#[tokio::test]
async fn an_open_recovery_is_not_replayed_behind_its_back() {
    let Some(directory) = in_child("an_open_recovery_is_not_replayed_behind_its_back") else {
        return;
    };
    let (listener, url) = loopback().await;
    let (settings, kept, _) = kept_recovery(&directory, &url, 300);
    let scratch = Scratch::new("restart-open-session");
    let service = started(&scratch, settings).await;
    let authority = super::recovery::authority(None).await;
    super::recovery::open_recovery(&scratch, &service, &authority, 4_000_000_000).await;

    tokio::select! {
        _ = listener.accept() => panic!("sent beside the open session"),
        () = replay_kept_recoveries(
            Arc::clone(&service.config),
            Arc::clone(&service.recoveries),
            std::time::Duration::from_millis(10),
        ) => {}
    }

    assert!(kept.exists());
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

#[tokio::test]
async fn closing_the_engine_stops_the_retries() {
    let Some(directory) = in_child("closing_the_engine_stops_the_retries") else {
        return;
    };
    let (listener, url) = loopback().await;
    let (settings, kept, _) = kept_recovery(&directory, &url, 300);
    let server = tokio::spawn(async move {
        answer(&listener, 500, Vec::new()).await;
        listener
    });
    let scratch = Scratch::new("restart-closing");
    let service = started(&scratch, settings).await;

    let (queue, _events) = crate::events::EventQueue::new();
    service.session_opened(&queue);
    let task = service
        .recovery_replay_task
        .lock()
        .expect("slot")
        .as_ref()
        .expect("a replay task")
        .abort_handle();
    let _listener = served(server).await;

    service.teardown().await;

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the retries are cancelled");
    assert!(kept.exists(), "kept for the next start");
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// Answers every call, the validation route with the next of `commits` and
/// anything else with `503`. Counts the validations received.
fn gateway(
    listener: TcpListener,
    commits: Vec<u16>,
) -> (
    tokio::task::JoinHandle<()>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&received);
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.expect("read");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
            }
            let status = if String::from_utf8_lossy(&request).contains("stage-commit") {
                let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                commits.get(n).copied().unwrap_or(503)
            } else {
                503
            };
            let head =
                format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            // A client gone before its answer is its own affair.
            let _ = stream.write_all(head.as_bytes()).await;
        }
    });
    (task, received)
}

const QUICK: ReplaySchedule = ReplaySchedule {
    first: std::time::Duration::from_millis(10),
    ceiling: std::time::Duration::from_millis(40),
    idle: std::time::Duration::from_millis(10),
};

/// The trust requests of a mounted connection, and what runs beside them,
/// until the kept commit is dealt with. Returns the validations sent.
async fn connected_until_settled(directory: &Path, commits: Vec<u16>) -> (usize, PathBuf) {
    let (listener, url) = loopback().await;
    let (settings, kept) = left_on_disk(directory, &url, serde_json::Value::Null, 300);
    let (server, received) = gateway(listener, commits);
    let controller = Arc::new(super::super::automatic::controller());
    super::super::automatic::mount(&controller, "bureau").await;
    let renewals = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (task, _first) = spawn_gateway_trust(
        Arc::clone(&controller),
        "bureau".into(),
        settings,
        url,
        Arc::clone(&renewals),
        QUICK,
        Arc::new(|_| {}),
    );

    gone(&kept).await;
    // Long past the ceiling: nothing more is sent once it is decided.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    task.abort();
    server.abort();
    assert!(renewals.lock().await.is_empty(), "nothing new is opened");
    (received.load(std::sync::atomic::Ordering::SeqCst), kept)
}

#[tokio::test]
async fn an_unanswered_renewal_is_sent_again_while_the_tunnel_is_up() {
    let Some(directory) = in_child("an_unanswered_renewal_is_sent_again_while_the_tunnel_is_up")
    else {
        return;
    };
    let (sent, kept) = connected_until_settled(&directory, vec![503, 500, 204]).await;

    assert_eq!(sent, 3);
    assert_eq!(adopted(&kept), Some(5));
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

#[tokio::test]
async fn a_refusal_ends_the_retries_and_opens_nothing() {
    let Some(directory) = in_child("a_refusal_ends_the_retries_and_opens_nothing") else {
        return;
    };
    let (sent, kept) = connected_until_settled(&directory, vec![503, 403]).await;

    assert_eq!(sent, 2);
    assert_eq!(adopted(&kept), None);
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// A renewal still in memory is the sender of its own commit: the periodic
/// send goes through it, never beside it with the file (spec §7.3).
///
/// This proves the routing to the session, not that the engine sends a signed
/// commit again: the session here has sent none. `orion-core` tests that a
/// session which has sent one sends the same bytes.
#[tokio::test]
async fn the_periodic_send_goes_through_the_session_in_memory() {
    let Some(directory) = in_child("the_periodic_send_goes_through_the_session_in_memory") else {
        return;
    };
    let (listener, url) = loopback().await;
    let (settings, kept) = left_on_disk(&directory, &url, serde_json::Value::Null, 300);
    let state = PathBuf::from(kept.to_string_lossy().replace(".commit.json", ".json"));
    let store = TrustStore::load(&state)
        .expect("readable state")
        .expect("saved state");
    let mut session = orion_core::certificate_renewal::RenewalSession::prepare(
        &store,
        "CN=orion-test",
        &url,
        now_unix(),
    )
    .expect("session");
    let view = serde_json::to_vec(&ClientRenewalOperationView {
        operation_id: Id16::new(OPERATION).expect("operation"),
        state: ClientRenewalOperationState::PendingGrant,
        client_wg_public_key: store.state().client_wg_public_key,
        request_fingerprint: session.request_fingerprint(),
        operation_manifest_fingerprint: Fingerprint::of(b"manifest"),
        created_at: now_unix(),
        expires_at: now_unix() + 240,
        signer_request_token: None,
        signer_result_token: None,
        grant: None,
    })
    .expect("view");
    // Opens the operation, then stays unavailable.
    let lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&lines);
    let server = tokio::spawn(async move {
        answer(&listener, 200, view).await;
        loop {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut chunk = [0u8; 4096];
            let read = stream.read(&mut chunk).await.expect("read");
            let request = String::from_utf8_lossy(&chunk[..read]).into_owned();
            seen.lock()
                .unwrap()
                .push(request.lines().next().unwrap_or_default().to_owned());
            let head = "HTTP/1.1 503 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            // A client gone before its answer is its own affair.
            let _ = stream.write_all(head.as_bytes()).await;
        }
    });
    session.open().await.expect("open");
    let fingerprint = session.request_fingerprint();
    let renewals = Arc::new(Mutex::new(std::collections::HashMap::from([(
        "bureau".to_string(),
        InFlightRenewal {
            session,
            store,
            settings: settings.clone(),
            approval: None,
        },
    )])));
    let controller = Arc::new(super::super::automatic::controller());
    super::super::automatic::mount(&controller, "bureau").await;

    let (task, _first) = spawn_gateway_trust(
        controller,
        "bureau".into(),
        settings,
        url,
        Arc::clone(&renewals),
        QUICK,
        Arc::new(|_| {}),
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while lines
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains("certificate-renewal"))
            .count()
            < 2
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sent again periodically");
    task.abort();
    server.abort();

    for line in lines.lock().unwrap().iter() {
        if line.contains("certificate-renewal") {
            let operation = Id16::new(OPERATION).expect("operation").to_hex();
            assert!(
                line.starts_with("GET ") && line.contains(&operation),
                "{line}"
            );
        }
    }
    let renewals = renewals.lock().await;
    assert_eq!(
        renewals
            .get("bureau")
            .expect("still open")
            .session
            .request_fingerprint(),
        fingerprint
    );
    assert!(kept.exists());
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// One profile's kept commit opens no other profile's trust store.
#[tokio::test]
async fn a_replay_opens_no_store_but_the_profile_s_own() {
    let Some(directory) = in_child("a_replay_opens_no_store_but_the_profile_s_own") else {
        return;
    };
    let (mut settings, _) = left_on_disk(
        &directory,
        "http://127.0.0.1:1",
        serde_json::Value::Null,
        300,
    );
    let other = TrustDomainId::new([0x77; 16]).expect("domain");
    settings.trust.as_mut().expect("trust").trust_domain_id = other.to_hex();

    let renewal = orion_core::certificate_renewal::replay_kept_commit(
        &settings,
        "http://127.0.0.1:1",
        now_unix(),
    )
    .await;
    let recovery =
        orion_core::certificate_recovery::replay_kept_commit(&settings, now_unix()).await;

    assert!(matches!(renewal, Ok(None)), "{renewal:?}");
    assert!(matches!(recovery, Ok(None)), "{recovery:?}");
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// 30 s, then twice as long each time, never more than an hour.
#[tokio::test(start_paused = true)]
async fn the_delay_between_two_sends_doubles_up_to_an_hour() {
    let started = tokio::time::Instant::now();
    let sends = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (recorded, seen) = (Arc::clone(&sends), Arc::clone(&sends));

    follow_unanswered_renewal(
        ReplaySchedule::default(),
        move || std::future::ready((seen.lock().unwrap().len() < 9).then_some(true)),
        || std::future::ready(true),
        move || {
            recorded.lock().unwrap().push(started.elapsed().as_secs());
            std::future::ready(())
        },
    )
    .await;

    assert_eq!(
        *sends.lock().unwrap(),
        [30, 90, 210, 450, 930, 1_890, 3_810, 7_410, 11_010]
    );
}

/// Nothing is sent over a tunnel that is down, nor when nothing is pending.
#[tokio::test(start_paused = true)]
async fn nothing_is_sent_without_a_tunnel_or_a_pending_commit() {
    for (up, pending) in [(false, true), (true, false)] {
        let started = tokio::time::Instant::now();
        let looked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&looked);
        follow_unanswered_renewal(
            ReplaySchedule::default(),
            move || {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::ready((started.elapsed().as_secs() < 7_200).then_some(up))
            },
            move || std::future::ready(pending),
            || async { panic!("sent") },
        )
        .await;
        assert!(looked.load(std::sync::atomic::Ordering::SeqCst) > 1);
    }
}

/// While the kept commit has no decision, nothing new is opened: a new request
/// would overwrite the keys of a candidate the gateway may hold.
#[tokio::test]
async fn an_undecided_kept_commit_blocks_a_new_renewal() {
    let Some(directory) = in_child("an_undecided_kept_commit_blocks_a_new_renewal") else {
        return;
    };
    let (listener, url) = loopback().await;
    let (settings, kept) = left_on_disk(&directory, &url, serde_json::Value::Null, 300);
    let (server, received) = gateway(listener, vec![503]);
    let renewals = Arc::new(Mutex::new(std::collections::HashMap::new()));

    let error = drive_renewal_in_map(&renewals, "bureau", settings, url)
        .await
        .expect_err("no decision");

    assert_eq!(
        error,
        orion_core::certificate_renewal::RenewalError::AuthorityUnavailable.to_string()
    );
    assert_eq!(received.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(renewals.lock().await.is_empty());
    assert!(kept.exists());
    server.abort();
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// Lets `minutes` pass on the simulated clock, one tick of the loop at a time.
async fn pass(minutes: u32) {
    tokio::time::pause();
    for _ in 0..minutes {
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    }
    tokio::time::resume();
}

/// Gives the sealed leaf and key what a signed request needs: the commit
/// fixtures never sign one. Returns the signature the leaves now carry.
fn signing_identity() -> String {
    let signature = STANDARD.encode(vec![0u8; MlDsa87Signature::placeholder().as_bytes().len()]);
    let identities =
        orion_core::ProtectedIdentityStore::for_current_user().expect("identity store");
    let mut bundle = identities.load("sealed-identity").expect("sealed identity");
    let mut leaf: PqCertificate = serde_json::from_slice(
        &STANDARD
            .decode(&bundle.pq_certificate)
            .expect("leaf base64"),
    )
    .expect("leaf");
    leaf.ml_dsa_87_signature = signature.clone();
    let (private_key, _) =
        aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("keys");
    bundle.pq_certificate = STANDARD.encode(serde_json::to_vec(&leaf).expect("leaf"));
    bundle.pq_private_key = STANDARD.encode(private_key.as_slice()).into();
    identities.store(&bundle).expect("sealed identity");
    signature
}

/// The trust requests of a mounted connection over a sealed store, `revoked`
/// or not: how many reach the gateway at the start, then five minutes later.
async fn trust_requests(directory: &Path, revoked: bool) -> (usize, usize) {
    let (listener, url) = loopback().await;
    let (mut settings, kept) = left_on_disk(directory, &url, serde_json::Value::Null, 300);
    // Read by the trust request, not by the replay of a kept commit.
    settings
        .trust
        .as_mut()
        .expect("trust")
        .astra_policy_fingerprint = Fingerprint::of(b"policy").to_hex();
    let state = PathBuf::from(kept.to_string_lossy().replace(".commit.json", ".json"));
    std::fs::remove_file(&kept).expect("no renewal beside the requests");
    let signature = signing_identity();
    let mut saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state).expect("state")).expect("json");
    let gateway = saved
        .pointer_mut("/gateway")
        .expect("the gateway part of the state");
    gateway["revoked"] = revoked.into();
    gateway["revocation_epoch"] = u64::from(revoked).into();
    gateway["active_gateway_certificate"]["ml_dsa_87_signature"] = signature.into();
    std::fs::write(&state, serde_json::to_vec(&saved).expect("json")).expect("write");

    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let server = tokio::spawn(async move {
        loop {
            // Nothing for this client: the gateway holds no replacement yet.
            answer(&listener, 200, b"{}".to_vec()).await;
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let controller = Arc::new(super::super::automatic::controller());
    super::super::automatic::mount(&controller, "bureau").await;
    let (task, first) = spawn_gateway_trust(
        controller,
        "bureau".into(),
        settings,
        url,
        Arc::default(),
        ReplaySchedule::default(),
        Arc::new(|event| eprintln!("{event:?}")),
    );
    first.await.expect("the first request");
    let settle = || tokio::time::sleep(std::time::Duration::from_millis(500));
    settle().await;
    let at_once = asked.load(std::sync::atomic::Ordering::SeqCst);
    pass(6).await;
    settle().await;
    let later = asked.load(std::sync::atomic::Ordering::SeqCst);
    task.abort();
    server.abort();
    (at_once, later)
}

/// A gateway revoked with no replacement is asked again within five minutes
/// while the tunnel holds (ROTATION §10.2): the replacement exists only from
/// the moment the authority decides it, hours may separate it from the
/// ordinary period.
#[tokio::test]
async fn a_revoked_gateway_awaiting_its_replacement_is_asked_again_in_five_minutes() {
    let Some(directory) =
        in_child("a_revoked_gateway_awaiting_its_replacement_is_asked_again_in_five_minutes")
    else {
        return;
    };
    assert_eq!(trust_requests(&directory, true).await, (1, 2));
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}

/// Without a revocation the period stays the ordinary one.
#[tokio::test]
async fn a_served_gateway_is_not_asked_again_in_five_minutes() {
    let Some(directory) = in_child("a_served_gateway_is_not_asked_again_in_five_minutes") else {
        return;
    };
    assert_eq!(trust_requests(&directory, false).await, (1, 1));
    std::fs::write(directory.join("ran"), b"").expect("proof of the run");
}
