//! The signed validation on disk: written before it leaves, sent again byte
//! for byte after a restart, and removed once it is answered or useless.

use aether::certificates::encoding::{Fingerprint, Id16, WireGuardKey};
use aether::certificates::state::{ClientCertificatePendingStage, PendingStageState};
use aether::certificates::transport::{ClientRenewalOperationState, ClientRenewalOperationView};
use tokio::net::TcpListener;

use super::fixtures::{active_identity, grant, json_http_response, scripted_peer, window};
use crate::certificate_renewal::exchange::{replay_over, CandidateIdentityWriter};
use crate::certificate_renewal::{RenewalError, RenewalSession};
use crate::certificates::{TrustState, TrustStore};
use crate::commit_outbox;
use crate::test_domain::*;

struct SealedNowhere;

impl CandidateIdentityWriter for SealedNowhere {
    fn persist_candidate(&self, _bundle: &crate::ClientIdentityBundle) -> anyhow::Result<()> {
        Ok(())
    }
}

async fn loopback() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    (listener, url)
}

fn answer(status: &str) -> Vec<u8> {
    json_http_response(status, &serde_json::json!({}))
}

/// One renewal up to its commit. The gateway answers it with `commit_status`,
/// or is gone when there is none. Returns the store as a restarted Orion reads
/// it, the body that was received, and the outcome of the session.
async fn send_commit(
    directory: &std::path::Path,
    commit_status: Option<&str>,
    prepare: impl FnOnce(&TrustStore),
) -> (TrustStore, Option<Vec<u8>>, Result<(), RenewalError>) {
    let domain = domain();
    let mut store = store(directory, &domain);
    let (listener, url) = loopback().await;
    let mut session = RenewalSession::prepare(&store, SUBJECT, &url, NOW).expect("prepare");
    session.sign(&active_identity(&domain)).expect("sign");
    let view = ClientRenewalOperationView {
        operation_id: Id16::new([6; 16]).expect("id"),
        state: ClientRenewalOperationState::PendingGrant,
        client_wg_public_key: client_key(),
        request_fingerprint: session.request_fingerprint(),
        operation_manifest_fingerprint: Fingerprint::of(b"approval manifest"),
        created_at: NOW,
        expires_at: NOW + 300,
        signer_request_token: None,
        signer_result_token: None,
        grant: None,
    };
    let mut ready = view.clone();
    ready.state = ClientRenewalOperationState::PendingCommit;
    ready.grant = Some(Box::new(grant(&domain, &session, window())));
    let mut answers = vec![
        json_http_response("200 OK", &view),
        json_http_response("200 OK", &ready),
    ];
    answers.extend(commit_status.map(answer));
    let (mut requests, server) = scripted_peer(listener, answers).await;
    session.open().await.expect("open");
    prepare(&store);
    let outcome = session
        .advance_with_identity_writer(
            &mut store,
            &SealedNowhere,
            SUBJECT,
            &active_identity(&domain),
            NOW,
        )
        .await
        .map(|_| ());
    server.await.expect("peer");
    let mut bodies = Vec::new();
    while let Ok(request) = requests.try_recv() {
        bodies.push(request.body);
    }
    let sent = commit_status.and(bodies.get(2).cloned());
    let restarted = TrustStore::load(&directory.join("trust.json"))
        .expect("readable")
        .expect("saved");
    (restarted, sent, outcome)
}

/// Replays against a gateway answering `status`; returns what it received.
async fn replay(
    store: &mut TrustStore,
    status: &str,
    now_unix: u64,
) -> (Result<Option<u64>, RenewalError>, Option<Vec<u8>>) {
    let (listener, url) = loopback().await;
    let (mut requests, server) = scripted_peer(listener, vec![answer(status)]).await;
    let outcome = replay_over(store, &url, now_unix).await;
    server.abort();
    let received = requests.try_recv().ok().map(|request| {
        assert!(request
            .headers
            .starts_with("POST /api/key-negotiation/certificate-renewal/stage-commit"));
        request.body
    });
    (outcome, received)
}

#[tokio::test]
async fn a_lost_answer_then_a_restart_adopts_the_generation_with_the_same_bytes() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (mut store, sent, outcome) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
    outcome.expect_err("the answer is lost");
    assert!(store.state().certificates.next.is_none());

    let (replayed, received) = replay(&mut store, "204 No Content", NOW + 60).await;

    assert_eq!(replayed.expect("replay"), Some(5));
    assert_eq!(received, sent, "the very same bytes");
    assert_eq!(
        store
            .state()
            .certificates
            .next
            .as_ref()
            .map(|next| next.generation),
        Some(5)
    );
    assert!(!commit_outbox::path(&store).exists(), "answered, removed");
}

#[tokio::test]
async fn a_commit_that_never_left_is_sent_after_the_restart() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (mut store, _, outcome) = send_commit(directory.path(), None, |_| {}).await;
    assert!(
        matches!(outcome, Err(RenewalError::Transport(_))),
        "{outcome:?}"
    );
    assert!(commit_outbox::path(&store).exists());

    let (replayed, received) = replay(&mut store, "204 No Content", NOW + 60).await;

    assert_eq!(replayed.expect("replay"), Some(5));
    assert!(received.is_some());
}

#[tokio::test]
async fn a_commit_that_cannot_be_written_is_not_sent() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (store, sent, outcome) = send_commit(directory.path(), None, |store| {
        std::fs::create_dir(commit_outbox::path(store)).expect("obstacle");
    })
    .await;

    // The peer serves two calls only: a commit sent would be a transport error.
    assert!(
        matches!(outcome, Err(RenewalError::Trust(_))),
        "{outcome:?}"
    );
    assert!(sent.is_none());
    assert!(store.state().certificates.next.is_none());
}

#[tokio::test]
async fn an_answered_commit_leaves_no_file() {
    for status in ["204 No Content", "403 Forbidden", "400 Bad Request"] {
        let directory = tempfile::tempdir().expect("temp directory");
        let (store, _, _) = send_commit(directory.path(), Some(status), |_| {}).await;
        assert!(!commit_outbox::path(&store).exists(), "{status}");
    }
}

#[tokio::test]
async fn a_replay_keeps_the_file_until_the_gateway_decides() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (mut store, _, _) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;

    let (replayed, received) = replay(&mut store, "503 Service Unavailable", NOW + 60).await;
    assert!(received.is_some());
    assert!(
        matches!(replayed, Err(RenewalError::AuthorityUnavailable)),
        "{replayed:?}"
    );
    assert!(commit_outbox::path(&store).exists());

    let (replayed, _) = replay(&mut store, "403 Forbidden", NOW + 60).await;
    assert!(
        matches!(replayed, Err(RenewalError::Refused { status: 403 })),
        "{replayed:?}"
    );
    assert!(!commit_outbox::path(&store).exists());
    assert!(store.state().certificates.next.is_none());
}

/// Removed without anything being sent, and without an error that would stop
/// the renewal that follows.
async fn assert_dropped(mut store: TrustStore, now_unix: u64) {
    let (replayed, received) = replay(&mut store, "200 OK", now_unix).await;
    assert_eq!(replayed.expect("nothing to replay"), None);
    assert!(received.is_none(), "nothing is sent");
    assert!(!commit_outbox::path(&store).exists());
    assert!(store.state().certificates.next.is_none());
}

#[tokio::test]
async fn an_unusable_file_is_removed_and_blocks_nothing() {
    for spoiled in [&b"{"[..], b"\xff\xfe", b"{\"format_version\":1}"] {
        let directory = tempfile::tempdir().expect("temp directory");
        let (store, _, _) =
            send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
        std::fs::write(commit_outbox::path(&store), spoiled).expect("spoil");
        assert_dropped(store, NOW + 60).await;
    }
}

#[tokio::test]
async fn the_file_of_another_candidate_is_removed() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (store, _, _) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
    let mut state = store.state().clone();
    state
        .certificates
        .pending
        .as_mut()
        .expect("pending")
        .stage_id = Id16::new([9; 16]).expect("id");
    let store = TrustStore::new(directory.path().join("trust.json"), state);
    store.save().expect("another candidate");

    assert_dropped(store, NOW + 60).await;
}

#[tokio::test]
async fn an_expired_file_is_removed() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (store, _, _) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;

    assert_dropped(store, window().not_after).await;
}

/// The file holds what went on the wire and nothing else: no private key.
#[tokio::test]
async fn the_file_holds_no_private_key() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (store, sent, _) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
    let file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(commit_outbox::path(&store)).expect("kept"))
            .expect("JSON");
    let mut names: Vec<&str> = file
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["body", "expires_at", "format_version", "recovery"]);
    let body = file["body"].as_str().expect("body");
    assert_eq!(Some(body.as_bytes()), sent.as_deref());
    let body: serde_json::Value = serde_json::from_str(body).expect("body JSON");
    let mut names: Vec<&str> = body
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["commit", "grant"]);
}

/// A later Orion may write a later format: after a rollback and back, its
/// commit must still be there.
#[tokio::test]
async fn a_file_of_an_unknown_version_is_left_alone() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (mut store, _, _) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
    let later = br#"{"format_version":2,"something":"new"}"#;
    std::fs::write(commit_outbox::path(&store), later).expect("later format");

    let (replayed, received) = replay(&mut store, "204 No Content", NOW + 60).await;

    assert_eq!(replayed.expect("nothing this version can send"), None);
    assert!(received.is_none());
    assert_eq!(
        std::fs::read(commit_outbox::path(&store)).expect("kept"),
        later
    );
}

/// The route answers `204` and nothing else: any other success is not the
/// gateway saying it committed.
#[tokio::test]
async fn only_the_routes_own_answer_adopts_the_candidate() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (store, _, outcome) = send_commit(directory.path(), Some("200 OK"), |_| {}).await;
    assert!(
        matches!(outcome, Err(RenewalError::Malformed(_))),
        "{outcome:?}"
    );
    assert!(store.state().certificates.next.is_none());
    assert!(commit_outbox::path(&store).exists());
}

/// Each thing the file must agree on with the store's candidate, one at a
/// time: any one of them off, and nothing is sent.
#[tokio::test]
async fn a_candidate_that_differs_in_anything_is_not_adopted() {
    type Edit = fn(&mut TrustState);
    fn pending(state: &mut TrustState) -> &mut ClientCertificatePendingStage {
        state.certificates.pending.as_mut().expect("pending")
    }
    let edits: [(&str, Edit); 5] = [
        ("state", |state| {
            pending(state).state = PendingStageState::PendingGrant;
        }),
        ("generation", |state| {
            pending(state).candidate.generation += 1
        }),
        ("TLS fingerprint", |state| {
            pending(state).candidate.tls_certificate_fingerprint = Fingerprint::of(b"other");
        }),
        ("PQ fingerprint", |state| {
            pending(state).candidate.pq_certificate_fingerprint = Fingerprint::of(b"other");
        }),
        ("client key", |state| {
            state.client_wg_public_key = WireGuardKey::from_bytes([0x55; 32]);
        }),
    ];
    for (name, edit) in edits {
        let directory = tempfile::tempdir().expect("temp directory");
        let (store, _, _) =
            send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
        let mut state = store.state().clone();
        edit(&mut state);
        let mut store = TrustStore::new(directory.path().join("trust.json"), state);
        store.save().expect("edited candidate");

        let (replayed, received) = replay(&mut store, "204 No Content", NOW + 60).await;

        assert_eq!(replayed.expect("nothing to replay"), None, "{name}");
        assert!(received.is_none(), "{name}");
        assert!(!commit_outbox::path(&store).exists(), "{name}");
    }
}

/// Rewrites one field of the kept file.
fn edit_kept(store: &TrustStore, field: &str, value: serde_json::Value) {
    let path = commit_outbox::path(store);
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("kept")).expect("JSON");
    file[field] = value;
    std::fs::write(path, serde_json::to_vec(&file).expect("JSON")).expect("edited");
}

#[tokio::test]
async fn a_file_past_the_size_bound_is_removed() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (store, _, _) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
    let path = commit_outbox::path(&store);
    let mut file = std::fs::read(&path).expect("kept");
    // Still valid JSON: only the bound refuses it.
    file.resize(1024 * 1024 + 16, b' ');
    std::fs::write(path, file).expect("padded");

    assert_dropped(store, NOW + 60).await;
}

#[tokio::test]
async fn a_recovery_commit_is_never_sent_to_the_gateway() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (mut store, _, _) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
    edit_kept(
        &store,
        "recovery",
        serde_json::json!({
            "operation_id": Id16::new([7; 16]).expect("id"),
            "request_fingerprint": Fingerprint::of(b"recovery request"),
        }),
    );

    let (replayed, received) = replay(&mut store, "204 No Content", NOW + 60).await;

    assert_eq!(replayed.expect("not a renewal's commit"), None);
    assert!(received.is_none());
    assert!(
        commit_outbox::path(&store).exists(),
        "left for the recovery"
    );
}

/// A sender prepares its candidate, then writes the file, while another reader
/// already holds the store: the file is judged against the state read after it.
#[tokio::test]
async fn a_file_is_not_judged_against_a_state_read_before_it() {
    let directory = tempfile::tempdir().expect("temp directory");
    let (store, _, _) =
        send_commit(directory.path(), Some("503 Service Unavailable"), |_| {}).await;
    let mut before = store.state().clone();
    before.certificates.pending = None;
    let mut stale = TrustStore::new(directory.path().join("trust.json"), before);

    let kept = commit_outbox::load(&mut stale, NOW + 60);

    assert!(kept.is_some());
    assert!(commit_outbox::path(&stale).exists(), "not removed");
}
