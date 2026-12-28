//! What a negotiation leaves in the journal, and the mode it answers with.
//!
//! What `tracing` remembers of each line is process-wide: each journal is read
//! in a process of its own.

use std::sync::{Arc, Mutex as StdMutex};

use super::super::*;
use super::{fixtures::*, transaction::a_commit_that_raises_the_floor, wiring::in_child};

fn psk() -> String {
    base64::engine::general_purpose::STANDARD.encode([7u8; 32])
}

#[derive(Clone, Default)]
pub(crate) struct Journal(Arc<StdMutex<Vec<u8>>>);

impl Journal {
    pub(crate) fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    /// Everything written so far, taken out of the journal.
    pub(crate) fn taken(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().expect("journal"))).expect("UTF-8")
    }

    /// The only line holding `cause`, taken out of the journal.
    pub(crate) fn line(&self, cause: &str) -> String {
        let text = self.taken();
        let found: Vec<&str> = text.lines().filter(|line| line.contains(cause)).collect();
        assert_eq!(found.len(), 1, "{cause:?} in {text}");
        found[0].to_owned()
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// ADR-005 §1: the signed response answers in the mode that was asked for.
#[tokio::test]
async fn the_signed_response_keeps_the_requested_mode() {
    for mode in [ProtectionMode::StaticPsk, ProtectionMode::MlKem] {
        let fixture = pq_fixture();
        let (handler, _plane) = gateway_with(&fixture, &psk(), ProtectionMode::StaticPsk);
        let committed = psk();
        let static_psk = (mode == ProtectionMode::StaticPsk).then_some(committed.as_str());
        let prepared = handler
            .prepare(
                CERTIFICATE_FINGERPRINT.into(),
                PUBLIC_SOURCE,
                request_in_mode([41; 16], &fixture, mode, static_psk),
            )
            .await
            .expect("prepared");
        assert_eq!(prepared.response.response.selected_mode, mode);
    }
}

/// V5 §5.3: the client reads one answer for every cause, the operator reads
/// which peer was refused and why.
#[tokio::test]
async fn each_refused_preparation_names_the_peer_and_its_cause() {
    if !in_child(
        "key_negotiation::tests::journal::each_refused_preparation_names_the_peer_and_its_cause",
    ) {
        return;
    }
    let journal = Journal::default();
    let _capture = journal.capture();
    let fixture = pq_fixture();

    let (handler, plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    let below = request_in_mode([42; 16], &fixture, ProtectionMode::StaticPsk, Some(&psk()));
    refused(&handler, CERTIFICATE_FINGERPRINT, below).await;
    names_the_peer(&journal.line("mode below this peer's floor"));

    let stranger = "00".repeat(32);
    refused(&handler, &stranger, request([43; 16], &fixture)).await;
    names_the_peer(&journal.line("certificate is not admitted"));

    commit(&handler, &plane, &fixture, [44; 16], PUBLIC_SOURCE).await;
    refused(
        &handler,
        CERTIFICATE_FINGERPRINT,
        request([44; 16], &fixture),
    )
    .await;
    names_the_peer(&journal.line("already seen (replay)"));
}

/// The name a request gives the gateway is free text: written as it came, it
/// would add lines of the peer's choosing to the journal.
#[tokio::test]
async fn the_server_name_a_peer_asks_for_is_not_repeated() {
    if !in_child("key_negotiation::tests::journal::the_server_name_a_peer_asks_for_is_not_repeated")
    {
        return;
    }
    let journal = Journal::default();
    let _capture = journal.capture();
    let fixture = pq_fixture();
    let (handler, _plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    let mut asked = request([46; 16], &fixture);
    asked.request.server_name = "x\nforged line".into();
    refused(&handler, CERTIFICATE_FINGERPRINT, asked).await;
    let text = journal.taken();
    assert!(!text.contains("forged"), "{text}");
    let line = text
        .lines()
        .find(|line| line.contains("names another gateway"))
        .expect("the refusal in the journal");
    names_the_peer(line);
    assert!(line.contains("names_this_server=false"), "{line}");
}

/// The configuration may change between the identity and the reservation. The
/// slot lock is held here, so the change always lands between the two.
#[tokio::test]
async fn a_change_during_the_preparation_is_refused_and_named() {
    if !in_child(
        "key_negotiation::tests::journal::a_change_during_the_preparation_is_refused_and_named",
    ) {
        return;
    }
    let journal = Journal::default();
    let _capture = journal.capture();
    type Change = fn(&mut NetworkConfig);
    let changes: [(Change, &str); 2] = [
        (
            |network| network.peers.clear(),
            "this peer was removed from admission meanwhile",
        ),
        (
            |network| {
                network.peers[0].minimum_key_negotiation_mode = Some(ProtectionMode::MlKem);
            },
            "floor rose above the mode meanwhile",
        ),
    ];
    for (change, cause) in changes {
        let fixture = pq_fixture();
        let (handler, _plane) = gateway_with(&fixture, &psk(), ProtectionMode::StaticPsk);
        let handler = Arc::new(handler);
        let slots = handler.transactions.lock().await;
        let preparing = tokio::spawn({
            let handler = Arc::clone(&handler);
            let asked =
                request_in_mode([45; 16], &fixture, ProtectionMode::StaticPsk, Some(&psk()));
            async move { refused(&handler, CERTIFICATE_FINGERPRINT, asked).await }
        });
        // One thread: the preparation runs up to the lock before this resumes.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        change(&mut *handler.network.write().await);
        drop(slots);
        preparing.await.expect("the preparation ends");
        names_the_peer(&journal.line(cause));
    }
}

/// V5 §5.3, on the confirmation: every refusal says its cause.
#[tokio::test]
async fn each_refused_confirmation_names_its_cause() {
    if !in_child("key_negotiation::tests::journal::each_refused_confirmation_names_its_cause") {
        return;
    }
    let journal = Journal::default();
    let _capture = journal.capture();

    // A transaction this gateway does not hold names no peer.
    let (handler, confirmation) = a_commit_that_raises_the_floor([47; 16]).await;
    handler.transactions.lock().await.active.clear();
    let refusal = handler.confirm(confirmation).await;
    assert!(matches!(refusal, Err(PublicError::Rejected)));
    let line = journal.line("no transaction of this name is held");
    assert!(line.contains("transaction=2f2f"), "{line}");

    let (handler, _) = a_commit_that_raises_the_floor([48; 16]).await;
    let stranger = pq_fixture();
    let forged = authenticate_confirmation(TEST_CHALLENGE, [48; 16], &stranger.client_private_key)
        .expect("signed by another key");
    let refusal = handler.confirm(forged).await;
    assert!(matches!(refusal, Err(PublicError::Rejected)));
    names_the_peer(&journal.line("its signature is not the client's"));

    let previous = psk();
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous, ProtectionMode::MlKem);
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([50; 16], &fixture),
        )
        .await
        .expect("prepared");
    plane.fail_observations().await;
    let confirmation =
        authenticate_confirmation(TEST_CHALLENGE, [50; 16], &fixture.client_private_key)
            .expect("confirmation");
    let refusal = handler.confirm(confirmation).await;
    assert!(matches!(refusal, Err(PublicError::Internal)));
    names_the_peer(&journal.line("the data plane cannot be read"));
}

/// A peer removed while the commit waits to raise its floor.
#[tokio::test]
async fn a_floor_raised_for_a_removed_peer_is_refused_and_named() {
    if !in_child(
        "key_negotiation::tests::journal::a_floor_raised_for_a_removed_peer_is_refused_and_named",
    ) {
        return;
    }
    let directory = tempfile::tempdir().expect("directory");
    std::env::set_var(
        "HELIOS_NETWORK_CONFIG",
        directory.path().join("network.toml"),
    );
    let journal = Journal::default();
    let _capture = journal.capture();
    let fixture = pq_fixture();
    let (handler, _plane) = gateway_with(&fixture, &psk(), ProtectionMode::StaticPsk);
    let file = handler
        .floor_lock(CLIENT_KEY, ProtectionMode::MlKem)
        .await
        .expect("the lock of the file");
    let pins = AdmissionPins::of(&handler.network.read().await.peers[0]);
    handler.network.write().await.peers.clear();

    let refusal = handler
        .raise_security_floor(file, CLIENT_KEY, ProtectionMode::MlKem, &pins)
        .await;

    assert!(matches!(refusal, Err(PublicError::Rejected)));
    names_the_peer(&journal.line("before its floor could be raised"));
}

/// V5 §11.2: a peer removed between the last trust check and the signature is
/// refused as such, not answered `internal`.
#[tokio::test]
async fn a_peer_removed_at_the_signature_is_refused_and_named() {
    if !in_child(
        "key_negotiation::tests::journal::a_peer_removed_at_the_signature_is_refused_and_named",
    ) {
        return;
    }
    let directory = tempfile::tempdir().expect("directory");
    std::env::set_var(
        "HELIOS_NETWORK_CONFIG",
        directory.path().join("network.toml"),
    );
    let journal = Journal::default();
    let _capture = journal.capture();
    let (handler, confirmation) = a_commit_that_raises_the_floor([49; 16]).await;
    let handler = Arc::new(handler);
    let read = handler.network.read().await;
    read.duplicate()
        .save_for_development()
        .expect("seed the file");

    // Raising the floor is the only step that writes the configuration: held
    // for reading here, it stops the confirmation between the two checks.
    let confirming = tokio::spawn({
        let handler = Arc::clone(&handler);
        async move { handler.confirm(confirmation).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while handler.network.try_read().is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the confirmation waits to raise the floor");
    // Queued behind it, and ahead of the read of the last check.
    let removing = tokio::spawn({
        let handler = Arc::clone(&handler);
        async move { handler.network.write().await.peers.clear() }
    });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    drop(read);
    removing.await.expect("removed");

    let refusal = confirming.await.expect("the confirmation ends");
    assert!(matches!(refusal, Err(PublicError::Rejected)), "{refusal:?}");
    names_the_peer(&journal.line("the transaction ended before the signature"));
}

/// V5 §11.5: the line of a commit says whose floor it is, and at which mode.
#[tokio::test]
async fn a_commit_names_the_peer_the_mode_and_the_generation() {
    if !in_child(
        "key_negotiation::tests::journal::a_commit_names_the_peer_the_mode_and_the_generation",
    ) {
        return;
    }
    let journal = Journal::default();
    let _capture = journal.capture();
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [46; 16], PUBLIC_SOURCE).await;

    let generation = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;
    let line = journal.line("the floor is persisted");
    names_the_peer(&line);
    assert!(line.contains("mode=MlKem"), "{line}");
    assert!(line.contains(&format!("generation={generation}")), "{line}");
}

async fn refused(
    handler: &GatewayHandler,
    certificate: &str,
    request: AuthenticatedKeyNegotiationRequest,
) {
    let outcome = handler
        .prepare(certificate.into(), PUBLIC_SOURCE, request)
        .await;
    assert!(matches!(outcome, Err(PublicError::Rejected)));
}

fn names_the_peer(line: &str) {
    assert!(line.contains(&format!("peer={CLIENT_KEY}")), "{line}");
}
