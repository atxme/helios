//! Cancellation of the real private QUIC connection future, including its
//! backend rollback and point-of-no-return boundaries.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use aether::key_negotiation::{
    authenticate_confirmation, authenticate_request, AuthenticatedKeyNegotiationRequest,
    KEY_NEGOTIATION_NONCE_LEN, KEY_NEGOTIATION_VERSION, SERVER_CHALLENGE_LEN,
};
use quinn::Endpoint;

use crate::{
    client_endpoint, negotiate, request_challenge, server_endpoint, PendingChallenge,
    TransportError, MAX_NEGOTIATIONS_PER_IDENTITY,
};

use super::{handle_connection, NegotiationHandler, NO_CHALLENGE_DRAW};
use crate::error::PublicError;
use crate::framing::{read_frame, write_frame, ClientMessage, ServerMessage};
use crate::tests::fixtures::{
    simple_request, test_pki, Handler, TestPki, CLIENT_WG_KEY, GATEWAY_WG_KEY,
};

struct DirectConnection {
    server: Endpoint,
    client: Endpoint,
    address: SocketAddr,
    handler_task: tokio::task::JoinHandle<Result<(), TransportError>>,
}

fn direct_connection(pki: &TestPki, handler: Arc<Handler>) -> DirectConnection {
    let server = server_endpoint(
        "127.0.0.1:0".parse().expect("loopback address"),
        &pki.server,
        std::slice::from_ref(&pki.ca_der),
    )
    .expect("server endpoint");
    let address = server.local_addr().expect("bound address");
    let acceptor = server.clone();
    let client = client_endpoint(
        "127.0.0.1:0".parse().expect("loopback client address"),
        &pki.client,
        pki.ca_der.clone(),
    )
    .expect("client endpoint");
    let permit = Arc::new(tokio::sync::Semaphore::new(1))
        .try_acquire_owned()
        .expect("single-connection permit");
    let per_identity = Arc::new(Mutex::new(crate::rate_limit::RateLimiter::new(
        MAX_NEGOTIATIONS_PER_IDENTITY,
    )));
    let handler_task = tokio::spawn(async move {
        let incoming = acceptor.accept().await.expect("incoming connection");
        handle_connection(
            incoming,
            handler as Arc<dyn NegotiationHandler>,
            permit,
            per_identity,
        )
        .await
    });
    DirectConnection {
        server,
        client,
        address,
        handler_task,
    }
}

async fn wait_for(signal: &tokio::sync::Semaphore) {
    tokio::time::timeout(Duration::from_secs(5), signal.acquire())
        .await
        .expect("bounded lifecycle signal wait")
        .expect("signal semaphore stays open")
        .forget();
}

async fn prepared_session(
    connection: &DirectConnection,
    pki: &TestPki,
    transaction_id: [u8; 16],
) -> crate::ClientSession {
    prepared_session_and_challenge(connection, pki, transaction_id)
        .await
        .0
}

async fn prepared_session_and_challenge(
    connection: &DirectConnection,
    pki: &TestPki,
    transaction_id: [u8; 16],
) -> (crate::ClientSession, [u8; SERVER_CHALLENGE_LEN]) {
    let pending = request_challenge(
        &connection.client,
        connection.address,
        "localhost",
        GATEWAY_WG_KEY,
    )
    .await
    .expect("mTLS challenge from the handler task");
    let challenge = pending.server_challenge();
    let mut request = simple_request(transaction_id);
    request.server_challenge = challenge;
    request.server_name = "localhost".into();
    let authenticated = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .expect("signed v5 request");
    let (_, session) = negotiate(&connection.client, pending, &authenticated)
        .await
        .expect("candidate response from the handler");
    (session, challenge)
}

#[tokio::test]
async fn aborting_the_connection_handler_while_waiting_for_confirmation_rolls_back() {
    let pki = test_pki();
    let handler = Arc::new(Handler::new(&pki));
    let connection = direct_connection(&pki, Arc::clone(&handler));
    let transaction_id = [0x31; KEY_NEGOTIATION_NONCE_LEN];
    let session = prepared_session(&connection, &pki, transaction_id).await;

    // The response proves `prepare` completed; the handler now owns its armed
    // rollback guard while it awaits confirmation from this connection.
    connection.handler_task.abort();
    let joined = connection
        .handler_task
        .await
        .expect_err("aborted connection task has a cancelled JoinError");
    assert!(joined.is_cancelled());
    drop(session);

    wait_for(&handler.rollback_started).await;
    wait_for(&handler.rollback_completed).await;
    assert!(!handler.confirmed.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(
        handler
            .rollback_events
            .lock()
            .expect("rollback events")
            .as_slice(),
        &[(transaction_id, CLIENT_WG_KEY.to_string())],
        "the actual handler's Drop guard rolls back the exact prepared owner"
    );
    connection.client.close(0u32.into(), b"test complete");
    connection.server.close(0u32.into(), b"test complete");
}

#[tokio::test]
async fn aborting_the_handler_during_backend_rollback_retries_the_exact_owner() {
    let pki = test_pki();
    let handler = Arc::new(Handler::with_blocked_rollback(&pki));
    let connection = direct_connection(&pki, Arc::clone(&handler));
    let transaction_id = [0x32; KEY_NEGOTIATION_NONCE_LEN];
    let session = prepared_session(&connection, &pki, transaction_id).await;

    // Closing the client stream enters the real handler's normal rollback
    // path. Hold its backend await so the handler future can be aborted there.
    drop(session);
    connection
        .client
        .close(0u32.into(), b"test abort during rollback");
    wait_for(&handler.rollback_started).await;
    connection.handler_task.abort();
    let joined = connection
        .handler_task
        .await
        .expect_err("aborted rollback path has a cancelled JoinError");
    assert!(joined.is_cancelled());

    handler.rollback_gate.add_permits(1);
    wait_for(&handler.rollback_started).await;
    wait_for(&handler.rollback_completed).await;
    assert_eq!(
        handler
            .rollback_events
            .lock()
            .expect("rollback events")
            .as_slice(),
        &[
            (transaction_id, CLIENT_WG_KEY.to_string()),
            (transaction_id, CLIENT_WG_KEY.to_string()),
        ],
        "Drop retries the same rollback after the handler's rollback future is cancelled"
    );
    connection.client.close(0u32.into(), b"test complete");
    connection.server.close(0u32.into(), b"test complete");
}

#[tokio::test]
async fn aborting_inside_confirm_keeps_the_rollback_guard_armed() {
    let pki = test_pki();
    let handler = Arc::new(Handler::with_blocked_confirm(&pki));
    let connection = direct_connection(&pki, Arc::clone(&handler));
    let transaction_id = [0x34; KEY_NEGOTIATION_NONCE_LEN];
    let pending = request_challenge(
        &connection.client,
        connection.address,
        "localhost",
        GATEWAY_WG_KEY,
    )
    .await
    .expect("mTLS challenge");
    let challenge = pending.server_challenge();
    let mut request = simple_request(transaction_id);
    request.server_challenge = challenge;
    request.server_name = "localhost".into();
    let authenticated = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .expect("signed v5 request");
    let (_, session) = negotiate(&connection.client, pending, &authenticated)
        .await
        .expect("prepared candidate");
    let confirmation =
        authenticate_confirmation(challenge, transaction_id, &pki.client_pq_private_key)
            .expect("signed confirmation");
    let gateway_key = pki.gateway_pq_certificate.ml_dsa_87_public_key.clone();
    let client_confirmation =
        tokio::spawn(async move { session.confirm(confirmation, &gateway_key).await });

    wait_for(&handler.confirm_started).await;
    connection.handler_task.abort();
    let joined = connection
        .handler_task
        .await
        .expect_err("cancelled confirm future drops the actual handler");
    assert!(joined.is_cancelled());
    wait_for(&handler.rollback_started).await;
    wait_for(&handler.rollback_completed).await;
    assert!(
        handler.confirm_returned.available_permits() == 0,
        "the handler future was destroyed before confirm returned"
    );
    assert_eq!(
        handler
            .rollback_events
            .lock()
            .expect("rollback events")
            .as_slice(),
        &[(transaction_id, CLIENT_WG_KEY.to_string())],
        "the armed guard undoes the candidate if confirm is cancelled"
    );

    connection
        .client
        .close(0u32.into(), b"confirm task cancelled");
    connection
        .server
        .close(0u32.into(), b"confirm task cancelled");
    let _ = tokio::time::timeout(Duration::from_secs(5), client_confirmation)
        .await
        .expect("client session sees connection close");
}

#[tokio::test]
async fn a_lost_commit_delivery_finishes_the_handler_without_rollback() {
    let pki = test_pki();
    let handler = Arc::new(Handler::with_blocked_confirm(&pki));
    let connection = direct_connection(&pki, Arc::clone(&handler));
    // The confirmation binds to the challenge this connection actually got.
    let pending = request_challenge(
        &connection.client,
        connection.address,
        "localhost",
        GATEWAY_WG_KEY,
    )
    .await
    .expect("mTLS challenge");
    let challenge = pending.server_challenge();
    let transaction_id = [0x33; KEY_NEGOTIATION_NONCE_LEN];
    let mut request = simple_request(transaction_id);
    request.server_challenge = challenge;
    request.server_name = "localhost".into();
    let authenticated = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .expect("signed v5 request");
    let (_, session) = negotiate(&connection.client, pending, &authenticated)
        .await
        .expect("prepared candidate");
    let confirmation =
        authenticate_confirmation(challenge, transaction_id, &pki.client_pq_private_key)
            .expect("signed confirmation");
    let gateway_key = pki.gateway_pq_certificate.ml_dsa_87_public_key.clone();
    let client_confirmation =
        tokio::spawn(async move { session.confirm(confirmation, &gateway_key).await });

    wait_for(&handler.confirm_started).await;
    assert!(handler
        .rollback_events
        .lock()
        .expect("rollback events")
        .is_empty());
    // Close both transport endpoints while confirm is held, so successful
    // signing cannot be mistaken for successful commit delivery.
    connection
        .client
        .close(0u32.into(), b"commit delivery interrupted");
    connection
        .server
        .close(0u32.into(), b"commit delivery interrupted");
    handler.confirm_gate.add_permits(1);

    let handler_result = tokio::time::timeout(Duration::from_secs(5), connection.handler_task)
        .await
        .expect("owned connection handler finishes after endpoint closure")
        .expect("connection handler task itself did not panic");
    assert!(
        handler_result.is_err(),
        "the handler cannot deliver a commit on the closed connection"
    );
    wait_for(&handler.confirm_returned).await;
    let client_result = tokio::time::timeout(Duration::from_secs(5), client_confirmation)
        .await
        .expect("client confirmation observes the closed endpoint")
        .expect("client confirmation task completes");
    assert!(
        client_result.is_err(),
        "the client did not receive a commit"
    );
    assert!(handler.confirmed.load(std::sync::atomic::Ordering::SeqCst));
    assert!(handler
        .rollback_events
        .lock()
        .expect("rollback events")
        .is_empty());
    assert_eq!(
        Arc::strong_count(&handler),
        1,
        "a completed connection must not leave a rollback task retaining its handler"
    );
}

/// Spec §4.5 and §11.3 (D-204): a peer that leaves during the preparation
/// gives its place back at once, and what the preparation did is undone.
#[tokio::test]
async fn a_peer_that_leaves_during_the_preparation_is_rolled_back_at_once() {
    let pki = test_pki();
    let handler = Arc::new(Handler::new(&pki));
    handler
        .prepare_gate
        .forget_permits(tokio::sync::Semaphore::MAX_PERMITS);
    let connection = direct_connection(&pki, Arc::clone(&handler));
    let transaction_id = [0x35; KEY_NEGOTIATION_NONCE_LEN];
    let pending = request_challenge(
        &connection.client,
        connection.address,
        "localhost",
        GATEWAY_WG_KEY,
    )
    .await
    .expect("mTLS challenge");
    let mut request = simple_request(transaction_id);
    request.server_challenge = pending.server_challenge();
    request.server_name = "localhost".into();
    let authenticated = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .expect("signed v5 request");
    let client = connection.client.clone();
    let negotiation =
        tokio::spawn(async move { negotiate(&client, pending, &authenticated).await.is_err() });

    wait_for(&handler.prepare_started).await;
    connection.client.close(0u32.into(), b"gone");
    let ended = tokio::time::timeout(Duration::from_secs(5), connection.handler_task)
        .await
        .expect("the place is given back without waiting for the preparation")
        .expect("the handler task did not panic");
    assert!(
        matches!(&ended, Err(TransportError::Protocol(cause)) if !cause.contains("gone")),
        "a fixed cause, without the peer's own text: {ended:?}"
    );
    assert_eq!(
        *handler.rollback_events.lock().expect("rollback events"),
        [(transaction_id, CLIENT_WG_KEY.to_string())]
    );
    // `prepare` never returned: the rollback names no generation.
    assert_eq!(
        *handler.rollback_generations.lock().expect("generations"),
        [None]
    );
    assert!(negotiation.await.expect("the client task"));
}

/// Spec §4.5 and §11.3 (D-204): the same during the wait for the handshake
/// that proves the candidate.
#[tokio::test]
async fn a_peer_that_leaves_before_its_handshake_is_proven_is_rolled_back_at_once() {
    let pki = test_pki();
    let handler = Arc::new(Handler::new(&pki));
    handler
        .confirm_awaits_departure
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let connection = direct_connection(&pki, Arc::clone(&handler));
    let transaction_id = [0x36; KEY_NEGOTIATION_NONCE_LEN];
    let (session, challenge) =
        prepared_session_and_challenge(&connection, &pki, transaction_id).await;
    let confirmation =
        authenticate_confirmation(challenge, transaction_id, &pki.client_pq_private_key)
            .expect("signed confirmation");
    let gateway_key = pki.gateway_pq_certificate.ml_dsa_87_public_key.clone();
    let confirming =
        tokio::spawn(async move { session.confirm(confirmation, &gateway_key).await.is_err() });

    wait_for(&handler.confirm_started).await;
    connection.client.close(0u32.into(), b"gone");
    let ended = tokio::time::timeout(Duration::from_secs(5), connection.handler_task)
        .await
        .expect("the place is given back without waiting for the proof")
        .expect("the handler task did not panic");
    assert!(ended.is_err());
    assert_eq!(
        *handler.rollback_events.lock().expect("rollback events"),
        [(transaction_id, CLIENT_WG_KEY.to_string())]
    );
    assert_eq!(
        *handler.rollback_generations.lock().expect("generations"),
        [Some(1)]
    );
    assert!(confirming.await.expect("the client task"));
}

/// The reason a closed connection carries, once the gateway is done with it.
async fn close_reason(connection: &quinn::Connection) -> Vec<u8> {
    match tokio::time::timeout(Duration::from_secs(10), connection.closed())
        .await
        .expect("the gateway closes the connection")
    {
        quinn::ConnectionError::ApplicationClosed(close) => close.reason.to_vec(),
        other => panic!("expected an application close, got {other:?}"),
    }
}

/// AUD-08 D-11: a request carrying a wrong challenge was answered, then the
/// handler returned and only dropped its handle. §5.3 closes after every
/// `rejected`, explicitly, once the answer is delivered.
#[tokio::test]
async fn a_wrong_challenge_is_refused_then_the_connection_is_closed() {
    let pki = test_pki();
    let handler = Arc::new(Handler::new(&pki));
    let connection = direct_connection(&pki, Arc::clone(&handler));
    let mut pending = request_challenge(
        &connection.client,
        connection.address,
        "localhost",
        GATEWAY_WG_KEY,
    )
    .await
    .expect("challenge");
    let mut request = simple_request([0x41; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = [0xEE; aether::key_negotiation::SERVER_CHALLENGE_LEN];
    request.server_name = "localhost".into();
    let authenticated = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .expect("signed request");
    write_frame(
        &mut pending.send,
        &ClientMessage::Request {
            request: Box::new(authenticated),
        },
    )
    .await
    .expect("request sent");

    let answer = read_frame::<ServerMessage>(&mut pending.recv).await;
    assert!(
        matches!(
            answer,
            Ok(ServerMessage::Error {
                error: PublicError::Rejected
            })
        ),
        "{answer:?}"
    );
    assert_eq!(
        close_reason(&pending.connection).await,
        b"negotiation rejected"
    );
    connection.client.close(0u32.into(), b"test complete");
    connection.server.close(0u32.into(), b"test complete");
}

/// AUD-08 D-29: a confirmation for another transaction rolled back, then
/// returned with no answer and no explicit close.
#[tokio::test]
async fn a_mismatched_confirmation_is_refused_then_the_connection_is_closed() {
    let pki = test_pki();
    let handler = Arc::new(Handler::new(&pki));
    let connection = direct_connection(&pki, Arc::clone(&handler));
    let mut pending = request_challenge(
        &connection.client,
        connection.address,
        "localhost",
        GATEWAY_WG_KEY,
    )
    .await
    .expect("challenge");
    let server_challenge = pending.server_challenge();
    let mut request = simple_request([0x42; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = server_challenge;
    request.server_name = "localhost".into();
    let authenticated = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .expect("signed request");
    write_frame(
        &mut pending.send,
        &ClientMessage::Request {
            request: Box::new(authenticated),
        },
    )
    .await
    .expect("request sent");
    let response = read_frame::<ServerMessage>(&mut pending.recv).await;
    assert!(
        matches!(response, Ok(ServerMessage::Response { .. })),
        "{response:?}"
    );

    let other_transaction = [0x43; KEY_NEGOTIATION_NONCE_LEN];
    let confirmation = authenticate_confirmation(
        server_challenge,
        other_transaction,
        &pki.client_pq_private_key,
    )
    .expect("signed confirmation");
    write_frame(
        &mut pending.send,
        &ClientMessage::Confirmation { confirmation },
    )
    .await
    .expect("confirmation sent");

    let answer = read_frame::<ServerMessage>(&mut pending.recv).await;
    assert!(
        matches!(
            answer,
            Ok(ServerMessage::Error {
                error: PublicError::Rejected
            })
        ),
        "{answer:?}"
    );
    assert_eq!(
        close_reason(&pending.connection).await,
        b"confirmation rejected"
    );
    wait_for(&handler.rollback_completed).await;
    connection.client.close(0u32.into(), b"test complete");
    connection.server.close(0u32.into(), b"test complete");
}

// §5.3 and §13 step 4: once mTLS has named the peer, every refusal is the one
// `rejected` answer, delivered before the same explicit close (D-64). One
// test per refusal path of the server.

const REFUSED: &[u8] = b"negotiation rejected";

async fn refusal_bench() -> (Arc<Handler>, DirectConnection, PendingChallenge, TestPki) {
    let pki = test_pki();
    let handler = Arc::new(Handler::new(&pki));
    let connection = direct_connection(&pki, Arc::clone(&handler));
    let pending = request_challenge(
        &connection.client,
        connection.address,
        "localhost",
        GATEWAY_WG_KEY,
    )
    .await
    .expect("challenge");
    (handler, connection, pending, pki)
}

/// A signed request carrying this connection's challenge.
fn signed_request(pki: &TestPki, pending: &PendingChallenge) -> AuthenticatedKeyNegotiationRequest {
    let mut request = simple_request([0x44; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = pending.server_challenge();
    request.server_name = "localhost".into();
    authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .expect("signed request")
}

async fn send(pending: &mut PendingChallenge, message: &ClientMessage) {
    write_frame(&mut pending.send, message)
        .await
        .expect("frame sent");
}

/// Sends the request as it is, past the checks `negotiate` makes locally.
async fn send_request(pending: &mut PendingChallenge, request: AuthenticatedKeyNegotiationRequest) {
    send(
        pending,
        &ClientMessage::Request {
            request: Box::new(request),
        },
    )
    .await;
}

async fn assert_answer_then_close(
    pending: &mut PendingChallenge,
    expected: &PublicError,
    reason: &[u8],
) {
    let answer = read_frame::<ServerMessage>(&mut pending.recv).await;
    match answer {
        Ok(ServerMessage::Error { error }) => {
            assert_eq!(error.to_string(), expected.to_string());
        }
        other => panic!("expected {expected:?}, got {other:?}"),
    }
    let closed = close_reason(&pending.connection).await;
    assert_eq!(
        String::from_utf8_lossy(&closed),
        String::from_utf8_lossy(reason)
    );
}

#[tokio::test]
async fn a_second_challenge_request_is_refused_as_rejected() {
    let (_handler, _connection, mut pending, _pki) = refusal_bench().await;
    send(
        &mut pending,
        &ClientMessage::ChallengeRequest {
            protocol_version: KEY_NEGOTIATION_VERSION,
        },
    )
    .await;
    assert_answer_then_close(&mut pending, &PublicError::Rejected, REFUSED).await;
}

#[tokio::test]
async fn an_unsupported_version_in_the_challenge_request_is_refused_as_rejected() {
    let pki = test_pki();
    let handler = Arc::new(Handler::new(&pki));
    let connection = direct_connection(&pki, handler);
    let quic = connection
        .client
        .connect(connection.address, "localhost")
        .expect("connect configuration")
        .await
        .expect("mTLS connection");
    let (mut send, mut recv) = quic.open_bi().await.expect("stream");
    write_frame(
        &mut send,
        &ClientMessage::ChallengeRequest {
            protocol_version: KEY_NEGOTIATION_VERSION - 1,
        },
    )
    .await
    .expect("frame sent");
    let answer = read_frame::<ServerMessage>(&mut recv).await;
    assert!(
        matches!(
            answer,
            Ok(ServerMessage::Error {
                error: PublicError::Rejected
            })
        ),
        "{answer:?}"
    );
    assert_eq!(close_reason(&quic).await, REFUSED);
}

#[tokio::test]
async fn a_confirmation_before_the_request_is_refused_as_rejected() {
    let (_handler, _connection, mut pending, pki) = refusal_bench().await;
    let confirmation = authenticate_confirmation(
        pending.server_challenge(),
        [0x44; KEY_NEGOTIATION_NONCE_LEN],
        &pki.client_pq_private_key,
    )
    .expect("signed confirmation");
    send(&mut pending, &ClientMessage::Confirmation { confirmation }).await;
    assert_answer_then_close(&mut pending, &PublicError::Rejected, REFUSED).await;
}

#[tokio::test]
async fn an_unsupported_version_in_the_request_is_refused_as_rejected() {
    let (_handler, _connection, mut pending, pki) = refusal_bench().await;
    let mut request = signed_request(&pki, &pending);
    request.request.protocol_version = KEY_NEGOTIATION_VERSION - 1;
    send_request(&mut pending, request).await;
    assert_answer_then_close(&mut pending, &PublicError::Rejected, REFUSED).await;
}

#[tokio::test]
async fn a_malformed_request_after_the_challenge_is_refused_as_rejected() {
    let (_handler, _connection, mut pending, pki) = refusal_bench().await;
    let mut request = signed_request(&pki, &pending);
    request.request.static_psk_commitment = None;
    send_request(&mut pending, request).await;
    assert_answer_then_close(&mut pending, &PublicError::Rejected, REFUSED).await;
}

#[tokio::test]
async fn another_peers_wireguard_key_is_refused_like_any_other_request() {
    let (_handler, _connection, mut pending, pki) = refusal_bench().await;
    let mut request = signed_request(&pki, &pending);
    request.request.client_wg_public_key = GATEWAY_WG_KEY.into();
    send_request(&mut pending, request).await;
    assert_answer_then_close(&mut pending, &PublicError::Rejected, REFUSED).await;
}

/// The handler answers `protocol` for a gateway clock before the epoch, a
/// DRBG or signature failure and non-canonical ML-KEM material.
#[tokio::test]
async fn a_protocol_error_from_preparation_is_answered_as_rejected() {
    let (handler, _connection, mut pending, pki) = refusal_bench().await;
    *handler.prepare_failure.lock().unwrap() = Some(PublicError::Protocol);
    let request = signed_request(&pki, &pending);
    send_request(&mut pending, request).await;
    assert_answer_then_close(&mut pending, &PublicError::Rejected, REFUSED).await;
}

/// The mapping covers `protocol` only: an installation failure stays visible.
#[tokio::test]
async fn an_internal_error_from_preparation_stays_internal() {
    let (handler, _connection, mut pending, pki) = refusal_bench().await;
    *handler.prepare_failure.lock().unwrap() = Some(PublicError::Internal);
    let request = signed_request(&pki, &pending);
    send_request(&mut pending, request).await;
    assert_answer_then_close(&mut pending, &PublicError::Internal, REFUSED).await;
}

#[tokio::test]
async fn a_protocol_error_from_the_commit_is_answered_as_rejected() {
    let (handler, _connection, mut pending, pki) = refusal_bench().await;
    *handler.confirm_failure.lock().unwrap() = Some(PublicError::Protocol);
    let challenge = pending.server_challenge();
    let request = signed_request(&pki, &pending);
    send_request(&mut pending, request).await;
    let response = read_frame::<ServerMessage>(&mut pending.recv).await;
    assert!(
        matches!(response, Ok(ServerMessage::Response { .. })),
        "{response:?}"
    );
    let confirmation = authenticate_confirmation(
        challenge,
        [0x44; KEY_NEGOTIATION_NONCE_LEN],
        &pki.client_pq_private_key,
    )
    .expect("signed confirmation");
    send(&mut pending, &ClientMessage::Confirmation { confirmation }).await;
    assert_answer_then_close(
        &mut pending,
        &PublicError::Rejected,
        b"confirmation rejected",
    )
    .await;
    wait_for(&handler.rollback_completed).await;
}

/// A gateway that cannot draw a challenge fails before any pose: it answers
/// `rejected` like any other such failure (spec §5.3).
#[tokio::test]
async fn a_failed_challenge_draw_is_answered_as_rejected() {
    let pki = test_pki();
    let handler = Arc::new(Handler::new(&pki));
    let connection = direct_connection(&pki, handler);
    NO_CHALLENGE_DRAW.with(|draw| draw.set(true));

    let outcome = request_challenge(
        &connection.client,
        connection.address,
        "localhost",
        GATEWAY_WG_KEY,
    )
    .await
    .err();

    NO_CHALLENGE_DRAW.with(|draw| draw.set(false));
    assert!(
        matches!(
            outcome,
            Some(TransportError::Rejected(PublicError::Rejected))
        ),
        "{outcome:?}"
    );
    assert!(connection
        .handler_task
        .await
        .expect("handler task")
        .is_err());
}

#[tokio::test]
async fn an_internal_failure_at_the_commit_stays_internal() {
    let (handler, _connection, mut pending, pki) = refusal_bench().await;
    *handler.confirm_failure.lock().unwrap() = Some(PublicError::Internal);
    let challenge = pending.server_challenge();
    let request = signed_request(&pki, &pending);
    send_request(&mut pending, request).await;
    let response = read_frame::<ServerMessage>(&mut pending.recv).await;
    assert!(
        matches!(response, Ok(ServerMessage::Response { .. })),
        "{response:?}"
    );
    let confirmation = authenticate_confirmation(
        challenge,
        [0x44; KEY_NEGOTIATION_NONCE_LEN],
        &pki.client_pq_private_key,
    )
    .expect("signed confirmation");
    send(&mut pending, &ClientMessage::Confirmation { confirmation }).await;
    assert_answer_then_close(
        &mut pending,
        &PublicError::Internal,
        b"confirmation rejected",
    )
    .await;
    wait_for(&handler.rollback_completed).await;
}
