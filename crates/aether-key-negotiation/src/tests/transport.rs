use std::{
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use aether::key_negotiation::{
    authenticate_confirmation, authenticate_request, KEY_NEGOTIATION_NONCE_LEN,
    KEY_NEGOTIATION_VERSION, SERVER_CHALLENGE_LEN,
};

use super::fixtures::{
    bench, independent_client_identity, simple_request, test_now, test_pki, Handler, CLIENT_WG_KEY,
    GATEWAY_WG_KEY,
};
use crate::framing::{read_frame, write_frame, ClientMessage, ServerMessage};
use crate::{
    certificate_fingerprint_der, client_endpoint, negotiate, request_challenge, serve,
    server_endpoint, NegotiationHandler, PendingChallenge, PublicError, TlsIdentity,
    TransportError,
};

/// The mTLS boundary must accept a renewed client whose chain ends at the
/// domain CA, even though the server certificate and first-generation
/// clients still use the original CA.
///
/// Exercising a real Quinn handshake matters here: checking that two DER
/// blobs entered a `RootCertStore` would not prove rustls can build the
/// second chain presented by Orion.
#[tokio::test]
async fn every_configured_client_ca_can_authenticate_a_connection() {
    let pki = test_pki();
    let (domain_ca, renewed_client) = independent_client_identity("renewed-orion");
    let client_cas = vec![pki.ca_der.clone(), domain_ca];
    let server = server_endpoint("127.0.0.1:0".parse().unwrap(), &pki.server, &client_cas).unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut handler = Handler::new(&pki);
    handler.expected_fingerprint =
        certificate_fingerprint_der(&renewed_client.certificate_chain[0]);
    let handler = Arc::new(handler);
    let task = tokio::spawn(serve(
        server,
        Arc::clone(&handler) as Arc<dyn NegotiationHandler>,
    ));
    let client = client_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &renewed_client,
        pki.ca_der.clone(),
    )
    .unwrap();

    let pending = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .expect("the domain CA is one of the configured client roots");
    drop(pending);

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// An unrelated client authority remains outside the trust boundary.
/// Adding the domain CA must be an explicit set extension, not a fallback
/// that accepts any readable chain.
#[tokio::test]
async fn an_unconfigured_client_ca_is_refused_by_mtls() {
    let pki = test_pki();
    let (_untrusted_ca, untrusted_client) = independent_client_identity("untrusted-orion");
    let server = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &pki.server,
        std::slice::from_ref(&pki.ca_der),
    )
    .unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut handler = Handler::new(&pki);
    handler.expected_fingerprint =
        certificate_fingerprint_der(&untrusted_client.certificate_chain[0]);
    let handler = Arc::new(handler);
    let task = tokio::spawn(serve(
        server,
        Arc::clone(&handler) as Arc<dyn NegotiationHandler>,
    ));
    let client = client_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &untrusted_client,
        pki.ca_der.clone(),
    )
    .unwrap();

    assert!(
        request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
            .await
            .is_err(),
        "a CA absent from the configured set must fail at the mTLS boundary"
    );

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// An empty trust set is a configuration error, not a server that starts
/// successfully while refusing every legitimate client.
#[test]
fn an_empty_client_ca_set_is_refused() {
    let pki = test_pki();
    assert!(matches!(
        server_endpoint("127.0.0.1:0".parse().unwrap(), &pki.server, &[]),
        Err(TransportError::InvalidCertificate)
    ));
}
/// The nominal v5 sequence is challenge, request, response, confirmation,
/// commit, then **closure**. The connection does not outlive the
/// transaction, and closing it does not remove any PSK.
#[tokio::test]
async fn a_negotiation_ends_with_a_commit_and_a_closed_connection() {
    let pki = test_pki();
    let (handler, task, client, server_addr) = bench(&pki);

    let pending = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    let challenge = pending.server_challenge();
    assert_ne!(
        challenge, [0u8; SERVER_CHALLENGE_LEN],
        "un challenge nul ne prouverait rien"
    );

    let mut request = simple_request([1; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = challenge;
    request.server_name = "localhost".into();
    let authenticated_request = authenticate_request(
        request.clone(),
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .unwrap();
    let (response, session) = negotiate(&client, pending, &authenticated_request)
        .await
        .unwrap();
    response
        .response
        .validate_for(&request, GATEWAY_WG_KEY)
        .unwrap();

    let confirmation = authenticate_confirmation(
        challenge,
        request.transaction_id,
        &pki.client_pq_private_key,
    )
    .unwrap();
    let commit = session
        .confirm(
            confirmation,
            &pki.gateway_pq_certificate.ml_dsa_87_public_key,
        )
        .await
        .unwrap();
    assert_eq!(commit.server_challenge, challenge);

    tokio::time::timeout(Duration::from_secs(1), async {
        while !handler.confirmed.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let sources = handler.sources.lock().unwrap().clone();
    assert!(
        !sources.is_empty() && sources.iter().all(|source| source.is_loopback()),
        "the handler must receive the canonical source of the connection: {sources:?}"
    );

    // The key v5 property: the connection is over, and that says nothing
    // about the tunnel. In v4 the same closure released the slot; here it
    // must not trigger rollback, and this port can no longer remove a PSK.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !handler.rolled_back.load(Ordering::SeqCst),
        "closing the connection after commit must not undo anything"
    );

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// A terminal refusal must arrive as the public protocol error, not as a
/// transport reset. Dropping the send stream immediately after writing
/// this frame made Quinn discard it and Orion reported `connection lost`.
#[tokio::test]
async fn a_prepare_refusal_is_delivered_before_the_connection_closes() {
    let pki = test_pki();
    let (handler, task, client, server_addr) = bench(&pki);
    handler.reject_prepare.store(true, Ordering::SeqCst);

    let pending = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    let mut request = simple_request([9; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = pending.server_challenge();
    request.server_name = "localhost".into();
    let authenticated_request = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .unwrap();

    match negotiate(&client, pending, &authenticated_request).await {
        Err(TransportError::Rejected(PublicError::Rejected)) => {}
        Err(error) => {
            panic!("the framed refusal must survive graceful connection teardown: {error}")
        }
        Ok(_) => panic!("a handler refusal must not produce a negotiated session"),
    }

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// The client's own guard: it never sends a request signed for the challenge
/// of another connection. The gateway's refusal of such a replay is proven by
/// `the_gateway_refuses_a_request_replayed_on_another_connection`.
#[tokio::test]
async fn the_client_does_not_send_a_request_carrying_another_connections_challenge() {
    let pki = test_pki();
    let (handler, task, client, server_addr) = bench(&pki);

    let pending = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    let stolen = pending.server_challenge();
    drop(pending);

    // Nouvelle connexion, donc nouveau challenge — mais on présente
    // l'ancien, entièrement signé.
    let second = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    let mut request = simple_request([7; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = stolen;
    request.server_name = "localhost".into();
    let replayed = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .unwrap();
    let outcome = negotiate(&client, second, &replayed).await.err();
    assert!(
        matches!(outcome, Some(TransportError::Protocol(_))),
        "une requête portant le challenge d'une autre connexion doit être refusée : {outcome:?}"
    );
    assert!(!handler.confirmed.load(Ordering::SeqCst));

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// The challenge is single use and bound to its connection (spec §6.1): a
/// request the gateway accepted once is refused by the **gateway** when it is
/// presented again on a second connection (D-61). The frame is written
/// directly, past the client's own check.
#[tokio::test]
async fn the_gateway_refuses_a_request_replayed_on_another_connection() {
    let pki = test_pki();
    let (handler, task, client, server_addr) = bench(&pki);

    let first = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    let mut request = simple_request([8; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = first.server_challenge();
    request.server_name = "localhost".into();
    let captured = authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .unwrap();
    let (_, session) = negotiate(&client, first, &captured)
        .await
        .expect("the original request is accepted");
    drop(session);

    let mut second = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    write_frame(
        &mut second.send,
        &ClientMessage::Request {
            request: Box::new(captured),
        },
    )
    .await
    .unwrap();
    let answer = read_frame::<ServerMessage>(&mut second.recv).await;
    assert!(
        matches!(
            answer,
            Ok(ServerMessage::Error {
                error: PublicError::Rejected
            })
        ),
        "the gateway must refuse the replayed request: {answer:?}"
    );
    assert_eq!(
        handler.prepare_calls.load(Ordering::SeqCst),
        1,
        "only the original request may reach the handler"
    );

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// Le client refuse une gateway qui annonce une autre identité, avant
/// d'avoir produit la moindre signature.
#[tokio::test]
async fn a_gateway_announcing_another_identity_is_refused_before_signing() {
    let pki = test_pki();
    let (_handler, task, client, server_addr) = bench(&pki);

    let outcome = request_challenge(&client, server_addr, "localhost", CLIENT_WG_KEY)
        .await
        .err();
    assert!(
        matches!(outcome, Some(TransportError::Protocol(_))),
        "l'identité annoncée doit être comparée au profil : {outcome:?}"
    );

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// `release` has left this port: the legacy tag no longer decodes.
///
/// Merely not sending it is insufficient. An outdated Orion and a migrated
/// gateway must fail explicitly rather than silently. Rejection happens in
/// the parser, before any handler, without revealing slot state.
#[tokio::test]
async fn the_legacy_quic_release_message_is_refused_as_a_protocol_error() {
    let pki = test_pki();
    let (handler, task, client, server_addr) = bench(&pki);

    let pending = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    let PendingChallenge {
        connection,
        mut send,
        mut recv,
        challenge,
    } = pending;

    // The message exactly as v5 carried it before August 8, 2026.
    let legacy = serde_json::json!({
        "type": "release",
        "release": {
            "release": {
                "protocol_version": KEY_NEGOTIATION_VERSION,
                "server_challenge": challenge.server_challenge,
                "installed_transaction_id": vec![4u8; KEY_NEGOTIATION_NONCE_LEN],
                "client_wg_public_key": CLIENT_WG_KEY,
                "gateway_wg_public_key": GATEWAY_WG_KEY,
                "timestamp_unix": test_now(),
            },
            "certificate": pki.client_pq_certificate,
            "ml_dsa_87_signature": "",
        },
    });
    write_frame(&mut send, &legacy).await.unwrap();
    let _ = send.finish();

    // The gateway closes without acknowledging anything: `released` no
    // longer exists.
    let answer = tokio::time::timeout(
        Duration::from_secs(2),
        read_frame::<ServerMessage>(&mut recv),
    )
    .await
    .unwrap();
    assert!(
        answer.is_err(),
        "a removed tag must not produce an application response: {answer:?}"
    );
    assert!(!handler.rolled_back.load(Ordering::SeqCst));

    connection.close(0u32.into(), b"test complete");
    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// AUD-08 D-32: the client closed the connection as soon as a commit frame
/// arrived and verified its signature only afterwards. §7.4, §12.1 and §13
/// verify first; a commit that does not verify is now refused by the
/// session itself, before the hang-up.
#[tokio::test]
async fn a_commit_that_does_not_verify_is_refused_before_the_hang_up() {
    let pki = test_pki();
    let (_handler, task, client, server_addr) = bench(&pki);
    let pending = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    let challenge = pending.server_challenge();
    let mut request = simple_request([2; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = challenge;
    request.server_name = "localhost".into();
    let authenticated_request = authenticate_request(
        request.clone(),
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .unwrap();
    let (_response, session) = negotiate(&client, pending, &authenticated_request)
        .await
        .unwrap();
    let confirmation = authenticate_confirmation(
        challenge,
        request.transaction_id,
        &pki.client_pq_private_key,
    )
    .unwrap();

    // Any key but the gateway's: the signature cannot verify against it.
    let refused = session
        .confirm(
            confirmation,
            &pki.client_pq_certificate.ml_dsa_87_public_key,
        )
        .await;
    assert!(
        matches!(&refused, Err(TransportError::Protocol(message)) if message.contains("does not verify")),
        "{refused:?}"
    );
    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// A self-signed server leaf, as the gateway serves one: it is its own root.
fn self_signed_gateway_leaf() -> TlsIdentity {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    TlsIdentity {
        certificate_chain: vec![certificate.der().to_vec()],
        private_key: key.serialize_der(),
    }
}

/// Whether a client trusting `roots` authenticates a gateway serving `served`.
async fn connects_with_roots(served: &TlsIdentity, roots: Vec<Vec<u8>>) -> bool {
    let pki = test_pki();
    let server = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        served,
        std::slice::from_ref(&pki.ca_der),
    )
    .unwrap();
    let server_addr = server.local_addr().unwrap();
    let handler = Arc::new(Handler::new(&pki));
    let task = tokio::spawn(serve(
        server,
        Arc::clone(&handler) as Arc<dyn NegotiationHandler>,
    ));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = crate::client_endpoint_on_socket(socket, &pki.client, roots).unwrap();
    let outcome = request_challenge(&client, server_addr, "localhost", GATEWAY_WG_KEY).await;
    client.close(0u32.into(), b"test complete");
    task.abort();
    outcome.is_ok()
}

/// The next gateway leaf is trusted next to the active one, and a leaf outside
/// the list is not: the root list is the whole of the trust.
#[tokio::test]
async fn every_listed_gateway_root_can_authenticate_the_server_and_no_other() {
    let active = self_signed_gateway_leaf();
    let next = self_signed_gateway_leaf();
    let roots = vec![
        active.certificate_chain[0].clone(),
        next.certificate_chain[0].clone(),
    ];
    assert!(connects_with_roots(&active, roots.clone()).await);
    assert!(connects_with_roots(&next, roots.clone()).await);
    assert!(
        !connects_with_roots(&next, vec![active.certificate_chain[0].clone()]).await,
        "a leaf outside the roots is refused"
    );
}

/// A client with no root cannot authenticate anything: refused at build time.
#[tokio::test]
async fn a_client_endpoint_without_any_gateway_root_is_refused() {
    let pki = test_pki();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let outcome = crate::client_endpoint_on_socket(socket, &pki.client, Vec::new());
    assert!(matches!(outcome, Err(TransportError::InvalidCertificate)));
}

/// The leaf a pending challenge reports is the one its own connection was
/// authenticated with, not another candidate's: two gateways serving two leaves
/// are reached from one endpoint, and each challenge names its own.
#[tokio::test]
async fn a_pending_challenge_reports_the_tls_leaf_of_its_own_connection() {
    let pki = test_pki();
    let first = self_signed_gateway_leaf();
    let second = self_signed_gateway_leaf();
    let mut tasks = Vec::new();
    let mut addresses = Vec::new();
    for served in [&first, &second] {
        let server = server_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            served,
            std::slice::from_ref(&pki.ca_der),
        )
        .unwrap();
        addresses.push(server.local_addr().unwrap());
        let handler = Arc::new(Handler::new(&pki));
        tasks.push(tokio::spawn(serve(
            server,
            handler as Arc<dyn NegotiationHandler>,
        )));
    }
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = crate::client_endpoint_on_socket(
        socket,
        &pki.client,
        vec![
            first.certificate_chain[0].clone(),
            second.certificate_chain[0].clone(),
        ],
    )
    .unwrap();

    let on_first = request_challenge(&client, addresses[0], "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    let on_second = request_challenge(&client, addresses[1], "localhost", GATEWAY_WG_KEY)
        .await
        .unwrap();
    assert_eq!(
        on_first.gateway_tls_leaf().unwrap(),
        first.certificate_chain[0]
    );
    assert_eq!(
        on_second.gateway_tls_leaf().unwrap(),
        second.certificate_chain[0]
    );
    assert_ne!(
        on_first.gateway_tls_leaf().unwrap(),
        on_second.gateway_tls_leaf().unwrap()
    );

    client.close(0u32.into(), b"test complete");
    for task in tasks {
        task.abort();
    }
}

/// A source holding its share of connections is refused another one, without
/// costing anything to a neighbour, and gets its place back once one ends.
#[tokio::test]
async fn a_source_holding_its_share_of_connections_is_refused_until_one_ends() {
    let pki = test_pki();
    let server = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &pki.server,
        std::slice::from_ref(&pki.ca_der),
    )
    .unwrap();
    let server_addr = server.local_addr().unwrap();
    let handler = Arc::new(Handler::new(&pki));
    let task = tokio::spawn(crate::server::serve_with_source_limit(
        server,
        handler as Arc<dyn NegotiationHandler>,
        2,
    ));
    let client_on = |address: &str| {
        client_endpoint(address.parse().unwrap(), &pki.client, pki.ca_der.clone()).unwrap()
    };
    let client = client_on("127.0.0.1:0");
    let neighbour = client_on("127.0.0.2:0");
    let connect = |from: &quinn::Endpoint| {
        let from = from.clone();
        async move { request_challenge(&from, server_addr, "localhost", GATEWAY_WG_KEY).await }
    };

    let first = connect(&client).await.expect("first connection");
    let second = connect(&client).await.expect("second connection");
    assert!(
        connect(&client).await.is_err(),
        "a third connection held at once exceeds the share"
    );
    let elsewhere = connect(&neighbour)
        .await
        .expect("another address keeps its own share");

    drop(first);
    let mut readmitted = false;
    // The gateway learns of the closure asynchronously. Few enough tries to
    // stay inside the per-identity budget, which this test must not measure.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if connect(&client).await.is_ok() {
            readmitted = true;
            break;
        }
    }
    assert!(readmitted, "ending a connection gives its place back");

    drop((second, elsewhere));
    client.close(0u32.into(), b"test complete");
    neighbour.close(0u32.into(), b"test complete");
    task.abort();
}
