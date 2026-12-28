//! Rules of one negotiation connection, each driven over real QUIC: what TLS
//! refuses, how long a challenge lives, how many connections are served, and
//! which commit the client takes.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use aether::key_negotiation::{
    authenticate_commit, authenticate_confirmation, authenticate_request,
    AuthenticatedKeyNegotiationCommit, AuthenticatedKeyNegotiationConfirmation,
    AuthenticatedKeyNegotiationRequest, KeyNegotiationChallenge, KEY_NEGOTIATION_NONCE_LEN,
    KEY_NEGOTIATION_VERSION, SERVER_CHALLENGE_LEN,
};
use async_trait::async_trait;
use quinn::{ConnectionError, Endpoint};
use rustls::pki_types::CertificateDer;

use super::fixtures::{
    bench, simple_request, test_pki, Handler, TestPki, CLIENT_WG_KEY, GATEWAY_WG_KEY,
};
use crate::{
    client_endpoint,
    framing::{read_frame, write_frame, ClientMessage, ServerMessage},
    negotiate, request_challenge, serve, server_endpoint, GatewayIdentity, NegotiationHandler,
    PendingChallenge, PreparedNegotiation, PublicError, TransportError, KEY_NEGOTIATION_ALPN,
    MAX_ACTIVE_NEGOTIATIONS, MAX_HANDSHAKES_PER_SOURCE, MAX_NEGOTIATIONS_PER_IDENTITY,
};

const PATIENCE: Duration = Duration::from_secs(5);
/// QUIC carries a TLS alert as `0x100` plus its number; 120 is
/// `no_application_protocol`.
const NO_APPLICATION_PROTOCOL: u64 = 0x178;

/// A client with the identity Orion holds, and whatever TLS settings the test
/// chooses instead of the shipped ones.
fn client_with(pki: &TestPki, adjust: impl FnOnce(&mut rustls::ClientConfig)) -> Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(pki.ca_der.clone()))
        .expect("a readable CA");
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(roots)
    .with_client_auth_cert(
        pki.client.certificates(),
        pki.client.private_key().expect("a readable key"),
    )
    .expect("a client identity");
    tls.alpn_protocols = vec![KEY_NEGOTIATION_ALPN.to_vec()];
    adjust(&mut tls);
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("a QUIC client config");
    let mut endpoint =
        Endpoint::client("127.0.0.1:0".parse().expect("an address")).expect("a client endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    endpoint
}

async fn connect(client: &Endpoint, server: SocketAddr) -> Result<quinn::Connection, String> {
    let connecting = client.connect(server, "localhost").expect("a valid target");
    tokio::time::timeout(PATIENCE, connecting)
        .await
        .expect("an answer")
        .map_err(|error| format!("{error:?}"))
}

fn signed_request(
    pki: &TestPki,
    challenge: [u8; SERVER_CHALLENGE_LEN],
) -> AuthenticatedKeyNegotiationRequest {
    let mut request = simple_request([0x51; KEY_NEGOTIATION_NONCE_LEN]);
    request.server_challenge = challenge;
    request.server_name = "localhost".into();
    authenticate_request(
        request,
        pki.client_pq_certificate.clone(),
        &pki.client_pq_private_key,
    )
    .expect("a signed request")
}

/// Every session ticket the gateway hands to a client that asks for them.
#[derive(Debug, Default)]
struct Tickets(Mutex<Vec<rustls::client::Tls13ClientSessionValue>>);

impl rustls::client::ClientSessionStore for Tickets {
    fn set_kx_hint(&self, _: rustls::pki_types::ServerName<'static>, _: rustls::NamedGroup) {}
    fn kx_hint(&self, _: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
        None
    }
    fn set_tls12_session(
        &self,
        _: rustls::pki_types::ServerName<'static>,
        _: rustls::client::Tls12ClientSessionValue,
    ) {
    }
    fn tls12_session(
        &self,
        _: &rustls::pki_types::ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &rustls::pki_types::ServerName<'static>) {}
    fn insert_tls13_ticket(
        &self,
        _: rustls::pki_types::ServerName<'static>,
        ticket: rustls::client::Tls13ClientSessionValue,
    ) {
        self.0.lock().expect("the tickets").push(ticket);
    }
    fn take_tls13_ticket(
        &self,
        _: &rustls::pki_types::ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.0.lock().expect("the tickets").pop()
    }
}

/// Spec §4.1: neither resumption nor 0-RTT. The client here wants both, which
/// the shipped one never does: only the gateway's refusal is left to observe.
#[tokio::test]
async fn a_client_that_wants_to_resume_gets_no_ticket_and_no_early_data() {
    let pki = test_pki();
    let (_handler, task, shipped, server) = bench(&pki);
    let tickets = Arc::new(Tickets::default());
    let store = Arc::clone(&tickets);
    let eager = client_with(&pki, |tls| {
        tls.resumption = rustls::client::Resumption::store(store);
        tls.enable_early_data = true;
    });

    for attempt in 1..=2 {
        // A whole round trip after the handshake: a ticket would have come.
        let pending = request_challenge(&eager, server, "localhost", GATEWAY_WG_KEY)
            .await
            .expect("a challenge");
        assert_eq!(
            tickets.0.lock().expect("the tickets").len(),
            0,
            "connection {attempt} was handed a ticket"
        );
        drop(pending);
        let again = eager.connect(server, "localhost").expect("a valid target");
        assert!(
            again.into_0rtt().is_err(),
            "early data is possible after connection {attempt}"
        );
    }

    for client in [eager, shipped] {
        client.close(0u32.into(), b"test complete");
    }
    task.abort();
}

/// Spec §4.1: the ALPN is checked inside the TLS handshake, before the service
/// sees anything.
#[tokio::test]
async fn only_the_v5_protocol_name_completes_the_handshake() {
    let pki = test_pki();
    let (handler, task, shipped, server) = bench(&pki);

    for offered in [
        vec![],
        vec![b"h3".to_vec()],
        vec![b"helios-key-negotiation/4".to_vec()],
    ] {
        let client = client_with(&pki, |tls| tls.alpn_protocols = offered.clone());
        let connecting = client.connect(server, "localhost").expect("a valid target");
        let refused = tokio::time::timeout(PATIENCE, connecting)
            .await
            .expect("an answer");
        assert!(
            matches!(
                &refused,
                Err(ConnectionError::ConnectionClosed(close))
                    if u64::from(close.error_code) == NO_APPLICATION_PROTOCOL
            ),
            "offering {offered:?}: {refused:?}"
        );
        client.close(0u32.into(), b"test complete");
    }
    assert!(
        handler.sources.lock().expect("the sources").is_empty(),
        "a refused connection reached the service"
    );

    let named = client_with(&pki, |_| {});
    connect(&named, server).await.expect("the v5 name");
    for client in [named, shipped] {
        client.close(0u32.into(), b"test complete");
    }
    task.abort();
}

/// Shortens the challenge validity for the test's own thread, where
/// `#[tokio::test]` also runs the gateway.
struct ShortValidity;

impl ShortValidity {
    const VALIDITY: Duration = Duration::from_secs(1);
    const LATER: Duration = Duration::from_millis(1_200);

    fn set() -> Self {
        crate::server::SHORT_CHALLENGE_VALIDITY.with(|cell| cell.set(Some(Self::VALIDITY)));
        Self
    }
}

impl Drop for ShortValidity {
    fn drop(&mut self) {
        crate::server::SHORT_CHALLENGE_VALIDITY.with(|cell| cell.set(None));
    }
}

/// Spec §6: a challenge has an age limit, counted from the acceptance of the
/// stream and not of the connection.
#[tokio::test]
async fn a_challenge_used_too_late_is_refused() {
    let pki = test_pki();
    let (handler, task, client, server) = bench(&pki);
    let _short = ShortValidity::set();

    // Idle before its stream: this time does not count.
    let connection = connect(&client, server).await.expect("a connection");
    tokio::time::sleep(ShortValidity::LATER).await;
    let (mut send, mut recv) = connection.open_bi().await.expect("a stream");
    write_frame(
        &mut send,
        &ClientMessage::ChallengeRequest {
            protocol_version: KEY_NEGOTIATION_VERSION,
        },
    )
    .await
    .expect("sent");
    let Ok(ServerMessage::Challenge { challenge }) = read_frame(&mut recv).await else {
        panic!("no challenge");
    };
    let in_time = PendingChallenge {
        connection,
        send,
        recv,
        challenge,
    };
    let request = signed_request(&pki, in_time.server_challenge());
    negotiate(&client, in_time, &request)
        .await
        .expect("a fresh challenge is taken");
    let prepared = || {
        handler
            .prepare_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    assert_eq!(prepared(), 1);

    let late = request_challenge(&client, server, "localhost", GATEWAY_WG_KEY)
        .await
        .expect("a challenge");
    let request = signed_request(&pki, late.server_challenge());
    tokio::time::sleep(ShortValidity::LATER).await;
    let refused = negotiate(&client, late, &request).await;
    assert!(
        matches!(
            &refused,
            Err(TransportError::Rejected(PublicError::Rejected))
        ),
        "{:?}",
        refused.err()
    );
    assert_eq!(prepared(), 1, "a late challenge reached the preparation");

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// Spec §4.5: the budget follows the certificate, not the address.
#[tokio::test]
async fn an_identity_roaming_across_addresses_keeps_one_budget() {
    let pki = test_pki();
    let (_handler, task, shipped, server) = bench(&pki);
    let from = |host: u32| {
        client_endpoint(
            format!("127.0.0.{host}:0").parse().expect("an address"),
            &pki.client,
            pki.ca_der.clone(),
        )
        .expect("a client endpoint")
    };

    let mut clients = Vec::new();
    for host in 1..=MAX_NEGOTIATIONS_PER_IDENTITY {
        let client = from(host);
        request_challenge(&client, server, "localhost", GATEWAY_WG_KEY)
            .await
            .unwrap_or_else(|error| panic!("negotiation {host}: {error}"));
        clients.push(client);
    }

    let ninth = from(MAX_NEGOTIATIONS_PER_IDENTITY + 1);
    let connection = connect(&ninth, server)
        .await
        .expect("mTLS comes before the budget");
    let closed = tokio::time::timeout(PATIENCE, connection.closed())
        .await
        .expect("a closure");
    assert!(
        matches!(&closed, ConnectionError::ApplicationClosed(close) if &close.reason[..] == b"rate"),
        "{closed:?}"
    );

    clients.extend([ninth, shipped]);
    for client in clients {
        client.close(0u32.into(), b"test complete");
    }
    task.abort();
}

/// Spec §4.5: the budget is the peer's. During a renewal both its certificates
/// are admitted, and the second one does not double it.
#[tokio::test]
async fn the_two_certificates_of_a_renewal_share_one_budget() {
    let pki = test_pki();
    let (_handler, task, shipped, server) = bench(&pki);
    let from = |host: u32, identity| {
        client_endpoint(
            format!("127.0.0.{host}:0").parse().expect("an address"),
            identity,
            pki.ca_der.clone(),
        )
        .expect("a client endpoint")
    };

    let mut clients = Vec::new();
    for host in 1..=MAX_NEGOTIATIONS_PER_IDENTITY {
        let client = from(host, &pki.client);
        request_challenge(&client, server, "localhost", GATEWAY_WG_KEY)
            .await
            .unwrap_or_else(|error| panic!("negotiation {host}: {error}"));
        clients.push(client);
    }

    let renewed = from(MAX_NEGOTIATIONS_PER_IDENTITY + 1, &pki.client_successor);
    let connection = connect(&renewed, server)
        .await
        .expect("mTLS comes before the budget");
    let closed = tokio::time::timeout(PATIENCE, connection.closed())
        .await
        .expect("a closure");
    assert!(
        matches!(&closed, ConnectionError::ApplicationClosed(close) if &close.reason[..] == b"rate"),
        "{closed:?}"
    );

    clients.extend([renewed, shipped]);
    for client in clients {
        client.close(0u32.into(), b"test complete");
    }
    task.abort();
}

/// Admits a connection only when the test says so: until then it holds its
/// place without spending the identity's budget.
struct Waiting(tokio::sync::Semaphore);

#[async_trait]
impl NegotiationHandler for Waiting {
    fn announced_identity(&self) -> GatewayIdentity {
        GatewayIdentity {
            wg_public_key: GATEWAY_WG_KEY.into(),
            server_name: "localhost".into(),
        }
    }

    async fn resolve_admitted_peer(&self, _: &str, _: std::net::IpAddr) -> Option<String> {
        self.0.acquire().await.ok()?.forget();
        None
    }

    async fn prepare(
        &self,
        _: String,
        _: std::net::IpAddr,
        _: AuthenticatedKeyNegotiationRequest,
    ) -> Result<PreparedNegotiation, PublicError> {
        Err(PublicError::Internal)
    }

    async fn confirm(
        &self,
        _: AuthenticatedKeyNegotiationConfirmation,
    ) -> Result<AuthenticatedKeyNegotiationCommit, PublicError> {
        Err(PublicError::Internal)
    }

    async fn rollback(&self, _: [u8; 16], _: [u8; SERVER_CHALLENGE_LEN], _: Option<u64>, _: &str) {}
}

/// Spec §4.5: one connection too many is refused at once, and a place given
/// back is a place available.
#[tokio::test]
async fn a_full_service_refuses_a_connection_until_one_ends() {
    let pki = test_pki();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().expect("an address"),
        &pki.server,
        std::slice::from_ref(&pki.ca_der),
    )
    .expect("a server endpoint");
    let server = endpoint.local_addr().expect("a bound address");
    let gate = Arc::new(Waiting(tokio::sync::Semaphore::new(0)));
    let task = tokio::spawn(serve(
        endpoint,
        Arc::clone(&gate) as Arc<dyn NegotiationHandler>,
    ));
    let from = |host: usize| {
        client_endpoint(
            format!("127.0.0.{host}:0").parse().expect("an address"),
            &pki.client,
            pki.ca_der.clone(),
        )
        .expect("a client endpoint")
    };

    // As many addresses as it takes for none to meet its own limits.
    let per_source = usize::try_from(MAX_HANDSHAKES_PER_SOURCE).expect("a small number");
    let sources: Vec<_> = (1..=MAX_ACTIVE_NEGOTIATIONS.div_ceil(per_source))
        .map(from)
        .collect();
    let mut held = Vec::new();
    for index in 0..MAX_ACTIVE_NEGOTIATIONS {
        let connection = connect(&sources[index / per_source], server)
            .await
            .unwrap_or_else(|error| panic!("connection {index}: {error}"));
        held.push(connection);
    }

    let newcomer = from(sources.len() + 1);
    let refused = connect(&newcomer, server)
        .await
        .expect_err("the service is full");
    assert!(
        refused.contains("CONNECTION_REFUSED") || refused.contains("refused"),
        "{refused}"
    );

    gate.0.add_permits(1);
    let mut admitted = false;
    // The gateway frees the place asynchronously.
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if connect(&newcomer, server).await.is_ok() {
            admitted = true;
            break;
        }
    }
    assert!(admitted, "a place given back is available again");

    for client in sources.into_iter().chain([newcomer]) {
        client.close(0u32.into(), b"test complete");
    }
    task.abort();
}

/// A gateway that follows the protocol up to its commit, whose transaction and
/// challenge it then takes from `commit_for`.
async fn gateway_committing(
    endpoint: Endpoint,
    handler: Arc<Handler>,
    pq_private_key: Vec<u8>,
    commit_for: fn(&mut [u8; 16], &mut [u8; SERVER_CHALLENGE_LEN]),
) -> Result<(), TransportError> {
    let issued = [0x61; SERVER_CHALLENGE_LEN];
    let connection = endpoint
        .accept()
        .await
        .expect("a connection")
        .await
        .map_err(TransportError::Connection)?;
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .map_err(TransportError::Connection)?;
    let _asked: ClientMessage = read_frame(&mut recv).await?;
    let challenge = KeyNegotiationChallenge {
        protocol_version: KEY_NEGOTIATION_VERSION,
        server_challenge: issued,
        gateway_wg_public_key: GATEWAY_WG_KEY.into(),
        server_name: "localhost".into(),
        expires_in_secs: 45,
    };
    write_frame(&mut send, &ServerMessage::Challenge { challenge }).await?;
    let ClientMessage::Request { request } = read_frame(&mut recv).await? else {
        panic!("no request");
    };
    let mut transaction = request.request.transaction_id;
    let prepared = handler
        .prepare(
            handler.expected_fingerprint.clone(),
            [127, 0, 0, 1].into(),
            *request,
        )
        .await
        .map_err(TransportError::Rejected)?;
    let response = Box::new(prepared.response);
    write_frame(&mut send, &ServerMessage::Response { response }).await?;
    let _confirmed: ClientMessage = read_frame(&mut recv).await?;
    let mut committed = issued;
    commit_for(&mut transaction, &mut committed);
    let commit = authenticate_commit(committed, transaction, &pq_private_key).expect("signed");
    write_frame(&mut send, &ServerMessage::Committed { commit }).await?;
    connection.closed().await;
    Ok(())
}

/// Spec §7.4: a commit genuinely signed by the gateway, but for something else
/// than the transaction under way, is not this negotiation's commit.
#[tokio::test]
async fn a_signed_commit_for_another_transaction_or_challenge_is_refused() {
    type CommitFor = fn(&mut [u8; 16], &mut [u8; SERVER_CHALLENGE_LEN]);
    let cases: [(&str, CommitFor, bool); 3] = [
        ("the transaction under way", |_, _| {}, true),
        ("another transaction", |id, _| id[0] ^= 1, false),
        ("another challenge", |_, challenge| challenge[0] ^= 1, false),
    ];
    let pki = test_pki();
    for (name, commit_for, accepted) in cases {
        let endpoint = server_endpoint(
            "127.0.0.1:0".parse().expect("an address"),
            &pki.server,
            std::slice::from_ref(&pki.ca_der),
        )
        .expect("a server endpoint");
        let server = endpoint.local_addr().expect("a bound address");
        let gateway = tokio::spawn(gateway_committing(
            endpoint,
            Arc::new(Handler::new(&pki)),
            pki.gateway_pq_private_key.clone(),
            commit_for,
        ));
        let client = client_endpoint(
            "127.0.0.1:0".parse().expect("an address"),
            &pki.client,
            pki.ca_der.clone(),
        )
        .expect("a client endpoint");

        let pending = request_challenge(&client, server, "localhost", GATEWAY_WG_KEY)
            .await
            .expect("a challenge");
        let challenge = pending.server_challenge();
        let request = signed_request(&pki, challenge);
        let (_, session) = negotiate(&client, pending, &request)
            .await
            .expect("a response");
        let confirmation = authenticate_confirmation(
            challenge,
            request.request.transaction_id,
            &pki.client_pq_private_key,
        )
        .expect("a signed confirmation");
        let outcome = session
            .confirm(
                confirmation,
                &pki.gateway_pq_certificate.ml_dsa_87_public_key,
            )
            .await;
        assert_eq!(outcome.is_ok(), accepted, "{name}: {:?}", outcome.err());

        client.close(0u32.into(), b"test complete");
        gateway.abort();
    }
}

const CHILD: &str = "HELIOS_TEST_SESSION_JOURNAL_CHILD";

/// Runs `test` again in a child process; `true` in that child. What `tracing`
/// remembers of each line is process-wide: tests running beside this one, which
/// journal nowhere, would silence it.
fn in_child(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([test, "--exact", "--test-threads=1", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .expect("child test");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

/// What the gateway journals while the test holds the returned guard, on the
/// test's own thread, where `#[tokio::test]` also runs the gateway.
#[derive(Clone, Default)]
struct Journal(Arc<Mutex<Vec<u8>>>);

impl Journal {
    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    /// Waits for the line holding `cause`: the client may read its answer
    /// before the gateway has written it.
    async fn line(&self, cause: &str) -> String {
        for _ in 0..100 {
            let text = String::from_utf8(self.0.lock().expect("the journal").clone())
                .expect("a UTF-8 journal");
            if let Some(line) = text.lines().find(|line| line.contains(cause)) {
                return line.to_owned();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let journal = String::from_utf8_lossy(&self.0.lock().expect("the journal")).into_owned();
        panic!("nothing about {cause:?} in {journal}");
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Spec §5.3: the client is told nothing, the journal names the peer and the
/// cause of each refusal decided before the preparation.
#[tokio::test]
async fn each_refusal_of_a_session_names_the_peer_and_its_cause() {
    if !in_child("tests::session_rules::each_refusal_of_a_session_names_the_peer_and_its_cause") {
        return;
    }
    let pki = test_pki();
    let (_handler, task, client, server) = bench(&pki);
    let journal = Journal::default();
    let _capture = journal.capture();
    let ask = |protocol_version| ClientMessage::ChallengeRequest { protocol_version };
    let forged = signed_request(&pki, [0x77; SERVER_CHALLENGE_LEN]);
    let confirmation = authenticate_confirmation(
        [0x77; SERVER_CHALLENGE_LEN],
        [0x51; 16],
        &pki.client_pq_private_key,
    )
    .expect("a signed confirmation");

    let cases = [
        (
            vec![ask(KEY_NEGOTIATION_VERSION), ask(KEY_NEGOTIATION_VERSION)],
            "only one challenge",
        ),
        (
            vec![ask(KEY_NEGOTIATION_VERSION.wrapping_add(1))],
            "unsupported protocol version",
        ),
        (
            vec![ClientMessage::Confirmation { confirmation }],
            "confirmation received before any negotiation",
        ),
        (
            vec![ClientMessage::Request {
                request: Box::new(forged.clone()),
            }],
            "without a live challenge",
        ),
        (
            vec![
                ask(KEY_NEGOTIATION_VERSION),
                ClientMessage::Request {
                    request: Box::new(forged),
                },
            ],
            "never issued",
        ),
    ];
    for (messages, cause) in cases {
        let connection = connect(&client, server).await.expect("a connection");
        let (mut send, mut recv) = connection.open_bi().await.expect("a stream");
        for message in &messages {
            // The gateway may already have hung up on the one before.
            let _ = write_frame(&mut send, message).await;
        }
        // Read to the end, as Orion does: the gateway waits for its answer to be
        // taken before it hangs up.
        while read_frame::<ServerMessage>(&mut recv).await.is_ok() {}
        let line = journal.line(cause).await;
        assert!(line.contains(CLIENT_WG_KEY), "{line}");
        connection.close(0u32.into(), b"test complete");
    }

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// Spec §5.3: a confirmation the gateway cannot use is answered `rejected`
/// and closed as before; the journal names its cause, one per cause, and
/// repeats nothing the peer sent.
#[tokio::test]
async fn each_unusable_confirmation_names_its_cause() {
    if !in_child("tests::session_rules::each_unusable_confirmation_names_its_cause") {
        return;
    }
    let pki = test_pki();
    let (_handler, task, client, server) = bench(&pki);
    let journal = Journal::default();
    let _capture = journal.capture();
    let stranger = [0x65; KEY_NEGOTIATION_NONCE_LEN];

    let cases: [(u8, &str); 7] = [
        (0x61, "no confirmation came before the deadline"),
        (0x62, "the confirmation could not be read"),
        (0x63, "a message other than the confirmation came"),
        (0x64, "the confirmation is for another transaction"),
        (0x66, "the confirmation is of another protocol version"),
        (0x67, "the confirmation answers another challenge"),
        (0x68, "the peer closed before confirming"),
    ];
    for (nonce, cause) in cases {
        let mut pending = request_challenge(&client, server, "localhost", GATEWAY_WG_KEY)
            .await
            .expect("a challenge");
        let challenge = pending.server_challenge();
        let transaction = [nonce; KEY_NEGOTIATION_NONCE_LEN];
        let mut request = simple_request(transaction);
        request.server_challenge = challenge;
        request.server_name = "localhost".into();
        let request = authenticate_request(
            request,
            pki.client_pq_certificate.clone(),
            &pki.client_pq_private_key,
        )
        .expect("a signed request");
        write_frame(
            &mut pending.send,
            &ClientMessage::Request {
                request: Box::new(request),
            },
        )
        .await
        .expect("the request sent");
        let response = read_frame::<ServerMessage>(&mut pending.recv).await;
        assert!(
            matches!(response, Ok(ServerMessage::Response { .. })),
            "{response:?}"
        );
        let confirm = |challenge, transaction| {
            authenticate_confirmation(challenge, transaction, &pki.client_pq_private_key)
                .expect("a signed confirmation")
        };
        let confirmation = match nonce {
            0x64 => Some(confirm(challenge, stranger)),
            0x66 => {
                let mut confirmation = confirm(challenge, transaction);
                confirmation.confirmation.protocol_version =
                    KEY_NEGOTIATION_VERSION.wrapping_add(1);
                Some(confirmation)
            }
            0x67 => Some(confirm([0x77; SERVER_CHALLENGE_LEN], transaction)),
            _ => None,
        };
        match (nonce, confirmation) {
            (_, Some(confirmation)) => {
                write_frame(
                    &mut pending.send,
                    &ClientMessage::Confirmation { confirmation },
                )
                .await
                .expect("a confirmation sent");
            }
            (0x62, None) => {
                let garbage = b"{{{";
                let length = u32::try_from(garbage.len()).expect("a short frame");
                pending
                    .send
                    .write_all(&length.to_be_bytes())
                    .await
                    .expect("a length");
                pending.send.write_all(garbage).await.expect("a body");
            }
            (0x63, None) => write_frame(
                &mut pending.send,
                &ClientMessage::ChallengeRequest {
                    protocol_version: KEY_NEGOTIATION_VERSION,
                },
            )
            .await
            .expect("a message sent"),
            (0x68, None) => pending.send.finish().expect("the stream finished"),
            _ => {}
        }
        let answer = read_frame::<ServerMessage>(&mut pending.recv).await;
        assert!(
            matches!(
                answer,
                Ok(ServerMessage::Error {
                    error: PublicError::Rejected
                })
            ),
            "{cause}: {answer:?}"
        );
        match tokio::time::timeout(PATIENCE, pending.connection.closed()).await {
            Ok(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(&close.reason[..], b"confirmation rejected", "{cause}");
            }
            other => panic!("{cause}: {other:?}"),
        }
        let line = journal.line(cause).await;
        assert!(line.contains(CLIENT_WG_KEY), "{line}");
        assert!(!line.contains("{{{"), "{line}");
        assert!(!line.contains(&hex::encode(stranger)), "{line}");
    }

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// What a peer writes to forge a line of the journal.
const FORGED: &str = "x\nforged line";

/// Refuses every gateway, and says why in a text of the test's choosing, which
/// QUIC then carries to the gateway.
#[derive(Debug)]
struct RefusesWithAText;

impl rustls::client::danger::ServerCertVerifier for RefusesWithAText {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Err(rustls::Error::General(FORGED.into()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(FORGED.into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(FORGED.into()))
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The text a peer closes with, or puts in a frame, stays out of the journal:
/// written as it came, it would add lines of the peer's choosing, and the
/// first case needs no admitted certificate.
#[tokio::test]
async fn no_text_of_the_peer_reaches_the_journal() {
    if !in_child("tests::session_rules::no_text_of_the_peer_reaches_the_journal") {
        return;
    }
    let pki = test_pki();
    let (_handler, task, client, server) = bench(&pki);
    let stranger = client_with(&pki, |tls| {
        *tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RefusesWithAText))
        .with_no_client_auth();
        tls.alpn_protocols = vec![KEY_NEGOTIATION_ALPN.to_vec()];
    });
    let mut repeated = Vec::new();

    // Each case with what an operator still reads of it.
    let cases = [
        ("handshake", "aborted by peer: the cryptographic handshake"),
        ("no stream", "closed by peer: 7"),
        ("after the challenge", "error_code: 7"),
        ("frame", "line 1 column"),
    ];
    for (case, kept) in cases {
        let journal = Journal::default();
        let _capture = journal.capture();
        if case == "handshake" {
            connect(&stranger, server).await.expect_err("a refusal");
        } else {
            let connection = connect(&client, server).await.expect("a connection");
            if case == "no stream" {
                // Closed only once the gateway has admitted the connection.
                journal.line("client handshake accepted").await;
            } else {
                let (mut send, mut recv) = connection.open_bi().await.expect("a stream");
                if case == "frame" {
                    let body = serde_json::json!({ "type": FORGED }).to_string();
                    let length = u32::try_from(body.len()).expect("a short frame");
                    send.write_all(&length.to_be_bytes())
                        .await
                        .expect("a length");
                    send.write_all(body.as_bytes()).await.expect("a body");
                    connection.closed().await;
                } else {
                    let ask = ClientMessage::ChallengeRequest {
                        protocol_version: KEY_NEGOTIATION_VERSION,
                    };
                    write_frame(&mut send, &ask).await.expect("a request sent");
                    read_frame::<ServerMessage>(&mut recv)
                        .await
                        .expect("a challenge");
                }
            }
            connection.close(7u32.into(), FORGED.as_bytes());
        }
        let line = journal.line("connection rejected").await;
        let text = String::from_utf8(journal.0.lock().expect("the journal").clone())
            .expect("a UTF-8 journal");
        assert!(line.contains(kept), "{case}: {line}");
        if text.contains("forged") {
            repeated.push(format!("{case}: {text}"));
        }
    }
    assert!(repeated.is_empty(), "{}", repeated.join("\n"));

    client.close(0u32.into(), b"test complete");
    stranger.close(0u32.into(), b"test complete");
    task.abort();
}

/// The reason goes and the code stays, whichever operation met the closure.
#[test]
fn a_lost_connection_keeps_its_code_and_not_its_reason() {
    let lost = || {
        ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: 7u32.into(),
            reason: FORGED.into(),
        })
    };
    for error in [
        TransportError::Connection(lost()),
        TransportError::Write(quinn::WriteError::ConnectionLost(lost())),
        TransportError::Read(quinn::ReadExactError::ReadError(
            quinn::ReadError::ConnectionLost(lost()),
        )),
        TransportError::Stopped(quinn::StoppedError::ConnectionLost(lost())),
    ] {
        let error = error.without_peer_text();
        let written = format!("{error} {error:?}");
        assert!(!written.contains("forged"), "{written}");
        assert!(written.contains("error_code: 7"), "{written}");
    }
}

/// A cause Orion holds for final, in the words of whoever closes.
const FORGED_CAUSE: &str = "invalid peer certificate\nforged line";

/// A TLS key that never signs, and says why in a text of the test's choosing,
/// which QUIC then carries to the client in the middle of the handshake.
#[derive(Debug)]
struct NeverSigns;

impl rustls::sign::SigningKey for NeverSigns {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        offered.first().map(|_| Box::new(Self) as _)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}

impl rustls::sign::Signer for NeverSigns {
    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Err(rustls::Error::General(FORGED_CAUSE.into()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

#[derive(Debug)]
struct Presents(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Presents {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// A closure met before the gateway is authenticated may come from anyone on
/// the path: its text is neither returned, where Orion shows it and looks for
/// final causes in it, nor journalled.
#[tokio::test]
async fn the_text_a_gateway_closes_with_is_neither_returned_nor_journalled() {
    if !in_child(
        "tests::session_rules::the_text_a_gateway_closes_with_is_neither_returned_nor_journalled",
    ) {
        return;
    }
    let pki = test_pki();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(Presents(Arc::new(
        rustls::sign::CertifiedKey::new(pki.server.certificates(), Arc::new(NeverSigns)),
    ))));
    tls.alpn_protocols = vec![KEY_NEGOTIATION_ALPN.to_vec()];
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("a QUIC server config");
    let gateway = Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().expect("an address"),
    )
    .expect("a server endpoint");
    let server = gateway.local_addr().expect("an address");
    let task = tokio::spawn(async move {
        let incoming = gateway.accept().await.expect("a connection");
        incoming.await.expect_err("a handshake that cannot end");
        gateway.wait_idle().await;
    });

    let journal = Journal::default();
    let _capture = journal.capture();
    let client = client_with(&pki, |_| {});
    let Err(error) = request_challenge(&client, server, "localhost", GATEWAY_WG_KEY).await else {
        panic!("a challenge from a gateway that cannot sign");
    };
    let line = journal.line("quic: handshake refused").await;
    let text =
        String::from_utf8(journal.0.lock().expect("the journal").clone()).expect("a UTF-8 journal");
    let returned = format!("{error} {error:?}");
    assert!(line.contains("aborted by peer"), "{line}");
    assert!(returned.contains("aborted by peer"), "{returned}");
    for written in [&returned, &text] {
        assert!(!written.contains("forged"), "{written}");
        assert!(!written.contains("invalid peer certificate"), "{written}");
    }

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// Announces a name that is not the pinned one, and nothing else.
struct AnnouncesAText;

#[async_trait]
impl NegotiationHandler for AnnouncesAText {
    fn announced_identity(&self) -> GatewayIdentity {
        GatewayIdentity {
            wg_public_key: GATEWAY_WG_KEY.into(),
            server_name: FORGED.into(),
        }
    }

    async fn resolve_admitted_peer(&self, _: &str, _: std::net::IpAddr) -> Option<String> {
        Some(CLIENT_WG_KEY.into())
    }

    async fn prepare(
        &self,
        _: String,
        _: std::net::IpAddr,
        _: AuthenticatedKeyNegotiationRequest,
    ) -> Result<PreparedNegotiation, PublicError> {
        Err(PublicError::Internal)
    }

    async fn confirm(
        &self,
        _: AuthenticatedKeyNegotiationConfirmation,
    ) -> Result<AuthenticatedKeyNegotiationCommit, PublicError> {
        Err(PublicError::Internal)
    }

    async fn rollback(&self, _: [u8; 16], _: [u8; 32], _: Option<u64>, _: &str) {}
}

/// The identity a gateway announces is compared with the profile, and the
/// journal says which part differs without repeating it.
#[tokio::test]
async fn the_identity_a_gateway_announces_is_not_repeated() {
    if !in_child("tests::session_rules::the_identity_a_gateway_announces_is_not_repeated") {
        return;
    }
    let pki = test_pki();
    let gateway = server_endpoint(
        "127.0.0.1:0".parse().expect("an address"),
        &pki.server,
        std::slice::from_ref(&pki.ca_der),
    )
    .expect("a server endpoint");
    let server = gateway.local_addr().expect("an address");
    let task = tokio::spawn(serve(gateway, Arc::new(AnnouncesAText)));
    let journal = Journal::default();
    let _capture = journal.capture();
    let client = client_with(&pki, |_| {});
    let Err(error) = request_challenge(&client, server, "localhost", GATEWAY_WG_KEY).await else {
        panic!("an identity the profile does not pin");
    };
    let line = journal.line("the profile does not pin").await;
    let text =
        String::from_utf8(journal.0.lock().expect("the journal").clone()).expect("a UTF-8 journal");
    assert!(!format!("{error} {error:?}").contains("forged"), "{error}");
    assert!(!text.contains("forged"), "{text}");
    assert!(line.contains("expected_key_announced=true"), "{line}");
    assert!(line.contains("expected_name_announced=false"), "{line}");

    client.close(0u32.into(), b"test complete");
    task.abort();
}

/// A gateway that refuses the client's certificate returns an error naming none
/// of the causes Orion holds for final: those are its own findings.
#[tokio::test]
async fn a_refused_client_certificate_names_no_final_cause() {
    let pki = test_pki();
    let (_handler, task, shipped, server) = bench(&pki);
    let stranger = test_pki();
    let client = client_endpoint(
        "127.0.0.1:0".parse().expect("an address"),
        &stranger.client,
        pki.ca_der.clone(),
    )
    .expect("a client endpoint");
    let Err(error) = request_challenge(&client, server, "localhost", GATEWAY_WG_KEY).await else {
        panic!("a challenge for a certificate of another authority");
    };
    let returned = format!("{error} {error:?}");
    for cause in [
        "invalid peer certificate",
        "BadSignature",
        "invalid certificate",
        "TLS configuration failed",
        "invalid PKCS#8 private key",
        "peer did not present a certificate",
    ] {
        assert!(!returned.contains(cause), "{returned}");
    }
    assert!(returned.contains("ConnectionClosed"), "{returned}");

    client.close(0u32.into(), b"test complete");
    shipped.close(0u32.into(), b"test complete");
    task.abort();
}
