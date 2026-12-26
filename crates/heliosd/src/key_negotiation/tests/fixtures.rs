//! Shared fixtures of the key-negotiation tests.

use super::super::*;

pub(super) use aether::key_negotiation::{
    authenticate_confirmation, authenticate_request, generate_ml_dsa_87_keypair,
    issue_pq_certificate, AuthenticatedKeyNegotiationRequest, KeyNegotiationRequest, PqCertificate,
    PqCertificateRole, ProtectionMode, KEY_NEGOTIATION_VERSION, PQ_CERTIFICATE_VERSION,
};

/// Horloge des tests : les requêtes doivent être fraîches pour passer la
/// fenêtre anti-rejeu.
pub(super) fn test_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(super) const CLIENT_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
pub(super) const GATEWAY_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
/// A WAN address: the public port, as every test used before renewal existed.
pub(super) const PUBLIC_SOURCE: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 50));
/// The VIP `network()` admits the test peer with: a connection through the tunnel.
pub(super) const TUNNEL_SOURCE: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 1, 2));
pub(super) const CERTIFICATE_FINGERPRINT: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

pub(super) struct PqFixture {
    pub(super) client_ca_public_key: Vec<u8>,
    pub(super) client_certificate: PqCertificate,
    pub(super) client_private_key: Vec<u8>,
    pub(super) gateway_certificate: PqCertificate,
    pub(super) gateway_private_key: Vec<u8>,
}

/// A start just in the past, for leaves verified against the real clock.
fn pq_leaf_start() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 3_600
}

/// The longest life a PQ leaf may be issued with (spec §3.4).
const PQ_LEAF_LIFETIME_SECS: u64 = 825 * 86_400;

pub(super) fn certificate(
    subject: &str,
    role: PqCertificateRole,
    wireguard_key: &str,
    public_key: &[u8],
    issuer_private_key: &[u8],
) -> PqCertificate {
    issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [8; 16],
            subject: subject.into(),
            issuer: "test-ca".into(),
            role,
            wireguard_public_key: wireguard_key.into(),
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD.encode(public_key),
            not_before_unix: pq_leaf_start(),
            not_after_unix: pq_leaf_start() + PQ_LEAF_LIFETIME_SECS,
            ml_dsa_87_signature: String::new(),
        },
        issuer_private_key,
    )
    .unwrap()
}

/// The leaf a gateway with no trust domain serves.
///
/// [`certificate`] always writes `test-ca` as the issuer, which is right
/// for a client leaf and wrong for this one: naming an authority that did
/// not sign it is a shape no gateway serves, and it hides which of the two
/// verification paths a test actually took.
pub(super) fn self_signed_gateway_certificate(
    subject: &str,
    wireguard_key: &str,
    public_key: &[u8],
    private_key: &[u8],
) -> PqCertificate {
    issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [9; 16],
            subject: subject.into(),
            issuer: subject.into(),
            role: PqCertificateRole::Gateway,
            wireguard_public_key: wireguard_key.into(),
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD.encode(public_key),
            not_before_unix: pq_leaf_start(),
            not_after_unix: pq_leaf_start() + PQ_LEAF_LIFETIME_SECS,
            ml_dsa_87_signature: String::new(),
        },
        private_key,
    )
    .unwrap()
}

pub(super) fn pq_fixture() -> PqFixture {
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().unwrap();
    let (client_private, client_public) = generate_ml_dsa_87_keypair().unwrap();
    let client_certificate = certificate(
        "orion",
        PqCertificateRole::Client,
        CLIENT_KEY,
        &client_public,
        ca_private.as_slice(),
    );
    let (gateway_private, gateway_public) = generate_ml_dsa_87_keypair().unwrap();
    let gateway_certificate = certificate(
        "gateway",
        PqCertificateRole::Gateway,
        GATEWAY_KEY,
        &gateway_public,
        gateway_private.as_slice(),
    );
    PqFixture {
        client_ca_public_key: ca_public,
        client_certificate,
        client_private_key: client_private.to_vec(),
        gateway_certificate,
        gateway_private_key: gateway_private.to_vec(),
    }
}

pub(super) const TEST_CHALLENGE: [u8; SERVER_CHALLENGE_LEN] = [5; SERVER_CHALLENGE_LEN];

pub(super) fn request(
    transaction_id: [u8; 16],
    fixture: &PqFixture,
) -> AuthenticatedKeyNegotiationRequest {
    // `ml_kem`: the mode that leaves an owned slot, which is what most of
    // these tests are about. `classic` used to serve here and no longer
    // decodes at all.
    request_in_mode(transaction_id, fixture, ProtectionMode::MlKem, None)
}

/// Sends a signed `release` the way Orion does: through the internal API.
///
/// The caller key is passed separately, exactly as `require_peer` supplies
/// it after resolving the source VIP — the body's copy is only ever
/// compared against it.
pub(super) async fn release_in_tunnel(
    handler: &GatewayHandler,
    fixture: &PqFixture,
    installed_transaction_id: [u8; 16],
) -> Result<(), PskReleaseRefusal> {
    use helios_api::key_negotiation::PskReleaseHandler as _;

    let release = aether::key_negotiation::authenticate_release(
        aether::key_negotiation::PskRelease {
            protocol_version: KEY_NEGOTIATION_VERSION,
            installed_transaction_id,
            client_wg_public_key: CLIENT_KEY.into(),
            gateway_wg_public_key: GATEWAY_KEY.into(),
        },
        fixture.client_certificate.clone(),
        &fixture.client_private_key,
    )
    .unwrap();
    handler.release(CLIENT_KEY, release).await
}

/// The same request in a chosen mode, with the static commitment when one
/// is needed.
pub(super) fn request_in_mode(
    transaction_id: [u8; 16],
    fixture: &PqFixture,
    mode: ProtectionMode,
    static_psk: Option<&str>,
) -> AuthenticatedKeyNegotiationRequest {
    request_on_connection(transaction_id, fixture, mode, static_psk, TEST_CHALLENGE)
}

/// The same request, as sent on a connection that drew `server_challenge`.
pub(super) fn request_on_connection(
    transaction_id: [u8; 16],
    fixture: &PqFixture,
    mode: ProtectionMode,
    static_psk: Option<&str>,
    server_challenge: [u8; SERVER_CHALLENGE_LEN],
) -> AuthenticatedKeyNegotiationRequest {
    let client_nonce = [2; 16];
    let static_psk_commitment = static_psk.map(|psk| {
        aether::key_negotiation::static_psk_commitment(
            psk,
            &transaction_id,
            &client_nonce,
            &server_challenge,
            CLIENT_KEY,
            GATEWAY_KEY,
        )
        .unwrap()
    });
    let kem_public_key = (mode == ProtectionMode::MlKem).then(|| {
        use aether::Kem as _;
        aether::MlKem1024Kem::generate().unwrap().1
    });
    let request = KeyNegotiationRequest {
        protocol_version: KEY_NEGOTIATION_VERSION,
        server_challenge,
        transaction_id,
        mode,
        client_wg_public_key: CLIENT_KEY.to_string(),
        // Named, and checked against what the handler actually serves.
        gateway_wg_public_key: GATEWAY_KEY.to_string(),
        server_name: fixture.gateway_certificate.subject.clone(),
        gateway_certificate_fingerprint: fixture.gateway_certificate.fingerprint().unwrap(),
        client_nonce,
        timestamp_unix: test_now(),
        kem_public_key,
        static_psk_commitment,
    };
    authenticate_request(
        request,
        fixture.client_certificate.clone(),
        &fixture.client_private_key,
    )
    .unwrap()
}

/// A data plane the test drives, answering both gateway channels.
///
/// The handshake it reports is the pivot of every commit: since v5 the
/// gateway refuses to sign unless it observes one strictly newer than the
/// value read before the candidate PSK was posed. A test that wants a
/// commit must therefore say so — which is the point, because the absence
/// of that call is exactly the attack the check exists to stop.
pub(super) struct TestDataPlane {
    /// Every PSK write the data plane received, in order.
    pub(super) applied: Arc<Mutex<Vec<Option<String>>>>,
    /// Writes refused because their admission was retired.
    retired_refusals: Arc<Mutex<usize>>,
    /// When set, every write is acknowledged as a failure.
    pub(super) failing: Arc<Mutex<bool>>,
    pub(super) handshake: Arc<Mutex<Option<std::time::SystemTime>>>,
    /// `rx + tx` the data plane reports for the peer; `None` = not listed.
    transfer: Arc<Mutex<Option<u64>>>,
    /// When set, every handshake observation is answered as a backend failure.
    observation_failing: Arc<Mutex<bool>>,
    /// Optional deterministic pause after a numbered backend write has taken
    /// effect but before the handler receives its acknowledgement.
    write_gate: Arc<Mutex<Option<Arc<BackendWriteGate>>>>,
    /// Optional deterministic pause before a numbered backend write takes
    /// effect: the data plane still holds the previous PSK while it waits.
    before_write_gate: Arc<Mutex<Option<Arc<BackendWriteGate>>>>,
    /// Fed from a counter rather than the wall clock: two calls to
    /// `SystemTime::now()` can return the same instant on a coarse clock,
    /// and "strictly newer" would then be false for a handshake that did
    /// happen.
    pub(super) tick: Arc<Mutex<u64>>,
}

pub(super) struct BackendWriteGate {
    write_number: usize,
    entered: tokio::sync::Semaphore,
    release: tokio::sync::Semaphore,
}

impl BackendWriteGate {
    fn new(write_number: usize) -> Arc<Self> {
        Arc::new(Self {
            write_number,
            entered: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        })
    }

    async fn hold(&self) {
        self.entered.add_permits(1);
        self.release
            .acquire()
            .await
            .expect("test write gate remains open")
            .forget();
    }

    pub(super) async fn wait_until_entered(&self) {
        self.entered
            .acquire()
            .await
            .expect("test write gate remains open")
            .forget();
    }

    pub(super) fn open(&self) {
        self.release.add_permits(1);
    }
}

impl TestDataPlane {
    pub(super) fn spawn() -> (
        Self,
        mpsc::Sender<InstallPskRequest>,
        mpsc::Sender<aether::ObserveHandshakeRequest>,
    ) {
        Self::spawn_inner(None, helios_api::AdmissionEpochs::default())
    }

    fn spawn_with_network(
        network: Arc<RwLock<NetworkConfig>>,
        admission_epochs: helios_api::AdmissionEpochs,
    ) -> (
        Self,
        mpsc::Sender<InstallPskRequest>,
        mpsc::Sender<aether::ObserveHandshakeRequest>,
    ) {
        Self::spawn_inner(Some(network), admission_epochs)
    }

    fn spawn_inner(
        shared_network: Option<Arc<RwLock<NetworkConfig>>>,
        admission_epochs: helios_api::AdmissionEpochs,
    ) -> (
        Self,
        mpsc::Sender<InstallPskRequest>,
        mpsc::Sender<aether::ObserveHandshakeRequest>,
    ) {
        let applied = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let failing = Arc::new(Mutex::new(false));
        let handshake = Arc::new(Mutex::new(None));
        let (psk_tx, mut psk_rx) = mpsc::channel::<InstallPskRequest>(8);
        let writes = Arc::clone(&applied);
        let retired_refusals = Arc::new(Mutex::new(0));
        let count_retired = Arc::clone(&retired_refusals);
        let refuse = Arc::clone(&failing);
        let write_gate = Arc::new(Mutex::new(None::<Arc<BackendWriteGate>>));
        let paused_write_gate = Arc::clone(&write_gate);
        let before_write_gate = Arc::new(Mutex::new(None::<Arc<BackendWriteGate>>));
        let paused_before_write_gate = Arc::clone(&before_write_gate);
        tokio::spawn(async move {
            while let Some(request) = psk_rx.recv().await {
                let aether::InstallPskRequest {
                    public_key,
                    admission_epoch,
                    address: _,
                    psk,
                    restoration,
                    reply,
                } = request;
                let upcoming_write = writes.lock().await.len() + 1;
                let gate = paused_before_write_gate.lock().await.clone();
                if let Some(gate) = gate.filter(|gate| gate.write_number == upcoming_write) {
                    gate.hold().await;
                }
                // As `install_peer_psk`: a write decided under an admission
                // retired since is refused before anything else is looked at.
                if admission_epochs.current(&public_key) != admission_epoch {
                    // Still an attempt, as for a peer no longer admitted.
                    writes
                        .lock()
                        .await
                        .push(psk.as_ref().map(|secret| secret.expose().to_string()));
                    *count_retired.lock().await += 1;
                    let _ = reply.send(Err(format!("peer admission retired: {public_key}")));
                    continue;
                }
                let previous = if let Some(network) = &shared_network {
                    let mut network = network.write().await;
                    match network
                        .peers
                        .iter_mut()
                        .find(|peer| peer.public_key == public_key)
                    {
                        Some(peer) => {
                            let previous = peer.preshared_key.take();
                            peer.preshared_key = psk.as_ref().map(aether::SecretString::duplicate);
                            previous
                        }
                        None => {
                            // Refused, but still an attempt: the oracles must see a
                            // write aimed at a peer the network no longer admits.
                            writes
                                .lock()
                                .await
                                .push(psk.as_ref().map(|secret| secret.expose().to_string()));
                            let _ = reply.send(Err("peer missing from test network".into()));
                            continue;
                        }
                    }
                } else {
                    None
                };
                let write_number = {
                    let mut writes = writes.lock().await;
                    writes.push(psk.as_ref().map(|secret| secret.expose().to_string()));
                    writes.len()
                };
                let gate = paused_write_gate.lock().await.clone();
                if let Some(gate) = gate.filter(|gate| gate.write_number == write_number) {
                    gate.hold().await;
                }
                let answer = if *refuse.lock().await {
                    if let Some(network) = shared_network.as_ref().filter(|_| !restoration) {
                        if let Some(peer) = network
                            .write()
                            .await
                            .peers
                            .iter_mut()
                            .find(|peer| peer.public_key == public_key)
                        {
                            peer.preshared_key = previous;
                        }
                    }
                    Err("data plane refused".to_string())
                } else {
                    Ok(())
                };
                let _ = reply.send(answer);
            }
        });
        let (handshake_tx, mut handshake_rx) = mpsc::channel::<aether::ObserveHandshakeRequest>(8);
        let reported = Arc::clone(&handshake);
        let transfer = Arc::new(Mutex::new(None));
        let reported_transfer = Arc::clone(&transfer);
        let observation_failing = Arc::new(Mutex::new(false));
        let unreadable = Arc::clone(&observation_failing);
        tokio::spawn(async move {
            while let Some(request) = handshake_rx.recv().await {
                let answer = if *unreadable.lock().await {
                    Err("data plane unreadable".to_string())
                } else {
                    Ok(aether::PeerObservation {
                        last_handshake: *reported.lock().await,
                        transfer_bytes: *reported_transfer.lock().await,
                    })
                };
                let _ = request.reply.send(answer);
            }
        });
        (
            Self {
                applied,
                retired_refusals,
                failing,
                handshake,
                transfer,
                observation_failing,
                write_gate,
                before_write_gate,
                tick: Arc::new(Mutex::new(0)),
            },
            psk_tx,
            handshake_tx,
        )
    }

    pub(super) async fn start_failing(&self) {
        *self.failing.lock().await = true;
    }

    pub(super) async fn stop_failing(&self) {
        *self.failing.lock().await = false;
    }

    pub(super) async fn report_transfer(&self, bytes: u64) {
        *self.transfer.lock().await = Some(bytes);
    }

    /// Reports the peer's last handshake as `at`, for a test that needs a peer
    /// silent since then.
    pub(super) async fn report_last_handshake(&self, at: std::time::SystemTime) {
        *self.handshake.lock().await = Some(at);
    }

    pub(super) async fn fail_observations(&self) {
        *self.observation_failing.lock().await = true;
    }

    /// Answers handshake observations again, after [`Self::fail_observations`].
    pub(super) async fn restore_observations(&self) {
        *self.observation_failing.lock().await = false;
    }

    /// Reports a handshake strictly newer than any reported before.
    pub(super) async fn handshake_happens(&self) {
        let mut tick = self.tick.lock().await;
        *tick += 1;
        // A handshake that just happened: recent on the same clock the
        // reclaimer's snapshot uses, so a live read after a rollback does not
        // see a peer silent since 1970. Nanoseconds keep successive values
        // strictly increasing.
        *self.handshake.lock().await = Some(
            std::time::SystemTime::now() - std::time::Duration::from_secs(1)
                + std::time::Duration::from_nanos(*tick),
        );
    }

    pub(super) async fn retired_refusals(&self) -> usize {
        *self.retired_refusals.lock().await
    }

    pub(super) async fn writes(&self) -> Vec<Option<String>> {
        self.applied.lock().await.clone()
    }

    /// Re-creates a re-admitted peer on the data plane without a PSK, as
    /// admission writes it (`preshared_key: None`, `admission.rs`). This only
    /// logs the `None` write: it does not model the orchestrator applying
    /// `network.toml` (the peer's keys and address are already in the
    /// configuration). That is consistent today because the product reads its
    /// displaced PSK from the network record (`protocol.rs`, `previous_psk`),
    /// and the only write it issues for an unadmitted peer is a refused one
    /// the test plane logs, so the logged value is the one the oracles need.
    pub(super) async fn recreate_without_psk(&self) {
        self.applied.lock().await.push(None);
    }

    /// Pauses the data plane just before the numbered write takes effect,
    /// so the test can act while the previous PSK is still installed.
    pub(super) async fn pause_before_write(&self, write_number: usize) -> Arc<BackendWriteGate> {
        let gate = BackendWriteGate::new(write_number);
        *self.before_write_gate.lock().await = Some(gate.clone());
        gate
    }

    pub(super) async fn pause_after_write(&self, write_number: usize) -> Arc<BackendWriteGate> {
        let gate = BackendWriteGate::new(write_number);
        *self.write_gate.lock().await = Some(gate.clone());
        gate
    }
}

pub(super) fn network(previous_psk: &str, pq_fingerprint: &str) -> NetworkConfig {
    let mut network = NetworkConfig::default();
    network.peers.push(aether::WgPeer {
        name: "orion".into(),
        public_key: CLIENT_KEY.into(),
        address: "100.64.1.2/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: Some(previous_psk.into()),
        key_negotiation_certificate_sha256: Some(CERTIFICATE_FINGERPRINT.into()),
        key_negotiation_pq_certificate_sha256: Some(pq_fingerprint.into()),
        minimum_key_negotiation_mode: Some(ProtectionMode::StaticPsk),
        admission_id: None,
        persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    });
    network
}

/// Builds a handler over a fresh fake data plane, with one admitted peer.
pub(super) fn gateway_with(
    fixture: &PqFixture,
    previous_psk: &str,
    floor: ProtectionMode,
) -> (GatewayHandler, TestDataPlane) {
    let mut configured = network(
        previous_psk,
        &fixture.client_certificate.fingerprint().unwrap(),
    );
    configured.peers[0].minimum_key_negotiation_mode = Some(floor);
    let shared_network = Arc::new(RwLock::new(configured));
    let admission_epochs = helios_api::AdmissionEpochs::default();
    let (plane, psk_tx, handshake_tx) =
        TestDataPlane::spawn_with_network(Arc::clone(&shared_network), admission_epochs.clone());
    let handler = GatewayHandler {
        network: shared_network,
        psk_tx,
        admission_epochs,
        handshake_tx,
        gateway_public_key: GATEWAY_KEY.into(),
        client_pq_ca_public_key: fixture.client_ca_public_key.clone(),
        registry: None,
        gateway_pq_certificate: fixture.gateway_certificate.clone(),
        served_certificate_fingerprint: fixture.gateway_certificate.fingerprint().unwrap(),
        gateway_pq_private_key: Zeroizing::new(fixture.gateway_private_key.clone()),
        static_psks: RwLock::new(HashMap::from([(
            CLIENT_KEY.into(),
            SecretString::new(previous_psk),
        )])),
        retired: std::sync::Mutex::default(),
        cut: Default::default(),
        transactions: Arc::new(Mutex::new(TransactionState::default())),
        slot_projection: std::sync::Mutex::new(Vec::new()),
        rotations: RotationLog::default(),
        ceiling: helios_api::CeilingBlocks::default(),
        started: std::time::Instant::now(),
    };
    (handler, plane)
}

/// Prepares, proves a handshake and confirms: one committed negotiation.
pub(super) async fn commit(
    handler: &GatewayHandler,
    plane: &TestDataPlane,
    fixture: &PqFixture,
    transaction_id: [u8; 16],
    source: std::net::IpAddr,
) {
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            source,
            request(transaction_id, fixture),
        )
        .await
        .expect("prepare");
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await
        .expect("commit");
}

/// [`pq_fixture`] whose client leaf is no longer valid after `not_after_unix`.
pub(super) fn pq_fixture_expiring_after(not_after_unix: u64) -> PqFixture {
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().unwrap();
    let (client_private, client_public) = generate_ml_dsa_87_keypair().unwrap();
    let client_certificate = issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [8; 16],
            subject: "orion".into(),
            issuer: "test-ca".into(),
            role: PqCertificateRole::Client,
            wireguard_public_key: CLIENT_KEY.into(),
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD.encode(&client_public),
            not_before_unix: pq_leaf_start(),
            not_after_unix,
            ml_dsa_87_signature: String::new(),
        },
        ca_private.as_slice(),
    )
    .unwrap();
    let (gateway_private, gateway_public) = generate_ml_dsa_87_keypair().unwrap();
    let gateway_certificate = certificate(
        "gateway",
        PqCertificateRole::Gateway,
        GATEWAY_KEY,
        &gateway_public,
        gateway_private.as_slice(),
    );
    PqFixture {
        client_ca_public_key: ca_public,
        client_certificate,
        client_private_key: client_private.to_vec(),
        gateway_certificate,
        gateway_private_key: gateway_private.to_vec(),
    }
}
