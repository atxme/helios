//! The real Orion client against the real gateway handler. The only file
//! that needs the `orion-core` dev-dependency (CRATE-REORGANIZATION §7).

use super::super::*;
use super::fixtures::*;
use super::generation_limits::NetworkConfigEnvironment;
use aether::TunnelState;
use orion_core::backend::{EventSink, HandshakeReading, VpnBackend, VpnController};
use orion_core::events::{ClientEvent, PskKind};
use orion_core::ClientProfile;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::Duration;
use tokio::sync::Notify;

/// TLS material for the interoperability test.
///
/// One CA signs both leaves, exactly as the operator's does: the gateway
/// authenticates the client against it, and Orion pins the server
/// certificate as its trust anchor.
struct TestTls {
    ca_der: Vec<u8>,
    server: aether_key_negotiation::TlsIdentity,
    client_certificate: Vec<u8>,
    client_key: Vec<u8>,
}

fn test_tls() -> TestTls {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_key = KeyPair::generate().unwrap();
    let server_certificate = server_params.signed_by(&server_key, &ca_issuer).unwrap();

    let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_key = KeyPair::generate().unwrap();
    let client_certificate = client_params.signed_by(&client_key, &ca_issuer).unwrap();

    TestTls {
        ca_der: ca.der().to_vec(),
        server: aether_key_negotiation::TlsIdentity {
            certificate_chain: vec![server_certificate.der().to_vec(), ca.der().to_vec()],
            private_key: server_key.serialize_der(),
        },
        client_certificate: client_certificate.der().to_vec(),
        client_key: client_key.serialize_der(),
    }
}

/// Provides the client identity from memory, as the Windows store would.
struct TestIdentities(orion_core::key_negotiation::ClientIdentity);

#[async_trait::async_trait]
impl orion_core::key_negotiation::IdentityProvider for TestIdentities {
    async fn load(
        &self,
        _identity: &str,
    ) -> anyhow::Result<orion_core::key_negotiation::ClientIdentity> {
        Ok(orion_core::key_negotiation::ClientIdentity {
            certificate_chain: self.0.certificate_chain.clone(),
            private_key: self.0.private_key.clone(),
            pq_certificate: self.0.pq_certificate.clone(),
            pq_private_key: self.0.pq_private_key.clone(),
        })
    }
}

/// Records what Orion installs and exposes a fresh handshake only when the
/// test reports that both ends have observed one.
#[derive(Default)]
struct ClientDataPlane {
    mounted: StdMutex<Option<ClientProfile>>,
    polled_stale_handshake: Notify,
    fresh_handshake: AtomicBool,
}

#[async_trait::async_trait]
impl VpnBackend for ClientDataPlane {
    async fn up(&self, profile: &ClientProfile, _sink: &EventSink) -> Result<()> {
        profile.validate_for_data_plane()?;
        *self.mounted.lock().unwrap() = Some(profile.duplicate());
        Ok(())
    }

    async fn hold_traffic(&self, profile: &ClientProfile, _sink: &EventSink) -> Result<()> {
        profile.validate_for_data_plane()
    }

    async fn down(&self, _sink: &EventSink) -> Result<()> {
        self.mounted.lock().unwrap().take();
        Ok(())
    }

    async fn rekey_peer(&self, _profile: &ClientProfile, _sink: &EventSink) -> Result<()> {
        panic!("initial negotiation must not rekey an existing session")
    }

    async fn transfer_bytes(&self) -> Option<u64> {
        Some(0)
    }

    async fn last_handshake_age(&self) -> Option<Duration> {
        if self.fresh_handshake.load(Ordering::SeqCst) {
            return Some(Duration::ZERO);
        }
        self.polled_stale_handshake.notify_one();
        Some(Duration::from_secs(60))
    }

    fn take_pose_reference(&self) -> HandshakeReading {
        // The tunnel carries the stale handshake when the pose records its
        // reference; the fresh one comes later, through `last_handshake`.
        HandshakeReading::At(std::time::UNIX_EPOCH + Duration::from_secs(1_000))
    }

    async fn last_handshake(&self) -> Result<Option<std::time::SystemTime>> {
        let stale = std::time::UNIX_EPOCH + Duration::from_secs(1_000);
        if self.fresh_handshake.load(Ordering::SeqCst) {
            return Ok(Some(stale + Duration::from_secs(60)));
        }
        // Only a mounted tunnel is waiting for its handshake.
        if self.adapter_is_up() {
            self.polled_stale_handshake.notify_one();
        }
        Ok(Some(stale))
    }

    fn adapter_is_up(&self) -> bool {
        self.mounted.lock().unwrap().is_some()
    }

    fn kind(&self) -> &'static str {
        "interop-test"
    }
}

/// **The interoperability test**: the real gateway handler against the
/// real Orion client, over a real QUIC socket.
///
/// Unit tests on either side cannot show what matters here. The gateway
/// derives the PSK from the shared secret it encapsulated; Orion derives
/// it from the secret it decapsulated. Both call `derive_negotiated_psk`
/// with what they believe the transcript to be — and if those two beliefs
/// diverge by one field, both sides still succeed, install *different*
/// PSKs, and every WireGuard handshake fails afterwards with no error
/// pointing at the cause. Comparing the two values is the only way to
/// know they agree.
/// Both certificate shapes are exercised, because both are legal and the
/// gateway alone decides which it serves: self-signed while it carries no
/// trust domain, issued by `CA-PQ` once it does (ADR-008 §13.1). A client
/// that only ever met the first refuses every gateway an authority exists
/// for, and nothing below the wire would say so.
#[tokio::test]
async fn the_gateway_and_orion_derive_the_same_psk() {
    end_to_end_negotiation(
        GatewayLeaf::SelfSigned,
        ClientFamily::Ipv4,
        Connection::Commit,
    )
    .await;
}

#[tokio::test]
async fn the_gateway_and_orion_derive_the_same_psk_under_a_trust_domain() {
    end_to_end_negotiation(
        GatewayLeaf::IssuedByCaPq,
        ClientFamily::Ipv4,
        Connection::Commit,
    )
    .await;
}

/// The same exchange from an Orion that reaches the gateway over IPv6: an
/// IPv6-only uplink, or a profile naming a `[v6]:port` endpoint. The
/// listener is the one `heliosd` opens, so the IPv4 tests above prove it
/// still answers IPv4 and this one proves it now answers IPv6 too.
#[tokio::test]
async fn the_gateway_and_orion_derive_the_same_psk_over_ipv6() {
    end_to_end_negotiation(
        GatewayLeaf::SelfSigned,
        ClientFamily::Ipv6,
        Connection::Commit,
    )
    .await;
}

#[tokio::test]
async fn orion_preserves_the_wireguard_endpoint_on_a_separate_host() {
    end_to_end_negotiation(
        GatewayLeaf::SelfSigned,
        ClientFamily::Ipv4,
        Connection::SeparateWireGuardHost,
    )
    .await;
}

#[tokio::test]
async fn disconnecting_orion_before_a_fresh_handshake_rolls_back_the_gateway_candidate() {
    end_to_end_negotiation(
        GatewayLeaf::SelfSigned,
        ClientFamily::Ipv4,
        Connection::DisconnectBeforeHandshake,
    )
    .await;
}

/// A commit refused because the floor cannot be persisted: the server removes
/// the candidate from the data plane (V5 spec §11.2, §11.3).
#[tokio::test]
async fn a_commit_that_cannot_persist_the_floor_removes_the_candidate() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("network.toml");
    std::fs::write(&path, "peers = [").expect("unreadable network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    end_to_end_negotiation(
        GatewayLeaf::SelfSigned,
        ClientFamily::Ipv4,
        Connection::FloorNotPersisted,
    )
    .await;
}

/// The address family Orion reaches the dual-stack listener on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientFamily {
    Ipv4,
    Ipv6,
}

impl ClientFamily {
    /// The endpoint string a profile would carry for this family.
    fn endpoint(self, port: u16) -> String {
        match self {
            Self::Ipv4 => format!("127.0.0.1:{port}"),
            Self::Ipv6 => format!("[::1]:{port}"),
        }
    }
}

/// Which authority signs the leaf the gateway serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatewayLeaf {
    SelfSigned,
    IssuedByCaPq,
}

/// Characterizes the window between the revocation of the gateway identity
/// and the restart of the daemon (rotation specification §10.2): the running
/// listener keeps the identity it read at startup and nothing on the way to the
/// commit reads the gateway revocation or the installed replacement, so a
/// workstation that has received neither still negotiates.
///
/// This records what the gateway does, not what it should do: whoever makes it
/// refuse changes this test and §10.2 with it.
#[tokio::test]
async fn a_running_gateway_still_negotiates_after_its_identity_is_revoked() {
    negotiate_past_a_revocation(
        "a_running_gateway_still_negotiates_after_its_identity_is_revoked",
        false,
        Cut::Never,
    )
    .await;
}

/// The same once the emergency replacement is installed in the registry, which
/// is where the operator's gesture leaves the gateway until its restart.
#[tokio::test]
async fn a_running_gateway_still_negotiates_once_the_replacement_is_installed() {
    negotiate_past_a_revocation(
        "a_running_gateway_still_negotiates_once_the_replacement_is_installed",
        true,
        Cut::Never,
    )
    .await;
}

/// ECA-57: the operator's « couper maintenant » ends that window.
#[tokio::test]
async fn a_revoked_gateway_whose_negotiations_are_cut_answers_nobody() {
    negotiate_past_a_revocation(
        "a_revoked_gateway_whose_negotiations_are_cut_answers_nobody",
        true,
        Cut::BeforeTheRequest,
    )
    .await;
}

/// The same for a negotiation already waiting for its handshake.
#[tokio::test]
async fn a_negotiation_in_progress_when_the_operator_cuts_does_not_commit() {
    negotiate_past_a_revocation(
        "a_negotiation_in_progress_when_the_operator_cuts_does_not_commit",
        false,
        Cut::BeforeTheCommit,
    )
    .await;
}

/// When the operator cuts the negotiations of the revoked gateway.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cut {
    Never,
    BeforeTheRequest,
    BeforeTheCommit,
}

async fn negotiate_past_a_revocation(test: &str, replaced: bool, cut: Cut) {
    use aether::certificates::encoding::DerCertificate;
    use aether::key_negotiation::PqCertificateRole;
    use helios_api::certificates::GatewayIdentityHandler as _;
    use std::os::unix::fs::PermissionsExt as _;

    // `start` reads process-wide variables and records its served leaves once.
    if !super::wiring::in_child(&format!("key_negotiation::tests::interop::{test}")) {
        return;
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let gateway_wg = aether::wg::generate_keypair().unwrap();
    let client_wg = aether::wg::generate_keypair().unwrap();
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().unwrap();
    let (client_pq_private, client_pq_public) = generate_ml_dsa_87_keypair().unwrap();
    let client_pq_certificate = certificate(
        "orion",
        PqCertificateRole::Client,
        &client_wg.public_key,
        &client_pq_public,
        ca_private.as_slice(),
    );
    let (gateway_pq_private, gateway_pq_public) = generate_ml_dsa_87_keypair().unwrap();
    let gateway_pq_certificate = certificate(
        "localhost",
        PqCertificateRole::Gateway,
        &gateway_wg.public_key,
        &gateway_pq_public,
        ca_private.as_slice(),
    );
    let tls = test_tls();
    let gateway_tls_leaf = tls.server.certificate_chain[0].clone();

    // The files a dry-run start reads in place of the sealed identity.
    let directory = tempfile::tempdir().expect("temporary directory");
    let key = directory.path().join("dev-key.json");
    let stored = StoredPrivateIdentity {
        tls_private_key: engine.encode(&tls.server.private_key),
        pq_private_key: engine.encode(gateway_pq_private.as_slice()),
    };
    std::fs::write(&key, serde_json::to_vec(&stored).expect("identity")).expect("dev key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("mode");
    for (anchor, bytes) in [
        (CLIENT_CA_PATH, tls.ca_der.clone()),
        (CLIENT_PQ_CA_PATH, ca_public.to_vec()),
    ] {
        let name = std::path::Path::new(anchor).file_name().expect("file name");
        std::fs::write(directory.path().join(name), bytes).expect("client anchor");
    }
    std::env::set_var("HELIOS_KEY_NEGO_DEV_KEY_DER", &key);
    std::env::set_var("HELIOS_TEST_LISTENER_ANCHORS", directory.path());

    let mut state = crate::certificates::tests::state();
    let mut gateway = super::server_startup::gateway_state();
    gateway.trust_domain_id = state.trust_domain_id;
    gateway.gateway_wg_public_key =
        aether::certificates::encoding::WireGuardKey::parse(&gateway_wg.public_key).unwrap();
    gateway.server_name = "localhost".into();
    gateway.current_ca_public_key =
        aether::certificates::encoding::MlDsa87PublicKey::new(ca_public.clone()).unwrap();
    gateway.active_gateway_tls_certificate =
        DerCertificate::new(gateway_tls_leaf.clone()).expect("TLS leaf");
    gateway.active_gateway_certificate = gateway_pq_certificate.clone();
    state.gateway = gateway;
    let registry = Arc::new(tokio::sync::Mutex::new(
        helios_provisioning::certificates::CertificateRegistry::bootstrap(
            directory.path().join("certificates.json"),
            state,
        )
        .expect("registry"),
    ));

    let port = std::net::UdpSocket::bind("[::]:0")
        .or_else(|_| std::net::UdpSocket::bind("0.0.0.0:0"))
        .and_then(|socket| socket.local_addr())
        .expect("a free port")
        .port();
    let mut network = NetworkConfig {
        wg_private_key: gateway_wg.private_key.duplicate(),
        key_negotiation_port: Some(port),
        ..NetworkConfig::default()
    };
    network.peers.push(aether::WgPeer {
        name: "orion".into(),
        public_key: client_wg.public_key.clone(),
        address: "100.64.1.2/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: None,
        key_negotiation_certificate_sha256: Some(
            aether_key_negotiation::certificate_fingerprint_der(&tls.client_certificate),
        ),
        key_negotiation_pq_certificate_sha256: Some(client_pq_certificate.fingerprint().unwrap()),
        minimum_key_negotiation_mode: Some(ProtectionMode::MlKem),
        admission_id: None,
        persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    });
    let (plane, psk_tx, handshake_tx) = TestDataPlane::spawn();
    let handler = start(
        Arc::new(RwLock::new(network)),
        psk_tx,
        helios_api::AdmissionEpochs::default(),
        handshake_tx,
        Arc::new(RwLock::new(Vec::new())),
        Some(Arc::clone(&registry)),
        &BootDecision::Disabled,
        true,
        CeilingFeed::of(&helios_api::ConsoleFeeds::default()),
        None,
    )
    .await
    .expect("start")
    .expect("a listener");

    // As the daemon builds it.
    let service = crate::daemon::certificate_service(Arc::clone(&registry), &handler);
    assert!(
        service.cut_negotiations().await.is_err(),
        "the identity in service is still the right one"
    );

    // The revocation, applied to the registry this listener was started on,
    // followed by the daemon's own sweep.
    let now = unix_time_now().expect("clock");
    {
        let mut registry = registry.lock().await;
        let serving = registry.state().gateway.clone();
        let tls_fingerprint = serving.active_tls_fingerprint();
        let pq_fingerprint = serving.active_pq_fingerprint().expect("active PQ leaf");
        let replacement = replaced.then(|| {
            emergency_replacement(&serving, ca_private.as_slice(), now)
                .expect("sign the replacement")
        });
        let named = replacement
            .as_ref()
            .map(|replacement| replacement.fingerprint().expect("fingerprint"));
        let mut revocation = crate::certificates::tests::gateway_revocation(
            registry.state(),
            &ca_private,
            serving.revocation_epoch + 1,
            pq_fingerprint,
        );
        revocation.revoked_tls_not_after = revocation.revoked_pq_not_after;
        revocation.revoked_tls_fingerprint = Some(tls_fingerprint);
        revocation.replacement_transition_fingerprint = named;
        let revoked = registry
            .revoke_gateway(&revocation, now)
            .expect("revocation");
        assert!(revoked.hit && revoked.remembered);
        assert!(registry.state().gateway.revoked);
        assert!(served_identity_slot(Some(&registry.state().gateway), now).is_err());
        if let Some(replacement) = replacement {
            registry
                .install_gateway_transition(&replacement, now)
                .expect("install the replacement");
            let installed = &registry.state().gateway;
            assert!(!installed.revoked);
            assert_ne!(installed.active_tls_fingerprint(), tls_fingerprint);
        }
    }
    service.maintain(now).await.expect("sweep");
    if cut == Cut::BeforeTheRequest {
        service.cut_negotiations().await.expect("cut");
    }

    // A workstation that has received nothing: the profile and pins of before.
    let identities = TestIdentities(orion_core::key_negotiation::ClientIdentity {
        certificate_chain: vec![tls.client_certificate.clone()],
        private_key: tls.client_key.clone(),
        pq_certificate: serde_json::to_vec(&client_pq_certificate).unwrap(),
        pq_private_key: client_pq_private.to_vec(),
    });
    let profile = ClientProfile {
        name: "orion".into(),
        endpoint: ClientFamily::Ipv4.endpoint(51820),
        private_key: client_wg.private_key.duplicate(),
        peer_public_key: gateway_wg.public_key.clone(),
        address: Some("100.64.1.2/32".into()),
        key_negotiation: Some(orion_core::KeyNegotiationSettings {
            mode: ProtectionMode::MlKem,
            minimum_mode: ProtectionMode::MlKem,
            endpoint: ClientFamily::Ipv4.endpoint(port),
            server_name: "localhost".into(),
            gateway_ca_der: engine.encode(&tls.ca_der),
            gateway_pq_certificate: engine
                .encode(serde_json::to_vec(&gateway_pq_certificate).unwrap()),
            identity: "orion".into(),
            // The anchor the gateway leaf chains to; the other fields only
            // shape the block as an enrolled profile carries it.
            trust: Some(orion_core::TrustMaterial {
                trust_domain_id: "01010101010101010101010101010101".into(),
                ca_epoch: 1,
                ca_pq_public_key: engine.encode(&ca_public),
                ca_tls_epoch: 1,
                client_tls_ca_der: engine.encode(&tls.ca_der),
                client_generation: 1,
                astra_authority_url: "https://astra.helios.local".into(),
                webauthn_rp_id: "astra.helios.local".into(),
                astra_policy_fingerprint: "11".repeat(32),
                credential_registry_epoch: 1,
                astra_credential_bindings: Vec::new(),
                astra_service_key_epoch: 1,
                astra_service_public_key: engine.encode(&ca_public),
                active_gateway_identity_epoch: 1,
                gateway_decision_epoch: 1,
            }),
        }),
        ..ClientProfile::default()
    };
    let backend = Arc::new(ClientDataPlane::default());
    let controller =
        VpnController::new(backend.clone()).with_key_negotiation_identities(Arc::new(identities));
    let (send_event, mut events) = mpsc::unbounded_channel();
    let sink: EventSink = Arc::new(move |event| {
        let _ = send_event.send(event);
    });
    controller.connect(profile, sink).await;
    let posed = tokio::time::timeout(
        Duration::from_secs(if cut == Cut::BeforeTheRequest { 3 } else { 10 }),
        backend.polled_stale_handshake.notified(),
    )
    .await;
    if cut == Cut::BeforeTheRequest {
        assert!(posed.is_err(), "no PSK is negotiated");
        assert!(handler.transactions.lock().await.active.is_empty());
        return;
    }
    posed.expect("Orion installs the PSK negotiated under the withdrawn leaf");
    if cut == Cut::BeforeTheCommit {
        service.cut_negotiations().await.expect("cut");
    }
    plane.handshake_happens().await;
    backend.fresh_handshake.store(true, Ordering::SeqCst);
    if cut == Cut::BeforeTheCommit {
        // The candidate is rolled back rather than committed.
        tokio::time::timeout(Duration::from_secs(10), async {
            while !handler.transactions.lock().await.active.is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the refused transaction ends");
        let mut transactions = handler.transactions.lock().await;
        assert!(!matches!(
            transactions.slot(&client_wg.public_key).state,
            SlotState::Committed(_)
        ));
        while let Ok(event) = events.try_recv() {
            assert!(!matches!(
                event,
                ClientEvent::StateChanged {
                    state: TunnelState::Up,
                }
            ));
        }
        return;
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.recv().await.expect("Orion state event") {
                ClientEvent::StateChanged {
                    state: TunnelState::Up,
                } => break,
                ClientEvent::Error { message } => panic!("Orion failed: {message}"),
                _ => {}
            }
        }
    })
    .await
    .expect("the running gateway commits under the leaf it read at startup");
    let mut transactions = handler.transactions.lock().await;
    assert!(matches!(
        transactions.slot(&client_wg.public_key).state,
        SlotState::Committed(_)
    ));
}

/// The emergency replacement of both leaves of `serving`, signed as the
/// authority signs it.
pub(super) fn emergency_replacement(
    serving: &aether::certificates::state::GatewayCertificateState,
    ca_private: &[u8],
    now: u64,
) -> Result<
    aether::certificates::gateway::GatewayIdentityTransition,
    aether::certificates::CertificateError,
> {
    use aether::certificates::encoding::{DerCertificate, MlDsa87Signature};

    let (_, pq_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let pq = certificate(
        &serving.server_name,
        aether::key_negotiation::PqCertificateRole::Gateway,
        &serving.gateway_wg_public_key.to_base64(),
        &pq_public,
        ca_private,
    );
    aether::certificates::gateway::GatewayIdentityTransition {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: serving.trust_domain_id,
        ca_epoch: serving.ca_epoch,
        gateway_identity_epoch: serving.active_gateway_identity_epoch + 1,
        gateway_wg_public_key: serving.gateway_wg_public_key,
        server_name: serving.server_name.clone(),
        active_gateway_tls_certificate_fingerprint: serving.active_tls_fingerprint(),
        next_gateway_tls_certificate: Some(DerCertificate::new(server_leaf(&serving.server_name))?),
        active_gateway_certificate_fingerprint: serving.active_pq_fingerprint()?,
        next_gateway_certificate: Some(pq),
        window: aether::certificates::window::TransitionWindow {
            not_before: now,
            activation_at: now + 1_000,
            not_after: now + 2_000,
        },
        reason: aether::certificates::authority::RotationReason::EmergencyReplacement,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(ca_private)
}

/// A self-signed TLS leaf a gateway may install.
fn server_leaf(name: &str) -> Vec<u8> {
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().der().to_vec()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Connection {
    Commit,
    SeparateWireGuardHost,
    DisconnectBeforeHandshake,
    /// The handshake is proven, then persisting the floor fails.
    FloorNotPersisted,
}

async fn end_to_end_negotiation(leaf: GatewayLeaf, family: ClientFamily, scenario: Connection) {
    use aether::key_negotiation::PqCertificateRole;

    let gateway_wg = aether::wg::generate_keypair().unwrap();
    let client_wg = aether::wg::generate_keypair().unwrap();

    // PQ identities bound to those WireGuard keys, as the operator CA
    // issues them.
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().unwrap();
    let (client_pq_private, client_pq_public) = generate_ml_dsa_87_keypair().unwrap();
    let client_pq_certificate = certificate(
        "orion",
        PqCertificateRole::Client,
        &client_wg.public_key,
        &client_pq_public,
        ca_private.as_slice(),
    );
    let (gateway_pq_private, gateway_pq_public) = generate_ml_dsa_87_keypair().unwrap();
    let gateway_pq_certificate = match leaf {
        // Issuer **is** subject: the pinned bytes are the whole of the
        // trust, with no anchor above them.
        GatewayLeaf::SelfSigned => self_signed_gateway_certificate(
            "localhost",
            &gateway_wg.public_key,
            &gateway_pq_public,
            gateway_pq_private.as_slice(),
        ),
        GatewayLeaf::IssuedByCaPq => certificate(
            "localhost",
            PqCertificateRole::Gateway,
            &gateway_wg.public_key,
            &gateway_pq_public,
            ca_private.as_slice(),
        ),
    };

    let tls = test_tls();
    let mut network = NetworkConfig::default();
    network.peers.push(aether::WgPeer {
        name: "orion".into(),
        public_key: client_wg.public_key.clone(),
        address: "100.64.1.2/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: None,
        key_negotiation_certificate_sha256: Some(
            aether_key_negotiation::certificate_fingerprint_der(&tls.client_certificate),
        ),
        key_negotiation_pq_certificate_sha256: Some(client_pq_certificate.fingerprint().unwrap()),
        // Below the negotiated mode, the commit has a floor to persist.
        minimum_key_negotiation_mode: Some(if scenario == Connection::FloorNotPersisted {
            ProtectionMode::StaticPsk
        } else {
            ProtectionMode::MlKem
        }),
        admission_id: None,
        persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    });

    // Captures what the gateway actually installs on its data plane, and
    // lets the test say when the peer handshakes.
    let (plane, psk_tx, handshake_tx) = TestDataPlane::spawn();

    let handler = Arc::new(GatewayHandler {
        network: Arc::new(RwLock::new(network)),
        psk_tx,
        admission_epochs: helios_api::AdmissionEpochs::default(),
        handshake_tx,
        gateway_public_key: gateway_wg.public_key.clone(),
        client_pq_ca_public_key: ca_public.clone(),
        registry: None,
        gateway_pq_certificate: gateway_pq_certificate.clone(),
        served_certificate_fingerprint: gateway_pq_certificate.fingerprint().unwrap(),
        gateway_pq_private_key: Zeroizing::new(gateway_pq_private.to_vec()),
        static_psks: RwLock::new(HashMap::new()),
        retired: std::sync::Mutex::default(),
        cut: Default::default(),
        transactions: Arc::new(Mutex::new(TransactionState::default())),
        slot_projection: std::sync::Mutex::new(Vec::new()),
        rotations: RotationLog::default(),
        ceiling: helios_api::CeilingBlocks::default(),
        started: std::time::Instant::now(),
    });

    // The listener `start` opens, not a loopback-only stand-in.
    let (server, families) = aether_key_negotiation::dual_stack_server_endpoint(
        0,
        &tls.server,
        std::slice::from_ref(&tls.ca_der),
    )
    .unwrap();
    if family == ClientFamily::Ipv6 {
        // Without IPv6 there is nothing to prove, and nothing must pass as if
        // it had been proven: the skip is named on stderr.
        if let ListenFamilies::Ipv4Only { reason } = &families {
            eprintln!("SKIPPED: the listener serves IPv4 only on this host ({reason})");
            return;
        }
        if let Err(error) = std::net::UdpSocket::bind("[::1]:0") {
            eprintln!("SKIPPED: [::1] cannot be bound on this host ({error})");
            return;
        }
    }
    let address = server.local_addr().unwrap();
    let served = tokio::spawn(aether_key_negotiation::serve(server, handler.clone()));

    // From here on, everything runs through the client Orion actually
    // ships — same module, same code path as a real connection.
    let identities = TestIdentities(orion_core::key_negotiation::ClientIdentity {
        certificate_chain: vec![tls.client_certificate.clone()],
        private_key: tls.client_key.clone(),
        pq_certificate: serde_json::to_vec(&client_pq_certificate).unwrap(),
        pq_private_key: client_pq_private.to_vec(),
    });
    let wireguard_endpoint = if scenario == Connection::SeparateWireGuardHost {
        "127.0.0.2:51820".to_string()
    } else {
        family.endpoint(51820)
    };
    let profile = ClientProfile {
        name: "orion".into(),
        endpoint: wireguard_endpoint.clone(),
        private_key: client_wg.private_key.duplicate(),
        peer_public_key: gateway_wg.public_key.clone(),
        address: Some("100.64.1.2/32".into()),
        key_negotiation: Some(orion_core::KeyNegotiationSettings {
            mode: ProtectionMode::MlKem,
            minimum_mode: ProtectionMode::MlKem,
            endpoint: family.endpoint(address.port()),
            server_name: "localhost".into(),
            gateway_ca_der: base64::engine::general_purpose::STANDARD.encode(&tls.ca_der),
            gateway_pq_certificate: base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(&gateway_pq_certificate).unwrap()),
            identity: "orion".into(),
            // Only the `CA-PQ` anchor is read on this path; the rest of
            // the block belongs to renewal, which this test does not
            // reach. Filled with well-formed placeholders rather than
            // left out, so the shape stays the one a real profile has.
            trust: match leaf {
                GatewayLeaf::SelfSigned => None,
                GatewayLeaf::IssuedByCaPq => Some(orion_core::TrustMaterial {
                    trust_domain_id: "00112233445566778899aabbccddeeff".into(),
                    ca_epoch: 1,
                    ca_pq_public_key: base64::engine::general_purpose::STANDARD.encode(&ca_public),
                    ca_tls_epoch: 1,
                    client_tls_ca_der: base64::engine::general_purpose::STANDARD
                        .encode(&tls.ca_der),
                    client_generation: 1,
                    astra_authority_url: "https://astra.helios.local".into(),
                    webauthn_rp_id: "astra.helios.local".into(),
                    astra_policy_fingerprint: "11".repeat(32),
                    credential_registry_epoch: 1,
                    astra_credential_bindings: Vec::new(),
                    astra_service_key_epoch: 1,
                    astra_service_public_key: base64::engine::general_purpose::STANDARD
                        .encode(&ca_public),
                    active_gateway_identity_epoch: 1,
                    gateway_decision_epoch: 1,
                }),
            },
        }),
        ..ClientProfile::default()
    };

    let backend = Arc::new(ClientDataPlane::default());
    let controller =
        VpnController::new(backend.clone()).with_key_negotiation_identities(Arc::new(identities));
    let (send_event, mut events) = mpsc::unbounded_channel();
    let sink: EventSink = Arc::new(move |event| {
        let _ = send_event.send(event);
    });
    controller.connect(profile, sink.clone()).await;
    tokio::time::timeout(
        Duration::from_secs(10),
        backend.polled_stale_handshake.notified(),
    )
    .await
    .expect("Orion installs a PSK and polls its WireGuard backend");
    assert_eq!(controller.state(), TunnelState::Connecting);
    assert!(controller.adapter_is_up());
    let transaction_id = {
        let mut state = handler.transactions.lock().await;
        let SlotState::Preparing { transaction_id, .. } = &state.slot(&client_wg.public_key).state
        else {
            panic!("a stale handshake may not commit the candidate");
        };
        *transaction_id
    };

    // The gateway installs before answering: its value is already here.
    let writes = plane.writes().await;
    let [Some(gateway_psk)] = writes.as_slice() else {
        panic!("expected one gateway PSK installation before the response");
    };
    {
        let mounted = backend.mounted.lock().unwrap();
        let mounted = mounted.as_ref().expect("Orion installed a PSK");
        assert_eq!(mounted.endpoint, wireguard_endpoint);
        assert!(mounted.preshared_key_is_negotiated);
        let client_psk = mounted.preshared_key.as_ref().expect("ML-KEM yields a PSK");
        assert!(
            client_psk.expose() == gateway_psk,
            "both ends must derive the same PSK"
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(client_psk.expose())
                .unwrap()
                .len(),
            32
        );
    }

    if scenario == Connection::DisconnectBeforeHandshake {
        controller.disconnect(sink).await.expect("disconnect Orion");
        assert_eq!(controller.state(), TunnelState::Down);
        assert!(!controller.adapter_is_up());
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    &handler
                        .transactions
                        .lock()
                        .await
                        .slot(&client_wg.public_key)
                        .state,
                    SlotState::Empty
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dropping the pending QUIC session rolls back the gateway");
        assert!(matches!(plane.writes().await.as_slice(), [Some(_), None]));
        served.abort();
        return;
    }

    // What a real client does between the response and the confirmation:
    // mount the tunnel with the candidate PSK and handshake. The gateway
    // reads that handshake back and it is the only proof in the exchange
    // that involves the peer's WireGuard private key.
    plane.handshake_happens().await;
    backend.fresh_handshake.store(true, Ordering::SeqCst);
    if scenario == Connection::FloorNotPersisted {
        // The peer had no PSK: rolling back writes none over the candidate.
        tokio::time::timeout(Duration::from_secs(10), async {
            while plane.writes().await.len() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the server removes the candidate after the refused commit");
        assert!(matches!(plane.writes().await.as_slice(), [Some(_), None]));
        let mut state = handler.transactions.lock().await;
        let slot = state.slot(&client_wg.public_key);
        assert!(matches!(slot.state, SlotState::Empty));
        drop(state);
        assert_eq!(
            handler.network.read().await.peers[0].minimum_key_negotiation_mode,
            Some(ProtectionMode::StaticPsk)
        );
        controller.disconnect(sink).await.expect("disconnect Orion");
        served.abort();
        return;
    }
    let mut protection = None;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.recv().await.expect("Orion state event") {
                ClientEvent::StateChanged {
                    state: TunnelState::Up,
                } => break,
                ClientEvent::Protection { psk } => protection = Some(psk),
                ClientEvent::Error { message } => panic!("Orion failed: {message}"),
                _ => {}
            }
        }
    })
    .await
    .expect("Orion declares the tunnel up after the gateway's commit");
    assert_eq!(protection, Some(PskKind::MlKem));
    assert_eq!(controller.state(), TunnelState::Up);
    assert_eq!(controller.mounted_profile().await.as_deref(), Some("orion"));
    let mut state = handler.transactions.lock().await;
    let SlotState::Committed(committed) = &state.slot(&client_wg.public_key).state else {
        panic!("the gateway commits the transaction Orion confirms");
    };
    assert_eq!(committed.transaction_id, transaction_id);

    served.abort();
}
