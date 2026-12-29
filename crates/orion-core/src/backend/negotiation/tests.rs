use super::*;
use crate::backend::dryrun::DryRunBackend;
use crate::backend::slot_renewal::rekey_and_await_proof;
use crate::key_negotiation::{ClientIdentity, IdentityProvider};
use aether::key_negotiation::{
    PqCertificate, PqCertificateRole, ProtectionMode, PQ_CERTIFICATE_VERSION,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::collections::VecDeque;
use std::sync::Mutex as StdMutex;
use tokio::time::Instant;

fn profile() -> ClientProfile {
    let gateway = STANDARD.encode([7; 32]);
    // Only the decoded shape is needed here. The protected store refuses
    // before Orion opens a socket or validates the gateway's response.
    let leaf = PqCertificate {
        version: PQ_CERTIFICATE_VERSION,
        serial: [1; 16],
        subject: "gateway.example".into(),
        issuer: "gateway.example".into(),
        role: PqCertificateRole::Gateway,
        wireguard_public_key: gateway.clone(),
        ml_dsa_87_public_key: String::new(),
        not_before_unix: 1,
        not_after_unix: 2,
        ml_dsa_87_signature: String::new(),
    };
    ClientProfile {
        name: "protected-profile".into(),
        endpoint: "gateway.example:51820".into(),
        private_key: STANDARD.encode([9; 32]).into(),
        peer_public_key: gateway,
        key_negotiation: Some(crate::KeyNegotiationSettings {
            mode: ProtectionMode::MlKem,
            minimum_mode: ProtectionMode::MlKem,
            endpoint: "GATEWAY.example.:51821".into(),
            server_name: "gateway.example".into(),
            gateway_ca_der: STANDARD.encode(b"fixture CA"),
            gateway_pq_certificate: STANDARD.encode(serde_json::to_vec(&leaf).unwrap()),
            identity: "sealed-client".into(),
            trust: None,
        }),
        ..ClientProfile::default()
    }
}

/// [`profile`], whose gateway asks no resolver.
fn literal_profile() -> ClientProfile {
    let mut profile = profile();
    profile.endpoint = "127.0.0.1:51820".into();
    profile
        .key_negotiation
        .as_mut()
        .expect("a negotiated profile")
        .endpoint = "127.0.0.1:51821".into();
    profile
}

struct RefusingIdentities {
    failures: StdMutex<VecDeque<&'static str>>,
    calls: StdMutex<Vec<Instant>>,
}

impl RefusingIdentities {
    fn new(failures: impl IntoIterator<Item = &'static str>) -> Self {
        Self {
            failures: StdMutex::new(failures.into_iter().collect()),
            calls: StdMutex::default(),
        }
    }
}

#[async_trait]
impl IdentityProvider for RefusingIdentities {
    async fn load(&self, identity: &str) -> anyhow::Result<ClientIdentity> {
        assert_eq!(identity, "sealed-client");
        self.calls.lock().unwrap().push(Instant::now());
        let refusal = self
            .failures
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected identity load");
        Err(anyhow::anyhow!(refusal))
    }
}

#[tokio::test(start_paused = true)]
async fn temporary_identity_failures_reach_every_attempt() {
    let identities = RefusingIdentities::new(["store busy", "file locked", "store still busy"]);
    let backend: Arc<dyn VpnBackend> = Arc::new(dryrun::DryRunBackend::default());
    let installed = Mutex::new(None);
    let lost = Arc::new(AtomicBool::new(false));
    let sink: EventSink = Arc::new(|_| {});
    let start = Instant::now();
    let error = connect_with_key_negotiation(
        &backend,
        &literal_profile(),
        &sink,
        Some(&identities),
        &installed,
        &lost,
    )
    .await
    .unwrap_err();

    assert_eq!(
        *identities.calls.lock().unwrap(),
        [
            start,
            start + KEY_NEGOTIATION_RETRY_DELAY,
            start + 2 * KEY_NEGOTIATION_RETRY_DELAY,
        ]
    );
    assert_eq!(Instant::now(), start + 2 * KEY_NEGOTIATION_RETRY_DELAY);
    assert_eq!(error.root_cause().to_string(), "store still busy");
    assert!(installed.lock().await.is_none());
    assert!(!backend.adapter_is_up());
}

#[tokio::test(start_paused = true)]
async fn a_terminal_error_on_the_retry_stops_before_the_third_attempt() {
    let identities = RefusingIdentities::new(["store busy", "invalid PKCS#8 private key"]);
    let backend: Arc<dyn VpnBackend> = Arc::new(dryrun::DryRunBackend::default());
    let sink: EventSink = Arc::new(|_| {});
    let start = Instant::now();
    let error = connect_with_key_negotiation(
        &backend,
        &literal_profile(),
        &sink,
        Some(&identities),
        &Mutex::new(None),
        &Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap_err();

    assert_eq!(
        *identities.calls.lock().unwrap(),
        [start, start + KEY_NEGOTIATION_RETRY_DELAY]
    );
    assert_eq!(Instant::now(), start + KEY_NEGOTIATION_RETRY_DELAY);
    assert_eq!(error.root_cause().to_string(), "invalid PKCS#8 private key");
    assert!(!backend.adapter_is_up());
}

#[tokio::test]
async fn wireguard_endpoint_errors_precede_identity_access() {
    let identities = RefusingIdentities::new([]);
    for (endpoint, expected) in [
        ("gateway.example:0", "port UDP absent ou nul"),
        ("different-host-without-a-port", "invalide"),
    ] {
        let mut profile = profile();
        profile.endpoint = endpoint.into();
        let backend: Arc<dyn VpnBackend> = Arc::new(dryrun::DryRunBackend::default());
        let sink: EventSink = Arc::new(|_| {});
        let error = prepare_attempt(
            &backend,
            &profile,
            &identities,
            &sink,
            &NegotiationProgress::default().holding_traffic_first(true),
            &mut None,
        )
        .await
        .err()
        .expect("endpoint rejected");
        assert!(!backend.adapter_is_up());
        let detail = format!("{error:#}");
        assert!(detail.contains(endpoint), "{detail}");
        assert!(detail.contains(expected), "{detail}");
    }
    assert!(identities.calls.lock().unwrap().is_empty());
}

/// An unknown gateway certificate is final, except while the gateway may have
/// switched to its next one ahead of this clock: that window is retried like a
/// network error.
#[test]
fn a_certificate_refusal_is_retried_only_inside_the_rotation_window() {
    use crate::key_negotiation::{GatewayRotationWindow, GatewayTrustRevoked};

    for refusal in [
        "invalid peer certificate: UnknownIssuer",
        "received fatal alert: BadSignature",
        "invalid certificate",
    ] {
        let plain = anyhow::anyhow!(refusal.to_string());
        assert!(is_terminal_negotiation_error(&plain), "{refusal}");

        let inside = anyhow::anyhow!(refusal.to_string()).context(GatewayRotationWindow {
            activation_at: 1_000,
        });
        assert!(!is_terminal_negotiation_error(&inside), "{refusal}");
    }

    // The window excuses a refused certificate and nothing else.
    for cause in [
        "invalid PKCS#8 private key",
        "TLS configuration failed: bad client key",
        "peer did not present a certificate",
    ] {
        let flagged = anyhow::anyhow!(cause.to_string()).context(GatewayRotationWindow {
            activation_at: 1_000,
        });
        assert!(is_terminal_negotiation_error(&flagged), "{cause}");
    }

    // A revoked gateway is final whatever the window says.
    let revoked = anyhow::Error::new(GatewayTrustRevoked).context(GatewayRotationWindow {
        activation_at: 1_000,
    });
    assert!(is_terminal_negotiation_error(&revoked));
    // A network error stays retryable.
    assert!(!is_terminal_negotiation_error(&anyhow::anyhow!(
        "connection timed out"
    )));
}

/// A data plane whose WireGuard peer is known to the process only once `up`
/// has pinned its key. The reference is recorded at the pose, as the real
/// backend does: `up` reads a peer it updates in place, and `rekey_peer`
/// re-creates the peer, which drops its handshake. A candidate handshake, when
/// there is one, lands on the first live read after the pose.
#[derive(Default)]
struct PinnedPeerBackend {
    pinned: std::sync::atomic::AtomicBool,
    /// `true` = `up` leaves the peer unpinned (a data plane that refuses it).
    refuse_pin: std::sync::atomic::AtomicBool,
    handshake: StdMutex<Option<std::time::SystemTime>>,
    candidate_handshake: StdMutex<Option<std::time::SystemTime>>,
    pose_reference: StdMutex<Option<HandshakeReading>>,
}

impl PinnedPeerBackend {
    fn with_prior_handshake(prior: std::time::SystemTime) -> Self {
        Self {
            handshake: StdMutex::new(Some(prior)),
            ..Self::default()
        }
    }

    fn with_candidate_handshake(candidate: std::time::SystemTime) -> Self {
        Self {
            candidate_handshake: StdMutex::new(Some(candidate)),
            ..Self::default()
        }
    }

    fn reading(&self) -> HandshakeReading {
        match *self.handshake.lock().unwrap() {
            Some(at) => HandshakeReading::At(at),
            None => HandshakeReading::Never,
        }
    }
}

#[async_trait::async_trait]
impl VpnBackend for PinnedPeerBackend {
    async fn up(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        if self.refuse_pin.load(std::sync::atomic::Ordering::SeqCst) {
            *self.pose_reference.lock().unwrap() = Some(HandshakeReading::Unknown);
            return Ok(());
        }
        self.pinned.store(true, std::sync::atomic::Ordering::SeqCst);
        *self.pose_reference.lock().unwrap() = Some(self.reading());
        Ok(())
    }

    async fn hold_traffic(
        &self,
        _profile: &ClientProfile,
        _sink: &EventSink,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn down(&self, _sink: &EventSink) -> anyhow::Result<()> {
        Ok(())
    }

    async fn rekey_peer(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        // Re-creation: the new peer has no handshake.
        *self.handshake.lock().unwrap() = None;
        *self.pose_reference.lock().unwrap() = Some(HandshakeReading::Never);
        Ok(())
    }

    async fn transfer_bytes(&self) -> Option<u64> {
        None
    }

    async fn last_handshake_age(&self) -> Option<Duration> {
        None
    }

    async fn last_handshake(&self) -> anyhow::Result<Option<std::time::SystemTime>> {
        if let Some(candidate) = self.candidate_handshake.lock().unwrap().take() {
            *self.handshake.lock().unwrap() = Some(candidate);
        }
        Ok(*self.handshake.lock().unwrap())
    }

    fn take_pose_reference(&self) -> HandshakeReading {
        self.pose_reference
            .lock()
            .unwrap()
            .take()
            .unwrap_or(HandshakeReading::Unknown)
    }

    fn adapter_is_up(&self) -> bool {
        true
    }

    fn kind(&self) -> &'static str {
        "pinned-peer"
    }
}

/// D-56: an already-up interface carries a handshake from before this
/// process, and the peer is unpinned until `up`. The reference recorded at
/// the pose is that handshake, so it must not stand as proof.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_prior_handshake_on_an_up_interface_does_not_prove_the_pose() {
    let prior = std::time::SystemTime::now() - Duration::from_secs(30);
    let backend: Arc<dyn VpnBackend> = Arc::new(PinnedPeerBackend::with_prior_handshake(prior));
    let sink: EventSink = Arc::new(|_| {});
    let progress = NegotiationProgress::default();

    let proof = pose_and_await_proof(
        &backend,
        &profile(),
        &sink,
        &progress,
        Duration::from_secs(2),
    )
    .await;

    assert!(
        proof.is_err(),
        "the handshake from before the pose proved the candidate"
    );
}

/// D-56 (c): a first connection has no handshake at the pose, and the
/// candidate's own handshake proves the pose.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_first_connection_commits_on_the_candidate_handshake() {
    let backend: Arc<dyn VpnBackend> = Arc::new(PinnedPeerBackend::with_candidate_handshake(
        std::time::SystemTime::now(),
    ));
    let sink: EventSink = Arc::new(|_| {});
    let progress = NegotiationProgress::default();

    let proof = pose_and_await_proof(
        &backend,
        &profile(),
        &sink,
        &progress,
        Duration::from_secs(2),
    )
    .await;

    assert!(proof.is_ok(), "{proof:?}");
}

/// D-56 (d): an in-place renewal, the peer already pinned with the previous
/// PSK, proves the candidate with a handshake strictly later than the one the
/// pose found.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_renewal_commits_on_a_handshake_later_than_the_previous_one() {
    let previous = std::time::SystemTime::now() - Duration::from_secs(30);
    let backend = PinnedPeerBackend::with_prior_handshake(previous);
    *backend.candidate_handshake.lock().unwrap() = Some(std::time::SystemTime::now());
    let backend: Arc<dyn VpnBackend> = Arc::new(backend);
    let sink: EventSink = Arc::new(|_| {});
    let progress = NegotiationProgress::renewal();

    let proof = pose_and_await_proof(
        &backend,
        &profile(),
        &sink,
        &progress,
        Duration::from_secs(2),
    )
    .await;

    assert!(proof.is_ok(), "{proof:?}");
}

/// D-56 (b): when `up` leaves the peer unpinned, the reference is unknown, and
/// a handshake reported afterwards must not prove the pose.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn an_unknown_reference_fails_the_proof() {
    let backend = PinnedPeerBackend {
        refuse_pin: std::sync::atomic::AtomicBool::new(true),
        ..PinnedPeerBackend::default()
    };
    *backend.candidate_handshake.lock().unwrap() = Some(std::time::SystemTime::now());
    let backend: Arc<dyn VpnBackend> = Arc::new(backend);
    let sink: EventSink = Arc::new(|_| {});
    let progress = NegotiationProgress::default();

    let proof = pose_and_await_proof(
        &backend,
        &profile(),
        &sink,
        &progress,
        Duration::from_secs(2),
    )
    .await;

    assert!(proof.is_err(), "an unknown reference proved the pose");
}

/// D-56: the wait itself refuses an unknown reference, even when the data
/// plane serves a handshake that a known reference would accept.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn the_wait_refuses_an_unknown_reference_whatever_the_handshake() {
    let backend = Arc::new(DryRunBackend::default());
    let backend_trait: Arc<dyn VpnBackend> = backend.clone();
    backend.set_handshake_age(Some(Duration::ZERO));

    assert!(
        !wait_for_new_handshake(
            &backend_trait,
            HandshakeReading::Unknown,
            Duration::from_secs(2)
        )
        .await,
        "an unknown reference proved the pose"
    );
}

/// D-56: a dry-run negotiation confirms: the simulated pose records a fresh
/// peer, and the simulated handshake then proves it.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_dry_run_negotiation_confirms_its_pose() {
    let backend = Arc::new(DryRunBackend::default());
    backend.set_handshake_age(Some(Duration::from_secs(60)));
    let backend_trait: Arc<dyn VpnBackend> = backend.clone();
    let sink: EventSink = Arc::new(|_| {});
    let progress = NegotiationProgress::default();
    // The negotiated PSK the data plane must carry (ML-KEM profiles refuse a
    // pose without one).
    let negotiated = ClientProfile {
        preshared_key: Some(aether::SecretString::new("cHNr")),
        preshared_key_is_negotiated: true,
        // The dry run ignores the gateway's certificate; the fixture's is invalid.
        key_negotiation: None,
        endpoint: "203.0.113.10:51820".into(),
        ..profile()
    };

    let proof = pose_and_await_proof(
        &backend_trait,
        &negotiated,
        &sink,
        &progress,
        Duration::from_secs(5),
    )
    .await;

    assert!(proof.is_ok(), "{proof:?}");
}

/// D-56 (renewal): re-registering the peer drops its handshake, so a
/// handshake made with the previous PSK, present before the re-registration,
/// cannot prove the renewed PSK. Only one made after it does.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_re_registered_peer_proves_only_a_handshake_after_the_rekey() {
    let previous = std::time::SystemTime::now() - Duration::from_secs(30);
    let backend = PinnedPeerBackend::with_prior_handshake(previous);
    backend
        .pinned
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let backend: Arc<dyn VpnBackend> = Arc::new(backend);
    let sink: EventSink = Arc::new(|_| {});

    let proof =
        rekey_and_await_proof(&backend, &profile(), &sink, Duration::from_secs(2), None).await;

    assert!(
        proof.is_err(),
        "a handshake from before the re-registration proved the renewed PSK"
    );
}

/// D-56 (renewal, nominal): after the re-registration, the renewed PSK's own
/// handshake proves it.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_re_registered_peer_commits_on_its_own_handshake() {
    let previous = std::time::SystemTime::now() - Duration::from_secs(30);
    let backend = PinnedPeerBackend::with_prior_handshake(previous);
    backend
        .pinned
        .store(true, std::sync::atomic::Ordering::SeqCst);
    *backend.candidate_handshake.lock().unwrap() = Some(std::time::SystemTime::now());
    let backend: Arc<dyn VpnBackend> = Arc::new(backend);
    let sink: EventSink = Arc::new(|_| {});

    let proof =
        rekey_and_await_proof(&backend, &profile(), &sink, Duration::from_secs(2), None).await;

    assert!(proof.is_ok(), "{proof:?}");
}

/// D-56 (renewal): the reference re-registration records is `Never`, exactly,
/// whatever handshake the peer had before it.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_re_registration_records_a_never_reference() {
    let previous = std::time::SystemTime::now() - Duration::from_secs(30);
    let backend = PinnedPeerBackend::with_prior_handshake(previous);
    backend
        .pinned
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let sink: EventSink = Arc::new(|_| {});

    backend
        .rekey_peer(&profile(), &sink)
        .await
        .expect("the fixture re-registers");

    assert_eq!(backend.take_pose_reference(), HandshakeReading::Never);
}

/// D-56 (renewal): with the reference `Never`, a handshake older than the
/// one the peer held before the re-registration still proves the renewed PSK.
/// Against `At(previous)` it would not, so this tells the two apart.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_re_registered_peer_proves_with_a_handshake_older_than_the_previous_one() {
    let previous = std::time::SystemTime::now() - Duration::from_secs(30);
    let older = previous - Duration::from_secs(10);
    let backend = PinnedPeerBackend::with_prior_handshake(previous);
    backend
        .pinned
        .store(true, std::sync::atomic::Ordering::SeqCst);
    *backend.candidate_handshake.lock().unwrap() = Some(older);
    let backend: Arc<dyn VpnBackend> = Arc::new(backend);
    let sink: EventSink = Arc::new(|_| {});

    let proof =
        rekey_and_await_proof(&backend, &profile(), &sink, Duration::from_secs(2), None).await;

    assert!(proof.is_ok(), "{proof:?}");
}

/// D-197: a swallowed address is not tried, even first in the list, and the
/// gateway is refused only when no address is left.
#[test]
fn a_gateway_is_only_asked_at_the_addresses_its_tunnel_leaves_out() {
    let backend = DryRunBackend::default();
    let profile = literal_profile();
    let v6: SocketAddr = "[2001:db8:1::1]:51821".parse().unwrap();
    let v4: SocketAddr = "203.0.113.10:51821".parse().unwrap();
    let elsewhere: SocketAddr = "198.51.100.7:51820".parse().unwrap();
    let silent: EventSink = Arc::new(|_| {});
    let asked = |swallowed: &[SocketAddr], wireguard| {
        backend.swallow(&swallowed.iter().map(SocketAddr::ip).collect::<Vec<_>>());
        let gateway = Gateway {
            negotiation: vec![v6, v4],
            wireguard,
        };
        addresses_off_tunnel(&backend, &profile, &gateway, &silent)
            .map_err(|error| error.to_string())
    };
    let follows = || WireGuardTarget::FollowsNegotiation(51820);
    let resolved = || WireGuardTarget::Resolved(elsewhere);

    assert_eq!(asked(&[], follows()), Ok(vec![v6, v4]));
    assert_eq!(asked(&[v6], follows()), Ok(vec![v4]));
    assert_eq!(asked(&[v4], follows()), Ok(vec![v6]));
    let both = asked(&[v6, v4], follows()).expect_err("no way out");
    assert!(both.contains(&profile.allowed_ips), "{both}");
    assert_eq!(asked(&[v4], resolved()), Ok(vec![v6]));
    let other_host = asked(&[elsewhere], resolved()).expect_err("the tunnel cannot leave");
    assert!(other_host.contains("198.51.100.7"), "{other_host}");
}
