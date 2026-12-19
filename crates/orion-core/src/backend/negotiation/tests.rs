use super::*;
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
async fn temporary_identity_failures_reach_every_attempt_without_mounting() {
    let identities = RefusingIdentities::new(["store busy", "file locked", "store still busy"]);
    let backend: Arc<dyn VpnBackend> = Arc::new(dryrun::DryRunBackend::default());
    let installed = Mutex::new(None);
    let lost = Arc::new(AtomicBool::new(false));
    let sink: EventSink = Arc::new(|_| {});
    let start = Instant::now();
    let error = connect_with_key_negotiation(
        &backend,
        &profile(),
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
        &profile(),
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
        let error = prepare_attempt(&profile, &identities)
            .await
            .err()
            .expect("endpoint rejected");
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
/// has pinned its key, as the real backend does. The interface may already
/// carry a handshake from an earlier run (`prior`). A candidate handshake,
/// when there is one, completes only after the caller's first read following
/// `up`: the gateway holds the PSK before the client's handshake can use it.
#[derive(Default)]
struct PinnedPeerBackend {
    pinned: std::sync::atomic::AtomicBool,
    /// `true` = `up` leaves the peer unpinned (a data plane that refuses it).
    refuse_pin: std::sync::atomic::AtomicBool,
    reads_after_up: std::sync::atomic::AtomicUsize,
    handshake: StdMutex<Option<std::time::SystemTime>>,
    candidate_handshake: StdMutex<Option<std::time::SystemTime>>,
}

impl PinnedPeerBackend {
    fn with_prior_handshake(prior: std::time::SystemTime) -> Self {
        Self {
            handshake: StdMutex::new(Some(prior)),
            ..Self::default()
        }
    }
}

#[async_trait::async_trait]
impl VpnBackend for PinnedPeerBackend {
    async fn up(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        if !self.refuse_pin.load(std::sync::atomic::Ordering::SeqCst) {
            self.pinned.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        self.reads_after_up
            .store(0, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    async fn down(&self, _sink: &EventSink) -> anyhow::Result<()> {
        Ok(())
    }

    async fn rekey_peer(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        Ok(())
    }

    async fn transfer_bytes(&self) -> Option<u64> {
        None
    }

    async fn last_handshake_age(&self) -> Option<Duration> {
        None
    }

    async fn last_handshake(&self) -> anyhow::Result<Option<std::time::SystemTime>> {
        Ok(match self.handshake_reference().await? {
            HandshakeReading::At(at) => Some(at),
            HandshakeReading::Unknown | HandshakeReading::Never => None,
        })
    }

    async fn handshake_reference(&self) -> anyhow::Result<HandshakeReading> {
        if !self.pinned.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(HandshakeReading::Unknown);
        }
        let reads = self
            .reads_after_up
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if reads >= 1 {
            if let Some(candidate) = self.candidate_handshake.lock().unwrap().take() {
                *self.handshake.lock().unwrap() = Some(candidate);
            }
        }
        Ok(match *self.handshake.lock().unwrap() {
            Some(at) => HandshakeReading::At(at),
            None => HandshakeReading::Never,
        })
    }

    fn adapter_is_up(&self) -> bool {
        true
    }

    fn kind(&self) -> &'static str {
        "pinned-peer"
    }
}

/// D-56: an already-up interface carries a handshake from before this
/// process. Nothing pinned its peer when the reference was read, so that
/// handshake must not stand as proof of the pose.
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

/// D-56 (c): a first connection has no handshake before the pose, and the
/// candidate's own handshake, once it completes, proves the pose.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_first_connection_commits_on_the_candidate_handshake() {
    let backend = PinnedPeerBackend::default();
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

    assert!(proof.is_ok(), "{proof:?}");
}

/// D-56 (d): a renewal, the peer already pinned with the previous PSK, proves
/// the candidate with a handshake strictly later than the one it had.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_renewal_commits_on_a_handshake_later_than_the_previous_one() {
    let previous = std::time::SystemTime::now() - Duration::from_secs(30);
    let backend = PinnedPeerBackend::with_prior_handshake(previous);
    backend
        .pinned
        .store(true, std::sync::atomic::Ordering::SeqCst);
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

/// D-56 (b): when `up` leaves the peer unpinned, the reference after the pose
/// is unknown, and a handshake the data plane then reports must not prove
/// the pose: it cannot be told from an earlier one.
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
