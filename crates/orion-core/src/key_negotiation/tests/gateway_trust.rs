//! Which gateway certificates an attempt trusts, and what happens when the
//! trust state says nothing, says nothing is trusted, or cannot be read
//! (formal record D-55).
//!
//! The QUIC cases run a real handshake against a loopback endpoint: counting
//! roots in a store would not prove that rustls takes the second one.

use std::sync::atomic::{AtomicUsize, Ordering};

use aether::key_negotiation::PqCertificate;
use aether_key_negotiation::{server_endpoint, TlsIdentity};
use async_trait::async_trait;
use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

use crate::config::ProfileKind;
use crate::key_negotiation::{
    prepare_for_profile, resolve_gateway_pins, ClientIdentity, GatewayPair, GatewayRotationWindow,
    GatewayTrust, GatewayTrustRevoked, IdentityProvider,
};
use crate::{ClientProfile, KeyNegotiationSettings};

pub(super) const SERVER_NAME: &str = "gw.example";

pub(super) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(super) fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A self-signed gateway TLS leaf, as the gateway serves one.
pub(super) struct GatewayLeaf {
    pub(super) der: Vec<u8>,
    pub(super) key_der: Vec<u8>,
}

pub(super) fn gateway_leaf() -> GatewayLeaf {
    let mut params = CertificateParams::new(vec![SERVER_NAME.into()]).unwrap();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    GatewayLeaf {
        der: certificate.der().to_vec(),
        key_der: key.serialize_der(),
    }
}

/// A client identity issued by a CA of its own, and that CA.
pub(super) fn client_identity() -> (Vec<u8>, ClientIdentity) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let mut leaf_params = CertificateParams::new(vec!["orion".into()]).unwrap();
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let issuer = Issuer::from_ca_cert_der(ca.der(), &ca_key).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    (
        ca.der().to_vec(),
        ClientIdentity {
            certificate_chain: vec![leaf.der().to_vec(), ca.der().to_vec()],
            private_key: leaf_key.serialize_der(),
            pq_certificate: Vec::new(),
            pq_private_key: Vec::new(),
        },
    )
}

fn pq_leaf() -> PqCertificate {
    use aether::key_negotiation::{PqCertificateRole, PQ_CERTIFICATE_VERSION};
    PqCertificate {
        version: PQ_CERTIFICATE_VERSION,
        serial: [5; 16],
        subject: SERVER_NAME.into(),
        issuer: SERVER_NAME.into(),
        role: PqCertificateRole::Gateway,
        wireguard_public_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        ml_dsa_87_public_key: String::new(),
        not_before_unix: 0,
        not_after_unix: u64::MAX,
        ml_dsa_87_signature: String::new(),
    }
}

fn pair(leaf: &GatewayLeaf) -> GatewayPair {
    GatewayPair {
        tls_der: leaf.der.clone(),
        pq_certificate: pq_leaf(),
    }
}

fn trust(pairs: Vec<GatewayPair>, transition_activation_at: Option<u64>) -> GatewayTrust {
    GatewayTrust {
        pairs,
        ca_pq_anchors: vec![vec![4; 8]],
        transition_activation_at,
    }
}

pub(super) fn settings(pinned_tls: &[u8]) -> KeyNegotiationSettings {
    KeyNegotiationSettings {
        mode: aether::key_negotiation::ProtectionMode::MlKem,
        minimum_mode: aether::key_negotiation::ProtectionMode::MlKem,
        endpoint: "gateway.example:51821".into(),
        server_name: SERVER_NAME.into(),
        gateway_ca_der: b64(pinned_tls),
        gateway_pq_certificate: b64(&serde_json::to_vec(&pq_leaf()).unwrap()),
        identity: "orion-poste".into(),
        trust: None,
    }
}

/// What the fake provider answers to `gateway_trust`.
enum Answer {
    NoState,
    State(GatewayTrust),
    Unreadable,
}

struct Provider {
    answer: Answer,
    client: ClientIdentity,
    trust_reads: AtomicUsize,
    loads: AtomicUsize,
}

impl Provider {
    fn new(answer: Answer, client: ClientIdentity) -> Self {
        Self {
            answer,
            client,
            trust_reads: AtomicUsize::new(0),
            loads: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl IdentityProvider for Provider {
    async fn load(&self, _identity: &str) -> anyhow::Result<ClientIdentity> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        Ok(ClientIdentity {
            certificate_chain: self.client.certificate_chain.clone(),
            private_key: self.client.private_key.clone(),
            pq_certificate: Vec::new(),
            pq_private_key: Vec::new(),
        })
    }

    async fn gateway_trust(
        &self,
        _profile: &ClientProfile,
        _now_unix: u64,
    ) -> anyhow::Result<Option<GatewayTrust>> {
        self.trust_reads.fetch_add(1, Ordering::SeqCst);
        match &self.answer {
            Answer::NoState => Ok(None),
            Answer::State(trust) => Ok(Some(trust.clone())),
            Answer::Unreadable => Err(anyhow::anyhow!("trust store unreadable")),
        }
    }
}

fn profile(remote: std::net::SocketAddr, settings: KeyNegotiationSettings) -> ClientProfile {
    let client = aether::wg::generate_keypair().unwrap();
    ClientProfile {
        name: "poste".into(),
        endpoint: remote.to_string(),
        private_key: client.private_key,
        peer_public_key: aether::wg::generate_keypair().unwrap().public_key,
        profile_type: Some(ProfileKind::HeliosKeyNegotiation),
        key_negotiation: Some(KeyNegotiationSettings {
            endpoint: remote.to_string(),
            ..settings
        }),
        ..ClientProfile::default()
    }
}

/// A loopback gateway serving `leaf`. It closes every connection it accepts:
/// what the tests read is whether the handshake got that far.
fn gateway(leaf: &GatewayLeaf, client_ca: &[u8]) -> std::net::SocketAddr {
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &TlsIdentity {
            certificate_chain: vec![leaf.der.clone()],
            private_key: leaf.key_der.clone(),
        },
        &[client_ca.to_vec()],
    )
    .unwrap();
    let address = endpoint.local_addr().unwrap();
    // The task owns the endpoint: it lives as long as the test's runtime.
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            if let Ok(connection) = incoming.await {
                connection.close(0u32.into(), b"test gateway");
            }
        }
    });
    address
}

/// The error of an attempt that must fail, flattened.
async fn refusal(profile: &ClientProfile, provider: &Provider) -> anyhow::Error {
    match prepare_for_profile(profile, provider).await {
        Err(error) => error,
        Ok(_) => panic!("the attempt was accepted"),
    }
}

/// Whether the failure is the TLS authentication of the gateway, as the retry
/// classification reads it.
fn is_certificate_refusal(error: &anyhow::Error) -> bool {
    let rendered = format!("{error:#}");
    rendered.contains("invalid peer certificate")
        || rendered.contains("BadSignature")
        || rendered.contains("invalid certificate")
}

#[tokio::test]
async fn a_provider_without_state_keeps_the_enrolment_pin() {
    let leaf = gateway_leaf();
    let (client_ca, client) = client_identity();
    let remote = gateway(&leaf, &client_ca);
    let provider = Provider::new(Answer::NoState, client);

    let error = refusal(&profile(remote, settings(&leaf.der)), &provider).await;
    assert!(
        !is_certificate_refusal(&error),
        "the pinned leaf is served: {error:#}"
    );

    let other = gateway_leaf();
    let error = refusal(&profile(remote, settings(&other.der)), &provider).await;
    assert!(
        is_certificate_refusal(&error),
        "another pin must not authenticate the gateway: {error:#}"
    );
    assert_eq!(provider.trust_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_active_pair_alone_authenticates_the_gateway_like_the_pin_did() {
    let leaf = gateway_leaf();
    let (client_ca, client) = client_identity();
    let remote = gateway(&leaf, &client_ca);
    // The settings name another leaf: only the state is read.
    let stale_pin = gateway_leaf();
    let provider = Provider::new(Answer::State(trust(vec![pair(&leaf)], None)), client);

    let error = refusal(&profile(remote, settings(&stale_pin.der)), &provider).await;
    assert!(!is_certificate_refusal(&error), "{error:#}");
}

#[tokio::test]
async fn the_next_tls_leaf_is_a_root_once_the_state_lists_it() {
    let active = gateway_leaf();
    let next = gateway_leaf();
    let (client_ca, client) = client_identity();
    // The gateway has restarted on the next leaf.
    let remote = gateway(&next, &client_ca);
    let profile = profile(remote, settings(&active.der));

    // Before `activation_at` the state lists the active pair only.
    let before = Provider::new(
        Answer::State(trust(vec![pair(&active)], Some(unix_now() + 3_600))),
        client_identity().1,
    );
    let error = refusal(&profile, &before).await;
    assert!(is_certificate_refusal(&error), "{error:#}");

    // From `activation_at` both pairs are listed.
    let after = Provider::new(
        Answer::State(trust(
            vec![pair(&active), pair(&next)],
            Some(unix_now() - 5),
        )),
        client,
    );
    let error = refusal(&profile, &after).await;
    assert!(!is_certificate_refusal(&error), "{error:#}");
}

/// A retired leaf stays refused even though the settings still pin it.
#[tokio::test]
async fn the_settings_pin_is_never_unioned_with_the_state() {
    let retired = gateway_leaf();
    let current = gateway_leaf();
    let (client_ca, client) = client_identity();
    let remote = gateway(&retired, &client_ca);
    let provider = Provider::new(Answer::State(trust(vec![pair(&current)], None)), client);

    let error = refusal(&profile(remote, settings(&retired.der)), &provider).await;
    assert!(is_certificate_refusal(&error), "{error:#}");
}

#[tokio::test]
async fn a_revoked_state_refuses_without_dialling_or_falling_back() {
    let leaf = gateway_leaf();
    let (client_ca, client) = client_identity();
    let remote = gateway(&leaf, &client_ca);
    let provider = Provider::new(Answer::State(trust(Vec::new(), None)), client);

    // The settings pin the served leaf: a fallback would connect.
    let error = refusal(&profile(remote, settings(&leaf.der)), &provider).await;
    assert!(error
        .chain()
        .any(|cause| cause.downcast_ref::<GatewayTrustRevoked>().is_some()));
    assert_eq!(provider.loads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unreadable_state_refuses_without_falling_back() {
    let leaf = gateway_leaf();
    let (client_ca, client) = client_identity();
    let remote = gateway(&leaf, &client_ca);
    let provider = Provider::new(Answer::Unreadable, client);

    let error = refusal(&profile(remote, settings(&leaf.der)), &provider).await;
    assert!(
        format!("{error:#}").contains("trust store unreadable"),
        "{error:#}"
    );
    assert_eq!(provider.loads.load(Ordering::SeqCst), 0);
}

/// The window flags the attempt only while a transition is committed and the
/// clock is before `activation_at` plus the drift of §4.5.
#[tokio::test]
async fn a_certificate_refusal_is_flagged_only_inside_the_clock_window() {
    let active = gateway_leaf();
    let served = gateway_leaf();
    let (client_ca, _) = client_identity();
    let remote = gateway(&served, &client_ca);
    let profile = profile(remote, settings(&active.der));

    let now = unix_now();
    let flagged = |error: &anyhow::Error| error.downcast_ref::<GatewayRotationWindow>().is_some();
    for (activation_at, inside) in [
        (Some(now + 3_600), true),
        (Some(now.saturating_sub(5)), true),
        (Some(now.saturating_sub(3_600)), false),
        (None, false),
    ] {
        let provider = Provider::new(
            Answer::State(trust(vec![pair(&active)], activation_at)),
            client_identity().1,
        );
        let error = refusal(&profile, &provider).await;
        assert!(is_certificate_refusal(&error), "{error:#}");
        assert_eq!(flagged(&error), inside, "activation_at {activation_at:?}");
    }
}

#[test]
fn the_pins_come_from_the_state_when_there_is_one() {
    let leaf = gateway_leaf();
    let state = trust(vec![pair(&leaf)], None);
    let garbage = KeyNegotiationSettings {
        gateway_ca_der: "not base64 !".into(),
        gateway_pq_certificate: "not base64 !".into(),
        ..settings(&leaf.der)
    };
    let pins =
        resolve_gateway_pins(&garbage, Some(state), 1, "poste").expect("the state alone is read");
    assert_eq!(pins.tls_roots, vec![leaf.der.clone()]);
    assert_eq!(pins.targets.ca_pq_anchors, vec![vec![4; 8]]);
    assert!(pins.rotation_window.is_none());

    assert!(resolve_gateway_pins(&garbage, None, 1, "poste").is_err());
    let pins = resolve_gateway_pins(&settings(&leaf.der), None, 1, "poste").expect("settings pins");
    assert_eq!(pins.tls_roots, vec![leaf.der]);
    assert!(pins.targets.ca_pq_anchors.is_empty());
}
