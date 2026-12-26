//! A key-negotiation gateway on the loopback, so that a test reaches a commit
//! Orion really verifies.

use super::*;
use crate::key_negotiation::{ClientIdentity, IdentityProvider};
use aether::key_negotiation::{
    authenticate_commit, authenticate_response, generate_ml_dsa_87_keypair, issue_pq_certificate,
    AuthenticatedKeyNegotiationCommit, AuthenticatedKeyNegotiationConfirmation,
    AuthenticatedKeyNegotiationRequest, PqCertificate, PqCertificateRole, ProtectionMode,
    PQ_CERTIFICATE_VERSION,
};
use aether_key_negotiation::{
    certificate_fingerprint_der, dual_stack_server_endpoint, prepare_key_material, serve,
    GatewayIdentity, NegotiationHandler, PreparedNegotiation, PublicError, TlsIdentity,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use std::net::IpAddr;
use zeroize::Zeroizing;

/// What the gateway poses on its own WireGuard side for a negotiation. Only the
/// real driver trials have such a side.
#[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
pub(super) struct GatewaySlot<'a> {
    pub(super) gateway_private_key: &'a str,
    pub(super) client_public_key: &'a str,
    pub(super) psk: Option<&'a str>,
}

#[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
pub(super) type PoseSlot = Arc<dyn Fn(GatewaySlot<'_>) + Send + Sync>;

struct Handler {
    #[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
    gateway_wg_private_key: String,
    /// How long the gateway waits for the proof.
    confirmation_timeout: Duration,
    #[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
    pose: PoseSlot,
    gateway_wg_key: String,
    client_wg_key: String,
    client_fingerprint: String,
    certificate: PqCertificate,
    signing_key: Zeroizing<Vec<u8>>,
}

#[async_trait::async_trait]
impl NegotiationHandler for Handler {
    fn announced_identity(&self) -> GatewayIdentity {
        GatewayIdentity {
            wg_public_key: self.gateway_wg_key.clone(),
            server_name: "localhost".into(),
        }
    }

    async fn resolve_admitted_peer(&self, fingerprint: &str, _source: IpAddr) -> Option<String> {
        (fingerprint == self.client_fingerprint).then(|| self.client_wg_key.clone())
    }

    async fn prepare(
        &self,
        _fingerprint: String,
        _source: IpAddr,
        request: AuthenticatedKeyNegotiationRequest,
    ) -> Result<PreparedNegotiation, PublicError> {
        let timeout = self.confirmation_timeout;
        let material = prepare_key_material(
            &request.request,
            &self.gateway_wg_key,
            [3; 16],
            None,
            timeout,
        )?;
        #[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
        (self.pose)(GatewaySlot {
            gateway_private_key: &self.gateway_wg_private_key,
            client_public_key: &self.client_wg_key,
            psk: material.psk.as_ref().map(aether::SecretString::expose),
        });
        Ok(PreparedNegotiation {
            response: authenticate_response(
                material.response,
                self.certificate.clone(),
                &self.signing_key,
            )
            .map_err(|_| PublicError::Protocol)?,
            confirmation_timeout: timeout,
            reserved_generation: 1,
        })
    }

    async fn confirm(
        &self,
        confirmation: AuthenticatedKeyNegotiationConfirmation,
    ) -> Result<AuthenticatedKeyNegotiationCommit, PublicError> {
        authenticate_commit(
            confirmation.confirmation.server_challenge,
            confirmation.confirmation.transaction_id,
            &self.signing_key,
        )
        .map_err(|_| PublicError::Internal)
    }

    async fn rollback(
        &self,
        _transaction_id: [u8; 16],
        _server_challenge: [u8; aether::key_negotiation::SERVER_CHALLENGE_LEN],
        _reserved_generation: Option<u64>,
        _client_wg_public_key: &str,
    ) {
    }
}

struct Identity {
    certificate: Vec<u8>,
    key: Vec<u8>,
    pq_certificate: Vec<u8>,
    pq_key: Vec<u8>,
}

#[async_trait::async_trait]
impl IdentityProvider for Identity {
    async fn load(&self, _identity: &str) -> anyhow::Result<ClientIdentity> {
        Ok(ClientIdentity {
            certificate_chain: vec![self.certificate.clone()],
            private_key: self.key.clone(),
            pq_certificate: self.pq_certificate.clone(),
            pq_private_key: self.pq_key.clone(),
        })
    }
}

fn pq_certificate(
    subject: &str,
    issuer: &str,
    role: PqCertificateRole,
    wireguard_public_key: &str,
    public_key: &[u8],
    signer: &[u8],
) -> PqCertificate {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [1; 16],
            subject: subject.into(),
            issuer: issuer.into(),
            role,
            wireguard_public_key: wireguard_public_key.into(),
            ml_dsa_87_public_key: STANDARD.encode(public_key),
            not_before_unix: now - 3_600,
            not_after_unix: now + 86_400,
            ml_dsa_87_signature: String::new(),
        },
        signer,
    )
    .unwrap()
}

/// Serves a gateway until the test ends; returns the profile that reaches it
/// and the identity it admits.
pub(super) fn serve_a_gateway() -> (ClientProfile, Arc<dyn IdentityProvider>) {
    serve_a_gateway_posing(
        Duration::from_secs(30),
        #[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
        Arc::new(|_| {}),
    )
}

/// The same gateway, `pose` receiving the slot of every negotiation.
pub(super) fn serve_a_gateway_posing(
    confirmation_timeout: Duration,
    #[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))] pose: PoseSlot,
) -> (ClientProfile, Arc<dyn IdentityProvider>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
    ];
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf = |names: Vec<String>, usage| {
        let mut params = CertificateParams::new(names).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        let key = KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, &issuer).unwrap();
        (certificate.der().to_vec(), key.serialize_der())
    };
    let (server_certificate, server_key) = leaf(
        vec!["localhost".into()],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client_certificate, client_key) = leaf(Vec::new(), ExtendedKeyUsagePurpose::ClientAuth);

    let gateway_wg = aether::wg::generate_keypair().unwrap();
    let client_wg = aether::wg::generate_keypair().unwrap();
    let (gateway_pq_key, gateway_pq_public) = generate_ml_dsa_87_keypair().unwrap();
    let gateway_certificate = pq_certificate(
        "localhost",
        "localhost",
        PqCertificateRole::Gateway,
        &gateway_wg.public_key,
        &gateway_pq_public,
        &gateway_pq_key,
    );
    let (client_pq_key, client_pq_public) = generate_ml_dsa_87_keypair().unwrap();
    let client_pq_certificate = pq_certificate(
        "orion",
        "CA-PQ",
        PqCertificateRole::Client,
        &client_wg.public_key,
        &client_pq_public,
        // The fixture gateway does not check the client chain.
        &gateway_pq_key,
    );

    let (endpoint, _families) = dual_stack_server_endpoint(
        0,
        &TlsIdentity {
            certificate_chain: vec![server_certificate, ca.der().to_vec()],
            private_key: server_key,
        },
        &[ca.der().to_vec()],
    )
    .unwrap();
    let port = endpoint.local_addr().unwrap().port();
    tokio::spawn(serve(
        endpoint,
        Arc::new(Handler {
            #[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
            gateway_wg_private_key: gateway_wg.private_key.expose().to_string(),
            confirmation_timeout,
            #[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
            pose,
            gateway_wg_key: gateway_wg.public_key.clone(),
            client_wg_key: client_wg.public_key.clone(),
            client_fingerprint: certificate_fingerprint_der(&client_certificate),
            certificate: gateway_certificate.clone(),
            signing_key: Zeroizing::new(gateway_pq_key.to_vec()),
        }),
    ));

    let profile = ClientProfile {
        profile_type: Some(crate::config::ProfileKind::HeliosKeyNegotiation),
        endpoint: "127.0.0.1:51820".into(),
        private_key: client_wg.private_key.duplicate(),
        peer_public_key: gateway_wg.public_key.clone(),
        address: Some("100.64.0.2/32".into()),
        key_negotiation: Some(crate::config::KeyNegotiationSettings {
            mode: ProtectionMode::MlKem,
            minimum_mode: ProtectionMode::MlKem,
            endpoint: format!("127.0.0.1:{port}"),
            server_name: "localhost".into(),
            gateway_ca_der: STANDARD.encode(ca.der()),
            gateway_pq_certificate: STANDARD
                .encode(serde_json::to_vec(&gateway_certificate).unwrap()),
            identity: "orion".into(),
            trust: None,
        }),
        ..super::profile()
    };
    let identity = Identity {
        certificate: client_certificate,
        key: client_key,
        pq_certificate: serde_json::to_vec(&client_pq_certificate).unwrap(),
        pq_key: client_pq_key.to_vec(),
    };
    (profile, Arc::new(identity))
}
