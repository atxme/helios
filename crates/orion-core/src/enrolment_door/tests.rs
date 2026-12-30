use std::sync::Arc;

use aether::{
    certificates::encoding::{generate_ml_dsa_87_keypair, Id16, MlDsa87Signature, WireGuardKey},
    key_negotiation::{
        issue_pq_certificate, EnrolmentAnswer, ENROLLMENT_FORMAT_VERSION,
        ENROLLMENT_PROTOCOL_VERSION, PQ_CERTIFICATE_VERSION,
    },
};
use aether_key_negotiation::{door_server_config, serve_door, DoorHandler, TlsIdentity};
use async_trait::async_trait;

use super::*;

const NOW: u64 = 1_800_000_000;

struct Gateway {
    identity: DoorIdentity,
    private: Vec<u8>,
    admits: bool,
}

#[async_trait]
impl DoorHandler for Gateway {
    async fn identity(&self) -> Option<DoorIdentity> {
        Some(self.identity.clone())
    }

    async fn admit(&self, admission: SignedAdmission) -> Option<EnrolmentAnswer> {
        self.admits
            .then(|| EnrolmentAnswer::sign("export".into(), &admission, &self.private).ok())
            .flatten()
    }
}

/// A gateway identity certified by `ca_private`.
fn gateway(ca_private: &[u8], admits: bool) -> Gateway {
    let (private, public) = generate_ml_dsa_87_keypair().expect("gateway keys");
    let wireguard = WireGuardKey::from_bytes([2; 32]).to_base64();
    let leaf = issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [9; 16],
            subject: "vpn.example".into(),
            issuer: "test-ca".into(),
            role: PqCertificateRole::Gateway,
            wireguard_public_key: wireguard.clone(),
            ml_dsa_87_public_key: public.to_base64(),
            not_before_unix: NOW - 60,
            not_after_unix: NOW + 86_400,
            ml_dsa_87_signature: String::new(),
        },
        ca_private,
    )
    .expect("leaf");
    Gateway {
        identity: DoorIdentity {
            server_name: "vpn.example".into(),
            wireguard_public_key: wireguard,
            pq_certificate: STANDARD.encode(serde_json::to_vec(&leaf).expect("json")),
        },
        private: private.to_vec(),
        admits,
    }
}

/// Serves `gateway` on loopback; the port.
fn serve(gateway: Gateway) -> u16 {
    let certified = rcgen::generate_simple_self_signed(vec!["door".to_string()]).expect("tls");
    let identity = TlsIdentity {
        certificate_chain: vec![certified.cert.der().to_vec()],
        private_key: certified.signing_key.serialize_der(),
    };
    let endpoint = quinn::Endpoint::server(
        door_server_config(&identity).expect("door config"),
        "127.0.0.1:0".parse().expect("loopback"),
    )
    .expect("door endpoint");
    let port = endpoint.local_addr().expect("bound").port();
    tokio::spawn(serve_door(endpoint, Arc::new(gateway)));
    port
}

/// The door only transports it: the gateway here does not judge it.
fn admission() -> SignedAdmission {
    SignedAdmission {
        format_version: ENROLLMENT_FORMAT_VERSION,
        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
        trust_domain_id: Id16::new([1; 16]).expect("id"),
        ca_epoch: 1,
        gateway_wg_public_key: WireGuardKey::from_bytes([2; 32]),
        invitation_id: Id16::new([3; 16]).expect("id"),
        request_id: Id16::new([4; 16]).expect("id"),
        peer_name: "laptop".into(),
        peer_wg_public_key: WireGuardKey::from_bytes([5; 32]),
        tls_certificate: aether::certificates::test_x509::client_material("laptop").leaf,
        pq_certificate: "leaf".into(),
        allow_readmission: false,
        not_before_unix: NOW,
        not_after_unix: NOW + 600,
        operator_signature: MlDsa87Signature::placeholder(),
    }
}

#[tokio::test]
async fn a_certified_door_admits_and_its_signed_export_is_returned() {
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("ca");
    let port = serve(gateway(&ca_private, true));
    let door = door_identity("127.0.0.1", port, &ca_public, NOW)
        .await
        .expect("certified");
    let export = admit_at_door("127.0.0.1", port, &door, &admission())
        .await
        .expect("admitted");
    assert_eq!(export, "export");
}

#[tokio::test]
async fn an_identity_another_ca_certified_is_not_a_door() {
    let (stranger, _) = generate_ml_dsa_87_keypair().expect("stranger");
    let (_, ca_public) = generate_ml_dsa_87_keypair().expect("ca");
    let port = serve(gateway(&stranger, true));
    let refused = door_identity("127.0.0.1", port, &ca_public, NOW).await;
    assert!(matches!(refused, Err(DoorError::Identity(_))));
}

#[tokio::test]
async fn an_answer_another_key_signed_is_never_returned() {
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("ca");
    let port = serve(gateway(&ca_private, true));
    let door = door_identity("127.0.0.1", port, &ca_public, NOW)
        .await
        .expect("certified");
    // Certified too, but not the gateway whose leaf was read.
    let elsewhere = serve(gateway(&ca_private, true));
    let refused = admit_at_door("127.0.0.1", elsewhere, &door, &admission()).await;
    assert!(matches!(refused, Err(DoorError::Answer)));
}

#[tokio::test]
async fn a_refusal_is_reported_as_one() {
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("ca");
    let port = serve(gateway(&ca_private, false));
    let door = door_identity("127.0.0.1", port, &ca_public, NOW)
        .await
        .expect("certified");
    let refused = admit_at_door("127.0.0.1", port, &door, &admission()).await;
    assert!(matches!(refused, Err(DoorError::Refused)));
}
