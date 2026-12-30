//! « Ajouter ce PC » against a real door, with a gateway that answers as the
//! daemon does: the export of the admitted peer, signed with the leaf the door
//! presents.

use std::sync::Arc;

use aether::certificates::encoding::MlDsa87PublicKey;
use aether::key_negotiation::{
    decode_enrolment_export_file, CodeBoard, CodeRequest, CodeResponse, DoorIdentity,
    EnrolmentAnswer, SignedAdmission,
};
use aether_key_negotiation::{door_server_config, serve_door, DoorHandler, TlsIdentity};
use base64::{engine::general_purpose::STANDARD, Engine as _};

use super::super::device::{add_device, AddDevice, DeviceRequest};
use super::*;

struct FakeDoor {
    /// The codes open at this door, and the authority that signs them.
    codes: std::sync::Mutex<CodeBoard>,
    ca_pq: MlDsa87PublicKey,
    identity: DoorIdentity,
    private: Vec<u8>,
    /// An export of this gateway, completed with the admitted peer's key.
    export: Option<String>,
}

#[async_trait::async_trait]
impl DoorHandler for FakeDoor {
    async fn identity(&self) -> Option<DoorIdentity> {
        Some(self.identity.clone())
    }

    async fn code(&self, request: CodeRequest) -> Option<CodeResponse> {
        let gateway = WireGuardKey::parse(&self.identity.wireguard_public_key).ok()?;
        self.codes
            .lock()
            .ok()?
            .answer(request, &self.ca_pq, &gateway, now_unix())
    }

    async fn admit(&self, admission: SignedAdmission) -> Option<EnrolmentAnswer> {
        let mut export = decode_enrolment_export_file(self.export.as_deref()?).ok()?;
        export.peer_public_key = admission.peer_wg_public_key.to_base64();
        let export = aether::key_negotiation::encode_enrolment_export_file(&export);
        EnrolmentAnswer::sign(export, &admission, &self.private).ok()
    }
}

/// Gives the domain a gateway leaf whose private half the door holds, and serves
/// that door on loopback.
pub(super) fn serve(domain: &mut Domain, admits: bool) -> u16 {
    use aether::key_negotiation::{PqCertificate, PqCertificateRole, PQ_CERTIFICATE_VERSION};

    let (private, public) =
        aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("gateway keys");
    let now = now_unix();
    let leaf = aether::key_negotiation::issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [9; 16],
            subject: SERVER_NAME.into(),
            issuer: "helios-ca-pq".into(),
            role: PqCertificateRole::Gateway,
            wireguard_public_key: domain.gateway_key.clone(),
            ml_dsa_87_public_key: public.to_base64(),
            not_before_unix: now - 60,
            not_after_unix: now + 86_400,
            ml_dsa_87_signature: String::new(),
        },
        &domain.ca_private_key,
    )
    .expect("gateway leaf");
    domain.gateway_leaf = serde_json::to_string(&leaf).expect("json");
    let gateway = FakeDoor {
        codes: Default::default(),
        ca_pq: domain.ca_public_key.clone(),
        identity: DoorIdentity {
            server_name: SERVER_NAME.into(),
            wireguard_public_key: domain.gateway_key.clone(),
            pq_certificate: STANDARD.encode(&domain.gateway_leaf),
        },
        private: private.to_vec(),
        export: admits.then(|| export_text(domain, "replaced", |_| {})),
    };
    let certified = rcgen::generate_simple_self_signed(vec!["door".to_string()]).expect("tls");
    let identity = TlsIdentity {
        certificate_chain: vec![certified.cert.der().to_vec()],
        private_key: certified.signing_key.serialize_der(),
    };
    tauri::async_runtime::block_on(async move {
        let endpoint = quinn::Endpoint::server(
            door_server_config(&identity).expect("door config"),
            "127.0.0.1:0".parse().expect("loopback"),
        )
        .expect("door endpoint");
        let port = endpoint.local_addr().expect("bound").port();
        tokio::spawn(serve_door(endpoint, Arc::new(gateway)));
        port
    })
}

/// The device's own side. The engine seals its keys under DPAPI, which only
/// Windows has: here the request is built from the same invitation.
pub(super) fn device_request() -> DeviceRequest {
    Box::new(|invitation, fingerprint, name| {
        let invitation = aether::key_negotiation::decode_invitation_file(invitation)
            .map_err(|error| error.to_string())?;
        let vault = invitation.operator_ca_public_key.authority_fingerprint();
        assert_eq!(fingerprint, vault.to_string(), "the vault's own anchor");
        let csr = aether::certificates::x509::client_rotation_csr(name)
            .map_err(|error| error.to_string())?
            .csr;
        Ok(aether::key_negotiation::encode_request_file(
            &signed_request(&invitation, name, csr),
        ))
    })
}

fn add(
    domain: &Domain,
    port: u16,
) -> (
    Result<(), String>,
    Vec<OperatorStatus>,
    Vec<OperatorArtifact>,
) {
    let (send, receive) = std::sync::mpsc::channel::<Press>();
    let mut published = Vec::new();
    let mut artifacts = Vec::new();
    let mut ceremony = Ceremony::new(
        Id16::new([2; 16]).expect("session"),
        OperationLocator {
            kind: OperationKind::AddDevice,
            operation_id: None,
        },
    );
    let outcome = add_device(
        &mut ceremony,
        &receive,
        &mut |status| {
            if matches!(status.gesture, GestureState::AwaitingKey { .. }) {
                send.send(Press {
                    action: OperatorAction::Continue,
                    revision: status.revision,
                    owner: 1,
                    terms: None,
                })
                .expect("answer the key prompt");
            }
            published.push(status);
        },
        &mut |artifact| artifacts.push(artifact),
        &domain.vault_path,
        &domain.registry,
        AddDevice {
            name: "laptop".into(),
            endpoint: "127.0.0.1:51820".into(),
            request: device_request(),
        },
        port,
        &|_| Ok(Box::new(enrolled_test_key(1))),
    );
    (outcome, published, artifacts)
}

#[test]
fn a_device_is_added_under_one_touch_and_receives_its_signed_document() {
    let mut domain = Domain::new_with_real_authority("add-device");
    let port = serve(&mut domain, true);
    let (outcome, published, artifacts) = add(&domain, port);
    outcome.expect("added");

    let touches = published
        .iter()
        .filter(|status| matches!(status.gesture, GestureState::AwaitingKey { .. }))
        .count();
    assert_eq!(touches, 1);
    assert_eq!(
        published.last().expect("status").gesture,
        GestureState::Done
    );
    let [document] = artifacts.as_slice() else {
        panic!("one document, not {artifacts:?}");
    };
    assert_eq!(document.file_name, "laptop.orion");
}

#[test]
fn a_device_is_added_on_a_domain_whose_anchor_never_rotated() {
    let mut domain = Domain::new_with_real_authority("add-device-first-epoch");
    // As a created and bootstrapped domain leaves its relay: only an anchor
    // rotation writes `ca_epoch`.
    let path = astra_operator::handoff::path_beside(&domain.vault_path);
    let mut relay = astra_operator::handoff::load(&path).expect("relay");
    relay.ca_epoch = None;
    astra_operator::handoff::save(&path, &relay).expect("save relay");
    let port = serve(&mut domain, true);
    let (outcome, published, artifacts) = add(&domain, port);
    outcome.expect("added");
    assert_eq!(
        published.last().expect("status").gesture,
        GestureState::Done
    );
    assert_eq!(artifacts.len(), 1);
}

#[test]
fn no_device_is_added_at_a_door_presenting_a_revoked_identity() {
    let mut domain = Domain::new_with_real_authority("add-device-revoked");
    let port = serve(&mut domain, true);
    let leaf: aether::key_negotiation::PqCertificate =
        serde_json::from_str(&domain.gateway_leaf).expect("leaf");
    let path = astra_operator::handoff::path_beside(&domain.vault_path);
    let mut relay = astra_operator::handoff::load(&path).expect("relay");
    relay.revoke_gateway_leaf(
        aether::certificates::gateway::pq_certificate_fingerprint(&leaf).expect("fingerprint"),
    );
    astra_operator::handoff::save(&path, &relay).expect("save relay");

    let (outcome, published, artifacts) = add(&domain, port);
    outcome.expect_err("revoked");
    assert_eq!(
        published.last().expect("status").refusal,
        Some(Refusal::HandoffMismatch)
    );
    assert!(artifacts.is_empty());
    assert!(
        !published
            .iter()
            .any(|status| matches!(status.gesture, GestureState::AwaitingKey { .. })),
        "refused before any key is asked for"
    );
}

#[test]
fn a_door_that_refuses_delivers_no_document() {
    let mut domain = Domain::new_with_real_authority("add-device-refused");
    let port = serve(&mut domain, false);
    let (outcome, published, artifacts) = add(&domain, port);
    outcome.expect_err("refused");
    assert_eq!(
        published.last().expect("status").refusal,
        Some(Refusal::DoorRefused)
    );
    assert!(artifacts.is_empty());
}
