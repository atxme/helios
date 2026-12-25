//! A client certificate renewal crossing a rotation of the gateway PQ leaf
//! (spec §3.2 and §7.3): the gateway signs the receipt, the authority verifies
//! it, the real Orion session verifies the grant and commits, and the gateway
//! registry verifies that commit.

use super::super::*;
use super::fixtures::*;

use aether::certificates::approval::AstraIssuancePolicy;
use aether::certificates::authority::RotationReason;
use aether::certificates::client::{
    ClientCertificateGeneration, ClientCertificateRotationGrant, ClientCertificateRotationRequest,
    ClientCertificateStageAuthorization, GatewayCertificateStageReceipt, IssuerKind,
    StageCommitRequest,
};
use aether::certificates::encoding::{
    DerCertificate, Fingerprint, Id16, MlDsa87PublicKey, MlDsa87Signature, TrustDomainId,
    WireGuardKey,
};
use aether::certificates::gateway::{pq_certificate_fingerprint, GatewayIdentityTransition};
use aether::certificates::state::{
    AstraProfile, ClientCertificateState, ClientTlsCaState, GatewayCertificateState, TrustLedger,
};
use aether::certificates::transport::{ClientRenewalOperationState, ClientRenewalOperationView};
use aether::certificates::window::TransitionWindow;
use aether::certificates::{CERTIFICATE_FORMAT_VERSION, CERTIFICATE_PROTOCOL_VERSION};
use base64::engine::general_purpose::STANDARD;
use helios_provisioning::certificates::{CertificateRegistry, RegistryState};
use orion_core::certificate_renewal::{ActiveIdentity, RenewalSession, RenewalStep};
use orion_core::certificates::{TrustState, TrustStore};
use orion_core::{ClientIdentityBundle, ProtectedIdentityStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::certificates::StageReceiptSigner as _;

/// Lost answers to a commit, and the stagings that follow them.
mod replay;

/// `activation_at` of the gateway transition.
const ACTIVATION: u64 = 1_700_000_000;
/// Its `not_after`.
const RETIREMENT: u64 = ACTIVATION + 30 * 86_400;
const SERVER: &str = "gateway.example";
const SUBJECT: &str = "workstation";

#[derive(Clone, Copy)]
struct Scenario {
    now: u64,
    /// The transition replaces the PQ leaf; otherwise the TLS leaf only.
    rotates_pq: bool,
    /// The gateway process was restarted, so it serves what its registry
    /// selects at `now`; otherwise it still serves the outgoing leaf.
    restarted: bool,
    rolled_back: bool,
    /// The gateway signs with the successor whatever the schedule says.
    forced_successor: bool,
    client_has_transition: bool,
    successor_revoked: bool,
    /// The receipt names the outgoing leaf and is signed by the served one.
    mixed: bool,
}

const RESTARTED_IN_OVERLAP: Scenario = Scenario {
    now: ACTIVATION + 60,
    rotates_pq: true,
    restarted: true,
    rolled_back: false,
    forced_successor: false,
    client_has_transition: true,
    successor_revoked: false,
    mixed: false,
};

/// What each verifier of the chain said. `None`: the step was never reached.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    authority: bool,
    client: bool,
    gateway: Option<bool>,
}

const ACCEPTED: Outcome = Outcome {
    authority: true,
    client: true,
    gateway: Some(true),
};
const REFUSED_BY_CLIENT: Outcome = Outcome {
    authority: true,
    client: false,
    gateway: None,
};

struct Keys {
    private: Zeroizing<Vec<u8>>,
    public: MlDsa87PublicKey,
}

fn keys() -> Keys {
    let (private, public) = aether::certificates::encoding::generate_ml_dsa_87_keypair().unwrap();
    Keys { private, public }
}

fn trust_domain() -> TrustDomainId {
    TrustDomainId::new([1; 16]).unwrap()
}

fn gateway_wg() -> WireGuardKey {
    WireGuardKey::from_bytes([1; 32])
}

fn client_wg() -> WireGuardKey {
    WireGuardKey::from_bytes([2; 32])
}

fn pq_leaf(
    ca: &Keys,
    subject: &MlDsa87PublicKey,
    role: PqCertificateRole,
    wg: &WireGuardKey,
    serial: u8,
) -> PqCertificate {
    issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [serial; 16],
            subject: if role == PqCertificateRole::Gateway {
                SERVER.into()
            } else {
                SUBJECT.into()
            },
            issuer: "CA-PQ".into(),
            role,
            wireguard_public_key: wg.to_base64(),
            ml_dsa_87_public_key: STANDARD.encode(subject.as_bytes()),
            not_before_unix: ACTIVATION - 86_400,
            not_after_unix: ACTIVATION + 300 * 86_400,
            ml_dsa_87_signature: String::new(),
        },
        &ca.private,
    )
    .unwrap()
}

/// The domain every party of the chain holds, before the transition.
struct Domain {
    ca: Keys,
    outgoing: Keys,
    outgoing_leaf: PqCertificate,
    successor: Keys,
    successor_leaf: PqCertificate,
    client: Keys,
    client_leaf: PqCertificate,
    client_tls: DerCertificate,
    tls_ca: rcgen::Certificate,
    tls_ca_key: rcgen::KeyPair,
}

impl Domain {
    fn new() -> Self {
        let ca = keys();
        let outgoing = keys();
        let successor = keys();
        let client = keys();
        let outgoing_leaf = pq_leaf(
            &ca,
            &outgoing.public,
            PqCertificateRole::Gateway,
            &gateway_wg(),
            1,
        );
        let successor_leaf = pq_leaf(
            &ca,
            &successor.public,
            PqCertificateRole::Gateway,
            &gateway_wg(),
            2,
        );
        let client_leaf = pq_leaf(
            &ca,
            &client.public,
            PqCertificateRole::Client,
            &client_wg(),
            3,
        );
        let tls_ca_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let tls_ca = params.self_signed(&tls_ca_key).unwrap();
        Self {
            ca,
            outgoing,
            outgoing_leaf,
            successor,
            successor_leaf,
            client,
            client_leaf,
            client_tls: DerCertificate::new(vec![3; 64]).unwrap(),
            tls_ca,
            tls_ca_key,
        }
    }

    fn tls_anchor(&self) -> DerCertificate {
        DerCertificate::new(self.tls_ca.der().to_vec()).unwrap()
    }

    fn gateway_state(&self) -> GatewayCertificateState {
        GatewayCertificateState {
            trust_domain_id: trust_domain(),
            gateway_wg_public_key: gateway_wg(),
            server_name: SERVER.into(),
            ca_epoch: 1,
            current_ca_public_key: self.ca.public.clone(),
            next_ca_public_key: None,
            next_ca_transition_fingerprint: None,
            ca_activation_at: None,
            ca_retire_active_at: None,
            active_gateway_identity_epoch: 1,
            gateway_decision_epoch: 1,
            next_gateway_identity_epoch: None,
            next_transition_fingerprint: None,
            last_aborted_transition: None,
            active_gateway_tls_certificate: DerCertificate::new(vec![1; 64]).unwrap(),
            next_gateway_tls_certificate: None,
            active_gateway_certificate: self.outgoing_leaf.clone(),
            next_gateway_certificate: None,
            activation_at: None,
            retire_active_at: None,
            published: false,
            revoked: false,
            revocation_epoch: 0,
            service_rollback: None,
            awaited_replacement: None,
        }
    }

    fn client_tls_ca(&self) -> ClientTlsCaState {
        ClientTlsCaState {
            ca_tls_epoch: 1,
            active_client_tls_ca_certificate: self.tls_anchor(),
            next_client_tls_ca_certificate: None,
            next_transition_fingerprint: None,
            activation_at: None,
            retire_active_at: None,
        }
    }

    fn astra_profile(&self) -> AstraProfile {
        AstraProfile {
            authority_url: "https://astra.example".into(),
            webauthn_rp_id: "astra.example".into(),
            astra_policy_fingerprint: AstraIssuancePolicy::standard(
                trust_domain(),
                gateway_wg(),
                SERVER.into(),
            )
            .pin()
            .unwrap(),
            credential_registry_epoch: 1,
            credential_bindings: Default::default(),
            active_astra_service_public_key: keys().public,
            next_astra_service_public_key: None,
            next_service_key_transition_fingerprint: None,
            astra_service_key_epoch: 1,
            service_key_activation_at: None,
            service_key_retire_active_at: None,
            service_key_revocation_epoch: 0,
            last_emergency_replacement_fingerprint: None,
        }
    }

    fn client_generation(&self) -> ClientCertificateGeneration {
        ClientCertificateGeneration {
            generation: 4,
            ca_tls_epoch: 1,
            tls_ca_certificate_fingerprint: self.tls_anchor().fingerprint(),
            tls_certificate_fingerprint: self.client_tls.fingerprint(),
            pq_certificate_fingerprint: pq_certificate_fingerprint(&self.client_leaf).unwrap(),
            not_before: ACTIVATION - 86_400,
            not_after: ACTIVATION + 100 * 86_400,
        }
    }

    fn transition(&self, rotates_pq: bool) -> GatewayIdentityTransition {
        let next_tls = (!rotates_pq).then(|| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec![SERVER.into()]).unwrap();
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let leaf = params.self_signed(&key).unwrap();
            DerCertificate::new(leaf.der().to_vec()).unwrap()
        });
        GatewayIdentityTransition {
            format_version: CERTIFICATE_FORMAT_VERSION,
            protocol_version: CERTIFICATE_PROTOCOL_VERSION,
            trust_domain_id: trust_domain(),
            ca_epoch: 1,
            gateway_identity_epoch: 2,
            gateway_wg_public_key: gateway_wg(),
            server_name: SERVER.into(),
            active_gateway_tls_certificate_fingerprint: self
                .gateway_state()
                .active_tls_fingerprint(),
            next_gateway_tls_certificate: next_tls,
            active_gateway_certificate_fingerprint: pq_certificate_fingerprint(&self.outgoing_leaf)
                .unwrap(),
            next_gateway_certificate: rotates_pq.then(|| self.successor_leaf.clone()),
            window: TransitionWindow::new(ACTIVATION - 7_200, ACTIVATION, RETIREMENT).unwrap(),
            reason: RotationReason::Scheduled,
            ca_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&self.ca.private)
        .unwrap()
    }

    fn authorization(
        &self,
        request: &ClientCertificateRotationRequest,
        now: u64,
    ) -> ClientCertificateStageAuthorization {
        let csr = rcgen::CertificateSigningRequestParams::from_der(
            &request.tls_csr.as_bytes().to_vec().into(),
        )
        .unwrap();
        let mut params = csr.params.clone();
        params.is_ca = rcgen::IsCa::NoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let leaf = rcgen::CertificateSigningRequestParams {
            params,
            public_key: csr.public_key,
        }
        .signed_by(&rcgen::Issuer::from_ca_cert_der(self.tls_ca.der(), &self.tls_ca_key).unwrap())
        .unwrap();
        let window = TransitionWindow::new(now - 60, now + 3_600, now + 30 * 86_400).unwrap();
        ClientCertificateStageAuthorization {
            format_version: CERTIFICATE_FORMAT_VERSION,
            protocol_version: CERTIFICATE_PROTOCOL_VERSION,
            trust_domain_id: trust_domain(),
            ca_epoch: 1,
            ca_tls_epoch: 1,
            issuer_kind: IssuerKind::Master,
            issuer_epoch: 0,
            issuer_authorization_fingerprint: Fingerprint::from_bytes([0; 32]),
            issuer_authorization: None,
            stage_id: Id16::new([5; 16]).unwrap(),
            request_fingerprint: request.fingerprint(),
            renewal_authorization_fingerprint: Fingerprint::of(b"operator approval"),
            renewal_approval: None,
            campaign_approval: None,
            gateway_wg_public_key: gateway_wg(),
            server_name: SERVER.into(),
            client_wg_public_key: client_wg(),
            active_generation: request.active_generation,
            next_generation: request.requested_generation,
            active_tls_certificate_fingerprint: request.active_tls_certificate_fingerprint,
            active_pq_certificate_fingerprint: request.active_pq_certificate_fingerprint,
            next_tls_ca_certificate_fingerprint: self.tls_anchor().fingerprint(),
            next_tls_certificate: DerCertificate::new(leaf.der().to_vec()).unwrap(),
            next_pq_certificate: pq_leaf(
                &self.ca,
                &request.new_ml_dsa_87_public_key,
                PqCertificateRole::Client,
                &client_wg(),
                4,
            ),
            issued_at: now,
            stage_expires_at: now + 900,
            window,
            reason: RotationReason::Scheduled,
            signature: MlDsa87Signature::placeholder(),
        }
        .sign(&self.ca.private)
        .unwrap()
    }

    fn grant(
        &self,
        authorization: &ClientCertificateStageAuthorization,
        receipt: GatewayCertificateStageReceipt,
    ) -> ClientCertificateRotationGrant {
        ClientCertificateRotationGrant {
            format_version: CERTIFICATE_FORMAT_VERSION,
            protocol_version: CERTIFICATE_PROTOCOL_VERSION,
            trust_domain_id: authorization.trust_domain_id,
            ca_epoch: authorization.ca_epoch,
            ca_tls_epoch: authorization.ca_tls_epoch,
            issuer_kind: authorization.issuer_kind,
            issuer_epoch: authorization.issuer_epoch,
            issuer_authorization_fingerprint: authorization.issuer_authorization_fingerprint,
            issuer_authorization: None,
            request_fingerprint: authorization.request_fingerprint,
            renewal_authorization_fingerprint: authorization.renewal_authorization_fingerprint,
            renewal_approval: None,
            campaign_approval: None,
            stage_receipt_fingerprint: receipt.fingerprint(),
            stage_receipt: receipt,
            gateway_wg_public_key: authorization.gateway_wg_public_key,
            server_name: authorization.server_name.clone(),
            client_wg_public_key: authorization.client_wg_public_key,
            active_generation: authorization.active_generation,
            next_generation: authorization.next_generation,
            active_tls_certificate_fingerprint: authorization.active_tls_certificate_fingerprint,
            active_pq_certificate_fingerprint: authorization.active_pq_certificate_fingerprint,
            next_tls_ca_certificate_fingerprint: authorization.next_tls_ca_certificate_fingerprint,
            next_tls_certificate: authorization.next_tls_certificate.clone(),
            next_pq_certificate: authorization.next_pq_certificate.clone(),
            stage_expires_at: authorization.stage_expires_at,
            window: authorization.window,
            reason: authorization.reason,
            signature: MlDsa87Signature::placeholder(),
        }
        .sign(&self.ca.private)
        .unwrap()
    }
}

/// The body of one request, its connection answered with `response`.
async fn serve_one(listener: &tokio::net::TcpListener, response: Vec<u8>) -> Vec<u8> {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (_, body) = read_request(&mut stream).await;
    stream.write_all(&response).await.unwrap();
    body
}

/// The head and the body of one complete request.
async fn read_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0; 4_096];
        let read = stream.read(&mut chunk).await.unwrap();
        assert_ne!(read, 0, "a complete request");
        bytes.extend_from_slice(&chunk[..read]);
        let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or_default();
        if bytes.len() >= end + 4 + length {
            return (head, bytes.split_off(end + 4));
        }
    }
}

fn json_response<T: serde::Serialize>(body: &T) -> Vec<u8> {
    let body = serde_json::to_vec(body).unwrap();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body);
    response
}

/// A bodiless answer. The commit route of the gateway says 204 once it has
/// taken a commit, and the client adopts on that status alone.
fn status(line: &str) -> Vec<u8> {
    format!("HTTP/1.1 {line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
}

async fn renew(scenario: Scenario) -> Outcome {
    let now = scenario.now;
    let domain = Domain::new();
    let transition = domain.transition(scenario.rotates_pq);
    let directory = tempfile::tempdir().unwrap();

    // The gateway registry: the client admitted, the transition installed.
    let mut registry = CertificateRegistry::bootstrap(
        directory.path().join("certificates.json"),
        RegistryState {
            trust_domain_id: trust_domain(),
            gateway: domain.gateway_state(),
            client_tls_ca: domain.client_tls_ca(),
            astra: domain.astra_profile(),
            issuer: None,
            peers: Default::default(),
            ledger: TrustLedger::default(),
        },
    )
    .unwrap();
    registry
        .admit(
            SUBJECT,
            &client_wg(),
            domain.client_generation(),
            domain.client_leaf.clone(),
        )
        .unwrap();
    registry
        .install_gateway_transition(&transition, ACTIVATION - 3_600)
        .unwrap();
    registry
        .publish_gateway_transition(2, &transition.fingerprint().unwrap())
        .unwrap();

    // The served identity, chosen as a restart chooses it.
    let fixture = pq_fixture();
    let (mut handler, _plane) = gateway_with(&fixture, "previous-psk", ProtectionMode::MlKem);
    let mut selected = registry.state().gateway.clone();
    if scenario.rolled_back {
        selected.service_rollback = Some(aether::certificates::state::GatewayServiceRollback {
            authorization_fingerprint: Fingerprint::of(b"rollback"),
            selected_certificate_fingerprint: selected.active_pq_fingerprint().unwrap(),
            expires_at: RETIREMENT,
        });
    }
    let serves_successor = scenario.forced_successor
        || (scenario.restarted
            && scenario.rotates_pq
            && matches!(
                served_identity_slot(Some(&selected), now).unwrap(),
                ServedIdentitySlot::Candidate { .. }
            ));
    let (served_leaf, served_key) = if serves_successor {
        (&domain.successor_leaf, &domain.successor.private)
    } else {
        (&domain.outgoing_leaf, &domain.outgoing.private)
    };
    handler.gateway_pq_certificate = served_leaf.clone();
    handler.gateway_pq_private_key = served_key.clone();

    // The client store, with or without the signed transition.
    let mut gateway = domain.gateway_state();
    if scenario.client_has_transition {
        gateway
            .install_transition(&transition, &TrustLedger::default(), ACTIVATION - 3_600)
            .unwrap();
    }
    if scenario.successor_revoked {
        let revoked = pq_certificate_fingerprint(&domain.successor_leaf).unwrap();
        gateway
            .apply_revocation(None, Some(&revoked), 1, None)
            .unwrap();
    }
    let mut store = TrustStore::new(
        directory.path().join("trust.json"),
        TrustState {
            credential_registry: None,
            trust_domain_id: trust_domain(),
            client_wg_public_key: client_wg(),
            gateway,
            client_tls_ca: domain.client_tls_ca(),
            astra: domain.astra_profile(),
            issuer_epoch: 1,
            issuer: None,
            certificates: ClientCertificateState::new(domain.client_generation()),
            staged_gateway_transition: None,
            ledger: TrustLedger::default(),
        },
    );
    store.save().unwrap();

    orion_core::identity_store::install_test_sealing(Zeroizing::new([7; 32])).ok();
    let identities = ProtectedIdentityStore::at(directory.path().join("identities"));
    let active = ActiveIdentity::from_bundle(&ClientIdentityBundle {
        identity: SUBJECT.into(),
        certificate_chain: vec![STANDARD.encode(domain.client_tls.as_bytes())],
        private_key: STANDARD.encode([7; 64]).into(),
        pq_certificate: STANDARD.encode(serde_json::to_vec(&domain.client_leaf).unwrap()),
        pq_private_key: STANDARD.encode(domain.client.private.as_slice()).into(),
    })
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut session = RenewalSession::prepare(&store, SUBJECT, &base, now).unwrap();
    session.sign(&active).unwrap();

    // Staging and receipt, as `AstraStageHandler::stage` does them.
    let authorization = domain.authorization(session.request(), now);
    let receipt = registry.stage(&client_wg(), &authorization, now).unwrap();
    let mut receipt = handler.sign_stage_receipt(receipt).unwrap();
    if scenario.mixed {
        receipt.gateway_certificate_fingerprint =
            pq_certificate_fingerprint(&domain.outgoing_leaf).unwrap();
        receipt = receipt.sign(served_key).unwrap();
    }

    // The authority verifies under the leaf the gateway says it serves.
    let served = handler.served_pq_certificate();
    let authority = receipt
        .verify(
            &MlDsa87PublicKey::parse(&served.ml_dsa_87_public_key).unwrap(),
            &pq_certificate_fingerprint(&served).unwrap(),
            &authorization,
        )
        .is_ok();
    let grant = domain.grant(&authorization, receipt);

    let operation = ClientRenewalOperationView {
        operation_id: Id16::new([6; 16]).unwrap(),
        state: ClientRenewalOperationState::PendingGrant,
        client_wg_public_key: client_wg(),
        request_fingerprint: session.request_fingerprint(),
        operation_manifest_fingerprint: Fingerprint::of(b"manifest"),
        created_at: now,
        expires_at: now + 300,
        signer_request_token: None,
        signer_result_token: None,
        grant: None,
    };
    let granted = ClientRenewalOperationView {
        state: ClientRenewalOperationState::PendingCommit,
        grant: Some(Box::new(grant)),
        ..operation.clone()
    };
    let peer = tokio::spawn(async move {
        serve_one(&listener, json_response(&operation)).await;
        serve_one(&listener, json_response(&granted)).await;
        serve_one(&listener, status("204 No Content")).await
    });
    session.open().await.unwrap();
    let advanced = session
        .advance(&mut store, &identities, SUBJECT, &active, now)
        .await;
    let client = matches!(advanced, Ok(RenewalStep::Committed { .. }));
    let gateway = if client {
        let body: StageCommitRequest = serde_json::from_slice(&peer.await.unwrap()).unwrap();
        Some(
            registry
                .commit(&client_wg(), &body.commit, &body.grant, now)
                .is_ok(),
        )
    } else {
        peer.abort();
        None
    };
    Outcome {
        authority,
        client,
        gateway,
    }
}

/// The restarted gateway signs with the successor: the receipt must name it,
/// and every verifier must accept it.
#[tokio::test]
async fn a_renewal_completes_when_the_restarted_gateway_signs_with_the_successor() {
    assert_eq!(renew(RESTARTED_IN_OVERLAP).await, ACCEPTED);
}

#[tokio::test]
async fn a_renewal_completes_while_the_gateway_still_serves_the_outgoing_leaf() {
    let scenario = Scenario {
        restarted: false,
        ..RESTARTED_IN_OVERLAP
    };
    assert_eq!(renew(scenario).await, ACCEPTED);
}

#[tokio::test]
async fn a_renewal_completes_under_a_service_rollback() {
    let scenario = Scenario {
        rolled_back: true,
        ..RESTARTED_IN_OVERLAP
    };
    assert_eq!(renew(scenario).await, ACCEPTED);
}

#[tokio::test]
async fn a_renewal_completes_across_a_tls_only_rotation() {
    let scenario = Scenario {
        rotates_pq: false,
        ..RESTARTED_IN_OVERLAP
    };
    assert_eq!(renew(scenario).await, ACCEPTED);
}

#[tokio::test]
async fn the_client_refuses_the_successor_one_second_before_activation() {
    let scenario = Scenario {
        now: ACTIVATION - 1,
        forced_successor: true,
        ..RESTARTED_IN_OVERLAP
    };
    assert_eq!(renew(scenario).await, REFUSED_BY_CLIENT);
}

#[tokio::test]
async fn the_client_refuses_a_successor_it_has_not_installed() {
    let scenario = Scenario {
        client_has_transition: false,
        ..RESTARTED_IN_OVERLAP
    };
    assert_eq!(renew(scenario).await, REFUSED_BY_CLIENT);
}

#[tokio::test]
async fn the_client_refuses_a_revoked_successor() {
    let scenario = Scenario {
        successor_revoked: true,
        ..RESTARTED_IN_OVERLAP
    };
    assert_eq!(renew(scenario).await, REFUSED_BY_CLIENT);
}

#[tokio::test]
async fn a_receipt_mixing_one_leaf_s_key_with_the_other_s_fingerprint_is_refused() {
    let scenario = Scenario {
        mixed: true,
        ..RESTARTED_IN_OVERLAP
    };
    assert_eq!(
        renew(scenario).await,
        Outcome {
            authority: false,
            client: false,
            gateway: None,
        }
    );
}

#[tokio::test]
async fn the_client_refuses_the_outgoing_leaf_once_it_is_retired() {
    let scenario = Scenario {
        now: RETIREMENT + 1,
        restarted: false,
        ..RESTARTED_IN_OVERLAP
    };
    assert_eq!(renew(scenario).await, REFUSED_BY_CLIENT);
}
