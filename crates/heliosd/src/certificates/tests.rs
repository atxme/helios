use super::*;
use aether::certificates::client::ClientCertificateGeneration;
use aether::certificates::encoding::{
    generate_ml_dsa_87_keypair, DerCertificate, Fingerprint, Id16, MlDsa87Signature, TrustDomainId,
};
use aether::certificates::revocation::{
    EmergencyCertificateRevocation, RevocationReason, RevocationScope,
};
use aether::certificates::state::{
    AstraProfile, ClientCertificateState, ClientTlsCaState, GatewayCertificateState,
};
use aether::certificates::transport::TrustUpdateRequest;
use aether::certificates::CERTIFICATE_PROTOCOL_VERSION;
use aether::key_negotiation::{
    issue_pq_certificate, PqCertificate, PqCertificateRole, PQ_CERTIFICATE_VERSION,
};
use helios_provisioning::certificates::{PeerCertificates, RegistryState};

fn key(seed: u8) -> WireGuardKey {
    WireGuardKey::from_bytes([seed; 32])
}

fn generation() -> ClientCertificateGeneration {
    ClientCertificateGeneration {
        generation: 4,
        ca_tls_epoch: 1,
        tls_ca_certificate_fingerprint: Fingerprint::of(b"tls ca"),
        tls_certificate_fingerprint: Fingerprint::of(b"client tls"),
        pq_certificate_fingerprint: Fingerprint::of(b"client pq"),
        not_before: 0,
        not_after: 1_000_000,
    }
}

/// A signed leaf: the fingerprint of a PQ certificate covers its
/// signature, so an unsigned placeholder has no fingerprint at all.
fn signed_leaf(role: PqCertificateRole, subject: &str, serial: u8) -> PqCertificate {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let (ca_private, _) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, subject_public) = generate_ml_dsa_87_keypair().expect("keygen");
    issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [serial; 16],
            subject: subject.into(),
            issuer: "CA-PQ".into(),
            role,
            wireguard_public_key: key(9).to_base64(),
            ml_dsa_87_public_key: STANDARD.encode(subject_public.as_bytes()),
            not_before_unix: 0,
            not_after_unix: 1_000_000,
            ml_dsa_87_signature: String::new(),
        },
        &ca_private,
    )
    .expect("issue")
}

fn gateway_leaf() -> PqCertificate {
    signed_leaf(PqCertificateRole::Gateway, "gateway.example", 1)
}

pub(crate) fn state() -> RegistryState {
    let (_, anchor) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service) = generate_ml_dsa_87_keypair().expect("keygen");
    RegistryState {
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        gateway: GatewayCertificateState {
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            gateway_wg_public_key: key(9),
            server_name: "gateway.example".into(),
            ca_epoch: 1,
            current_ca_public_key: anchor,
            next_ca_public_key: None,
            next_ca_transition_fingerprint: None,
            ca_activation_at: None,
            ca_retire_active_at: None,
            active_gateway_identity_epoch: 3,
            gateway_decision_epoch: 3,
            next_gateway_identity_epoch: None,
            next_transition_fingerprint: None,
            last_aborted_transition: None,
            active_gateway_tls_certificate: DerCertificate::new(vec![1; 64]).expect("der"),
            next_gateway_tls_certificate: None,
            active_gateway_certificate: gateway_leaf(),
            next_gateway_certificate: None,
            activation_at: None,
            retire_active_at: None,
            published: false,
            revoked: false,
            revocation_epoch: 0,
            service_rollback: None,
            awaited_replacement: None,
        },
        client_tls_ca: ClientTlsCaState {
            ca_tls_epoch: 2,
            // A genuine anchor, not a stub: the enrolment block ships this
            // certificate to every client, and Orion parses it at import.
            // A placeholder here would let the block pass these tests and
            // be refused on the machine it was emitted for.
            active_client_tls_ca_certificate: aether::certificates::test_x509::client_material(
                "workstation",
            )
            .authority,
            next_client_tls_ca_certificate: None,
            next_transition_fingerprint: None,
            activation_at: None,
            retire_active_at: None,
        },
        astra: AstraProfile {
            authority_url: "https://astra.example".into(),
            webauthn_rp_id: "astra.example".into(),
            astra_policy_fingerprint: aether::certificates::approval::AstraPolicyPin::new(
                Fingerprint::of(b"policy"),
            )
            .expect("policy pin"),
            credential_registry_epoch: 1,
            credential_bindings: Default::default(),
            active_astra_service_public_key: service,
            next_astra_service_public_key: None,
            next_service_key_transition_fingerprint: None,
            astra_service_key_epoch: 5,
            service_key_activation_at: None,
            service_key_retire_active_at: None,
            service_key_revocation_epoch: 0,
            last_emergency_replacement_fingerprint: None,
        },
        issuer: None,
        peers: Default::default(),
        ledger: Default::default(),
    }
}

pub(crate) fn peer() -> PeerCertificates {
    PeerCertificates {
        name: "workstation".into(),
        state: ClientCertificateState::new(generation()),
        active_pq_certificate: signed_leaf(PqCertificateRole::Client, "workstation", 2),
        staged_pq_certificate: None,
        distribution: None,
        pins_refused: false,
    }
}

/// A relayed recovery commit whose shape is right and whose stage is not.
///
/// The signatures are placeholders on purpose: every assertion that uses
/// this refuses **before** any signature is read, and building real ones
/// would hide which check actually fired.
fn relayed_commit() -> ::astra_channel::RelayedStageCommit {
    use aether::certificates::authority::RotationReason;
    use aether::certificates::client::{
        ClientCertificateStageAuthorization, ClientCertificateStageCommit,
    };
    use aether::certificates::encoding::MlDsa87Signature;
    use aether::certificates::window::TransitionWindow;

    let stage_id = Id16::new([4; 16]).expect("id");
    let authorization = ClientCertificateStageAuthorization {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        ca_tls_epoch: 2,
        issuer_kind: aether::certificates::client::IssuerKind::Master,
        issuer_epoch: 1,
        issuer_authorization_fingerprint: Fingerprint::from_bytes([0; 32]),
        issuer_authorization: None,
        stage_id,
        request_fingerprint: Fingerprint::of(b"recovery request"),
        renewal_authorization_fingerprint: Fingerprint::of(b"approval"),
        renewal_approval: None,
        campaign_approval: None,
        gateway_wg_public_key: key(9),
        server_name: "gateway.example".into(),
        client_wg_public_key: key(2),
        active_generation: 4,
        next_generation: 5,
        active_tls_certificate_fingerprint: Fingerprint::of(b"client tls"),
        active_pq_certificate_fingerprint: Fingerprint::of(b"client pq"),
        next_tls_ca_certificate_fingerprint: Fingerprint::of(b"tls ca"),
        next_tls_certificate: DerCertificate::new(vec![2; 64]).expect("der"),
        next_pq_certificate: signed_leaf(PqCertificateRole::Client, "workstation", 5),
        issued_at: 1_000,
        stage_expires_at: 4_000,
        window: TransitionWindow::new(1_000, 2_000, 9_000).expect("window"),
        reason: RotationReason::ExpiredRecovery,
        signature: MlDsa87Signature::placeholder(),
    };
    let commit = ClientCertificateStageCommit {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: authorization.trust_domain_id,
        stage_id,
        grant_fingerprint: Fingerprint::of(b"grant"),
        stage_receipt_fingerprint: Fingerprint::of(b"receipt"),
        gateway_wg_public_key: authorization.gateway_wg_public_key,
        client_wg_public_key: authorization.client_wg_public_key,
        active_generation: 4,
        staged_generation: 5,
        staged_tls_certificate_fingerprint: Fingerprint::of(b"staged tls"),
        staged_pq_certificate_fingerprint: Fingerprint::of(b"staged pq"),
        stage_expires_at: 4_000,
        committed_at: 1_100,
        active_pq_signature: MlDsa87Signature::placeholder(),
        staged_pq_signature: MlDsa87Signature::placeholder(),
    };
    let grant = aether::certificates::client::ClientCertificateRotationGrant {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: authorization.trust_domain_id,
        ca_epoch: 1,
        ca_tls_epoch: 2,
        issuer_kind: authorization.issuer_kind,
        issuer_epoch: 1,
        issuer_authorization_fingerprint: authorization.issuer_authorization_fingerprint,
        issuer_authorization: None,
        request_fingerprint: authorization.request_fingerprint,
        renewal_authorization_fingerprint: authorization.renewal_authorization_fingerprint,
        renewal_approval: None,
        campaign_approval: None,
        stage_receipt_fingerprint: Fingerprint::of(b"receipt"),
        stage_receipt: aether::certificates::client::GatewayCertificateStageReceipt {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            protocol_version: CERTIFICATE_PROTOCOL_VERSION,
            trust_domain_id: authorization.trust_domain_id,
            stage_id,
            stage_authorization_fingerprint: Fingerprint::of(b"authorization"),
            request_fingerprint: authorization.request_fingerprint,
            renewal_authorization_fingerprint: authorization.renewal_authorization_fingerprint,
            gateway_wg_public_key: authorization.gateway_wg_public_key,
            client_wg_public_key: authorization.client_wg_public_key,
            active_generation: 4,
            staged_generation: 5,
            staged_tls_certificate_fingerprint: Fingerprint::of(b"staged tls"),
            staged_pq_certificate_fingerprint: Fingerprint::of(b"staged pq"),
            persisted_at: 1_050,
            stage_expires_at: 4_000,
            active_gateway_identity_epoch: 3,
            gateway_decision_epoch: 3,
            gateway_certificate_fingerprint: Fingerprint::of(b"gateway pq"),
            gateway_signature: MlDsa87Signature::placeholder(),
        },
        gateway_wg_public_key: authorization.gateway_wg_public_key,
        server_name: authorization.server_name.clone(),
        client_wg_public_key: authorization.client_wg_public_key,
        active_generation: 4,
        next_generation: 5,
        active_tls_certificate_fingerprint: authorization.active_tls_certificate_fingerprint,
        active_pq_certificate_fingerprint: authorization.active_pq_certificate_fingerprint,
        next_tls_ca_certificate_fingerprint: authorization.next_tls_ca_certificate_fingerprint,
        next_tls_certificate: authorization.next_tls_certificate.clone(),
        next_pq_certificate: authorization.next_pq_certificate.clone(),
        stage_expires_at: 4_000,
        window: authorization.window,
        reason: authorization.reason,
        signature: MlDsa87Signature::placeholder(),
    };
    ::astra_channel::RelayedStageCommit {
        authorization: Box::new(authorization),
        commit: Box::new(commit),
        grant: Box::new(grant),
    }
}

/// A request that declares exactly what the gateway serves.
fn request(state: &RegistryState, peer: &PeerCertificates) -> TrustUpdateRequest {
    TrustUpdateRequest {
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        request_id: Id16::new([7; 16]).expect("id"),
        trust_domain_id: state.trust_domain_id,
        gateway_wg_public_key: state.gateway.gateway_wg_public_key,
        client_wg_public_key: key(2),
        ca_epoch: state.gateway.ca_epoch,
        ca_tls_epoch: state.client_tls_ca.ca_tls_epoch,
        astra_service_key_epoch: state.astra.astra_service_key_epoch,
        issuer_epoch: 0,
        active_gateway_identity_epoch: state.gateway.active_gateway_identity_epoch,
        gateway_decision_epoch: state.gateway.gateway_decision_epoch,
        client_identity_generation: peer.state.active.generation,
        active_gateway_tls_certificate_fingerprint: state.gateway.active_tls_fingerprint(),
        active_gateway_certificate_fingerprint: state
            .gateway
            .active_pq_fingerprint()
            .expect("fingerprint"),
        active_client_tls_certificate_fingerprint: peer.state.active.tls_certificate_fingerprint,
        active_client_pq_certificate_fingerprint: peer.state.active.pq_certificate_fingerprint,
        client_pq_certificate_fingerprint: Fingerprint::of(b"presented"),
        base_state_fingerprint: Fingerprint::of(b"base state"),
    }
}

/// A relayed request, whose signature this side never checks.
///
/// `prepare_from_authority` relays and does not verify: the gateway
/// already verified the request before deciding the caller was behind, and
/// the authority verifies it again under the peer snapshot it is handed.
/// A fixture that had to produce a real signature would be testing those
/// two, not this one.
fn authenticated_request(
    peer_key: &WireGuardKey,
) -> aether::certificates::transport::AuthenticatedTrustUpdateRequest {
    let mut state = state();
    state.peers.insert(peer_key.to_base64(), peer());
    let peer = state
        .peers
        .get(&peer_key.to_base64())
        .expect("peer")
        .clone();
    aether::certificates::transport::AuthenticatedTrustUpdateRequest {
        request: request(&state, &peer),
        certificate: peer.active_pq_certificate.clone(),
        ml_dsa_87_signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
    }
}

/// An authority that hands back exactly what it was built with.
///
/// The gateway is not supposed to inspect a prepared transaction — the
/// registry's own `stage_distribution` is the check — so the stub answers
/// unconditionally and the test asserts on what the queue then holds.
struct StubAuthority {
    prepared: ::astra_channel::PreparedTrustUpdate,
}

#[async_trait::async_trait]
impl ::astra_channel::TrustUpdatePreparer for StubAuthority {
    async fn prepare(
        &self,
        _relayed: &::astra_channel::RelayedTrustUpdatePreparation,
    ) -> Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal> {
        Ok(self.prepared.clone())
    }
}

/// A registry on a disposable path, and a signer that signs nothing.
///
/// `admit_peer` never reaches the signer — it records a generation the
/// operator issued — so a stub that refuses is enough, and it makes the
/// test say out loud that admission borrows no gateway key.
struct RefusingSigner(PqCertificate);

impl StageReceiptSigner for RefusingSigner {
    fn sign_stage_receipt(
        &self,
        _receipt: GatewayCertificateStageReceipt,
    ) -> Result<GatewayCertificateStageReceipt, CertificateError> {
        Err(CertificateError::Signing)
    }

    fn served_pq_certificate(&self) -> PqCertificate {
        self.0.clone()
    }
}

fn service(state: RegistryState) -> (CertificateService, tempfile::TempDir) {
    let directory = tempfile::tempdir().expect("tempdir");
    let registry =
        CertificateRegistry::bootstrap(directory.path().join("certificates.json"), state)
            .expect("registry");
    (
        CertificateService::new(
            Arc::new(Mutex::new(registry)),
            Arc::new(RefusingSigner(gateway_leaf())),
        ),
        directory,
    )
}

#[tokio::test]
async fn trust_enrolment_rejects_malformed_and_unadmitted_keys() {
    let (service, _directory) = service(state());

    assert!(matches!(
        service.trust_enrolment("not a wireguard key").await,
        Err(TrustUpdateRefusal::Rejected)
    ));
    assert!(matches!(
        service.trust_enrolment(&key(2).to_base64()).await,
        Err(TrustUpdateRefusal::Rejected)
    ));
}

#[tokio::test]
async fn trust_enrolment_returns_the_registered_peer_trust_block() {
    let peer_key = key(2);
    let mut registry_state = state();
    registry_state.peers.insert(peer_key.to_base64(), peer());
    let expected_domain = registry_state.trust_domain_id.to_hex();
    let expected_anchor = registry_state.gateway.current_ca_public_key.to_base64();
    let (service, _directory) = service(registry_state);

    let view = service
        .trust_enrolment(&peer_key.to_base64())
        .await
        .expect("admitted peer has an enrolment view");

    assert_eq!(view.trust_domain_id, expected_domain);
    assert_eq!(view.ca_pq_public_key, expected_anchor);
    assert_eq!(view.ca_epoch, 1);
    assert_eq!(view.ca_tls_epoch, 2);
    assert_eq!(view.client_generation, 4);
    assert_eq!(view.active_gateway_identity_epoch, 3);
    assert_eq!(view.gateway_decision_epoch, 3);
    assert_eq!(view.astra_authority_url, "https://astra.example");
    assert_eq!(view.webauthn_rp_id, "astra.example");
}

#[tokio::test]
async fn domain_returns_a_single_registry_snapshot_including_peer_state() {
    let peer_key = key(2);
    let mut registry_state = state();
    registry_state.peers.insert(peer_key.to_base64(), peer());
    let expected_domain = registry_state.trust_domain_id.to_hex();
    let (service, _directory) = service(registry_state);

    let view = service.domain().await.expect("domain snapshot");

    assert_eq!(view.trust_domain_id, expected_domain);
    assert_eq!(view.server_name, "gateway.example");
    assert_eq!(view.ca_epoch, 1);
    assert_eq!(view.client_tls_ca_epoch, 2);
    assert_eq!(view.gateway_identity_epoch, 3);
    assert!(view.now_unix > 0);
    assert_eq!(view.peers.len(), 1);
    assert_eq!(view.peers[0].name, "workstation");
    assert_eq!(view.peers[0].wg_public_key, peer_key.to_base64());
    assert_eq!(view.peers[0].generation, 4);
}

#[tokio::test]
async fn malformed_stage_commit_caller_is_rejected_without_registry_mutation() {
    let peer_key = key(2);
    let mut registry_state = state();
    registry_state.peers.insert(peer_key.to_base64(), peer());
    let (service, _directory) = service(registry_state);
    let before = service.registry.lock().await.state().clone();
    let relayed = relayed_commit();
    let request = Box::new(aether::certificates::client::StageCommitRequest {
        commit: *relayed.commit,
        grant: *relayed.grant,
    });

    assert_eq!(
        service.stage_commit("not a wireguard key", request).await,
        Err(TrustUpdateRefusal::Rejected)
    );
    assert_eq!(*service.registry.lock().await.state(), before);
}

#[tokio::test]
async fn malformed_trust_update_caller_is_rejected_before_authority_io() {
    let peer_key = key(2);
    let mut registry_state = state();
    registry_state.peers.insert(peer_key.to_base64(), peer());
    let (service, _directory) = service(registry_state);
    let before = service.registry.lock().await.state().clone();

    assert!(matches!(
        service
            .trust_update("not a wireguard key", authenticated_request(&key(2)))
            .await,
        Err(TrustUpdateRefusal::Rejected)
    ));
    assert_eq!(*service.registry.lock().await.state(), before);
}

/// A client leaf issued to one exact WireGuard key, with a real signature.
fn client_leaf(wg_public_key: &WireGuardKey, not_after: u64) -> PqCertificate {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let (ca_private, _) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, subject_public) = generate_ml_dsa_87_keypair().expect("keygen");
    issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [3; 16],
            subject: "workstation".into(),
            issuer: "CA-PQ".into(),
            role: PqCertificateRole::Client,
            wireguard_public_key: wg_public_key.to_base64(),
            ml_dsa_87_public_key: STANDARD.encode(subject_public.as_bytes()),
            not_before_unix: 100,
            not_after_unix: not_after,
            ml_dsa_87_signature: String::new(),
        },
        &ca_private,
    )
    .expect("issue")
}

/// Admission is where a peer enters the registry, and it enters whole:
/// both leaves, the anchor they chain to, and the window in which they may
/// be presented. Without this row there is no trust block, therefore a
/// profile that connects and can never renew — and nothing says so until
/// 80 % of a leaf's life.
#[tokio::test]
async fn admission_records_the_first_generation_from_the_two_leaves() {
    let state = state();
    let anchor = state
        .client_tls_ca
        .active_client_tls_ca_certificate
        .fingerprint();
    let (service, _directory) = service(state);
    let peer_key = key(2);
    let material = aether::certificates::test_x509::client_material("workstation");
    let leaf = client_leaf(&peer_key, 500_000);

    service
        .admit_peer(
            "workstation",
            &peer_key.to_base64(),
            material.leaf.clone(),
            Box::new(leaf.clone()),
        )
        .await
        .expect("admission");

    let registry = service.registry.lock().await;
    let recorded = registry.peer(&peer_key).expect("peer recorded");
    assert_eq!(recorded.name, "workstation");
    assert_eq!(recorded.state.active.generation, 1);
    assert_eq!(
        recorded.state.active.tls_certificate_fingerprint,
        material.leaf.fingerprint()
    );
    assert_eq!(
        recorded.state.active.pq_certificate_fingerprint,
        aether::certificates::gateway::pq_certificate_fingerprint(&leaf).expect("fingerprint")
    );
    assert_eq!(
        recorded.state.active.tls_ca_certificate_fingerprint, anchor,
        "the generation names the anchor the registry actually holds"
    );
    // The narrower of the two windows: the PQ leaf expires first here, and
    // a generation is only presentable while both halves are.
    assert_eq!(recorded.state.active.not_after, 500_000);
}

/// An interrupted admission is re-run by the operator. The second attempt
/// has to finish it, not refuse it — otherwise the registry holds a row
/// they cannot get rid of and cannot complete.
#[tokio::test]
async fn re_admitting_an_unchanged_peer_is_a_no_op() {
    let (service, _directory) = service(state());
    let peer_key = key(2);
    let material = aether::certificates::test_x509::client_material("workstation");
    let leaf = client_leaf(&peer_key, 500_000);

    for _ in 0..2 {
        service
            .admit_peer(
                "workstation",
                &peer_key.to_base64(),
                material.leaf.clone(),
                Box::new(leaf.clone()),
            )
            .await
            .expect("admission");
    }

    assert_eq!(service.registry.lock().await.state().peers.len(), 1);
}

/// The PQ leaf names the WireGuard key it belongs to. Recording it against
/// another one assembles an identity the domain never issued — §3.3 refuses
/// exactly that pair at the other end, and it must not be creatable here.
#[tokio::test]
async fn a_leaf_naming_another_peer_is_refused() {
    let (service, _directory) = service(state());
    let material = aether::certificates::test_x509::client_material("workstation");
    let leaf = client_leaf(&key(2), 500_000);

    let refusal = service
        .admit_peer(
            "workstation",
            &key(3).to_base64(),
            material.leaf,
            Box::new(leaf),
        )
        .await
        .expect_err("a leaf naming another peer must be refused");
    assert!(matches!(refusal, TrustUpdateRefusal::Rejected));
}

/// A PQ leaf issued for more than 825 days is not recorded: every negotiation
/// would refuse it (spec §3.4, ECA-04).
#[tokio::test]
async fn a_leaf_longer_than_825_days_is_refused() {
    let (service, _directory) = service(state());
    let peer_key = key(2);
    let material = aether::certificates::test_x509::client_material("workstation");
    let longest = 100 + aether::key_negotiation::MAX_PQ_CERTIFICATE_LIFETIME_SECS;
    // No issuer signs it: the leaf is lengthened after its issuance.
    let mut leaf = client_leaf(&peer_key, longest);
    leaf.not_after_unix = longest + 1;

    let refusal = service
        .admit_peer(
            "workstation",
            &peer_key.to_base64(),
            material.leaf.clone(),
            Box::new(leaf),
        )
        .await
        .expect_err("a leaf longer than 825 days must be refused");
    assert!(matches!(refusal, TrustUpdateRefusal::Rejected));
    assert!(service.registry.lock().await.peer(&peer_key).is_none());

    service
        .admit_peer(
            "workstation",
            &peer_key.to_base64(),
            material.leaf,
            Box::new(client_leaf(&peer_key, longest)),
        )
        .await
        .expect("825 days exactly");
}

/// `heliosd peer add` runs in another process and may not write the
/// registry — the daemon holds it in memory, and a second writer would be
/// overwritten at the next persist. So the console queues, and the daemon
/// records: this is that hand-off, end to end.
#[tokio::test]
async fn a_queued_console_admission_becomes_a_generation() {
    use base64::Engine as _;
    let (service, directory) = service(state());
    let registry_path = directory.path().join("certificates.json");
    let peer_key = key(2);
    let material = aether::certificates::test_x509::client_material("workstation");
    let leaf = client_leaf(&peer_key, 500_000);
    let encoder = base64::engine::general_purpose::STANDARD;

    let path = queue_admission(
        &registry_path,
        &QueuedAdmission {
            name: "workstation".into(),
            client_wg_public_key: peer_key.to_base64(),
            tls_certificate: encoder.encode(material.leaf.as_bytes()),
            pq_certificate: encoder.encode(serde_json::to_vec(&leaf).expect("json")),
        },
    )
    .expect("queued");

    let name = service
        .record_queued_admission(&path)
        .await
        .expect("recorded");

    assert_eq!(name, "workstation");
    let registry = service.registry.lock().await;
    assert_eq!(
        registry
            .peer(&peer_key)
            .expect("peer recorded")
            .state
            .active
            .generation,
        1
    );
}

#[tokio::test]
async fn queued_admission_decode_failures_leave_the_registry_unchanged() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let (service, directory) = service(state());
    let valid_tls = aether::certificates::test_x509::client_material("workstation");
    let valid_pq = client_leaf(&key(2), 500_000);
    let tls = STANDARD.encode(valid_tls.leaf.as_bytes());
    let pq = STANDARD.encode(serde_json::to_vec(&valid_pq).expect("PQ JSON"));
    let invalid_tls_base64 = serde_json::to_vec(&QueuedAdmission {
        name: "workstation".into(),
        client_wg_public_key: key(2).to_base64(),
        tls_certificate: "%%%".into(),
        pq_certificate: pq,
    })
    .expect("admission JSON");
    let invalid_pq_base64 = serde_json::to_vec(&QueuedAdmission {
        name: "workstation".into(),
        client_wg_public_key: key(2).to_base64(),
        tls_certificate: tls.clone(),
        pq_certificate: "%%%".into(),
    })
    .expect("admission JSON");
    let invalid_pq_json = serde_json::to_vec(&QueuedAdmission {
        name: "workstation".into(),
        client_wg_public_key: key(2).to_base64(),
        tls_certificate: tls.clone(),
        pq_certificate: STANDARD.encode(b"not JSON"),
    })
    .expect("admission JSON");
    let mismatched_peer = serde_json::to_vec(&QueuedAdmission {
        name: "workstation".into(),
        client_wg_public_key: key(2).to_base64(),
        tls_certificate: tls,
        pq_certificate: STANDARD
            .encode(serde_json::to_vec(&client_leaf(&key(3), 500_000)).expect("PQ JSON")),
    })
    .expect("admission JSON");

    for (name, document, expected_error) in [
        ("bad-json", b"{".as_slice(), "reading the queued admission"),
        (
            "bad-tls-base64",
            invalid_tls_base64.as_slice(),
            "TLS certificate is not base64",
        ),
        (
            "bad-pq-base64",
            invalid_pq_base64.as_slice(),
            "PQ certificate is not base64",
        ),
        (
            "bad-pq-json",
            invalid_pq_json.as_slice(),
            "PQ certificate is not a JSON document",
        ),
        (
            "mismatched-peer",
            mismatched_peer.as_slice(),
            "registry refused it: Rejected",
        ),
    ] {
        let path = directory.path().join(name);
        std::fs::write(&path, document).expect("write queued document");
        let error = service
            .record_queued_admission(&path)
            .await
            .expect_err("invalid admission document");
        assert!(error.to_string().contains(expected_error), "{error:#}");
        assert!(service.registry.lock().await.state().peers.is_empty());
    }
}

#[tokio::test]
async fn admission_drain_records_valid_files_and_removes_refused_json_only() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let (service, directory) = service(state());
    let registry_path = directory.path().join("certificates.json");
    let peer_key = key(2);
    let material = aether::certificates::test_x509::client_material("workstation");
    let leaf = client_leaf(&peer_key, 500_000);
    let valid_path = queue_admission(
        &registry_path,
        &QueuedAdmission {
            name: "workstation".into(),
            client_wg_public_key: peer_key.to_base64(),
            tls_certificate: STANDARD.encode(material.leaf.as_bytes()),
            pq_certificate: STANDARD.encode(serde_json::to_vec(&leaf).expect("PQ JSON")),
        },
    )
    .expect("queue valid admission");
    let inbox = super::admission::admission_inbox(&registry_path);
    let refused_path = inbox.join("refused.json");
    let ignored_path = inbox.join("notes.txt");
    std::fs::write(&refused_path, b"not JSON").expect("write refused admission");
    std::fs::write(&ignored_path, b"not an admission").expect("write unrelated file");

    super::admission::drain_admission_inbox(&service, &inbox).await;

    assert!(!valid_path.exists(), "recorded JSON is consumed");
    assert!(!refused_path.exists(), "refused JSON is consumed too");
    assert!(ignored_path.exists(), "non-JSON files are left alone");
    let registry = service.registry.lock().await;
    assert_eq!(registry.state().peers.len(), 1);
    assert_eq!(
        registry
            .peer(&peer_key)
            .expect("recorded peer")
            .state
            .active
            .generation,
        1
    );
}

#[test]
fn admission_queue_replaces_the_same_identity_and_uses_private_permissions() {
    let directory = tempfile::tempdir().expect("tempdir");
    let registry_path = directory.path().join("certificates.json");
    let admission = QueuedAdmission {
        name: "workstation".into(),
        client_wg_public_key: key(2).to_base64(),
        tls_certificate: "tls-first".into(),
        pq_certificate: "pq-first".into(),
    };
    let first = queue_admission(&registry_path, &admission).expect("first queue");
    let replacement = QueuedAdmission {
        tls_certificate: "tls-second".into(),
        pq_certificate: "pq-second".into(),
        ..admission
    };
    let second = queue_admission(&registry_path, &replacement).expect("replacement queue");

    assert_eq!(first, second);
    assert_eq!(
        std::fs::read_dir(super::admission::admission_inbox(&registry_path))
            .expect("inbox")
            .count(),
        1
    );
    let stored: QueuedAdmission =
        serde_json::from_slice(&std::fs::read(&second).expect("stored admission"))
            .expect("decode stored admission");
    assert_eq!(stored.tls_certificate, "tls-second");
    assert_eq!(stored.pq_certificate, "pq-second");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&first)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(super::admission::admission_inbox(&registry_path))
                .expect("directory metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}

#[test]
fn admission_queue_refuses_a_registry_path_inside_a_regular_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let blocked_parent = directory.path().join("not-a-directory");
    std::fs::write(&blocked_parent, b"owned fixture").expect("write blocking file");
    let registry_path = blocked_parent.join("certificates.json");
    let admission = QueuedAdmission {
        name: "workstation".into(),
        client_wg_public_key: key(2).to_base64(),
        tls_certificate: "public TLS leaf".into(),
        pq_certificate: "public PQ leaf".into(),
    };

    let error = queue_admission(&registry_path, &admission)
        .expect_err("the inbox cannot be created beneath a regular file");

    assert!(format!("{error:#}").contains("creating"));
    assert_eq!(
        std::fs::read(&blocked_parent).expect("blocking file remains"),
        b"owned fixture"
    );
    assert!(!blocked_parent.join("admissions").exists());
}

#[tokio::test]
async fn admission_drain_ignores_a_missing_or_non_directory_inbox() {
    let (service, directory) = service(state());
    let missing = directory.path().join("missing-inbox");

    super::admission::drain_admission_inbox(&service, &missing).await;

    let not_a_directory = directory.path().join("regular-file");
    std::fs::write(&not_a_directory, b"owned fixture").expect("write fixture");
    super::admission::drain_admission_inbox(&service, &not_a_directory).await;

    assert_eq!(
        std::fs::read(&not_a_directory).expect("fixture remains"),
        b"owned fixture"
    );
    assert!(service.registry.lock().await.state().peers.is_empty());
}

/// The block a profile carries is exactly what the registry holds, and it
/// is readable by the consumer that will use it. Eleven values copied by
/// hand between two shells is eleven places to paste the wrong one, and
/// the failure surfaces months later at 80 % of a leaf's life.
#[test]
fn the_enrolment_block_is_the_registry_and_orion_accepts_it() {
    let state = state();
    let peer = peer();
    let view = enrolment_view(&state, &peer);

    assert_eq!(view.trust_domain_id, state.trust_domain_id.to_hex());
    assert_eq!(view.ca_epoch, state.gateway.ca_epoch);
    assert_eq!(
        view.ca_pq_public_key,
        state.gateway.current_ca_public_key.to_base64()
    );
    assert_eq!(view.ca_tls_epoch, state.client_tls_ca.ca_tls_epoch);
    assert_eq!(view.client_generation, peer.state.active.generation);
    assert_eq!(
        view.active_gateway_identity_epoch,
        state.gateway.active_gateway_identity_epoch
    );
    assert_eq!(
        view.gateway_decision_epoch,
        state.gateway.gateway_decision_epoch
    );
    assert_eq!(
        view.astra_service_public_key,
        state.astra.active_astra_service_public_key.to_base64()
    );

    // The consumer is the judge: a block this gateway serves and Orion
    // refuses is a profile that cannot renew, discovered on the client.
    let material: orion_core::TrustMaterial =
        serde_json::from_value(serde_json::to_value(&view).expect("encode"))
            .expect("Orion reads what the gateway serves");
    material
        .validate()
        .expect("Orion accepts what the gateway serves");
}

#[test]
fn a_caller_declaring_exactly_what_the_gateway_serves_is_current() {
    let state = state();
    let peer = peer();
    assert!(caller_is_current(&state, &peer, &request(&state, &peer)).expect("comparison"));
}

/// A client that has just been enrolled is **not** behind.
///
/// The comparison reads eleven values; the enrolment block is where a
/// fresh client learns the ones it cannot derive from its own
/// certificates. A value missing from the block is seeded as zero, which
/// no registry is ever at, and the caller is then behind on a counter that
/// no transition can advance — the gateway answers `503` to every poll for
/// the life of the profile. So the block is compared to the request here,
/// field by field, rather than each half being trusted on its own.
#[test]
fn a_caller_seeded_from_the_enrolment_block_is_current() {
    let state = state();
    let peer = peer();
    let view = enrolment_view(&state, &peer);

    // Exactly what `orion_core::certificate_renewal` seeds from the block
    // and then declares. The rest of the request is the local material:
    // the certificates the client holds, and its own base state.
    let mut request = request(&state, &peer);
    request.ca_epoch = view.ca_epoch;
    request.ca_tls_epoch = view.ca_tls_epoch;
    request.astra_service_key_epoch = view.astra_service_key_epoch;
    request.client_identity_generation = view.client_generation;
    request.active_gateway_identity_epoch = view.active_gateway_identity_epoch;
    request.gateway_decision_epoch = view.gateway_decision_epoch;

    assert!(
        caller_is_current(&state, &peer, &request).expect("comparison"),
        "a profile enrolled from this block must not be born behind"
    );
}

/// Every counter and every active fingerprint is compared. A gap in this
/// list answers "you are up to date" to a client that is not, and the
/// client stops asking — the one refusal with no recovery.
#[test]
fn a_caller_behind_on_any_single_value_is_not_current() {
    let state = state();
    let peer = peer();
    let stale = Fingerprint::of(b"an older certificate");

    /// One way of being behind, and the name it is reported under.
    type Mutation = (&'static str, fn(&mut TrustUpdateRequest, Fingerprint));

    let mutations: Vec<Mutation> = vec![
        ("ca_epoch", |request, _| request.ca_epoch -= 1),
        ("ca_tls_epoch", |request, _| request.ca_tls_epoch -= 1),
        ("astra_service_key_epoch", |request, _| {
            request.astra_service_key_epoch -= 1
        }),
        ("issuer_epoch", |request, _| request.issuer_epoch += 1),
        ("active_gateway_identity_epoch", |request, _| {
            request.active_gateway_identity_epoch -= 1
        }),
        ("gateway_decision_epoch", |request, _| {
            request.gateway_decision_epoch -= 1
        }),
        ("client_identity_generation", |request, _| {
            request.client_identity_generation -= 1
        }),
        (
            "active_gateway_tls_certificate_fingerprint",
            |request, stale| request.active_gateway_tls_certificate_fingerprint = stale,
        ),
        (
            "active_gateway_certificate_fingerprint",
            |request, stale| request.active_gateway_certificate_fingerprint = stale,
        ),
        (
            "active_client_tls_certificate_fingerprint",
            |request, stale| request.active_client_tls_certificate_fingerprint = stale,
        ),
        (
            "active_client_pq_certificate_fingerprint",
            |request, stale| request.active_client_pq_certificate_fingerprint = stale,
        ),
    ];

    for (name, mutate) in mutations {
        let mut behind = request(&state, &peer);
        mutate(&mut behind, stale);
        assert!(
            !caller_is_current(&state, &peer, &behind).expect("comparison"),
            "a caller behind on {name} was reported as up to date"
        );
        // The 503's journal line names that value and no other: it is what
        // tells a gateway that disagrees with its authority on one field from
        // a client that is simply behind.
        let named = stale_fields(&state, &peer, &behind).expect("comparison");
        assert_eq!(named.len(), 1, "{name}: {named:?}");
        assert!(named[0].starts_with(name), "{name}: {named:?}");
    }
}

#[test]
fn a_stale_counter_is_named_with_both_sides() {
    let state = state();
    let peer = peer();
    let mut behind = request(&state, &peer);
    behind.ca_epoch -= 1;
    assert_eq!(
        stale_fields(&state, &peer, &behind).expect("comparison"),
        vec![format!(
            "ca_epoch {}≠{}",
            behind.ca_epoch, state.gateway.ca_epoch
        )]
    );
}

/// The delegation counts too: a client that has never seen the installed
/// issuer cannot verify a leaf renewed under it.
#[test]
fn a_caller_that_has_not_seen_the_installed_issuer_is_not_current() {
    let mut state = state();
    let peer = peer();
    let current = request(&state, &peer);

    let (_, issuer_key) = generate_ml_dsa_87_keypair().expect("keygen");
    state.issuer = Some(aether::certificates::state::AstraIssuerState {
        issuer_epoch: 4,
        authorization: aether::certificates::authority::AstraIssuerAuthorization {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: state.trust_domain_id,
            ca_epoch: 1,
            ca_tls_epoch: 2,
            gateway_wg_public_key: state.gateway.gateway_wg_public_key,
            server_name: state.gateway.server_name.clone(),
            issuer_epoch: 4,
            pq_issuer_public_key: issuer_key,
            tls_intermediate_certificate: DerCertificate::new(vec![3; 64]).expect("der"),
            allowed_usage: aether::certificates::authority::AllowedUsage::AdmittedClientLeafRenewal,
            maximum_leaf_lifetime_secs: 100,
            policy_fingerprint: Fingerprint::of(b"policy"),
            not_before: 0,
            not_after: 1_000_000,
            ca_pq_signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
        },
        state: aether::certificates::state::IssuerLifecycle::Active,
    });

    assert!(!caller_is_current(&state, &peer, &current).expect("comparison"));
}

/// A queued transaction, at a chosen position, for the count below.
fn distribution(
    cursor: u16,
    chunk_count: u16,
) -> helios_provisioning::certificates::PendingDistribution {
    use aether::certificates::transport::{
        ManifestAuthority, TrustUpdateChunk, TrustUpdateTransactionManifest,
    };

    let manifest = TrustUpdateTransactionManifest {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        transaction_id: Id16::new([9; 16]).expect("id"),
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        gateway_wg_public_key: key(9),
        client_wg_public_key: key(2),
        base_state_fingerprint: Fingerprint::of(b"base state"),
        created_at: 0,
        expires_at: 1_000,
        minimum_activation_at: 1_000,
        chunk_count,
        objects: Vec::new(),
        manifest_authority_kind: ManifestAuthority::AstraServiceKey,
        manifest_authority_epoch: 1,
        signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
    };
    let manifest_fingerprint = manifest.fingerprint();
    helios_provisioning::certificates::PendingDistribution {
        manifest,
        chunks: (0..chunk_count)
            .map(|index| TrustUpdateChunk {
                manifest_fingerprint,
                chunk_index: index,
                chunk_count,
                first_object_index: index,
                objects: Vec::new(),
            })
            .collect(),
        cursor,
        last_request_id: None,
    }
}

/// The gateway asks the authority when its queue holds nothing, and queues
/// what comes back. This is the whole of the 503 fix on this side.
/// The private link carries the recovery of §7.5 and nothing else.
///
/// The refusal happens before the registry is even locked, and that is the
/// point: an ordinary renewal is committed by its client, inside its
/// tunnel, where the source address proves the peer. A veth that also
/// accepted one would be a second path to the same write, reachable by a
/// party that is not the client.
#[tokio::test]
async fn an_ordinary_renewal_is_never_committed_on_the_private_link() {
    use ::astra_channel::AstraChannelHandler;
    use aether::certificates::authority::RotationReason;
    use aether::certificates::client::IssuerKind;

    let mut state = state();
    state.peers.insert(key(2).to_base64(), peer());
    let (service, _directory) = service(state);

    let mut relayed = relayed_commit();
    relayed.authorization.issuer_kind = IssuerKind::Astra;
    assert!(
        service.commit_recovery(Box::new(relayed)).await.is_err(),
        "a delegated staging is not a recovery, whatever its reason says"
    );

    let mut relayed = relayed_commit();
    relayed.authorization.reason = RotationReason::Scheduled;
    assert!(
        service.commit_recovery(Box::new(relayed)).await.is_err(),
        "CA-PQ signing an ordinary renewal is still an ordinary renewal"
    );
}

/// A recovery whose authorization is not the one that opened the pending
/// stage is refused: the relay may carry a decision, never describe one.
#[tokio::test]
async fn a_recovery_commit_must_name_the_staging_the_registry_recorded() {
    use ::astra_channel::AstraChannelHandler;

    let mut state = state();
    state.peers.insert(key(2).to_base64(), peer());
    let (service, _directory) = service(state);
    // `peer()` holds no pending stage at all, so there is nothing this
    // authorization could be the one that opened.
    assert!(service
        .commit_recovery(Box::new(relayed_commit()))
        .await
        .is_err());
}

/// A peer stays listed whatever its admission says, because the two stores
/// are independent: the admission lives in `NetworkConfig`, the listing in the
/// certificate registry, and no code path joins them.
///
/// Evidence for the independence, read from the code:
/// - `helios-api/src/routes/peers.rs` `peer_revoke` (around line 288) edits a
///   copy of `NetworkConfig` with `helios_provisioning::revoke` and sends it to
///   the orchestrator through `apply_network` (`routes/network.rs:229`);
/// - `heliosd/src/orchestrator/commands.rs` `LoadNetworkConfig` (around line
///   216) never names `CertificateService` or the registry.
///
/// So this test proves what it can: the registry listing does not change when
/// a `NetworkConfig` loses the peer. It does not drive the API route, which
/// the orchestrator would need to run.
#[tokio::test]
async fn a_peer_stays_listed_whatever_its_admission() {
    use ::astra_channel::AstraChannelHandler;

    let (service, _directory) = service(state());
    let peer_key = key(2);
    let material = aether::certificates::test_x509::client_material("workstation");
    let leaf = client_leaf(&peer_key, 500_000);
    service
        .admit_peer(
            "workstation",
            &peer_key.to_base64(),
            material.leaf.clone(),
            Box::new(leaf),
        )
        .await
        .expect("admission");

    let mut network = aether::NetworkConfig {
        peers: vec![aether::WgPeer {
            name: "workstation".into(),
            public_key: peer_key.to_base64(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: false,
            preshared_key: None,
            key_negotiation_certificate_sha256: None,
            key_negotiation_pq_certificate_sha256: None,
            minimum_key_negotiation_mode: None,
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }],
        ..aether::NetworkConfig::default()
    };
    assert_eq!(service.peer_keys().await.expect("listing"), vec![peer_key]);

    helios_provisioning::revoke(&mut network, "workstation").expect("admission removed");
    assert!(network.peers.is_empty());

    assert_eq!(
        service.peer_keys().await.expect("listing"),
        vec![peer_key],
        "the registry record is untouched by a change to the network configuration"
    );
}

#[tokio::test]
async fn an_empty_queue_makes_the_gateway_ask_the_authority() {
    let mut state = state();
    state.peers.insert(key(2).to_base64(), peer());
    let (service, _directory) = service(state);
    let prepared = distribution(0, 1);
    let service = service.with_authority(Arc::new(StubAuthority {
        prepared: ::astra_channel::PreparedTrustUpdate {
            transaction: Some(::astra_channel::PreparedTrustUpdateTransaction {
                manifest: prepared.manifest.clone(),
                chunks: prepared.chunks.clone(),
            }),
        },
    }));

    let request = authenticated_request(&key(2));
    service
        .prepare_from_authority(&key(2), &request, 0)
        .await
        .expect("preparation");

    let mut registry = service.registry.lock().await;
    let served = registry
        .take_distribution_chunk(
            &key(2),
            &Id16::new([4; 16]).expect("request id"),
            &Fingerprint::of(b"base state"),
            0,
        )
        .expect("readable")
        .expect("the prepared transaction is queued");
    assert_eq!(served.0.fingerprint(), prepared.manifest.fingerprint());
}

/// A gateway with no authority behaves exactly as before: it asks nobody
/// and queues nothing. A domain without Astra is a supported shape.
#[tokio::test]
async fn a_gateway_without_an_authority_asks_no_one() {
    let mut state = state();
    state.peers.insert(key(2).to_base64(), peer());
    let (service, _directory) = service(state);

    let request = authenticated_request(&key(2));
    service
        .prepare_from_authority(&key(2), &request, 0)
        .await
        .expect("no authority is not a failure");

    let mut registry = service.registry.lock().await;
    assert!(registry
        .take_distribution_chunk(
            &key(2),
            &Id16::new([4; 16]).expect("request id"),
            &Fingerprint::of(b"base state"),
            0,
        )
        .expect("readable")
        .is_none());
}

pub(crate) fn gateway_revocation(
    state: &RegistryState,
    ca_private_key: &[u8],
    epoch: u64,
    pq_fingerprint: Fingerprint,
) -> EmergencyCertificateRevocation {
    EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: state.trust_domain_id,
        ca_epoch: state.gateway.ca_epoch,
        scope: RevocationScope::Gateway,
        identity_key: state.gateway.gateway_wg_public_key,
        server_name: Some(state.gateway.server_name.clone()),
        revocation_epoch: epoch,
        revoked_tls_fingerprint: None,
        revoked_tls_not_after: None,
        revoked_pq_fingerprint: Some(pq_fingerprint),
        revoked_pq_not_after: Some(state.gateway.active_gateway_certificate.not_after_unix),
        effective_at: 0,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(ca_private_key)
    .expect("sign gateway revocation")
}

fn client_revocation(
    registry_state: &RegistryState,
    ca_private: &[u8],
    epoch: u64,
) -> EmergencyCertificateRevocation {
    let peer_key = key(2);
    let active = registry_state
        .peers
        .get(&peer_key.to_base64())
        .expect("peer");
    EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: registry_state.trust_domain_id,
        ca_epoch: registry_state.gateway.ca_epoch,
        scope: RevocationScope::Client,
        identity_key: peer_key,
        server_name: None,
        revocation_epoch: epoch,
        revoked_tls_fingerprint: Some(active.state.active.tls_certificate_fingerprint),
        revoked_tls_not_after: Some(active.state.active.not_after),
        revoked_pq_fingerprint: Some(active.state.active.pq_certificate_fingerprint),
        revoked_pq_not_after: Some(active.active_pq_certificate.not_after_unix),
        effective_at: 0,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(ca_private)
    .expect("authority signs revocation")
}

#[tokio::test]
async fn maintenance_purges_expired_stages_and_promotes_due_generations_atomically() {
    use aether::certificates::state::{ClientCertificatePendingStage, PendingStageState};
    use aether::certificates::window::TransitionWindow;

    let mut registry_state = state();
    let mut expiring = peer();
    expiring.state.pending = Some(ClientCertificatePendingStage {
        stage_id: Id16::new([11; 16]).expect("stage id"),
        authorization_fingerprint: Fingerprint::of(b"authorization"),
        request_fingerprint: Fingerprint::of(b"request"),
        candidate: ClientCertificateGeneration {
            generation: 5,
            ..generation()
        },
        state: PendingStageState::PendingGrant,
        stage_expires_at: 100,
        window: TransitionWindow::new(0, 200, 300).expect("window"),
    });
    registry_state.peers.insert(key(2).to_base64(), expiring);

    let mut promoting = peer();
    promoting.state.next = Some(ClientCertificateGeneration {
        generation: 5,
        ..generation()
    });
    promoting.state.activation_at = Some(200);
    promoting.state.retire_active_at = Some(300);
    registry_state.peers.insert(key(3).to_base64(), promoting);

    let (service, _directory) = service(registry_state);
    service.maintain(99).await.expect("not due yet");
    {
        let registry = service.registry.lock().await;
        let expiring = registry.peer(&key(2)).expect("expiring peer");
        assert!(
            expiring.state.pending.is_some(),
            "lease is live before expiry"
        );
        let promoting = registry.peer(&key(3)).expect("promoting peer");
        assert_eq!(promoting.state.active.generation, 4);
        assert!(promoting.state.next.is_some(), "overlap has not ended");
    }

    service
        .maintain(300)
        .await
        .expect("maintenance at deadlines");
    let registry = service.registry.lock().await;
    let expiring = registry.peer(&key(2)).expect("expiring peer");
    assert!(expiring.state.pending.is_none(), "expired stage is purged");
    let promoting = registry.peer(&key(3)).expect("promoting peer");
    assert_eq!(promoting.state.active.generation, 5);
    assert!(promoting.state.next.is_none());
    assert_eq!(promoting.state.retire_active_at, None);
}

#[tokio::test]
async fn maintenance_without_a_gateway_transition_leaves_identity_unchanged() {
    let registry_state = state();
    let (service, _directory) = service(registry_state);

    service
        .maintain(200)
        .await
        .expect("a gateway with no due transition needs no TPM secret");
    assert_eq!(
        service
            .registry
            .lock()
            .await
            .state()
            .gateway
            .active_gateway_identity_epoch,
        3,
        "maintenance without a transition leaves the active identity untouched"
    );
}

#[tokio::test]
async fn gateway_revocation_is_authenticated_scoped_and_terminal() {
    let mut registry_state = state();
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("CA keypair");
    registry_state.gateway.current_ca_public_key = ca_public;
    let active_pq_fingerprint = aether::certificates::gateway::pq_certificate_fingerprint(
        &registry_state.gateway.active_gateway_certificate,
    )
    .expect("active PQ fingerprint");
    let (service, _directory) = service(registry_state);

    let wrong_identity = {
        let registry = service.registry.lock().await;
        let state = registry.state().clone();
        let mut revocation = gateway_revocation(&state, &ca_private, 1, active_pq_fingerprint);
        revocation.identity_key = key(8);
        revocation
            .sign(&ca_private)
            .expect("sign wrong-identity object")
    };
    assert!(matches!(
        service.revoke_gateway_identity(&wrong_identity).await,
        Err(TrustUpdateRefusal::Rejected)
    ));
    assert!(!service.registry.lock().await.state().gateway.revoked);

    let revocation = {
        let registry = service.registry.lock().await;
        gateway_revocation(registry.state(), &ca_private, 1, active_pq_fingerprint)
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        ::astra_channel::AstraChannelHandler::revoke(&service, Box::new(revocation)),
    )
    .await
    .expect("gateway revocation handler must not deadlock")
    .expect("valid authority revocation");
    let registry = service.registry.lock().await;
    assert!(registry.state().gateway.revoked);
    assert_eq!(registry.state().gateway.revocation_epoch, 1);
    assert!(registry.state().gateway.awaited_replacement.is_none());
}

/// The view Astra numbers a revocation from is the counter this gateway checks
/// it with. Its decision epoch is another axis (spec §4.2), and a revocation
/// numbered from that one is refused.
#[tokio::test]
async fn the_identity_view_gives_the_counter_a_revocation_is_checked_with() {
    use ::astra_channel::AstraChannelHandler;

    let mut registry_state = state();
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("CA keypair");
    registry_state.gateway.current_ca_public_key = ca_public;
    registry_state.gateway.active_gateway_tls_certificate =
        aether::certificates::test_x509::client_material("gateway").leaf;
    let leaf = aether::certificates::gateway::pq_certificate_fingerprint(
        &registry_state.gateway.active_gateway_certificate,
    )
    .expect("active PQ fingerprint");
    let signed = |epoch| {
        Box::new(gateway_revocation(
            &registry_state,
            &ca_private,
            epoch,
            leaf,
        ))
    };
    let (service, _directory) = service(registry_state.clone());

    let view = service.gateway_identity().await.expect("the view");
    let applied = view.gateway_revocation_epoch.expect("the counter");
    assert_ne!(applied, view.gateway_decision_epoch);

    assert!(matches!(
        service
            .revoke(signed(view.gateway_decision_epoch + 1))
            .await,
        Err(TrustUpdateRefusal::Rejected)
    ));
    assert!(!service.registry.lock().await.state().gateway.revoked);
    service.revoke(signed(applied + 1)).await.expect("accepted");
    assert!(service.registry.lock().await.state().gateway.revoked);
    let after = service.gateway_identity().await.expect("the view");
    assert_eq!(after.gateway_revocation_epoch, Some(applied + 1));
}

/// Spec §10.2: with no room left to remember it, the revocation of the gateway
/// still applies, and the journal carries an error; otherwise it carries none.
#[tokio::test]
async fn a_gateway_revocation_that_is_not_remembered_is_an_error_in_the_journal() {
    use crate::key_negotiation::tests::{journal::Journal, wiring::in_child};
    use aether::certificates::state::{
        RevocationTombstone, RevokedFamily, MAX_REVOCATION_TOMBSTONES,
    };

    if !in_child(
        "certificates::tests::\
         a_gateway_revocation_that_is_not_remembered_is_an_error_in_the_journal",
    ) {
        return;
    }
    let journal = Journal::default();
    let _guard = journal.capture();
    for full in [false, true] {
        let mut registry_state = state();
        let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("CA keypair");
        registry_state.gateway.current_ca_public_key = ca_public;
        let room = if full { 0 } else { 1 };
        for held in room..MAX_REVOCATION_TOMBSTONES {
            registry_state.ledger.revoked.push(RevocationTombstone {
                scope: RevocationScope::Client,
                family: RevokedFamily::Pq,
                fingerprint: Fingerprint::of(&held.to_be_bytes()),
                revocation_epoch: 1,
                expires_at: u64::MAX,
                revocation_fingerprint: None,
            });
        }
        let active = registry_state
            .gateway
            .active_pq_fingerprint()
            .expect("active PQ fingerprint");
        let mut revocation = gateway_revocation(&registry_state, &ca_private, 1, active);
        revocation.revoked_pq_not_after = Some(u64::MAX);
        let revocation = revocation.sign(&ca_private).expect("sign");
        let (service, _directory) = service(registry_state);

        service
            .revoke_gateway_identity(&revocation)
            .await
            .expect("applied");

        assert!(service.registry.lock().await.state().gateway.revoked);
        let cause = "the list of revoked certificates is full";
        if full {
            let line = journal.line(cause);
            assert!(line.contains("ERROR"), "{line}");
        } else {
            let said = journal.taken();
            assert!(!said.contains(cause), "{said}");
        }
    }
}

#[tokio::test]
async fn astra_reads_peer_records_and_the_identity_the_gateway_serves() {
    use ::astra_channel::AstraChannelHandler;

    let peer_key = key(2);
    let mut registry_state = state();
    registry_state.peers.insert(peer_key.to_base64(), peer());
    let material = aether::certificates::test_x509::client_material("gateway");
    registry_state.gateway.active_gateway_tls_certificate = material.leaf.clone();
    let expected_tls_expiry = aether::certificates::x509::inspect(&material.leaf)
        .expect("the served TLS leaf is valid")
        .not_after;
    let (service, _directory) = service(registry_state);

    let peer_view = service.peer_state(&peer_key).await.expect("peer snapshot");
    assert_eq!(peer_view.name, "workstation");
    assert_eq!(peer_view.state.active.generation, 4);
    assert_eq!(
        service.peer_keys().await.expect("peer listing"),
        vec![peer_key]
    );

    let served_pq = service.signer.served_pq_certificate();
    let expected_pq_fingerprint =
        aether::certificates::gateway::pq_certificate_fingerprint(&served_pq)
            .expect("served certificate fingerprint");
    let gateway = service.gateway_identity().await.expect("served identity");
    assert_eq!(gateway.pq_certificate, served_pq);
    assert_eq!(gateway.pq_certificate_fingerprint, expected_pq_fingerprint);
    assert_eq!(
        gateway.tls_certificate_fingerprint,
        material.leaf.fingerprint()
    );
    assert_eq!(gateway.tls_certificate_not_after, expected_tls_expiry);
    assert_eq!(gateway.active_gateway_identity_epoch, 3);
    assert_eq!(gateway.gateway_decision_epoch, 3);
}

fn live_distribution() -> ::astra_channel::TrustDistribution {
    let mut pending = distribution(0, 1);
    let now = now_unix();
    pending.manifest.created_at = now;
    pending.manifest.expires_at = now + 3_600;
    pending.manifest.minimum_activation_at = now + 60;
    let fingerprint = pending.manifest.fingerprint();
    for chunk in &mut pending.chunks {
        chunk.manifest_fingerprint = fingerprint;
    }
    ::astra_channel::TrustDistribution {
        manifest: pending.manifest,
        chunks: pending.chunks,
    }
}

#[tokio::test]
async fn astra_distribution_is_persisted_as_one_complete_peer_transaction() {
    use ::astra_channel::AstraChannelHandler;

    let peer_key = key(2);
    let mut registry_state = state();
    registry_state.peers.insert(peer_key.to_base64(), peer());
    let (service, directory) = service(registry_state);
    let distribution = live_distribution();
    let expected_fingerprint = distribution.manifest.fingerprint();
    let expected_chunk_count = distribution.chunks.len();

    service
        .distribute(Box::new(distribution))
        .await
        .expect("stage the authority's complete transaction");

    let registry_path = directory.path().join("certificates.json");
    let persisted = CertificateRegistry::load(&registry_path)
        .expect("reload registry")
        .expect("registry persisted");
    let queued = persisted
        .peer(&peer_key)
        .and_then(|peer| peer.distribution.as_ref())
        .expect("transaction is queued for its named peer");
    assert_eq!(queued.manifest.fingerprint(), expected_fingerprint);
    assert_eq!(queued.chunks.len(), expected_chunk_count);
    assert_eq!(queued.cursor, 0);
}

#[tokio::test]
async fn astra_applies_a_signed_client_revocation_to_only_the_named_peer() {
    use ::astra_channel::AstraChannelHandler;

    let peer_key = key(2);
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("CA keypair");
    let mut registry_state = state();
    registry_state.gateway.current_ca_public_key = ca_public;
    registry_state.peers.insert(peer_key.to_base64(), peer());
    let revocation = client_revocation(&registry_state, &ca_private, 1);
    let (service, _directory) = service(registry_state);

    service
        .revoke(Box::new(revocation))
        .await
        .expect("authenticated client revocation");

    let registry = service.registry.lock().await;
    let revoked = registry
        .peer(&peer_key)
        .expect("revoked peer remains recorded");
    assert_eq!(revoked.state.revocation_epoch, 1);
    assert!(revoked.state.revoked);
    assert!(revoked.state.pending.is_none());
    assert!(!registry.state().gateway.revoked);
}

/// Astra repeats a revocation whose answer was lost: a refusal would leave its
/// operator approval pending for ever (D-123).
#[tokio::test]
async fn a_revocation_repeated_byte_for_byte_succeeds_and_changes_nothing() {
    use ::astra_channel::AstraChannelHandler;

    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("CA keypair");
    let mut registry_state = state();
    registry_state.gateway.current_ca_public_key = ca_public;
    registry_state.peers.insert(key(2).to_base64(), peer());
    let pq_fingerprint = aether::certificates::gateway::pq_certificate_fingerprint(
        &registry_state.gateway.active_gateway_certificate,
    )
    .expect("active PQ fingerprint");
    let revocations = [
        client_revocation(&registry_state, &ca_private, 1),
        gateway_revocation(&registry_state, &ca_private, 1, pq_fingerprint),
    ];
    let (service, _directory) = service(registry_state);

    for revocation in revocations {
        let scope = revocation.scope;
        service
            .revoke(Box::new(revocation.clone()))
            .await
            .unwrap_or_else(|refusal| panic!("{scope:?} first delivery: {refusal:?}"));
        let applied = service.registry.lock().await.state().clone();

        service
            .revoke(Box::new(revocation.clone()))
            .await
            .unwrap_or_else(|refusal| panic!("{scope:?} repetition: {refusal:?}"));
        assert_eq!(service.registry.lock().await.state(), &applied, "{scope:?}");

        // Same counter, another decision: a conflict, not a repetition.
        let mut other = revocation;
        other.reason = RevocationReason::Superseded;
        let other = other.sign(&ca_private).expect("another signed object");
        assert!(service.revoke(Box::new(other)).await.is_err(), "{scope:?}");
        assert_eq!(service.registry.lock().await.state(), &applied, "{scope:?}");
    }
}

#[tokio::test]
async fn a_refused_revocation_is_refused_again_when_repeated() {
    use ::astra_channel::AstraChannelHandler;

    let (_, ca_public) = generate_ml_dsa_87_keypair().expect("CA keypair");
    let (other_private, _) = generate_ml_dsa_87_keypair().expect("other keypair");
    let mut registry_state = state();
    registry_state.gateway.current_ca_public_key = ca_public;
    registry_state.peers.insert(key(2).to_base64(), peer());
    let forged = client_revocation(&registry_state, &other_private, 1);
    let (service, _directory) = service(registry_state);

    for _ in 0..2 {
        assert!(service.revoke(Box::new(forged.clone())).await.is_err());
    }
    let registry = service.registry.lock().await;
    assert!(!registry.peer(&key(2)).expect("peer").state.revoked);
}

#[tokio::test]
async fn gateway_revocation_rejects_a_bad_signature_without_consuming_its_epoch() {
    let mut registry_state = state();
    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("CA keypair");
    registry_state.gateway.current_ca_public_key = ca_public;
    let fingerprint = aether::certificates::gateway::pq_certificate_fingerprint(
        &registry_state.gateway.active_gateway_certificate,
    )
    .expect("active PQ fingerprint");
    let (service, _directory) = service(registry_state);
    let revocation = {
        let registry = service.registry.lock().await;
        gateway_revocation(registry.state(), &ca_private, 1, fingerprint)
    };
    let (other_private, _) = generate_ml_dsa_87_keypair().expect("other keypair");
    let forged = revocation
        .clone()
        .sign(&other_private)
        .expect("sign forged revocation");

    assert!(matches!(
        service.revoke_gateway_identity(&forged).await,
        Err(TrustUpdateRefusal::Rejected)
    ));
    let registry = service.registry.lock().await;
    assert!(!registry.state().gateway.revoked);
    assert_eq!(registry.state().gateway.revocation_epoch, 0);
}

/// The channel's own key authorizes nothing: what comes through it is refused
/// unless the authority signed it, for a peer as for the gateway.
#[tokio::test]
async fn the_private_channel_refuses_what_the_authority_did_not_sign() {
    use ::astra_channel::AstraChannelHandler as _;

    let mut registry_state = state();
    registry_state.peers.insert(key(2).to_base64(), peer());
    let (_, ca_public) = generate_ml_dsa_87_keypair().expect("CA keypair");
    registry_state.gateway.current_ca_public_key = ca_public;
    let (other_private, _) = generate_ml_dsa_87_keypair().expect("other keypair");
    let gateway_fingerprint = aether::certificates::gateway::pq_certificate_fingerprint(
        &registry_state.gateway.active_gateway_certificate,
    )
    .expect("active PQ fingerprint");
    let forged = [
        client_revocation(&registry_state, &other_private, 1),
        gateway_revocation(&registry_state, &other_private, 1, gateway_fingerprint),
    ];
    let (service, _directory) = service(registry_state);

    for revocation in forged {
        assert!(matches!(
            service.revoke(Box::new(revocation)).await,
            Err(TrustUpdateRefusal::Rejected)
        ));
    }
    let registry = service.registry.lock().await;
    assert!(!registry.peer(&key(2)).expect("peer").state.revoked);
    assert!(!registry.state().gateway.revoked);
}

/// The console draws the same rungs the protocol decides on.
///
/// A screen with its own arithmetic is a screen that eventually says
/// *valide* about a leaf the planner has already scheduled a renewal for —
/// and the operator believes the screen.
#[test]
fn the_domain_view_places_a_leaf_on_the_protocol_ladder() {
    use aether::certificates::window::ValidityPhase;

    let mut state = state();
    state.peers.insert(key(2).to_base64(), peer());

    // The fixture generation runs from 0 to 1 000 000, so the thresholds
    // of spec §4.3 fall on round numbers.
    let phase_at = |now: u64| domain_view(&state, now).peers[0].phase;
    assert_eq!(phase_at(0), ValidityPhase::Valid);
    assert_eq!(phase_at(799_999), ValidityPhase::Valid);
    assert_eq!(phase_at(800_000), ValidityPhase::RenewalDue);
    assert_eq!(phase_at(900_000), ValidityPhase::Warning);
    assert_eq!(phase_at(950_000), ValidityPhase::Critical);
    assert_eq!(phase_at(1_000_000), ValidityPhase::Expired);
}

/// The count is what is **left**, not what was queued.
///
/// A peer that has collected two of three fragments is still behind, and a
/// console showing the total would report the same number before and after
/// every poll — the one figure that says whether anything is moving.
#[test]
fn the_domain_view_counts_the_fragments_a_peer_has_not_collected() {
    let pending_after = |cursor: u16| {
        let mut state = state();
        let mut queued = peer();
        queued.distribution = Some(distribution(cursor, 3));
        state.peers.insert(key(2).to_base64(), queued);
        domain_view(&state, 0).peers[0].distribution_chunks_pending
    };

    assert_eq!(pending_after(1), 2);
    assert_eq!(pending_after(3), 0);
}

/// A resume compares these with its journal: without them a CA-TLS rotation has
/// no way to tell it is on the gateway, or already promoted.
#[test]
fn the_domain_view_names_both_client_tls_anchors() {
    let mut state = state();
    let active = state
        .client_tls_ca
        .active_client_tls_ca_certificate
        .fingerprint();
    let view = domain_view(&state, 0);
    assert_eq!(view.client_tls_ca_fingerprint, active.to_hex());
    assert_eq!(view.next_client_tls_ca_fingerprint, None);

    let next =
        aether::certificates::encoding::DerCertificate::new(vec![0x30, 0x03, 0x02, 0x01, 0x00])
            .expect("certificate");
    state.client_tls_ca.next_client_tls_ca_certificate = Some(next.clone());
    let view = domain_view(&state, 0);
    assert_eq!(
        view.next_client_tls_ca_fingerprint,
        Some(next.fingerprint().to_hex())
    );
}

/// The operator read carries no certificate body, and no key.
///
/// It is served on the admin surface, so nothing here is secret — but a
/// view that grew a DER blob or a public key would be a view somebody
/// later fed to a parser, and the registry's own copies are the ones that
/// must decide. Fingerprints and dates are what an operator acts on.
#[test]
fn the_domain_view_carries_no_certificate_body() {
    let mut state = state();
    let peer = peer();
    let leaf_key = peer.active_pq_certificate.ml_dsa_87_public_key.clone();
    state.peers.insert(key(2).to_base64(), peer);

    let json = serde_json::to_string(&domain_view(&state, 0)).expect("serialise");
    assert!(
        !json.contains(&leaf_key),
        "the peer's public key must not travel"
    );
    assert!(
        !json.contains(&state.gateway.current_ca_public_key.to_base64()),
        "the anchor travels as a fingerprint, not as a key"
    );
    assert!(
        !json.contains(&state.astra.active_astra_service_public_key.to_base64()),
        "the Astra service key travels in the §19 block, not in this one"
    );
    // What it does carry: the values a screen shows.
    assert!(json.contains("gateway.example"));
    assert!(json.contains("\"generation\":4"));
}

/// An `active` delegation past its `not_after` signs nothing.
///
/// The lifecycle field alone would let the console call it usable, and an
/// operator would look everywhere but at the clock when renewals stop.
#[test]
fn the_domain_view_reads_the_issuer_clock_and_not_only_its_lifecycle() {
    let mut state = state();
    let (_, issuer_key) = generate_ml_dsa_87_keypair().expect("keygen");
    state.issuer = Some(aether::certificates::state::AstraIssuerState {
        issuer_epoch: 4,
        authorization: aether::certificates::authority::AstraIssuerAuthorization {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: state.trust_domain_id,
            ca_epoch: 1,
            ca_tls_epoch: 2,
            gateway_wg_public_key: state.gateway.gateway_wg_public_key,
            server_name: state.gateway.server_name.clone(),
            issuer_epoch: 4,
            pq_issuer_public_key: issuer_key,
            tls_intermediate_certificate: DerCertificate::new(vec![3; 64]).expect("der"),
            allowed_usage: aether::certificates::authority::AllowedUsage::AdmittedClientLeafRenewal,
            maximum_leaf_lifetime_secs: 100,
            policy_fingerprint: Fingerprint::of(b"policy"),
            not_before: 0,
            not_after: 1_000,
            ca_pq_signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
        },
        state: aether::certificates::state::IssuerLifecycle::Active,
    });

    let inside = domain_view(&state, 999).issuer.expect("issuer");
    assert!(inside.usable);
    let outside = domain_view(&state, 1_000).issuer.expect("issuer");
    assert_eq!(
        outside.lifecycle,
        aether::certificates::state::IssuerLifecycle::Active
    );
    assert!(!outside.usable, "expiry decides, not the lifecycle field");
}

/// A leaf signed by a chosen key, for one exact WireGuard identity.
fn leaf_from(
    issuer_private: &[u8],
    wg_public_key: &WireGuardKey,
    serial: u8,
) -> (
    PqCertificate,
    aether::certificates::encoding::MlDsa87PublicKey,
) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs();
    let (_, subject_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let certificate = issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [serial; 16],
            subject: "workstation".into(),
            issuer: "CA-PQ".into(),
            role: PqCertificateRole::Client,
            wireguard_public_key: wg_public_key.to_base64(),
            ml_dsa_87_public_key: STANDARD.encode(subject_public.as_bytes()),
            // The negotiation port reads this leaf against the real clock.
            not_before_unix: now - 3_600,
            not_after_unix: now - 3_600 + 825 * 86_400,
            ml_dsa_87_signature: String::new(),
        },
        issuer_private,
    )
    .expect("issue");
    (certificate, subject_public)
}

/// The staging check must accept exactly what the negotiation port will.
///
/// An ordinary renewal is issued by the **delegated issuer**, not by the
/// operator CA the first generation chained to. A gateway offering only
/// the key on disk refuses to stage the one candidate the whole lifecycle
/// exists to produce — and it refuses it silently enough that the operator
/// looks at the authority rather than at the pinning.
#[test]
fn a_candidate_signed_by_the_delegated_issuer_is_presentable() {
    use aether::certificates::authority::{AllowedUsage, AstraIssuerAuthorization};
    use aether::certificates::client::{ClientCertificateStageAuthorization, IssuerKind};
    use aether::certificates::encoding::MlDsa87Signature;
    use aether::certificates::window::TransitionWindow;

    let material = aether::certificates::test_x509::client_material("workstation");
    let (issuer_private, issuer_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (candidate, _) = leaf_from(&issuer_private, &key(2), 7);
    // The key the negotiation port reads from disk. Deliberately unrelated
    // to the delegation: that is the whole situation being tested.
    let (_, on_disk_ca) = generate_ml_dsa_87_keypair().expect("keygen");

    let authorization = ClientCertificateStageAuthorization {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        protocol_version: CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        ca_tls_epoch: 2,
        issuer_kind: IssuerKind::Astra,
        issuer_epoch: 4,
        issuer_authorization_fingerprint: Fingerprint::of(b"delegation"),
        issuer_authorization: None,
        stage_id: Id16::new([5; 16]).expect("stage"),
        request_fingerprint: Fingerprint::of(b"request"),
        renewal_authorization_fingerprint: Fingerprint::of(b"approval"),
        renewal_approval: None,
        campaign_approval: None,
        gateway_wg_public_key: key(9),
        server_name: "gateway.example".into(),
        client_wg_public_key: key(2),
        active_generation: 4,
        next_generation: 5,
        active_tls_certificate_fingerprint: Fingerprint::of(b"client tls"),
        active_pq_certificate_fingerprint: Fingerprint::of(b"client pq"),
        next_tls_ca_certificate_fingerprint: material.authority.fingerprint(),
        next_tls_certificate: material.leaf.clone(),
        next_pq_certificate: candidate,
        issued_at: 1_000,
        stage_expires_at: 50_000,
        window: TransitionWindow::new(1_000, 50_000, 60_000).expect("window"),
        reason: aether::certificates::authority::RotationReason::Scheduled,
        signature: MlDsa87Signature::placeholder(),
    };

    // Without the delegation the gateway knows only the key on disk, and
    // refuses — which is the behaviour that used to be permanent.
    let mut state = state();
    // One authority for both halves: `client_material` mints a fresh CA
    // per call, and a leaf checked against a different one would fail on
    // the TLS half before the PQ half — the half under test — is reached.
    state.client_tls_ca.active_client_tls_ca_certificate = material.authority.clone();
    let refusal = assert_candidate_is_presentable(&state, on_disk_ca.as_bytes(), &authorization)
        .expect_err("no issuer offered can verify this leaf");
    assert!(
        refusal.contains("not verifiable by the negotiation port"),
        "{refusal}"
    );

    // Installed, it is accepted — and the negotiation port admits the same
    // set, so what is staged here is what will authenticate later.
    state.issuer = Some(aether::certificates::state::AstraIssuerState {
        issuer_epoch: 4,
        authorization: AstraIssuerAuthorization {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: state.trust_domain_id,
            ca_epoch: 1,
            ca_tls_epoch: 2,
            gateway_wg_public_key: state.gateway.gateway_wg_public_key,
            server_name: state.gateway.server_name.clone(),
            issuer_epoch: 4,
            pq_issuer_public_key: issuer_public,
            tls_intermediate_certificate: DerCertificate::new(vec![3; 64]).expect("der"),
            allowed_usage: AllowedUsage::AdmittedClientLeafRenewal,
            maximum_leaf_lifetime_secs: 100,
            policy_fingerprint: Fingerprint::of(b"policy"),
            not_before: 0,
            not_after: u64::MAX / 2,
            ca_pq_signature: MlDsa87Signature::placeholder(),
        },
        state: aether::certificates::state::IssuerLifecycle::Active,
    });
    assert_candidate_is_presentable(&state, on_disk_ca.as_bytes(), &authorization)
        .expect("the delegated issuer is one the negotiation admits");
}

/// The operator CA is the authority a client's **first** leaf is issued
/// under: only a renewal moves it to the delegated issuer. A trust-update
/// route that asked the registry alone therefore refused every client that
/// had never renewed — on a fresh domain, all of them — with a bare `403`
/// and nothing naming the cause.
#[test]
fn the_issuer_set_admits_a_client_that_has_never_renewed() {
    let (_, operator_ca) = generate_ml_dsa_87_keypair().expect("operator CA");
    let state = state();

    let issuers = client_leaf_issuers(&state, &operator_ca, 1_000);

    assert_eq!(
        issuers.first().copied(),
        Some(&operator_ca),
        "the operator CA is asked first, as the negotiation port asks it"
    );
    assert!(
        issuers.contains(&&state.gateway.current_ca_public_key),
        "the anchor stays in the set: a leaf reissued under CA-PQ must keep working"
    );
}

/// Asked twice, offered once. The registry may already carry the same key
/// the gateway holds on disk, and a duplicated issuer would make every
/// refusal report one more failed attempt than actually happened.
#[test]
fn the_issuer_set_does_not_repeat_an_authority_it_already_holds() {
    let state = state();
    let operator_ca = state.gateway.current_ca_public_key.clone();

    let issuers = client_leaf_issuers(&state, &operator_ca, 1_000);

    assert_eq!(
        issuers
            .iter()
            .filter(|issuer| ***issuer == operator_ca)
            .count(),
        1
    );
}

/// A service whose anchor is a key the test holds, so it can sign a
/// transition the way the companion does.
fn service_with_known_anchor() -> (
    CertificateService,
    tempfile::TempDir,
    zeroize::Zeroizing<Vec<u8>>,
) {
    let (private, public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut state = state();
    state.gateway.current_ca_public_key = public;
    let (service, directory) = service(state);
    (service, directory, private)
}

/// A rotation of the client CA-TLS from epoch 2 (the fixture's) to 3,
/// activating after the real clock the handler reads.
fn client_tls_ca_transition(
    service: &CertificateService,
    signer: &[u8],
) -> aether::certificates::authority::ClientTlsCaTransition {
    use aether::certificates::window::TransitionWindow;

    let now = now_unix();
    client_tls_ca_transition_within(
        service,
        signer,
        TransitionWindow::new(now, now + 600, now + 900).expect("window"),
    )
}

/// The window of a rotation that a gateway offline across `activation_at`
/// installs late: activation has passed, retirement has not.
fn late_window() -> aether::certificates::window::TransitionWindow {
    let now = now_unix();
    aether::certificates::window::TransitionWindow::new(now - 1_200, now - 60, now + 900)
        .expect("late window")
}

/// A CA-PQ rotation of the fixture's anchor to a fresh successor, signed by
/// both keys the way the companion does, over the given window.
fn ca_pq_transition_within(
    service: &CertificateService,
    signer: &[u8],
    window: aether::certificates::window::TransitionWindow,
) -> aether::certificates::authority::CaTransition {
    use aether::certificates::authority::CaTransition;

    let (next_private, next_public) = generate_ml_dsa_87_keypair().expect("successor key");
    let registry = service.registry.try_lock().expect("registry");
    let state = registry.state();
    CaTransition {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: state.trust_domain_id,
        current_ca_epoch: state.gateway.ca_epoch,
        next_ca_epoch: state.gateway.ca_epoch + 1,
        current_ca_fingerprint: state.gateway.current_ca_public_key.authority_fingerprint(),
        next_ca_fingerprint: next_public.authority_fingerprint(),
        next_ca_public_key: next_public,
        window,
        current_ca_signature: MlDsa87Signature::placeholder(),
        next_ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(signer, &next_private)
    .expect("sign both halves of the CA-PQ rotation")
}

/// The client CA-TLS rotation of `client_tls_ca_transition`, over a given window.
fn client_tls_ca_transition_within(
    service: &CertificateService,
    signer: &[u8],
    window: aether::certificates::window::TransitionWindow,
) -> aether::certificates::authority::ClientTlsCaTransition {
    let registry = service.registry.try_lock().expect("registry");
    let active = registry
        .state()
        .client_tls_ca
        .active_client_tls_ca_certificate
        .fingerprint();
    aether::certificates::authority::ClientTlsCaTransition {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        current_ca_tls_epoch: 2,
        next_ca_tls_epoch: 3,
        active_client_tls_ca_fingerprint: active,
        next_client_tls_ca_certificate: aether::certificates::test_x509::client_material(
            "successor",
        )
        .authority,
        window,
        ca_pq_signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
    }
    .sign(signer)
    .expect("sign")
}

/// The console route installs what the offline command installs, under the
/// daemon's own registry, and says what it staged.
#[tokio::test]
async fn client_tls_ca_install_stages_the_rotation_and_reads_it_back() {
    use helios_api::certificates::GatewayIdentityHandler;

    let (service, _directory, private) = service_with_known_anchor();
    let transition = client_tls_ca_transition(&service, &private);

    let view = service
        .install_client_tls_ca_transition(Box::new(transition.clone()))
        .await
        .expect("installed");

    assert_eq!(view.ca_tls_epoch, 2);
    assert_eq!(view.next_ca_tls_epoch, 3);
    assert_eq!(
        view.next_ca_tls_fingerprint,
        transition
            .next_client_tls_ca_certificate
            .fingerprint()
            .to_hex()
    );
    assert_eq!(view.activation_at, transition.window.activation_at);
    assert_eq!(view.not_after, transition.window.not_after);
    assert!(!view.already_present);
    let registry = service.registry.lock().await;
    assert!(registry
        .state()
        .client_tls_ca
        .next_client_tls_ca_certificate
        .is_some());
}

/// The gateway verifies, not the console: a transition signed by another key
/// is refused and the registry keeps its state.
#[tokio::test]
async fn client_tls_ca_install_refuses_a_transition_badly_signed() {
    use helios_api::certificates::GatewayIdentityHandler;

    let (service, _directory, _private) = service_with_known_anchor();
    let (stranger, _) = generate_ml_dsa_87_keypair().expect("keygen");
    let transition = client_tls_ca_transition(&service, &stranger);
    let before = service.registry.lock().await.state().clone();

    let refusal = service
        .install_client_tls_ca_transition(Box::new(transition))
        .await;

    assert!(refusal.is_err());
    assert_eq!(
        service.registry.lock().await.state().client_tls_ca,
        before.client_tls_ca,
        "a refused transition leaves the registry unchanged"
    );
}

/// Carrying the same document twice must not consume a second epoch, and the
/// operator is told it was already there.
#[tokio::test]
async fn client_tls_ca_install_replay_answers_already_present() {
    use helios_api::certificates::GatewayIdentityHandler;

    let (service, _directory, private) = service_with_known_anchor();
    let transition = client_tls_ca_transition(&service, &private);

    let first = service
        .install_client_tls_ca_transition(Box::new(transition.clone()))
        .await
        .expect("first");
    let replay = service
        .install_client_tls_ca_transition(Box::new(transition))
        .await
        .expect("replay");

    assert!(!first.already_present);
    assert!(replay.already_present);
}

/// A gateway offline across `activation_at` still takes the successor through
/// the console. The first install is late; the replay is recognised as such.
#[tokio::test]
async fn a_late_client_tls_ca_transition_is_installed_through_the_tunnel() {
    use helios_api::certificates::GatewayIdentityHandler;

    let (service, _directory, private) = service_with_known_anchor();
    let transition = client_tls_ca_transition_within(&service, &private, late_window());

    let first = service
        .install_client_tls_ca_transition(Box::new(transition.clone()))
        .await
        .expect("late install");
    let replay = service
        .install_client_tls_ca_transition(Box::new(transition))
        .await
        .expect("replay");

    assert!(!first.already_present);
    assert!(replay.already_present);
}

/// The CA-PQ twin of the late client TLS install: accepted through the
/// console, replay answered as already present.
#[tokio::test]
async fn a_late_ca_transition_is_installed_through_the_tunnel() {
    use helios_api::certificates::GatewayIdentityHandler;

    let (service, _directory, private) = service_with_known_anchor();
    let transition = ca_pq_transition_within(&service, &private, late_window());

    let first = service
        .install_ca_transition(Box::new(transition.clone()))
        .await
        .expect("late install");
    let replay = service
        .install_ca_transition(Box::new(transition))
        .await
        .expect("replay");

    assert!(!first.already_present);
    assert!(replay.already_present);
}

/// Only a fresh install at or after activation is late: a replay is not, and
/// neither is an install still before its activation.
#[test]
fn only_a_fresh_install_at_or_after_activation_is_late() {
    use aether::certificates::state::InstallOutcome::{AlreadyPresent, Installed};

    assert!(!crate::gateway_rotation::is_late_install(
        &Installed, 1_999, 2_000
    ));
    assert!(crate::gateway_rotation::is_late_install(
        &Installed, 2_000, 2_000
    ));
    assert!(!crate::gateway_rotation::is_late_install(
        &AlreadyPresent,
        2_001,
        2_000
    ));
}

/// The console places both leaves on the calendar: the PQ expiry is carried
/// as registered, the TLS expiry is read from the DER and absent when the
/// DER cannot be read.
#[test]
fn the_domain_view_names_the_gateway_leaf_expiries() {
    let mut state = state();
    assert_eq!(
        domain_view(&state, 0).gateway_tls_not_after,
        None,
        "a DER that is not a certificate has no expiry to name"
    );
    assert_eq!(domain_view(&state, 0).gateway_pq_not_after, Some(1_000_000));

    let leaf = aether::certificates::test_x509::client_material("gateway").leaf;
    let expected = aether::certificates::x509::inspect(&leaf)
        .expect("inspect the leaf")
        .not_after;
    state.gateway.active_gateway_tls_certificate = leaf;
    assert_eq!(domain_view(&state, 0).gateway_tls_not_after, Some(expected));
}

/// The console says a revoked gateway is revoked, and names the one
/// replacement the revocation awaits.
#[test]
fn view_names_a_revoked_gateway_and_its_awaited_replacement() {
    let mut state = state();
    let replacement = Fingerprint::from_bytes([7; 32]);
    state.gateway.revoked = true;
    state.gateway.awaited_replacement = Some(replacement);

    let view = domain_view(&state, 0);
    assert!(view.gateway_revoked);
    assert_eq!(view.gateway_awaited_replacement, Some(replacement.to_hex()));
}

#[test]
fn view_of_a_revoked_gateway_without_replacement() {
    let mut state = state();
    state.gateway.revoked = true;
    state.gateway.awaited_replacement = None;

    let view = domain_view(&state, 0);
    assert!(view.gateway_revoked);
    assert_eq!(view.gateway_awaited_replacement, None);
}

#[test]
fn view_of_a_serving_gateway_is_not_revoked() {
    let view = domain_view(&state(), 0);
    assert!(!view.gateway_revoked);
    assert_eq!(view.gateway_awaited_replacement, None);
}

/// An authority that counts what it is asked, and answers as it was built to.
struct CountingAuthority {
    asked: std::sync::atomic::AtomicUsize,
    answer: Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal>,
}

impl CountingAuthority {
    fn asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl ::astra_channel::TrustUpdatePreparer for CountingAuthority {
    async fn prepare(
        &self,
        _relayed: &::astra_channel::RelayedTrustUpdatePreparation,
    ) -> Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.answer.clone()
    }
}

fn nothing_to_give() -> Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal> {
    Ok(::astra_channel::PreparedTrustUpdate { transaction: None })
}

fn one_transaction() -> Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal> {
    let prepared = distribution(0, 1);
    Ok(::astra_channel::PreparedTrustUpdate {
        transaction: Some(::astra_channel::PreparedTrustUpdateTransaction {
            manifest: prepared.manifest.clone(),
            chunks: prepared.chunks.clone(),
        }),
    })
}

/// A gateway at `revocation_epoch`, with its authority.
fn revoking_gateway(
    revocation_epoch: u64,
    answer: Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal>,
) -> (
    CertificateService,
    Arc<CountingAuthority>,
    tempfile::TempDir,
) {
    let mut state = state();
    state.gateway.revocation_epoch = revocation_epoch;
    state.peers.insert(key(2).to_base64(), peer());
    let (service, directory) = service(state);
    let authority = Arc::new(CountingAuthority {
        asked: Default::default(),
        answer,
    });
    (
        service.with_authority(authority.clone()),
        authority,
        directory,
    )
}

/// One poll of an authenticated peer that declares exactly this gateway's
/// state, `session` telling one poll from the next.
async fn poll_current(
    service: &CertificateService,
    session: u8,
) -> Result<TrustUpdateResponse, TrustUpdateRefusal> {
    poll_current_at(service, session, 0).await
}

/// [`poll_current`] at a chosen instant.
async fn poll_current_at(
    service: &CertificateService,
    session: u8,
    now: u64,
) -> Result<TrustUpdateResponse, TrustUpdateRefusal> {
    let mut request = authenticated_request(&key(2));
    let registry = service.registry.lock().await;
    let peer = registry.peer(&key(2)).expect("peer");
    request.request = self::request(registry.state(), peer);
    request.request.request_id = Id16::new([session; 16]).expect("id");
    assert!(caller_is_current(registry.state(), peer, &request.request).expect("comparison"));
    service
        .answer_verified(registry, key(2), &request, now)
        .await
}

#[tokio::test]
async fn a_current_peer_is_given_a_gateway_revocation() {
    let (service, authority, _directory) = revoking_gateway(1, one_transaction());

    let answer = poll_current(&service, 1).await.expect("answer");

    assert_eq!(authority.asked(), 1);
    assert!(answer.manifest.is_some());
    assert!(answer.chunk.is_some());
}

#[tokio::test]
async fn a_current_peer_is_up_to_date_when_the_authority_has_nothing() {
    let (service, authority, _directory) = revoking_gateway(1, nothing_to_give());

    let answer = poll_current(&service, 1)
        .await
        .expect("up to date, not 503");

    assert_eq!(authority.asked(), 1);
    assert!(answer.manifest.is_none() && answer.chunk.is_none());
}

#[tokio::test]
async fn a_current_peer_is_not_told_so_when_the_authority_does_not_answer() {
    let (service, authority, _directory) = revoking_gateway(1, Err(TrustUpdateRefusal::Internal));

    for session in 1..=8 {
        assert!(matches!(
            poll_current(&service, session).await,
            Err(TrustUpdateRefusal::Unavailable)
        ));
    }
    assert_eq!(authority.asked(), 3, "failures count against the bound");
}

/// A transaction this gateway refuses to queue is a failure of the authority,
/// not an answer: nothing says the peer is owed nothing.
#[tokio::test]
async fn a_current_peer_is_not_told_so_when_the_transaction_is_refused() {
    let mut other = distribution(0, 1);
    other.manifest.client_wg_public_key = key(3);
    let fingerprint = other.manifest.fingerprint();
    for chunk in &mut other.chunks {
        chunk.manifest_fingerprint = fingerprint;
    }
    let (service, authority, _directory) = revoking_gateway(
        1,
        Ok(::astra_channel::PreparedTrustUpdate {
            transaction: Some(::astra_channel::PreparedTrustUpdateTransaction {
                manifest: other.manifest,
                chunks: other.chunks,
            }),
        }),
    );

    for session in 1..=8 {
        assert!(matches!(
            poll_current(&service, session).await,
            Err(TrustUpdateRefusal::Unavailable)
        ));
    }
    assert_eq!(authority.asked(), 3);
}

#[tokio::test]
async fn a_gateway_that_revoked_nothing_asks_no_one_for_a_current_peer() {
    let (service, authority, _directory) = revoking_gateway(0, one_transaction());

    let answer = poll_current(&service, 1).await.expect("answer");

    assert_eq!(authority.asked(), 0);
    assert!(answer.manifest.is_none() && answer.chunk.is_none());
}

/// Each poll is a signature, a relay and a disk write: a peer repeating them
/// costs the authority three relays per interval, whatever it is answered.
#[tokio::test(start_paused = true)]
async fn a_current_peer_reaches_the_authority_three_times_per_interval() {
    for answer in [nothing_to_give(), one_transaction()] {
        let (service, authority, _directory) = revoking_gateway(1, answer);
        for session in 1..=8 {
            poll_current(&service, session).await.expect("answer");
        }
        assert_eq!(authority.asked(), 3);

        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        poll_current(&service, 9).await.expect("answer");
        assert_eq!(authority.asked(), 4);
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_gateway_revocation_is_asked_about_at_once() {
    let (service, authority, _directory) = revoking_gateway(1, nothing_to_give());
    for session in 1..=4 {
        poll_current(&service, session).await.expect("answer");
    }
    assert_eq!(authority.asked(), 3);
    let (ca_private, _) = generate_ml_dsa_87_keypair().expect("CA keypair");
    let never_held = gateway_revocation(
        service.registry.lock().await.state(),
        &ca_private,
        2,
        Fingerprint::of(b"never held"),
    );
    service
        .registry
        .lock()
        .await
        .revoke_gateway(&never_held, 1_000)
        .expect("revoked");

    poll_current(&service, 5).await.expect("answer");

    assert_eq!(authority.asked(), 4);
}

/// A gateway that revoked nothing and whose anchor the test holds, so that a
/// rotation can be installed on it the way the console does.
fn anchored_gateway(
    answer: Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal>,
) -> (
    CertificateService,
    Arc<CountingAuthority>,
    tempfile::TempDir,
    zeroize::Zeroizing<Vec<u8>>,
) {
    let (private, public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut state = state();
    state.gateway.current_ca_public_key = public;
    state.peers.insert(key(2).to_base64(), peer());
    let (service, directory) = service(state);
    let authority = Arc::new(CountingAuthority {
        asked: Default::default(),
        answer,
    });
    (
        service.with_authority(authority.clone()),
        authority,
        directory,
        private,
    )
}

/// Prepares a CA-PQ rotation on the gateway; returns its activation instant.
async fn prepare_ca_rotation(service: &CertificateService, signer: &[u8]) -> u64 {
    use helios_api::certificates::GatewayIdentityHandler;

    let now = now_unix();
    let window = aether::certificates::window::TransitionWindow::new(now, now + 600, now + 900)
        .expect("window");
    let transition = ca_pq_transition_within(service, signer, window);
    service
        .install_ca_transition(Box::new(transition))
        .await
        .expect("installed");
    window.activation_at
}

/// Prepares a client CA-TLS rotation on the gateway; returns its activation
/// instant.
async fn prepare_client_tls_ca_rotation(service: &CertificateService, signer: &[u8]) -> u64 {
    use helios_api::certificates::GatewayIdentityHandler;

    let transition = client_tls_ca_transition(service, signer);
    let activation_at = transition.window.activation_at;
    service
        .install_client_tls_ca_transition(Box::new(transition))
        .await
        .expect("installed");
    activation_at
}

/// The epoch of an anchor moves at retirement only, so a peer is current for
/// the whole preparation of its successor — the one time it can receive it.
#[tokio::test]
async fn a_current_peer_is_given_a_ca_rotation_in_preparation() {
    let (service, authority, _directory, private) = anchored_gateway(one_transaction());
    prepare_ca_rotation(&service, &private).await;

    let answer = poll_current(&service, 1).await.expect("answer");

    assert_eq!(authority.asked(), 1);
    assert!(answer.manifest.is_some() && answer.chunk.is_some());
}

#[tokio::test]
async fn a_current_peer_is_given_a_client_tls_ca_rotation_in_preparation() {
    let (service, authority, _directory, private) = anchored_gateway(one_transaction());
    prepare_client_tls_ca_rotation(&service, &private).await;

    let answer = poll_current(&service, 1).await.expect("answer");

    assert_eq!(authority.asked(), 1);
    assert!(answer.manifest.is_some() && answer.chunk.is_some());
}

/// From `activation_at` the authority offers the rotation to no one.
#[tokio::test]
async fn an_activated_rotation_sends_no_current_peer_to_the_authority() {
    for tls in [false, true] {
        let (service, authority, _directory, private) = anchored_gateway(one_transaction());
        let activation_at = if tls {
            prepare_client_tls_ca_rotation(&service, &private).await
        } else {
            prepare_ca_rotation(&service, &private).await
        };

        let answer = poll_current_at(&service, 1, activation_at)
            .await
            .expect("up to date");

        assert_eq!(authority.asked(), 0);
        assert!(answer.manifest.is_none() && answer.chunk.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn a_rotation_in_preparation_costs_three_relays_per_interval() {
    let (service, authority, _directory, private) =
        anchored_gateway(Err(TrustUpdateRefusal::Internal));
    prepare_ca_rotation(&service, &private).await;

    for session in 1..=8 {
        assert!(matches!(
            poll_current(&service, session).await,
            Err(TrustUpdateRefusal::Unavailable)
        ));
    }
    assert_eq!(authority.asked(), 3);
}

/// A rotation installed within the interval does not wait for its end.
#[tokio::test(start_paused = true)]
async fn a_newly_installed_rotation_is_asked_about_at_once() {
    let (service, authority, _directory, private) = anchored_gateway(nothing_to_give());
    prepare_ca_rotation(&service, &private).await;
    for session in 1..=4 {
        poll_current(&service, session).await.expect("answer");
    }
    assert_eq!(authority.asked(), 3);

    prepare_client_tls_ca_rotation(&service, &private).await;
    poll_current(&service, 5).await.expect("answer");

    assert_eq!(authority.asked(), 4);
}

/// A second admitted peer, and requests behind on the client CA-TLS.
fn lagging_gateway(
    answer: Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal>,
) -> (
    CertificateService,
    Arc<CountingAuthority>,
    tempfile::TempDir,
) {
    let mut state = state();
    state.peers.insert(key(2).to_base64(), peer());
    state.peers.insert(key(3).to_base64(), peer());
    let (service, directory) = service(state);
    let authority = Arc::new(CountingAuthority {
        asked: Default::default(),
        answer,
    });
    (
        service.with_authority(authority.clone()),
        authority,
        directory,
    )
}

/// One poll of `caller`, declaring an outdated client CA-TLS epoch.
async fn poll_lagging(
    service: &CertificateService,
    caller: u8,
    session: u8,
) -> Result<TrustUpdateResponse, TrustUpdateRefusal> {
    let mut request = authenticated_request(&key(caller));
    let registry = service.registry.lock().await;
    let peer = registry.peer(&key(caller)).expect("peer");
    request.request = self::request(registry.state(), peer);
    request.request.client_wg_public_key = key(caller);
    request.request.ca_tls_epoch -= 1;
    request.request.request_id = Id16::new([session; 16]).expect("id");
    service
        .answer_verified(registry, key(caller), &request, 0)
        .await
}

/// A peer signs the values it declares, so it can declare itself behind at
/// every request.
#[tokio::test(start_paused = true)]
async fn a_lagging_peer_reaches_the_authority_three_times_per_interval() {
    let (service, authority, _directory) = lagging_gateway(nothing_to_give());

    for session in 1..=8 {
        assert!(matches!(
            poll_lagging(&service, 2, session).await,
            Err(TrustUpdateRefusal::Unavailable)
        ));
    }
    assert_eq!(authority.asked(), 3);

    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    assert!(poll_lagging(&service, 2, 9).await.is_err());
    assert_eq!(authority.asked(), 4);
}

#[tokio::test(start_paused = true)]
async fn each_lagging_peer_has_its_own_bound() {
    let (service, authority, _directory) = lagging_gateway(nothing_to_give());

    for session in 1..=8 {
        assert!(poll_lagging(&service, 2, session).await.is_err());
        assert!(poll_lagging(&service, 3, session).await.is_err());
    }

    assert_eq!(authority.asked(), 6);
}

/// The first request is relayed, and the fragments it queued are served
/// without counting against the bound.
#[tokio::test(start_paused = true)]
async fn a_lagging_peer_collects_its_whole_transaction_within_the_interval() {
    let prepared = distribution(0, 2);
    let (service, authority, _directory) =
        lagging_gateway(Ok(::astra_channel::PreparedTrustUpdate {
            transaction: Some(::astra_channel::PreparedTrustUpdateTransaction {
                manifest: prepared.manifest,
                chunks: prepared.chunks,
            }),
        }));

    for (session, index) in [(1, 0), (2, 1)] {
        let answer = poll_lagging(&service, 2, session).await.expect("served");
        assert_eq!(answer.chunk.expect("fragment").chunk_index, index);
    }
    assert_eq!(authority.asked(), 1);
}

/// The answer that carried a transaction is lost and the peer reconnects
/// within the interval: the queue is drained, so the authority is asked again.
#[tokio::test(start_paused = true)]
async fn a_lost_transaction_is_prepared_again_within_the_interval() {
    let (service, authority, _directory) = lagging_gateway(one_transaction());

    for session in [1, 2] {
        let answer = poll_lagging(&service, 2, session).await.expect("served");
        assert!(answer.chunk.is_some());
    }

    assert_eq!(authority.asked(), 2);
}

/// The answer computed for a lagging state says nothing of the current one.
#[tokio::test(start_paused = true)]
async fn a_peer_that_caught_up_is_asked_about_again_within_the_interval() {
    let (service, authority, _directory) = revoking_gateway(1, one_transaction());
    let mut lagging = authenticated_request(&key(2));
    {
        let registry = service.registry.lock().await;
        let peer = registry.peer(&key(2)).expect("peer");
        lagging.request = request(registry.state(), peer);
        lagging.request.ca_tls_epoch -= 1;
        service
            .answer_verified(registry, key(2), &lagging, 0)
            .await
            .expect("served");
    }

    let answer = poll_current(&service, 2).await.expect("answer");

    assert_eq!(authority.asked(), 2);
    assert!(answer.chunk.is_some());
}

/// Holds its first two answers until released, and fails every later one.
struct HeldAuthority {
    asked: std::sync::atomic::AtomicUsize,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl ::astra_channel::TrustUpdatePreparer for HeldAuthority {
    async fn prepare(
        &self,
        _relayed: &::astra_channel::RelayedTrustUpdatePreparation,
    ) -> Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal> {
        if self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
            return Err(TrustUpdateRefusal::Internal);
        }
        self.release.notified().await;
        nothing_to_give()
    }
}

/// Once the bound is reached the outcome of the last relay stands: an older one
/// answering after it failed does not turn it into "up to date".
#[tokio::test]
async fn an_older_relay_answering_late_does_not_replace_the_last_outcome() {
    let mut state = state();
    state.gateway.revocation_epoch = 1;
    state.peers.insert(key(2).to_base64(), peer());
    let (service, _directory) = service(state);
    let authority = Arc::new(HeldAuthority {
        asked: Default::default(),
        release: Default::default(),
    });
    let service = service.with_authority(authority.clone());

    let (first, second, third) = tokio::join!(
        poll_current(&service, 1),
        poll_current(&service, 2),
        async {
            let third = poll_current(&service, 3).await;
            authority.release.notify_waiters();
            third
        }
    );
    assert!(first.is_ok() && second.is_ok());
    assert!(third.is_err());

    assert!(matches!(
        poll_current(&service, 4).await,
        Err(TrustUpdateRefusal::Unavailable)
    ));
}

/// The window opens at its first relay: neither a later relay nor a refused
/// request pushes its end back.
#[tokio::test(start_paused = true)]
async fn the_window_runs_from_the_first_relay_and_does_not_slide() {
    let (service, authority, _directory) = lagging_gateway(nothing_to_give());
    for session in 1..=3 {
        assert!(poll_lagging(&service, 2, session).await.is_err());
        tokio::time::advance(std::time::Duration::from_secs(25)).await;
    }

    assert!(poll_lagging(&service, 2, 4).await.is_err());

    assert_eq!(authority.asked(), 4);
}

/// Answers the first two relays and fails every later one.
struct FailsOnTheThird(std::sync::atomic::AtomicUsize);

#[async_trait::async_trait]
impl ::astra_channel::TrustUpdatePreparer for FailsOnTheThird {
    async fn prepare(
        &self,
        _relayed: &::astra_channel::RelayedTrustUpdatePreparation,
    ) -> Result<::astra_channel::PreparedTrustUpdate, TrustUpdateRefusal> {
        if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
            return Err(TrustUpdateRefusal::Internal);
        }
        nothing_to_give()
    }
}

/// A success earlier in the window says nothing once the last relay failed.
#[tokio::test(start_paused = true)]
async fn an_earlier_success_does_not_cover_a_failed_last_relay() {
    let mut state = state();
    state.gateway.revocation_epoch = 1;
    state.peers.insert(key(2).to_base64(), peer());
    let (service, _directory) = service(state);
    let service = service.with_authority(Arc::new(FailsOnTheThird(Default::default())));
    for session in [1, 2] {
        poll_current(&service, session).await.expect("answer");
    }

    for session in [3, 4] {
        assert!(matches!(
            poll_current(&service, session).await,
            Err(TrustUpdateRefusal::Unavailable)
        ));
    }
}

/// A revoked record accepts no pins, which the refusal has to say.
#[tokio::test]
async fn a_revoked_record_is_told_apart_from_other_certificates() {
    use helios_api::certificates::{PinsContradiction, TrustUpdateHandler as _};

    let mut admitted = state();
    admitted.peers.insert(key(2).to_base64(), peer());
    let (service, _directory) = service(admitted);
    let pins = aether::WgPeer {
        name: "workstation".into(),
        public_key: key(2).to_base64(),
        address: "100.64.1.2/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: None,
        key_negotiation_certificate_sha256: Some("cc".repeat(32)),
        key_negotiation_pq_certificate_sha256: Some("dd".repeat(32)),
        minimum_key_negotiation_mode: None,
        admission_id: None,
        persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    };

    assert_eq!(
        service.pins_contradiction(&pins).await,
        Some(PinsContradiction::OtherCertificates)
    );
    service
        .registry
        .lock()
        .await
        .revoke(&key(2), 1, now_unix())
        .expect("revocation");
    assert_eq!(
        service.pins_contradiction(&pins).await,
        Some(PinsContradiction::Revoked)
    );
}

/// A peer whose recovery staging [`relayed_commit`] closed: `next` waits for
/// its promotion, or is already the active generation.
fn recovered_peer(promoted: bool) -> PeerCertificates {
    let commit = relayed_commit().commit;
    let mut record = peer();
    let mut generation = record.state.active.clone();
    generation.generation = commit.staged_generation;
    generation.tls_certificate_fingerprint = commit.staged_tls_certificate_fingerprint;
    generation.pq_certificate_fingerprint = commit.staged_pq_certificate_fingerprint;
    if promoted {
        record.state.active = generation;
    } else {
        record.state.next = Some(generation);
    }
    record.state.last_committed_stage = Some(aether::certificates::state::CommittedStage {
        stage_id: commit.stage_id,
        commit_fingerprint: commit.fingerprint(),
    });
    record
}

/// A gateway holding `record`, and the `CA-PQ` private key it trusts.
fn recovery_service(
    record: PeerCertificates,
) -> (
    CertificateService,
    tempfile::TempDir,
    zeroize::Zeroizing<Vec<u8>>,
) {
    let (private, public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut state = state();
    state.gateway.current_ca_public_key = public;
    state.peers.insert(key(2).to_base64(), record);
    let (service, directory) = service(state);
    (service, directory, private)
}

fn signed_by(
    authority: &[u8],
    mut relayed: ::astra_channel::RelayedStageCommit,
) -> Box<::astra_channel::RelayedStageCommit> {
    let signed = (*relayed.authorization).clone().sign(authority);
    *relayed.authorization = signed.expect("signature");
    Box::new(relayed)
}

/// ROTATION §7.3: the answer to Astra may be lost. The relay sends the same
/// commit again, which the registry confirms without writing, the generation
/// promoted or not.
#[tokio::test]
async fn a_recovery_commit_already_taken_is_confirmed_to_the_relay() {
    use ::astra_channel::AstraChannelHandler;

    for promoted in [false, true] {
        let (service, directory, authority) = recovery_service(recovered_peer(promoted));
        let path = directory.path().join("certificates.json");
        let written = std::fs::read(&path).expect("registry");

        service
            .commit_recovery(signed_by(&authority, relayed_commit()))
            .await
            .unwrap_or_else(|refusal| panic!("promoted: {promoted}: {refusal:?}"));

        assert_eq!(std::fs::read(&path).expect("registry"), written);
    }
}

/// The confirmation is for that commit, under that recovery authorization.
#[tokio::test]
async fn only_the_recovery_commit_taken_is_confirmed_to_the_relay() {
    use ::astra_channel::AstraChannelHandler;
    use aether::certificates::authority::RotationReason;
    use aether::certificates::client::IssuerKind;

    for case in [
        "other document",
        "authorization of another stage",
        "delegated issuer",
        "ordinary renewal",
        "another stage opened since",
        "invented authorization",
        "authorization of another client",
        "authority rotated since",
    ] {
        let mut record = recovered_peer(true);
        let mut relayed = relayed_commit();
        match case {
            "other document" => relayed.commit.committed_at += 1,
            "authorization of another stage" => {
                relayed.authorization.stage_id = Id16::new([5; 16]).expect("id");
            }
            "delegated issuer" => relayed.authorization.issuer_kind = IssuerKind::Astra,
            "ordinary renewal" => relayed.authorization.reason = RotationReason::Scheduled,
            "invented authorization" => {
                relayed.authorization.trust_domain_id =
                    TrustDomainId::new([7; 16]).expect("domain");
                relayed.authorization.client_wg_public_key = key(3);
                relayed.authorization.active_generation = 40;
                relayed.authorization.next_generation = 41;
            }
            "authorization of another client" => {
                relayed.authorization.client_wg_public_key = key(3);
            }
            "authority rotated since" => {}
            _ => {
                record.state.pending =
                    Some(aether::certificates::state::ClientCertificatePendingStage {
                        stage_id: Id16::new([6; 16]).expect("id"),
                        authorization_fingerprint: Fingerprint::of(b"another authorization"),
                        request_fingerprint: Fingerprint::of(b"another request"),
                        candidate: generation(),
                        state: aether::certificates::state::PendingStageState::PendingGrant,
                        stage_expires_at: u64::MAX,
                        window: aether::certificates::window::TransitionWindow {
                            not_before: 1,
                            activation_at: 2,
                            not_after: 3,
                        },
                    });
            }
        }
        let (service, _directory, authority) = recovery_service(record);
        let relayed = match case {
            "invented authorization" => Box::new(relayed),
            "authority rotated since" => {
                let (former, _) = generate_ml_dsa_87_keypair().expect("keygen");
                signed_by(&former, relayed)
            }
            _ => signed_by(&authority, relayed),
        };

        assert!(service.commit_recovery(relayed).await.is_err(), "{case}");
    }
}
