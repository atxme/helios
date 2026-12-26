//! The signing gestures, against simulated security keys and real anchors.
//!
//! Only the CTAP2 boundary is simulated (see [`support::FakeKey`]): the vault,
//! the ML-DSA-87 anchors, the X.509 issuance and the WebAuthn verifier are the
//! production code, and every object produced here is checked with the same
//! function its consumer runs.
//!
//! What these tests are for is the pair of properties §14.1 rests on: an
//! ordinary renewal obtains an operator's touch and **does not open the
//! vault**, while every other gesture does open it and produces something
//! `CA-PQ` signed.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_in_result,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "test code: a panic or an overflow fails the test and never reaches a shipped binary"
)]

mod support;

use aether::certificates::approval::{
    AstraCredentialApprovalRequest, AstraIssuancePolicy, AstraRenewalApproval, CredentialState,
    MAX_APPROVAL_LIFETIME_SECS,
};
use aether::certificates::encoding::{
    generate_ml_dsa_87_keypair, DerCertificate, Fingerprint, Id16, MlDsa87PublicKey,
    MlDsa87Signature, TrustDomainId, WireGuardKey,
};
use aether::certificates::gateway::GatewayBootstrapRequest;
use aether::certificates::revocation::{RevocationReason, RevocationScope};
use aether::certificates::status::{
    AstraRotationCampaign, CampaignScope, CampaignTarget, CertificateKind,
};
use aether::certificates::window::TransitionWindow;
use aether::certificates::CERTIFICATE_FORMAT_VERSION;
use astra_operator::authenticator::Opened;
use astra_operator::credentials::CredentialRegistry;
use astra_operator::gestures::{
    add_key, create_authority, open_with_authorized_key, GestureError, NewAuthority, NewKey,
};
use astra_operator::signing::{
    self, issue_ca_tls, CampaignApprovalSession, DelegationBounds, DomainIdentity,
    IssuerDelegationRequest, RevocationAnchor, RevocationAnchorRefusal, MAX_CA_TLS_LIFETIME_SECS,
    OUTGOING_REVOCATION_MARGIN_SECS,
};
use astra_operator::vault::{AuthorityVault, SlotRole};
use base64::Engine as _;
use support::{FakeKey, ORIGIN, PIN, RP_ID};

const NOW: u64 = 1_800_000_000;
const SERVER_NAME: &str = "gateway.helios.test";

fn domain() -> TrustDomainId {
    TrustDomainId::new([0x2A; 16]).expect("domain")
}

fn gateway_key() -> WireGuardKey {
    WireGuardKey::from_bytes([0x11; 32])
}

fn identity() -> DomainIdentity {
    DomainIdentity {
        trust_domain_id: domain(),
        gateway_wg_public_key: gateway_key(),
        server_name: SERVER_NAME.into(),
        ca_epoch: 1,
        ca_tls_epoch: 1,
    }
}

/// A vault holding two enrolled keys — the shape §2.4 calls bootstrapped.
fn bootstrapped(first: &FakeKey, second: &FakeKey) -> AuthorityVault {
    let mut vault = create_authority(
        first,
        &NewAuthority {
            rp_id: RP_ID.into(),
            trust_domain_id: domain(),
            label: "YubiKey du bureau".into(),
            role: SlotRole::Primary,
        },
        PIN,
        NOW,
    )
    .expect("create")
    .vault;
    let opened = open_with_authorized_key(first, &vault, PIN).expect("opens");
    add_key(
        second,
        &mut vault,
        &opened,
        &NewKey {
            label: "YubiKey de récupération".into(),
            role: SlotRole::Recovery,
        },
        PIN,
        NOW,
    )
    .expect("enrols");
    vault
}

fn open(key: &FakeKey, vault: &AuthorityVault) -> Opened {
    open_with_authorized_key(key, vault, PIN).expect("opens")
}

fn ca_pq_public_key(vault: &AuthorityVault) -> MlDsa87PublicKey {
    MlDsa87PublicKey::parse(vault.ca_pq_public_key.trim()).expect("public anchor")
}

fn bindings(vault: &AuthorityVault, opening: &Opened) -> CredentialRegistry {
    signing::sign_credential_bindings(vault, opening, &identity(), None, &[], NOW)
        .expect("bindings")
}

#[test]
fn bootstrap_issues_the_gateway_leaf_under_ca_pq() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let (gateway_private, gateway_public) = generate_ml_dsa_87_keypair().expect("gateway key");
    let request = GatewayBootstrapRequest {
        format_version: CERTIFICATE_FORMAT_VERSION,
        gateway_wg_public_key: gateway_key(),
        server_name: SERVER_NAME.into(),
        ml_dsa_87_public_key: gateway_public,
        key_possession_proof: MlDsa87Signature::placeholder(),
    }
    .sign(&gateway_private)
    .expect("bootstrap request");

    let leaf = signing::issue_gateway_bootstrap_certificate(
        &vault,
        &opening,
        &ca_pq_public_key(&vault),
        &signing::GatewayBootstrapDecision {
            request: &request,
            leaf_validity: (NOW, NOW + 365 * 86_400),
            serial: [9; 16],
        },
    )
    .expect("bootstrap leaf");

    leaf.verify(
        ca_pq_public_key(&vault).as_bytes(),
        aether::key_negotiation::PqCertificateRole::Gateway,
        Some(SERVER_NAME),
        &gateway_key().to_base64(),
        NOW,
    )
    .expect("CA-PQ signature");
    assert_eq!(
        leaf.ml_dsa_87_public_key,
        request.ml_dsa_87_public_key.to_base64()
    );
}

/// The `CA-TLS` this companion self-signs is a real CA: it certifies, and it
/// certifies under the key the vault has held since the domain was created.
#[test]
fn the_self_signed_ca_tls_certifies_under_the_vaults_own_key() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);

    let certificate = signing::issue_ca_tls(
        &vault,
        &opening,
        &identity(),
        NOW,
        NOW + MAX_CA_TLS_LIFETIME_SECS,
    )
    .expect("CA-TLS issues");

    let (_, parsed) =
        x509_parser::parse_x509_certificate(certificate.as_bytes()).expect("the DER parses");
    assert!(parsed.is_ca(), "a CA-TLS that cannot certify signs nothing");
    assert!(
        parsed.verify_signature(None).is_ok(),
        "self-signed under its own key"
    );

    // A window longer than the ceiling is refused by name rather than clamped:
    // a fleet-wide pin must not silently outlive what §9.4 allows.
    assert!(signing::issue_ca_tls(
        &vault,
        &opening,
        &identity(),
        NOW,
        NOW + MAX_CA_TLS_LIFETIME_SECS + 1,
    )
    .is_err());
}

#[test]
fn an_emergency_revocation_is_signed_by_the_master_anchor() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let decision = signing::RevocationDecision {
        scope: RevocationScope::Client,
        identity_key: WireGuardKey::from_bytes([7; 32]),
        server_name: None,
        revocation_epoch: 1,
        revoked_tls: Some((Fingerprint::of(b"tls leaf"), NOW + 86_400)),
        revoked_pq: Some((Fingerprint::of(b"pq leaf"), NOW + 86_400)),
        effective_at: NOW,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
    };

    let revocation = signing::sign_revocation(
        &vault,
        &opening,
        &identity(),
        &ca_pq_public_key(&vault),
        &decision,
        0,
        RevocationAnchor::Current,
    )
    .expect("revocation signs");
    revocation
        .verify(&ca_pq_public_key(&vault), &domain(), 1, 0)
        .expect("and verifies under the pinned anchor");
}

/// A delegation binds the issuer's two halves under `CA-PQ`, and verifies
/// under the anchor that signed it — the check its consumers run.
#[test]
fn a_delegation_verifies_under_the_anchor_that_signed_it() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let identity = identity();
    // The CA has to outlive the delegation it covers: an intermediate whose
    // issuer expires first is refused by name rather than served.
    let ca_tls =
        signing::issue_ca_tls(&vault, &opening, &identity, NOW, NOW + 365 * 86_400).unwrap();

    let (_, issuer_public) = generate_ml_dsa_87_keypair().expect("issuer keypair");
    let issuer_tls_key = rcgen::KeyPair::generate().expect("issuer TLS key");
    let mut csr_params = rcgen::CertificateParams::new(vec![SERVER_NAME.into()]).expect("params");
    csr_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Astra delegated issuer");
    let csr = csr_params
        .serialize_request(&issuer_tls_key)
        .expect("PKCS#10");

    let request = IssuerDelegationRequest {
        trust_domain_id: identity.trust_domain_id.to_hex(),
        issuer_epoch: 1,
        pq_issuer_public_key: issuer_public.to_base64(),
        tls_intermediate_csr: base64::engine::general_purpose::STANDARD.encode(csr.der()),
    };
    let bounds = DelegationBounds {
        maximum_leaf_lifetime_secs: 90 * 86_400,
        not_before: NOW,
        not_after: NOW + 30 * 86_400,
    };

    let authorization =
        signing::authorize_issuer(&vault, &opening, &identity, &ca_tls, &request, &bounds, NOW)
            .expect("the delegation signs");
    authorization
        .verify(
            &ca_pq_public_key(&vault),
            &identity.trust_domain_id,
            identity.ca_epoch,
            identity.ca_tls_epoch,
            &identity.gateway_wg_public_key,
            &identity.server_name,
            NOW,
        )
        .expect("and verifies where it lands");

    // A request naming another domain is refused before the vault is opened
    // for it: a delegation signed under the wrong anchor verifies nowhere, and
    // finding that out at the gateway is finding it out too late.
    let mut foreign = request.clone();
    foreign.trust_domain_id = TrustDomainId::new([0x33; 16]).unwrap().to_hex();
    assert!(signing::authorize_issuer(
        &vault, &opening, &identity, &ca_tls, &foreign, &bounds, NOW
    )
    .is_err());
}

/// Bindings are rebuilt from the key-slot table, never edited: one row per
/// slot present, and a withdrawn credential keeps a `revoked` row.
#[test]
fn bindings_describe_the_slot_table_and_nothing_else() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let mut vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let identity = identity();

    // A third key, so the one withdrawn below is not the last recovery — the
    // vault refuses that, and rightly.
    let third = FakeKey::new(3);
    add_key(
        &third,
        &mut vault,
        &opening,
        &NewKey {
            label: "YubiKey du sac".into(),
            role: SlotRole::Recovery,
        },
        PIN,
        NOW,
    )
    .expect("enrols");
    let opening = open(&first, &vault);

    let registry = bindings(&vault, &opening);
    assert_eq!(registry.bindings.len(), 3);
    assert_eq!(registry.credential_registry_epoch, 1);
    for binding in &registry.bindings {
        assert_eq!(binding.state, CredentialState::Active);
        binding
            .verify(
                &ca_pq_public_key(&vault),
                &identity.trust_domain_id,
                &identity.gateway_wg_public_key,
                identity.ca_epoch,
                0,
            )
            .expect("each row verifies under CA-PQ");
    }

    // Withdraw the second key, then re-sign: the row stays, and says `revoked`
    // rather than disappearing — «absent from a document» is not a decision a
    // consumer can act on.
    let withdrawn = third.credential_ids().first().cloned().expect("credential");
    let slot = vault
        .slots
        .iter()
        .find(|slot| slot.credential_id().unwrap() == withdrawn)
        .map(|slot| slot.slot_id)
        .expect("the slot is there");
    astra_operator::gestures::remove_key(&mut vault, &opening, &slot).expect("removes");

    let opening = open(&first, &vault);
    let next = signing::sign_credential_bindings(
        &vault,
        &opening,
        &identity,
        Some(&registry),
        &[],
        NOW + 1,
    )
    .expect("re-signs");
    assert_eq!(next.credential_registry_epoch, 2);
    assert_eq!(next.bindings.len(), 3);
    assert_eq!(
        next.binding(&withdrawn).expect("the row stays").state,
        CredentialState::Revoked
    );

    // Epochs and terminal rows are learned only from a registry authenticated
    // under the current anchor.  Trusting its clear header here would let a
    // modified file get re-signed by the master authority.
    let mut tampered = registry.clone();
    tampered.bindings[0].created_at += 1;
    assert!(signing::sign_credential_bindings(
        &vault,
        &opening,
        &identity,
        Some(&tampered),
        &[],
        NOW + 2,
    )
    .is_err());
}

fn service_key() -> (zeroize::Zeroizing<Vec<u8>>, MlDsa87PublicKey) {
    generate_ml_dsa_87_keypair().expect("service keypair")
}

fn approval_request(
    registry: &CredentialRegistry,
    service_private_key: &[u8],
) -> AstraCredentialApprovalRequest {
    AstraCredentialApprovalRequest {
        format_version: CERTIFICATE_FORMAT_VERSION,
        operation_id: Id16::new([0x07; 16]).expect("operation"),
        request_fingerprint: Fingerprint::of(b"the client rotation request"),
        trust_domain_id: domain(),
        gateway_wg_public_key: gateway_key(),
        client_wg_public_key: WireGuardKey::from_bytes([0x44; 32]),
        active_generation: 3,
        requested_generation: 4,
        credential_registry_epoch: registry.credential_registry_epoch,
        webauthn_rp_id: RP_ID.into(),
        webauthn_origin: ORIGIN.into(),
        allowed_credential_ids: registry
            .approvable()
            .into_iter()
            .map(|binding| binding.credential_id.clone())
            .collect(),
        required_credentials: 1,
        created_at: NOW,
        expires_at: NOW + MAX_APPROVAL_LIFETIME_SECS,
        astra_service_key_epoch: 2,
        astra_signature: MlDsa87Signature::placeholder(),
    }
    .sign(service_private_key)
    .expect("Astra signs its request")
}

/// The one rule of §14.1, checked as a fact rather than as a comment: an
/// ordinary renewal is approved with **no vault at all** in hand, and the
/// assertion it produces is bound to that exact request.
#[test]
fn an_ordinary_renewal_approves_without_opening_the_vault() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let identity = identity();
    let registry = bindings(&vault, &opening);
    let (service_private, service_public) = service_key();
    let request = approval_request(&registry, &service_private);

    let approval = aether_fido::approve_renewal(
        &first,
        &request,
        &service_public,
        2,
        &identity,
        &ca_pq_public_key(&vault),
        &registry,
        RP_ID,
        Some(3),
        PIN,
        NOW,
    )
    .expect("the operator approves");

    // Astra countersigns what the companion could not: everything else in the
    // object was produced and verified above.
    let approval = approval
        .sign(&service_private)
        .expect("Astra fills its signature");
    approval
        .verify(
            &request,
            &ca_pq_public_key(&vault),
            &service_public,
            2,
            &identity.trust_domain_id,
            identity.ca_epoch,
            0,
            NOW,
        )
        .expect("and the approval verifies at the consumer");
    assert!(
        approval.expires_at <= NOW + MAX_APPROVAL_LIFETIME_SECS,
        "five minutes at most (spec §2.4)"
    );

    // A token nobody enrolled holds no credential this request names, so it
    // answers nothing — the allow-list is the intersection, not the union.
    let stranger = FakeKey::new(9);
    assert!(aether_fido::approve_renewal(
        &stranger,
        &request,
        &service_public,
        2,
        &identity,
        &ca_pq_public_key(&vault),
        &registry,
        RP_ID,
        Some(3),
        PIN,
        NOW,
    )
    .is_err());
}

/// An assertion answers one request. Re-presented against another, the
/// challenge no longer matches and the verifier says so.
#[test]
fn an_approval_does_not_travel_to_a_second_request() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let registry = bindings(&vault, &opening);
    let (service_private, service_public) = service_key();

    let request = approval_request(&registry, &service_private);
    let mut other = request.clone();
    other.requested_generation = 5;
    let other = other.sign(&service_private).expect("signs");

    let approval = aether_fido::approve_renewal(
        &first,
        &request,
        &service_public,
        2,
        &identity(),
        &ca_pq_public_key(&vault),
        &registry,
        RP_ID,
        Some(3),
        PIN,
        NOW,
    )
    .expect("approves the first")
    .sign(&service_private)
    .expect("countersigned");

    // The object carries the first request's fingerprints, so presenting it
    // beside the second is caught before a signature is even checked.
    let carried = AstraRenewalApproval {
        operation_id: other.operation_id,
        ..approval
    };
    assert!(carried
        .verify(
            &other,
            &ca_pq_public_key(&vault),
            &service_public,
            2,
            &domain(),
            1,
            0,
            NOW,
        )
        .is_err());
}

fn campaign(registry: &CredentialRegistry) -> AstraRotationCampaign {
    let _ = registry;
    AstraRotationCampaign {
        format_version: CERTIFICATE_FORMAT_VERSION,
        campaign_id: Id16::new([0x09; 16]).expect("campaign"),
        trust_domain_id: domain(),
        gateway_wg_public_key: gateway_key(),
        server_name: SERVER_NAME.into(),
        created_at: NOW,
        expires_at: NOW + 3_600,
        scope: CampaignScope::TrustAuthorities,
        targets: vec![CampaignTarget {
            certificate_kind: CertificateKind::CaPq,
            identity_key: gateway_key(),
            epoch: 1,
            generation: 1,
            active_tls_certificate_fingerprint: Fingerprint::of(b"tls"),
            active_pq_certificate_fingerprint: Fingerprint::of(b"pq"),
        }],
        reason: "rotation planifiée".into(),
        requested_by: "opérateur".into(),
        policy_fingerprint: AstraIssuancePolicy::standard(
            domain(),
            gateway_key(),
            SERVER_NAME.into(),
        )
        .fingerprint()
        .expect("policy"),
        required_credentials: CampaignScope::TrustAuthorities.required_credentials(),
    }
}

/// A `TrustAuthorities` campaign takes two **distinct** credentials, and two
/// touches of one token is the case the check exists for.
#[test]
fn a_two_credential_campaign_refuses_two_touches_of_one_token() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let registry = bindings(&vault, &opening);
    let campaign = campaign(&registry);

    let approval = signing::approve_campaign(
        &[&first, &second],
        &campaign,
        &registry,
        &identity(),
        &ca_pq_public_key(&vault),
        RP_ID,
        ORIGIN,
        &[PIN, PIN],
        NOW,
    )
    .expect("two distinct keys approve");
    assert_eq!(approval.approvals.len(), 2);
    campaign
        .assert_unchanged(&approval.campaign_fingerprint)
        .expect("the campaign has not moved");

    assert!(signing::approve_campaign(
        &[&first, &first],
        &campaign,
        &registry,
        &identity(),
        &ca_pq_public_key(&vault),
        RP_ID,
        ORIGIN,
        &[PIN, PIN],
        NOW,
    )
    .is_err());

    // A target added after the approval changes the fingerprint, which is what
    // the operator actually touched for.
    let mut moved = campaign.clone();
    moved.targets.push(CampaignTarget {
        certificate_kind: CertificateKind::ClientPq,
        identity_key: WireGuardKey::from_bytes([0x55; 32]),
        epoch: 1,
        generation: 1,
        active_tls_certificate_fingerprint: Fingerprint::of(b"other tls"),
        active_pq_certificate_fingerprint: Fingerprint::of(b"other pq"),
    });
    assert!(moved
        .assert_unchanged(&approval.campaign_fingerprint)
        .is_err());
}

/// The Windows WebAuthn object selects whichever physical token is present at
/// call time. The companion must therefore consume the first assertion before
/// asking the operator to swap keys; retaining a platform handle does not
/// retain that first token.
#[test]
fn a_two_key_campaign_can_be_collected_before_each_physical_swap() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let registry = bindings(&vault, &open(&first, &vault));
    let campaign = campaign(&registry);
    let mut session = CampaignApprovalSession::new(
        &campaign,
        &registry,
        &identity(),
        &ca_pq_public_key(&vault),
        RP_ID,
        ORIGIN,
        NOW,
    )
    .expect("campaign starts");

    // This is the platform-handle failure mode: the companion recognized the
    // first slot, but the operator swapped tokens before WebAuthn selected a
    // device. The second token can produce a valid assertion from the broad
    // allow-list; it must still be refused because it is not the displayed
    // and opened slot.
    let selected_after_early_swap = astra_operator::authenticator::Authenticator::approve(
        &second,
        session.webauthn_rp_id(),
        &session.offered_credentials(),
        session.client_data_json(),
        PIN,
    )
    .expect("the platform selects the token currently present");
    let first_credential = first.credential_ids().remove(0);
    assert!(session
        .accept_for(selected_after_early_swap, Some(&first_credential), NOW + 1)
        .expect_err("an assertion from a swapped token must be rejected")
        .to_string()
        .contains("n'est pas celle"));

    let first_assertion = astra_operator::authenticator::Authenticator::approve(
        &first,
        session.webauthn_rp_id(),
        &session.offered_credentials(),
        session.client_data_json(),
        PIN,
    )
    .expect("first key answers while connected");
    session
        .accept_for(first_assertion, Some(&first_credential), NOW + 1)
        .expect("first assertion is retained before the swap");

    let second_assertion = astra_operator::authenticator::Authenticator::approve(
        &second,
        session.webauthn_rp_id(),
        &session.offered_credentials(),
        session.client_data_json(),
        PIN,
    )
    .expect("second key answers after the swap");
    session
        .accept_for(
            second_assertion,
            Some(&second.credential_ids().remove(0)),
            NOW + 2,
        )
        .expect("second assertion is distinct");

    let approval = session.finish(NOW + 2).expect("campaign completes");
    assert_eq!(approval.approvals.len(), 2);
    assert_ne!(
        approval.approvals[0].credential_id,
        approval.approvals[1].credential_id
    );
}

/// A `CA-PQ` rotation moves the anchor and leaves every key-slot where it was:
/// both keys open the vault after, and the bindings come back under the new
/// anchor rather than under the one just replaced.
#[test]
fn rotating_the_anchor_leaves_every_key_slot_working() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let mut vault = bootstrapped(&first, &second);
    let identity = identity();
    let registry = bindings(&vault, &open(&first, &vault));
    let previous_anchor = ca_pq_public_key(&vault);

    let first_opening = open(&first, &vault);
    let second_opening = open(&second, &vault);
    let window = TransitionWindow::new(NOW, NOW + 3_600, NOW + 7_200).expect("window");
    let rotated = signing::rotate_ca_pq(
        &mut vault,
        &[&first_opening, &second_opening],
        &identity,
        Some(&registry),
        window,
        NOW,
    )
    .expect("the anchor rotates");

    assert_ne!(rotated.next_ca_public_key, previous_anchor);
    assert_eq!(ca_pq_public_key(&vault), rotated.next_ca_public_key);
    rotated
        .transition
        .verify(
            &previous_anchor,
            &identity.trust_domain_id,
            identity.ca_epoch,
        )
        .expect("both signatures answer their own question");

    // The slot table did not move, and the re-signed bindings verify under the
    // new anchor at the new epoch.
    assert_eq!(vault.slots.len(), 2);
    for key in [&first, &second] {
        let opening = open(key, &vault);
        astra_operator::gestures::prove_anchors_open(&vault, &opening).expect("still opens");
    }
    for binding in &rotated.bindings.bindings {
        binding
            .verify(
                &rotated.next_ca_public_key,
                &identity.trust_domain_id,
                &identity.gateway_wg_public_key,
                identity.ca_epoch + 1,
                0,
            )
            .expect("re-signed under the successor");
    }

    // One credential is not a rotation: §2.4 requires two, and two objects.
    let third = FakeKey::new(3);
    let fourth = FakeKey::new(4);
    let mut other = bootstrapped(&third, &fourth);
    let only = open(&third, &other);
    assert!(signing::rotate_ca_pq(&mut other, &[&only], &identity, None, window, NOW,).is_err());
}

/// The message a second rotation is refused with, while « Terminer » is pending.
const PENDING_ROTATION: &str = "Terminer d'abord la rotation CA-PQ précédente.";

/// A rotation keeps the outgoing `CA-PQ` sealed, and says in the clear which
/// epoch it belongs to and the second it is retired at.
#[test]
fn rotate_ca_pq_keeps_the_outgoing_key() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let mut vault = bootstrapped(&first, &second);
    let identity = identity();
    let registry = bindings(&vault, &open(&first, &vault));
    let previous_anchor = ca_pq_public_key(&vault);
    let previous_private = {
        let opening = open(&first, &vault);
        let secrets = vault
            .open(&opening.credential_id, &opening.secret)
            .expect("opens");
        secrets.ca_pq_private_key.clone()
    };
    let window = TransitionWindow::new(NOW, NOW + 3_600, NOW + 7_200).expect("window");
    let (first_opening, second_opening) = (open(&first, &vault), open(&second, &vault));
    signing::rotate_ca_pq(
        &mut vault,
        &[&first_opening, &second_opening],
        &identity,
        Some(&registry),
        window,
        NOW,
    )
    .expect("the anchor rotates");

    let opening = open(&first, &vault);
    let secrets = vault
        .open(&opening.credential_id, &opening.secret)
        .expect("opens");
    let outgoing = secrets
        .retained_outgoing_ca_pq
        .as_ref()
        .expect("the outgoing CA-PQ is kept");
    assert_eq!(outgoing.private_key, previous_private);
    assert_eq!(outgoing.public_key, previous_anchor.to_base64());
    assert_eq!(outgoing.ca_epoch, identity.ca_epoch);
    assert_eq!(outgoing.not_after, NOW + 7_200);

    let (public, ca_epoch, not_after) = vault
        .retained_outgoing_ca_pq_public()
        .expect("readable without the key");
    assert_eq!(public, previous_anchor);
    assert_eq!((ca_epoch, not_after), (identity.ca_epoch, NOW + 7_200));
}

/// Until « Terminer », neither anchor rotation starts: each is refused before
/// any key is generated or moved.
#[test]
fn no_anchor_rotation_while_an_outgoing_key_is_kept() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let mut vault = bootstrapped(&first, &second);
    let identity = identity();
    let registry = bindings(&vault, &open(&first, &vault));
    let window = TransitionWindow::new(NOW, NOW + 3_600, NOW + 7_200).expect("window");
    let (first_opening, second_opening) = (open(&first, &vault), open(&second, &vault));
    signing::rotate_ca_pq(
        &mut vault,
        &[&first_opening, &second_opening],
        &identity,
        Some(&registry),
        window,
        NOW,
    )
    .expect("the anchor rotates");

    let (first_opening, second_opening) = (open(&first, &vault), open(&second, &vault));
    let refused_pq = signing::rotate_ca_pq(
        &mut vault,
        &[&first_opening, &second_opening],
        &identity,
        None,
        window,
        NOW,
    );
    assert!(matches!(
        refused_pq,
        Err(GestureError::Anchors(ref message)) if message.as_str() == PENDING_ROTATION
    ));

    let active = issue_ca_tls(
        &vault,
        &open(&first, &vault),
        &identity,
        NOW,
        NOW + 365 * 86_400,
    )
    .expect("issued");
    let first_opening = open(&first, &vault);
    let refused_tls = signing::rotate_ca_tls(
        &mut vault,
        &first_opening,
        &identity,
        &active,
        window,
        (NOW, NOW + 30 * 86_400),
    );
    assert!(matches!(
        refused_tls,
        Err(GestureError::Anchors(ref message)) if message.as_str() == PENDING_ROTATION
    ));
}

/// The signing gestures must fit the stack the binary reserves, like the
/// enrolment ones: ML-DSA-87 keeps its working state there, and Windows hands
/// a main thread exactly one megabyte.
#[test]
fn the_signing_gestures_fit_the_stack_the_binary_reserves() {
    let done = std::thread::Builder::new()
        .stack_size(astra_operator::WORK_STACK_BYTES)
        .spawn(|| {
            let first = FakeKey::new(1);
            let second = FakeKey::new(2);
            let vault = bootstrapped(&first, &second);
            let opening = open(&first, &vault);
            let registry = bindings(&vault, &opening);
            let (service_private, service_public) = service_key();
            let request = approval_request(&registry, &service_private);
            aether_fido::approve_renewal(
                &first,
                &request,
                &service_public,
                2,
                &identity(),
                &ca_pq_public_key(&vault),
                &registry,
                RP_ID,
                Some(3),
                PIN,
                NOW,
            )
            .expect("approves");
            let _: DerCertificate =
                signing::issue_ca_tls(&vault, &opening, &identity(), NOW, NOW + 86_400)
                    .expect("issues");
        })
        .expect("spawn")
        .join();
    assert!(done.is_ok(), "the gestures completed within the stack");
}

/// A delegation request carries no signature; the campaign is what binds it.
///
/// The whole point of the §8.2 path for `authorize-issuer`: the epoch and both
/// public halves are pinned by the authority and read by the operator, so a
/// substituted request fails before the vault opens. Without it the companion
/// signs whatever file it is handed, and the delegation certifies a key its
/// holder chose.
#[test]
fn an_issuer_campaign_pins_the_exact_material_it_will_certify() {
    use aether::certificates::status::{
        AstraSignerResult, CampaignApproval, CampaignScope, CampaignTarget, CertificateKind,
    };
    use aether::certificates::x509::certification_request_public_key_info;

    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let identity = identity();
    let ca_tls =
        signing::issue_ca_tls(&vault, &opening, &identity, NOW, NOW + 365 * 86_400).unwrap();

    let delegation_request = |seed: u8| {
        let (_, issuer_public) = generate_ml_dsa_87_keypair().expect("issuer keypair");
        let issuer_tls_key = rcgen::KeyPair::generate().expect("issuer TLS key");
        let mut params = rcgen::CertificateParams::new(vec![SERVER_NAME.into()]).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("issuer {seed}"));
        let csr = params
            .serialize_request(&issuer_tls_key)
            .expect("PKCS#10")
            .der()
            .to_vec();
        (
            IssuerDelegationRequest {
                trust_domain_id: identity.trust_domain_id.to_hex(),
                issuer_epoch: 1,
                pq_issuer_public_key: issuer_public.to_base64(),
                tls_intermediate_csr: base64::engine::general_purpose::STANDARD.encode(&csr),
            },
            issuer_public,
            DerCertificate::new(csr).expect("der"),
        )
    };

    let (request, pq_public_key, csr) = delegation_request(1);
    let campaign = AstraRotationCampaign {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        campaign_id: Id16::new([9; 16]).expect("id"),
        trust_domain_id: identity.trust_domain_id,
        gateway_wg_public_key: identity.gateway_wg_public_key,
        server_name: identity.server_name.clone(),
        created_at: NOW,
        expires_at: NOW + 300,
        scope: CampaignScope::IssuerDelegation,
        targets: vec![CampaignTarget {
            certificate_kind: CertificateKind::AstraIssuer,
            identity_key: identity.gateway_wg_public_key,
            epoch: 1,
            generation: 1,
            active_tls_certificate_fingerprint: Fingerprint::of(
                &certification_request_public_key_info(&csr).expect("csr spki"),
            ),
            active_pq_certificate_fingerprint: Fingerprint::of(pq_public_key.as_bytes()),
        }],
        reason: "délégation trimestrielle".into(),
        requested_by: "operator".into(),
        policy_fingerprint: identity
            .policy()
            .expect("policy")
            .fingerprint()
            .expect("fingerprint"),
        required_credentials: CampaignScope::IssuerDelegation.required_credentials(),
    };
    campaign
        .validate(NOW)
        .expect("a campaign an operator may read");

    let bounds = DelegationBounds {
        maximum_leaf_lifetime_secs: 90 * 86_400,
        not_before: NOW,
        not_after: NOW + 30 * 86_400,
    };
    let signed =
        |request: &IssuerDelegationRequest| -> aether::certificates::authority::AstraIssuerAuthorization {
            signing::authorize_issuer(&vault, &opening, &identity, &ca_tls, request, &bounds, NOW)
                .expect("the delegation signs")
        };
    let result = |authorization| AstraSignerResult {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        approval: Box::new(CampaignApproval {
            campaign_id: campaign.campaign_id,
            campaign_fingerprint: campaign.fingerprint(),
            required_credentials: campaign.required_credentials,
            approved_at: NOW,
            approvals: Vec::new(),
        }),
        objects: Vec::new(),
        credential_registry: None,
        issuer_authorization: Some(Box::new(authorization)),
    };

    result(signed(&request))
        .validate(&campaign)
        .expect("the delegation the operator read");

    // Another request, signed just as validly by the same anchor, under the
    // same approval. It is the substitution the whole path exists to refuse.
    let (other, _, _) = delegation_request(2);
    assert!(result(signed(&other)).validate(&campaign).is_err());
}

/// An expired identity, asking to be recovered under the first key's
/// credential (spec §7.5).
fn expired_recovery_request(
    credential_id: Vec<u8>,
) -> aether::certificates::client::ExpiredCertificateRecoveryRequest {
    let (expired_private, expired_public) = generate_ml_dsa_87_keypair().expect("expired key");
    let (fresh_private, fresh_public) = generate_ml_dsa_87_keypair().expect("fresh key");
    let client_key = WireGuardKey::from_bytes([0x33; 32]);
    let tls = aether::certificates::test_x509::client_material("workstation");
    let expired_pq_certificate = aether::key_negotiation::issue_pq_certificate(
        aether::key_negotiation::PqCertificate {
            version: aether::key_negotiation::PQ_CERTIFICATE_VERSION,
            serial: [4; 16],
            subject: "workstation".into(),
            issuer: "helios-ca-pq".into(),
            role: aether::key_negotiation::PqCertificateRole::Client,
            wireguard_public_key: client_key.to_base64(),
            ml_dsa_87_public_key: expired_public.to_base64(),
            not_before_unix: NOW - 400 * 86_400,
            not_after_unix: NOW - 86_400,
            ml_dsa_87_signature: String::new(),
        },
        &expired_private,
    )
    .expect("expired leaf");
    aether::certificates::client::ExpiredCertificateRecoveryRequest {
        format_version: CERTIFICATE_FORMAT_VERSION,
        protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: domain(),
        astra_challenge: [0x77; 32],
        request_id: Id16::new([9; 16]).expect("request id"),
        gateway_wg_public_key: gateway_key(),
        server_name: SERVER_NAME.into(),
        client_wg_public_key: client_key,
        expired_generation: 4,
        requested_generation: 5,
        expired_tls_certificate: tls.leaf,
        expired_pq_certificate,
        tls_csr: tls.csr,
        new_ml_dsa_87_public_key: fresh_public,
        credential_id,
        created_at: NOW,
        expires_at: NOW + 120,
        expired_pq_signature: MlDsa87Signature::placeholder(),
        new_pq_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&expired_private, &fresh_private)
    .expect("signed request")
}

/// §7.5: one `GetAssertion` both approves the recovery and opens the vault.
/// The operator touches the key once, and what comes out is an assertion
/// over the exact request and a staging `CA-PQ` signed.
#[test]
fn an_expired_recovery_takes_a_single_touch() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let registry = bindings(&vault, &opening);
    let ca_tls = signing::issue_ca_tls(
        &vault,
        &opening,
        &identity(),
        NOW,
        NOW + MAX_CA_TLS_LIFETIME_SECS,
    )
    .expect("CA-TLS");
    drop(opening);
    let request = expired_recovery_request(first.credential_ids()[0].clone());

    let before = first.assertions();
    let produced = signing::recover_expired_identity(
        &vault,
        &first,
        PIN,
        &identity(),
        &registry,
        &ca_tls,
        &request,
        "workstation",
        TransitionWindow::new(NOW, NOW + 1, NOW + 7_200).expect("window"),
        (NOW, NOW + 365 * 86_400),
        Id16::new([5; 16]).expect("stage id"),
        [6; 16],
        ORIGIN,
        NOW + 600,
        NOW,
    )
    .expect("the recovery is authorized");

    assert_eq!(
        first.assertions() - before,
        1,
        "approval and derivation are one ceremony"
    );
    produced
        .authorization
        .next_pq_certificate
        .verify(
            ca_pq_public_key(&vault).as_bytes(),
            aether::key_negotiation::PqCertificateRole::Client,
            None,
            &request.client_wg_public_key.to_base64(),
            NOW,
        )
        .expect("the recovered leaf is CA-PQ's");
    assert_eq!(
        produced.evidence.approval.request_fingerprint,
        request.fingerprint(),
        "the assertion approves this request and no other"
    );
}

/// A key that does not hold the credential the request names answers
/// nothing: no assertion, so no secret either.
#[test]
fn an_expired_recovery_refuses_a_key_the_request_does_not_name() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let registry = bindings(&vault, &opening);
    let ca_tls = signing::issue_ca_tls(
        &vault,
        &opening,
        &identity(),
        NOW,
        NOW + MAX_CA_TLS_LIFETIME_SECS,
    )
    .expect("CA-TLS");
    drop(opening);
    let request = expired_recovery_request(first.credential_ids()[0].clone());

    let before = second.assertions();
    assert!(signing::recover_expired_identity(
        &vault,
        &second,
        PIN,
        &identity(),
        &registry,
        &ca_tls,
        &request,
        "workstation",
        TransitionWindow::new(NOW, NOW + 1, NOW + 7_200).expect("window"),
        (NOW, NOW + 365 * 86_400),
        Id16::new([5; 16]).expect("stage id"),
        [6; 16],
        ORIGIN,
        NOW + 600,
        NOW,
    )
    .is_err());
    assert_eq!(second.assertions(), before);
}

/// A vault whose `CA-PQ` has rotated once: it holds the outgoing key, sealed
/// and in the clear, until « Terminer ». Returns the outgoing anchor too.
fn rotated_vault(first: &FakeKey, second: &FakeKey) -> (AuthorityVault, MlDsa87PublicKey) {
    let mut vault = bootstrapped(first, second);
    let registry = bindings(&vault, &open(first, &vault));
    let previous_anchor = ca_pq_public_key(&vault);
    let window = TransitionWindow::new(NOW, NOW + 3_600, NOW + 7_200).expect("window");
    let (first_opening, second_opening) = (open(first, &vault), open(second, &vault));
    signing::rotate_ca_pq(
        &mut vault,
        &[&first_opening, &second_opening],
        &identity(),
        Some(&registry),
        window,
        NOW,
    )
    .expect("the anchor rotates");
    (vault, previous_anchor)
}

/// The rotated vault's outgoing key is retired at this second.
const OVERLAP_END: u64 = NOW + 7_200;

#[test]
fn outgoing_signature_verifies_under_the_outgoing_anchor() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let (vault, previous) = rotated_vault(&first, &second);
    let anchor = signing::revocation_anchor(
        &vault,
        &previous.authority_fingerprint(),
        1,
        2,
        Some(OVERLAP_END),
        NOW,
    )
    .expect("Astra still checks the outgoing anchor");
    assert_eq!(anchor, RevocationAnchor::Outgoing);

    let opening = open(&first, &vault);
    let decision = signing::RevocationDecision {
        scope: RevocationScope::Client,
        identity_key: WireGuardKey::from_bytes([7; 32]),
        server_name: None,
        revocation_epoch: 1,
        revoked_tls: Some((Fingerprint::of(b"tls leaf"), NOW + 86_400)),
        revoked_pq: None,
        effective_at: NOW,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
    };
    let revocation = signing::sign_revocation(
        &vault,
        &opening,
        &identity(),
        &ca_pq_public_key(&vault),
        &decision,
        0,
        anchor,
    )
    .expect("signs under the outgoing key");

    assert_eq!(
        revocation.ca_epoch, 1,
        "the outgoing epoch, not the current one"
    );
    revocation
        .verify(&previous, &domain(), 1, 0)
        .expect("verifies under the outgoing anchor and epoch");
    assert!(revocation
        .verify(&ca_pq_public_key(&vault), &domain(), 1, 0)
        .is_err());
}

#[test]
fn outgoing_signature_refused_inside_the_margin() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let (vault, previous) = rotated_vault(&first, &second);
    let fingerprint = previous.authority_fingerprint();
    let anchor_at =
        |now: u64| signing::revocation_anchor(&vault, &fingerprint, 1, 2, Some(OVERLAP_END), now);

    let last_outside = OVERLAP_END - OUTGOING_REVOCATION_MARGIN_SECS - 1;
    assert_eq!(anchor_at(last_outside), Ok(RevocationAnchor::Outgoing));
    let margin_start = OVERLAP_END - OUTGOING_REVOCATION_MARGIN_SECS;
    assert_eq!(
        anchor_at(margin_start),
        Err(RevocationAnchorRefusal::NotBefore(OVERLAP_END))
    );
    assert_eq!(
        anchor_at(OVERLAP_END),
        Err(RevocationAnchorRefusal::NotBefore(OVERLAP_END))
    );
}

#[test]
fn current_anchor_outside_a_rotation() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let anchor = signing::revocation_anchor(
        &vault,
        &ca_pq_public_key(&vault).authority_fingerprint(),
        1,
        1,
        None,
        NOW,
    );
    assert_eq!(anchor, Ok(RevocationAnchor::Current));
}

/// A vault from before this lot keeps no outgoing key. Astra still on the
/// previous anchor is refused until the gateway says when the overlap ends, and
/// refused for good when it does not say.
#[test]
fn no_retained_key_means_after_not_after() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let (_, previous) = generate_ml_dsa_87_keypair().expect("previous anchor");
    let previous_fingerprint = previous.authority_fingerprint();

    assert_eq!(
        signing::revocation_anchor(&vault, &previous_fingerprint, 1, 2, Some(OVERLAP_END), NOW),
        Err(RevocationAnchorRefusal::NotBefore(OVERLAP_END))
    );
    assert_eq!(
        signing::revocation_anchor(&vault, &previous_fingerprint, 1, 2, None, NOW),
        Err(RevocationAnchorRefusal::UnknownAnchor)
    );
}

#[test]
fn unknown_anchor_is_refused() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let (vault, previous) = rotated_vault(&first, &second);
    let overlap = Some(OVERLAP_END);

    let stranger = Fingerprint::of(b"an anchor this vault never held");
    assert_eq!(
        signing::revocation_anchor(&vault, &stranger, 1, 2, overlap, NOW),
        Err(RevocationAnchorRefusal::UnknownAnchor)
    );
    // The outgoing fingerprint with the wrong epoch.
    assert_eq!(
        signing::revocation_anchor(
            &vault,
            &previous.authority_fingerprint(),
            0,
            2,
            overlap,
            NOW
        ),
        Err(RevocationAnchorRefusal::UnknownAnchor)
    );
    // The current fingerprint at an epoch that is not the current one.
    assert_eq!(
        signing::revocation_anchor(
            &vault,
            &ca_pq_public_key(&vault).authority_fingerprint(),
            1,
            2,
            overlap,
            NOW
        ),
        Err(RevocationAnchorRefusal::UnknownAnchor)
    );
}

/// Each other signing path is handed the vault with a different outgoing key
/// kept, and each signature verifies under the current anchor, not the
/// outgoing one. The `CA-TLS` transition is refused while the outgoing key is
/// kept, so it is asserted refused rather than signed.
#[test]
fn no_other_signing_path_reads_the_outgoing_key() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let (vault, previous) = rotated_vault(&first, &second);
    let rotated = DomainIdentity {
        ca_epoch: 2,
        ..identity()
    };
    let current = ca_pq_public_key(&vault);
    assert_ne!(current, previous, "the outgoing key is a different key");
    let opening = open(&first, &vault);

    let registry = signing::sign_credential_bindings(&vault, &opening, &rotated, None, &[], NOW)
        .expect("bindings");
    for binding in &registry.bindings {
        binding
            .verify(
                &current,
                &rotated.trust_domain_id,
                &rotated.gateway_wg_public_key,
                2,
                0,
            )
            .expect("bindings verify under the current anchor");
        assert!(binding
            .verify(
                &previous,
                &rotated.trust_domain_id,
                &rotated.gateway_wg_public_key,
                1,
                0
            )
            .is_err());
    }

    let ca_tls = signing::issue_ca_tls(&vault, &opening, &rotated, NOW, NOW + 365 * 86_400)
        .expect("CA-TLS issues");
    let (_, issuer_public) = generate_ml_dsa_87_keypair().expect("issuer keypair");
    let issuer_tls_key = rcgen::KeyPair::generate().expect("issuer TLS key");
    let mut csr_params = rcgen::CertificateParams::new(vec![SERVER_NAME.into()]).expect("params");
    csr_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Astra delegated issuer");
    let csr = csr_params
        .serialize_request(&issuer_tls_key)
        .expect("PKCS#10");
    let request = IssuerDelegationRequest {
        trust_domain_id: rotated.trust_domain_id.to_hex(),
        issuer_epoch: 1,
        pq_issuer_public_key: issuer_public.to_base64(),
        tls_intermediate_csr: base64::engine::general_purpose::STANDARD.encode(csr.der()),
    };
    let bounds = DelegationBounds {
        maximum_leaf_lifetime_secs: 90 * 86_400,
        not_before: NOW,
        not_after: NOW + 30 * 86_400,
    };
    let delegation =
        signing::authorize_issuer(&vault, &opening, &rotated, &ca_tls, &request, &bounds, NOW)
            .expect("the delegation signs");
    delegation
        .verify(
            &current,
            &rotated.trust_domain_id,
            rotated.ca_epoch,
            rotated.ca_tls_epoch,
            &rotated.gateway_wg_public_key,
            &rotated.server_name,
            NOW,
        )
        .expect("the delegation verifies under the current anchor");

    let window = TransitionWindow::new(NOW, NOW + 3_600, NOW + 7_200).expect("window");
    let refused = signing::rotate_ca_tls(
        &mut vault.clone(),
        &opening,
        &rotated,
        &ca_tls,
        window,
        (NOW, NOW + 30 * 86_400),
    );
    assert!(matches!(
        refused,
        Err(GestureError::Anchors(ref message)) if message.as_str() == PENDING_ROTATION
    ));
}

/// An overlap that ends inside its first hour leaves no margin at all: at no
/// second, the zero one included, is the outgoing key usable.
#[test]
fn an_overlap_ending_inside_the_first_hour_is_always_refused() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let mut vault = bootstrapped(&first, &second);
    let registry = bindings(&vault, &open(&first, &vault));
    let previous = ca_pq_public_key(&vault);
    let window = TransitionWindow::new(0, 1, 2).expect("window");
    let (first_opening, second_opening) = (open(&first, &vault), open(&second, &vault));
    signing::rotate_ca_pq(
        &mut vault,
        &[&first_opening, &second_opening],
        &identity(),
        Some(&registry),
        window,
        NOW,
    )
    .expect("the anchor rotates");

    for now in [0, 1, 2, NOW] {
        assert_eq!(
            signing::revocation_anchor(
                &vault,
                &previous.authority_fingerprint(),
                1,
                2,
                Some(2),
                now
            ),
            Err(RevocationAnchorRefusal::NotBefore(2)),
            "at now = {now}"
        );
    }
}

/// `Outgoing` names a key the vault does not keep: the call is refused, and
/// nothing is returned that could be taken for a signed revocation.
#[test]
fn an_outgoing_revocation_without_a_kept_key_signs_nothing() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let decision = signing::RevocationDecision {
        scope: RevocationScope::Client,
        identity_key: WireGuardKey::from_bytes([7; 32]),
        server_name: None,
        revocation_epoch: 1,
        revoked_tls: Some((Fingerprint::of(b"tls leaf"), NOW + 86_400)),
        revoked_pq: None,
        effective_at: NOW,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
    };
    let result = signing::sign_revocation(
        &vault,
        &opening,
        &identity(),
        &ca_pq_public_key(&vault),
        &decision,
        0,
        RevocationAnchor::Outgoing,
    );
    assert!(matches!(
        result,
        Err(GestureError::Anchors(ref message)) if message.contains("aucune CA-PQ sortante")
    ));
}

fn signed_gateway_transition(
    vault: &AuthorityVault,
    opening: &Opened,
) -> aether::certificates::gateway::GatewayIdentityTransition {
    let identity = identity();
    let (_, next_pq_public_key) = generate_ml_dsa_87_keypair().expect("next gateway PQ key");
    let window = TransitionWindow::new(NOW, NOW + 3_600, NOW + 86_400).expect("window");
    let active_tls_fingerprint = Fingerprint::of(b"active gateway TLS");
    let active_pq_fingerprint = Fingerprint::of(b"active gateway PQ");

    signing::sign_gateway_transition(
        vault,
        opening,
        &identity,
        &ca_pq_public_key(vault),
        &signing::GatewayTransitionDecision {
            gateway_identity_epoch: 2,
            gateway_wg_public_key: identity.gateway_wg_public_key,
            server_name: identity.server_name.clone(),
            active_tls_fingerprint,
            active_pq_fingerprint,
            next_pq_public_key,
            next_tls_certificate: None,
            window,
            leaf_validity: (NOW, NOW + 2 * 86_400),
            reason: aether::certificates::authority::RotationReason::Scheduled,
            serial: [0x42; 16],
        },
    )
    .expect("gateway transition signed")
}

/// The gateway leaf and transition form one decision, with the next PQ
/// identity issued under the domain CA and bound to the stable gateway pair.
#[test]
fn a_gateway_transition_issues_and_verifies_the_next_pq_leaf() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let identity = identity();
    let transition = signed_gateway_transition(&vault, &opening);
    let leaf = transition
        .next_gateway_certificate
        .as_ref()
        .expect("candidate PQ leaf");

    leaf.verify(
        ca_pq_public_key(&vault).as_bytes(),
        aether::key_negotiation::PqCertificateRole::Gateway,
        Some(&identity.server_name),
        &identity.gateway_wg_public_key.to_base64(),
        NOW,
    )
    .expect("candidate leaf verifies under CA-PQ");
    assert_eq!(transition.gateway_identity_epoch, 2);
    assert_eq!(
        transition.gateway_wg_public_key,
        identity.gateway_wg_public_key
    );
    assert_eq!(transition.server_name, identity.server_name);
    assert!(transition.next_gateway_tls_certificate.is_none());
    transition
        .verify(
            &ca_pq_public_key(&vault),
            &identity.trust_domain_id,
            identity.ca_epoch,
            1,
            &identity.gateway_wg_public_key,
            &identity.server_name,
            &Fingerprint::of(b"active gateway TLS"),
            &Fingerprint::of(b"active gateway PQ"),
        )
        .expect("transition is installable from the current decision epoch");
}

/// A leaf that expires inside the transition's overlap is rejected before
/// the ceremony can return an installable transition.
#[test]
fn gateway_transition_refuses_a_candidate_leaf_shorter_than_its_window() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let identity = identity();
    let window = TransitionWindow::new(NOW, NOW + 3_600, NOW + 86_400).expect("window");
    // Ending with the window is as short as ending inside it: the installer
    // refuses both.
    for leaf_end in [window.not_after - 1, window.not_after] {
        let (_, next_pq_public_key) = generate_ml_dsa_87_keypair().expect("next key");
        let refusal = signing::sign_gateway_transition(
            &vault,
            &opening,
            &identity,
            &ca_pq_public_key(&vault),
            &signing::GatewayTransitionDecision {
                gateway_identity_epoch: 2,
                gateway_wg_public_key: identity.gateway_wg_public_key,
                server_name: identity.server_name.clone(),
                active_tls_fingerprint: Fingerprint::of(b"active gateway TLS"),
                active_pq_fingerprint: Fingerprint::of(b"active gateway PQ"),
                next_pq_public_key,
                next_tls_certificate: None,
                window,
                leaf_validity: (NOW, leaf_end),
                reason: aether::certificates::authority::RotationReason::Scheduled,
                serial: [0x43; 16],
            },
        )
        .expect_err("short-lived candidate cannot cover the overlap");
        assert!(refusal.to_string().contains("validité de la feuille"));
    }
}

/// The signed tombstone preserves the consumed epoch, before activation as after:
/// it is the gateway and Astra that know whether the transition was published.
#[test]
fn gateway_abort_is_signed_before_and_after_the_activation() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let transition = signed_gateway_transition(&vault, &opening);
    let campaign_fingerprint = Fingerprint::of(b"approved cancellation campaign");
    let aborted_at = transition.window.activation_at - 1;
    let abort = signing::sign_gateway_abort(
        &vault,
        &opening,
        &identity(),
        &ca_pq_public_key(&vault),
        &signing::GatewayAbortDecision {
            transition: &transition,
            reason: aether::certificates::gateway::AbortReason::OperatorCancelled,
            campaign_fingerprint,
            aborted_at,
        },
    )
    .expect("pre-activation abort signs");
    abort
        .verify(&ca_pq_public_key(&vault), &transition, aborted_at)
        .expect("abort binds the exact unpublished transition");
    assert_eq!(abort.tombstone().gateway_identity_epoch, 2);
    assert_eq!(
        abort.tombstone().gateway_transition_fingerprint,
        transition.fingerprint().expect("transition fingerprint")
    );

    let late = signing::sign_gateway_abort(
        &vault,
        &opening,
        &identity(),
        &ca_pq_public_key(&vault),
        &signing::GatewayAbortDecision {
            transition: &transition,
            reason: aether::certificates::gateway::AbortReason::OperatorCancelled,
            campaign_fingerprint,
            aborted_at: transition.window.activation_at,
        },
    )
    .expect("a late abort signs");
    late.verify_unpublished(&ca_pq_public_key(&vault), &transition, false)
        .expect("the gateway takes it");
    assert!(late
        .verify_unpublished(&ca_pq_public_key(&vault), &transition, true)
        .is_err());
}

/// A service rollback selects only the outgoing leaf and cannot outlive the
/// overlap, including at the exact `not_after` ceiling.
#[test]
fn gateway_service_rollback_is_bounded_by_the_transition_overlap() {
    let first = FakeKey::new(1);
    let second = FakeKey::new(2);
    let vault = bootstrapped(&first, &second);
    let opening = open(&first, &vault);
    let identity = identity();
    let transition = signed_gateway_transition(&vault, &opening);
    let campaign_fingerprint = Fingerprint::of(b"approved rollback campaign");
    let authorization = signing::sign_service_rollback(
        &vault,
        &opening,
        &identity,
        &ca_pq_public_key(&vault),
        &signing::ServiceRollbackDecision {
            transition: &transition,
            campaign_fingerprint,
            expires_at: transition.window.not_after,
        },
        transition.window.activation_at,
    )
    .expect("rollback may reach but not exceed not_after");
    assert_eq!(
        authorization.selected_certificate_fingerprint,
        transition.active_gateway_tls_certificate_fingerprint
    );
    authorization
        .verify(
            &ca_pq_public_key(&vault),
            &identity.trust_domain_id,
            identity.ca_epoch,
            &identity.gateway_wg_public_key,
            &identity.server_name,
            &transition.fingerprint().expect("transition fingerprint"),
            &transition.active_gateway_tls_certificate_fingerprint,
            transition.window.not_after,
            transition.window.activation_at,
        )
        .expect("rollback verifies under the outgoing CA-PQ pin");

    assert!(signing::sign_service_rollback(
        &vault,
        &opening,
        &identity,
        &ca_pq_public_key(&vault),
        &signing::ServiceRollbackDecision {
            transition: &transition,
            campaign_fingerprint,
            expires_at: transition.window.not_after + 1,
        },
        transition.window.activation_at,
    )
    .is_err());
    assert!(signing::sign_service_rollback(
        &vault,
        &opening,
        &identity,
        &ca_pq_public_key(&vault),
        &signing::ServiceRollbackDecision {
            transition: &transition,
            campaign_fingerprint,
            expires_at: transition.window.activation_at,
        },
        transition.window.activation_at,
    )
    .is_err());
}
