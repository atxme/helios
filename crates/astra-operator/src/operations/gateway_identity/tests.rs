//! The gateway renewal sequence, against simulated keys and a simulated tunnel.
//!
//! The vault, the document, the campaign requests, the gateway's leaf and every
//! signature are the production code. Only the CTAP2 boundary and the tunnel are
//! simulated.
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
    reason = "test support: compiled only for tests or the `test-fixtures` feature, which no shipped build enables"
)]
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        unused_imports,
        reason = "test support: without cfg(test) nothing here is called, so its helpers and imports are unused"
    )
)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use aether::certificates::authority::RotationReason;
use aether::certificates::encoding::{
    generate_ml_dsa_87_keypair, DerCertificate, Fingerprint, Id16, MlDsa87PublicKey,
    MlDsa87Signature, WireGuardKey,
};
use aether::certificates::gateway::{
    pq_certificate_fingerprint, GatewayBootstrapRequest, GatewayCertificateRequest,
    GatewayIdentityTransition,
};
use aether::certificates::status::{
    AstraRotationCampaign, AstraSignerResult, CampaignScope, CampaignTarget, CertificateKind,
};
use aether::certificates::transport::{
    OperatorAuthorityStatus, OperatorGatewayPublished, OperatorOpenRequest, OperatorOpened,
    SigningOperationState,
};
use aether::certificates::CERTIFICATE_FORMAT_VERSION;
use aether::key_negotiation::PqCertificate;
use zeroize::Zeroizing;

use super::*;
use crate::operations::fixtures::{
    domain, gateway_key, nothing_in_flight, operation, trust_domain, Domain, EXPIRES, NOW,
    SERVER_NAME,
};
use crate::operations::gateway_revocation::tests::{sign_revocation, Remote as RevocationRemote};
use crate::origin::CampaignRequest;
use crate::tunnel::admin_refusal;
use crate::{gestures, store};

const DAY: u64 = 86_400;
pub const ACTIVE_TLS: &[u8] = b"la TLS de la gateway en service";

/// The gateway's key, and the leaf Astra signed for it, as the domain holds them.
pub struct InService {
    pub key: Zeroizing<Vec<u8>>,
    pub leaf: PqCertificate,
}

fn gateway_in_service(domain: &Domain) -> InService {
    let (key, public) = generate_ml_dsa_87_keypair().expect("gateway key");
    let proof = GatewayBootstrapRequest {
        format_version: CERTIFICATE_FORMAT_VERSION,
        gateway_wg_public_key: gateway_key(),
        server_name: SERVER_NAME.into(),
        ml_dsa_87_public_key: public,
        key_possession_proof: MlDsa87Signature::placeholder(),
    }
    .sign(&key)
    .expect("proof");
    let vault = store::load(&domain.path).expect("vault");
    let opening = gestures::open_with_authorized_key(&domain.keys[0], &vault, "").expect("opened");
    let anchor = MlDsa87PublicKey::parse(domain.relay().ca_pq_public_key.trim()).expect("anchor");
    let leaf = signing::issue_gateway_bootstrap_certificate(
        &vault,
        &opening,
        &anchor,
        &signing::GatewayBootstrapDecision {
            request: &proof,
            leaf_validity: (NOW, NOW + 30 * DAY),
            serial: [0x51; 16],
        },
    )
    .expect("leaf");
    domain.keys.iter().for_each(|key| key.touches.set(0));
    InService { key, leaf }
}

/// The request the gateway prepares: its next key, proved by that key, and continuity
/// from the leaf in service unless the gateway recovers a lost key.
fn prepared_request(
    new_key: &[u8],
    new_public: MlDsa87PublicKey,
    continuity: Option<&[u8]>,
) -> GatewayCertificateRequest {
    GatewayCertificateRequest {
        format_version: CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: trust_domain(),
        gateway_identity_epoch: 2,
        gateway_wg_public_key: gateway_key(),
        server_name: SERVER_NAME.into(),
        new_ml_dsa_87_public_key: new_public,
        request_id: Id16::new([0x52; 16]).expect("request id"),
        created_at: NOW,
        expires_at: NOW + 3_600,
        new_key_proof: MlDsa87Signature::placeholder(),
        current_key_authorization: None,
    }
    .sign(new_key, continuity)
    .expect("request signed")
}

/// A self-signed TLS leaf of the gateway: not a CA, serving TLS for its name.
pub fn gateway_tls_leaf() -> DerCertificate {
    let mut params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_string()]).expect("params");
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().expect("TLS key");
    let certificate = params.self_signed(&key).expect("TLS certificate");
    DerCertificate::new(certificate.der().to_vec()).expect("DER")
}

/// One renewal's inputs: the domain, the gateway in service, and what it prepares.
pub struct Scenario {
    pub domain: Domain,
    pub in_service: InService,
    pub key_recovery: bool,
    pub request: GatewayCertificateRequest,
    pub candidate: DerCertificate,
}

impl Scenario {
    pub fn new(key_recovery: bool) -> Self {
        let domain = domain();
        let in_service = gateway_in_service(&domain);
        let (new_key, new_public) = generate_ml_dsa_87_keypair().expect("next key");
        let continuity = (!key_recovery).then(|| in_service.key.as_slice());
        let request = prepared_request(&new_key, new_public, continuity);
        let candidate = gateway_tls_leaf();
        Self {
            domain,
            in_service,
            key_recovery,
            request,
            candidate,
        }
    }

    pub fn leaf(&self) -> Fingerprint {
        pq_certificate_fingerprint(&self.in_service.leaf).expect("fingerprint")
    }

    /// The campaign Astra freezes for the gateway's leaf `leaf`, one decision forward.
    pub fn campaign(&self, leaf: Fingerprint) -> AstraRotationCampaign {
        self.domain.campaign(
            CampaignScope::GatewayIdentity,
            vec![CampaignTarget {
                certificate_kind: CertificateKind::GatewayPq,
                identity_key: gateway_key(),
                epoch: 1,
                generation: 1,
                active_tls_certificate_fingerprint: Fingerprint::of(ACTIVE_TLS),
                active_pq_certificate_fingerprint: leaf,
            }],
            EXPIRES,
        )
    }
}

pub fn gateway_read() -> GatewayIdentityRead {
    GatewayIdentityRead {
        now_unix: None,
        ca_pq_fingerprint: Fingerprint::of(b"ca-pq"),
        next_ca_fingerprint: None,
        client_tls_ca_fingerprint: None,
        next_client_tls_ca_fingerprint: None,
        ca_retire_active_at: None,
        gateway_identity_epoch: 1,
        gateway_tls_fingerprint: String::new(),
        gateway_pq_fingerprint: String::new(),
        gateway_tls_not_after: None,
        gateway_pq_not_after: None,
        gateway_transition_pending: false,
        gateway_transition_published: false,
        gateway_activation_at: None,
        gateway_retire_active_at: None,
        gateway_rollback_expires_at: None,
        gateway_restart_due: None,
        gateway_revoked: false,
        gateway_awaited_replacement: None,
    }
}

/// The tunnel, as a test scripts it. Each call is recorded by name.
pub struct Remote<'a> {
    pub domain: &'a Domain,
    pub campaign: AstraRotationCampaign,
    pub served: PqCertificate,
    pub request: GatewayCertificateRequest,
    pub candidate: Option<DerCertificate>,
    pub prepared: GatewayRenewalRead,
    pub gateway: GatewayIdentityRead,
    pub overlap: Option<u64>,
    pub open_refusal: Cell<Option<u16>>,
    /// Answers to the deposits, in order; once empty, Astra accepts. A number is a
    /// refusal or a lost answer with that status.
    pub submit_replies: RefCell<VecDeque<Result<SigningOperationState, u16>>>,
    /// Answers to the installations, in order; a number is a refusal with that status.
    pub install_replies: RefCell<VecDeque<u16>>,
    /// Answers to the publications, in order; once empty, the gateway relays.
    pub publish_replies: RefCell<VecDeque<Result<bool, u16>>>,
    pub calls: RefCell<Vec<&'static str>>,
    /// What each publication named: the epoch and the transition's fingerprint.
    pub published: RefCell<Vec<(u64, Fingerprint)>>,
    pub submitted: RefCell<Vec<AstraSignerResult>>,
    pub installed: RefCell<Vec<GatewayIdentityTransition>>,
    /// The transition the gateway holds staged, if any.
    pub staged: Option<GatewayIdentityTransition>,
    /// Answers to the cancellations, in order; once empty, the gateway takes them.
    pub abort_replies: RefCell<VecDeque<u16>>,
    pub aborted: RefCell<Vec<GatewayTransitionAbort>>,
    /// Answers to the rollbacks, in order; a number is a refusal with that status.
    pub rollback_replies: RefCell<VecDeque<u16>>,
    pub rolled: RefCell<Vec<CertificateServiceRollbackAuthorization>>,
    /// The gateway's view cannot be read: the network is down.
    pub gateway_unreachable: Cell<bool>,
    /// Astra cannot be asked for the campaign: nothing can be submitted.
    pub fetch_fails: Cell<bool>,
    /// Astra takes the next deposit and its answer never arrives.
    pub lose_answer: Cell<bool>,
    /// Astra holds a deposit: as the real tunnel, the campaign is not read again.
    pub received: Cell<bool>,
    /// The result it holds: the only bytes it takes again.
    pub held: RefCell<Option<AstraSignerResult>>,
}

impl<'a> Remote<'a> {
    pub fn new(scenario: &'a Scenario) -> Self {
        Self {
            domain: &scenario.domain,
            campaign: scenario.campaign(scenario.leaf()),
            served: scenario.in_service.leaf.clone(),
            request: scenario.request.clone(),
            candidate: None,
            prepared: GatewayRenewalRead {
                gateway_identity_epoch: 2,
                request_fingerprint: scenario.request.fingerprint().to_hex(),
                expires_at: NOW + 3_600,
                candidate_tls_fingerprint: None,
                reused: false,
                key_recovery: scenario.key_recovery,
            },
            gateway: gateway_read(),
            overlap: None,
            open_refusal: Cell::new(None),
            submit_replies: RefCell::default(),
            install_replies: RefCell::default(),
            publish_replies: RefCell::default(),
            calls: RefCell::default(),
            published: RefCell::default(),
            submitted: RefCell::default(),
            installed: RefCell::default(),
            staged: None,
            abort_replies: RefCell::default(),
            aborted: RefCell::default(),
            rollback_replies: RefCell::default(),
            rolled: RefCell::default(),
            gateway_unreachable: Cell::new(false),
            fetch_fails: Cell::new(false),
            lose_answer: Cell::new(false),
            received: Cell::new(false),
            held: RefCell::default(),
        }
    }

    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.borrow().clone()
    }

    pub fn called(&self, name: &'static str) -> bool {
        self.calls.borrow().contains(&name)
    }

    pub fn count(&self, name: &'static str) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|call| **call == name)
            .count()
    }

    pub fn note(&self, name: &'static str) {
        self.calls.borrow_mut().push(name);
    }
}

impl GatewayIdentityRemote for Remote<'_> {
    fn open_campaign(&self, _request: &OperatorOpenRequest) -> Result<OperatorOpened> {
        self.note("open_campaign");
        if let Some(status) = self.open_refusal.get() {
            return Err(admin_refusal(status, None));
        }
        // A new campaign is a new operation: nothing has been deposited on it.
        self.received.set(false);
        Ok(OperatorOpened {
            operation_id: operation(),
            campaign_id: self.campaign.campaign_id,
            campaign_fingerprint: self.campaign.fingerprint(),
            scope: CampaignScope::GatewayIdentity,
            target_count: 1,
            required_credentials: 1,
            expires_at: EXPIRES,
            revocation_expiries: None,
            delegation_request: None,
            gateway_certificate: Some(self.served.clone()),
        })
    }

    fn fetch_campaign(&self, operation_id: &Id16) -> Result<CampaignRequest> {
        self.note("fetch_campaign");
        assert_eq!(*operation_id, operation());
        if self.fetch_fails.get() {
            return Err(admin_refusal(500, None));
        }
        if self.received.get() {
            return Err(crate::origin::AlreadyApproved.into());
        }
        Ok(self.domain.request(self.campaign.clone()))
    }

    fn replay_token(
        &self,
        operation_id: &Id16,
        campaign_fingerprint: &Fingerprint,
    ) -> Result<String> {
        self.note("replay_token");
        assert_eq!(*operation_id, operation());
        assert_eq!(*campaign_fingerprint, self.campaign.fingerprint());
        Ok("jeton-de-depot".into())
    }

    fn submit_campaign(
        &self,
        operation_id: &Id16,
        result_token: &str,
        result: &AstraSignerResult,
    ) -> Result<SigningOperationState> {
        self.note("submit_campaign");
        assert_eq!(*operation_id, operation());
        assert_eq!(result_token, "jeton-de-depot");
        self.submitted.borrow_mut().push(result.clone());
        if self.received.get() && self.held.borrow().as_ref() != Some(result) {
            return Err(admin_refusal(409, Some("conflit".into())));
        }
        if self.lose_answer.replace(false) {
            self.received.set(true);
            *self.held.borrow_mut() = Some(result.clone());
            return Err(admin_refusal(500, None));
        }
        match self.submit_replies.borrow_mut().pop_front() {
            None => {
                self.received.set(true);
                *self.held.borrow_mut() = Some(result.clone());
                Ok(SigningOperationState::Approved)
            }
            Some(Ok(state)) => Ok(state),
            Some(Err(status)) => Err(admin_refusal(status, Some("motif de la gateway".into()))),
        }
    }

    fn prepare_renewal(&self, ask: &RenewalAsk) -> Result<GatewayRenewalRead> {
        self.note("prepare_renewal");
        assert!(
            !ask.new_key,
            "the renewal keeps the sealed key of the gateway"
        );
        Ok(self.prepared.clone())
    }

    fn renewal_request(&self) -> Result<GatewayCertificateRequest> {
        self.note("renewal_request");
        Ok(self.request.clone())
    }

    fn candidate_tls(&self) -> Result<Option<DerCertificate>> {
        self.note("candidate_tls");
        Ok(self.candidate.clone())
    }

    fn install(&self, transition: &GatewayIdentityTransition) -> Result<GatewayDecisionRead> {
        self.note("install");
        self.installed.borrow_mut().push(transition.clone());
        match self.install_replies.borrow_mut().pop_front() {
            Some(status) => Err(admin_refusal(status, Some("motif de la gateway".into()))),
            None => Ok(GatewayDecisionRead {
                gateway_identity_epoch: transition.gateway_identity_epoch,
                fingerprint: String::new(),
                already_present: false,
                activation_at: Some(transition.window.activation_at),
                not_after: Some(transition.window.not_after),
            }),
        }
    }

    fn publish(
        &self,
        epoch: u64,
        transition_fingerprint: Fingerprint,
    ) -> Result<OperatorGatewayPublished> {
        self.note("publish");
        self.published
            .borrow_mut()
            .push((epoch, transition_fingerprint));
        match self.publish_replies.borrow_mut().pop_front() {
            None => Ok(OperatorGatewayPublished {
                epoch,
                relayed: true,
            }),
            Some(Ok(relayed)) => Ok(OperatorGatewayPublished { epoch, relayed }),
            Some(Err(status)) => Err(admin_refusal(status, None)),
        }
    }

    fn abort(&self, abort: &GatewayTransitionAbort) -> Result<GatewayDecisionRead> {
        self.note("abort");
        self.aborted.borrow_mut().push(abort.clone());
        match self.abort_replies.borrow_mut().pop_front() {
            Some(status) => Err(admin_refusal(status, Some("motif de la gateway".into()))),
            None => Ok(GatewayDecisionRead {
                gateway_identity_epoch: abort.gateway_identity_epoch,
                fingerprint: String::new(),
                already_present: false,
                activation_at: None,
                not_after: None,
            }),
        }
    }

    fn rollback(
        &self,
        authorization: &CertificateServiceRollbackAuthorization,
    ) -> Result<GatewayRollbackRead> {
        self.note("rollback");
        self.rolled.borrow_mut().push(authorization.clone());
        if let Some(status) = self.rollback_replies.borrow_mut().pop_front() {
            return Err(admin_refusal(status, None));
        }
        Ok(GatewayRollbackRead {
            expires_at: authorization.expires_at,
        })
    }

    fn staged_transition(&self) -> Result<Option<GatewayIdentityTransition>> {
        self.note("staged_transition");
        Ok(self.staged.clone())
    }

    fn gateway(&self) -> Result<GatewayIdentityRead> {
        self.note("gateway");
        if self.gateway_unreachable.get() {
            return Err(network_failure());
        }
        Ok(self.gateway.clone())
    }

    fn authority_status(&self) -> Result<OperatorAuthorityStatus> {
        self.note("authority_status");
        Ok(nothing_in_flight(&self.domain.path))
    }

    fn overlap_not_after(&self) -> Result<Option<u64>> {
        self.note("overlap_not_after");
        Ok(self.overlap)
    }
}

fn options() -> RenewalOptions {
    RenewalOptions {
        rotate_tls: false,
        key_recovery: false,
        prepare_days: 7,
        overlap_days: 7,
        validity_days: 30,
    }
}

/// Opens the renewal, approves it with the first key, and records the decision.
fn signed_decision(
    remote: &dyn GatewayIdentityRemote,
    domain: &Domain,
    options: RenewalOptions,
) -> SignedGatewayDecision {
    let mut opened = open_renewal(remote, &domain.path, options, NOW).expect("opened");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    opened.sign_and_record(&domain.path, NOW).expect("signed")
}

fn record_on_disk(domain: &Domain) -> bool {
    domain
        .path
        .parent()
        .expect("parent")
        .join(PENDING_FILE)
        .exists()
}

#[test]
fn renewal_runs_to_published() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let decision = signed_decision(&remote, domain, options());
    assert_eq!(
        pending(&domain.path, NOW).expect("read"),
        Some(decision.clone())
    );

    let carried = carry(&remote, &domain.path, decision, NOW).expect("carried");

    assert_eq!(
        carried,
        GatewayCarried::Published {
            activation_at: NOW + 7 * DAY,
            not_after: NOW + 14 * DAY,
        }
    );
    assert!(!record_on_disk(domain), "published clears the record");
    assert_eq!(
        domain.touches(),
        2,
        "the approval, then the opening of the same key"
    );
    assert_eq!(
        remote.calls(),
        [
            "gateway",
            "overlap_not_after",
            "prepare_renewal",
            "open_campaign",
            "fetch_campaign",
            "renewal_request",
            "candidate_tls",
            "fetch_campaign",
            "submit_campaign",
            "install",
            "publish",
        ]
    );
}

#[test]
fn renewal_refuses_a_leaf_the_campaign_did_not_freeze() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.campaign = scenario.campaign(Fingerprint::of(b"une autre feuille"));

    let refusal = open_renewal(&remote, &scenario.domain.path, options(), NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::LeafMismatch);
    assert_eq!(scenario.domain.touches(), 0, "no key is touched");
}

#[test]
fn renewal_refuses_during_a_ca_pq_overlap() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.overlap = Some(NOW + DAY);

    let refusal = open_renewal(&remote, &scenario.domain.path, options(), NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::CaPqOverlap);
    assert!(!remote.called("open_campaign"), "no campaign is opened");
    assert_eq!(scenario.domain.touches(), 0);
}

#[test]
fn renewal_refuses_while_a_transition_is_staged() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.gateway.gateway_transition_pending = true;

    let refusal = open_renewal(&remote, &scenario.domain.path, options(), NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::TransitionInFlight);
    assert!(!remote.called("open_campaign"), "no campaign is opened");
}

/// A request the gateway kept is the one that stays: asked again with other options, it is
/// refused before any campaign opens, with the cause and the request's expiry.
#[test]
fn a_reused_request_with_other_options_is_refused_before_any_campaign() {
    let scenario = Scenario::new(false);
    let cases = [
        // (kept TLS candidate, kept key recovery, asked rotate_tls, asked key_recovery, cause)
        (false, false, true, false, "la feuille TLS candidate"),
        (false, false, false, true, "la perte de clé"),
        (
            false,
            false,
            true,
            true,
            "la feuille TLS candidate et la perte de clé",
        ),
        (true, false, false, false, "la feuille TLS candidate"),
    ];
    for (kept_tls, kept_recovery, rotate_tls, key_recovery, cause) in cases {
        let mut remote = Remote::new(&scenario);
        remote.prepared.reused = true;
        remote.prepared.candidate_tls_fingerprint =
            kept_tls.then(|| Fingerprint::of(b"kept TLS").to_hex());
        remote.prepared.key_recovery = kept_recovery;
        let asked = RenewalOptions {
            rotate_tls,
            key_recovery,
            ..options()
        };

        let refusal = open_renewal(&remote, &scenario.domain.path, asked, NOW)
            .err()
            .expect("refused");

        assert_eq!(
            refusal,
            GatewayRefusal::PreparedRequestDiffers {
                cause,
                expires_at: remote.prepared.expires_at,
            }
        );
        let sentence = refusal.to_string();
        assert!(sentence.contains(cause), "{sentence}");
        assert!(
            sentence.contains(&utc_label(remote.prepared.expires_at)),
            "{sentence}"
        );
        assert!(sentence.ends_with("Rien n'a été signé."), "{sentence}");
        assert!(!remote.called("open_campaign"), "no campaign is opened");
        assert_eq!(scenario.domain.touches(), 0, "no key is touched");
    }
}

/// The same request, asked with the options it was prepared with, goes on.
#[test]
fn a_reused_request_with_the_same_options_is_not_refused() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.prepared.reused = true;

    assert!(open_renewal(&remote, &scenario.domain.path, options(), NOW).is_ok());
    assert!(remote.called("open_campaign"));
}

#[test]
fn renewal_refuses_a_request_other_than_the_one_announced() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.prepared.request_fingerprint = Fingerprint::of(b"une autre demande").to_hex();

    let refusal = open_renewal(&remote, &scenario.domain.path, options(), NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::RequestMismatch);
    assert_eq!(scenario.domain.touches(), 0);
}

#[test]
fn key_recovery_signs_without_continuity() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let recovery = RenewalOptions {
        key_recovery: true,
        ..options()
    };

    let decision = signed_decision(&remote, domain, recovery);
    carry(&remote, &domain.path, decision, NOW).expect("carried");

    let installed = remote.installed.borrow();
    assert_eq!(installed[0].reason, RotationReason::KeyRecovery);
    assert!(
        installed[0].window.activation_at > NOW,
        "the switch waits for the prepared window"
    );
}

#[test]
fn a_continuity_signature_is_refused_on_key_recovery() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let recovery = RenewalOptions {
        key_recovery: true,
        ..options()
    };

    let refusal = open_renewal(&remote, &scenario.domain.path, recovery, NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::RequestMismatch);
}

#[test]
fn rotate_tls_binds_the_candidate_der() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.candidate = Some(scenario.candidate.clone());
    remote.prepared.candidate_tls_fingerprint = Some(scenario.candidate.fingerprint().to_hex());
    let domain = &scenario.domain;
    let rotating = RenewalOptions {
        rotate_tls: true,
        ..options()
    };

    let decision = signed_decision(&remote, domain, rotating);
    carry(&remote, &domain.path, decision, NOW).expect("carried");

    let installed = remote.installed.borrow();
    assert_eq!(
        installed[0]
            .next_gateway_tls_certificate
            .as_ref()
            .map(DerCertificate::as_bytes),
        Some(scenario.candidate.as_bytes()),
        "the transition carries the DER that was read"
    );
}

#[test]
fn a_candidate_der_of_another_fingerprint_is_refused() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.candidate = Some(scenario.candidate.clone());
    remote.prepared.candidate_tls_fingerprint = Some(Fingerprint::of(b"autre TLS").to_hex());
    let rotating = RenewalOptions {
        rotate_tls: true,
        ..options()
    };

    let refusal = open_renewal(&remote, &scenario.domain.path, rotating, NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::RequestMismatch);
    assert_eq!(scenario.domain.touches(), 0);
}

/// The publication names the transition that was installed, not only its epoch.
#[test]
fn the_publication_names_the_transition_it_installed() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let decision = signed_decision(&remote, domain, options());
    let transition = transition_of(&decision).expect("transition").clone();

    carry(&remote, &domain.path, decision, NOW).expect("carried");

    assert_eq!(
        *remote.published.borrow(),
        vec![(
            transition.gateway_identity_epoch,
            transition.fingerprint().expect("fingerprint"),
        )]
    );
}

#[test]
fn resume_publishes_without_a_key() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.publish_replies.borrow_mut().push_back(Err(503));
    let decision = signed_decision(&remote, domain, options());
    let touches = domain.touches();

    let refusal =
        carry(&remote, &domain.path, decision, NOW).expect_err("the publication was not confirmed");
    assert_eq!(refusal, GatewayRefusal::Unreachable);

    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the decision waits");
    assert!(waiting.installed, "installed before publication");
    assert!(!waiting.published);
    carry(&remote, &domain.path, waiting, NOW).expect("published on resume");

    assert_eq!(
        remote.submitted.borrow().len(),
        1,
        "the deposit is not sent again"
    );
    assert_eq!(domain.touches(), touches, "the resume touches no key");
    assert!(!record_on_disk(domain));
}

#[test]
fn a_lost_deposit_answer_replays_the_same_bytes() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.submit_replies.borrow_mut().push_back(Err(503));
    let decision = signed_decision(&remote, domain, options());
    let touches = domain.touches();

    let refusal = carry(&remote, &domain.path, decision, NOW).expect_err("the answer was lost");
    assert_eq!(refusal, GatewayRefusal::Unreachable);
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the decision stays recorded");
    assert!(!waiting.installed);

    carry(&remote, &domain.path, waiting, NOW).expect("replayed");

    let submitted = remote.submitted.borrow();
    assert_eq!(submitted.len(), 2);
    assert_eq!(submitted[0], submitted[1], "the same bytes are sent");
    assert_eq!(domain.touches(), touches, "the replay touches no key");
    assert!(!record_on_disk(domain));
}

/// A renewal Astra took and never answered: the campaign is approved and no
/// longer read, and the recorded bytes are sent again.
#[test]
fn a_renewal_astra_already_holds_is_replayed_and_installed() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.lose_answer.set(true);
    let decision = signed_decision(&remote, domain, options());
    carry(&remote, &domain.path, decision, NOW).expect_err("the answer was lost");
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the decision stays recorded");

    carry(&remote, &domain.path, waiting, NOW).expect("replayed");

    let submitted = remote.submitted.borrow();
    assert_eq!(submitted.len(), 2);
    assert_eq!(submitted[0], submitted[1], "the same bytes are sent");
    assert_eq!(remote.count("replay_token"), 1);
    assert_eq!(remote.count("install"), 1);
    assert!(!record_on_disk(domain));
}

#[test]
fn other_bytes_under_an_approved_renewal_are_refused() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.lose_answer.set(true);
    let decision = signed_decision(&remote, domain, options());
    carry(&remote, &domain.path, decision, NOW).expect_err("the answer was lost");
    let mut altered = pending(&domain.path, NOW)
        .expect("read")
        .expect("the decision stays recorded");
    altered.result.approval.approved_at += 1;

    let error = carry(&remote, &domain.path, altered, NOW).expect_err("a conflict");

    assert!(
        matches!(error, GatewayRefusal::GatewayRefused(_)),
        "{error}"
    );
    assert!(!remote.called("install"));
    assert!(record_on_disk(domain));
}

/// Past the campaign the record goes, but Astra may hold the decision: the
/// sentence must not say it was never deposited.
#[test]
fn an_expired_renewal_does_not_claim_astra_never_got_it() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.lose_answer.set(true);
    let decision = signed_decision(&remote, domain, options());
    let expired = decision.expires_at;
    carry(&remote, &domain.path, decision.clone(), NOW).expect_err("the answer was lost");

    let said = carry(&remote, &domain.path, decision, expired)
        .expect_err("expired")
        .to_string();

    assert!(said.contains("Astra a pu la recevoir"), "{said}");
    assert!(!said.contains("avant le dépôt"), "{said}");
}

#[test]
fn a_definitive_install_refusal_is_not_retried() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.install_replies.borrow_mut().push_back(409);
    let decision = signed_decision(&remote, domain, options());

    let refusal = carry(&remote, &domain.path, decision, NOW).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::GatewayRefused("la gateway a refusé (409) : motif de la gateway".into())
    );
    assert_eq!(remote.count("install"), 1, "the refusal is not retried");
    assert!(!remote.called("publish"));
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the record stays");
    assert!(!waiting.installed);
}

#[test]
fn a_decision_waiting_refuses_a_new_opening() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let _decision = signed_decision(&remote, domain, options());

    let refusal = open_renewal(&remote, &domain.path, options(), NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::AlreadyOpen);
    assert_eq!(
        remote.count("open_campaign"),
        1,
        "no second campaign is opened"
    );
}

#[test]
fn an_unconfirmed_decision_of_an_expired_campaign_is_discarded() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let decision = signed_decision(&remote, domain, options());

    let refusal = carry(&remote, &domain.path, decision, EXPIRES).expect_err("refused");

    assert!(matches!(refusal, GatewayRefusal::Guidance(_)));
    assert_eq!(pending(&domain.path, EXPIRES).expect("read"), None);
    assert!(!record_on_disk(domain));
}

#[test]
fn a_lost_install_answer_resumes_without_redepositing() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.install_replies.borrow_mut().push_back(503);
    let decision = signed_decision(&remote, domain, options());

    let refusal =
        carry(&remote, &domain.path, decision, NOW).expect_err("the install answer was lost");
    assert_eq!(refusal, GatewayRefusal::Unreachable);
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the decision waits");
    assert!(waiting.deposited, "Astra holds the decision");
    assert!(!waiting.installed);

    carry(&remote, &domain.path, waiting, NOW).expect("published on resume");

    assert_eq!(remote.count("submit_campaign"), 1, "no second deposit");
    assert_eq!(
        remote.count("install"),
        2,
        "the installation is asked again"
    );
    assert!(!record_on_disk(domain));
}

#[test]
fn a_deposited_decision_survives_campaign_expiry() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.install_replies.borrow_mut().push_back(503);
    let decision = signed_decision(&remote, domain, options());
    carry(&remote, &domain.path, decision, NOW).expect_err("the install answer was lost");

    let waiting = pending(&domain.path, EXPIRES)
        .expect("read")
        .expect("a deposited decision outlives its campaign");
    carry(&remote, &domain.path, waiting, EXPIRES).expect("published without the campaign");

    assert_eq!(
        remote.count("submit_campaign"),
        1,
        "no deposit after expiry"
    );
    assert!(!record_on_disk(domain));
}

#[test]
fn a_definitive_publish_refusal_keeps_the_record() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.publish_replies.borrow_mut().push_back(Err(409));
    let decision = signed_decision(&remote, domain, options());

    let refusal = carry(&remote, &domain.path, decision, NOW).expect_err("refused");

    assert!(matches!(refusal, GatewayRefusal::GatewayRefused(_)));
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the record stays");
    assert!(waiting.installed && !waiting.published);
}

#[test]
fn rotate_tls_without_a_candidate_is_refused() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let rotating = RenewalOptions {
        rotate_tls: true,
        ..options()
    };

    let refusal = open_renewal(&remote, &scenario.domain.path, rotating, NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::RequestMismatch);
    assert_eq!(scenario.domain.touches(), 0, "no key is touched");
}

#[test]
fn a_candidate_without_rotate_tls_is_refused() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.candidate = Some(scenario.candidate.clone());
    remote.prepared.candidate_tls_fingerprint = Some(scenario.candidate.fingerprint().to_hex());

    let refusal = open_renewal(&remote, &scenario.domain.path, options(), NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::RequestMismatch);
    assert_eq!(scenario.domain.touches(), 0, "no key is touched");
}

/// The campaign a cancellation or a rollback is approved under: the transition's own epoch.
fn cancellation_campaign(scenario: &Scenario, epoch: u64) -> AstraRotationCampaign {
    scenario.domain.campaign(
        CampaignScope::GatewayIdentity,
        vec![CampaignTarget {
            certificate_kind: CertificateKind::GatewayPq,
            identity_key: gateway_key(),
            epoch,
            generation: epoch,
            active_tls_certificate_fingerprint: Fingerprint::of(ACTIVE_TLS),
            active_pq_certificate_fingerprint: scenario.leaf(),
        }],
        EXPIRES,
    )
}

/// A transition the renewal signed and the gateway holds staged. The record is removed,
/// as it is once the gateway holds the transition: no deposit waits.
fn staged(scenario: &Scenario) -> GatewayIdentityTransition {
    let remote = Remote::new(scenario);
    let decision = signed_decision(&remote, &scenario.domain, options());
    std::fs::remove_file(record_path(&scenario.domain.path)).expect("record removed");
    scenario
        .domain
        .keys
        .iter()
        .for_each(|key| key.touches.set(0));
    transition_of(&decision).expect("transition").clone()
}

/// The tunnel with `transition` staged, and the gateway's clock at `clock`. `published`
/// says whether Astra has relayed it, which ends the cancellation.
fn remote_with<'a>(
    scenario: &'a Scenario,
    transition: &GatewayIdentityTransition,
    clock: Option<u64>,
    published: bool,
) -> Remote<'a> {
    let mut remote = Remote::new(scenario);
    remote.campaign = cancellation_campaign(scenario, transition.gateway_identity_epoch);
    remote.staged = Some(transition.clone());
    remote.gateway = GatewayIdentityRead {
        now_unix: clock,
        gateway_identity_epoch: transition.gateway_identity_epoch,
        gateway_transition_pending: true,
        gateway_transition_published: published,
        gateway_activation_at: Some(transition.window.activation_at),
        ..gateway_read()
    };
    remote
}

fn refusal<T>(result: Result<T, GatewayRefusal>) -> GatewayRefusal {
    match result {
        Ok(_) => panic!("a refusal was expected"),
        Err(error) => error,
    }
}

fn no_key_touched(domain: &Domain) -> bool {
    domain.keys.iter().all(|key| key.touches.get() == 0)
}

#[test]
fn abort_runs_before_activation() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let remote = remote_with(&scenario, &transition, Some(NOW), false);
    let domain = &scenario.domain;

    let mut opened = open_abort(&remote, &domain.path, NOW).expect("opened");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    let decision = opened.sign_and_record(&domain.path, NOW).expect("signed");
    carry_abort(&remote, &domain.path, decision, NOW).expect("carried");

    let aborted = remote.aborted.borrow();
    assert_eq!(aborted.len(), 1);
    assert!(matches!(aborted[0].reason, AbortReason::OperatorCancelled));
    assert_eq!(
        aborted[0].gateway_identity_epoch,
        transition.gateway_identity_epoch
    );
    assert!(!record_on_disk(domain));
}

#[test]
fn abort_refused_at_activation() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;
    let remote = remote_with(&scenario, &transition, Some(activation), false);

    let error = refusal(open_abort(&remote, &scenario.domain.path, NOW));

    assert_eq!(error, GatewayRefusal::AbortTooLate(activation));
    assert!(!remote.called("open_campaign"));
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn abort_refused_once_published() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let remote = remote_with(&scenario, &transition, Some(NOW), true);

    let error = refusal(open_abort(&remote, &scenario.domain.path, NOW));

    assert_eq!(
        error,
        GatewayRefusal::AbortTooLate(transition.window.activation_at)
    );
    assert!(!remote.called("open_campaign"));
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn a_live_gateway_operation_blocks_the_abort_by_name() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    // A renewal decision still waits in the record, not installed on the gateway.
    let renewal = Remote::new(&scenario);
    signed_decision(&renewal, &scenario.domain, options());
    let remote = remote_with(&scenario, &transition, Some(NOW), false);

    let error = refusal(open_abort(&remote, &scenario.domain.path, NOW));

    assert_eq!(error, GatewayRefusal::AlreadyOpen);
    assert!(error.to_string().contains("identité de la gateway"));
    assert!(!remote.called("open_campaign"));
}

/// A renewal installed on the gateway and not published is what the cancellation
/// cancels: the abort record supersedes it at the same path.
#[test]
fn an_abort_supersedes_the_renewal_installed_and_not_published() {
    let scenario = Scenario::new(false);
    let domain = &scenario.domain;
    let renewal = Remote::new(&scenario);
    renewal.publish_replies.borrow_mut().push_back(Err(503));
    let decision = signed_decision(&renewal, domain, options());
    let transition = transition_of(&decision).expect("transition").clone();
    carry(&renewal, &domain.path, decision, NOW).expect_err("the publication was not confirmed");
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the renewal waits");
    assert!(waiting.installed && !waiting.published);
    domain.keys.iter().for_each(|key| key.touches.set(0));
    let remote = remote_with(&scenario, &transition, Some(NOW), false);

    let mut opened = open_abort(&remote, &domain.path, NOW).expect("the renewal does not block");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    let signed = opened.sign_and_record(&domain.path, NOW).expect("signed");

    let recorded = pending(&domain.path, NOW)
        .expect("read")
        .expect("the abort waits");
    assert_eq!(recorded.kind, GatewayDecisionKind::Abort);
    assert_eq!(recorded, signed);
    carry_abort(&remote, &domain.path, recorded, NOW).expect("carried");
    assert!(!record_on_disk(domain));
}

/// Only the renewal of the epoch staged is superseded.
#[test]
fn an_abort_does_not_supersede_a_renewal_of_another_epoch() {
    let scenario = Scenario::new(false);
    let domain = &scenario.domain;
    let renewal = Remote::new(&scenario);
    renewal.publish_replies.borrow_mut().push_back(Err(503));
    let decision = signed_decision(&renewal, domain, options());
    let mut transition = transition_of(&decision).expect("transition").clone();
    carry(&renewal, &domain.path, decision, NOW).expect_err("not confirmed");
    transition.gateway_identity_epoch += 1;
    let remote = remote_with(&scenario, &transition, Some(NOW), false);

    let error = refusal(open_abort(&remote, &domain.path, NOW));

    assert_eq!(error, GatewayRefusal::AlreadyOpen);
    assert!(!remote.called("open_campaign"));
}

#[test]
fn the_abort_clock_is_the_gateways_and_the_workstations_without_it() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;

    // The gateway says it is past activation, while this workstation is not.
    let ahead = remote_with(&scenario, &transition, Some(activation), false);
    assert_eq!(
        refusal(open_abort(&ahead, &scenario.domain.path, NOW)),
        GatewayRefusal::AbortTooLate(activation)
    );

    // An older gateway sends no clock: the workstation's instant decides.
    let silent = remote_with(&scenario, &transition, None, false);
    assert!(open_abort(&silent, &scenario.domain.path, NOW).is_ok());
    assert_eq!(
        refusal(open_abort(&silent, &scenario.domain.path, activation)),
        GatewayRefusal::AbortTooLate(activation)
    );
}

#[test]
fn a_refused_abort_keeps_the_record() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let remote = remote_with(&scenario, &transition, Some(NOW), false);
    let domain = &scenario.domain;
    remote.abort_replies.borrow_mut().push_back(409);

    let mut opened = open_abort(&remote, &domain.path, NOW).expect("opened");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    let decision = opened.sign_and_record(&domain.path, NOW).expect("signed");
    let error = carry_abort(&remote, &domain.path, decision, NOW).expect_err("refused");

    assert!(matches!(error, GatewayRefusal::GatewayRefused(_)));
    assert!(record_on_disk(domain));
}

#[test]
fn rollback_runs_inside_the_overlap() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let clock = NOW + 8 * DAY;
    let remote = remote_with(&scenario, &transition, Some(clock), true);
    let domain = &scenario.domain;

    let mut opened =
        open_rollback(&remote, &domain.path, 24, "Retour arrière", "poste", clock).expect("opened");
    opened.approve(&domain.keys[0], clock).expect("approved");
    let authorization = opened.sign(&domain.path, clock).expect("signed");
    let read = carry_rollback(&remote, authorization.clone()).expect("carried");

    assert!(!remote.called("open_campaign"));
    assert_eq!(remote.rolled.borrow().len(), 1);
    assert_eq!(authorization.expires_at, clock + DAY);
    assert_eq!(read.expires_at, authorization.expires_at);
}

#[test]
fn rollback_refused_before_activation_and_after_not_after() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let domain = &scenario.domain;

    let early = transition.window.activation_at - 1;
    let remote = remote_with(&scenario, &transition, Some(early), true);
    assert_eq!(
        refusal(open_rollback(&remote, &domain.path, 24, "r", "p", early)),
        GatewayRefusal::NoOverlap
    );

    let late = transition.window.not_after;
    let remote = remote_with(&scenario, &transition, Some(late), true);
    assert_eq!(
        refusal(open_rollback(&remote, &domain.path, 24, "r", "p", late)),
        GatewayRefusal::NoOverlap
    );
    assert!(no_key_touched(domain));
}

#[test]
fn rollback_hours_are_capped_by_not_after() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let clock = transition.window.not_after - DAY;
    let remote = remote_with(&scenario, &transition, Some(clock), true);
    let domain = &scenario.domain;

    let mut opened = open_rollback(&remote, &domain.path, 1_000, "r", "p", clock).expect("opened");
    opened.approve(&domain.keys[0], clock).expect("approved");
    let authorization = opened.sign(&domain.path, clock).expect("signed");

    assert_eq!(authorization.expires_at, transition.window.not_after);
}

/// The transition the gateway holds, moved to another gateway's key.
fn foreign(transition: &GatewayIdentityTransition) -> GatewayIdentityTransition {
    GatewayIdentityTransition {
        gateway_wg_public_key: WireGuardKey::from_bytes([0x22; 32]),
        ..transition.clone()
    }
}

#[test]
fn abort_refuses_a_transition_for_another_gateway() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let remote = remote_with(&scenario, &foreign(&transition), Some(NOW), false);

    let error = refusal(open_abort(&remote, &scenario.domain.path, NOW));

    assert_eq!(error, GatewayRefusal::CampaignMismatch);
    assert!(!remote.called("open_campaign"));
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn rollback_refuses_a_transition_for_another_gateway() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let clock = NOW + 8 * DAY;
    let remote = remote_with(&scenario, &foreign(&transition), Some(clock), true);

    let error = refusal(open_rollback(
        &remote,
        &scenario.domain.path,
        24,
        "r",
        "p",
        clock,
    ));

    assert_eq!(error, GatewayRefusal::CampaignMismatch);
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn abort_with_nothing_staged_is_refused() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);

    let error = refusal(open_abort(&remote, &scenario.domain.path, NOW));

    assert_eq!(error, GatewayRefusal::NothingToAbort);
    assert!(!remote.called("open_campaign"));
}

#[test]
fn rollback_of_an_unpublished_transition_is_refused() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let clock = NOW + 8 * DAY;
    let remote = remote_with(&scenario, &transition, Some(clock), false);

    let error = refusal(open_rollback(
        &remote,
        &scenario.domain.path,
        24,
        "r",
        "p",
        clock,
    ));

    assert_eq!(error, GatewayRefusal::NoOverlap);
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn abort_refuses_a_campaign_of_another_epoch() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    remote.campaign = cancellation_campaign(&scenario, transition.gateway_identity_epoch + 1);

    let error = refusal(open_abort(&remote, &scenario.domain.path, NOW));

    assert_eq!(error, GatewayRefusal::CampaignMismatch);
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn a_record_of_the_other_kind_is_refused_and_named() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let domain = &scenario.domain;

    // A renewal waits: the abort's resume refuses it, and the record stays.
    let renewal = Remote::new(&scenario);
    let decision = signed_decision(&renewal, domain, options());
    assert_eq!(
        pending_kind(&domain.path, NOW).expect("read"),
        Some(GatewayDecisionKind::Renewal)
    );
    let remote = remote_with(&scenario, &transition, Some(NOW), false);
    assert_eq!(
        carry_abort(&remote, &domain.path, decision, NOW),
        Err(GatewayRefusal::OtherKindPending)
    );
    assert!(record_on_disk(domain));

    // Now the cancellation waits: the renewal's resume refuses it.
    discard_pending(&domain.path).expect("discarded");
    let mut opened = open_abort(&remote, &domain.path, NOW).expect("opened");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    let abort = opened.sign_and_record(&domain.path, NOW).expect("signed");
    assert_eq!(
        pending_kind(&domain.path, NOW).expect("read"),
        Some(GatewayDecisionKind::Abort)
    );
    assert_eq!(
        carry(&renewal, &domain.path, abort, NOW),
        Err(GatewayRefusal::OtherKindPending)
    );
}

#[test]
fn a_discarded_record_no_longer_blocks_a_renewal() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.submit_replies.borrow_mut().push_back(Err(409));

    let decision = signed_decision(&remote, domain, options());
    assert!(matches!(
        carry(&remote, &domain.path, decision, NOW),
        Err(GatewayRefusal::GatewayRefused(_))
    ));
    assert!(matches!(
        open_renewal(&remote, &domain.path, options(), NOW),
        Err(GatewayRefusal::AlreadyOpen)
    ));

    discard_pending(&domain.path).expect("discarded");

    assert!(!record_on_disk(domain));
    assert!(open_renewal(&remote, &domain.path, options(), NOW).is_ok());
}

#[test]
fn an_unconfirmed_rollback_says_it_is_not_resumed() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let clock = NOW + 8 * DAY;
    let remote = remote_with(&scenario, &transition, Some(clock), true);
    remote.rollback_replies.borrow_mut().push_back(503);
    let domain = &scenario.domain;

    let mut opened = open_rollback(&remote, &domain.path, 24, "r", "p", clock).expect("opened");
    opened.approve(&domain.keys[0], clock).expect("approved");
    let authorization = opened.sign(&domain.path, clock).expect("signed");

    assert_eq!(
        carry_rollback(&remote, authorization),
        Err(GatewayRefusal::RollbackUnreachable)
    );
}

const PUBLISH_LEFT: &str = "la décision est installée sur la gateway mais pas encore publiée : la reprendre pour la publier. Rien n'a été jeté.";

#[test]
fn a_decision_installed_but_not_published_is_not_discarded() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    remote.publish_replies.borrow_mut().push_back(Err(409));
    let decision = signed_decision(&remote, &scenario.domain, options());
    carry(&remote, &scenario.domain.path, decision, NOW).expect_err("the publication is refused");

    let refusal = discard_pending(&scenario.domain.path).expect_err("refused");

    assert_eq!(refusal, GatewayRefusal::NotDiscardable(PUBLISH_LEFT.into()));
    assert!(record_on_disk(&scenario.domain), "the record is kept");
}

#[test]
fn a_decision_never_deposited_is_discarded() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    signed_decision(&remote, &scenario.domain, options());

    discard_pending(&scenario.domain.path).expect("discarded");

    assert!(!record_on_disk(&scenario.domain));
}

#[test]
fn a_decision_deposited_but_not_installed_is_discarded() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    remote.install_replies.borrow_mut().push_back(409);
    let decision = signed_decision(&remote, &scenario.domain, options());
    carry(&remote, &scenario.domain.path, decision, NOW).expect_err("the install is refused");

    discard_pending(&scenario.domain.path).expect("discarded");

    assert!(!record_on_disk(&scenario.domain));
}

#[test]
fn a_finished_decision_leaves_nothing_to_discard() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let decision = signed_decision(&remote, &scenario.domain, options());
    carry(&remote, &scenario.domain.path, decision, NOW).expect("published");

    discard_pending(&scenario.domain.path).expect("nothing to discard");

    assert!(!record_on_disk(&scenario.domain));
}

#[test]
fn renewal_refuses_terms_out_of_range_before_any_remote_call() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let cases = [
        RenewalOptions {
            prepare_days: 0,
            ..options()
        },
        RenewalOptions {
            validity_days: 826,
            ..options()
        },
        RenewalOptions {
            overlap_days: 0,
            ..options()
        },
        RenewalOptions {
            prepare_days: 3_651,
            ..options()
        },
        // The leaf has to outlive preparation and overlap, strictly.
        RenewalOptions {
            validity_days: 14,
            ..options()
        },
        RenewalOptions {
            validity_days: 13,
            ..options()
        },
    ];
    for asked in cases {
        let refusal = refusal(open_renewal(&remote, &scenario.domain.path, asked, NOW));

        assert_eq!(refusal, GatewayRefusal::TermsOutOfRange);
        assert_eq!(
            refusal.to_string(),
            "les termes vont de 1 à 3650 jours, la validité de 1 à 825 jours et doit dépasser la préparation plus le recouvrement. Rien n'a été signé."
        );
    }
    assert!(remote.calls().is_empty(), "{:?}", remote.calls());
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn renewal_signs_a_leaf_of_825_days() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let decision = signed_decision(
        &remote,
        &scenario.domain,
        RenewalOptions {
            validity_days: 825,
            ..options()
        },
    );

    let leaf = super::transition_of(&decision)
        .expect("a transition")
        .next_gateway_certificate
        .as_ref()
        .expect("a next leaf");
    assert_eq!(leaf.not_after_unix - leaf.not_before_unix, 825 * 86_400);
}

#[test]
fn renewal_signs_a_leaf_one_day_longer_than_its_window() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);

    signed_decision(
        &remote,
        &scenario.domain,
        RenewalOptions {
            validity_days: 15,
            ..options()
        },
    );
}

#[test]
fn renewal_carries_a_reused_request() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);

    remote.prepared.reused = true;
    let opened = open_renewal(&remote, &scenario.domain.path, options(), NOW).expect("opened");
    assert!(opened.request_reused());

    remote.prepared.reused = false;
    let opened = open_renewal(&remote, &scenario.domain.path, options(), NOW).expect("opened");
    assert!(!opened.request_reused());
}

/// The campaign the chain opened, as the tunnel hands it over: the answer the door gives an
/// opening, without an opening, since the chain made the call.
fn chain_opened(remote: &Remote, scope: CampaignScope) -> OperatorOpened {
    OperatorOpened {
        operation_id: operation(),
        campaign_id: remote.campaign.campaign_id,
        campaign_fingerprint: remote.campaign.fingerprint(),
        scope,
        target_count: 1,
        required_credentials: 1,
        expires_at: EXPIRES,
        revocation_expiries: None,
        delegation_request: None,
        gateway_certificate: Some(remote.served.clone()),
    }
}

fn no_key_touched_after_setup(scenario: &Scenario) {
    scenario
        .domain
        .keys
        .iter()
        .for_each(|key| key.touches.set(0));
}

/// Each refusal `open_renewal` gives before a campaign is opened, `check_renewal` gives too,
/// and opens nothing.
#[test]
fn check_renewal_refuses_what_open_renewal_refuses() {
    type Setup = fn(&Scenario, &mut Remote<'_>);
    let cases: [(Setup, RenewalOptions, GatewayRefusal); 7] = [
        (
            |_, _| {},
            RenewalOptions {
                prepare_days: 0,
                ..options()
            },
            GatewayRefusal::TermsOutOfRange,
        ),
        (
            |scenario, _| {
                signed_decision(&Remote::new(scenario), &scenario.domain, options());
            },
            options(),
            GatewayRefusal::AlreadyOpen,
        ),
        (
            |scenario, _| {
                sign_revocation(&RevocationRemote::new(scenario), &scenario.domain, false);
            },
            options(),
            GatewayRefusal::RevocationPending,
        ),
        (
            |_, remote| remote.gateway.gateway_revoked = true,
            options(),
            GatewayRefusal::Revoked,
        ),
        (
            |_, remote| remote.gateway.gateway_transition_pending = true,
            options(),
            GatewayRefusal::TransitionInFlight,
        ),
        (
            |_, remote| remote.overlap = Some(NOW + DAY),
            options(),
            GatewayRefusal::CaPqOverlap,
        ),
        (
            |_, remote| {
                remote.prepared.reused = true;
                remote.prepared.candidate_tls_fingerprint =
                    Some(Fingerprint::of(b"kept TLS").to_hex());
            },
            options(),
            GatewayRefusal::PreparedRequestDiffers {
                cause: "la feuille TLS candidate",
                expires_at: NOW + 3_600,
            },
        ),
    ];
    for (setup, asked, expected) in cases {
        let scenario = Scenario::new(false);
        let mut remote = Remote::new(&scenario);
        setup(&scenario, &mut remote);
        no_key_touched_after_setup(&scenario);

        let refusal =
            check_renewal(&remote, &scenario.domain.path, asked, NOW).expect_err("refused");

        assert_eq!(refusal, expected);
        assert!(!remote.called("open_campaign"), "no campaign is opened");
        assert!(no_key_touched(&scenario.domain));
    }
}

#[test]
fn check_renewal_passes_and_opens_nothing() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);

    check_renewal(&remote, &scenario.domain.path, options(), NOW).expect("checked");

    assert_eq!(remote.count("open_campaign"), 0, "no campaign is opened");
    assert_eq!(remote.count("prepare_renewal"), 1);
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn open_renewal_in_opens_no_campaign() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let opened = chain_opened(&remote, CampaignScope::GatewayIdentity);

    let renewal = open_renewal_in(&remote, &scenario.domain.path, opened, options(), NOW)
        .expect("renewal under the chain's campaign");

    assert_eq!(remote.count("open_campaign"), 0, "no campaign is opened");
    assert_eq!(remote.count("fetch_campaign"), 1);
    assert_eq!(renewal.campaign.operation_id, operation());
    assert!(no_key_touched(&scenario.domain));
}

#[test]
fn open_renewal_in_refuses_another_family() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    let mut campaign = scenario.campaign(scenario.leaf());
    campaign.scope = CampaignScope::FleetLeafs;
    remote.campaign = campaign;
    let opened = chain_opened(&remote, CampaignScope::FleetLeafs);

    let refusal = refusal(open_renewal_in(
        &remote,
        &scenario.domain.path,
        opened,
        options(),
        NOW,
    ));

    assert_eq!(refusal, GatewayRefusal::CampaignMismatch);
    assert!(no_key_touched(&scenario.domain), "no key is asked for");
}

#[test]
fn renewal_abort_and_rollback_refuse_a_revoked_gateway() {
    let scenario = Scenario::new(false);
    let domain = &scenario.domain;

    let mut remote = Remote::new(&scenario);
    remote.gateway.gateway_revoked = true;
    let error = refusal(open_renewal(&remote, &domain.path, options(), NOW));
    assert_eq!(error, GatewayRefusal::Revoked);
    assert!(!remote.called("open_campaign"), "no campaign is opened");

    let transition = staged(&scenario);
    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    remote.gateway.gateway_revoked = true;
    let error = refusal(open_abort(&remote, &domain.path, NOW));
    assert_eq!(error, GatewayRefusal::Revoked);
    assert!(!remote.called("open_campaign"), "no campaign is opened");

    let mut remote = Remote::new(&scenario);
    remote.gateway.gateway_revoked = true;
    let error = refusal(open_rollback(
        &remote,
        &domain.path,
        1,
        "motif",
        "Orion",
        NOW,
    ));
    assert_eq!(error, GatewayRefusal::Revoked);
    assert!(!remote.called("open_campaign"), "no campaign is opened");
    assert!(no_key_touched(domain));
}

/// A failure of the network, as the tunnel's client reports it.
fn network_failure() -> anyhow::Error {
    reqwest::Client::new()
        .get("http://[")
        .build()
        .expect_err("an invalid URL never builds")
        .into()
}

/// The activation the renewal of `options()` sets, on the gateway's clock.
const ACTIVATION: u64 = NOW + 7 * DAY;
/// The sentence of a forced discard before activation, for a publication refused for good.
const CANCEL_FIRST: &str =
    "la transition s'annule encore : choisir « Annuler ». Rien n'a été jeté.";
/// The sentence of a forced discard when nothing shows the decision is dead.
const STILL_POSSIBLE: &str =
    "cette décision peut encore aboutir : la reprendre. Rien n'a été jeté.";

/// Sets the gateway's clock and its activation instant, as the gateway reports them.
fn clock_at(remote: &mut Remote, now_unix: Option<u64>, activation: Option<u64>) {
    remote.gateway = GatewayIdentityRead {
        now_unix,
        gateway_activation_at: activation,
        ..gateway_read()
    };
}

/// A renewal installed on the gateway, and refused by Astra's publication for good.
fn publication_refused(scenario: &Scenario) -> Remote<'_> {
    let remote = Remote::new(scenario);
    remote.publish_replies.borrow_mut().push_back(Err(409));
    let decision = signed_decision(&remote, &scenario.domain, options());
    carry(&remote, &scenario.domain.path, decision, NOW).expect_err("the publication is refused");
    remote
}

#[test]
fn a_definitive_publication_refusal_is_recorded() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.publish_replies.borrow_mut().push_back(Err(409));
    let decision = signed_decision(&remote, domain, options());

    let refusal = carry(&remote, &domain.path, decision, NOW).expect_err("refused");

    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the record stays");
    let GatewayRefusal::GatewayRefused(reason) = refusal else {
        panic!("a definitive refusal is GatewayRefused");
    };
    assert_eq!(waiting.publication_refused, Some(reason));
}

#[test]
fn a_transient_publication_refusal_is_not_recorded() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.publish_replies.borrow_mut().push_back(Err(503));
    let decision = signed_decision(&remote, domain, options());

    let refusal = carry(&remote, &domain.path, decision, NOW).expect_err("refused");

    assert_eq!(refusal, GatewayRefusal::Unreachable);
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the record stays");
    assert_eq!(waiting.publication_refused, None);
}

#[test]
fn a_6b_record_reads_back() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    signed_decision(&remote, domain, options());
    let path = domain.path.parent().expect("parent").join(PENDING_FILE);
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
    record
        .as_object_mut()
        .expect("object")
        .remove("publication_refused");
    std::fs::write(&path, serde_json::to_vec_pretty(&record).expect("json")).expect("written");

    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    assert_eq!(waiting.publication_refused, None);
}

#[test]
fn force_discard_with_no_record_is_ok() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);

    force_discard_pending(&remote, &scenario.domain.path, NOW).expect("nothing to discard");
}

#[test]
fn force_discard_publication_refused_before_activation_is_refused() {
    let scenario = Scenario::new(false);
    let mut remote = publication_refused(&scenario);
    clock_at(&mut remote, Some(NOW), Some(ACTIVATION));

    let refusal = force_discard_pending(&remote, &scenario.domain.path, NOW).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotForceDiscardable(CANCEL_FIRST.into())
    );
    assert!(record_on_disk(&scenario.domain), "the record stays");
}

#[test]
fn force_discard_publication_refused_at_activation() {
    let scenario = Scenario::new(false);
    let mut remote = publication_refused(&scenario);
    clock_at(&mut remote, Some(ACTIVATION), Some(ACTIVATION));

    force_discard_pending(&remote, &scenario.domain.path, NOW).expect("discarded");

    assert!(!record_on_disk(&scenario.domain));
}

#[test]
fn force_discard_refuses_a_publishable_record() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    signed_decision(&remote, &scenario.domain, options());
    clock_at(&mut remote, Some(ACTIVATION + DAY), Some(ACTIVATION));

    let refusal = force_discard_pending(&remote, &scenario.domain.path, NOW).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotForceDiscardable(STILL_POSSIBLE.into())
    );
    assert!(record_on_disk(&scenario.domain), "the record stays");
}

#[test]
fn force_discard_refuses_without_the_gateway_clock() {
    let scenario = Scenario::new(false);
    let mut remote = publication_refused(&scenario);
    clock_at(&mut remote, None, Some(ACTIVATION));

    let refusal = force_discard_pending(&remote, &scenario.domain.path, NOW).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotForceDiscardable(STILL_POSSIBLE.into())
    );
    assert!(record_on_disk(&scenario.domain), "the record stays");
}

#[test]
fn force_discard_on_a_revoked_gateway() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    signed_decision(&remote, &scenario.domain, options());
    remote.gateway.gateway_revoked = true;

    force_discard_pending(&remote, &scenario.domain.path, NOW).expect("discarded");

    assert!(!record_on_disk(&scenario.domain));
}

#[test]
fn force_discard_without_the_view_discards_nothing() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    signed_decision(&remote, &scenario.domain, options());
    remote.gateway_unreachable.set(true);

    let refusal = force_discard_pending(&remote, &scenario.domain.path, NOW).expect_err("refused");

    assert_eq!(refusal, GatewayRefusal::Unreachable);
    assert!(record_on_disk(&scenario.domain), "the record stays");
}

/// A cancellation signed while the gateway could still apply it.
fn signed_abort_of(remote: &Remote<'_>, domain: &Domain) -> SignedGatewayDecision {
    let mut opened = open_abort(remote, &domain.path, NOW).expect("opened");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    opened.sign_and_record(&domain.path, NOW).expect("signed")
}

/// Astra serves an abort as soon as it holds it, and the gateway still promotes
/// a transition whose abort never reached it: nothing is deposited unless the
/// gateway can apply it.
#[test]
fn an_abort_the_gateway_cannot_apply_is_not_deposited() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;
    let domain = &scenario.domain;

    for (clock, unreachable) in [(activation - 60, false), (activation, false), (NOW, true)] {
        let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
        let decision = signed_abort_of(&remote, domain);
        remote.gateway.now_unix = Some(clock);
        remote.gateway_unreachable.set(unreachable);

        let error = carry_abort(&remote, &domain.path, decision, NOW).expect_err("not sent");

        let expected = if unreachable {
            GatewayRefusal::Unreachable
        } else {
            GatewayRefusal::AbortNotSent(activation)
        };
        assert_eq!(error, expected);
        assert!(!remote.called("submit_campaign") && !remote.called("abort"));
        let waiting = pending(&domain.path, NOW)
            .expect("read")
            .expect("the abort still waits");
        assert!(!waiting.deposited);
        discard_pending(&domain.path).expect("discarded");
    }

    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    let decision = signed_abort_of(&remote, domain);
    remote.gateway.now_unix = Some(activation - 61);
    carry_abort(&remote, &domain.path, decision, NOW).expect("still in time");
}

/// An abort already applied on the gateway, by hand or before a lost answer:
/// Orion does not hold it back; Astra still refuses past activation_at.
#[test]
fn an_abort_the_gateway_applied_is_still_deposited() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let domain = &scenario.domain;
    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    let decision = signed_abort_of(&remote, domain);
    remote.staged = None;
    remote.gateway.gateway_transition_pending = false;
    remote.gateway.now_unix = Some(transition.window.activation_at);

    carry_abort(&remote, &domain.path, decision, NOW).expect("carried");

    assert!(remote.called("submit_campaign"));
}

/// A deposit whose answer was lost may have reached Astra, which then serves the
/// abort: the refusal of the resume must not say the transition stands.
#[test]
fn an_abort_refused_on_resume_does_not_claim_astra_never_got_it() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;
    let domain = &scenario.domain;
    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    remote.submit_replies.borrow_mut().push_back(Err(500));
    let decision = signed_abort_of(&remote, domain);
    carry_abort(&remote, &domain.path, decision, NOW).expect_err("the answer was lost");
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the abort waits");
    remote.gateway.now_unix = Some(activation);

    let error = carry_abort(&remote, &domain.path, waiting, NOW).expect_err("not sent");

    assert_eq!(error, GatewayRefusal::AbortNotSent(activation));
    let said = error.to_string();
    assert!(said.contains("Astra la détient peut-être déjà"), "{said}");
    assert!(!said.contains("n'est pas annulée"), "{said}");
}

fn mark_of(domain: &Domain) -> std::path::PathBuf {
    domain
        .path
        .parent()
        .expect("parent")
        .join("pending-gateway-decision.deposit-attempted")
}

/// A cancellation whose first deposit was sent and never answered, as recorded.
fn lost_abort(remote: &Remote<'_>, domain: &Domain) -> SignedGatewayDecision {
    remote.lose_answer.set(true);
    let decision = signed_abort_of(remote, domain);
    carry_abort(remote, &domain.path, decision, NOW).expect_err("the answer was lost");
    pending(&domain.path, NOW)
        .expect("read")
        .expect("the abort waits")
}

/// Astra may hold an abort whose answer was lost, and serves it: the resume of
/// that same abort goes on to the gateway up to the activation.
#[test]
fn an_abort_already_sent_is_carried_to_the_gateway_in_the_last_minute() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;
    let domain = &scenario.domain;
    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    let waiting = lost_abort(&remote, domain);
    assert!(mark_of(domain).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(mark_of(domain))
            .expect("mark")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    remote.gateway.now_unix = Some(activation - 1);

    carry_abort(&remote, &domain.path, waiting, NOW).expect("carried");

    assert_eq!(remote.count("submit_campaign"), 2);
    let submitted = remote.submitted.borrow();
    assert_eq!(submitted[0], submitted[1]);
    assert_eq!(remote.count("abort"), 1);
    assert!(!record_on_disk(domain) && !mark_of(domain).exists());
}

/// The ordinary resume, far from the activation: the campaign is approved and
/// no longer read, so the replay goes through the operation's deposit token.
#[test]
fn an_abort_whose_answer_was_lost_is_replayed_without_the_campaign() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let domain = &scenario.domain;
    let remote = remote_with(&scenario, &transition, Some(NOW), false);
    let waiting = lost_abort(&remote, domain);

    carry_abort(&remote, &domain.path, waiting, NOW).expect("carried");

    // Once to open the cancellation, once for the first deposit: not again.
    assert_eq!(remote.count("fetch_campaign"), 2);
    assert_eq!(remote.count("replay_token"), 1);
    let submitted = remote.submitted.borrow();
    assert_eq!(submitted[0], submitted[1]);
    assert_eq!(remote.count("abort"), 1);
}

/// Past its campaign an abort cannot be deposited again, and Astra may hold it:
/// the operator is told so and left the document to apply by hand.
#[test]
fn an_expired_abort_already_sent_is_handed_to_the_operator() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let domain = &scenario.domain;
    let remote = remote_with(&scenario, &transition, Some(NOW), false);
    let waiting = lost_abort(&remote, domain);
    let expired = waiting.expires_at;
    let kept = pending(&domain.path, expired)
        .expect("read")
        .expect("a sent abort is not dropped in silence");

    let error = carry_abort(&remote, &domain.path, kept, expired).expect_err("expired");

    let said = error.to_string();
    for part in [
        "Astra a pu la recevoir",
        "à la main",
        "activation_at",
        "gateway-transition-abort.json",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let document = domain
        .path
        .parent()
        .expect("parent")
        .join("gateway-transition-abort.json");
    let exported: GatewayTransitionAbort =
        serde_json::from_slice(&std::fs::read(document).expect("document")).expect("abort");
    assert_eq!(
        exported.gateway_transition_fingerprint,
        transition.fingerprint().expect("fingerprint")
    );
    assert!(!record_on_disk(domain) && !mark_of(domain).exists());
    assert_eq!(remote.count("submit_campaign"), 1);
    assert!(!remote.called("abort"));
}

/// Past the activation neither side takes a cancellation it does not hold, and
/// a clock of Astra behind the gateway's must not be what decides.
#[test]
fn an_abort_already_sent_is_not_replayed_once_the_activation_is_reached() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;
    let domain = &scenario.domain;
    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    let waiting = lost_abort(&remote, domain);
    remote.gateway.now_unix = Some(activation);

    let error = carry_abort(&remote, &domain.path, waiting, NOW).expect_err("too late");

    assert_eq!(error, GatewayRefusal::AbortNotSent(activation));
    assert_eq!(remote.count("submit_campaign"), 1);
    assert!(!remote.called("abort"));
}

/// The mark names one cancellation: it opens nothing for another, and an
/// unreadable one opens nothing at all.
#[test]
fn the_mark_of_another_abort_does_not_lift_the_margin() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;
    let domain = &scenario.domain;
    for other in [
        Fingerprint::of(b"another abort").to_hex().into_bytes(),
        vec![0xff; 8],
        Vec::new(),
    ] {
        let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
        let waiting = lost_abort(&remote, domain);
        std::fs::write(mark_of(domain), other).expect("mark");
        remote.gateway.now_unix = Some(activation - 30);

        let error = carry_abort(&remote, &domain.path, waiting, NOW).expect_err("not sent");

        assert_eq!(error, GatewayRefusal::AbortNotSent(activation));
        assert_eq!(remote.count("submit_campaign"), 1);
        discard_pending(&domain.path).expect("discarded");
        assert!(!mark_of(domain).exists(), "the mark goes with the record");
    }
}

/// Astra was never asked to take it: nothing was sent, so the margin holds.
#[test]
fn an_abort_whose_campaign_could_not_be_read_keeps_the_margin() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;
    let domain = &scenario.domain;
    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    let decision = signed_abort_of(&remote, domain);
    remote.fetch_fails.set(true);
    carry_abort(&remote, &domain.path, decision, NOW).expect_err("Astra is away");
    assert!(!mark_of(domain).exists());
    let waiting = pending(&domain.path, NOW)
        .expect("read")
        .expect("the abort waits");
    remote.fetch_fails.set(false);
    remote.gateway.now_unix = Some(activation - 30);

    let error = carry_abort(&remote, &domain.path, waiting, NOW).expect_err("not sent");

    assert_eq!(error, GatewayRefusal::AbortNotSent(activation));
    assert!(!remote.called("submit_campaign"));
}

/// Without the mark on disk, a lost answer could not be told apart: nothing is
/// sent.
#[test]
fn an_abort_is_not_sent_when_the_attempt_cannot_be_recorded() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let domain = &scenario.domain;
    let remote = remote_with(&scenario, &transition, Some(NOW), false);
    let decision = signed_abort_of(&remote, domain);
    std::fs::create_dir(mark_of(domain)).expect("in the way");

    let error = carry_abort(&remote, &domain.path, decision, NOW).expect_err("not sent");

    assert!(matches!(error, GatewayRefusal::Internal(_)), "{error}");
    assert!(!remote.called("submit_campaign") && !remote.called("abort"));
}

/// Only the transition the abort cancels holds its deposit back: a gateway that
/// holds another one has nothing left to apply it to.
#[test]
fn another_transition_held_by_the_gateway_does_not_hold_the_abort_back() {
    let scenario = Scenario::new(false);
    let transition = staged(&scenario);
    let activation = transition.window.activation_at;
    let domain = &scenario.domain;
    let mut remote = remote_with(&scenario, &transition, Some(NOW), false);
    let decision = signed_abort_of(&remote, domain);
    let mut other = transition.clone();
    other.gateway_identity_epoch += 1;
    remote.staged = Some(other);
    remote.gateway.now_unix = Some(activation);

    carry_abort(&remote, &domain.path, decision, NOW).expect("carried");

    assert!(remote.called("submit_campaign"));
}

/// Reading the record drops nothing: the resume does, and says that Astra may
/// hold the decision.
#[test]
fn an_expired_unconfirmed_renewal_waits_for_its_resume_to_say_why() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.lose_answer.set(true);
    let decision = signed_decision(&remote, domain, options());
    carry(&remote, &domain.path, decision, NOW).expect_err("the answer was lost");

    let waiting = pending(&domain.path, EXPIRES)
        .expect("read")
        .expect("not dropped in silence");
    let said = carry(&remote, &domain.path, waiting, EXPIRES)
        .expect_err("expired")
        .to_string();

    assert!(said.contains("Astra a pu la recevoir"), "{said}");
    assert!(!record_on_disk(domain));
}
