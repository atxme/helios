//! The gateway revocation, against simulated keys and a simulated tunnel.
//!
//! The vault, the campaigns, the signatures and the record are the production code.
//! Only the CTAP2 boundary and the tunnel are simulated.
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

use aether::certificates::approval::{CredentialRegistry, CredentialState};
use aether::certificates::encoding::{DerCertificate, Fingerprint, Id16};
use aether::certificates::gateway::{
    GatewayCertificateRequest, GatewayIdentityTransition, GatewayTransitionAbort,
};
use aether::certificates::revocation::RevocationScope;
use aether::certificates::status::{
    AstraRotationCampaign, AstraSignerResult, CampaignScope, CampaignTarget, CertificateKind,
    CertificateServiceRollbackAuthorization,
};
use aether::certificates::transport::{
    OperatorAuthorityStatus, OperatorGatewayPublished, OperatorOpenAction, OperatorOpenRequest,
    OperatorOpened, RevocationExpiries, SigningOperationState, TrustUpdateObject,
};
use aether::key_negotiation::PqCertificate;
use anyhow::Result;

use super::*;
use crate::operations::fixtures::{
    gateway_key, nothing_in_flight, operation, Domain, EXPIRES, NOW, SERVER_NAME,
};
use crate::operations::gateway_identity::tests::{gateway_read, Scenario, ACTIVE_TLS};
use crate::operations::gateway_identity::{
    self, open_renewal, GatewayDecisionKind, GatewayIdentityRemote, RenewalOptions,
};
use crate::origin::CampaignRequest;
use crate::tunnel::{
    admin_refusal, GatewayDecisionRead, GatewayIdentityRead, GatewayRenewalRead,
    GatewayRollbackRead, RenewalAsk,
};
use crate::{gestures, handoff, signing, store};

const DAY: u64 = 86_400;
const TLS_NOT_AFTER: u64 = EXPIRES + DAY;
const PQ_NOT_AFTER: u64 = EXPIRES + 2 * DAY;
const REVOCATION_CAMPAIGN: [u8; 16] = [10; 16];

/// The gateway's leaves as the revocation names them, and the expiries Astra reports.
fn revocation_campaign(domain: &Domain, leaf: Fingerprint) -> AstraRotationCampaign {
    let mut campaign = domain.campaign(
        CampaignScope::EmergencyRevocation,
        vec![CampaignTarget {
            certificate_kind: CertificateKind::GatewayPq,
            identity_key: gateway_key(),
            // The gateway's revocation counter, at 0 while its decision epoch is at 1.
            epoch: 0,
            generation: 1,
            active_tls_certificate_fingerprint: Fingerprint::of(ACTIVE_TLS),
            active_pq_certificate_fingerprint: leaf,
        }],
        EXPIRES,
    );
    campaign.campaign_id = Id16::new(REVOCATION_CAMPAIGN).expect("id");
    campaign
}

/// The tunnel, as a test scripts it. Each call is recorded by name.
pub struct Remote<'a> {
    pub domain: &'a Domain,
    pub served: PqCertificate,
    pub request: GatewayCertificateRequest,
    pub candidate: DerCertificate,
    pub prepared: GatewayRenewalRead,
    pub gateway: GatewayIdentityRead,
    /// The overlap the gateway reports, if one runs.
    pub overlap: Option<u64>,
    pub status: RefCell<OperatorAuthorityStatus>,
    pub identity: AstraRotationCampaign,
    pub revocation: AstraRotationCampaign,
    /// The campaign the last opening opened: what a fetch and a deposit name.
    pub current: RefCell<Option<AstraRotationCampaign>>,
    pub expiries: RefCell<Option<RevocationExpiries>>,
    /// A status that refuses every opening.
    pub open_refusal: Cell<Option<u16>>,
    /// The gateway's view cannot be read: the network is down.
    pub gateway_unreachable: Cell<bool>,
    /// Astra delivers a revocation it held just before it opens the next one.
    pub revoked_before_opening: Cell<bool>,
    /// Answers to the deposits, in order; once empty, Astra accepts. A number is a
    /// refusal with that status.
    pub submit_replies: RefCell<VecDeque<Result<SigningOperationState, u16>>>,
    /// Answers to the installations, in order; a number is a refusal with that status.
    pub install_replies: RefCell<VecDeque<u16>>,
    /// The next publication reaches Astra, and its answer is lost.
    pub publication_lost: Cell<bool>,
    /// The status Astra answers every publication with, instead of publishing.
    pub publication_refusal: Cell<Option<u16>>,
    /// The refused publication also ends the caller's right to read the gateway's view.
    pub view_forbidden_once_refused: Cell<bool>,
    /// The cause the gateway gives to an installation it refuses.
    pub install_cause: RefCell<String>,
    pub calls: RefCell<Vec<&'static str>>,
    /// The labels the openings carried, in order.
    pub reasons: RefCell<Vec<String>>,
    pub submitted: RefCell<Vec<AstraSignerResult>>,
    pub installed: RefCell<Vec<GatewayIdentityTransition>>,
    /// Astra takes the next deposit and its answer never arrives.
    pub lose_answer: Cell<bool>,
    /// The result Astra holds: its campaign is no longer read, and it takes these
    /// bytes again and no others.
    pub held: RefCell<Option<AstraSignerResult>>,
}

impl<'a> Remote<'a> {
    pub fn new(scenario: &'a Scenario) -> Self {
        let leaf = scenario.leaf();
        Self {
            domain: &scenario.domain,
            served: scenario.in_service.leaf.clone(),
            request: scenario.request.clone(),
            candidate: scenario.candidate.clone(),
            prepared: GatewayRenewalRead {
                gateway_identity_epoch: 2,
                request_fingerprint: scenario.request.fingerprint().to_hex(),
                expires_at: NOW + 3_600,
                candidate_tls_fingerprint: Some(scenario.candidate.fingerprint().to_hex()),
                reused: false,
                key_recovery: true,
            },
            gateway: gateway_read(),
            overlap: None,
            status: RefCell::new(nothing_in_flight(&scenario.domain.path)),
            identity: scenario.campaign(leaf),
            revocation: revocation_campaign(&scenario.domain, leaf),
            current: RefCell::default(),
            expiries: RefCell::new(Some(RevocationExpiries {
                tls_not_after: Some(TLS_NOT_AFTER),
                pq_not_after: Some(PQ_NOT_AFTER),
            })),
            open_refusal: Cell::new(None),
            gateway_unreachable: Cell::new(false),
            revoked_before_opening: Cell::new(false),
            submit_replies: RefCell::default(),
            install_replies: RefCell::default(),
            publication_lost: Cell::new(false),
            publication_refusal: Cell::new(None),
            view_forbidden_once_refused: Cell::new(false),
            install_cause: RefCell::new("motif de la gateway".into()),
            calls: RefCell::default(),
            reasons: RefCell::default(),
            submitted: RefCell::default(),
            installed: RefCell::default(),
            lose_answer: Cell::new(false),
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
    fn open_campaign(&self, request: &OperatorOpenRequest) -> Result<OperatorOpened> {
        self.reasons.borrow_mut().push(request.reason.clone());
        // A new campaign is a new operation: nothing has been deposited on it.
        self.held.borrow_mut().take();
        match &request.action {
            OperatorOpenAction::GatewayIdentity => {
                self.note("open_identity");
                if let Some(status) = self.open_refusal.get() {
                    return Err(admin_refusal(status, None));
                }
                *self.current.borrow_mut() = Some(self.identity.clone());
                Ok(OperatorOpened {
                    operation_id: operation(),
                    campaign_id: self.identity.campaign_id,
                    campaign_fingerprint: self.identity.fingerprint(),
                    scope: CampaignScope::GatewayIdentity,
                    target_count: 1,
                    required_credentials: 1,
                    expires_at: EXPIRES,
                    revocation_expiries: None,
                    delegation_request: None,
                    gateway_certificate: Some(self.served.clone()),
                })
            }
            OperatorOpenAction::GatewayRevocation => {
                self.note("open_revocation");
                if self.revoked_before_opening.get() {
                    self.note("open_revocation_held");
                }
                if let Some(status) = self.open_refusal.get() {
                    return Err(admin_refusal(status, None));
                }
                *self.current.borrow_mut() = Some(self.revocation.clone());
                Ok(OperatorOpened {
                    operation_id: operation(),
                    campaign_id: self.revocation.campaign_id,
                    campaign_fingerprint: self.revocation.fingerprint(),
                    scope: CampaignScope::EmergencyRevocation,
                    target_count: 1,
                    required_credentials: 1,
                    expires_at: EXPIRES,
                    revocation_expiries: *self.expiries.borrow(),
                    delegation_request: None,
                    gateway_certificate: None,
                })
            }
            _ => unreachable!("the gateway revocation opens only its two campaigns"),
        }
    }

    fn fetch_campaign(&self, operation_id: &Id16) -> Result<CampaignRequest> {
        self.note("fetch_campaign");
        assert_eq!(*operation_id, operation());
        if self.held.borrow().is_some() {
            return Err(crate::origin::AlreadyApproved.into());
        }
        let campaign = self
            .current
            .borrow()
            .clone()
            .expect("a campaign was opened");
        Ok(self.domain.request(campaign))
    }

    fn replay_token(&self, _operation_id: &Id16, _campaign: &Fingerprint) -> Result<String> {
        self.note("replay_token");
        Ok("jeton-de-depot".into())
    }

    fn submit_campaign(
        &self,
        operation_id: &Id16,
        result_token: &str,
        result: &AstraSignerResult,
    ) -> Result<SigningOperationState> {
        self.note("submit");
        assert_eq!(*operation_id, operation());
        assert_eq!(result_token, "jeton-de-depot");
        // Astra may take the revocation and this process stop before the answer: the record says
        // so before the send.
        if matches!(
            result.objects.first(),
            Some(TrustUpdateObject::CertificateRevocation(_))
        ) {
            assert!(
                pending_revocation(&self.domain.path, NOW)
                    .expect("read")
                    .expect("recorded before the deposit")
                    .revocation_may_be_held
            );
        }
        self.submitted.borrow_mut().push(result.clone());
        if self
            .held
            .borrow()
            .as_ref()
            .is_some_and(|held| held != result)
        {
            return Err(admin_refusal(409, Some("conflit".into())));
        }
        if self.lose_answer.replace(false) {
            *self.held.borrow_mut() = Some(result.clone());
            return Err(admin_refusal(500, None));
        }
        match self.submit_replies.borrow_mut().pop_front() {
            None => {
                *self.held.borrow_mut() = Some(result.clone());
                Ok(SigningOperationState::Approved)
            }
            Some(Ok(state)) => Ok(state),
            Some(Err(status)) => Err(admin_refusal(status, Some("motif de la gateway".into()))),
        }
    }

    fn prepare_renewal(&self, ask: &RenewalAsk) -> Result<GatewayRenewalRead> {
        self.note("prepare_renewal");
        assert!(!ask.new_key, "the replacement keeps the sealed key");
        Ok(self.prepared.clone())
    }

    fn renewal_request(&self) -> Result<GatewayCertificateRequest> {
        self.note("renewal_request");
        Ok(self.request.clone())
    }

    fn candidate_tls(&self) -> Result<Option<DerCertificate>> {
        self.note("candidate_tls");
        Ok(Some(self.candidate.clone()))
    }

    fn install(&self, transition: &GatewayIdentityTransition) -> Result<GatewayDecisionRead> {
        self.note("install");
        self.installed.borrow_mut().push(transition.clone());
        match self.install_replies.borrow_mut().pop_front() {
            Some(status) => Err(admin_refusal(
                status,
                Some(self.install_cause.borrow().clone()),
            )),
            None => Ok(GatewayDecisionRead {
                gateway_identity_epoch: transition.gateway_identity_epoch,
                fingerprint: String::new(),
                already_present: false,
                activation_at: None,
                not_after: None,
            }),
        }
    }

    fn publish(&self, epoch: u64, transition: Fingerprint) -> Result<OperatorGatewayPublished> {
        self.note("publish");
        if self.publication_lost.take() {
            return Err(network_failure());
        }
        if let Some(status) = self.publication_refusal.get() {
            return Err(admin_refusal(status, None));
        }
        let installed = self.installed.borrow();
        let last = installed.last().expect("published once installed");
        assert_eq!(epoch, last.gateway_identity_epoch);
        assert!(last
            .fingerprint()
            .expect("fingerprint")
            .matches(&transition));
        // The gateway has nothing staged: it never confirms this publication.
        Ok(OperatorGatewayPublished {
            epoch,
            relayed: false,
        })
    }

    fn abort(&self, _abort: &GatewayTransitionAbort) -> Result<GatewayDecisionRead> {
        unreachable!("the revocation does not cancel a transition")
    }

    fn rollback(
        &self,
        _authorization: &CertificateServiceRollbackAuthorization,
    ) -> Result<GatewayRollbackRead> {
        unreachable!("the revocation does not roll back")
    }

    fn staged_transition(&self) -> Result<Option<GatewayIdentityTransition>> {
        self.note("staged_transition");
        Ok(None)
    }

    fn gateway(&self) -> Result<GatewayIdentityRead> {
        self.note("gateway");
        if self.gateway_unreachable.get() {
            return Err(network_failure());
        }
        if self.view_forbidden_once_refused.get() && self.called("publish") {
            return Err(admin_refusal(403, None));
        }
        let mut view = self.gateway.clone();
        view.gateway_revoked |=
            self.revoked_before_opening.get() && self.called("open_revocation_held");
        Ok(view)
    }

    fn authority_status(&self) -> Result<OperatorAuthorityStatus> {
        self.note("authority_status");
        Ok(self.status.borrow().clone())
    }

    fn overlap_not_after(&self) -> Result<Option<u64>> {
        self.note("overlap_not_after");
        Ok(self.overlap)
    }
}

/// A failure of the network, as the tunnel's client reports it: a `reqwest` error, built
/// without any connection.
fn network_failure() -> anyhow::Error {
    reqwest::Client::new()
        .get("http://[")
        .build()
        .expect_err("an invalid URL never builds")
        .into()
}

fn reset_touches(domain: &Domain) {
    domain.keys.iter().for_each(|key| key.touches.set(0));
}

/// The document Astra serves before the rotation: the second key marked lost, signed under the
/// anchor the vault held at that moment.
fn served_document(domain: &Domain) -> CredentialRegistry {
    let vault = store::load(&domain.path).expect("vault");
    let identity = handoff::identity_of(&domain.relay()).expect("identity");
    let opening = gestures::open_with_authorized_key(&domain.keys[2], &vault, "").expect("opened");
    signing::sign_credential_bindings(
        &vault,
        &opening,
        &identity,
        Some(&domain.registry()),
        &[(domain.keys[1].credential_id(), CredentialState::Lost)],
        NOW,
    )
    .expect("signed")
}

fn record_on_disk(domain: &Domain) -> bool {
    domain
        .path
        .parent()
        .expect("parent")
        .join(PENDING_FILE)
        .exists()
}

/// The replacement's first round: opened, approved by one key, signed and recorded.
fn sign_replacement(remote: &Remote, domain: &Domain) -> SignedGatewayRevocation {
    let mut opened = open_gateway_revocation(
        remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .expect("the replacement opens");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    opened
        .sign_and_record(&domain.path, NOW)
        .expect("the replacement is signed")
}

/// The revocation's round, under the second key.
pub(crate) fn sign_revocation(
    remote: &Remote,
    domain: &Domain,
    with_replacement: bool,
) -> SignedGatewayRevocation {
    let mut opened = open_gateway_revocation(
        remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        with_replacement,
        NOW,
    )
    .expect("the revocation opens");
    opened.approve(&domain.keys[1], NOW).expect("approved");
    opened
        .sign_and_record(&domain.path, NOW)
        .expect("the revocation is signed")
}

fn revocation_of(signed: &SignedGatewayRevocation) -> &SignedRevocation {
    signed
        .revocation
        .as_ref()
        .expect("the revocation is signed")
}

fn transition_of_record(signed: &SignedGatewayRevocation) -> &GatewayIdentityTransition {
    match signed
        .replacement
        .as_ref()
        .expect("the replacement is recorded")
        .result
        .objects
        .first()
    {
        Some(TrustUpdateObject::GatewayIdentityTransition(transition)) => transition,
        _ => panic!("the replacement is a transition"),
    }
}

#[test]
fn revocation_with_replacement_applies_revocation_then_transition() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;

    let replacement = sign_replacement(&remote, domain);
    assert!(
        replacement.revocation.is_none(),
        "the first round holds no revocation yet"
    );
    assert!(
        !replacement
            .replacement
            .as_ref()
            .expect("replacement")
            .deposited,
        "nothing is deposited before the record is written"
    );
    assert!(
        record_on_disk(domain),
        "the record is written before any deposit"
    );
    assert_eq!(remote.count("submit"), 0, "nothing is deposited yet");
    assert_eq!(domain.touches(), 2, "one key, approval then opening");

    let refusal = carry_revocation(&remote, &domain.path, replacement, NOW)
        .expect_err("the replacement alone does not carry");
    assert_eq!(refusal, GatewayRefusal::RevocationToSign);
    assert_eq!(remote.count("submit"), 1, "the replacement is deposited");
    assert!(
        !remote.called("install"),
        "nothing is installed before the revocation"
    );

    let signed = sign_revocation(&remote, domain, true);
    let revocation = revocation_of(&signed);
    let TrustUpdateObject::CertificateRevocation(object) = &revocation.result.objects[0] else {
        panic!("the second round signs a revocation");
    };
    assert_eq!(
        object.replacement_transition_fingerprint,
        Some(
            transition_of_record(&signed)
                .fingerprint()
                .expect("fingerprint")
        ),
        "the revocation names the transition as signed"
    );

    carry_revocation(&remote, &domain.path, signed, NOW).expect("carried");

    assert_eq!(
        remote.calls(),
        [
            // The replacement's round: the anchor, then the renewal's own reads.
            "overlap_not_after",
            "authority_status",
            "gateway",
            "overlap_not_after",
            "prepare_renewal",
            "open_identity",
            "fetch_campaign",
            "renewal_request",
            "candidate_tls",
            // Deposited before the revocation's campaign is opened, then the view is read before
            // the revocation is found still to sign.
            "fetch_campaign",
            "submit",
            "gateway",
            // The revocation's round reads the gateway first, then its deposit, then the installation.
            "gateway",
            "overlap_not_after",
            "authority_status",
            "open_revocation",
            "gateway",
            "fetch_campaign",
            "fetch_campaign",
            "submit",
            "install",
            "publish",
        ],
        "the replacement is deposited before the revocation's campaign opens, and the \
         revocation is deposited before the transition is installed, then published"
    );
    assert_eq!(remote.installed.borrow().len(), 1);
    assert!(
        !record_on_disk(domain),
        "a finished gesture clears the record"
    );
    assert_eq!(domain.touches(), 4, "two keys, each approval then opening");
}

#[test]
fn revocation_without_replacement_names_no_transition() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;

    let signed = sign_revocation(&remote, domain, false);
    assert!(signed.replacement.is_none());
    carry_revocation(&remote, &domain.path, signed, NOW).expect("carried");

    assert!(
        !remote.called("prepare_renewal"),
        "no replacement is prepared"
    );
    assert!(!remote.called("install"), "no transition is installed");
    assert!(!remote.called("publish"), "nor published");
    assert_eq!(
        remote.count("submit"),
        1,
        "only the revocation is deposited"
    );
    let TrustUpdateObject::CertificateRevocation(object) = &remote.submitted.borrow()[0].objects[0]
    else {
        panic!("the deposit is a revocation");
    };
    assert_eq!(object.replacement_transition_fingerprint, None);
    assert!(!record_on_disk(domain));
}

#[test]
fn signing_a_revocation_keeps_the_revoked_leaf_in_the_relay() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let relay = || handoff::load(&handoff::path_beside(&domain.path)).expect("relay");
    assert!(relay().revoked_gateway_leaves.is_empty());
    let written = std::fs::read_to_string(handoff::path_beside(&domain.path)).expect("relay");
    assert!(!written.contains("revoked_gateway_leaves"), "{written}");

    let signed = sign_revocation(&remote, domain, false);
    let TrustUpdateObject::CertificateRevocation(object) =
        &revocation_of(&signed).result.objects[0]
    else {
        panic!("a revocation");
    };
    let revoked = object.revoked_pq_fingerprint.expect("PQ leaf");
    assert_eq!(relay().revoked_gateway_leaves, vec![revoked]);
}

#[test]
fn resume_applies_the_replacement_after_the_revocation() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW)
        .expect_err("the revocation is still to sign");
    let signed = sign_revocation(&remote, domain, true);
    // The gateway refuses the installation once: the revocation is applied, the
    // replacement is not.
    remote.install_replies.borrow_mut().push_back(409);
    let refusal = carry_revocation(&remote, &domain.path, signed, NOW)
        .expect_err("the gateway refuses the installation");
    assert!(
        matches!(refusal, GatewayRefusal::GatewayRefused(_)),
        "{refusal:?}"
    );
    let kept = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    assert!(kept.revocation_applied, "the revocation was applied");
    assert!(!kept.replacement_installed);
    let touches = domain.touches();
    let submits = remote.count("submit");

    carry_revocation(&remote, &domain.path, kept, NOW).expect("resumed");

    assert_eq!(domain.touches(), touches, "the resume touches no key");
    assert_eq!(
        remote.count("submit"),
        submits,
        "the resume deposits nothing again"
    );
    assert_eq!(
        remote.installed.borrow().len(),
        2,
        "the transition is installed on resume"
    );
    assert!(!record_on_disk(domain));
}

/// ECA-56: without the publication no workstation would ever be served the
/// replacement. An answer lost keeps the record, and the resume only publishes.
#[test]
fn a_lost_publication_is_asked_again_and_nothing_else_is() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    let signed = sign_revocation(&remote, domain, true);
    remote.publication_lost.set(true);
    let refusal = carry_revocation(&remote, &domain.path, signed, NOW).expect_err("lost");
    assert_eq!(refusal, GatewayRefusal::Unreachable);

    let kept = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    assert!(kept.replacement_installed && !kept.replacement_published);
    assert_eq!(
        discard_pending_revocation(&domain.path).expect_err("the publication is left"),
        GatewayRefusal::NotDiscardable(REVOCATION_LEFT.into())
    );
    let before = remote.calls().len();

    carry_revocation(&remote, &domain.path, kept, NOW).expect("resumed");

    assert_eq!(remote.calls()[before..], ["publish"]);
    assert!(!record_on_disk(domain));
}

/// Astra may hold the replacement no longer, or its cancellation: nothing will ever publish it,
/// and a record kept for good would block every later gesture on the gateway.
#[test]
fn a_publication_refused_for_good_can_be_discarded_and_a_passing_one_cannot() {
    // Astra's own refusal and that of a caller who is no administrator are both a 403: the
    // gateway's view, which only an administrator reads, tells them apart.
    for (status, administrator, discardable) in [
        (403, true, true),
        (403, false, false),
        (401, true, false),
        (404, true, false),
        (409, true, false),
        (429, true, false),
        (500, true, false),
        (502, true, false),
        (503, true, false),
    ] {
        let scenario = Scenario::new(true);
        let remote = Remote::new(&scenario);
        let domain = &scenario.domain;
        let replacement = sign_replacement(&remote, domain);
        carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
        let signed = sign_revocation(&remote, domain, true);
        remote.publication_refusal.set(Some(status));
        remote.view_forbidden_once_refused.set(!administrator);

        carry_revocation(&remote, &domain.path, signed, NOW).expect_err("not published");

        assert!(record_on_disk(domain), "{status}: the record waits");
        assert_eq!(
            discard_pending_revocation(&domain.path).is_ok(),
            discardable,
            "{status}"
        );
        assert_eq!(record_on_disk(domain), !discardable, "{status}");
    }
}

#[test]
fn both_halves_are_revoked_with_the_campaign_expiries() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    let signed = sign_revocation(&remote, domain, true);

    let TrustUpdateObject::CertificateRevocation(object) =
        &revocation_of(&signed).result.objects[0]
    else {
        panic!("a revocation");
    };
    assert_eq!(object.scope, RevocationScope::Gateway);
    assert_eq!(object.server_name.as_deref(), Some(SERVER_NAME));
    assert_eq!(object.identity_key, gateway_key());
    assert_eq!(object.revocation_epoch, 1, "the gateway's counter plus one");
    assert_eq!(
        object.revoked_tls_fingerprint,
        Some(Fingerprint::of(ACTIVE_TLS))
    );
    assert_eq!(object.revoked_tls_not_after, Some(TLS_NOT_AFTER));
    assert_eq!(
        object.revoked_pq_fingerprint,
        Some(scenario.leaf()),
        "the leaf in service is the one revoked"
    );
    assert_eq!(object.revoked_pq_not_after, Some(PQ_NOT_AFTER));
}

/// The replacement deposited, then the revocation accepted by Astra with its answer lost: the
/// record holds the revocation unapplied.
fn lost_revocation_answer(remote: &Remote<'_>, domain: &Domain) -> SignedGatewayRevocation {
    let replacement = sign_replacement(remote, domain);
    carry_revocation(remote, &domain.path, replacement, NOW)
        .expect_err("the revocation is to sign");
    let signed = sign_revocation(remote, domain, true);
    remote.submit_replies.borrow_mut().push_back(Err(500));
    carry_revocation(remote, &domain.path, signed, NOW).expect_err("the answer was lost");
    pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits")
}

fn record_bytes(domain: &Domain) -> Vec<u8> {
    std::fs::read(domain.path.parent().expect("parent").join(PENDING_FILE)).expect("record")
}

#[test]
fn a_replacement_astra_already_holds_is_replayed() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.lose_answer.set(true);
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("the answer was lost");
    let waiting = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");

    let error = carry_revocation(&remote, &domain.path, waiting, NOW).expect_err("to sign");

    assert_eq!(error, GatewayRefusal::RevocationToSign);
    let submitted = remote.submitted.borrow();
    assert_eq!(submitted.len(), 2);
    assert_eq!(submitted[0], submitted[1], "the same bytes are sent");
    assert_eq!(remote.count("replay_token"), 1);
}

#[test]
fn other_bytes_under_an_approved_replacement_are_refused() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.lose_answer.set(true);
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("the answer was lost");
    let mut altered = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    let replacement = altered.replacement.as_mut().expect("replacement");
    replacement.result.approval.approved_at += 1;

    let error = carry_revocation(&remote, &domain.path, altered, NOW).expect_err("a conflict");

    assert!(
        matches!(error, GatewayRefusal::GatewayRefused(_)),
        "{error}"
    );
    assert!(!remote.called("install"));
}

/// A revocation Astra took and never answered: it is replayed within its
/// campaign, and the replacement follows.
#[test]
fn a_revocation_astra_already_holds_is_replayed_and_completed() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW)
        .expect_err("the revocation is to sign");
    let signed = sign_revocation(&remote, domain, true);
    remote.lose_answer.set(true);
    carry_revocation(&remote, &domain.path, signed, NOW).expect_err("the answer was lost");
    let waiting = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");

    carry_revocation(&remote, &domain.path, waiting, NOW).expect("completed");

    let submitted = remote.submitted.borrow();
    assert_eq!(
        submitted[submitted.len() - 2],
        submitted[submitted.len() - 1]
    );
    assert_eq!(remote.count("replay_token"), 1);
    assert_eq!(remote.count("install"), 1);
    assert!(!record_on_disk(domain));
}

#[test]
fn other_bytes_under_an_approved_revocation_install_nothing() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW)
        .expect_err("the revocation is to sign");
    let signed = sign_revocation(&remote, domain, true);
    remote.lose_answer.set(true);
    carry_revocation(&remote, &domain.path, signed, NOW).expect_err("the answer was lost");
    let mut altered = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    let revocation = altered.revocation.as_mut().expect("revocation");
    revocation.result.approval.approved_at += 1;

    carry_revocation(&remote, &domain.path, altered, NOW).expect_err("a conflict");

    assert!(!remote.called("install"));
}

#[test]
fn an_accepted_revocation_whose_answer_was_lost_is_completed_by_the_replacement() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let kept = lost_revocation_answer(&remote, domain);
    assert!(!kept.revocation_applied, "the answer was lost");
    let rounds = remote.count("open_revocation");

    // The campaign has closed. The gateway accepts the replacement: it was revoked.
    let at_expiry = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the record still waits");
    carry_revocation(&remote, &domain.path, at_expiry, EXPIRES).expect("completed");

    assert_eq!(
        remote.count("open_revocation"),
        rounds,
        "no new revocation round"
    );
    assert_eq!(
        remote.installed.borrow().len(),
        1,
        "the replacement is installed once"
    );
    assert!(!record_on_disk(domain));
}

#[test]
fn a_refused_probe_returns_to_sign_and_keeps_the_replacement() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    lost_revocation_answer(&remote, domain);
    // The gateway refuses the replacement by its own rule: the revocation never applied.
    remote.install_replies.borrow_mut().push_back(409);
    *remote.install_cause.borrow_mut() =
        "emergency_replacement belongs to a revoked identity awaiting exactly this document, and nothing else does"
            .into();
    let at_expiry = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the record still waits");

    let refusal = carry_revocation(&remote, &domain.path, at_expiry, EXPIRES)
        .expect_err("the revocation is to sign again");

    assert!(
        matches!(&refusal, GatewayRefusal::Guidance(said) if said.contains("Le remplaçant est gardé")),
        "{refusal:?}"
    );
    let kept = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the replacement waits");
    assert!(
        kept.revocation.is_none(),
        "the expired revocation is dropped"
    );
    assert!(kept.replacement.as_ref().expect("replacement").deposited);
    // Astra may hold the revocation and apply it later: the only replacement the gateway would
    // then take is not thrown away.
    assert_eq!(
        discard_pending_revocation(&domain.path).expect_err("refused"),
        GatewayRefusal::NotDiscardable(REVOCATION_LEFT.into())
    );
    remote.open_refusal.set(Some(403));
    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .err()
    .expect("Astra holds a revocation");
    assert!(
        matches!(&refusal, GatewayRefusal::Guidance(said) if said.contains("puis reprendre")),
        "{refusal:?}"
    );
    discard_pending_revocation(&domain.path).expect_err("still kept");
    remote.open_refusal.set(None);
    open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .expect("the revocation round opens again");
    // Opened, the door says that Astra holds none.
    discard_pending_revocation(&domain.path).expect("nothing is left at Astra");
}

/// A record whose revocation Astra may hold: its campaign closed with no answer.
fn revocation_maybe_held(remote: &Remote, domain: &Domain) -> SignedGatewayRevocation {
    lost_revocation_answer(remote, domain);
    remote.install_replies.borrow_mut().push_back(409);
    *remote.install_cause.borrow_mut() = NOT_REVOKED_CAUSE.into();
    let at_expiry = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the record still waits");
    carry_revocation(remote, &domain.path, at_expiry, EXPIRES).expect_err("not applied yet");
    let kept = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the replacement waits");
    assert!(kept.revocation_may_be_held && kept.revocation.is_none());
    kept
}

/// During a `CA-PQ` overlap the replacement cannot be named, and the record is not discarded: the
/// gateway stays revocable without a replacement.
#[test]
fn a_replacement_kept_for_astra_does_not_keep_the_gateway_from_being_revoked() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    revocation_maybe_held(&remote, domain);
    let open = || {
        open_gateway_revocation(
            &remote,
            &domain.path,
            RevocationReasonChoice::Compromised,
            false,
            NOW,
        )
    };

    remote.open_refusal.set(Some(403));
    open().err().expect("Astra holds one");
    discard_pending_revocation(&domain.path).expect_err("the replacement is kept");

    remote.open_refusal.set(None);
    let mut opened = open().expect("Astra holds none");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    let signed = opened.sign_and_record(&domain.path, NOW).expect("signed");
    assert!(signed.replacement.is_none() && signed.revocation.is_some());
}

/// Astra delivers the revocation it held between the first look at the gateway and the opening:
/// the gateway awaits the kept replacement, and no second revocation takes its place.
#[test]
fn a_held_revocation_applied_during_the_opening_keeps_its_replacement() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    revocation_maybe_held(&remote, domain);
    remote.revoked_before_opening.set(true);
    let before = record_bytes(domain);

    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        false,
        NOW,
    )
    .err()
    .expect("refused");

    assert_eq!(refusal, GatewayRefusal::AlreadyRevoked);
    assert!(remote.called("open_revocation"));
    assert_eq!(record_bytes(domain), before, "the replacement is kept");
}

/// Signed under a `CA-PQ` whose overlap is over, the replacement is refused by the gateway: no
/// revocation names it, and nothing is left to keep it for.
#[test]
fn a_replacement_of_a_retired_anchor_is_neither_named_nor_kept() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    revocation_maybe_held(&remote, domain);
    rewrite_record(domain, |signed| {
        let decision = signed.replacement.as_mut().expect("replacement");
        let Some(TrustUpdateObject::GatewayIdentityTransition(transition)) =
            decision.result.objects.first_mut()
        else {
            panic!("a transition");
        };
        transition.ca_epoch += 1;
    });
    let touches = domain.touches();

    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .err()
    .expect("refused");

    assert!(
        matches!(&refusal, GatewayRefusal::Guidance(said) if said.contains("l'ancienne CA-PQ")),
        "{refusal:?}"
    );
    assert_eq!(domain.touches(), touches, "no key is touched");
    discard_pending_revocation(&domain.path).expect("nothing is left to keep it for");
}

/// While the overlap runs, the gateway still verifies under the outgoing anchor.
#[test]
fn a_replacement_of_the_outgoing_anchor_is_kept_during_the_overlap() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    revocation_maybe_held(&remote, domain);
    promoted(domain);

    discard_pending_revocation(&domain.path).expect_err("Astra may still apply its revocation");

    assert!(record_on_disk(domain));
}

/// A gateway revoked by another decision does not leave the revocation to sign.
#[test]
fn a_kept_replacement_the_gateway_does_not_await_is_the_dead_end() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let kept = revocation_maybe_held(&remote, domain);
    revoked_awaiting(&mut remote, Some(another_replacement()));

    let refusal = carry_revocation(&remote, &domain.path, kept, EXPIRES).expect_err("refused");

    assert_eq!(refusal, GatewayRefusal::ReplacementNotAwaited);
}

/// Astra held the revocation and applied it after its campaign: the resume installs the
/// replacement with no key.
#[test]
fn a_revocation_astra_applied_late_is_completed_by_its_replacement() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let kept = revocation_maybe_held(&remote, domain);
    let awaited = transition_of_record(&kept)
        .fingerprint()
        .expect("fingerprint");
    revoked_awaiting(&mut remote, Some(awaited));
    let touches = domain.touches();

    carry_revocation(&remote, &domain.path, kept, EXPIRES).expect("carried on");

    assert_eq!(domain.touches(), touches, "no key is touched");
    assert_eq!(remote.count("publish"), 1);
    assert!(!record_on_disk(domain));
}

/// A refusal that does not name the emergency-replacement rule proves nothing about the
/// revocation: the record is kept as it is, and the revocation is not dropped.
#[test]
fn a_probe_refused_for_another_reason_keeps_the_record_unchanged() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    lost_revocation_answer(&remote, domain);
    remote.install_replies.borrow_mut().push_back(409);
    *remote.install_cause.borrow_mut() = "la fenêtre de la transition est échue".into();
    let before = record_bytes(domain);
    let at_expiry = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the record still waits");

    let refusal = carry_revocation(&remote, &domain.path, at_expiry, EXPIRES)
        .expect_err("the gateway refused for another reason");

    assert!(
        matches!(&refusal, GatewayRefusal::GatewayRefused(cause) if cause.contains("fenêtre")),
        "{refusal:?}"
    );
    assert_eq!(
        record_bytes(domain),
        before,
        "the revocation is not dropped"
    );
}

#[test]
fn an_unreachable_probe_keeps_the_record_unchanged() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    lost_revocation_answer(&remote, domain);
    remote.install_replies.borrow_mut().push_back(500);
    let before = record_bytes(domain);
    let at_expiry = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the record still waits");
    let before_probe = record_bytes(domain);
    assert_eq!(before, before_probe);

    let refusal = carry_revocation(&remote, &domain.path, at_expiry, EXPIRES)
        .expect_err("the gateway did not answer");

    assert!(
        matches!(refusal, GatewayRefusal::Internal(_)),
        "{refusal:?}"
    );
    assert_eq!(record_bytes(domain), before, "nothing is dropped");
}

/// The replacement deposited, the revocation signed, and nothing deposited yet.
fn signed_revocation_after_replacement(
    remote: &Remote,
    domain: &Domain,
) -> SignedGatewayRevocation {
    let replacement = sign_replacement(remote, domain);
    carry_revocation(remote, &domain.path, replacement, NOW)
        .expect_err("the revocation is to sign");
    sign_revocation(remote, domain, true)
}

/// The gateway's view once Astra refused the revocation's deposit: revoked, awaiting `awaited`.
fn revoked_awaiting(remote: &mut Remote, awaited: Option<Fingerprint>) {
    remote.gateway.gateway_revoked = true;
    remote.gateway.gateway_awaited_replacement = awaited;
}

fn another_replacement() -> Fingerprint {
    Fingerprint::of(b"un autre remplacant")
}

#[test]
fn late_refusal_on_an_applied_revocation_carries_on() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let signed = signed_revocation_after_replacement(&remote, domain);
    let awaited = transition_of_record(&signed)
        .fingerprint()
        .expect("fingerprint");
    remote.submit_replies.borrow_mut().push_back(Err(409));
    revoked_awaiting(&mut remote, Some(awaited));

    // The gateway refuses the replacement once: the record shows the revocation applied.
    remote.install_replies.borrow_mut().push_back(409);
    carry_revocation(&remote, &domain.path, signed, NOW).expect_err("the installation is refused");
    let kept = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    assert!(
        kept.revocation_applied,
        "the gateway shows the revocation applied"
    );
    assert!(!kept.replacement_installed);

    carry_revocation(&remote, &domain.path, kept, NOW).expect("carried on");
    assert_eq!(
        remote.installed.borrow().len(),
        2,
        "installed on each attempt"
    );
    assert!(!record_on_disk(domain), "the record is cleared at the end");
}

#[test]
fn late_refusal_with_another_awaited_replacement_stops_at_impasse_a_before_installing() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let signed = signed_revocation_after_replacement(&remote, domain);
    remote.submit_replies.borrow_mut().push_back(Err(409));
    revoked_awaiting(&mut remote, Some(another_replacement()));

    let refusal = carry_revocation(&remote, &domain.path, signed, NOW)
        .expect_err("the gateway awaits another replacement");

    assert_eq!(refusal, GatewayRefusal::ReplacementNotAwaited);
    let kept = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    assert!(kept.revocation_applied, "the revocation is applied");
    assert!(!remote.called("install"), "no installation is tried");
}

#[test]
fn late_refusal_without_replacement_clears_the_record() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let signed = sign_revocation(&remote, domain, false);
    remote.submit_replies.borrow_mut().push_back(Err(409));
    revoked_awaiting(&mut remote, None);

    carry_revocation(&remote, &domain.path, signed, NOW).expect("the revocation applied");

    assert!(!record_on_disk(domain), "the record is cleared");
    assert!(
        !remote.called("install"),
        "there is no replacement to install"
    );
}

#[test]
fn late_refusal_on_a_serving_gateway_drops_the_revocation() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let signed = signed_revocation_after_replacement(&remote, domain);
    remote.submit_replies.borrow_mut().push_back(Err(409));

    let refusal = carry_revocation(&remote, &domain.path, signed, NOW)
        .expect_err("the gateway serves: the revocation is refused");

    assert!(
        matches!(refusal, GatewayRefusal::GatewayRefused(_)),
        "{refusal:?}"
    );
    let kept = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the replacement waits");
    assert!(kept.revocation.is_none(), "the revocation is dropped");
    assert!(!kept.revocation_applied);
}

#[test]
fn probe_unreachable_keeps_the_revocation() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let signed = signed_revocation_after_replacement(&remote, domain);
    remote.submit_replies.borrow_mut().push_back(Err(409));
    remote.gateway_unreachable.set(true);

    let refusal = carry_revocation(&remote, &domain.path, signed.clone(), NOW)
        .expect_err("the gateway cannot be read");

    assert_eq!(refusal, GatewayRefusal::Unreachable);
    assert_eq!(
        pending_revocation(&domain.path, NOW).expect("read"),
        Some(SignedGatewayRevocation {
            revocation_may_be_held: true,
            ..signed
        }),
        "the record only says that the revocation left"
    );
}

#[test]
fn carry_stops_at_impasse_a_before_installing() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    signed_revocation_after_replacement(&remote, domain);
    rewrite_record(domain, |signed| signed.revocation_applied = true);
    let signed = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    revoked_awaiting(&mut remote, Some(another_replacement()));
    let submits = remote.count("submit");

    let refusal = carry_revocation(&remote, &domain.path, signed, NOW)
        .expect_err("the gateway awaits another replacement");

    assert_eq!(refusal, GatewayRefusal::ReplacementNotAwaited);
    assert!(!remote.called("install"), "nothing is installed");
    assert_eq!(remote.count("submit"), submits, "nothing is deposited");
}

#[test]
fn expired_probe_stops_at_impasse_a_before_installing() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    lost_revocation_answer(&remote, domain);
    revoked_awaiting(&mut remote, Some(another_replacement()));
    let at_expiry = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the record still waits");

    let refusal = carry_revocation(&remote, &domain.path, at_expiry, EXPIRES)
        .expect_err("the gateway awaits another replacement");

    assert_eq!(refusal, GatewayRefusal::ReplacementNotAwaited);
    assert!(!remote.called("install"), "nothing is installed");
    let kept = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("the record waits");
    assert!(kept.revocation_applied, "the revocation is applied");
}

#[test]
fn the_replacement_round_carries_its_own_label() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    sign_replacement(&remote, &scenario.domain);
    assert_eq!(
        remote.reasons.borrow().as_slice(),
        ["Identité de remplacement de la gateway, avant sa révocation".to_string()],
    );
}

#[test]
fn an_overlap_end_already_past_names_no_date() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.overlap = Some(NOW - 1);

    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .err()
    .expect("refused");

    assert_eq!(refusal, GatewayRefusal::ReplacementAwaitsOverlap);
    assert!(!remote.called("open_identity"), "no campaign is opened");
    assert_eq!(domain.touches(), 0);
}

#[test]
fn rollback_is_refused_while_a_revocation_waits() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    sign_revocation(&remote, domain, false);

    remote.calls.borrow_mut().clear();

    let refusal = gateway_identity::open_rollback(&remote, &domain.path, 1, "motif", "Orion", NOW)
        .err()
        .expect("refused");

    assert_eq!(refusal, GatewayRefusal::RevocationPending);
    assert!(!remote.called("gateway"), "the gateway is not read");
}

#[test]
fn a_missing_expiry_refuses_before_a_key() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    *remote.expiries.borrow_mut() = Some(RevocationExpiries {
        tls_not_after: Some(TLS_NOT_AFTER),
        pq_not_after: None,
    });

    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Replaced,
        false,
        NOW,
    )
    .err()
    .expect("refused");

    assert!(
        matches!(refusal, GatewayRefusal::Guidance(_)),
        "{refusal:?}"
    );
    assert_eq!(domain.touches(), 0, "no key is touched");
    assert!(!remote.called("submit"));
    assert!(!record_on_disk(domain));
}

#[test]
fn during_a_ca_pq_overlap_the_revocation_follows_the_5c_anchor() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    // Astra serves the document as it was before the rotation, under the outgoing anchor.
    let served = served_document(domain);
    promoted(domain);
    let (outgoing, outgoing_epoch, _) = store::load(&domain.path)
        .expect("vault")
        .retained_outgoing_ca_pq_public()
        .expect("the outgoing key is kept");
    {
        let mut status = remote.status.borrow_mut();
        status.ca_fingerprint = outgoing.authority_fingerprint();
        status.ca_epoch = outgoing_epoch;
        status.served_credentials = Some(Box::new(served));
    }
    reset_touches(domain);
    // The second key is lost in the served document: the first one approves.
    let mut opened = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        false,
        NOW,
    )
    .expect("opened under the outgoing anchor");
    opened.approve(&domain.keys[0], NOW).expect("approved");
    let signed = opened.sign_and_record(&domain.path, NOW).expect("signed");

    let revocation = revocation_of(&signed);
    let TrustUpdateObject::CertificateRevocation(object) = &revocation.result.objects[0] else {
        panic!("a revocation");
    };
    assert_eq!(
        object.ca_epoch, outgoing_epoch,
        "signed under the outgoing epoch"
    );
    let trust_domain = handoff::identity_of(&domain.relay())
        .expect("identity")
        .trust_domain_id;
    object
        .verify(&outgoing, &trust_domain, outgoing_epoch, 0)
        .expect("verifies under the outgoing anchor, which the gateway holds as current");
}

#[test]
fn with_replacement_during_an_overlap_is_refused_before_any_key() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    promoted(domain);
    let (_, _, end) = store::load(&domain.path)
        .expect("vault")
        .retained_outgoing_ca_pq_public()
        .expect("the outgoing key is kept");
    remote.overlap = Some(end);
    reset_touches(domain);

    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .err()
    .expect("refused");

    assert_eq!(refusal, GatewayRefusal::ReplacementNotBefore(end));
    assert!(!remote.called("prepare_renewal"), "nothing is prepared");
    assert!(!remote.called("open_identity"), "no campaign is opened");
    assert_eq!(domain.touches(), 0);
    assert!(!record_on_disk(domain));
}

#[test]
fn a_revocation_naming_leaves_the_replacement_does_not_replace_is_refused() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    remote.revocation = revocation_campaign(domain, Fingerprint::of(b"une autre feuille"));
    let touches = domain.touches();

    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .err()
    .expect("refused");

    assert_eq!(refusal, GatewayRefusal::CampaignMismatch);
    assert_eq!(domain.touches(), touches, "no key is touched");
}

#[test]
fn a_recorded_replacement_is_deposited_once_and_replayed_without_a_key() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    let bytes = remote_bytes_of(&replacement);
    // The first answer is lost on the tunnel: the replacement is replayed.
    remote.submit_replies.borrow_mut().push_back(Err(500));
    let refusal =
        carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("the answer was lost");
    assert!(
        matches!(refusal, GatewayRefusal::Internal(_)),
        "{refusal:?}"
    );
    let kept = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    assert!(!kept.replacement.as_ref().expect("replacement").deposited);
    let touches = domain.touches();

    let refusal = carry_revocation(&remote, &domain.path, kept, NOW)
        .expect_err("the revocation is still to sign");

    assert_eq!(refusal, GatewayRefusal::RevocationToSign);
    assert_eq!(domain.touches(), touches, "the replay touches no key");
    let submitted = remote.submitted.borrow();
    assert_eq!(submitted.len(), 2);
    assert_eq!(
        remote_bytes(&submitted[1]),
        bytes,
        "the same bytes are sent again"
    );
}

/// The replacement deposited, the revocation not yet signed: the record a `RevocationToSign`
/// refusal leaves. Returns the record as the next call reads it.
fn deposited_replacement_to_sign(remote: &Remote, domain: &Domain) -> SignedGatewayRevocation {
    let replacement = sign_replacement(remote, domain);
    carry_revocation(remote, &domain.path, replacement, NOW)
        .expect_err("the revocation is to sign");
    pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the replacement waits")
}

#[test]
fn to_sign_record_installs_when_the_gateway_awaits_it() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let kept = deposited_replacement_to_sign(&remote, domain);
    let awaited = transition_of_record(&kept)
        .fingerprint()
        .expect("fingerprint");
    // Another path revoked the gateway, and it awaits exactly this replacement.
    revoked_awaiting(&mut remote, Some(awaited));
    let submits = remote.count("submit");

    carry_revocation(&remote, &domain.path, kept, NOW).expect("the replacement is installed");

    assert_eq!(remote.installed.borrow().len(), 1, "installed once");
    assert_eq!(
        remote.count("submit"),
        submits,
        "nothing is deposited again"
    );
    assert!(!record_on_disk(domain), "the record is cleared");
}

#[test]
fn to_sign_record_stays_to_sign_on_a_serving_gateway() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let kept = deposited_replacement_to_sign(&remote, domain);
    let before = record_bytes(domain);

    let refusal = carry_revocation(&remote, &domain.path, kept, NOW)
        .expect_err("the gateway serves: the revocation is still to sign");

    assert_eq!(refusal, GatewayRefusal::RevocationToSign);
    assert!(!remote.called("install"), "nothing is installed");
    assert_eq!(
        record_bytes(domain),
        before,
        "the record is unchanged, byte for byte"
    );
}

#[test]
fn to_sign_record_unreachable_view_is_untouched() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let kept = deposited_replacement_to_sign(&remote, domain);
    let before = record_bytes(domain);
    remote.gateway_unreachable.set(true);

    let refusal =
        carry_revocation(&remote, &domain.path, kept, NOW).expect_err("the gateway cannot be read");

    assert_eq!(refusal, GatewayRefusal::Unreachable);
    assert!(!remote.called("install"), "nothing is installed");
    assert_eq!(
        record_bytes(domain),
        before,
        "the record is unchanged, byte for byte"
    );
}

#[test]
fn an_expired_replacement_campaign_discards_the_record() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);

    let refusal = carry_revocation(&remote, &domain.path, replacement, EXPIRES)
        .expect_err("expired before the deposit");

    assert!(
        matches!(refusal, GatewayRefusal::Guidance(_)),
        "{refusal:?}"
    );
    assert!(
        !record_on_disk(domain),
        "the expired replacement is discarded"
    );
    assert!(!remote.called("submit"), "nothing is deposited late");
}

#[test]
fn a_definitive_refusal_without_replacement_clears_the_record() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let signed = sign_revocation(&remote, domain, false);
    remote.submit_replies.borrow_mut().push_back(Err(409));

    let refusal =
        carry_revocation(&remote, &domain.path, signed, NOW).expect_err("refused for good");
    assert!(
        matches!(refusal, GatewayRefusal::GatewayRefused(_)),
        "{refusal:?}"
    );
    assert!(!record_on_disk(domain), "nothing is left to finish");
    open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        false,
        NOW,
    )
    .expect("a new revocation opens");
}

#[test]
fn a_definitive_deposit_refusal_leaves_the_replacement_only() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    let signed = sign_revocation(&remote, domain, true);
    remote.submit_replies.borrow_mut().push_back(Err(409));

    let refusal =
        carry_revocation(&remote, &domain.path, signed, NOW).expect_err("refused for good");
    assert!(
        matches!(refusal, GatewayRefusal::GatewayRefused(_)),
        "{refusal:?}"
    );
    let kept = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the replacement waits");
    assert!(
        kept.revocation.is_none(),
        "the refused revocation is dropped"
    );
    assert!(kept.replacement.as_ref().expect("replacement").deposited);

    discard_pending_revocation(&domain.path).expect("discard allowed on a replacement-only record");
    assert!(!record_on_disk(domain));
}

#[test]
fn a_503_deposit_keeps_the_revocation_in_the_record() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    let signed = sign_revocation(&remote, domain, true);
    remote.submit_replies.borrow_mut().push_back(Err(503));

    let refusal = carry_revocation(&remote, &domain.path, signed, NOW).expect_err("unreachable");

    assert_eq!(refusal, GatewayRefusal::Unreachable);
    let kept = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    assert!(
        kept.revocation.is_some(),
        "the revocation stays for a retry"
    );
    assert!(!kept.revocation_applied);
}

#[test]
fn a_pending_record_of_either_gesture_blocks_the_other() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;

    // A renewal decision waits: no revocation opens.
    let mut renewal = open_renewal(&remote, &domain.path, renewal_options(), NOW).expect("opened");
    renewal.approve(&domain.keys[0], NOW).expect("approved");
    let decision = renewal.sign_and_record(&domain.path, NOW).expect("signed");
    assert_eq!(decision.kind, GatewayDecisionKind::Renewal);
    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        false,
        NOW,
    )
    .err()
    .expect("blocked");
    assert_eq!(refusal, GatewayRefusal::DecisionPending);
    gateway_identity::discard_pending(&domain.path).expect("discarded");

    // A revocation waits: no renewal opens, and no cancellation either.
    let replacement = sign_replacement(&remote, domain);
    assert!(replacement.replacement.is_some());
    let refusal = open_renewal(&remote, &domain.path, renewal_options(), NOW)
        .err()
        .expect("blocked");
    assert_eq!(refusal, GatewayRefusal::RevocationPending);
    let refusal = gateway_identity::open_abort(&remote, &domain.path, NOW)
        .err()
        .expect("blocked");
    assert_eq!(refusal, GatewayRefusal::RevocationPending);
}

fn renewal_options() -> RenewalOptions {
    RenewalOptions {
        rotate_tls: true,
        key_recovery: true,
        prepare_days: 7,
        overlap_days: 7,
        validity_days: 365,
    }
}

/// The public bytes of a signed result, as the deposit sends them.
fn remote_bytes(result: &AstraSignerResult) -> Vec<u8> {
    serde_json::to_vec(result).expect("serialized")
}

fn remote_bytes_of(signed: &SignedGatewayRevocation) -> Vec<u8> {
    remote_bytes(&signed.replacement.as_ref().expect("replacement").result)
}

/// The vault after a CA-PQ rotation: the outgoing key is kept until the overlap ends.
#[cfg(test)]
fn promoted(domain: &Domain) {
    let mut journal = domain.signed(crate::rotation_journal::RotationKind::CaPq);
    crate::rotation_journal::record_accepted(&domain.path, &mut journal).expect("accepted");
    crate::rotation_journal::apply_local(&domain.path, &mut journal).expect("applied");
    crate::rotation_journal::clear(&crate::rotation_journal::path_beside(&domain.path))
        .expect("cleared");
}

const REVOCATION_LEFT: &str =
    "la révocation de la gateway n'est pas finie : la reprendre pour la terminer. Rien n'a été jeté.";

/// Rewrites the record on disk, to set the flags a step would have left.
fn rewrite_record(domain: &Domain, edit: impl FnOnce(&mut SignedGatewayRevocation)) {
    let path = domain.path.parent().expect("parent").join(PENDING_FILE);
    let mut signed = pending_revocation(&domain.path, NOW)
        .expect("read")
        .expect("the record waits");
    edit(&mut signed);
    std::fs::write(&path, serde_json::to_vec_pretty(&signed).expect("json")).expect("written");
}

#[test]
fn an_applied_revocation_whose_replacement_is_not_installed_is_not_discarded() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    let signed = sign_revocation(&remote, domain, true);
    remote.install_replies.borrow_mut().push_back(409);
    carry_revocation(&remote, &domain.path, signed, NOW).expect_err("the install is refused");

    let refusal = discard_pending_revocation(&domain.path).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotDiscardable(REVOCATION_LEFT.into())
    );
    assert!(record_on_disk(domain), "the record is kept");
}

#[test]
fn an_unconfirmed_revocation_with_its_replacement_is_not_discarded() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    lost_revocation_answer(&remote, domain);

    let refusal = discard_pending_revocation(&domain.path).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotDiscardable(REVOCATION_LEFT.into())
    );
    assert!(record_on_disk(domain));
}

#[test]
fn an_unconfirmed_revocation_without_replacement_is_not_discarded() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let signed = sign_revocation(&remote, domain, false);
    remote.submit_replies.borrow_mut().push_back(Err(500));
    carry_revocation(&remote, &domain.path, signed, NOW).expect_err("the answer was lost");

    let refusal = discard_pending_revocation(&domain.path).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotDiscardable(REVOCATION_LEFT.into())
    );
    assert!(record_on_disk(domain));
}

#[test]
fn a_replacement_not_yet_deposited_is_discarded() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    sign_replacement(&remote, &scenario.domain);

    discard_pending_revocation(&scenario.domain.path).expect("discarded");

    assert!(!record_on_disk(&scenario.domain));
}

#[test]
fn a_deposited_replacement_without_revocation_is_discarded() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let replacement = sign_replacement(&remote, &scenario.domain);
    carry_revocation(&remote, &scenario.domain.path, replacement, NOW).expect_err("to sign");

    discard_pending_revocation(&scenario.domain.path).expect("discarded");

    assert!(!record_on_disk(&scenario.domain));
}

#[test]
fn a_probe_applied_revocation_whose_replacement_is_not_installed_is_not_discarded() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    rewrite_record(domain, |signed| signed.revocation_applied = true);

    let refusal = discard_pending_revocation(&domain.path).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotDiscardable(REVOCATION_LEFT.into())
    );
    assert!(record_on_disk(domain), "the replacement is kept");
}

#[test]
fn a_probe_applied_revocation_whose_replacement_is_published_is_discarded() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    rewrite_record(domain, |signed| {
        signed.revocation_applied = true;
        signed.replacement_installed = true;
        signed.replacement_published = true;
    });

    discard_pending_revocation(&domain.path).expect("discarded");

    assert!(!record_on_disk(domain));
}

#[test]
fn an_applied_revocation_without_replacement_is_discarded() {
    let scenario = Scenario::new(false);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    sign_revocation(&remote, domain, false);
    rewrite_record(domain, |signed| signed.revocation_applied = true);

    discard_pending_revocation(&domain.path).expect("discarded");

    assert!(!record_on_disk(domain));
}

#[test]
fn a_finished_replacement_is_discarded() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    sign_revocation(&remote, domain, true);
    rewrite_record(domain, |signed| {
        signed.revocation_applied = true;
        signed.replacement_installed = true;
        signed.replacement_published = true;
    });

    discard_pending_revocation(&domain.path).expect("discarded");

    assert!(!record_on_disk(domain));
}

#[test]
fn revocation_of_a_revoked_gateway_is_refused() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.gateway.gateway_revoked = true;

    let refusal = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        false,
        NOW,
    )
    .err()
    .expect("refused");

    assert_eq!(refusal, GatewayRefusal::AlreadyRevoked);
    assert!(!remote.called("open_revocation"), "no campaign is opened");
    assert!(!remote.called("open_identity"), "no campaign is opened");
    assert_eq!(domain.touches(), 0);
}

#[test]
fn replacement_carries_a_reused_request() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;

    remote.prepared.reused = true;
    let opened = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .expect("the replacement opens");
    assert!(opened.request_reused());

    remote.prepared.reused = false;
    let opened = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .expect("the replacement opens");
    assert!(!opened.request_reused());
}

#[test]
fn the_revocation_round_keeps_the_reused_flag_of_its_replacement() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.prepared.reused = true;

    let replacement = sign_replacement(&remote, domain);
    assert!(replacement.replacement_reused);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("to sign");
    let opened = open_gateway_revocation(
        &remote,
        &domain.path,
        RevocationReasonChoice::Compromised,
        true,
        NOW,
    )
    .expect("the revocation round opens");

    assert!(opened.request_reused());
}

#[test]
fn a_revocation_without_replacement_reports_no_reused_request() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    remote.prepared.reused = true;

    let opened = open_gateway_revocation(
        &remote,
        &scenario.domain.path,
        RevocationReasonChoice::Compromised,
        false,
        NOW,
    )
    .expect("the revocation opens");

    assert!(!opened.request_reused());
}

/// The sentence of a forced discard when the gateway awaits the record's replacement.
const AWAITED_REPLACEMENT: &str =
    "la gateway attend ce remplaçant : le reprendre pour l'installer. Rien n'a été jeté.";
/// The sentence of a forced discard when nothing shows the revocation is dead.
const STILL_POSSIBLE: &str =
    "cette décision peut encore aboutir : la reprendre. Rien n'a été jeté.";

#[test]
fn force_discard_with_no_record_is_ok() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);

    force_discard_pending_revocation(&remote, &scenario.domain.path).expect("nothing to discard");
}

#[test]
fn force_discard_refuses_the_awaited_replacement() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    let signed = sign_replacement(&remote, domain);
    let awaited = transition_of_record(&signed)
        .fingerprint()
        .expect("fingerprint");
    revoked_awaiting(&mut remote, Some(awaited));

    let refusal = force_discard_pending_revocation(&remote, &domain.path).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotForceDiscardable(AWAITED_REPLACEMENT.into())
    );
    assert!(record_on_disk(domain), "the record stays");
}

#[test]
fn force_discard_impasse_a_discards_the_record() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    sign_replacement(&remote, domain);
    revoked_awaiting(&mut remote, Some(another_replacement()));

    force_discard_pending_revocation(&remote, &domain.path).expect("discarded");

    assert!(!record_on_disk(domain));
}

#[test]
fn force_discard_on_a_revoked_gateway_without_replacement() {
    let scenario = Scenario::new(false);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    sign_revocation(&remote, domain, false);
    revoked_awaiting(&mut remote, None);

    force_discard_pending_revocation(&remote, &domain.path).expect("discarded");

    assert!(!record_on_disk(domain));
}

#[test]
fn force_discard_refuses_a_revocation_the_gateway_does_not_show() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    sign_replacement(&remote, domain);

    let refusal = force_discard_pending_revocation(&remote, &domain.path).expect_err("refused");

    assert_eq!(
        refusal,
        GatewayRefusal::NotForceDiscardable(STILL_POSSIBLE.into())
    );
    assert!(record_on_disk(domain), "the record stays");
}

#[test]
fn force_discard_discards_a_to_sign_record_the_gateway_does_not_await() {
    let scenario = Scenario::new(true);
    let mut remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    deposited_replacement_to_sign(&remote, domain);
    revoked_awaiting(&mut remote, Some(another_replacement()));

    force_discard_pending_revocation(&remote, &domain.path).expect("discarded");

    assert!(!record_on_disk(domain));
}

#[test]
fn force_discard_without_the_view_discards_nothing() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    sign_replacement(&remote, domain);
    remote.gateway_unreachable.set(true);

    let refusal = force_discard_pending_revocation(&remote, &domain.path).expect_err("refused");

    assert_eq!(refusal, GatewayRefusal::Unreachable);
    assert!(record_on_disk(domain), "the record stays");
}

/// The same for a replacement: its resume says that Astra may hold it.
#[test]
fn an_expired_unconfirmed_replacement_waits_for_its_resume_to_say_why() {
    let scenario = Scenario::new(true);
    let remote = Remote::new(&scenario);
    let domain = &scenario.domain;
    remote.lose_answer.set(true);
    let replacement = sign_replacement(&remote, domain);
    carry_revocation(&remote, &domain.path, replacement, NOW).expect_err("the answer was lost");

    let waiting = pending_revocation(&domain.path, EXPIRES)
        .expect("read")
        .expect("not dropped in silence");
    let said = carry_revocation(&remote, &domain.path, waiting, EXPIRES)
        .expect_err("expired")
        .to_string();

    assert!(said.contains("Astra a pu le recevoir"), "{said}");
    assert!(!record_on_disk(domain));
}
