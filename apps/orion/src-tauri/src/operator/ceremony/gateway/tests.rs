//! The gateway identity gestures, against the operator's finished domain and its scripted
//! gateway and Astra (the renewal's and the revocation's own remotes).
//!
//! The vault, the campaigns, the signatures and the record are production code. Simulated
//! here: the CTAP2 boundary (the keys) and the tunnel, through the operator's remotes.

use std::cell::Cell;
use std::sync::mpsc::channel;

use aether::certificates::encoding::{Fingerprint, Id16, WireGuardKey};
use aether::certificates::operator_session::{
    AstraManifest, GestureState, OperatorAction, OperatorStatus, Refusal,
};
use aether::certificates::status::{CampaignScope, CampaignTarget, CertificateKind};
use aether::certificates::transport::{OperatorOpened, SigningOperationState, TrustUpdateObject};
use aether_fido::authenticator::Authenticator;
use astra_operator::operations::fixtures::{gateway_key, operation, Domain, TestKey, EXPIRES, NOW};
use astra_operator::operations::gateway_identity::tests::{
    gateway_read, Remote as RenewalRemote, Scenario, ACTIVE_TLS,
};
use astra_operator::operations::gateway_identity::{self, GatewayIdentityRemote, GatewayRefusal};
use astra_operator::operations::gateway_revocation;
use astra_operator::operations::gateway_revocation::tests::Remote as RevocationRemote;
use astra_operator::operations::revocation::RevocationReasonChoice;
use astra_operator::tunnel::GatewayIdentityRead;

use super::super::Press;
use super::probe;
use super::{
    discard_waiting, force_discard_at, force_discard_waiting, page_sentence, run_with, Reach,
};
use crate::operator::rotations::{gateway_pending_of, Local, RotationsOverview};
use crate::operator::{GatewayGesture, GatewayTarget, Words};

const DAY: u64 = 86_400;

/// Nothing answers at this address: a tunnel to it reaches no Astra.
const NO_ONE_ANSWERS: &str = "http://127.0.0.1:1";

/// The sentence a waiting revocation with its replacement deposited answers with.
const REVOCATION_TO_SIGN: &str =
    "La révocation reste à signer : choisir « Révoquer la gateway ». Rien n'a été révoqué.";

/// What the operator does at each key the ceremony asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Touches the key, which is the domain's first.
    Keys,
    /// Abandons at the first key asked.
    CancelAtKey,
    /// Touches the first round's keys, and abandons at the second round's first key.
    CancelSecondRound,
}

/// Everything one run left behind.
struct Ran {
    outcome: Result<(), String>,
    statuses: Vec<OperatorStatus>,
    keys_connected: u32,
    /// The sentence the run stored for the page, if it stored one.
    words: Option<String>,
    /// Openings made, and openings dropped, by the run.
    openings: (usize, usize),
}

impl Ran {
    fn last(&self) -> &OperatorStatus {
        self.statuses.last().expect("a status")
    }

    /// The statuses that asked for a key, in order.
    fn awaiting_keys(&self) -> Vec<&OperatorStatus> {
        self.statuses
            .iter()
            .filter(|status| matches!(status.gesture, GestureState::AwaitingKey { .. }))
            .collect()
    }
}

/// The domain's first key, registered for the fixture's credential.
fn key(serial: u8) -> Box<dyn Authenticator> {
    let key = TestKey::new(serial);
    key.registered.set(true);
    Box::new(key)
}

fn target(peer: WireGuardKey) -> GatewayTarget {
    GatewayTarget {
        address: NO_ONE_ANSWERS.into(),
        peer_key: peer.to_base64(),
        own_key: None,
    }
}

fn renewal(rotate_tls: bool, key_recovery: bool) -> GatewayGesture {
    GatewayGesture::Renew {
        rotate_tls,
        key_recovery,
        prepare_days: 7,
        overlap_days: 7,
        validity_days: 365,
        in_chain: false,
    }
}

/// Drives one gesture through the ceremony, answering each key as `answer` says, at `now`.
fn drive(
    domain: &Domain,
    remote: &dyn GatewayIdentityRemote,
    peer: WireGuardKey,
    gesture: GatewayGesture,
    requested_by: &str,
    answer: Answer,
    now: u64,
) -> Ran {
    drive_under(
        domain,
        remote,
        peer,
        gesture,
        requested_by,
        answer,
        now,
        None,
    )
}

/// [`drive`], with the chain's held step the gesture may run under.
#[expect(
    clippy::too_many_arguments,
    reason = "test driver with the same parameters as the production entry point it stands for, so a test names the chain step and the answer it sets up"
)]
fn drive_under(
    domain: &Domain,
    remote: &dyn GatewayIdentityRemote,
    peer: WireGuardKey,
    gesture: GatewayGesture,
    requested_by: &str,
    answer: Answer,
    now: u64,
    chain: Option<OperatorOpened>,
) -> Ran {
    let (sender, received) = channel::<Press>();
    let connected = Cell::new(0_u32);
    let connect = |_owner: isize| -> Result<Box<dyn Authenticator>, (Refusal, String)> {
        connected.set(connected.get() + 1);
        Ok(key(1))
    };
    let clock = Cell::new(now);
    let now_of = || clock.get();
    let reach = Reach {
        remote,
        connect: &connect,
        now: &now_of,
    };
    let words: Words = Default::default();
    let mut statuses = Vec::new();
    probe::reset();
    let outcome = {
        let mut publish = |status: OperatorStatus| {
            if matches!(status.gesture, GestureState::AwaitingKey { .. }) {
                let revocation_round =
                    matches!(status.manifest, Some(AstraManifest::Revocation(_)));
                let action = match answer {
                    Answer::Keys => OperatorAction::Continue,
                    Answer::CancelAtKey => OperatorAction::Cancel,
                    Answer::CancelSecondRound if revocation_round => OperatorAction::Cancel,
                    Answer::CancelSecondRound => OperatorAction::Continue,
                };
                let _ = sender.send(Press {
                    action,
                    revision: status.revision,
                    owner: 0,
                    terms: None,
                });
            }
            statuses.push(status);
        };
        run_with(
            Id16::new([5; 16]).expect("id"),
            gesture,
            &target(peer),
            received,
            &mut publish,
            &domain.path,
            requested_by,
            &words,
            chain,
            &reach,
        )
    };
    let (made, dropped) = probe::counts();
    let words = words
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Ran {
        outcome,
        statuses,
        keys_connected: connected.get(),
        words,
        openings: (made, dropped),
    }
}

/// A gateway the domain's relay does not name.
fn other_gateway() -> WireGuardKey {
    WireGuardKey::from_bytes([9; 32])
}

/// A renewal whose installation the gateway refuses after the deposit: the record stays
/// waiting, and the refusal's sentence is kept for the page.
fn refused_install(scenario: &Scenario, remote: &RenewalRemote<'_>) -> Ran {
    remote.install_replies.borrow_mut().push_back(409);
    drive(
        &scenario.domain,
        remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    )
}

#[test]
fn renew_runs_to_published() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(ran.outcome, Ok(()));
    assert_eq!(ran.last().gesture, GestureState::Done);
    assert_eq!(ran.keys_connected, 1, "one key approves the renewal");
    assert!(remote.called("publish"), "the transition is published");
    assert_eq!(
        ran.openings,
        (1, 1),
        "the opening made is the opening dropped"
    );
    let asked = ran.awaiting_keys();
    assert!(
        matches!(asked[0].manifest, Some(AstraManifest::Campaign(_))),
        "the campaign is shown before the key is asked for"
    );
    assert!(
        gateway_identity::pending(&scenario.domain.path, NOW)
            .expect("read")
            .is_none(),
        "a published renewal clears its record"
    );
}

#[test]
fn a_reused_request_is_said_before_the_keys() {
    let scenario = Scenario::new(false);
    let mut reused = RenewalRemote::new(&scenario);
    reused.prepared.reused = true;
    let ran = drive(
        &scenario.domain,
        &reused,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    assert_eq!(ran.outcome, Ok(()));
    let asked = ran.awaiting_keys();
    assert!(
        asked[0].request_reused,
        "the first status asking for a key says the request was reused"
    );

    let fresh = RenewalRemote::new(&scenario);
    let ran = drive(
        &scenario.domain,
        &fresh,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    assert_eq!(ran.outcome, Ok(()));
    assert!(
        !ran.awaiting_keys()[0].request_reused,
        "a request prepared now is not said to be reused"
    );
}

#[test]
fn abort_runs_to_its_end() {
    let scenario = Scenario::new(false);
    let mut remote = RenewalRemote::new(&scenario);
    let renewed = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    renewed.outcome.expect("renewed");
    // The transition is staged on the gateway and not yet published: its cancellation is open.
    let transition = remote.installed.borrow()[0].clone();
    let epoch = transition.gateway_identity_epoch;
    remote.campaign = scenario.domain.campaign(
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
    );
    remote.staged = Some(transition.clone());
    remote.gateway = GatewayIdentityRead {
        now_unix: Some(NOW),
        gateway_identity_epoch: epoch,
        gateway_transition_pending: true,
        gateway_transition_published: false,
        gateway_activation_at: Some(transition.window.activation_at),
        ..gateway_read()
    };

    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Abort,
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(ran.outcome, Ok(()));
    assert_eq!(ran.last().gesture, GestureState::Done);
    assert_eq!(
        remote.aborted.borrow().len(),
        1,
        "the cancellation is installed"
    );
    assert!(remote.called("abort"));
    assert_eq!(ran.openings, (1, 1));
    assert!(
        gateway_identity::pending(&scenario.domain.path, NOW)
            .expect("read")
            .is_none(),
        "a finished cancellation clears its record"
    );
}

#[test]
fn rollback_names_this_workstation_as_requester() {
    let scenario = Scenario::new(false);
    let mut remote = RenewalRemote::new(&scenario);
    let renewed = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    renewed.outcome.expect("renewed");
    // The gateway holds the transition published, inside its overlap.
    let transition = remote.installed.borrow()[0].clone();
    let clock = NOW + 8 * DAY;
    remote.staged = Some(transition.clone());
    remote.gateway = GatewayIdentityRead {
        now_unix: Some(clock),
        gateway_identity_epoch: transition.gateway_identity_epoch,
        gateway_transition_pending: true,
        gateway_transition_published: true,
        gateway_activation_at: Some(transition.window.activation_at),
        ..gateway_read()
    };

    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Rollback {
            hours: 24,
            reason: "Retour arrière".into(),
        },
        "poste-1",
        Answer::Keys,
        clock,
    );

    assert_eq!(ran.outcome, Ok(()));
    let asked = ran.awaiting_keys();
    let Some(AstraManifest::Campaign(manifest)) = &asked[0].manifest else {
        panic!("the rollback's campaign is shown before its key");
    };
    assert_eq!(
        manifest.campaign.requested_by, "poste-1",
        "the campaign names this workstation as the requester"
    );
    assert_eq!(remote.rolled.borrow().len(), 1);
}

#[test]
fn revoke_with_replacement_publishes_two_key_rounds() {
    let scenario = Scenario::new(true);
    let remote = RevocationRemote::new(&scenario);
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Revoke {
            reason: RevocationReasonChoice::StolenOrLost,
            with_replacement: true,
            publication_confirmed: true,
        },
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(ran.outcome, Ok(()));
    assert_eq!(
        ran.keys_connected, 2,
        "two key rounds: replacement, then revocation"
    );
    assert_eq!(ran.last().gesture, GestureState::Done);
    assert_eq!(ran.openings, (2, 2));
    let asked = ran.awaiting_keys();
    assert_eq!(asked.len(), 2);
    assert!(matches!(
        asked[0].manifest,
        Some(AstraManifest::Campaign(_))
    ));
    // The second round shows the replacement's fingerprint: the document the gateway accepts.
    let Some(AstraManifest::Revocation(revocation)) = &asked[1].manifest else {
        panic!("the second round shows the revocation");
    };
    let installed = remote.installed.borrow();
    assert_eq!(installed.len(), 1, "the replacement is installed");
    assert_eq!(
        revocation.replacement_transition_fingerprint,
        Some(installed[0].fingerprint().expect("fingerprint")),
        "the second press shows the replacement transition's fingerprint"
    );
}

/// §10.2: the publication cannot be undone, so nothing opens before it is confirmed.
#[test]
fn a_replacement_revocation_without_the_publication_confirmed_is_refused() {
    let scenario = Scenario::new(true);
    let remote = RevocationRemote::new(&scenario);
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Revoke {
            reason: RevocationReasonChoice::StolenOrLost,
            with_replacement: true,
            publication_confirmed: false,
        },
        "",
        Answer::Keys,
        NOW,
    );

    let refused = ran.outcome.expect_err("refused");
    assert!(refused.contains("irréversible"), "{refused}");
    assert_eq!(ran.keys_connected, 0);
    assert!(remote.calls().is_empty(), "nothing is asked of Astra");
}

#[test]
fn resume_without_a_record_does_nothing() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Resume,
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(ran.outcome, Ok(()));
    assert_eq!(ran.last().gesture, GestureState::Done);
    assert!(
        remote.calls().is_empty(),
        "nothing is asked of the gateway or Astra"
    );
    assert_eq!(ran.keys_connected, 0);
}

#[test]
fn resume_applies_a_waiting_renewal() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let first = refused_install(&scenario, &remote);
    assert!(first.outcome.is_err());

    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Resume,
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(ran.outcome, Ok(()));
    assert_eq!(
        ran.keys_connected, 0,
        "a waiting renewal is carried with no key"
    );
    // The fake records the refused attempt too: the resume's install is the second.
    assert_eq!(remote.installed.borrow().len(), 2);
    assert!(remote.called("publish"));
    assert!(gateway_identity::pending(&scenario.domain.path, NOW)
        .expect("read")
        .is_none());
}

#[test]
fn resume_applies_a_signed_revocation_whose_apply_was_lost() {
    let scenario = Scenario::new(true);
    let remote = RevocationRemote::new(&scenario);
    // The replacement is accepted; the revocation's deposit answer is lost.
    remote
        .submit_replies
        .borrow_mut()
        .push_back(Ok(SigningOperationState::Approved));
    remote.submit_replies.borrow_mut().push_back(Err(500));
    let first = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Revoke {
            reason: RevocationReasonChoice::StolenOrLost,
            with_replacement: true,
            publication_confirmed: true,
        },
        "",
        Answer::Keys,
        NOW,
    );
    assert!(first.outcome.is_err(), "the lost answer ends the gesture");
    assert!(
        remote.installed.borrow().is_empty(),
        "nothing is installed yet"
    );

    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Resume,
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(ran.outcome, Ok(()));
    assert_eq!(
        ran.keys_connected, 0,
        "the signed revocation is deposited with no key"
    );
    assert_eq!(
        remote.installed.borrow().len(),
        1,
        "the replacement follows the revocation"
    );
    assert!(gateway_identity::pending(&scenario.domain.path, NOW)
        .expect("read")
        .is_none());
}

#[test]
fn resume_of_a_revocation_to_sign_reads_the_view_and_says_so() {
    let scenario = Scenario::new(true);
    let remote = RevocationRemote::new(&scenario);
    // The replacement is deposited; the operator cancels before signing the revocation.
    let stopped = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Revoke {
            reason: RevocationReasonChoice::StolenOrLost,
            with_replacement: true,
            publication_confirmed: true,
        },
        "",
        Answer::CancelSecondRound,
        NOW,
    );
    assert_eq!(stopped.outcome, Ok(()));
    let calls_before = remote.calls().len();

    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Resume,
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(ran.outcome, Err(REVOCATION_TO_SIGN.to_string()));
    assert_eq!(ran.last().refusal, Some(Refusal::RevocationToSign));
    assert_eq!(ran.words.as_deref(), Some(REVOCATION_TO_SIGN));
    assert_eq!(
        remote.calls()[calls_before..].to_vec(),
        vec!["gateway"],
        "the view is read, and nothing else is called"
    );
    assert_eq!(ran.keys_connected, 0);
    assert!(remote.installed.borrow().is_empty(), "nothing is revoked");
}

/// The replacement is deposited, and another path revoked the gateway with it: the resume
/// installs the replacement with no key, and no revocation is signed.
#[test]
fn resume_installs_a_replacement_the_gateway_already_awaits() {
    let scenario = Scenario::new(true);
    let mut remote = RevocationRemote::new(&scenario);
    let stopped = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Revoke {
            reason: RevocationReasonChoice::StolenOrLost,
            with_replacement: true,
            publication_confirmed: true,
        },
        "",
        Answer::CancelSecondRound,
        NOW,
    );
    assert_eq!(stopped.outcome, Ok(()));
    let record = gateway_revocation::pending_revocation(&scenario.domain.path, NOW)
        .expect("read")
        .expect("the replacement waits");
    let awaited = match record
        .replacement
        .as_ref()
        .expect("replacement")
        .result
        .objects
        .first()
    {
        Some(TrustUpdateObject::GatewayIdentityTransition(transition)) => {
            transition.fingerprint().expect("fingerprint")
        }
        _ => panic!("the replacement is a transition"),
    };
    remote.gateway.gateway_revoked = true;
    remote.gateway.gateway_awaited_replacement = Some(awaited);

    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Resume,
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(ran.outcome, Ok(()));
    assert_eq!(
        ran.keys_connected, 0,
        "the replacement is installed with no key"
    );
    assert_eq!(remote.installed.borrow().len(), 1, "installed once");
    assert!(
        gateway_revocation::pending_revocation(&scenario.domain.path, NOW)
            .expect("read")
            .is_none(),
        "the record is cleared"
    );
}

#[test]
fn another_domains_gateway_is_never_touched() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let ran = drive(
        &scenario.domain,
        &remote,
        other_gateway(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );

    assert!(ran.outcome.is_err());
    assert_eq!(ran.last().refusal, Some(Refusal::HandoffMismatch));
    assert!(
        remote.calls().is_empty(),
        "no call reaches the other domain's gateway"
    );
    assert_eq!(ran.keys_connected, 0);
    assert_eq!(ran.openings, (0, 0), "the guard refuses before any opening");
}

#[test]
fn opened_is_erased_on_every_exit() {
    // Through the approval and the publication.
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let approved = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    assert_eq!(approved.outcome, Ok(()));
    assert_eq!(approved.openings.0, 1, "the approval made an opening");
    assert_eq!(approved.openings.0, approved.openings.1);

    // Out at the first key, which the operator cancels after the opening is held.
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let cancelled = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::CancelAtKey,
        NOW,
    );
    assert!(cancelled.outcome.is_ok());
    assert!(
        !remote.called("install"),
        "a cancelled approval installs nothing"
    );
    assert_eq!(cancelled.openings.0, cancelled.openings.1);

    // Out after the opening is signed and deposited, when the gateway refuses the install.
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let refused = refused_install(&scenario, &remote);
    assert!(refused.outcome.is_err());
    assert_eq!(
        refused.openings.0, 1,
        "the refused install follows an opening"
    );
    assert_eq!(refused.openings.0, refused.openings.1);

    // Out of the guard, before any opening: nothing made, nothing to drop.
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let guarded = drive(
        &scenario.domain,
        &remote,
        other_gateway(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    assert_eq!(guarded.openings, (0, 0));
}

#[test]
fn overview_reads_the_gateway_fields() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let ran = refused_install(&scenario, &remote);
    assert!(ran.outcome.is_err());

    let view = gateway_pending_of(&scenario.domain.path, NOW).expect("a decision waits");
    assert_eq!(view.kind, "decision");
    assert_eq!(view.decision_kind.as_deref(), Some("renewal"));
    assert!(!view.installed && !view.published);
    assert!(!view.revocation_to_sign);

    let local = Local {
        gateway_pending: Some(view),
        ..Local::default()
    };
    let overview = RotationsOverview::assemble(
        true,
        orion_core::operator_rotations::Reach::Unreachable,
        orion_core::operator_rotations::Reach::Unreachable,
        orion_core::operator_rotations::Reach::Unreachable,
        orion_core::operator_rotations::Reach::Unreachable,
        local,
    );
    let shown = serde_json::to_value(overview).expect("json");
    assert_eq!(shown["gatewayPending"]["kind"], "decision");
    assert_eq!(shown["gatewayPending"]["decision_kind"], "renewal");
}

#[test]
fn discard_drops_the_waiting_record() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let ran = refused_install(&scenario, &remote);
    assert!(ran.outcome.is_err());
    assert!(gateway_identity::pending(&scenario.domain.path, NOW)
        .expect("read")
        .is_some());

    discard_waiting(&scenario.domain.path).expect("discarded");

    assert!(gateway_identity::pending(&scenario.domain.path, NOW)
        .expect("read")
        .is_none());
}

#[test]
fn a_refusal_after_the_deposit_keeps_its_sentence_for_the_page() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let ran = refused_install(&scenario, &remote);
    let message = ran.outcome.expect_err("refused");
    assert_eq!(ran.words.as_deref(), Some(message.as_str()));
    assert!(!message.is_empty());
}

/// An internal failure carries its detail, paths included: the page reads a fixed sentence.
#[test]
fn an_internal_failure_shows_a_fixed_sentence_and_no_path() {
    let detail =
        "écriture de /home/operateur/.helios/vault/gateway-pending.json : permission refusée";
    let page = page_sentence(&GatewayRefusal::Internal(detail.to_string()));
    assert_eq!(
        page,
        "Erreur interne d'Orion ; le détail est dans le journal."
    );
    assert!(!page.contains("/home"));
    // A guidance sentence and the other refusals keep their own sentence.
    assert_eq!(
        page_sentence(&GatewayRefusal::Guidance(
            "Reprendre la préparation.".into()
        )),
        "Reprendre la préparation."
    );
    assert_eq!(
        page_sentence(&GatewayRefusal::NothingToAbort),
        GatewayRefusal::NothingToAbort.to_string()
    );
}

/// A guidance sentence written for the operator reaches the page verbatim, end to end: a
/// publication the gateway did not confirm ends the ceremony on it.
#[test]
fn a_guidance_sentence_reaches_the_page_verbatim() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    remote.publish_replies.borrow_mut().push_back(Ok(false));
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    let message = ran.outcome.expect_err("not confirmed");
    assert_eq!(
        message,
        "la gateway n'a pas confirmé la relève : reprendre pour la lui demander à nouveau."
    );
    assert_eq!(ran.words.as_deref(), Some(message.as_str()));
}

/// An internal failure that names the vault's path ends the ceremony on the fixed sentence,
/// and neither the page's words nor the outcome carry the path.
#[test]
fn an_internal_failure_in_a_ceremony_hides_its_path() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    // The vault is gone: opening it fails with a context that names its path.
    std::fs::remove_file(&scenario.domain.path).expect("vault removed");
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    let message = ran.outcome.expect_err("internal failure");
    assert_eq!(
        message,
        "Erreur interne d'Orion ; le détail est dans le journal."
    );
    assert_eq!(ran.words.as_deref(), Some(message.as_str()));
    let directory = scenario
        .domain
        .path
        .parent()
        .expect("parent")
        .to_string_lossy()
        .to_string();
    assert!(!message.contains(&directory), "{message}");
}

#[test]
fn a_discard_refused_by_the_record_reaches_the_page() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    // The renewal is installed, and the publication is refused: only « Reprendre » can finish it.
    remote.publish_replies.borrow_mut().push_back(Err(409));
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    assert!(ran.outcome.is_err());

    let page = discard_waiting(&scenario.domain.path).expect_err("refused");

    assert_eq!(
        page,
        "la décision est installée sur la gateway mais pas encore publiée : la reprendre pour la publier. Rien n'a été jeté."
    );
    assert!(gateway_identity::pending(&scenario.domain.path, NOW)
        .expect("read")
        .is_some());
}

/// The term bound and the revoked refusals reach the page as their own sentence, never as the
/// internal failure.
#[test]
fn the_term_and_revocation_refusals_reach_the_page_as_sentences() {
    for refusal in [
        GatewayRefusal::TermsOutOfRange,
        GatewayRefusal::Revoked,
        GatewayRefusal::AlreadyRevoked,
    ] {
        let page = page_sentence(&refusal);
        assert_eq!(page, refusal.to_string());
        assert!(page.ends_with("Rien n'a été signé."), "{page}");
        assert!(!page.starts_with("Erreur interne"), "{page}");
    }
}

/// The forced discard goes through the tunnel's view: a gateway revoked for good proves the
/// waiting renewal has no way out, and the record is dropped.
#[test]
fn force_discard_goes_through_the_tunnel() {
    let scenario = Scenario::new(false);
    let mut remote = RenewalRemote::new(&scenario);
    let first = refused_install(&scenario, &remote);
    assert!(first.outcome.is_err());
    remote.gateway.gateway_revoked = true;

    force_discard_waiting(&remote, &scenario.domain.path).expect("discarded");

    assert!(gateway_identity::pending(&scenario.domain.path, NOW)
        .expect("read")
        .is_none());
}

/// A forced discard the gateway's view does not prove dead reaches the page as its sentence,
/// and the record stays.
#[test]
fn force_discard_refusal_reaches_the_page_as_is() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let first = refused_install(&scenario, &remote);
    assert!(first.outcome.is_err());

    let page = force_discard_waiting(&remote, &scenario.domain.path).expect_err("refused");

    assert!(page.ends_with("Rien n'a été jeté."), "{page}");
    assert!(!page.starts_with("Erreur interne"), "{page}");
    assert!(gateway_identity::pending(&scenario.domain.path, NOW)
        .expect("read")
        .is_some());
}

/// The pending view names the replacement of a revocation, and says for a decision whether
/// Astra refused its publication. The refusal's text never reaches the view.
#[test]
fn pending_view_names_the_replacement_and_the_refused_publication() {
    // A revocation whose replacement is deposited and not yet signed.
    let scenario = Scenario::new(true);
    let remote = RevocationRemote::new(&scenario);
    let stopped = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::Revoke {
            reason: RevocationReasonChoice::StolenOrLost,
            with_replacement: true,
            publication_confirmed: true,
        },
        "",
        Answer::CancelSecondRound,
        NOW,
    );
    assert_eq!(stopped.outcome, Ok(()));
    let asked = stopped.awaiting_keys();
    let Some(AstraManifest::Revocation(revocation)) = &asked.last().expect("a round").manifest
    else {
        panic!("the second round shows the revocation");
    };
    let expected = revocation
        .replacement_transition_fingerprint
        .expect("a replacement")
        .to_hex();

    let view = gateway_pending_of(&scenario.domain.path, NOW).expect("a revocation waits");
    assert_eq!(view.kind, "revocation");
    assert_eq!(
        view.replacement_fingerprint.as_deref(),
        Some(expected.as_str())
    );
    assert!(!view.publication_refused, "a revocation has no publication");

    // A decision whose publication Astra refused for good.
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    remote.publish_replies.borrow_mut().push_back(Err(409));
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        renewal(false, false),
        "",
        Answer::Keys,
        NOW,
    );
    assert!(ran.outcome.is_err());

    let view = gateway_pending_of(&scenario.domain.path, NOW).expect("a decision waits");
    assert_eq!(view.kind, "decision");
    assert!(view.publication_refused);
    assert_eq!(view.replacement_fingerprint, None);
    let shown = serde_json::to_value(&view).expect("json");
    assert_eq!(shown["publication_refused"], true);
    assert!(shown["replacement_fingerprint"].is_null());
}

/// A forced discard is no ceremony: it refuses internally, like an ordinary discard, before
/// any call or key.
#[test]
fn force_discard_is_no_ceremony() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let ran = drive(
        &scenario.domain,
        &remote,
        gateway_key(),
        GatewayGesture::ForceDiscard,
        "",
        Answer::Keys,
        NOW,
    );

    assert_eq!(
        ran.outcome,
        Err("jeter une décision en attente ne se fait pas en cérémonie".to_string())
    );
    assert_eq!(ran.last().refusal, Some(Refusal::Internal));
    assert!(remote.calls().is_empty(), "nothing is asked of the gateway");
    assert_eq!(ran.keys_connected, 0);
}

/// A forced discard through the connected gateway never asks another domain's gateway: the
/// relay names another peer, so the record stays and nothing is called.
#[test]
fn force_discard_refuses_another_domains_gateway() {
    let scenario = Scenario::new(false);
    let mut remote = RenewalRemote::new(&scenario);
    let first = refused_install(&scenario, &remote);
    assert!(first.outcome.is_err());
    // The view would clear the record, if it were asked.
    remote.gateway.gateway_revoked = true;
    let calls_before = remote.calls().len();

    let page = force_discard_at(&target(other_gateway()), &remote, &scenario.domain.path)
        .expect_err("another domain's gateway");

    assert_eq!(
        page,
        "la gateway jointe n'est pas celle que le relais du domaine désigne"
    );
    assert_eq!(remote.calls().len(), calls_before, "nothing is asked");
    assert!(gateway_identity::pending(&scenario.domain.path, NOW)
        .expect("read")
        .is_some());
}

/// The campaign the chain opened for the gateway, as the chain's own step holds it.
fn held_step(remote: &RenewalRemote<'_>, scope: CampaignScope) -> OperatorOpened {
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

/// The renewal of the gateway under the chain's own step: the step's campaign is the one
/// the renewal signs, and no campaign is opened.
#[test]
fn renew_in_chain_uses_the_held_campaign() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let held = held_step(&remote, CampaignScope::GatewayIdentity);
    let gesture = GatewayGesture::Renew {
        rotate_tls: false,
        key_recovery: false,
        prepare_days: 7,
        overlap_days: 7,
        validity_days: 365,
        in_chain: true,
    };

    let ran = drive_under(
        &scenario.domain,
        &remote,
        gateway_key(),
        gesture,
        "",
        Answer::Keys,
        NOW,
        Some(held),
    );

    assert_eq!(ran.outcome, Ok(()));
    assert_eq!(ran.last().gesture, GestureState::Done);
    assert!(
        !remote.called("open_campaign"),
        "the chain's campaign is the one signed"
    );
    assert!(
        remote.called("fetch_campaign"),
        "the held campaign is fetched"
    );
    assert!(remote.called("publish"), "the transition is published");
}

/// A renewal under the chain with no held step is refused before any key, with the sentence
/// that names what happened.
#[test]
fn renew_in_chain_without_a_held_step_is_refused_before_any_key() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let gesture = GatewayGesture::Renew {
        rotate_tls: false,
        key_recovery: false,
        prepare_days: 7,
        overlap_days: 7,
        validity_days: 365,
        in_chain: true,
    };

    let ran = drive_under(
        &scenario.domain,
        &remote,
        gateway_key(),
        gesture,
        "",
        Answer::Keys,
        NOW,
        None,
    );

    let sentence =
        "La campagne de l'étape n'est plus connue d'Orion : rouvrir l'étape après son échéance.";
    assert_eq!(ran.outcome, Err(sentence.to_string()));
    assert_eq!(ran.words.as_deref(), Some(sentence));
    assert_eq!(ran.keys_connected, 0, "no key is reached");
    assert!(!remote.called("open_campaign"), "no campaign is opened");
}

/// A held step of another scope than the gateway's identity is refused the same way: the
/// renewal cannot sign a campaign of another family.
#[test]
fn renew_in_chain_refuses_a_held_step_of_another_scope() {
    let scenario = Scenario::new(false);
    let remote = RenewalRemote::new(&scenario);
    let held = held_step(&remote, CampaignScope::FleetLeafs);
    let gesture = GatewayGesture::Renew {
        rotate_tls: false,
        key_recovery: false,
        prepare_days: 7,
        overlap_days: 7,
        validity_days: 365,
        in_chain: true,
    };

    let ran = drive_under(
        &scenario.domain,
        &remote,
        gateway_key(),
        gesture,
        "",
        Answer::Keys,
        NOW,
        Some(held),
    );

    let sentence =
        "La campagne de l'étape n'est plus connue d'Orion : rouvrir l'étape après son échéance.";
    assert_eq!(ran.outcome, Err(sentence.to_string()));
    assert_eq!(ran.keys_connected, 0, "no key is reached");
    assert!(
        !remote.called("fetch_campaign"),
        "nothing of the campaign is read"
    );
}
