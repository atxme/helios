//! Revoking the gateway's identity, with or without its emergency replacement (spec §7.1,
//! lot 6b).
//!
//! # Why the replacement is deposited before the revocation is signed
//!
//! Astra consumes one gateway campaign by its deposit before the next one opens (§7.1,
//! step 2). So the replacement is signed and recorded first, deposited with no key, and only
//! then is the revocation's campaign opened and signed. The revocation names the replacement's
//! fingerprint, read from the signed transition and not typed.
//!
//! # Why the record is written before the first deposit
//!
//! [`OpenedGatewayRevocation::sign_and_record`] writes `pending-gateway-revocation.json` as soon
//! as the replacement is signed. A deposit whose answer was lost is sent again with the same
//! bytes and no key, as long as the campaign's window lasts. The
//! revocation joins the record once it is signed, and a step that needs a key says so.
//!
//! # Why the revocation is applied before the replacement is installed
//!
//! The gateway takes an emergency replacement only for a revoked identity awaiting exactly that
//! document (`state/gateway_identity.rs`, `install_transition`). [`carry_revocation`] keeps the
//! same order, so a refusal of the installation says why.
//!
//! # Which anchor each part is checked under
//!
//! The revocation follows the lot 5c rule ([`select_anchor`]): the anchor Astra checks, which is
//! the outgoing `CA-PQ` during an overlap. The replacement is verified by the gateway under the
//! key it holds as current (`state/gateway_identity.rs`, `install_transition`, which calls
//! `transition.verify(&self.current_ca_public_key, ...)`), and that is the outgoing key until the
//! overlap ends (`promote_ca_if_due`). The vault signs a transition only with its current key
//! (`signing/gateway.rs`, `sign_gateway_transition`), so no vault anchor fits during an overlap:
//! the replacement is refused with [`GatewayRefusal::ReplacementNotBefore`] before any key, and the
//! revocation without replacement stays open.

use std::path::Path;

use aether::certificates::encoding::{Fingerprint, MlDsa87PublicKey};
use aether::certificates::gateway::GatewayIdentityTransition;
use aether::certificates::operator_session::{AstraManifest, RevocationManifest};
use aether::certificates::revocation::{RevocationReason, RevocationScope};
use aether::certificates::transport::{OperatorOpenAction, OperatorOpenRequest, TrustUpdateObject};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::authenticator::Authenticator;
use crate::handoff::{self, DomainHandoff};
use crate::operations::campaign_result;
use crate::operations::gateway_identity::{
    self, before_signing, bound_to_domain, deposit_result, internal, open_renewal_as,
    refused_by_gateway, refused_publication, transition_of, unreachable_or_internal,
    GatewayIdentityRemote, GatewayRefusal, OpenedGatewayRenewal, RenewalOptions,
    SignedGatewayDecision, CAMPAIGN_WINDOW_SECS, FORCE_STILL_POSSIBLE, REQUESTED_BY,
};
use crate::operations::keys::{approve_one, KeyStep, ValidatedKeys};
use crate::operations::revocation::{
    select_anchor, RevocationReasonChoice, RevocationRefusal, SelectedAnchor, SignedRevocation,
};
use crate::operations::rotation::ensure_same_vault;
use crate::origin::CampaignRequest;
use crate::signing::{
    sign_revocation, CampaignApprovalSession, DomainIdentity, RevocationAnchor, RevocationDecision,
};
use crate::tunnel::TunnelRefusal;
use crate::vault::AuthorityVault;

/// The name of the record, beside the vault.
const PENDING_FILE: &str = "pending-gateway-revocation.json";

/// The terms of the emergency replacement: the signer's defaults for a gateway transition.
/// Both leaves are revoked, so the TLS leaf is replaced too (`rotate_tls`), and the key is the
/// one the gateway holds (`key_recovery`: the revoked identity signs nothing for its successor).
/// The windows are inert on the gateway, which installs the replacement at once.
const REPLACEMENT_TERMS: RenewalOptions = RenewalOptions {
    rotate_tls: true,
    key_recovery: true,
    prepare_days: 7,
    overlap_days: 7,
    validity_days: 365,
};

/// The campaign label of the replacement round, which the operator reads on the door's screen.
const REPLACEMENT_LABEL: &str = "Identité de remplacement de la gateway, avant sa révocation";

/// What the gateway revocation has done so far, as the record holds it. Public: it is the
/// record the resume reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGatewayRevocation {
    /// The emergency transition the revocation names, when there is one. Its `deposited` flag
    /// says whether Astra holds it.
    pub replacement: Option<SignedGatewayDecision>,
    /// The revocation, once signed. Absent while only the replacement is recorded: the
    /// revocation's campaign opens after the replacement's deposit.
    pub revocation: Option<SignedRevocation>,
    /// Astra relayed the revocation to the gateway.
    pub revocation_applied: bool,
    /// The gateway holds the replacement.
    pub replacement_installed: bool,
    /// Astra serves the replacement to the workstations. Irreversible.
    #[serde(default)]
    pub replacement_published: bool,
    /// The publication was refused for good, by Astra or by the gateway on the way to it, and
    /// why. A transient refusal or an unreachable gateway leaves it unset, as for a renewal.
    #[serde(default)]
    pub publication_refused: Option<String>,
    /// The replacement's request was one the gateway had prepared already and returned unchanged.
    /// Kept so the revocation's round, opened later, still reports it.
    #[serde(default)]
    pub replacement_reused: bool,
    /// A signed revocation left for Astra and its outcome is unknown. Astra relays what it holds
    /// to the gateway by itself (spec §10.2), even once the campaign is over: the replacement the
    /// revocation names is then the only one the gateway will take, and it is not discarded.
    /// Astra opening another revocation says that it holds none.
    #[serde(default)]
    pub revocation_may_be_held: bool,
}

/// A gateway revocation opened on its current round: the replacement's campaign, or the
/// revocation's. With a replacement there are two rounds, each with its own approval.
pub struct OpenedGatewayRevocation {
    stage: Stage,
}

enum Stage {
    /// The replacement's campaign: the transition is signed here.
    Replacement(Box<OpenedGatewayRenewal>),
    /// The revocation's campaign, with the keys proved so far.
    Revocation(Box<OpenedRevocation>),
}

/// The revocation's campaign, verified, and the session its approvals go into.
struct OpenedRevocation {
    keys: ValidatedKeys,
    campaign: Box<CampaignRequest>,
    anchor: RevocationAnchor,
    identity: DomainIdentity,
    anchor_key: MlDsa87PublicKey,
    tls_not_after: u64,
    pq_not_after: u64,
    reason: RevocationReason,
    /// The label the operator reads for the reason, as the manifest names it.
    reason_label: &'static str,
    approval: CampaignApprovalSession,
    /// The replacement the revocation names, deposited and recorded beside it.
    replacement: Option<SignedGatewayDecision>,
    /// Whether the replacement's request was reused, as the record holds it.
    reused: bool,
}

/// Opens the revocation of the gateway, or refuses it. Nothing before a key is asked for can
/// be refused after it.
///
/// With `with_replacement`, the first call opens the replacement's round; once that is
/// deposited, a second call opens the revocation's round. `reason` is the revocation's, and
/// it is read on the round that signs the revocation.
pub fn open_gateway_revocation(
    remote: &dyn GatewayIdentityRemote,
    vault_path: &Path,
    reason: RevocationReasonChoice,
    with_replacement: bool,
    now: u64,
) -> Result<OpenedGatewayRevocation, GatewayRefusal> {
    if gateway_identity::pending(vault_path, now)
        .map_err(internal)?
        .is_some()
    {
        return Err(GatewayRefusal::DecisionPending);
    }
    let Some(record) = pending_revocation(vault_path, now).map_err(internal)? else {
        return if with_replacement {
            open_replacement(remote, vault_path, now)
        } else {
            open_revocation(remote, vault_path, reason, None, now)
        };
    };
    // Only the revocation is left, and the replacement is deposited: the second round.
    match record.replacement {
        Some(replacement)
            if with_replacement && record.revocation.is_none() && replacement.deposited =>
        {
            let reused = record.replacement_reused;
            open_revocation(remote, vault_path, reason, Some((replacement, reused)), now)
        }
        // The replacement cannot be named (a `CA-PQ` overlap refuses it) nor discarded while Astra
        // may hold a revocation: the gateway stays revocable without it. The door opens only if
        // Astra holds none, and the signed record then takes this one's place.
        Some(_)
            if !with_replacement
                && record.revocation.is_none()
                && !record.revocation_applied
                && record.revocation_may_be_held =>
        {
            open_revocation(remote, vault_path, reason, None, now)
        }
        _ => Err(GatewayRefusal::RevocationAlreadyOpen),
    }
}

impl OpenedGatewayRevocation {
    /// How many credentials approve the current round's campaign.
    pub fn required_credentials(&self) -> u8 {
        match &self.stage {
            Stage::Replacement(renewal) => renewal.required_credentials(),
            Stage::Revocation(round) => round.campaign.campaign.required_credentials,
        }
    }

    /// Whether the gateway resumed the request of the replacement this revocation names. The
    /// replacement's round reports it as it opens; the revocation's round carries it from there.
    /// Without a replacement it is `false`.
    pub fn request_reused(&self) -> bool {
        match &self.stage {
            Stage::Replacement(renewal) => renewal.request_reused(),
            Stage::Revocation(round) => round.reused,
        }
    }

    /// When the current round's campaign closes.
    pub fn campaign_expires_at(&self) -> u64 {
        match &self.stage {
            Stage::Replacement(renewal) => renewal.campaign_expires_at(),
            Stage::Revocation(round) => round.campaign.campaign.expires_at,
        }
    }

    /// What the operator reads before the first key of the current round. The revocation's
    /// round names the replacement's fingerprint, read from the signed record, so the second
    /// approval shows the document the gateway will accept.
    pub fn manifest(&self, effective_at: u64) -> AstraManifest {
        match &self.stage {
            Stage::Replacement(renewal) => renewal.manifest(),
            Stage::Revocation(round) => {
                // Opened by `open_revocation`, which requires exactly one target.
                #[expect(
                    clippy::indexing_slicing,
                    reason = "the Revocation stage is only built by open_revocation, which refuses any campaign whose targets are not exactly one"
                )]
                let target = &round.campaign.campaign.targets[0];
                AstraManifest::Revocation(RevocationManifest {
                    trust_domain_id: round.identity.trust_domain_id,
                    target: round.campaign.campaign.gateway_wg_public_key.to_base64(),
                    scope: "gateway".to_string(),
                    reason: round.reason_label.to_string(),
                    revocation_epoch: target.epoch.saturating_add(1),
                    effective_at,
                    replacement_transition_fingerprint: round
                        .replacement
                        .as_ref()
                        .and_then(|decision| transition_fingerprint(decision).ok()),
                })
            }
        }
    }

    /// One key: its approval, then the proof that the same key opens the vault.
    pub fn approve(&mut self, key: &dyn Authenticator, now: u64) -> Result<String, KeyStep> {
        match &mut self.stage {
            Stage::Replacement(renewal) => renewal.approve(key, now),
            Stage::Revocation(round) => {
                let expires_at = round.campaign.campaign.expires_at;
                approve_one(&mut round.keys, &mut round.approval, expires_at, key, now)
            }
        }
    }

    /// Signs the current round's object and records it before anything is deposited.
    pub fn sign_and_record(
        self,
        vault_path: &Path,
        now: u64,
    ) -> Result<SignedGatewayRevocation, GatewayRefusal> {
        match self.stage {
            Stage::Replacement(renewal) => {
                let replacement_reused = renewal.request_reused();
                let decision = renewal.sign_decision(vault_path, now, true)?;
                let signed = SignedGatewayRevocation {
                    replacement: Some(decision),
                    revocation: None,
                    revocation_applied: false,
                    replacement_installed: false,
                    replacement_published: false,
                    publication_refused: None,
                    replacement_reused,
                    revocation_may_be_held: false,
                };
                save(&record_path(vault_path), &signed).map_err(internal)?;
                Ok(signed)
            }
            Stage::Revocation(round) => sign_revocation_round(*round, vault_path, now),
        }
    }
}

/// Carries the recorded gateway revocation: deposits the replacement, deposits the revocation,
/// installs the replacement, in that order, each step recorded before the next. A step is
/// replayed from the record with no key, a deposit only while its campaign's window lasts.
///
/// A definitive refusal of the revocation's deposit is not trusted alone: the gateway's view
/// is read first, because the deposit may have been accepted with its answer lost. The
/// replacement is installed only when the gateway awaits it ([`probe_revocation`]).
///
/// Returns [`GatewayRefusal::RevocationToSign`] once the replacement is deposited and the
/// revocation is still to sign: that step needs a key, and it is taken by a new round. Unless
/// the gateway already shows the revocation applied with exactly this replacement, which was
/// revoked by another path: the replacement is then installed with no key.
pub fn carry_revocation(
    remote: &dyn GatewayIdentityRemote,
    vault_path: &Path,
    mut signed: SignedGatewayRevocation,
    now: u64,
) -> Result<(), GatewayRefusal> {
    if let Some(replacement) = signed.replacement.as_ref().filter(|r| !r.deposited) {
        if now >= replacement.expires_at {
            clear(vault_path).map_err(internal)?;
            return Err(GatewayRefusal::Guidance(
                "la campagne du remplaçant a expiré sans dépôt confirmé : la décision est jetée. Astra a pu le recevoir. Reprendre la préparation."
                    .into(),
            ));
        }
        gateway_identity::deposit(remote, replacement)?;
        if let Some(replacement) = signed.replacement.as_mut() {
            replacement.deposited = true;
        }
        save(&record_path(vault_path), &signed).map_err(internal)?;
    }

    // Set once this call has settled the revocation: Astra accepted it, or the gateway's view
    // showed it applied. Otherwise the view is read before the installation below.
    let mut settled = false;
    if signed.revocation.is_none() {
        // Not signed here, so nothing can be deposited. The view decides, and the record is kept
        // as it is unless the gateway awaits exactly the recorded replacement.
        let probe = probe_revocation(remote, &signed)?;
        ensure_awaited(probe)?;
        if probe != RevocationProbe::AppliedWithThisReplacement {
            return Err(to_sign(&signed));
        }
        signed.revocation_applied = true;
        save(&record_path(vault_path), &signed).map_err(internal)?;
        settled = true;
    }
    if let Some(revocation) = signed
        .revocation
        .as_ref()
        .filter(|_| !signed.revocation_applied)
    {
        if now >= revocation.expires_at {
            return probe_expired_revocation(remote, vault_path, signed);
        }
        // Recorded before the send: Astra may take it and this process stop before the answer.
        let sent_before = signed.revocation_may_be_held;
        if !sent_before {
            save(
                &record_path(vault_path),
                &SignedGatewayRevocation {
                    revocation_may_be_held: true,
                    ..signed.clone()
                },
            )
            .map_err(internal)?;
        }
        match deposit_result(
            remote,
            &revocation.operation_id,
            &revocation.campaign_id,
            &revocation.result,
        ) {
            Ok(()) => {
                signed.revocation_applied = true;
                save(&record_path(vault_path), &signed).map_err(internal)?;
                settled = true;
            }
            Err(refusal) => {
                if !matches!(refusal, GatewayRefusal::GatewayRefused(_)) {
                    return Err(refusal);
                }
                // A definitive refusal proves the revocation did not apply only if the gateway
                // agrees. Otherwise the record is kept, and so is the revocation.
                let probe = probe_revocation(remote, &signed)?;
                if probe == RevocationProbe::NotApplied {
                    // Astra stores before it relays, and refuses for good only before it stores:
                    // it holds this one only if an earlier send went unanswered.
                    signed.revocation = None;
                    keep(vault_path, &signed).map_err(internal)?;
                    return Err(refusal);
                }
                signed.revocation_applied = true;
                save(&record_path(vault_path), &signed).map_err(internal)?;
                ensure_awaited(probe)?;
                settled = true;
            }
        }
    }

    if let Some(replacement) = signed.replacement.as_ref() {
        if !signed.replacement_installed {
            // Only once the revocation is applied, and only the replacement the gateway awaits.
            if !settled {
                ensure_awaited(probe_revocation(remote, &signed)?)?;
            }
            remote
                .install(transition_of(replacement)?)
                .map_err(refused_by_gateway)?;
            signed.replacement_installed = true;
            save(&record_path(vault_path), &signed).map_err(internal)?;
        }
    }
    publish_replacement(remote, vault_path, signed)
}

/// Has Astra serve the installed replacement to the workstations, then clears the record
/// (spec §10.2).
///
/// After the installation, never before: the publication cannot be undone, and a workstation
/// that takes a replacement the gateway does not hold is lost. Astra records it before its
/// relay, which the gateway declines, having nothing staged any more: that answer is not a
/// failure here. Without an answer from Astra the record is kept, and the resume asks again. A
/// refusal for good is kept in the record, which may then be discarded.
fn publish_replacement(
    remote: &dyn GatewayIdentityRemote,
    vault_path: &Path,
    mut signed: SignedGatewayRevocation,
) -> Result<(), GatewayRefusal> {
    if let Some(replacement) = signed.replacement.as_ref() {
        if !signed.replacement_published {
            let transition = transition_of(replacement)?;
            let fingerprint = transition.fingerprint().map_err(internal)?;
            if let Err(error) = remote.publish(transition.gateway_identity_epoch, fingerprint) {
                let (refusal, for_good) = refused_publication(remote, error);
                if for_good.is_some() {
                    signed.publication_refused = for_good;
                    save(&record_path(vault_path), &signed).map_err(internal)?;
                }
                return Err(refusal);
            }
            signed.replacement_published = true;
            save(&record_path(vault_path), &signed).map_err(internal)?;
        }
    }
    clear(vault_path).map_err(internal)
}

/// What the gateway's view says of the record's revocation. The one place that compares the
/// replacement the gateway awaits with the one the record holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevocationProbe {
    /// The gateway is revoked and awaits the replacement the record holds.
    AppliedWithThisReplacement,
    /// The gateway is revoked, and awaits another replacement, or none: the recorded one is
    /// never installed.
    AppliedWithoutThisReplacement,
    /// The gateway is revoked, and the record holds no replacement.
    AppliedNoReplacement,
    /// The gateway is not revoked: the revocation did not apply.
    NotApplied,
}

/// Reads the gateway's view and says whether the record's revocation applied, and with which
/// replacement. A view that cannot be read is [`GatewayRefusal::Unreachable`]: nothing is
/// concluded from it.
fn probe_revocation(
    remote: &dyn GatewayIdentityRemote,
    signed: &SignedGatewayRevocation,
) -> Result<RevocationProbe, GatewayRefusal> {
    let view = remote.gateway().map_err(unreachable_or_internal)?;
    if !view.gateway_revoked {
        return Ok(RevocationProbe::NotApplied);
    }
    let Some(replacement) = signed.replacement.as_ref() else {
        return Ok(RevocationProbe::AppliedNoReplacement);
    };
    if view.gateway_awaited_replacement == Some(transition_fingerprint(replacement)?) {
        Ok(RevocationProbe::AppliedWithThisReplacement)
    } else {
        Ok(RevocationProbe::AppliedWithoutThisReplacement)
    }
}

/// The impasse A (§5.4): the revocation applied, but not with the replacement the record holds,
/// which therefore never installs.
fn ensure_awaited(probe: RevocationProbe) -> Result<(), GatewayRefusal> {
    match probe {
        RevocationProbe::AppliedWithoutThisReplacement => {
            Err(GatewayRefusal::ReplacementNotAwaited)
        }
        RevocationProbe::AppliedWithThisReplacement
        | RevocationProbe::AppliedNoReplacement
        | RevocationProbe::NotApplied => Ok(()),
    }
}

/// What a gateway that was never revoked says when it refuses an emergency replacement
/// (`aether`, the gateway identity state): the sign that the revocation did not apply.
const NOT_REVOKED_CAUSE: &str = "emergency_replacement belongs to a revoked identity";

/// The revocation's campaign closed before its answer came back, so Astra may still hold it. The
/// gateway's view is read first when it answers: a revocation it shows applied is settled, and
/// the replacement installs only if the gateway awaits it. Otherwise the installation itself is
/// the probe. The gateway takes the replacement only once it is revoked and names it, so a
/// refusal by the emergency-replacement rule means the revocation has not applied: it is dropped to
/// be signed again, and the record remembers that Astra may still apply it. Any other refusal, or an unknown outcome, keeps the record as it is.
fn probe_expired_revocation(
    remote: &dyn GatewayIdentityRemote,
    vault_path: &Path,
    mut signed: SignedGatewayRevocation,
) -> Result<(), GatewayRefusal> {
    let Some(replacement) = signed.replacement.clone() else {
        // Without a replacement nothing tells whether the revocation applied: it is dropped.
        clear(vault_path).map_err(internal)?;
        return Err(GatewayRefusal::Guidance(
            "la campagne de la révocation a expiré sans dépôt confirmé : ce poste l'oublie. Si Astra l'a reçue, elle la transmet d'elle-même à la gateway, et les postes seront coupés. Relire l'état de la gateway avant de recommencer."
                .into(),
        ));
    };
    match probe_revocation(remote, &signed) {
        Ok(RevocationProbe::NotApplied) => {}
        Ok(probe) => {
            signed.revocation_applied = true;
            save(&record_path(vault_path), &signed).map_err(internal)?;
            ensure_awaited(probe)?;
        }
        // Without an answer, the installation below is the probe, as it always was.
        Err(GatewayRefusal::Unreachable) => {}
        Err(other) => return Err(other),
    }
    match remote.install(transition_of(&replacement)?) {
        Ok(_) => {
            signed.revocation_applied = true;
            signed.replacement_installed = true;
            save(&record_path(vault_path), &signed).map_err(internal)?;
            publish_replacement(remote, vault_path, signed)
        }
        Err(error) => match refused_by_gateway(error) {
            // Only the gateway's own rule says the revocation did not apply: a healthy identity
            // refuses an emergency replacement by name. Any other refusal proves nothing, and an
            // unknown outcome keeps the record as it is.
            GatewayRefusal::GatewayRefused(cause) if cause.contains(NOT_REVOKED_CAUSE) => {
                signed.revocation = None;
                signed.revocation_may_be_held = true;
                keep(vault_path, &signed).map_err(internal)?;
                Err(to_sign(&signed))
            }
            other => Err(other),
        },
    }
}

/// The revocation is not applied on the gateway and has to be signed, unless Astra holds one
/// already: it then applies without the operator, and signing is refused at the door.
fn to_sign(signed: &SignedGatewayRevocation) -> GatewayRefusal {
    if signed.revocation_may_be_held {
        return GatewayRefusal::Guidance(
            "la révocation n'est pas appliquée sur la gateway. Si Astra l'a reçue, elle la transmet d'elle-même chaque minute : reprendre plus tard installera le remplaçant. Sinon, la signer de nouveau. Le remplaçant est gardé."
                .into(),
        );
    }
    GatewayRefusal::RevocationToSign
}

/// The recorded gateway revocation, if one waits, whatever its age. Reading drops no decision:
/// past its campaign, the next carry says what became of it.
pub fn pending_revocation(vault_path: &Path, _now: u64) -> Result<Option<SignedGatewayRevocation>> {
    let path = record_path(vault_path);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("lecture de {}", path.display())),
    };
    let signed: SignedGatewayRevocation = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "lecture de la révocation de la gateway en attente {}",
            path.display()
        )
    })?;
    if signed.replacement.is_none() && signed.revocation.is_none() {
        clear(vault_path)?;
        return Ok(None);
    }
    Ok(Some(signed))
}

/// Removes the waiting record, when nothing is left to finish on it. A revocation whose
/// replacement is not installed and published is kept, unless Astra refused the publication for
/// good, and so is one whose state the record cannot tell (deposited with its answer lost, or not
/// deposited at all): « Reprendre » settles it. Offered after a refusal for good, the record
/// otherwise blocks every new gesture on the gateway.
pub fn discard_pending_revocation(vault_path: &Path) -> Result<(), GatewayRefusal> {
    let path = record_path(vault_path);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(internal(anyhow::Error::from(error))),
    };
    let signed: SignedGatewayRevocation = serde_json::from_slice(&bytes).map_err(|error| {
        internal(anyhow::Error::from(error).context("lecture de la révocation à jeter"))
    })?;
    let work_left = if let Some(replacement) = signed.replacement.as_ref() {
        (signed.revocation.is_some()
            || signed.revocation_applied
            || (signed.revocation_may_be_held
                && !signed_under_a_retired_anchor(vault_path, replacement)?))
            && !signed.replacement_published
            && !(signed.replacement_installed && signed.publication_refused.is_some())
    } else {
        signed.revocation.is_some() && !signed.revocation_applied
    };
    if work_left {
        return Err(GatewayRefusal::NotDiscardable(
            "la révocation de la gateway n'est pas finie : la reprendre pour la terminer. Rien n'a été jeté."
                .into(),
        ));
    }
    clear(vault_path).map_err(internal)
}

/// Whether the replacement was signed under a `CA-PQ` whose overlap is over. The gateway takes it no
/// more, and Astra no longer relays the revocation that names it: nothing is left to keep it for.
fn signed_under_a_retired_anchor(
    vault_path: &Path,
    replacement: &SignedGatewayDecision,
) -> Result<bool, GatewayRefusal> {
    let vault = crate::store::load(vault_path).map_err(internal)?;
    let relay = DomainHandoff::beside(vault_path, &vault).map_err(internal)?;
    let identity = handoff::identity_of(&relay).map_err(internal)?;
    Ok(vault.retained_outgoing_ca_pq_public.is_none()
        && transition_of(replacement)?.ca_epoch != identity.ca_epoch)
}

/// The sentence of a forced discard while the gateway awaits the record's own replacement: it
/// installs once it is resumed.
const FORCE_AWAITED_REPLACEMENT: &str =
    "la gateway attend ce remplaçant : le reprendre pour l'installer. Rien n'a été jeté.";

/// Removes the waiting revocation when the gateway's own view proves its replacement will never
/// install (§5.4, impasse A): the gateway is revoked and awaits no replacement, or another one than
/// the record's. A revocation the gateway does not show applied, or that awaits the record's own
/// replacement, is refused with the sentence that says what remains possible. The view is read
/// with the same probe the carry uses, and nothing is discarded when it cannot be read. An ordinary
/// [`discard_pending_revocation`] keeps its refusals.
pub fn force_discard_pending_revocation(
    remote: &dyn GatewayIdentityRemote,
    vault_path: &Path,
) -> Result<(), GatewayRefusal> {
    let Some(signed) = stored_record(vault_path)? else {
        return Ok(());
    };
    match probe_revocation(remote, &signed)? {
        RevocationProbe::AppliedWithoutThisReplacement | RevocationProbe::AppliedNoReplacement => {
            clear(vault_path).map_err(internal)
        }
        RevocationProbe::AppliedWithThisReplacement => Err(GatewayRefusal::NotForceDiscardable(
            FORCE_AWAITED_REPLACEMENT.into(),
        )),
        RevocationProbe::NotApplied => Err(GatewayRefusal::NotForceDiscardable(
            FORCE_STILL_POSSIBLE.into(),
        )),
    }
}

/// The record as it is stored, whatever its steps. The forced discard takes no clock: the view
/// decides.
fn stored_record(vault_path: &Path) -> Result<Option<SignedGatewayRevocation>, GatewayRefusal> {
    let path = record_path(vault_path);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(internal(anyhow::Error::from(error))),
    };
    serde_json::from_slice(&bytes).map(Some).map_err(|error| {
        internal(anyhow::Error::from(error).context("lecture de la révocation à jeter"))
    })
}

/// The replacement's round: the gateway's renewal, under the terms of a replacement.
fn open_replacement(
    remote: &dyn GatewayIdentityRemote,
    vault_path: &Path,
    now: u64,
) -> Result<OpenedGatewayRevocation, GatewayRefusal> {
    // Everything that can be refused without a key is refused first: an overlap refuses the
    // replacement whatever the keys are.
    let keys = ValidatedKeys::new(vault_path).map_err(internal)?;
    let vault = &keys.vault;
    let overlap = remote.overlap_not_after().map_err(before_signing)?;
    if let Some(refusal) = replacement_overlap(vault, overlap, now)? {
        return Err(refusal);
    }
    let relay = DomainHandoff::beside(vault_path, vault).map_err(internal)?;
    let identity = handoff::identity_of(&relay).map_err(internal)?;
    let mut authority = remote.authority_status().map_err(before_signing)?;
    let selected = select_anchor(vault, vault_path, &mut authority, None, &identity, now)
        .map_err(from_revocation)?;
    if selected.anchor != RevocationAnchor::Current {
        return Err(GatewayRefusal::Guidance(
            "Astra vérifie sous la CA-PQ sortante : le remplacement ne peut pas être signé. Rien n'a été signé."
                .into(),
        ));
    }
    // The renewal reads the gateway, and refuses a revoked one as the renewal does: a
    // revocation names it as `AlreadyRevoked`.
    let renewal = open_renewal_as(
        remote,
        vault_path,
        REPLACEMENT_TERMS,
        REPLACEMENT_LABEL,
        now,
    )
    .map_err(|refusal| match refusal {
        GatewayRefusal::Revoked => GatewayRefusal::AlreadyRevoked,
        other => other,
    })?;
    Ok(OpenedGatewayRevocation {
        stage: Stage::Replacement(Box::new(renewal)),
    })
}

/// The revocation's round: its campaign is opened, its target and the replacement's are
/// checked, and nothing asks for a key until every check has passed.
fn open_revocation(
    remote: &dyn GatewayIdentityRemote,
    vault_path: &Path,
    reason: RevocationReasonChoice,
    replacement: Option<(SignedGatewayDecision, bool)>,
    now: u64,
) -> Result<OpenedGatewayRevocation, GatewayRefusal> {
    refuse_if_revoked(remote)?;
    let reused = replacement.as_ref().is_some_and(|(_, reused)| *reused);
    let replacement = replacement.map(|(decision, _)| decision);
    let keys = ValidatedKeys::new(vault_path).map_err(internal)?;
    let vault = &keys.vault;
    let overlap = remote.overlap_not_after().map_err(before_signing)?;
    let relay = DomainHandoff::beside(vault_path, vault).map_err(internal)?;
    let identity = handoff::identity_of(&relay).map_err(internal)?;
    let transition = replacement.as_ref().map(transition_of).transpose()?;
    if let Some(transition) = transition {
        bound_to_domain(transition, &identity)?;
        // The replacement is signed under the current anchor: an overlap started since refuses it.
        if let Some(refusal) = replacement_overlap(vault, overlap, now)? {
            return Err(refusal);
        }
        // Signed before a `CA-PQ` rotation, it would be refused by the gateway once revoked, and
        // the gateway would take no other.
        if transition.ca_epoch != identity.ca_epoch {
            return Err(GatewayRefusal::Guidance(
                "le remplaçant déposé est signé sous l'ancienne CA-PQ : la gateway le refuserait. Jeter la décision en attente, puis recommencer. Rien n'a été signé."
                    .into(),
            ));
        }
    }
    let mut authority = remote.authority_status().map_err(before_signing)?;
    let selected = select_anchor(vault, vault_path, &mut authority, overlap, &identity, now)
        .map_err(from_revocation)?;

    let opened = remote
        .open_campaign(&OperatorOpenRequest {
            action: OperatorOpenAction::GatewayRevocation,
            reason: reason.label().to_string(),
            requested_by: REQUESTED_BY.to_string(),
            window_secs: CAMPAIGN_WINDOW_SECS,
        })
        .map_err(|error| match error.downcast_ref::<TunnelRefusal>() {
            Some(refusal) if refusal.status == 403 => refused_by_door(),
            _ => before_signing(error),
        })?;
    // Astra opens nothing while it holds a revocation the gateway has not applied. It opens once
    // the gateway has: read again, or this one would replace the record of the awaited replacement.
    refuse_if_revoked(remote)?;
    if let Some(mut record) = pending_revocation(vault_path, now).map_err(internal)? {
        if record.revocation_may_be_held {
            record.revocation_may_be_held = false;
            save(&record_path(vault_path), &record).map_err(internal)?;
        }
    }
    // Both leaves are withdrawn with their own expiries: a missing one refuses before a key.
    let expiries = opened.revocation_expiries.ok_or_else(missing_expiries)?;
    let (Some(tls_not_after), Some(pq_not_after)) = (expiries.tls_not_after, expiries.pq_not_after)
    else {
        return Err(missing_expiries());
    };

    let request = remote
        .fetch_campaign(&opened.operation_id)
        .map_err(before_signing)?;
    let authority_url = relay
        .astra_authority_url
        .clone()
        .ok_or_else(|| GatewayRefusal::Guidance("l'origine de l'autorité est absente".into()))?;
    handoff::verify_campaign_request(&relay, vault, &request, &authority_url, now)
        .map_err(internal)?;

    let campaign = request.campaign.as_ref();
    let [target] = campaign.targets.as_slice() else {
        return Err(GatewayRefusal::CampaignMismatch);
    };
    if !campaign.scope.revokes()
        || target.identity_key != campaign.gateway_wg_public_key
        || campaign.gateway_wg_public_key != identity.gateway_wg_public_key
        || campaign.server_name != identity.server_name
    {
        return Err(GatewayRefusal::CampaignMismatch);
    }
    // The revocation withdraws the leaves the replacement replaces. Their epochs are not
    // compared: the target carries the gateway's revocation counter, the transition its decision
    // epoch, and the two are independent (spec §4.2).
    if let Some(transition) = transition {
        let same_leaves = target
            .active_tls_certificate_fingerprint
            .matches(&transition.active_gateway_tls_certificate_fingerprint)
            && target
                .active_pq_certificate_fingerprint
                .matches(&transition.active_gateway_certificate_fingerprint);
        if !same_leaves {
            return Err(GatewayRefusal::CampaignMismatch);
        }
    }

    let approval = CampaignApprovalSession::new(
        campaign,
        &selected.document,
        &selected.identity,
        &selected.key,
        &vault.rp_id,
        &format!("https://{}", vault.rp_id),
        now,
    )
    .map_err(internal)?;
    let SelectedAnchor {
        anchor,
        key: anchor_key,
        identity: anchor_identity,
        ..
    } = selected;
    Ok(OpenedGatewayRevocation {
        stage: Stage::Revocation(Box::new(OpenedRevocation {
            keys,
            campaign: Box::new(request),
            anchor,
            identity: anchor_identity,
            anchor_key,
            tls_not_after,
            pq_not_after,
            reason: reason.reason(),
            reason_label: reason.label(),
            approval,
            replacement,
            reused,
        })),
    })
}

/// Signs the revocation of the gateway's current leaves, names the replacement when there is
/// one, and records the revocation beside it.
fn sign_revocation_round(
    round: OpenedRevocation,
    vault_path: &Path,
    now: u64,
) -> Result<SignedGatewayRevocation, GatewayRefusal> {
    let OpenedRevocation {
        keys,
        campaign: request,
        anchor,
        identity,
        anchor_key,
        tls_not_after,
        pq_not_after,
        reason,
        reason_label: _,
        approval,
        replacement,
        reused,
    } = round;
    let campaign = request.campaign.as_ref();
    if now >= campaign.expires_at || keys.openings.is_empty() {
        return Err(GatewayRefusal::Guidance(
            "la campagne a expiré avant la signature : rien n'a été signé.".into(),
        ));
    }
    ensure_same_vault(vault_path, &keys.vault).map_err(internal)?;
    let approval = approval.finish(now).map_err(internal)?;

    // Checked by `open_revocation`: one target, which is the gateway's.
    let [target] = campaign.targets.as_slice() else {
        return Err(GatewayRefusal::CampaignMismatch);
    };
    let decision = RevocationDecision {
        scope: RevocationScope::Gateway,
        identity_key: target.identity_key,
        server_name: Some(campaign.server_name.clone()),
        revocation_epoch: target
            .epoch
            .checked_add(1)
            .ok_or_else(|| GatewayRefusal::Guidance("époque de révocation hors bornes".into()))?,
        revoked_tls: Some((target.active_tls_certificate_fingerprint, tls_not_after)),
        revoked_pq: Some((target.active_pq_certificate_fingerprint, pq_not_after)),
        effective_at: now,
        reason,
        replacement_transition_fingerprint: replacement
            .as_ref()
            .map(transition_fingerprint)
            .transpose()?,
    };
    let ValidatedKeys {
        vault, openings, ..
    } = keys;
    let revocation = sign_revocation(
        &vault,
        openings
            .first()
            .ok_or_else(|| GatewayRefusal::Guidance("aucune clé validée pour signer".into()))?,
        &identity,
        &anchor_key,
        &decision,
        target.epoch,
        anchor,
    )
    .map_err(internal)?;
    campaign.covers_revocation(&revocation).map_err(|_| {
        GatewayRefusal::Guidance(
            "la révocation signée ne correspond pas à la campagne approuvée".into(),
        )
    })?;
    // Before the revocation is recorded or sent: once it exists, no device is added at a door
    // presenting this leaf, whatever becomes of the deposit.
    remember_revoked_leaf(vault_path, target.active_pq_certificate_fingerprint)
        .map_err(internal)?;

    let signed_revocation = SignedRevocation {
        operation_id: request.operation_id,
        campaign_id: campaign.campaign_id,
        expires_at: campaign.expires_at,
        result: campaign_result(
            &approval,
            vec![TrustUpdateObject::CertificateRevocation(Box::new(
                revocation,
            ))],
            None,
        ),
    };
    let signed = SignedGatewayRevocation {
        replacement,
        revocation: Some(signed_revocation),
        revocation_applied: false,
        replacement_installed: false,
        replacement_published: false,
        publication_refused: None,
        replacement_reused: reused,
        revocation_may_be_held: false,
    };
    save(&record_path(vault_path), &signed).map_err(internal)?;
    Ok(signed)
}

fn remember_revoked_leaf(vault_path: &Path, leaf: Fingerprint) -> Result<()> {
    let path = handoff::path_beside(vault_path);
    let mut relay = handoff::load(&path)?;
    relay.revoke_gateway_leaf(leaf);
    handoff::save(&path, &relay)
}

/// Refuses the revocation of a gateway already revoked, before any campaign is opened.
fn refuse_if_revoked(remote: &dyn GatewayIdentityRemote) -> Result<(), GatewayRefusal> {
    if remote.gateway().map_err(before_signing)?.gateway_revoked {
        return Err(GatewayRefusal::AlreadyRevoked);
    }
    Ok(())
}

/// The fingerprint of the transition a revocation names, read from the signed transition.
fn transition_fingerprint(
    decision: &SignedGatewayDecision,
) -> Result<aether::certificates::encoding::Fingerprint, GatewayRefusal> {
    let transition: &GatewayIdentityTransition = transition_of(decision)?;
    transition.fingerprint().map_err(internal)
}

/// The refusal that keeps a replacement out of an overlap, if one runs. The end is the gateway's
/// retirement instant, or the instant the vault keeps for its outgoing key. An end already past
/// by this clock names no date.
fn replacement_overlap(
    vault: &AuthorityVault,
    overlap: Option<u64>,
    now: u64,
) -> Result<Option<GatewayRefusal>, GatewayRefusal> {
    let kept = match vault.retained_outgoing_ca_pq_public() {
        Some((_, _, not_after)) => Some(not_after),
        None if vault.retained_outgoing_ca_pq_public.is_some() => {
            return Err(GatewayRefusal::Guidance(
                "la CA-PQ sortante gardée n'est pas lisible".into(),
            ))
        }
        None => None,
    };
    Ok(overlap.or(kept).map(|end| {
        if end > now {
            GatewayRefusal::ReplacementNotBefore(end)
        } else {
            GatewayRefusal::ReplacementAwaitsOverlap
        }
    }))
}

fn from_revocation(refusal: RevocationRefusal) -> GatewayRefusal {
    match refusal {
        RevocationRefusal::Unreachable => GatewayRefusal::UnreachableBeforeSigning,
        RevocationRefusal::Internal(message) => GatewayRefusal::Internal(message),
        other => GatewayRefusal::Revocation(other),
    }
}

fn missing_expiries() -> GatewayRefusal {
    GatewayRefusal::Guidance(
        "Astra n'a pas donné l'échéance des deux feuilles de la gateway : rien n'a été signé."
            .into(),
    )
}

/// A 403 on the door's open call. The tunnel carries no cause, so the sentence names the likely ones.
fn refused_by_door() -> GatewayRefusal {
    GatewayRefusal::Guidance(
        "Astra a refusé d'ouvrir la révocation de la gateway. Une tentative abandonnée se ferme en cinq minutes, et une révocation qu'Astra détient déjà part d'elle-même chaque minute : relire l'état de la gateway, puis reprendre. Si le refus dure, vérifier que la gateway est à jour et que ce poste est administrateur. Cette tentative n'a rien signé."
            .into(),
    )
}

fn record_path(vault_path: &Path) -> std::path::PathBuf {
    vault_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(PENDING_FILE)
}

/// Writes the record, atomically and privately, like the other records of the registry.
fn save(path: &Path, signed: &SignedGatewayRevocation) -> Result<()> {
    if let Some(parent) = path.parent() {
        aether::private_file::create_private_dir(parent)
            .with_context(|| format!("création de {}", parent.display()))?;
    }
    let mut bytes = serde_json::to_vec_pretty(signed)
        .context("sérialisation de la révocation de la gateway")?;
    bytes.push(b'\n');
    aether::private_file::write_private_atomic(path, &bytes)
        .with_context(|| format!("écriture de {}", path.display()))
}

/// Writes the record, or removes it once it holds nothing.
fn keep(vault_path: &Path, signed: &SignedGatewayRevocation) -> Result<()> {
    if signed.replacement.is_none() && signed.revocation.is_none() {
        clear(vault_path)
    } else {
        save(&record_path(vault_path), signed)
    }
}

/// Removes the record. Already gone is success.
fn clear(vault_path: &Path) -> Result<()> {
    let path = record_path(vault_path);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("suppression de {}", path.display())),
    }
}

#[cfg(any(test, feature = "test-fixtures"))]
pub mod tests;
