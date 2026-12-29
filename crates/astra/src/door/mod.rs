//! Astra's single door: every operator opening goes through one function.
//!
//! # Astra holds the door, the rest are connectors
//!
//! Opening a campaign needs two powers only the service should hold: the
//! registry it owns in memory, from which the targets are resolved, and the
//! service key that signs the companion request. [`AstraService::door`] is the
//! one place both are used for an opening. The local console and the
//! administrator tunnel are connectors: they carry a typed request to it and
//! carry its answer back, and neither resolves, signs or deposits anything.
//!
//! # The connector is the transport's word, never the body's
//!
//! [`DoorConnector`] is not deserializable, on purpose: the console socket
//! reads the local user from the kernel, the tunnel route takes the identity
//! the gateway resolved, and a connector a request could name for itself would
//! be a policy the caller chooses. [`allowed`] decides what each connector may
//! reach, before anything else runs.
//!
//! # What the door bounds
//!
//! A motive and a requester the operator reads before the touch, a window of
//! one to five minutes, at least one target and at most 256, a vault for any
//! scope that makes a master key sign, and **one live operation per family**
//! ([`crate::signing::SigningOperationStore::live_conflict`]). The last keeps
//! a compromised administrator peer to one campaign per family, which expires
//! on its own and does nothing without a key.
//!
//! Every opening and every refusal is logged with the connector, the action
//! and the operation, when there is one. An opening is not a durable mutation
//! of the registry, so it does not advance the hash-chained audit.
//!
//! # The writes that are not openings
//!
//! Pinning the client `CA-TLS`, installing a delegation and publishing a
//! gateway transition change the registry itself (§5.6). Through the door
//! they run on the registry this service holds, so the next opening sees
//! them without a restart; with the service stopped, the console runs the
//! same [`write`](mod@write) functions on the file, under the [`VolumeLock`] that a
//! running service holds for its whole life (§5.9).

mod chain;
pub(crate) use chain::chain_view;
mod issuer;
pub mod local;
mod lock;
mod open;
mod resolve;
mod vault_copy;
pub mod write;

#[cfg(test)]
pub(crate) mod tests;

use std::time::Duration;

use aether::certificates::approval::CredentialRegistry;
use aether::certificates::authority::AstraIssuerAuthorization;
use aether::certificates::encoding::{Fingerprint, Id16, WireGuardKey};
use aether::certificates::status::CampaignScope;
use aether::certificates::transport::{OperatorOpenAction, OperatorOpenRequest, OperatorOpened};
use astra_channel::OperatorIdentity;
use serde::{Deserialize, Serialize};

use crate::chain::ChainPlan;
use crate::service::{AstraService, ServiceError};
use crate::signing::SigningError;

pub use lock::{VolumeLock, VolumeWrites, VolumeWritesHeld, VOLUME_LOCK_FILE};
use open::Resolved;
pub use open::{MAX_OPENING_WINDOW_SECS, MAX_REASON_CHARS, MAX_REQUESTED_BY_CHARS};
pub(crate) use vault_copy::revision_of;
pub use vault_copy::VaultBytes;

/// The service's Unix socket in the state volume, the console's connector.
pub const DOOR_SOCKET_FILE: &str = "operator.sock";

/// The gateway leaf in service, exported for the operator companion.
///
/// Public by construction, and rewritten on every gateway-identity campaign.
pub const GATEWAY_ACTIVE_CERTIFICATE_FILE: &str = "gateway-active-certificate.json";

/// How long the door waits for the gateway, per call on the private channel.
///
/// The channel has no request timeout of its own, and the door holds things
/// across these calls: `chain next` holds the volume gate across its live read
/// of the gateway identity, and the console, with the service stopped, holds
/// the volume lock across a publication's relay. A gateway that accepted and
/// never answered would otherwise wedge every later chain step, issuer
/// request and install, or keep `astra run` from starting. One mTLS round trip
/// on the local veth takes far less than this. A third of the console's
/// 60 s exchange bound, so that a door call that gives up here still answers
/// the console with its own sentence long before the console stops waiting
/// and can only report a broken exchange.
pub const GATEWAY_CALL_BOUND: Duration = Duration::from_secs(20);

/// Who carried a request to the door, as the transport established it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorConnector {
    /// The local console, over the service's Unix socket; the user is the
    /// peer credential the kernel reports.
    Console { uid: u32 },
    /// An administrator peer, relayed by the gateway over the private
    /// channel; the identity is the one the gateway resolved from its source.
    Tunnel { operator: OperatorIdentity },
}

impl std::fmt::Display for DoorConnector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Console { uid } => write!(formatter, "console uid={uid}"),
            Self::Tunnel { operator } => write!(formatter, "tunnel {operator}"),
        }
    }
}

const DEFAULT_OPENING_WINDOW_SECS: u64 = MAX_OPENING_WINDOW_SECS;

fn default_opening_window_secs() -> u64 {
    DEFAULT_OPENING_WINDOW_SECS
}

/// What the operator reads before the touch, and how long they have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpeningText {
    pub reason: String,
    pub requested_by: String,
    /// Defaults to five minutes; the door refuses anything outside 1..=300.
    #[serde(default = "default_opening_window_secs")]
    pub window_secs: u64,
}

/// One action the door performs, closed and typed.
///
/// No variant carries a target: the door resolves every target itself, so a
/// caller can ask for an action and never for the set it applies to.
///
/// Serializable because it is the body of the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum DoorRequest {
    /// Every admitted, unrevoked peer's leaves (`fleet_leafs`).
    FleetLeafs { text: OpeningText },
    /// `CA-PQ`, and the client `CA-TLS` when the domain pins one.
    TrustAuthorities { text: OpeningText },
    /// One admitted client identity, withdrawn for good.
    ClientRevocation {
        peer: WireGuardKey,
        text: OpeningText,
    },
    /// The gateway's own leaves, read live from the daemon.
    GatewayRevocation { text: OpeningText },
    /// The gateway identity in service, frozen for a signed transition.
    GatewayIdentity { text: OpeningText },
    /// Resolves the four-campaign chain of §7.6 and opens its first step.
    ///
    /// The plan stays in the state volume. The text is the one the operator
    /// reads before every touch of this chain.
    ChainOpen { text: OpeningText },
    /// Opens the next step, once the previous one has taken effect.
    ///
    /// The text is the plan's, and the gateway is the one the service already
    /// holds a channel to. `expected_step` is the step the caller read as
    /// current; the door refuses when the plan has moved on from it. `None`
    /// acts on whatever step is current.
    ChainNext {
        #[serde(default)]
        expected_step: Option<usize>,
    },
    /// Redeposits the current step once its campaign has expired without
    /// taking effect. `expected_step` works as on [`Self::ChainNext`].
    ChainReopen {
        #[serde(default)]
        expected_step: Option<usize>,
    },
    /// Drops the plan. Campaigns already approved keep their effect.
    ChainAbandon {},
    /// Draws a delegation's keys, returns its public request, and opens the
    /// campaign the operator signs it under.
    IssuerDelegation { text: OpeningText },
    /// Draws a delegation's keys and returns its public request. Opens
    /// nothing, so it has no text and no window.
    IssuerRequest {},
    /// Records the client `CA-TLS` in service, once.
    PinCaTls { fingerprint: Fingerprint },
    /// Installs a `CA-PQ`-signed delegation whose keys this volume holds.
    ///
    /// The console reads the document from a file or standard input and
    /// sends its content; the service never reads a path the caller names.
    IssuerInstall {
        authorization: Box<AstraIssuerAuthorization>,
    },
    /// Lets the signed gateway transition of this epoch, the one with this
    /// fingerprint, leave the authority.
    GatewayIdentityPublish {
        epoch: u64,
        transition_fingerprint: Fingerprint,
    },
    /// Replaces the encrypted vault copy, and the credential document when
    /// one travels with it (§5.9). The tunnel's alone: the console keeps its
    /// own procedure, which is a file copy.
    VaultCopy {
        vault: VaultBytes,
        credentials: Option<Box<CredentialRegistry>>,
        /// Lets a copy behind the one held replace it (§5.9). Off by default,
        /// and logged as forced when it lifts the refusal.
        replace_newer: bool,
    },
}

impl DoorRequest {
    /// The name the log records the action under.
    pub fn action(&self) -> &'static str {
        match self {
            Self::FleetLeafs { .. } => "fleet_leafs",
            Self::TrustAuthorities { .. } => "trust_authorities",
            Self::ClientRevocation { .. } => "client_revocation",
            Self::GatewayRevocation { .. } => "gateway_revocation",
            Self::GatewayIdentity { .. } => "gateway_identity",
            Self::ChainOpen { .. } => "chain_open",
            Self::ChainNext { .. } => "chain_next",
            Self::ChainReopen { .. } => "chain_reopen",
            Self::ChainAbandon {} => "chain_abandon",
            Self::IssuerDelegation { .. } => "issuer_delegation",
            Self::IssuerRequest {} => "issuer_request",
            Self::PinCaTls { .. } => "pin_ca_tls",
            Self::IssuerInstall { .. } => "issuer_install",
            Self::GatewayIdentityPublish { .. } => "gateway_identity_publish",
            Self::VaultCopy { .. } => "vault_copy",
        }
    }
}

impl From<OperatorOpenRequest> for DoorRequest {
    /// The tunnel's wire request, as the door's own.
    ///
    /// Total: every action the wire names is one the door implements. Whether
    /// the tunnel may ask for it is [`allowed`]'s decision, not this one's.
    fn from(request: OperatorOpenRequest) -> Self {
        let text = OpeningText {
            reason: request.reason,
            requested_by: request.requested_by,
            window_secs: request.window_secs,
        };
        match request.action {
            OperatorOpenAction::FleetLeafs => Self::FleetLeafs { text },
            OperatorOpenAction::TrustAuthorities => Self::TrustAuthorities { text },
            OperatorOpenAction::ClientRevocation { peer } => Self::ClientRevocation { peer, text },
            OperatorOpenAction::IssuerDelegation => Self::IssuerDelegation { text },
            OperatorOpenAction::GatewayIdentity => Self::GatewayIdentity { text },
            OperatorOpenAction::GatewayRevocation => Self::GatewayRevocation { text },
            OperatorOpenAction::ChainOpen => Self::ChainOpen { text },
        }
    }
}

/// A campaign the door opened, and what the console prints about it.
///
/// `opened` is what the tunnel answers with; the rest is for the local
/// console, which prints the companion's command line and the facts the
/// operator checks before the touch, exactly as it always has, without
/// reading the registry itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening {
    pub opened: OperatorOpened,
    /// Where the companion fetches the operation: the domain's own URL.
    pub authority_url: String,
    pub subject: OpenedSubject,
}

/// What a campaign froze, beyond its rows, as the console names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OpenedSubject {
    /// Rows of the domain, with nothing more to say about them.
    Domain,
    /// One admitted client, at the generation and counter it is withdrawn at.
    Client {
        name: String,
        generation: u64,
        /// The counter the registry holds; the revocation advances it by one.
        revocation_epoch: u64,
    },
    /// The gateway identity the daemon serves, read live.
    Gateway {
        /// The decision epoch the daemon reports; a decision advances it by
        /// one.
        decision_epoch: u64,
        /// The revocation counter it reports; a revocation advances it by one.
        /// Absent from a daemon too old to report it.
        revocation_epoch: Option<u64>,
        /// The last revocation of the gateway this authority keeps, `0` for
        /// none, when the counter above does not follow it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kept_revocation_epoch: Option<u64>,
        tls_certificate_fingerprint: Fingerprint,
        pq_certificate_fingerprint: Fingerprint,
    },
}

/// What the door produced.
///
/// Serializable because it is the answer of the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DoorOutcome {
    /// A campaign waiting for its operator.
    Opened(Opening),
    /// A step of the certificate chain.
    ///
    /// `opened` is `None` when the step just taken finished the chain, and
    /// `plan` is then `None` too: the plan is gone. `delegation_request` is
    /// the public request of the issuer step, which the console writes where
    /// its `--out` says. `remaining` counts the steps left, the one just
    /// opened included. `plan` is the plan as saved, for the console to print.
    ChainStep {
        opened: Option<Opening>,
        delegation_request: Option<String>,
        remaining: usize,
        plan: Option<ChainPlan>,
    },
    /// The plan is gone; what was approved keeps its effect. `plan` is the
    /// plan as it stood when it was dropped.
    ChainAbandoned { plan: ChainPlan },
    /// A delegation's public request, exactly the JSON `issuer request`
    /// prints, and the campaign it was opened under when it has one.
    IssuerRequested {
        request: String,
        opened: Option<Opening>,
    },
    /// The client `CA-TLS` is pinned; the audit head after it. `changed` is
    /// `false` when it was pinned already, which is not a refusal.
    Pinned {
        audit_head: Fingerprint,
        changed: bool,
    },
    /// A delegation is recorded, and adopted by the running service when its
    /// key files check out; a standalone console only records it.
    IssuerInstalled {
        issuer_epoch: u64,
        not_after: u64,
        audit_head: Fingerprint,
    },
    /// The transition is marked published here, durably. `confirmed` says
    /// whether the gateway acknowledged it; when it did not, the same request
    /// relays it again.
    Published {
        epoch: u64,
        transition_fingerprint: Fingerprint,
        /// When the transition takes effect, from its signed window.
        activation_at: u64,
        confirmed: bool,
    },
    /// The vault copy in service is the one just sent. `credential_registry_epoch`
    /// is the epoch of the document Astra serves, `None` when it serves none.
    VaultCopied {
        fingerprint: Fingerprint,
        credential_registry_epoch: Option<u64>,
    },
}

impl From<write::AnchorPinned> for DoorOutcome {
    fn from(pinned: write::AnchorPinned) -> Self {
        Self::Pinned {
            audit_head: pinned.audit_head,
            changed: pinned.changed,
        }
    }
}

impl From<write::IssuerInstalled> for DoorOutcome {
    fn from(installed: write::IssuerInstalled) -> Self {
        Self::IssuerInstalled {
            issuer_epoch: installed.issuer_epoch,
            not_after: installed.not_after,
            audit_head: installed.audit_head,
        }
    }
}

impl DoorOutcome {
    /// A publication, from its durable mark and whether the gateway confirmed.
    pub fn published(mark: write::PublicationMark, confirmed: bool) -> Self {
        Self::Published {
            epoch: mark.epoch,
            transition_fingerprint: mark.transition_fingerprint,
            activation_at: mark.activation_at,
            confirmed,
        }
    }
}

/// Why the door refused, as a complete sentence for the local console.
///
/// The tunnel never sees these words: [`DoorRefusal::class`] folds them into
/// the coarse refusals of §8.5.4, and the detail goes to the log.
#[derive(Debug, thiserror::Error)]
pub enum DoorRefusal {
    #[error("cette action ne peut pas être demandée par ce connecteur : rien n'a été ouvert")]
    NotAllowedHere,
    #[error(
        "le motif et le demandeur sont ce que l'opérateur lit avant le toucher : ni l'un ni \
         l'autre ne peut être vide"
    )]
    TextMissing,
    #[error(
        "le motif est borné à {MAX_REASON_CHARS} caractères et le demandeur à \
         {MAX_REQUESTED_BY_CHARS} : rien n'a été ouvert"
    )]
    TextTooLong,
    #[error(
        "le motif et le demandeur ne peuvent contenir ni saut de ligne, ni caractère de contrôle, \
         ni caractère de mise en forme invisible : l'opérateur doit lire avant le toucher \
         exactement ce qui est écrit, et rien n'a été ouvert"
    )]
    TextUnprintable,
    #[error("la fenêtre d'une campagne doit être comprise entre 1 et {MAX_OPENING_WINDOW_SECS} s")]
    WindowOutOfRange,
    #[error(
        "une opération de la même famille attend déjà l'opérateur ({operation_id}) : elle figure \
         parmi les opérations en attente, et rien n'a été ouvert"
    )]
    AlreadyOpen { operation_id: Id16 },
    #[error(
        "cette campagne ne vise aucune cible : il n'y a rien à faire approuver par l'opérateur"
    )]
    NoTarget,
    #[error(
        "cette campagne vise plus de {} cibles, le plafond du §8.2",
        aether::certificates::status::MAX_CAMPAIGN_TARGETS
    )]
    TooManyTargets,
    #[error(
        "ce volume d'état ne contient aucun coffre chiffré : le compagnon n'aurait rien à ouvrir, \
         et CA-PQ ne signerait jamais"
    )]
    NoVault,
    #[error("ce registre ne contient aucune identité admise pour ce poste : rien n'a été ouvert")]
    PeerUnknown,
    #[error("ce poste est déjà révoqué, et la révocation est terminale : rien n'a été ouvert")]
    PeerRevoked,
    #[error(
        "le canal privé vers la gateway n'est pas disponible : les feuilles et les échéances de la \
         gateway ne se lisent qu'auprès d'elle, et rien n'a été ouvert"
    )]
    GatewayChannelUnavailable,
    #[error(
        "la gateway ne donne pas son compteur de révocations : mettre heliosd à jour sur la \
         gateway, puis recommencer ; rien n'a été ouvert"
    )]
    GatewayRevocationCounterMissing,
    #[error(
        "la gateway annonce le dernier numéro de révocation possible : aucune révocation ne peut \
         plus la viser, et rien n'a été ouvert ; le domaine est à reconstruire (ROTATION §10.2)"
    )]
    GatewayRevocationCounterExhausted,
    #[error(
        "la révocation n° {revocation_epoch} de la gateway est déjà déposée et lui est renvoyée \
         chaque minute : rien n'a été ouvert. Si cela dure, la gateway ne la reçoit pas, elle a \
         été restaurée, ou elle annonce un compteur faux ; déposée avant Helios 6.11.28, cette \
         révocation peut ne jamais être acceptée (ROTATION §10.2)"
    )]
    GatewayRevocationWaiting { revocation_epoch: u64 },
    #[error(
        "une chaîne de certificats est déjà ouverte, avec {remaining} étape(s) restante(s) : la \
         terminer par `chain next`, ou l'abandonner par `chain abandon`"
    )]
    ChainAlreadyOpen { remaining: usize },
    #[error(
        "aucune chaîne de certificats n'est ouverte dans ce volume : `chain open` en ouvre une"
    )]
    NoChain,
    #[error("cette chaîne est terminée : il ne reste rien à ouvrir")]
    ChainFinished,
    #[error("{0}. Approuver cette étape avant d'avancer, ou abandonner la chaîne.")]
    ChainStepIncomplete(String),
    #[error("l'étape n'a pas été ouverte : continuer le plan")]
    ChainStepNotDeposited,
    #[error("l'étape a pris effet : continuer le plan")]
    ChainStepLanded,
    #[error("la campagne de l'étape est encore ouverte jusqu'à {} : l'approuver", aether::display_time::format_paris_timestamp(*.expires_at))]
    ChainStepStillOpen { expires_at: u64 },
    #[error("la campagne de l'étape a été approuvée et reste ouverte jusqu'à {} : attendre son échéance", aether::display_time::format_paris_timestamp(*.expires_at))]
    ChainStepApproved { expires_at: u64 },
    #[error("le plan n'est plus sur cette étape : relire le plan")]
    ChainStepMoved { current: usize },
    #[error(
        "ce domaine n'épingle aucune CA TLS cliente : `pin-ca-tls` l'enregistre une fois, et une \
         rotation ne se vérifie pas sans elle"
    )]
    NoClientTlsAnchor,
    #[error(
        "une délégation a été installée pendant cette demande : l'époque {epoch} n'est plus la \
         suivante, et rien n'a été ouvert ; refaire la demande"
    )]
    IssuerEpochMoved { epoch: u64 },
    #[error(
        "une autre ancre CA-TLS est déjà épinglée ici : remplacer une ancre épinglée est une \
         rotation, et une rotation se signe (`astra campaign open --scope trust-authorities`, \
         puis dans Orion : Astra › Rotations)"
    )]
    ClientTlsAnchorAlreadyPinned,
    #[error("cette délégation ne s'installe pas ici, et rien n'a été enregistré : {0}")]
    DelegationRefused(crate::issuer::AdoptionError),
    #[error(
        "aucune transition gateway n'est enregistrée à l'époque {epoch} : rien n'a été publié"
    )]
    NoGatewayTransition { epoch: u64 },
    #[error(
        "la transition gateway de l'époque {epoch} a été avortée : l'époque reste consommée, et \
         rien n'a été publié"
    )]
    GatewayTransitionAborted { epoch: u64 },
    #[error(
        "la transition gateway de l'époque {epoch} a expiré sans être publiée : elle reste à \
         annuler depuis Orion, et rien n'a été publié"
    )]
    GatewayTransitionExpired { epoch: u64 },
    #[error(
        "le canal privé vers la gateway n'est pas disponible : une publication ne se relaie qu'à \
         elle, et rien n'a été publié"
    )]
    PublicationChannelUnavailable,
    #[error(
        "la clé que heliosd remet à Astra est absente : démarrer heliosd sur une gateway au TPM \
         provisionné. Aucune clé n'a été tirée"
    )]
    IssuerSealUnavailable,
    #[error(
        "cette copie n'est pas celle d'un coffre de ce domaine, ou son document de credentials ne \
         se vérifie pas sous l'ancre en service : rien n'a été écrit"
    )]
    VaultCopyRefused,
    #[error(
        "cette copie est antérieure à celle détenue, ou en diverge à révision égale : rien n'a \
         été écrit"
    )]
    VaultCopyStale,
    #[error(
        "ce document de credentials est d'une époque inférieure à celui en service : le remplacer \
         ferait reculer la liste des clés, et rien n'a été écrit"
    )]
    CredentialsRollback,
    #[error(
        "une rotation CA-PQ est en cours : Astra adopte lui-même le nouveau document à l'échéance, \
         et rien n'a été écrit"
    )]
    CredentialsDuringRotation,
    #[error(
        "erreur interne d'Astra : rien n'a été enregistré, le détail est dans le journal du service"
    )]
    NotRecorded,
    #[error(
        "erreur interne d'Astra : rien n'a été publié, le détail est dans le journal du service"
    )]
    NotPublished,
    #[error("le magasin des opérations refuse cette ouverture : {0}")]
    Store(SigningError),
    #[error(
        "erreur interne d'Astra : rien n'a été ouvert, le détail est dans le journal du service"
    )]
    Internal,
}

impl DoorRefusal {
    /// The coarse refusal the tunnel answers with (§8.5.4).
    ///
    /// A malformed text is the caller's own input and says nothing about the
    /// domain; a full store is a budget. Every decision about the domain —
    /// policy, uniqueness, targets, vault — is the same indistinct refusal.
    /// The exceptions are not decided here: `POST /operator/vault-copy` answers
    /// `409` for `AlreadyOpen` and `CredentialsDuringRotation`, because the
    /// sender retries them, and `412` for `VaultCopyStale`, which a copy with a
    /// newer revision passes. Only an administrator reaches that route (spec
    /// §8.5.4).
    pub fn class(&self) -> ServiceError {
        match self {
            Self::TextMissing
            | Self::TextTooLong
            | Self::TextUnprintable
            | Self::WindowOutOfRange => ServiceError::Protocol,
            Self::NotAllowedHere
            | Self::AlreadyOpen { .. }
            | Self::NoTarget
            | Self::TooManyTargets
            | Self::NoVault
            | Self::PeerUnknown
            | Self::PeerRevoked
            | Self::GatewayRevocationCounterMissing
            | Self::GatewayRevocationCounterExhausted
            | Self::GatewayRevocationWaiting { .. }
            | Self::ChainAlreadyOpen { .. }
            | Self::NoChain
            | Self::ChainFinished
            | Self::ChainStepIncomplete(_)
            | Self::ChainStepNotDeposited
            | Self::ChainStepLanded
            | Self::ChainStepStillOpen { .. }
            | Self::ChainStepApproved { .. }
            | Self::ChainStepMoved { .. }
            | Self::NoClientTlsAnchor
            | Self::IssuerEpochMoved { .. }
            | Self::ClientTlsAnchorAlreadyPinned
            | Self::DelegationRefused(_)
            | Self::NoGatewayTransition { .. }
            | Self::GatewayTransitionAborted { .. }
            | Self::GatewayTransitionExpired { .. }
            | Self::VaultCopyRefused
            | Self::CredentialsRollback
            | Self::CredentialsDuringRotation => ServiceError::Refused,
            Self::VaultCopyStale => ServiceError::Stale,
            Self::Store(SigningError::Full) => ServiceError::Throttled,
            Self::Store(_)
            | Self::GatewayChannelUnavailable
            | Self::PublicationChannelUnavailable
            | Self::IssuerSealUnavailable
            | Self::NotRecorded
            | Self::NotPublished
            | Self::Internal => ServiceError::Internal,
        }
    }

    /// The operation this refusal names, for the log.
    fn operation_id(&self) -> Option<Id16> {
        match self {
            Self::AlreadyOpen { operation_id } => Some(*operation_id),
            _ => None,
        }
    }
}

/// What each connector may reach: exactly the table of §5.2.
///
/// A datum, not a consequence: widening the tunnel to one more action is a
/// change of this match, and the match has no wildcard, so a new action
/// cannot be added without a decision for each connector.
pub fn allowed(connector: &DoorConnector, request: &DoorRequest) -> bool {
    let (console, tunnel) = match request {
        DoorRequest::FleetLeafs { .. } => (true, true),
        DoorRequest::TrustAuthorities { .. } => (true, true),
        DoorRequest::ClientRevocation { .. } => (true, true),
        DoorRequest::GatewayRevocation { .. } => (true, true),
        DoorRequest::GatewayIdentity { .. } => (true, true),
        DoorRequest::ChainOpen { .. } => (true, true),
        DoorRequest::ChainNext { .. } => (true, true),
        DoorRequest::ChainReopen { .. } => (true, true),
        DoorRequest::ChainAbandon {} => (true, true),
        DoorRequest::IssuerDelegation { .. } => (true, true),
        DoorRequest::IssuerRequest {} => (true, false),
        DoorRequest::PinCaTls { .. } => (true, false),
        DoorRequest::IssuerInstall { .. } => (true, false),
        DoorRequest::GatewayIdentityPublish { .. } => (true, true),
        DoorRequest::VaultCopy { .. } => (false, true),
    };
    match connector {
        DoorConnector::Console { .. } => console,
        DoorConnector::Tunnel { .. } => tunnel,
    }
}

impl AstraService {
    /// Performs one operator action, if this connector may ask for it.
    ///
    /// The policy first, then the action. Nothing the caller sent decides a
    /// target, a key or a policy: those come from the state this service
    /// holds.
    pub async fn door(
        &self,
        connector: DoorConnector,
        request: DoorRequest,
        now_unix: u64,
    ) -> Result<DoorOutcome, DoorRefusal> {
        self.door_within(connector, request, now_unix, GATEWAY_CALL_BOUND)
            .await
    }

    /// The door, with each call to the gateway cut short at `gateway_bound`.
    ///
    /// [`Self::door`] always passes [`GATEWAY_CALL_BOUND`]; the argument
    /// exists so that a test can watch a mute gateway give up without waiting
    /// the production bound out.
    async fn door_within(
        &self,
        connector: DoorConnector,
        request: DoorRequest,
        now_unix: u64,
        gateway_bound: Duration,
    ) -> Result<DoorOutcome, DoorRefusal> {
        let action = request.action();
        let outcome = if allowed(&connector, &request) {
            self.perform(&connector, request, now_unix, gateway_bound)
                .await
        } else {
            Err(DoorRefusal::NotAllowedHere)
        };
        match &outcome {
            Ok(DoorOutcome::Opened(Opening { opened, .. }))
            | Ok(DoorOutcome::ChainStep {
                opened: Some(Opening { opened, .. }),
                ..
            })
            | Ok(DoorOutcome::IssuerRequested {
                opened: Some(Opening { opened, .. }),
                ..
            }) => tracing::info!(
                connector = %connector,
                action,
                operation = %opened.operation_id,
                campaign = %opened.campaign_id,
                targets = opened.target_count,
                "operator campaign opened through the door"
            ),
            Ok(
                DoorOutcome::ChainStep { opened: None, .. }
                | DoorOutcome::ChainAbandoned { .. }
                | DoorOutcome::IssuerRequested { opened: None, .. },
            ) => tracing::info!(
                connector = %connector,
                action,
                "operator action performed through the door"
            ),
            Ok(DoorOutcome::Pinned {
                audit_head,
                changed,
            }) => tracing::info!(
                connector = %connector,
                action,
                %audit_head,
                changed,
                "client CA-TLS anchor pinned through the door"
            ),
            Ok(DoorOutcome::IssuerInstalled {
                issuer_epoch,
                not_after,
                audit_head,
            }) => tracing::info!(
                connector = %connector,
                action,
                issuer_epoch,
                not_after,
                %audit_head,
                "delegation recorded through the door"
            ),
            Ok(DoorOutcome::Published {
                epoch, confirmed, ..
            }) => tracing::info!(
                connector = %connector,
                action,
                epoch,
                confirmed,
                "gateway transition marked published through the door"
            ),
            // The fingerprint and the connector, which names the operator:
            // never the content, which is the vault itself.
            Ok(DoorOutcome::VaultCopied {
                fingerprint,
                credential_registry_epoch,
            }) => tracing::info!(
                connector = %connector,
                action,
                %fingerprint,
                credential_registry_epoch,
                "vault copy replaced through the door"
            ),
            Err(refusal) => tracing::warn!(
                connector = %connector,
                action,
                operation = refusal.operation_id().map(|id| id.to_string()),
                %refusal,
                "operator request refused at the door"
            ),
        }
        outcome
    }

    async fn perform(
        &self,
        connector: &DoorConnector,
        request: DoorRequest,
        now_unix: u64,
        gateway_bound: Duration,
    ) -> Result<DoorOutcome, DoorRefusal> {
        match request {
            DoorRequest::FleetLeafs { text } => open::open_campaign(
                self,
                connector,
                CampaignScope::FleetLeafs,
                text,
                |state| Ok(Resolved::targets(resolve::fleet_leaf_rows(state))),
                now_unix,
            )
            .await
            .map(DoorOutcome::Opened),
            DoorRequest::TrustAuthorities { text } => open::open_campaign(
                self,
                connector,
                CampaignScope::TrustAuthorities,
                text,
                |state| Ok(Resolved::targets(resolve::trust_authority_rows(state))),
                now_unix,
            )
            .await
            .map(DoorOutcome::Opened),
            DoorRequest::ClientRevocation { peer, text } => {
                self.learn_unknown_peer(&peer, now_unix, gateway_bound)
                    .await?;
                open::open_campaign(
                    self,
                    connector,
                    CampaignScope::EmergencyRevocation,
                    text,
                    |state| resolve::client_revocation(state, &peer),
                    now_unix,
                )
                .await
                .map(DoorOutcome::Opened)
            }
            DoorRequest::GatewayRevocation { text } => {
                open::check_text(&text)?;
                let identity = self.read_gateway_identity(gateway_bound).await?;
                open::open_campaign(
                    self,
                    connector,
                    CampaignScope::EmergencyRevocation,
                    text,
                    |state| resolve::gateway_revocation(state, &identity, now_unix),
                    now_unix,
                )
                .await
                .map(DoorOutcome::Opened)
            }
            DoorRequest::GatewayIdentity { text } => self
                .open_gateway_identity(connector, text, now_unix, gateway_bound)
                .await
                .map(DoorOutcome::Opened),
            DoorRequest::ChainOpen { text } => {
                self.chain_open(connector, text, now_unix, gateway_bound)
                    .await
            }
            DoorRequest::ChainNext { expected_step } => {
                self.chain_next(connector, expected_step, now_unix, gateway_bound)
                    .await
            }
            DoorRequest::ChainReopen { expected_step } => {
                self.chain_reopen(connector, expected_step, now_unix, gateway_bound)
                    .await
            }
            DoorRequest::ChainAbandon {} => self.chain_abandon().await,
            DoorRequest::IssuerDelegation { text } => {
                let volume = self.volume_writes.lock().await;
                let (request, opened) = self
                    .open_issuer_delegation(&volume, connector, text, now_unix)
                    .await?;
                Ok(DoorOutcome::IssuerRequested {
                    request,
                    opened: Some(opened),
                })
            }
            DoorRequest::IssuerRequest {} => {
                let volume = self.volume_writes.lock().await;
                let request = self.issuer_request_only(&volume, now_unix).await?;
                Ok(DoorOutcome::IssuerRequested {
                    request,
                    opened: None,
                })
            }
            DoorRequest::PinCaTls { fingerprint } => {
                let mut registry = self.registry.lock().await;
                write::pin_ca_tls(&mut registry, fingerprint, now_unix).map(DoorOutcome::from)
            }
            DoorRequest::IssuerInstall { authorization } => {
                // The key files an install reads are the ones an issuer
                // request writes, by epoch: the two never interleave.
                let _volume = self.volume_writes.lock().await;
                let mut registry = self.registry.lock().await;
                let installed = write::issuer_install(
                    &mut registry,
                    &self.state_dir,
                    &self.issuer_seal,
                    *authorization,
                    now_unix,
                )?;
                if self.adopt_recorded_issuer(&registry) {
                    tracing::info!(issuer_epoch = installed.issuer_epoch, "delegation adopted");
                } else {
                    tracing::error!(
                        issuer_epoch = installed.issuer_epoch,
                        "delegation recorded but not adopted: the previous issuer keeps serving"
                    );
                }
                Ok(DoorOutcome::from(installed))
            }
            DoorRequest::GatewayIdentityPublish {
                epoch,
                transition_fingerprint,
            } => {
                self.publish_gateway_transition(
                    epoch,
                    &transition_fingerprint,
                    now_unix,
                    gateway_bound,
                )
                .await
            }
            DoorRequest::VaultCopy {
                vault,
                credentials,
                replace_newer,
            } => {
                self.copy_vault(connector, vault, credentials, now_unix, replace_newer)
                    .await
            }
        }
    }

    /// Marks the transition published, then relays it with no lock held.
    ///
    /// The two halves of [`write::publish_gateway_transition`], split around
    /// the registry lock: the mark is persisted under it, and the relay — a
    /// call to a gateway that may be slow — happens after it is released.
    async fn publish_gateway_transition(
        &self,
        epoch: u64,
        transition_fingerprint: &Fingerprint,
        now_unix: u64,
        gateway_bound: Duration,
    ) -> Result<DoorOutcome, DoorRefusal> {
        // Before anything is marked, like the console that opened its channel
        // first: a publication with nowhere to go stays unmarked.
        let channel = self
            .gateway
            .as_ref()
            .ok_or(DoorRefusal::PublicationChannelUnavailable)?;
        let mark = {
            let mut registry = self.registry.lock().await;
            write::mark_gateway_transition_published(
                &mut registry,
                epoch,
                transition_fingerprint,
                now_unix,
            )?
        };
        let confirmed = write::relay_gateway_publication(channel, &mark, gateway_bound).await;
        Ok(DoorOutcome::published(mark, confirmed))
    }

    /// Freezes the gateway identity in service into a campaign.
    ///
    /// Shared by the isolated action and the gateway step of the chain.
    async fn open_gateway_identity(
        &self,
        connector: &DoorConnector,
        text: OpeningText,
        now_unix: u64,
        gateway_bound: Duration,
    ) -> Result<Opening, DoorRefusal> {
        open::check_text(&text)?;
        let identity = self.read_gateway_identity(gateway_bound).await?;
        // Exported because the companion cannot verify the §5 request's
        // continuity signature without the leaf in service, and it holds no
        // copy of it. Public material: the same leaf every admitted client
        // pins. Written before the opening, so that a write that fails leaves
        // nothing pending.
        self.export_active_gateway_certificate(&identity)?;
        let mut opening = open::open_campaign(
            self,
            connector,
            CampaignScope::GatewayIdentity,
            text,
            |state| Ok(resolve::gateway_identity(state, &identity)),
            now_unix,
        )
        .await?;
        // The tunnel has no file to read: the leaf travels in the answer, and
        // Orion checks it against the fingerprint the campaign froze.
        opening.opened.gateway_certificate = Some(identity.pq_certificate);
        Ok(opening)
    }

    /// Learns an admitted peer this registry has never held, before a
    /// revocation resolves it.
    ///
    /// Three answers, kept apart. The gateway admits the peer: it is held
    /// now. The gateway answers that it does not know the key: nothing is
    /// learned, and the resolve refuses the peer by name (`PeerUnknown`). The
    /// gateway cannot be read, or does not answer within the bound: the door
    /// cannot tell an unknown peer from an unread one, so it refuses on the
    /// channel instead of saying the peer does not exist.
    ///
    /// The registry is checked under its lock, which is released before the
    /// call: the transcription awaits the channel.
    async fn learn_unknown_peer(
        &self,
        peer: &WireGuardKey,
        now_unix: u64,
        gateway_bound: Duration,
    ) -> Result<(), DoorRefusal> {
        if self.gateway.is_none() || self.holds_peer(peer).await {
            return Ok(());
        }
        let outcome = tokio::time::timeout(
            gateway_bound,
            crate::renewal::learn_peer(self, peer, now_unix),
        )
        .await;
        match outcome {
            Ok(Ok(())) => {
                tracing::info!(
                    peer = %peer.to_base64(),
                    "an admitted peer unknown to this registry was learned from the gateway"
                );
                Ok(())
            }
            Ok(Err(crate::renewal::LearnError::NotAdmitted)) => Ok(()),
            Ok(Err(crate::renewal::LearnError::Channel(reason))) => {
                if self.holds_peer(peer).await {
                    return Ok(());
                }
                tracing::error!(
                    peer = %peer.to_base64(),
                    %reason,
                    "the door could not read the peer from the gateway"
                );
                Err(DoorRefusal::GatewayChannelUnavailable)
            }
            Ok(Err(crate::renewal::LearnError::Local(reason))) => {
                tracing::error!(
                    peer = %peer.to_base64(),
                    %reason,
                    "the gateway answered, but this authority could not record it"
                );
                Err(DoorRefusal::Internal)
            }
            Err(_) => {
                tracing::error!(
                    peer = %peer.to_base64(),
                    bound_ms = gateway_bound.as_millis(),
                    "the gateway did not answer the peer read within the bound"
                );
                Err(DoorRefusal::GatewayChannelUnavailable)
            }
        }
    }

    async fn holds_peer(&self, peer: &WireGuardKey) -> bool {
        let registry = self.registry.lock().await;
        registry.peer(peer).is_some()
    }

    /// What the daemon serves right now, read before any lock is taken.
    ///
    /// Neither the registry nor the operation store is held across the call:
    /// a slow gateway would otherwise stall every other request. The volume
    /// gate a chain step holds is, so the call ends at `gateway_bound`.
    async fn read_gateway_identity(
        &self,
        gateway_bound: Duration,
    ) -> Result<astra_channel::GatewayIdentityView, DoorRefusal> {
        let channel = self
            .gateway
            .as_ref()
            .ok_or(DoorRefusal::GatewayChannelUnavailable)?;
        match tokio::time::timeout(gateway_bound, channel.gateway_identity()).await {
            Ok(Ok(identity)) => Ok(identity),
            Ok(Err(error)) => {
                tracing::error!(%error, "the door could not read the gateway identity");
                Err(DoorRefusal::GatewayChannelUnavailable)
            }
            Err(_) => {
                tracing::error!(
                    bound_ms = gateway_bound.as_millis(),
                    "the gateway did not answer the identity read within the bound"
                );
                Err(DoorRefusal::GatewayChannelUnavailable)
            }
        }
    }

    /// Writes the leaf in service where the companion expects to find it.
    ///
    /// Rewritten on every campaign, at a fixed name in the state volume: the
    /// caller never chooses the path.
    fn export_active_gateway_certificate(
        &self,
        identity: &astra_channel::GatewayIdentityView,
    ) -> Result<(), DoorRefusal> {
        let bytes = serde_json::to_vec_pretty(&identity.pq_certificate).map_err(|error| {
            tracing::error!(%error, "the door could not encode the gateway leaf in service");
            DoorRefusal::Internal
        })?;
        let path = self.state_dir.join(GATEWAY_ACTIVE_CERTIFICATE_FILE);
        std::fs::write(&path, bytes).map_err(|error| {
            tracing::error!(%error, path = %path.display(), "the door could not export the gateway leaf");
            DoorRefusal::Internal
        })
    }
}
