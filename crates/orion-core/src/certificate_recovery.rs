//! Recovery of an expired client identity, from the client — spec §7.5.
//!
//! # Why this cannot reuse the renewal path
//!
//! Every step of [`crate::certificate_renewal`] travels inside the tunnel,
//! and the tunnel is what has expired. An expired leaf is refused by mTLS, by
//! QUIC and by every ordinary validator; there is no route left to ask on. So
//! this module talks to Astra's **public origin** instead, and the proofs move
//! from the transport into the objects:
//!
//! - the expired private key signs the request, as a historical proof that
//!   `ExpiredCertificateRecoveryRequest::verify_historical` checks without ever
//!   accepting the certificate for anything else;
//! - an operator answers a challenge Astra issued, at a security key;
//! - `CA-PQ` — not the delegated issuer — signs the staging and the grant.
//!
//! # The commit goes back out the same way
//!
//! A client that has just installed its new generation still has no tunnel:
//! the gateway only starts accepting it once the commit has landed. So the
//! commit is posted to Astra, which relays it on the private channel. The
//! gateway refuses anything on that link whose pending stage was not opened by
//! the `CA-PQ` recovery authorization presented beside it, so relaying it
//! grants the authority nothing it did not already have.
//!
//! # Limite connue : la clé privée expirée doit exister encore
//!
//! §7.5 is explicit, and so is this module: if the old private key went with
//! the DPAPI or TPM store that held it, no historical proof can be produced
//! and this path does not apply. What is left is an operator re-admission
//! under two credentials — a different operation, which creates a new
//! continuity rather than extending one. [`RecoveryError::NoHistoricalProof`]
//! says exactly that rather than failing at a signature nobody can read.

use std::path::Path;
use std::time::Duration;

use aether::certificates::client::{
    ClientCertificateRotationGrant, ClientCertificateStageCommit, ExpiredCertificateRecoveryRequest,
};
use aether::certificates::encoding::{
    generate_ml_dsa_87_keypair, DerCertificate, Fingerprint, Id16, MlDsa87Signature,
};
use aether::certificates::transport::{
    ExpiredRecoveryCommitDeposit, ExpiredRecoveryOperationView, ExpiredRecoveryState,
};
use aether::certificates::x509::{client_rotation_csr, ClientRotationCsr};
use aether::certificates::{CertificateError, CERTIFICATE_FORMAT_VERSION};
use aether::key_negotiation::PqCertificate;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::certificate_renewal::{candidate_identity_of, RenewalError};
use crate::certificates::TrustError;
use crate::commit_outbox::RecoveryOperation;
use crate::identity_store::{ClientIdentityBundle, ProtectedIdentityStore};

/// How long one call to the public origin may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(15);

/// Public Astra responses are bounded at 128 KiB (spec §8.2).
const MAX_ANSWER_BYTES: usize = 128 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error("recovery transport: {0}")]
    Transport(String),
    #[error("the authority answered {status}")]
    Status { status: u16 },
    #[error("the authority's answer could not be read: {0}")]
    Malformed(String),
    #[error(
        "the private key of the expired generation is gone, so no historical proof can be \
         produced; this identity is restored by an operator re-admission under two credentials, \
         not by a recovery"
    )]
    NoHistoricalProof,
    #[error("this profile carries no trust material, so there is no authority to ask")]
    TrustMaterialMissing,
    #[error("this identity has not expired; an ordinary renewal is the way")]
    NotExpired,
    #[error("the authority refused this recovery")]
    Refused,
    #[error("the recovery is still waiting for an operator")]
    AwaitingOperator,
    #[error("the authority reports a grant it did not send")]
    GrantMissing,
    #[error("identity store: {0}")]
    Identity(String),
    #[error("certificate: {0}")]
    Certificate(#[from] CertificateError),
    #[error("trust store: {0}")]
    Store(#[from] TrustError),
}

impl From<RenewalError> for RecoveryError {
    fn from(error: RenewalError) -> Self {
        Self::Identity(error.to_string())
    }
}

/// Where a recovery stands, as an interface shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryStep {
    /// The request is posted. The identifier is what the user reads out to
    /// whoever holds a security key — there is no other channel left.
    AwaitingOperator { operation_id: Id16 },
    /// The operator answered and the gateway staged the candidate.
    Issuing { operation_id: Id16 },
    /// Installed locally and committed at the gateway.
    ///
    /// The successor is never served before this instant. A current recovery
    /// reaches it during the operator ceremony and is therefore usable as soon
    /// as the double commit succeeds; older operations may still carry a
    /// future activation instant.
    Recovered { generation: u64, activation_at: u64 },
}

/// One recovery, from the signed request to the relayed commit.
pub struct RecoverySession {
    base: String,
    http: reqwest::Client,
    operation_id: Id16,
    request: Box<ExpiredCertificateRecoveryRequest>,
    keys: CandidateKeys,
    // The authority accepts only the identical signed commit on a retry.
    pending_commit: tokio::sync::Mutex<Option<ClientCertificateStageCommit>>,
}

struct CandidateKeys {
    tls: ClientRotationCsr,
    pq_private_key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for RecoverySession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoverySession")
            .field("operation_id", &self.operation_id.to_hex())
            .field("candidate_keys", &"***")
            .finish()
    }
}

impl RecoverySession {
    pub fn operation_id(&self) -> Id16 {
        self.operation_id
    }

    /// Whether this recovery can be abandoned for a new one to be opened.
    ///
    /// Only the authority's refusal of the operation, or the end of the
    /// signed request. A transport failure, a throttled or failing authority
    /// and a local failure pass: the same operation may still conclude.
    pub fn is_over(&self, failure: Option<&RecoveryError>, now_unix: u64) -> bool {
        matches!(failure, Some(RecoveryError::Status { status: 403 }))
            || now_unix >= self.request.expires_at
    }

    /// The public origin this recovery is waiting on.
    ///
    /// Read by the interface to render the line the operator has to run: the
    /// identifier alone is not enough, because that operator is on another
    /// machine and has no way to know which authority opened the operation.
    pub fn authority_url(&self) -> &str {
        &self.base
    }
}

/// Assembles and double-signs the request, from the store and from nothing else.
///
/// Split out from [`begin`] so the decisions can be checked without a network
/// and without an OS identity store: whether this identity has actually
/// expired, which operator credential the request names, which generation it
/// asks for, and that both halves sign it. What remains in `begin` is the
/// transport and the sealed material it reads.
///
/// # Order
///
/// Expiry is confirmed **before** anything is generated. A client that ran
/// this on a live identity would burn a generation and ask an operator for a
/// touch that an ordinary renewal would have got without one.
fn build_request(
    state: &crate::certificates::TrustState,
    expired_pq: PqCertificate,
    expired_tls: DerCertificate,
    expired_pq_private_key: &Zeroizing<Vec<u8>>,
    astra_challenge: [u8; 32],
    now_unix: u64,
) -> Result<(ExpiredCertificateRecoveryRequest, CandidateKeys), RecoveryError> {
    if now_unix < expired_pq.not_after_unix {
        return Err(RecoveryError::NotExpired);
    }
    // The operator credential this request names. Any active row will do —
    // the operator picks the physical key — and naming one is what lets Astra
    // and the companion agree on which row an assertion must verify under.
    let credential_id = state
        .astra
        .credential_bindings
        .values()
        .find(|binding| binding.state == aether::certificates::approval::CredentialState::Active)
        .map(|binding| binding.credential_id.clone())
        .ok_or_else(|| {
            RecoveryError::Identity(
                "ce profil ne connaît aucun credential opérateur actif : sans lui personne ne \
                 peut approuver une récupération"
                    .into(),
            )
        })?;

    let tls = client_rotation_csr(&subject_of(&expired_pq))?;
    let (pq_private_key, pq_public_key) = generate_ml_dsa_87_keypair()?;

    let mut request_id = [0u8; 16];
    aether::random::fill_public(&mut request_id)
        .map_err(|_| CertificateError::RandomnessUnavailable)?;
    let request = ExpiredCertificateRecoveryRequest {
        format_version: CERTIFICATE_FORMAT_VERSION,
        protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
        trust_domain_id: state.trust_domain_id,
        astra_challenge,
        request_id: Id16::new(request_id)?,
        gateway_wg_public_key: state.gateway.gateway_wg_public_key,
        server_name: state.gateway.server_name.clone(),
        client_wg_public_key: state.client_wg_public_key,
        expired_generation: state.certificates.active.generation,
        requested_generation: state
            .certificates
            .active
            .generation
            .checked_add(1)
            .ok_or(CertificateError::ArithmeticOverflow)?,
        expired_tls_certificate: expired_tls,
        expired_pq_certificate: expired_pq,
        tls_csr: tls.csr.clone(),
        new_ml_dsa_87_public_key: pq_public_key,
        credential_id,
        created_at: now_unix,
        expires_at: now_unix
            .checked_add(aether::certificates::approval::MAX_APPROVAL_LIFETIME_SECS)
            .ok_or(CertificateError::ArithmeticOverflow)?,
        expired_pq_signature: MlDsa87Signature::placeholder(),
        new_pq_signature: MlDsa87Signature::placeholder(),
    }
    .sign(expired_pq_private_key, &pq_private_key)?;

    Ok((
        request,
        CandidateKeys {
            tls,
            pq_private_key,
        },
    ))
}

/// Opens a recovery: draws the new keys, signs the request, posts it.
///
/// # Order
///
/// The identity is read and the expiry is **confirmed** before anything is
/// generated: a client that ran this on a live identity would burn a
/// generation and ask an operator for a touch that an ordinary renewal would
/// have got without one.
pub async fn begin(
    settings: &crate::KeyNegotiationSettings,
    now_unix: u64,
) -> Result<(RecoverySession, RecoveryStep), RecoveryError> {
    let identity = settings.identity.trim();
    if identity.is_empty() {
        return Err(RecoveryError::Identity(
            "ce profil ne nomme aucune identité protégée".into(),
        ));
    }
    let identities = ProtectedIdentityStore::for_current_user()
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;
    let bundle = identities
        .load(identity)
        .map_err(|_| RecoveryError::NoHistoricalProof)?;

    let config = crate::config::ClientConfig::path()
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;
    let store = crate::certificate_renewal::open_identity_store(
        config.parent().unwrap_or_else(|| Path::new(".")),
        settings,
        &bundle,
    )?;

    begin_with_material(&bundle, store.state(), now_unix).await
}

/// [`begin`], with the sealed material already read.
pub async fn begin_with_material(
    bundle: &ClientIdentityBundle,
    state: &crate::certificates::TrustState,
    now_unix: u64,
) -> Result<(RecoverySession, RecoveryStep), RecoveryError> {
    let expired_pq = crate::certificate_renewal::client_pq_leaf(bundle)?;
    let expired_tls = leaf_of(bundle)?;
    let expired_pq_private_key =
        decode_secret(bundle.pq_private_key.expose(), "clé privée PQ expirée")?;

    let authority = state.astra.authority_url.trim_end_matches('/').to_string();
    if authority.is_empty() {
        return Err(RecoveryError::TrustMaterialMissing);
    }

    let http = public_client()?;

    let challenge: ChallengeResponse = post_json(
        &http,
        &format!("{authority}/v1/client-rotation/challenge"),
        &serde_json::Value::Null,
    )
    .await?;

    let (request, keys) = build_request(
        state,
        expired_pq,
        expired_tls,
        &expired_pq_private_key,
        challenge.astra_challenge,
        now_unix,
    )?;

    let view: ExpiredRecoveryOperationView = post_json(
        &http,
        &format!("{authority}/v1/client-rotation/recovery"),
        &request,
    )
    .await?;
    let session = RecoverySession {
        base: authority,
        http,
        operation_id: view.operation_id,
        request: Box::new(request),
        keys,
        pending_commit: tokio::sync::Mutex::new(None),
    };
    let step = session.step_of(&view)?;
    Ok((session, step))
}

/// Sends again, byte for byte, the commit an earlier process kept for the
/// candidate the store holds, to the operation it named, and adopts that
/// candidate once the authority confirms. `None` when there is nothing to
/// send. To run before a recovery is opened.
pub async fn replay_kept_commit(
    settings: &crate::KeyNegotiationSettings,
    now_unix: u64,
) -> Result<Option<RecoveryStep>, RecoveryError> {
    let identity = settings.identity.trim();
    if identity.is_empty() || settings.trust.is_none() {
        return Ok(None);
    }
    let config = crate::config::ClientConfig::path()
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;
    let directory = config.parent().unwrap_or_else(|| Path::new("."));
    if !crate::commit_outbox::any_kept(directory) {
        return Ok(None);
    }
    let identities = ProtectedIdentityStore::for_current_user()
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;
    // `begin` reports an unreadable identity itself.
    let Ok(bundle) = identities.load(identity) else {
        return Ok(None);
    };
    let mut store = crate::certificate_renewal::open_identity_store(directory, settings, &bundle)?;
    store.reload()?;
    let Some(kept) = crate::commit_outbox::load(&store, now_unix) else {
        return Ok(None);
    };
    // A renewal commit goes to the gateway: see `certificate_renewal`.
    let Some(operation) = kept.recovery else {
        return Ok(None);
    };

    let authority = store.state().astra.authority_url.trim_end_matches('/');
    let answer = post_bytes::<ExpiredRecoveryOperationView>(
        &public_client()?,
        &commit_route(authority, &operation.operation_id),
        kept.body,
    )
    .await;
    let answer = match answer {
        Ok(view)
            if view.operation_id == operation.operation_id
                && view
                    .request_fingerprint
                    .matches(&operation.request_fingerprint)
                && view.client_wg_public_key == store.state().client_wg_public_key
                && view.state == ExpiredRecoveryState::Committed =>
        {
            Ok(())
        }
        Ok(_) => Err(RecoveryError::Refused),
        Err(error) => Err(error),
    };
    forget_if_refused(&store, &answer);
    answer?;

    store.commit_staged_candidate(
        &kept.commit.stage_id,
        &kept.commit.fingerprint(),
        kept.commit.committed_at,
    )?;
    crate::commit_outbox::forget(&store);
    let activation_at = store
        .state()
        .certificates
        .activation_at
        .unwrap_or(kept.commit.committed_at);
    crate::certificate_renewal::promote_due(&mut store, &identities, identity, now_unix)?;
    Ok(Some(RecoveryStep::Recovered {
        generation: kept.commit.staged_generation,
        activation_at,
    }))
}

/// Takes one more step on a recovery already opened.
///
/// Idempotent while the operator is absent: it reports
/// [`RecoveryStep::AwaitingOperator`] again and changes nothing.
pub async fn resume(
    session: &RecoverySession,
    settings: &crate::KeyNegotiationSettings,
    now_unix: u64,
) -> Result<RecoveryStep, RecoveryError> {
    let view: ExpiredRecoveryOperationView = get_json(
        &session.http,
        &format!(
            "{}/v1/client-rotation/recovery/{}",
            session.base,
            session.operation_id.to_hex()
        ),
    )
    .await?;
    match session.step_of(&view)? {
        RecoveryStep::Recovered { .. } => Err(RecoveryError::Malformed(
            "step_of never concludes a recovery on its own".into(),
        )),
        step @ RecoveryStep::AwaitingOperator { .. } => Ok(step),
        RecoveryStep::Issuing { operation_id } => match view.grant {
            Some(grant) => install(session, settings, *grant, now_unix).await,
            None => Ok(RecoveryStep::Issuing { operation_id }),
        },
    }
}

impl RecoverySession {
    /// The answer must name this operation, request and client.
    fn step_of(&self, view: &ExpiredRecoveryOperationView) -> Result<RecoveryStep, RecoveryError> {
        if view.operation_id != self.operation_id
            || !view
                .request_fingerprint
                .matches(&self.request.fingerprint())
            || view.client_wg_public_key != self.request.client_wg_public_key
        {
            return Err(RecoveryError::Refused);
        }
        Ok(match view.state {
            ExpiredRecoveryState::AwaitingOperator => RecoveryStep::AwaitingOperator {
                operation_id: self.operation_id,
            },
            ExpiredRecoveryState::Staged
            | ExpiredRecoveryState::Granted
            | ExpiredRecoveryState::Committed => RecoveryStep::Issuing {
                operation_id: self.operation_id,
            },
        })
    }

    /// A successful HTTP response confirms a commit only for this operation.
    fn confirm_commit(&self, view: &ExpiredRecoveryOperationView) -> Result<(), RecoveryError> {
        self.step_of(view)?;
        if view.state != ExpiredRecoveryState::Committed {
            return Err(RecoveryError::Refused);
        }
        Ok(())
    }

    async fn deposit_commit(
        &self,
        commit: &ClientCertificateStageCommit,
    ) -> Result<(), RecoveryError> {
        let confirmation: ExpiredRecoveryOperationView = post_bytes(
            &self.http,
            &commit_route(&self.base, &self.operation_id),
            deposit_body(commit)?,
        )
        .await?;
        self.confirm_commit(&confirmation)
    }

    /// [`Self::deposit_commit`], with the exact body on disk before it leaves
    /// and until the authority has decided.
    async fn deposit_kept(
        &self,
        store: &crate::certificates::TrustStore,
        commit: &ClientCertificateStageCommit,
    ) -> Result<(), RecoveryError> {
        crate::commit_outbox::keep(
            store,
            self.request.expires_at,
            &deposit_body(commit)?,
            Some(RecoveryOperation {
                operation_id: self.operation_id,
                request_fingerprint: self.request.fingerprint(),
            }),
        )
        .map_err(TrustError::Io)?;
        let answer = self.deposit_commit(commit).await;
        forget_if_refused(store, &answer);
        answer
    }
}

fn commit_route(base: &str, operation_id: &Id16) -> String {
    format!(
        "{base}/v1/client-rotation/recovery/{}/commit",
        operation_id.to_hex()
    )
}

fn deposit_body(commit: &ClientCertificateStageCommit) -> Result<Vec<u8>, RecoveryError> {
    serde_json::to_vec(&ExpiredRecoveryCommitDeposit {
        commit: Box::new(commit.clone()),
    })
    .map_err(|error| RecoveryError::Malformed(error.to_string()))
}

/// A refusal of the deposit is final: sending it again changes nothing.
fn forget_if_refused(store: &crate::certificates::TrustStore, answer: &Result<(), RecoveryError>) {
    if matches!(answer, Err(RecoveryError::Status { status: 400 | 403 })) {
        crate::commit_outbox::forget(store);
    }
}

/// Verifies the grant, seals the candidate, commits at both ends.
///
/// The order is the renewal's and it is not interchangeable: verify before
/// writing, seal the private keys before the store names a certificate they
/// belong to, persist the candidate before the commit travels, and commit
/// locally only once the gateway has confirmed. A client that reversed the
/// last two would hold a generation the gateway never heard of, and would
/// present it at activation to a peer that refuses it — with no tunnel left to
/// say so on.
async fn install(
    session: &RecoverySession,
    settings: &crate::KeyNegotiationSettings,
    grant: ClientCertificateRotationGrant,
    now_unix: u64,
) -> Result<RecoveryStep, RecoveryError> {
    // One operation owns its candidate and exact signed commit. Serializing
    // installation also keeps concurrent retries from signing different bytes.
    let mut pending_commit = session.pending_commit.lock().await;
    let identity = settings.identity.trim();
    let identities = ProtectedIdentityStore::for_current_user()
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;
    let bundle = identities
        .load(identity)
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;
    let config = crate::config::ClientConfig::path()
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;
    let mut store = crate::certificate_renewal::open_identity_store(
        config.parent().unwrap_or_else(|| Path::new(".")),
        settings,
        &bundle,
    )?;

    // A commit kept for this very grant may already have been taken at both
    // ends, its answer lost. The grant was judged before that commit was
    // signed and its lease has run out since: judging it again would refuse
    // the replay for good. Any other grant goes through every check below.
    let grant_fingerprint = grant.fingerprint()?;
    if let Some(commit) = pending_commit.as_ref().filter(|commit| {
        commit.stage_id == grant.stage_receipt.stage_id
            && commit.grant_fingerprint == grant_fingerprint
    }) {
        // Committed here already, only the promotion is left: nothing is
        // deposited again. `resume` has still read the operation from Astra
        // to obtain this grant.
        if !committed_next(&store, &grant)? {
            session.deposit_kept(&store, commit).await?;
            // At the instant of the commit, which was within the lease.
            store.commit_staged_candidate(
                &commit.stage_id,
                &commit.fingerprint(),
                commit.committed_at,
            )?;
        }
        crate::commit_outbox::forget(&store);
        crate::certificate_renewal::promote_due(&mut store, &identities, identity, now_unix)?;
        return Ok(RecoveryStep::Recovered {
            generation: grant.next_generation,
            activation_at: grant.window.activation_at,
        });
    }

    {
        let state = store.state();
        let gateway = &state.gateway;
        let tls_anchors = state.client_tls_ca.acceptable_anchors(now_unix);
        // The receipt names the leaf that signed it: the served one, which
        // past `activation_at` may be the installed successor.
        let (gateway_pq_public_key, gateway_fingerprint) = gateway.receipt_signer(
            &grant.stage_receipt.gateway_certificate_fingerprint,
            now_unix,
        )?;
        grant.verify_for_recovery(
            &gateway.current_ca_public_key,
            &gateway_pq_public_key,
            &gateway_fingerprint,
            &state.trust_domain_id,
            gateway.ca_epoch,
            state.client_tls_ca.ca_tls_epoch,
            &gateway.gateway_wg_public_key,
            &gateway.server_name,
            &state.client_wg_public_key,
            &session.request,
            &tls_anchors,
            Some(&state.astra.astra_policy_fingerprint),
            now_unix,
        )?;
    }

    if pending_commit.is_some() {
        return Err(RecoveryError::Refused);
    }

    // Before the keys: a grant the store refuses must not have overwritten
    // those of the candidate it keeps.
    store.check_grant_slot(&grant, now_unix)?;
    let encode = base64::engine::general_purpose::STANDARD;
    let candidate = ClientIdentityBundle {
        identity: candidate_identity_of(identity),
        certificate_chain: vec![encode.encode(grant.next_tls_certificate.as_bytes())],
        private_key: encode
            .encode(session.keys.tls.private_key_der.as_slice())
            .into(),
        pq_certificate: encode.encode(
            serde_json::to_vec(&grant.next_pq_certificate)
                .map_err(|error| RecoveryError::Malformed(error.to_string()))?,
        ),
        pq_private_key: encode.encode(session.keys.pq_private_key.as_slice()).into(),
    };
    candidate
        .validate()
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;
    identities
        .store(&candidate)
        .map_err(|error| RecoveryError::Identity(error.to_string()))?;

    store.stage_verified_grant(&grant, now_unix)?;

    let expired_pq_private_key =
        decode_secret(bundle.pq_private_key.expose(), "clé privée PQ expirée")?;
    let receipt = &grant.stage_receipt;
    let commit = cached_recovery_commit(
        &mut pending_commit,
        receipt.stage_id,
        grant_fingerprint,
        || {
            Ok(ClientCertificateStageCommit {
                format_version: CERTIFICATE_FORMAT_VERSION,
                protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
                trust_domain_id: grant.trust_domain_id,
                stage_id: receipt.stage_id,
                grant_fingerprint,
                stage_receipt_fingerprint: grant.stage_receipt_fingerprint,
                gateway_wg_public_key: grant.gateway_wg_public_key,
                client_wg_public_key: grant.client_wg_public_key,
                active_generation: grant.active_generation,
                staged_generation: grant.next_generation,
                staged_tls_certificate_fingerprint: grant.next_tls_certificate.fingerprint(),
                staged_pq_certificate_fingerprint: receipt.staged_pq_certificate_fingerprint,
                stage_expires_at: grant.stage_expires_at,
                committed_at: now_unix,
                active_pq_signature: MlDsa87Signature::placeholder(),
                staged_pq_signature: MlDsa87Signature::placeholder(),
            }
            .sign(&expired_pq_private_key, &session.keys.pq_private_key)?)
        },
    )?;

    session.deposit_kept(&store, &commit).await?;

    store.commit_staged_candidate(&receipt.stage_id, &commit.fingerprint(), now_unix)?;
    crate::commit_outbox::forget(&store);
    // Recovery activation is already due when the double commit succeeds.
    // Move the sealed key pair before reporting success so the very next QUIC
    // negotiation presents the generation the gateway has just admitted.
    crate::certificate_renewal::promote_due(&mut store, &identities, identity, now_unix)?;
    Ok(RecoveryStep::Recovered {
        generation: grant.next_generation,
        activation_at: grant.window.activation_at,
    })
}

/// Whether the store already holds the generation of `grant` as `next`,
/// through the staging it names.
fn committed_next(
    store: &crate::certificates::TrustStore,
    grant: &ClientCertificateRotationGrant,
) -> Result<bool, RecoveryError> {
    let candidate = grant.candidate()?;
    let certificates = &store.state().certificates;
    Ok(certificates
        .last_committed_stage
        .as_ref()
        .is_some_and(|committed| committed.stage_id == grant.stage_receipt.stage_id)
        && certificates.next.as_ref() == Some(&candidate))
}

/// Builds once and reuses the exact signed commit for this session's retry.
fn cached_recovery_commit(
    cached: &mut Option<ClientCertificateStageCommit>,
    stage_id: Id16,
    grant_fingerprint: Fingerprint,
    build: impl FnOnce() -> Result<ClientCertificateStageCommit, RecoveryError>,
) -> Result<ClientCertificateStageCommit, RecoveryError> {
    if let Some(commit) = cached.as_ref() {
        if commit.stage_id != stage_id || commit.grant_fingerprint != grant_fingerprint {
            return Err(RecoveryError::Refused);
        }
        return Ok(commit.clone());
    }
    let commit = build()?;
    if commit.stage_id != stage_id || commit.grant_fingerprint != grant_fingerprint {
        return Err(RecoveryError::Refused);
    }
    *cached = Some(commit.clone());
    Ok(commit)
}

/// The nonce Astra issues for one recovery request.
#[derive(Debug, serde::Deserialize)]
struct ChallengeResponse {
    astra_challenge: [u8; 32],
}

/// The common name the recovered generation keeps.
///
/// Carried through unchanged: a recovery restores an identity, it never
/// renames one.
fn subject_of(expired: &PqCertificate) -> String {
    expired.subject.clone()
}

fn leaf_of(bundle: &ClientIdentityBundle) -> Result<DerCertificate, RecoveryError> {
    let encoded = bundle
        .certificate_chain
        .first()
        .ok_or(RecoveryError::NoHistoricalProof)?;
    let der = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| RecoveryError::NoHistoricalProof)?;
    DerCertificate::new(der).map_err(RecoveryError::Certificate)
}

fn decode_secret(value: &str, what: &str) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map(Zeroizing::new)
        .map_err(|_| RecoveryError::Identity(format!("{what} : base64 illisible")))
}

async fn post_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    body: &B,
) -> Result<T, RecoveryError> {
    let encoded =
        serde_json::to_vec(body).map_err(|error| RecoveryError::Malformed(error.to_string()))?;
    post_bytes(http, url, encoded).await
}

async fn post_bytes<T: serde::de::DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    body: Vec<u8>,
) -> Result<T, RecoveryError> {
    let response = http
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| RecoveryError::Transport(error.to_string()))?;
    decode_response(response).await
}

/// The HTTP client of the authority's public origin.
fn public_client() -> Result<reqwest::Client, RecoveryError> {
    reqwest::Client::builder()
        .timeout(CALL_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| RecoveryError::Transport(error.to_string()))
}

async fn get_json<T: serde::de::DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
) -> Result<T, RecoveryError> {
    let response = http
        .get(url)
        .send()
        .await
        .map_err(|error| RecoveryError::Transport(error.to_string()))?;
    decode_response(response).await
}

async fn decode_response<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, RecoveryError> {
    let status = response.status();
    if !status.is_success() {
        return Err(RecoveryError::Status {
            status: status.as_u16(),
        });
    }
    let bytes = crate::certificate_http::read_bounded(response, MAX_ANSWER_BYTES)
        .await
        .map_err(|error| match error {
            crate::certificate_http::BodyError::TooLarge => {
                RecoveryError::Malformed("answer exceeds the ceiling".into())
            }
            crate::certificate_http::BodyError::Transport(error) => {
                RecoveryError::Transport(error.to_string())
            }
        })?;
    serde_json::from_slice(&bytes).map_err(|error| RecoveryError::Malformed(error.to_string()))
}

/// The fingerprint the interface shows while a recovery waits.
pub fn request_fingerprint(session: &RecoverySession) -> Fingerprint {
    session.request.fingerprint()
}

#[cfg(test)]
#[cfg(feature = "certificate-signing")]
mod tests {
    use super::*;
    use crate::test_domain::{domain, store, Domain, NOW, SERVER_NAME, SUBJECT};
    use aether::certificates::approval::{AstraCredentialBinding, CredentialState};
    use aether::certificates::client::ClientCertificateGeneration;
    use aether::certificates::encoding::WireGuardKey;
    use aether::certificates::transport::ExpiredRecoveryState;
    use aether::key_negotiation::{
        issue_pq_certificate, PqCertificateRole, PQ_CERTIFICATE_VERSION,
    };

    /// The instant the recovery is attempted: past the fixture's expiry.
    const LATER: u64 = NOW + 20 * 86_400;

    /// The client's own leaf, already expired. A recovery exists for exactly
    /// this document — no ordinary renewal accepts it.
    fn expired_leaf(domain: &Domain) -> (PqCertificate, Zeroizing<Vec<u8>>) {
        let (private, public) =
            aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("client key");
        let leaf = issue_pq_certificate(
            PqCertificate {
                version: PQ_CERTIFICATE_VERSION,
                serial: [8; 16],
                subject: SUBJECT.into(),
                issuer: "CA-PQ".into(),
                role: PqCertificateRole::Client,
                wireguard_public_key: crate::test_domain::client_key().to_base64(),
                ml_dsa_87_public_key:
                    <base64::engine::general_purpose::GeneralPurpose as base64::Engine>::encode(
                        &base64::engine::general_purpose::STANDARD,
                        public.as_bytes(),
                    ),
                not_before_unix: NOW - 86_400,
                not_after_unix: NOW + 10 * 86_400,
                ml_dsa_87_signature: String::new(),
            },
            &domain.ca_pq_private,
        )
        .expect("expired client leaf");
        (leaf, private)
    }

    fn binding(state: CredentialState) -> AstraCredentialBinding {
        AstraCredentialBinding {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            credential_id: vec![0xAB, 0xCD],
            credential_public_key: vec![1; 32],
            aaguid: [0; 16],
            trust_domain_id: crate::test_domain::domain_id(),
            gateway_wg_public_key: crate::test_domain::gateway_key(),
            state,
            credential_epoch: 1,
            credential_registry_epoch: 1,
            ca_epoch: 1,
            created_at: NOW,
            ca_pq_signature: MlDsa87Signature::placeholder(),
        }
    }

    /// A store carrying the operator credentials this profile knows about,
    /// and an active generation that describes the very leaves handed to
    /// [`build_request`].
    ///
    /// Aligned rather than approximate: the historical validator compares the
    /// presented leaves against the generation Astra last recorded, so a
    /// fixture whose fingerprints only *look* right would pass a test that the
    /// real exchange fails.
    fn state_with(
        directory: &std::path::Path,
        domain: &Domain,
        credentials: Vec<AstraCredentialBinding>,
        expired: &PqCertificate,
    ) -> crate::certificates::TrustState {
        let mut state = store(directory, domain).state().clone();
        state.astra.credential_bindings = credentials
            .into_iter()
            .enumerate()
            .map(|(index, binding)| (format!("credential-{index}"), binding))
            .collect();
        state.certificates =
            aether::certificates::state::ClientCertificateState::new(ClientCertificateGeneration {
                generation: 4,
                ca_tls_epoch: 1,
                tls_ca_certificate_fingerprint: domain.tls_ca_der.fingerprint(),
                tls_certificate_fingerprint: domain.active_client_tls.fingerprint(),
                pq_certificate_fingerprint:
                    aether::certificates::gateway::pq_certificate_fingerprint(expired)
                        .expect("pq fingerprint"),
                not_before: NOW - 86_400,
                not_after: NOW + 10 * 86_400,
            });
        state
    }

    /// The order the module's own doc-comment claims: expiry is confirmed
    /// before a single key is drawn. Running this on a live identity would
    /// burn a generation and ask an operator for a touch that an ordinary
    /// renewal gets without one.
    #[test]
    fn a_live_identity_is_refused_before_any_key_is_generated() {
        let directory = tempfile::tempdir().expect("tempdir");
        let domain = domain();
        let (leaf, private) = expired_leaf(&domain);
        let state = state_with(
            directory.path(),
            &domain,
            vec![binding(CredentialState::Active)],
            &leaf,
        );

        assert!(matches!(
            build_request(
                &state,
                leaf,
                domain.active_client_tls.clone(),
                &private,
                [3; 32],
                NOW, // before not_after: the identity is still in service
            ),
            Err(RecoveryError::NotExpired)
        ));
    }

    /// A recovery names the credential an operator will answer under. Without
    /// one, nobody can approve it — and the profile says so instead of posting
    /// a request that Astra would open and no touch could ever close.
    #[test]
    fn recovery_starts_at_expiry_and_the_signed_request_verifies() {
        let directory = tempfile::tempdir().expect("tempdir");
        let domain = domain();
        let (leaf, private) = expired_leaf(&domain);
        let expiry = leaf.not_after_unix;
        let state = state_with(
            directory.path(),
            &domain,
            vec![binding(CredentialState::Active)],
            &leaf,
        );
        assert!(matches!(
            build_request(
                &state,
                leaf.clone(),
                domain.active_client_tls.clone(),
                &private,
                [7; 32],
                expiry - 1
            ),
            Err(RecoveryError::NotExpired)
        ));
        let (request, _) = build_request(
            &state,
            leaf,
            domain.active_client_tls.clone(),
            &private,
            [7; 32],
            expiry,
        )
        .expect("recovery at expiry");
        assert_eq!(request.created_at, expiry);
        request
            .verify_historical(
                &[&domain.ca_pq_public],
                &state.trust_domain_id,
                &state.gateway.gateway_wg_public_key,
                SERVER_NAME,
                &state.client_wg_public_key,
                &state.certificates.active,
                &[7; 32],
                expiry,
            )
            .expect("signed request at expiry");
    }

    #[test]
    fn recovery_rejects_generation_and_expiry_overflow() {
        let directory = tempfile::tempdir().expect("tempdir");
        let domain = domain();
        let (leaf, private) = expired_leaf(&domain);
        let mut state = state_with(
            directory.path(),
            &domain,
            vec![binding(CredentialState::Active)],
            &leaf,
        );
        state.certificates.active.generation = u64::MAX;
        assert!(matches!(
            build_request(
                &state,
                leaf.clone(),
                domain.active_client_tls.clone(),
                &private,
                [7; 32],
                LATER
            ),
            Err(RecoveryError::Certificate(
                CertificateError::ArithmeticOverflow
            ))
        ));
        state.certificates.active.generation = 4;
        assert!(matches!(
            build_request(
                &state,
                leaf,
                domain.active_client_tls.clone(),
                &private,
                [7; 32],
                u64::MAX
            ),
            Err(RecoveryError::Certificate(
                CertificateError::ArithmeticOverflow
            ))
        ));
    }

    #[test]
    fn a_profile_with_no_active_operator_credential_is_refused_by_name() {
        let directory = tempfile::tempdir().expect("tempdir");
        let domain = domain();
        let (leaf, private) = expired_leaf(&domain);

        for credentials in [vec![], vec![binding(CredentialState::Revoked)]] {
            let state = state_with(directory.path(), &domain, credentials, &leaf);
            let refusal = build_request(
                &state,
                leaf.clone(),
                domain.active_client_tls.clone(),
                &private,
                [3; 32],
                LATER,
            );
            assert!(matches!(refusal, Err(RecoveryError::Identity(_))));
        }
    }

    /// The whole point of the client half: what it assembles is what the
    /// authority's historical validator accepts. Both signatures, the
    /// challenge, the domain, the gateway, the generation.
    #[test]
    fn the_request_this_client_builds_is_the_one_the_validator_accepts() {
        let directory = tempfile::tempdir().expect("tempdir");
        let domain = domain();
        let (leaf, private) = expired_leaf(&domain);
        let state = state_with(
            directory.path(),
            &domain,
            vec![binding(CredentialState::Active)],
            &leaf,
        );
        let challenge = [7u8; 32];

        let (request, keys) = build_request(
            &state,
            leaf,
            domain.active_client_tls.clone(),
            &private,
            challenge,
            LATER,
        )
        .expect("the request is built");

        // A recovery restores an identity; it never renames one, and it never
        // skips a generation.
        assert_eq!(request.expired_pq_certificate.subject, SUBJECT);
        assert_eq!(
            request.requested_generation,
            state.certificates.active.generation + 1
        );
        assert_eq!(request.credential_id, vec![0xAB, 0xCD]);
        // The candidate keys stay here. What travels is a PKCS#10 and a public
        // key, each covered by a signature of its own private half.
        assert_eq!(request.tls_csr, keys.tls.csr);

        let issuer = &domain.ca_pq_public;
        request
            .verify_historical(
                &[issuer],
                &state.trust_domain_id,
                &state.gateway.gateway_wg_public_key,
                SERVER_NAME,
                &state.client_wg_public_key,
                &state.certificates.active,
                &challenge,
                LATER,
            )
            .expect("the authority accepts what this client signed");

        // The challenge is not decoration: another one breaks the request.
        assert!(request
            .verify_historical(
                &[issuer],
                &state.trust_domain_id,
                &state.gateway.gateway_wg_public_key,
                SERVER_NAME,
                &state.client_wg_public_key,
                &state.certificates.active,
                &[9; 32],
                LATER,
            )
            .is_err());
    }

    /// The answer must be about **this** request and **this** client. A view
    /// that names another recovery would advance a session towards installing
    /// a grant nobody asked for on this machine.
    #[test]
    fn an_answer_about_another_recovery_advances_nothing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let domain = domain();
        let (leaf, private) = expired_leaf(&domain);
        let state = state_with(
            directory.path(),
            &domain,
            vec![binding(CredentialState::Active)],
            &leaf,
        );
        let (request, keys) = build_request(
            &state,
            leaf,
            domain.active_client_tls.clone(),
            &private,
            [7; 32],
            LATER,
        )
        .expect("request");

        let operation_id = Id16::new([4; 16]).expect("id");
        let session = RecoverySession {
            base: "https://astra.example".into(),
            http: reqwest::Client::new(),
            operation_id,
            request: Box::new(request),
            keys,
            pending_commit: tokio::sync::Mutex::new(None),
        };

        let view = |fingerprint: Fingerprint, client: WireGuardKey| ExpiredRecoveryOperationView {
            operation_id,
            state: ExpiredRecoveryState::AwaitingOperator,
            client_wg_public_key: client,
            request_fingerprint: fingerprint,
            created_at: LATER,
            expires_at: LATER + 300,
            request: None,
            receipt: None,
            gateway_pq_certificate: None,
            grant: None,
        };

        let mine = session.request.fingerprint();
        assert!(matches!(
            session
                .step_of(&view(mine, session.request.client_wg_public_key))
                .expect("this recovery"),
            RecoveryStep::AwaitingOperator { .. }
        ));
        assert!(matches!(
            session.step_of(&view(
                Fingerprint::of(b"another request"),
                session.request.client_wg_public_key
            )),
            Err(RecoveryError::Refused)
        ));
        assert!(matches!(
            session.step_of(&view(mine, WireGuardKey::from_bytes([0x5A; 32]))),
            Err(RecoveryError::Refused)
        ));
    }

    #[cfg(test)]
    mod lifecycle_tests {
        use super::*;
        use aether::certificates::encoding::{Fingerprint, Id16, WireGuardKey};
        use aether::certificates::transport::{ExpiredRecoveryOperationView, ExpiredRecoveryState};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn view(
            session: &RecoverySession,
            state: ExpiredRecoveryState,
        ) -> ExpiredRecoveryOperationView {
            ExpiredRecoveryOperationView {
                operation_id: session.operation_id,
                state,
                client_wg_public_key: session.request.client_wg_public_key,
                request_fingerprint: session.request.fingerprint(),
                created_at: LATER,
                expires_at: LATER + 300,
                request: None,
                receipt: None,
                gateway_pq_certificate: None,
                grant: None,
            }
        }

        fn recovery_session(base: String) -> RecoverySession {
            let directory = tempfile::tempdir().expect("fixture directory");
            let domain = domain();
            let (expired, expired_private) = expired_leaf(&domain);
            let state = state_with(
                directory.path(),
                &domain,
                vec![binding(CredentialState::Active)],
                &expired,
            );
            let (request, keys) = build_request(
                &state,
                expired,
                domain.active_client_tls.clone(),
                &expired_private,
                [0x37; 32],
                LATER,
            )
            .expect("build a valid recovery request");
            // The request and generated keys own their data; the trust fixture can
            // be dropped once the session has been assembled.
            RecoverySession {
                base,
                http: reqwest::Client::builder()
                    .no_proxy()
                    .timeout(Duration::from_secs(3))
                    .build()
                    .expect("HTTP client"),
                operation_id: Id16::new([0x42; 16]).expect("operation id"),
                request: Box::new(request),
                keys,
                pending_commit: tokio::sync::Mutex::new(None),
            }
        }

        async fn mock_json_server(
            responses: Vec<(u16, Vec<u8>)>,
        ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock server");
            let address = listener.local_addr().expect("mock address");
            let task = tokio::spawn(async move {
                let mut requests = Vec::new();
                for (status, body) in responses {
                    let (mut stream, _) = listener.accept().await.expect("accept request");
                    let mut bytes = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !bytes.windows(4).any(|part| part == b"\r\n\r\n") {
                        let read = stream.read(&mut chunk).await.expect("read request");
                        assert_ne!(read, 0, "request headers completed");
                        bytes.extend_from_slice(&chunk[..read]);
                    }
                    requests.push(
                        String::from_utf8_lossy(&bytes)
                            .lines()
                            .next()
                            .unwrap_or_default()
                            .to_string(),
                    );
                    let reason = match status {
                        200 => "OK",
                        403 => "Forbidden",
                        503 => "Service Unavailable",
                        _ => "Response",
                    };
                    let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                    stream
                        .write_all(response.as_bytes())
                        .await
                        .expect("write response headers");
                    stream.write_all(&body).await.expect("write response body");
                }
                requests
            });
            (format!("http://{address}"), task)
        }

        fn json_response(status: u16, view: &ExpiredRecoveryOperationView) -> (u16, Vec<u8>) {
            (
                status,
                serde_json::to_vec(view).expect("serialize operation view"),
            )
        }

        mod opening;

        #[test]
        fn step_of_maps_each_authority_state_and_refuses_a_different_identity() {
            let session = recovery_session("http://127.0.0.1:1".into());
            for state in [
                ExpiredRecoveryState::AwaitingOperator,
                ExpiredRecoveryState::Staged,
                ExpiredRecoveryState::Granted,
                ExpiredRecoveryState::Committed,
            ] {
                let result = session
                    .step_of(&view(&session, state))
                    .expect("own operation");
                match state {
                    ExpiredRecoveryState::AwaitingOperator => assert_eq!(
                        result,
                        RecoveryStep::AwaitingOperator {
                            operation_id: session.operation_id
                        }
                    ),
                    _ => assert_eq!(
                        result,
                        RecoveryStep::Issuing {
                            operation_id: session.operation_id
                        }
                    ),
                }
            }

            let mut wrong_request = view(&session, ExpiredRecoveryState::AwaitingOperator);
            wrong_request.request_fingerprint = Fingerprint::of(b"different recovery");
            assert!(matches!(
                session.step_of(&wrong_request),
                Err(RecoveryError::Refused)
            ));

            let mut wrong_client = view(&session, ExpiredRecoveryState::Granted);
            wrong_client.client_wg_public_key = WireGuardKey::from_bytes([0x55; 32]);
            assert!(matches!(
                session.step_of(&wrong_client),
                Err(RecoveryError::Refused)
            ));
        }

        #[tokio::test]
        async fn resume_repeats_awaiting_operator_and_uses_the_operation_route() {
            let mut session = recovery_session(String::new());
            let first = view(&session, ExpiredRecoveryState::AwaitingOperator);
            let second = first.clone();
            let (base, server) = mock_json_server(vec![
                json_response(200, &first),
                json_response(200, &second),
            ])
            .await;
            session.base = base;
            let settings = crate::test_domain::settings(&domain());

            for _ in 0..2 {
                assert_eq!(
                    resume(&session, &settings, LATER)
                        .await
                        .expect("still waiting"),
                    RecoveryStep::AwaitingOperator {
                        operation_id: session.operation_id
                    }
                );
            }
            let requests = server.await.expect("mock server task");
            assert_eq!(requests.len(), 2);
            assert!(requests.iter().all(|request| {
                request
                    == &format!(
                        "GET /v1/client-rotation/recovery/{} HTTP/1.1",
                        session.operation_id.to_hex()
                    )
            }));
        }

        #[tokio::test]
        async fn resume_keeps_staged_granted_and_committed_states_issuing_without_a_grant() {
            for state in [
                ExpiredRecoveryState::Staged,
                ExpiredRecoveryState::Granted,
                ExpiredRecoveryState::Committed,
            ] {
                let mut session = recovery_session(String::new());
                let response = view(&session, state);
                let (base, server) = mock_json_server(vec![json_response(200, &response)]).await;
                session.base = base;
                let settings = crate::test_domain::settings(&domain());
                assert_eq!(
                    resume(&session, &settings, LATER)
                        .await
                        .expect("no grant to install"),
                    RecoveryStep::Issuing {
                        operation_id: session.operation_id
                    },
                    "{state:?} without grant remains Issuing"
                );
                let requests = server.await.expect("mock server task");
                assert_eq!(requests.len(), 1);
            }
        }

        #[tokio::test]
        async fn resume_refuses_status_and_operation_identity_mismatches() {
            for status in [403, 503] {
                let mut session = recovery_session(String::new());
                let (base, server) = mock_json_server(vec![(status, b"{}".to_vec())]).await;
                session.base = base;
                let settings = crate::test_domain::settings(&domain());
                assert!(
                    matches!(
                        resume(&session, &settings, LATER).await,
                        Err(RecoveryError::Status { status: returned }) if returned == status
                    ),
                    "expected HTTP {status} refusal"
                );
                server.await.expect("mock server task");
            }

            let mut session = recovery_session(String::new());
            let (base, server) = mock_json_server(vec![(200, b"{".to_vec())]).await;
            session.base = base;
            let settings = crate::test_domain::settings(&domain());
            assert!(matches!(
                resume(&session, &settings, LATER).await,
                Err(RecoveryError::Malformed(_))
            ));
            server.await.expect("mock server task");

            for mismatch in ["request", "client", "operation"] {
                let mut session = recovery_session(String::new());
                let mut response = view(&session, ExpiredRecoveryState::AwaitingOperator);
                if mismatch == "request" {
                    response.request_fingerprint = Fingerprint::of(b"unrelated request");
                } else if mismatch == "client" {
                    response.client_wg_public_key = WireGuardKey::from_bytes([0x66; 32]);
                } else {
                    response.operation_id = Id16::new([0x43; 16]).expect("different operation");
                }
                let (base, server) = mock_json_server(vec![json_response(200, &response)]).await;
                session.base = base;
                let settings = crate::test_domain::settings(&domain());
                assert!(
                    matches!(
                        resume(&session, &settings, LATER).await,
                        Err(RecoveryError::Refused)
                    ),
                    "{mismatch} mismatch must be refused"
                );
                server.await.expect("mock server task");
            }
        }

        fn sample_commit(
            stage: Id16,
            grant: Fingerprint,
            committed_at: u64,
        ) -> ClientCertificateStageCommit {
            ClientCertificateStageCommit {
                format_version: CERTIFICATE_FORMAT_VERSION,
                protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
                trust_domain_id: Id16::new([1; 16]).unwrap(),
                stage_id: stage,
                grant_fingerprint: grant,
                stage_receipt_fingerprint: Fingerprint::of(b"receipt"),
                gateway_wg_public_key: WireGuardKey::from_bytes([2; 32]),
                client_wg_public_key: WireGuardKey::from_bytes([3; 32]),
                active_generation: 4,
                staged_generation: 5,
                staged_tls_certificate_fingerprint: Fingerprint::of(b"TLS"),
                staged_pq_certificate_fingerprint: Fingerprint::of(b"PQ"),
                stage_expires_at: LATER + 300,
                committed_at,
                active_pq_signature: MlDsa87Signature::placeholder(),
                staged_pq_signature: MlDsa87Signature::placeholder(),
            }
        }

        #[test]
        fn a_retry_reuses_the_exact_commit_and_refuses_a_different_binding() {
            let stage = Id16::new([5; 16]).unwrap();
            let grant = Fingerprint::of(b"grant");
            let mut cache = None;
            let first = cached_recovery_commit(&mut cache, stage, grant, || {
                Ok(sample_commit(stage, grant, 10))
            })
            .unwrap();
            let second = cached_recovery_commit(&mut cache, stage, grant, || {
                panic!("a retry must not re-sign")
            })
            .unwrap();
            assert_eq!(first, second);
            assert_eq!(first.fingerprint(), second.fingerprint());
            assert!(matches!(
                cached_recovery_commit(&mut cache, Id16::new([6; 16]).unwrap(), grant, || panic!(
                    "different stage"
                )),
                Err(RecoveryError::Refused)
            ));
            assert!(matches!(
                cached_recovery_commit(
                    &mut cache,
                    stage,
                    Fingerprint::of(b"other grant"),
                    || panic!("different grant")
                ),
                Err(RecoveryError::Refused)
            ));
            assert_eq!(cache, Some(first));
        }

        #[tokio::test]
        async fn concurrent_attempts_build_a_single_commit() {
            use std::sync::{
                atomic::{AtomicUsize, Ordering},
                Arc,
            };
            let session = Arc::new(recovery_session(String::new()));
            let calls = Arc::new(AtomicUsize::new(0));
            let stage = Id16::new([5; 16]).unwrap();
            let grant = Fingerprint::of(b"grant");
            let mut tasks = Vec::new();
            for now in [10, 20] {
                let session = Arc::clone(&session);
                let calls = Arc::clone(&calls);
                tasks.push(tokio::spawn(async move {
                    let mut cache = session.pending_commit.lock().await;
                    cached_recovery_commit(&mut cache, stage, grant, || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(sample_commit(stage, grant, now))
                    })
                    .unwrap()
                }));
            }
            let first = tasks.remove(0).await.unwrap();
            let second = tasks.remove(0).await.unwrap();
            assert_eq!(first, second);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn a_lost_commit_response_is_retried_with_the_same_signed_document() {
            let mut session = recovery_session(String::new());
            let committed = view(&session, ExpiredRecoveryState::Committed);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            session.base = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let mut bodies = Vec::new();
                for attempt in 0..2 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut bytes = Vec::new();
                    let mut chunk = [0u8; 2048];
                    let body_start = loop {
                        let count = stream.read(&mut chunk).await.unwrap();
                        assert_ne!(count, 0);
                        bytes.extend_from_slice(&chunk[..count]);
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                            let length: usize = headers
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse().unwrap())
                                })
                                .unwrap();
                            if bytes.len() >= end + 4 + length {
                                break end + 4;
                            }
                        }
                    };
                    bodies.push(bytes[body_start..].to_vec());
                    if attempt == 0 {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{").await.unwrap();
                    } else {
                        let body = serde_json::to_vec(&committed).unwrap();
                        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
                        stream.write_all(&body).await.unwrap();
                    }
                }
                bodies
            });
            let stage = Id16::new([5; 16]).unwrap();
            let grant = Fingerprint::of(b"grant");
            let first = {
                let mut cache = session.pending_commit.lock().await;
                cached_recovery_commit(&mut cache, stage, grant, || {
                    Ok(sample_commit(stage, grant, 10))
                })
                .unwrap()
            };
            assert!(session.deposit_commit(&first).await.is_err());
            let retry = {
                let mut cache = session.pending_commit.lock().await;
                cached_recovery_commit(&mut cache, stage, grant, || {
                    panic!("must reuse prior commit")
                })
                .unwrap()
            };
            session
                .deposit_commit(&retry)
                .await
                .expect("matching committed confirmation");
            let bodies = tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(bodies.len(), 2);
            assert_eq!(
                bodies[0], bodies[1],
                "retry must transmit the identical commit"
            );
        }

        #[test]
        fn commit_confirmation_requires_the_same_operation_and_committed_state() {
            let session = recovery_session("http://127.0.0.1:1".into());
            let valid = view(&session, ExpiredRecoveryState::Committed);
            session
                .confirm_commit(&valid)
                .expect("matching committed operation");
            for state in [
                ExpiredRecoveryState::AwaitingOperator,
                ExpiredRecoveryState::Staged,
                ExpiredRecoveryState::Granted,
            ] {
                assert!(matches!(
                    session.confirm_commit(&view(&session, state)),
                    Err(RecoveryError::Refused)
                ));
            }
            let mut wrong = valid.clone();
            wrong.operation_id = Id16::new([0x43; 16]).unwrap();
            assert!(matches!(
                session.confirm_commit(&wrong),
                Err(RecoveryError::Refused)
            ));
            wrong = valid.clone();
            wrong.request_fingerprint = Fingerprint::of(b"other request");
            assert!(matches!(
                session.confirm_commit(&wrong),
                Err(RecoveryError::Refused)
            ));
            wrong = valid;
            wrong.client_wg_public_key = WireGuardKey::from_bytes([0x55; 32]);
            assert!(matches!(
                session.confirm_commit(&wrong),
                Err(RecoveryError::Refused)
            ));
        }

        #[test]
        fn step_of_refuses_a_different_operation_id() {
            let session = recovery_session("http://127.0.0.1:1".into());
            let mut response = view(&session, ExpiredRecoveryState::AwaitingOperator);
            response.operation_id = Id16::new([0x43; 16]).expect("other id");
            assert!(matches!(
                session.step_of(&response),
                Err(RecoveryError::Refused)
            ));
        }
    }

    /// The known limit of §7.5, as an error rather than a panic: without the
    /// historical material there is no proof to produce, and the client says
    /// which door is left — an operator readmission.
    #[test]
    fn a_bundle_without_its_historical_leaf_names_the_missing_proof() {
        let bundle = ClientIdentityBundle {
            certificate_chain: Vec::new(),
            ..crate::test_domain::bundle(&domain())
        };
        assert!(matches!(
            leaf_of(&bundle),
            Err(RecoveryError::NoHistoricalProof)
        ));
    }

    #[test]
    fn malformed_historical_leaf_and_secret_are_named_without_leaking_bytes() {
        let mut bundle = crate::test_domain::bundle(&domain());
        bundle.certificate_chain[0] = "not base64!".into();
        assert!(matches!(
            leaf_of(&bundle),
            Err(RecoveryError::NoHistoricalProof)
        ));

        bundle.certificate_chain[0] = base64::engine::general_purpose::STANDARD.encode([]);
        assert!(matches!(
            leaf_of(&bundle),
            Err(RecoveryError::Certificate(_))
        ));
        assert!(matches!(
            decode_secret("!private-material!", "expired key"),
            Err(RecoveryError::Identity(message)) if message.contains("base64 illisible")
        ));
        assert_eq!(
            decode_secret("AQID", "expired key").unwrap().as_slice(),
            &[1, 2, 3]
        );
    }

    /// A recovery whose staging the gateway receipted with the successor of a
    /// PQ rotation, over the real sealed store. In its own child process: the
    /// configuration and identity directories are process-wide variables, and
    /// the test sealing is installed once per process.
    #[cfg(any(windows, feature = "headless"))]
    mod successor_receipt {
        use super::*;
        use crate::certificate_renewal::trust_store_path;
        use crate::certificates::TrustStore;
        use crate::test_domain::{
            bundle, client_key, domain_id, gateway_key, seconds_since_epoch, settings,
        };
        use aether::certificates::client::GatewayCertificateStageReceipt;
        use aether::certificates::state::{ClientCertificatePendingStage, PendingStageState};
        use base64::engine::general_purpose::STANDARD;
        use rcgen::{CertificateSigningRequestParams, Issuer};

        const CHILD: &str = "ORION_RECOVERY_RECEIPT_CHILD";
        const NAME: &str = "certificate_recovery::tests::successor_receipt::\
                            a_receipt_of_the_successor_leaf_passes_the_recovery_verification";

        #[tokio::test]
        async fn a_receipt_of_the_successor_leaf_passes_the_recovery_verification() {
            let Some(directory) = std::env::var_os(CHILD) else {
                let directory = tempfile::tempdir().expect("machine directory");
                let output = std::process::Command::new(std::env::current_exe().expect("binary"))
                    .args(["--exact", NAME, "--nocapture"])
                    .env(CHILD, directory.path())
                    .env("ORION_CONFIG", directory.path().join("profiles.toml"))
                    .env("ORION_IDENTITY_DIR", directory.path().join("identities"))
                    .output()
                    .expect("run the isolated test");
                assert!(
                    output.status.success(),
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(directory.path().join("ran").exists(), "the filter ran");
                return;
            };
            let directory = std::path::PathBuf::from(directory);
            #[cfg(not(windows))]
            crate::identity_store::install_test_sealing(Zeroizing::new([7; 32]))
                .expect("first installation in this process");
            assert_eq!(
                crate::config::ClientConfig::path().expect("config path"),
                directory.join("profiles.toml")
            );

            let domain = domain();
            let (expired, expired_private) = expired_leaf(&domain);
            let mut sealed = bundle(&domain);
            sealed.pq_certificate =
                STANDARD.encode(serde_json::to_vec(&expired).expect("expired leaf"));
            sealed.pq_private_key = STANDARD.encode(expired_private.as_slice()).into();
            ProtectedIdentityStore::for_current_user()
                .expect("identity store")
                .store(&sealed)
                .expect("seal the expired identity");

            let (successor_private, successor_public) =
                aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("keygen");
            let mut successor = domain.gateway_leaf.clone();
            successor.serial = [9; 16];
            successor.ml_dsa_87_public_key = STANDARD.encode(successor_public.as_bytes());
            successor.not_after_unix = LATER + 86_400;
            successor.ml_dsa_87_signature.clear();
            let successor =
                issue_pq_certificate(successor, &domain.ca_pq_private).expect("successor leaf");
            let successor_fingerprint =
                aether::certificates::gateway::pq_certificate_fingerprint(&successor)
                    .expect("fingerprint");

            let mut state = state_with(
                &directory,
                &domain,
                vec![binding(CredentialState::Active)],
                &expired,
            );
            state.gateway.gateway_decision_epoch = 2;
            state.gateway.next_gateway_identity_epoch = Some(2);
            state.gateway.next_gateway_certificate = Some(successor);
            state.gateway.activation_at = Some(LATER - 60);
            state.gateway.retire_active_at = Some(LATER + 3_600);
            let (request, keys) = build_request(
                &state,
                expired,
                domain.active_client_tls.clone(),
                &expired_private,
                [0x37; 32],
                LATER,
            )
            .expect("recovery request");
            // The request names a credential; the sealed store on disk does not
            // need the fixture's placeholder one, which does not parse.
            let mut stored = state.clone();
            stored.astra.credential_bindings.clear();
            TrustStore::new(
                trust_store_path(&domain_id(), &client_key()).expect("trust store path"),
                stored.clone(),
            )
            .save()
            .expect("trust state");

            let window = aether::certificates::window::TransitionWindow {
                not_before: LATER - 60,
                activation_at: LATER,
                not_after: LATER + 30 * 86_400,
            };
            let csr = CertificateSigningRequestParams::from_der(
                &request.tls_csr.as_bytes().to_vec().into(),
            )
            .expect("csr");
            let mut params = csr.params.clone();
            params.is_ca = rcgen::IsCa::NoCa;
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            params.not_before = seconds_since_epoch(window.not_before);
            params.not_after = seconds_since_epoch(window.not_after + 86_400);
            let tls_leaf = CertificateSigningRequestParams {
                params,
                public_key: csr.public_key,
            }
            .signed_by(
                &Issuer::from_ca_cert_der(domain.tls_ca.der(), &domain.tls_ca_key)
                    .expect("CA-TLS issuer"),
            )
            .expect("client TLS leaf");
            let tls_leaf = DerCertificate::new(tls_leaf.der().to_vec()).expect("der");
            let pq_leaf = issue_pq_certificate(
                PqCertificate {
                    version: PQ_CERTIFICATE_VERSION,
                    serial: [3; 16],
                    subject: SUBJECT.into(),
                    issuer: "CA-PQ".into(),
                    role: PqCertificateRole::Client,
                    wireguard_public_key: client_key().to_base64(),
                    ml_dsa_87_public_key: request.new_ml_dsa_87_public_key.to_base64(),
                    not_before_unix: window.not_before,
                    not_after_unix: window.not_after + 86_400,
                    ml_dsa_87_signature: String::new(),
                },
                &domain.ca_pq_private,
            )
            .expect("client PQ leaf");

            let approval = Fingerprint::of(b"operator approval");
            let receipt = GatewayCertificateStageReceipt {
                format_version: CERTIFICATE_FORMAT_VERSION,
                protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
                trust_domain_id: domain_id(),
                stage_id: Id16::new([5; 16]).expect("stage id"),
                stage_authorization_fingerprint: Fingerprint::of(b"authorization"),
                request_fingerprint: request.fingerprint(),
                renewal_authorization_fingerprint: approval,
                gateway_wg_public_key: gateway_key(),
                client_wg_public_key: client_key(),
                active_generation: request.expired_generation,
                staged_generation: request.requested_generation,
                staged_tls_certificate_fingerprint: tls_leaf.fingerprint(),
                staged_pq_certificate_fingerprint:
                    aether::certificates::gateway::pq_certificate_fingerprint(&pq_leaf)
                        .expect("fingerprint"),
                persisted_at: LATER,
                stage_expires_at: LATER + 900,
                active_gateway_identity_epoch: 1,
                gateway_decision_epoch: 2,
                gateway_certificate_fingerprint: successor_fingerprint,
                gateway_signature: MlDsa87Signature::placeholder(),
            }
            .sign(&successor_private)
            .expect("receipt");
            let grant = ClientCertificateRotationGrant {
                format_version: CERTIFICATE_FORMAT_VERSION,
                protocol_version: aether::certificates::CERTIFICATE_PROTOCOL_VERSION,
                trust_domain_id: domain_id(),
                ca_epoch: 1,
                ca_tls_epoch: 1,
                issuer_kind: aether::certificates::client::IssuerKind::Master,
                issuer_epoch: 0,
                issuer_authorization_fingerprint: Fingerprint::from_bytes([0; 32]),
                issuer_authorization: None,
                request_fingerprint: request.fingerprint(),
                renewal_authorization_fingerprint: approval,
                renewal_approval: None,
                campaign_approval: None,
                stage_receipt_fingerprint: receipt.fingerprint(),
                stage_receipt: receipt,
                gateway_wg_public_key: gateway_key(),
                server_name: SERVER_NAME.into(),
                client_wg_public_key: client_key(),
                active_generation: request.expired_generation,
                next_generation: request.requested_generation,
                active_tls_certificate_fingerprint: request.expired_tls_certificate.fingerprint(),
                active_pq_certificate_fingerprint: state
                    .certificates
                    .active
                    .pq_certificate_fingerprint,
                next_tls_ca_certificate_fingerprint: domain.tls_ca_der.fingerprint(),
                next_tls_certificate: tls_leaf,
                next_pq_certificate: pq_leaf,
                stage_expires_at: LATER + 900,
                window,
                reason: aether::certificates::authority::RotationReason::ExpiredRecovery,
                signature: MlDsa87Signature::placeholder(),
            }
            .sign(&domain.ca_pq_private)
            .expect("grant");

            let mut session = RecoverySession {
                base: "http://127.0.0.1:1".into(),
                http: reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .expect("HTTP client"),
                operation_id: Id16::new([0x42; 16]).expect("operation id"),
                request: Box::new(request),
                keys,
                pending_commit: tokio::sync::Mutex::new(None),
            };
            // A candidate left by a commit that never arrived, keys and all.
            let identities = ProtectedIdentityStore::for_current_user().expect("identity store");
            let mut left = bundle(&domain);
            left.identity = candidate_identity_of(&settings(&domain).identity);
            identities.store(&left).expect("seal the left candidate");
            let leftover = |expires_at: u64| {
                let mut stored = stored.clone();
                let mut candidate = stored.certificates.active.clone();
                candidate.generation = grant.next_generation;
                stored.certificates.pending = Some(ClientCertificatePendingStage {
                    stage_id: Id16::new([4; 16]).expect("stage id"),
                    authorization_fingerprint: Fingerprint::of(b"left"),
                    request_fingerprint: Fingerprint::of(b"left"),
                    candidate,
                    state: PendingStageState::PendingCommit,
                    stage_expires_at: expires_at,
                    window: grant.window,
                });
                TrustStore::new(
                    trust_store_path(&domain_id(), &client_key()).expect("trust store path"),
                    stored,
                )
                .save()
                .expect("leftover state");
            };

            // Still within its lease: refused, and its keys are not touched.
            leftover(LATER + 1);
            let refused = install(&session, &settings(&domain), grant.clone(), LATER).await;
            assert!(
                matches!(refused, Err(RecoveryError::Store(_))),
                "{refused:?}"
            );
            assert_eq!(
                identities
                    .load(&left.identity)
                    .expect("left candidate")
                    .pq_certificate,
                left.pq_certificate
            );

            // Lease over: the grant takes its place. Nothing listens, so
            // reaching the deposit means the grant and its receipt were
            // accepted and the candidate was persisted.
            leftover(LATER);
            let outcome = install(&session, &settings(&domain), grant.clone(), LATER).await;
            assert!(
                matches!(outcome, Err(RecoveryError::Transport(_))),
                "{outcome:?}"
            );
            another_grant_meets_a_kept_commit(
                &session,
                &settings(&domain),
                &grant,
                &successor_private,
                &domain.ca_pq_private,
            )
            .await;
            lost_commit_past_the_lease(&mut session, &settings(&domain), grant).await;
            std::fs::write(directory.join("ran"), b"").expect("proof of the run");
        }

        /// While a commit is kept, a second grant, validly signed for another
        /// staging, is refused before any candidate key is written: within the
        /// first lease, and past it, where the store would let it in.
        async fn another_grant_meets_a_kept_commit(
            session: &RecoverySession,
            settings: &crate::KeyNegotiationSettings,
            grant: &ClientCertificateRotationGrant,
            gateway_private: &[u8],
            ca_private: &[u8],
        ) {
            let lapsed = grant.stage_expires_at;
            let mut receipt = grant.stage_receipt.clone();
            receipt.stage_id = Id16::new([6; 16]).expect("stage id");
            receipt.stage_expires_at = lapsed + 900;
            let mut second = grant.clone();
            second.stage_receipt = receipt.sign(gateway_private).expect("second receipt");
            second.stage_receipt_fingerprint = second.stage_receipt.fingerprint();
            second.stage_expires_at = lapsed + 900;
            let second = second.sign(ca_private).expect("second grant");

            // A marker under the candidate's name shows any write.
            let identities = ProtectedIdentityStore::for_current_user().expect("identity store");
            let name = candidate_identity_of(&settings.identity);
            let candidate = identities.load(&name).expect("candidate keys");
            let mut marker = identities.load(&settings.identity).expect("active keys");
            marker.identity = name.clone();
            identities.store(&marker).expect("marker");

            for now in [LATER, lapsed] {
                let refused = install(session, settings, second.clone(), now).await;
                assert!(
                    matches!(refused, Err(RecoveryError::Refused)),
                    "{now}: {refused:?}"
                );
                assert_eq!(
                    identities.load(&name).expect("marker").pq_certificate,
                    marker.pq_certificate,
                    "{now}"
                );
            }
            identities.store(&candidate).expect("candidate keys back");
        }

        /// The deposit of the commit above got no answer and the lease is
        /// over: only that very grant goes back to the kept commit.
        async fn lost_commit_past_the_lease(
            session: &mut RecoverySession,
            settings: &crate::KeyNegotiationSettings,
            grant: ClientCertificateRotationGrant,
        ) {
            let lapsed = grant.stage_expires_at;
            let mut other = grant.clone();
            other.server_name = "another.example".into();
            let refused = install(session, settings, other, lapsed).await;
            assert!(
                matches!(refused, Err(RecoveryError::Certificate(_))),
                "{refused:?}"
            );
            let unanswered = install(session, settings, grant.clone(), lapsed).await;
            assert!(
                matches!(unanswered, Err(RecoveryError::Transport(_))),
                "{unanswered:?}"
            );

            let path = trust_store_path(&domain_id(), &client_key()).expect("trust store path");
            let kept_path = path.with_extension("commit.json");
            let kept_file = std::fs::read(&kept_path).expect("written before the deposit");
            let staged = TrustStore::load(&path)
                .expect("readable state")
                .expect("saved state")
                .state()
                .clone();
            let restarting = staged.clone();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback listener");
            session.base = format!("http://{}", listener.local_addr().expect("address"));
            let view = ExpiredRecoveryOperationView {
                operation_id: session.operation_id,
                state: ExpiredRecoveryState::Committed,
                client_wg_public_key: session.request.client_wg_public_key,
                request_fingerprint: session.request.fingerprint(),
                created_at: LATER,
                expires_at: LATER + 300,
                request: None,
                receipt: None,
                gateway_pq_certificate: None,
                grant: None,
            };
            let server = tokio::spawn(answer_once(listener, 200, view.clone()));
            let recovered = install(session, settings, grant.clone(), lapsed).await;
            assert!(
                matches!(recovered, Ok(RecoveryStep::Recovered { .. })),
                "{recovered:?}"
            );
            let delivered = server.await.expect("authority");
            assert!(!kept_path.exists(), "answered, removed");
            let held = TrustStore::load(&path)
                .expect("readable state")
                .expect("saved state");
            let next = held.state().certificates.next.as_ref().expect("next");
            assert_eq!(next.generation, grant.next_generation);
            let identities = ProtectedIdentityStore::for_current_user().expect("identity store");
            assert_eq!(
                identities
                    .load(&settings.identity)
                    .expect("promoted identity")
                    .pq_certificate,
                STANDARD.encode(serde_json::to_vec(&grant.next_pq_certificate).expect("leaf"))
            );

            // Committed locally but not promoted: finishing it needs no
            // authority, whose operation may be gone.
            let mut committed = staged;
            let kept = session.pending_commit.lock().await.clone().expect("commit");
            committed
                .certificates
                .commit(
                    &kept.stage_id,
                    &kept.fingerprint(),
                    PendingStageState::PendingCommit,
                    kept.committed_at,
                )
                .expect("local commit");
            TrustStore::new(path, committed)
                .save()
                .expect("committed state");
            session.base = "http://127.0.0.1:1".into();
            let finished = install(session, settings, grant.clone(), lapsed).await;
            assert!(
                matches!(finished, Ok(RecoveryStep::Recovered { .. })),
                "{finished:?}"
            );
            restarted_after_the_lost_answer(
                settings, &grant, restarting, &kept_file, &delivered, view,
            )
            .await;
        }

        /// The process is gone with its session: what is on disk is sent
        /// again, byte for byte, and the generation is adopted.
        async fn restarted_after_the_lost_answer(
            settings: &crate::KeyNegotiationSettings,
            grant: &ClientCertificateRotationGrant,
            staged: crate::certificates::TrustState,
            kept_file: &[u8],
            delivered: &[u8],
            view: ExpiredRecoveryOperationView,
        ) {
            let path = trust_store_path(&domain_id(), &client_key()).expect("trust store path");
            let kept_path = path.with_extension("commit.json");
            let identities = ProtectedIdentityStore::for_current_user().expect("identity store");
            let mut candidate = identities.load(&settings.identity).expect("new keys");
            candidate.identity = candidate_identity_of(&settings.identity);

            // Returns the replay's outcome, what the authority received and
            // the state on disk, from the state the lost answer left.
            let restart = |status: u16, view: ExpiredRecoveryOperationView| {
                identities.store(&candidate).expect("candidate keys");
                let mut state = staged.clone();
                let path = path.clone();
                let kept_path = kept_path.clone();
                async move {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect("loopback listener");
                    state.astra.authority_url =
                        format!("http://{}", listener.local_addr().expect("address"));
                    TrustStore::new(path.clone(), state).save().expect("state");
                    std::fs::write(&kept_path, kept_file).expect("kept file");
                    let server = tokio::spawn(answer_once(listener, status, view));
                    let outcome = replay_kept_commit(settings, LATER + 60).await;
                    let received = server.await.expect("authority");
                    let held = TrustStore::load(&path)
                        .expect("readable state")
                        .expect("saved state");
                    (outcome, received, held, kept_path.exists())
                }
            };

            let (outcome, _, held, kept) = restart(500, view.clone()).await;
            assert!(
                matches!(outcome, Err(RecoveryError::Status { status: 500 })),
                "{outcome:?}"
            );
            assert!(kept, "a passing failure keeps it");
            assert!(held.state().certificates.next.is_none());

            let (outcome, _, _, kept) = restart(403, view.clone()).await;
            assert!(
                matches!(outcome, Err(RecoveryError::Status { status: 403 })),
                "{outcome:?}"
            );
            assert!(!kept, "a refusal is final");

            // A success that does not say this operation committed this
            // client's commit adopts nothing.
            let mut another_operation = view.clone();
            another_operation.operation_id = Id16::new([0x43; 16]).expect("operation id");
            let mut another_request = view.clone();
            another_request.request_fingerprint = Fingerprint::of(b"another request");
            let mut another_client = view.clone();
            another_client.client_wg_public_key =
                aether::certificates::encoding::WireGuardKey::from_bytes([0x55; 32]);
            let mut not_committed = view.clone();
            not_committed.state = ExpiredRecoveryState::Granted;
            for answer in [
                another_operation,
                another_request,
                another_client,
                not_committed,
            ] {
                let (outcome, _, held, kept) = restart(200, answer.clone()).await;
                assert!(
                    matches!(outcome, Err(RecoveryError::Refused)),
                    "{answer:?}: {outcome:?}"
                );
                assert!(kept, "{answer:?}");
                assert!(held.state().certificates.next.is_none(), "{answer:?}");
            }

            let (outcome, received, held, kept) = restart(200, view.clone()).await;
            assert!(
                matches!(outcome, Ok(Some(RecoveryStep::Recovered { .. }))),
                "{outcome:?}"
            );
            assert_eq!(received, delivered, "the very same bytes");
            assert!(!kept);
            let next = held.state().certificates.next.as_ref().expect("next");
            assert_eq!(next.generation, grant.next_generation);

            // Past the request's own deadline nothing is sent.
            std::fs::write(&kept_path, kept_file).expect("kept file");
            TrustStore::new(path.clone(), staged.clone())
                .save()
                .expect("state");
            let outcome = replay_kept_commit(settings, LATER + 300).await;
            assert!(matches!(outcome, Ok(None)), "{outcome:?}");
            assert!(!kept_path.exists());
        }

        async fn answer_once(
            listener: tokio::net::TcpListener,
            status: u16,
            view: ExpiredRecoveryOperationView,
        ) -> Vec<u8> {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

            let (mut stream, _) = listener.accept().await.expect("deposit");
            let mut bytes = Vec::new();
            loop {
                let mut chunk = [0; 4096];
                let read = stream.read(&mut chunk).await.expect("request");
                assert_ne!(read, 0, "complete request");
                bytes.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&bytes);
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let length = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .expect("content length");
                if body.len() >= length {
                    break;
                }
            }
            let start = bytes
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .expect("end of headers");
            let received = bytes[start + 4..].to_vec();
            let body = serde_json::to_vec(&view).expect("view");
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.expect("head");
            stream.write_all(&body).await.expect("body");
            received
        }
    }
}

#[cfg(test)]
mod http_tests {
    use super::*;
    use crate::certificate_http::tests::{chunked, response};

    #[tokio::test]
    async fn recovery_applies_the_public_limit_to_chunked_json() {
        for length in [MAX_ANSWER_BYTES - 1, MAX_ANSWER_BYTES, MAX_ANSWER_BYTES + 1] {
            let mut body = b"{}".to_vec();
            body.resize(length, b' ');
            let (response, server) = response(chunked(&body), false).await;
            let result = decode_response::<serde_json::Value>(response).await;
            server.abort();
            if length <= MAX_ANSWER_BYTES {
                assert_eq!(result.expect("bounded JSON"), serde_json::json!({}));
            } else {
                assert!(
                    matches!(result, Err(RecoveryError::Malformed(ref reason)) if reason == "answer exceeds the ceiling")
                );
            }
        }
    }

    #[tokio::test]
    async fn recovery_preserves_status_and_transport_errors_before_json_decoding() {
        let (answer, server) = response(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 999999\r\n\r\n".to_vec(),
            true,
        )
        .await;
        assert!(matches!(
            decode_response::<serde_json::Value>(answer).await,
            Err(RecoveryError::Status { status: 403 })
        ));
        server.abort();
        let (answer, server) = response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{".to_vec(),
            false,
        )
        .await;
        assert!(matches!(
            decode_response::<serde_json::Value>(answer).await,
            Err(RecoveryError::Transport(_))
        ));
        server.abort();
        let (answer, server) = response(chunked(b"{"), false).await;
        assert!(matches!(
            decode_response::<serde_json::Value>(answer).await,
            Err(RecoveryError::Malformed(_))
        ));
        server.abort();
    }
}
