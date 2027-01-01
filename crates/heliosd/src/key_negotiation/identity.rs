//! The identity the endpoint serves: bootstrap, sealed storage and the
//! selection of what a restart loads.

use super::*;
use aether::certificates::{
    encoding::{DerCertificate, Fingerprint},
    gateway::pq_certificate_fingerprint,
};

pub struct InitializedIdentity {
    pub certificate_path: std::path::PathBuf,
    pub certificate_sha256: String,
    pub bootstrap_request_path: std::path::PathBuf,
    pub bootstrap_request_fingerprint: String,
}

/// The public identity material a trust-domain bootstrap needs.
///
/// Three files, all public by construction: the TLS leaf this gateway serves,
/// its PQ leaf, and the client TLS anchor it was told to trust. Reading them
/// opens no vault — which is why `init-trust-domain` needs no TPM, and can be
/// run on a gateway whose boot chain has moved.
///
/// The PQ leaf is where the server name and the WireGuard identity come from,
/// rather than from arguments an operator retypes: the registry must describe
/// the identity actually being served, and two fields that must agree are two
/// fields that can disagree.
pub struct ServedIdentity {
    pub tls_certificate: aether::certificates::encoding::DerCertificate,
    pub pq_certificate: PqCertificate,
    pub client_tls_ca: aether::certificates::encoding::DerCertificate,
}

#[derive(Debug, thiserror::Error)]
pub enum GatewayBootstrapCertificateError {
    #[error("a self-signed gateway PQ leaf cannot become the active trust-domain identity")]
    SelfSignedGatewayCertificate,
    #[error("the gateway PQ leaf does not match its sealed bootstrap request")]
    IdentityMismatch,
    #[error("invalid gateway bootstrap request: {0}")]
    InvalidRequest(#[source] aether::certificates::CertificateError),
    #[error("invalid CA-PQ-issued gateway certificate: {0}")]
    InvalidCertificate(#[source] aether::key_negotiation::KeyNegotiationError),
}

/// Reads the proof exported by `init-key-negotiation`, if that gesture ran.
pub fn gateway_bootstrap_request(
) -> Result<Option<aether::certificates::gateway::GatewayBootstrapRequest>> {
    read_gateway_bootstrap_request(Path::new(GATEWAY_BOOTSTRAP_REQUEST_PATH))
}

pub(super) fn read_gateway_bootstrap_request(
    path: &Path,
) -> Result<Option<aether::certificates::gateway::GatewayBootstrapRequest>> {
    let encoded = match std::fs::read(path) {
        Ok(encoded) => encoded,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    serde_json::from_slice(&encoded)
        .with_context(|| format!("reading {}", path.display()))
        .map(Some)
}

/// Checks that epoch 1 is a `CA-PQ` issuance for the locally sealed key.
pub fn verify_gateway_bootstrap_certificate(
    request: &aether::certificates::gateway::GatewayBootstrapRequest,
    certificate: &PqCertificate,
    ca_public_key: &aether::certificates::encoding::MlDsa87PublicKey,
    now_unix: u64,
) -> std::result::Result<(), GatewayBootstrapCertificateError> {
    request
        .verify()
        .map_err(GatewayBootstrapCertificateError::InvalidRequest)?;

    // Test the signature at the leaf's own lower bound so an expired legacy
    // self-signed leaf is still identified by the named refusal, rather than
    // falling through to a generic CA signature error.
    if certificate
        .verify_self_signed(
            PqCertificateRole::Gateway,
            Some(&request.server_name),
            &request.gateway_wg_public_key.to_base64(),
            certificate.not_before_unix,
        )
        .is_ok()
    {
        return Err(GatewayBootstrapCertificateError::SelfSignedGatewayCertificate);
    }

    certificate
        .verify(
            ca_public_key.as_bytes(),
            PqCertificateRole::Gateway,
            Some(&request.server_name),
            &request.gateway_wg_public_key.to_base64(),
            now_unix,
        )
        .map_err(GatewayBootstrapCertificateError::InvalidCertificate)?;
    let certificate_key =
        aether::certificates::encoding::MlDsa87PublicKey::parse(&certificate.ml_dsa_87_public_key)
            .map_err(GatewayBootstrapCertificateError::InvalidRequest)?;
    if certificate_key != request.ml_dsa_87_public_key {
        return Err(GatewayBootstrapCertificateError::IdentityMismatch);
    }
    Ok(())
}

/// Installs only the public leaf returned by the offline CA-PQ ceremony.
pub fn install_gateway_bootstrap_certificate(
    source: &Path,
    ca_public_key: &aether::certificates::encoding::MlDsa87PublicKey,
    now_unix: u64,
) -> Result<PqCertificate> {
    install_gateway_bootstrap_certificate_at(
        Path::new(GATEWAY_BOOTSTRAP_REQUEST_PATH),
        source,
        Path::new(PQ_CERTIFICATE_PATH),
        ca_public_key,
        now_unix,
    )
}

pub(super) fn install_gateway_bootstrap_certificate_at(
    request_path: &Path,
    source: &Path,
    destination: &Path,
    ca_public_key: &aether::certificates::encoding::MlDsa87PublicKey,
    now_unix: u64,
) -> Result<PqCertificate> {
    let request = read_gateway_bootstrap_request(request_path)?.context(
        "the gateway has no bootstrap request: run `heliosd init-key-negotiation` first",
    )?;
    let encoded = std::fs::read(source)
        .with_context(|| format!("reading gateway certificate {}", source.display()))?;
    let certificate: PqCertificate = serde_json::from_slice(&encoded)
        .with_context(|| format!("reading gateway certificate {}", source.display()))?;
    verify_gateway_bootstrap_certificate(&request, &certificate, ca_public_key, now_unix)
        .context("verifying the initial gateway certificate under CA-PQ")?;
    write_public_atomic(
        destination,
        &serde_json::to_vec_pretty(&certificate).context("encoding the gateway PQ certificate")?,
    )
    .context("installing the CA-PQ-issued gateway certificate")?;
    Ok(certificate)
}

pub fn served_identity() -> Result<Option<ServedIdentity>> {
    read_served_identity(
        Path::new(CERTIFICATE_PATH),
        Path::new(PQ_CERTIFICATE_PATH),
        Path::new(CLIENT_CA_PATH),
    )
}

pub(super) fn read_served_identity(
    tls_path: &Path,
    pq_path: &Path,
    client_ca_path: &Path,
) -> Result<Option<ServedIdentity>> {
    use aether::certificates::encoding::DerCertificate;

    let (Ok(tls_der), Ok(pq_json), Ok(client_ca_der)) = (
        std::fs::read(tls_path),
        std::fs::read(pq_path),
        std::fs::read(client_ca_path),
    ) else {
        return Ok(None);
    };
    let pq_certificate: PqCertificate = serde_json::from_slice(&pq_json)
        .with_context(|| format!("reading {}", pq_path.display()))?;
    Ok(Some(ServedIdentity {
        tls_certificate: DerCertificate::new(tls_der)
            .with_context(|| format!("reading {}", tls_path.display()))?,
        pq_certificate,
        client_tls_ca: DerCertificate::new(client_ca_der)
            .with_context(|| format!("reading {}", client_ca_path.display()))?,
    }))
}

/// Reads the public certificates the API republishes to the operator tooling.
///
/// Deliberately independent from [`start`]: it opens neither the TPM nor the
/// sealed keystore, and only touches files that are public by construction.
/// A gateway whose identity has not been created yet simply has nothing to
/// publish — that is `None`, not an error, because it is the ordinary state
/// before `heliosd init-key-negotiation`.
pub fn public_material() -> Result<Option<helios_api::KeyNegotiationMaterial>> {
    Ok(read_public_material(
        Path::new(CERTIFICATE_PATH),
        Path::new(PQ_CERTIFICATE_PATH),
    ))
}

pub(super) fn read_public_material(
    tls_path: &Path,
    pq_path: &Path,
) -> Option<helios_api::KeyNegotiationMaterial> {
    let certificate_der = std::fs::read(tls_path).ok()?;
    let pq_certificate_json = std::fs::read(pq_path).ok()?;
    Some(helios_api::KeyNegotiationMaterial {
        certificate_der,
        pq_certificate_json,
    })
}

#[derive(serde::Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredPrivateIdentity {
    pub(super) tls_private_key: String,
    pub(super) pq_private_key: String,
}

pub(super) struct LoadedIdentity {
    pub(super) tls: TlsIdentity,
    pub(super) pq_certificate: PqCertificate,
    pub(super) pq_private_key: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServedIdentitySlot {
    Active,
    Candidate { epoch: u64 },
}

/// The two public leaves of an identity, by fingerprint.
///
/// Leaves and not slots: a promotion moves the candidate into the active slot
/// without changing what a running process serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ServedLeaves {
    tls: Fingerprint,
    pq: Fingerprint,
}

impl ServedLeaves {
    /// The leaves of the identity this process loaded.
    pub(super) fn loaded(identity: &LoadedIdentity) -> Result<Self> {
        let tls = identity
            .tls
            .certificate_chain
            .first()
            .context("the key-negotiation identity has no TLS leaf")?;
        Ok(Self {
            tls: Fingerprint::of(tls),
            pq: pq_certificate_fingerprint(&identity.pq_certificate)?,
        })
    }

    /// The leaves a start on `slot` would load from `gateway`.
    pub(super) fn of_slot(
        gateway: &aether::certificates::state::GatewayCertificateState,
        slot: ServedIdentitySlot,
    ) -> Result<Self> {
        let (tls, pq) = certificates_of(gateway, slot);
        Ok(Self {
            tls: tls.fingerprint(),
            pq: pq_certificate_fingerprint(pq)?,
        })
    }
}

/// The public leaves a start on `slot` serves. A transition that does not
/// replace one of them leaves the active one in service.
pub(super) fn certificates_of(
    gateway: &aether::certificates::state::GatewayCertificateState,
    slot: ServedIdentitySlot,
) -> (&DerCertificate, &PqCertificate) {
    let candidate = matches!(slot, ServedIdentitySlot::Candidate { .. });
    (
        gateway
            .next_gateway_tls_certificate
            .as_ref()
            .filter(|_| candidate)
            .unwrap_or(&gateway.active_gateway_tls_certificate),
        gateway
            .next_gateway_certificate
            .as_ref()
            .filter(|_| candidate)
            .unwrap_or(&gateway.active_gateway_certificate),
    )
}

/// The leaves this process loaded at start-up.
///
/// Set once, when the negotiation listener is built, and read by the lifecycle
/// sweep to answer one question: would a fresh start serve something else? See
/// [`restart_due`].
pub(super) static SERVED_LEAVES: std::sync::OnceLock<ServedLeaves> = std::sync::OnceLock::new();

/// Why a restart is due, or `None` while the served leaves are still the right
/// ones.
///
/// # Why a signal and not a hot swap
///
/// The served identity is unsealed once and held for the life of the process,
/// deliberately: reloading it would rebuild the QUIC endpoint while
/// negotiations own PSK slots on it. Every scheduled switch is therefore a
/// restart — `activation_at`, `not_after`, and the expiry of a bounded service
/// rollback alike.
///
/// What was missing is not the swap, it is the **notice**. A rollback expires
/// by the clock (§4.4) and nothing restarts the daemon when it does, so the
/// gateway went on presenting the outgoing leaf with no trace of why. This
/// compares, on every sweep, the leaves this process serves with those a fresh
/// start would serve, and says so in the log and on the console.
///
/// A revoked leaf also has a delay, which runs from [`note_gateway_revoked`].
pub fn restart_due(
    gateway: &aether::certificates::state::GatewayCertificateState,
    now_unix: u64,
) -> Option<String> {
    restart_reason(
        SERVED_LEAVES.get()?,
        gateway,
        REVOKED_SINCE.get().copied(),
        now_unix,
    )
}

/// When the identity this process serves was revoked.
///
/// In memory, as the leaf itself: a restart serves the replacement or refuses to
/// start. The registry keeps no trace once the replacement is installed.
static REVOKED_SINCE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// Starts the delay of spec §10.2 for the identity in service, once.
pub fn note_gateway_revoked(now_unix: u64) {
    REVOKED_SINCE.get_or_init(|| now_unix);
}

/// How long a gateway may go on under a revoked leaf (spec §10.2): the longest
/// life of a negotiated PSK.
const RESTART_DELAY_HOURS: u64 = 24;

/// What to do about a revoked leaf, in order, and whether its delay is over.
fn revoked_steps(since: Option<u64>, now_unix: u64, first: &str) -> String {
    let overdue =
        since.is_some_and(|since| now_unix.saturating_sub(since) >= RESTART_DELAY_HOURS * 3_600);
    let overdue = if overdue { ". OVERDUE" } else { "" };
    format!(
        "{first} the replacement to the workstations, then restart within {RESTART_DELAY_HOURS} \
         hours of the revocation{overdue}"
    )
}

/// Whether the leaves this process serves are revoked or in neither slot of the
/// registry: the one state in which cutting the negotiations takes nothing from
/// an up-to-date workstation.
pub fn served_identity_withdrawn(
    gateway: &aether::certificates::state::GatewayCertificateState,
) -> bool {
    SERVED_LEAVES
        .get()
        .is_some_and(|served| withdrawn_from(served, gateway))
}

/// The comparison [`served_identity_withdrawn`] makes.
pub(super) fn withdrawn_from(
    served: &ServedLeaves,
    gateway: &aether::certificates::state::GatewayCertificateState,
) -> bool {
    let slots = [
        ServedIdentitySlot::Active,
        ServedIdentitySlot::Candidate { epoch: 0 },
    ]
    .map(|slot| ServedLeaves::of_slot(gateway, slot));
    // Leaves that cannot be read prove nothing, and cut nothing.
    let [Ok(active), Ok(next)] = slots else {
        return gateway.revoked;
    };
    gateway.revoked
        || served.pq != active.pq && served.pq != next.pq
        || served.tls != active.tls && served.tls != next.tls
}

/// The operator's order to stop negotiating (spec §10.2), shared between the
/// lifecycle service that receives it and the handler that obeys.
///
/// In memory: a restart either serves the replacement or refuses to start.
#[derive(Clone, Default)]
pub struct NegotiationCut(Arc<std::sync::atomic::AtomicBool>);

impl NegotiationCut {
    pub fn order(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn ordered(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The comparison [`restart_due`] makes, without the process-wide selection.
pub(super) fn restart_reason(
    served: &ServedLeaves,
    gateway: &aether::certificates::state::GatewayCertificateState,
    revoked_since: Option<u64>,
    now_unix: u64,
) -> Option<String> {
    let compared = served_identity_slot(Some(gateway), now_unix).and_then(|slot| {
        Ok((
            slot,
            ServedLeaves::of_slot(gateway, slot)?,
            ServedLeaves::of_slot(gateway, ServedIdentitySlot::Active)?,
            // The successor, staged or not: without one, the active leaves.
            ServedLeaves::of_slot(gateway, ServedIdentitySlot::Candidate { epoch: 0 })?,
        ))
    });
    let (slot, fresh, active, next) = match compared {
        Ok(compared) => compared,
        // A fresh start would refuse outright — the identity is revoked, or an
        // overlap ran past `not_after` unpromoted. Restarting is exactly what
        // must not be done blind, so the reason travels rather than the verdict.
        Err(_) if gateway.revoked => {
            return Some(format!(
                "a restart would refuse to serve this identity: it is revoked and no \
                     replacement is installed. Until then this process still negotiates under it, \
                     unless the negotiations are cut. {}",
                if gateway.awaited_replacement.is_some() {
                    revoked_steps(revoked_since, now_unix, "Install then publish")
                } else {
                    "The revocation names no replacement: do not restart, the trust domain has \
                     to be rebuilt"
                        .to_string()
                }
            ))
        }
        Err(error) => {
            return Some(format!(
                "a restart would refuse to serve this identity: {error}"
            ))
        }
    };
    if fresh == *served {
        return None;
    }
    // A leaf the registry holds in neither slot. This process still answers with
    // it: only a workstation that learned of its end refuses it (spec §10.2).
    let pq_retired = served.pq != active.pq && served.pq != next.pq;
    if pq_retired || served.tls != active.tls && served.tls != next.tls {
        let renewals = if pq_retired {
            "client certificate renewals are refused, and "
        } else {
            ""
        };
        if revoked_since.is_some() {
            return Some(format!(
                "this process is serving a revoked gateway leaf, and its replacement is \
                 installed: {renewals}it still negotiates under that leaf until heliosd is \
                 restarted, unless the negotiations are cut. {}",
                revoked_steps(revoked_since, now_unix, "First publish")
            ));
        }
        return Some(format!(
            "this process is serving a gateway leaf that the registry has retired: {renewals}it \
             still negotiates under that leaf until heliosd is restarted, unless the negotiations \
             are cut"
        ));
    }
    Some(match slot {
        ServedIdentitySlot::Active => "a service rollback is in force and this process is \
             serving the staged identity; restart to present the outgoing leaf"
            .to_string(),
        ServedIdentitySlot::Candidate { epoch } => format!(
            "gateway identity epoch {epoch} is due and this process is serving the \
             outgoing leaf; restart to present it"
        ),
    })
}

/// Selects the private slot a fresh daemon may serve.
///
/// A staged leaf is never selected merely because the wall clock moved: Astra
/// must first have persisted `published`. Until then the identity in service
/// stays the one served, past `not_after` included. Once published, the overlap
/// ends at `not_after`: startup refuses an unpromoted state rather than
/// reviving either side of a decision whose finalization should already be
/// durable.
///
/// A service rollback in force turns the overlap back to the outgoing leaf
/// (spec §4.4). It is read **here**, at startup, because the identity served
/// is unsealed once and held for the life of the process: installing a
/// rollback does not swap the leaf under a running daemon, it decides what the
/// next start serves.
pub(super) fn served_identity_slot(
    gateway: Option<&aether::certificates::state::GatewayCertificateState>,
    now_unix: u64,
) -> Result<ServedIdentitySlot> {
    let Some(gateway) = gateway else {
        return Ok(ServedIdentitySlot::Active);
    };
    select_served_identity_slot(
        gateway.revoked,
        gateway.next_gateway_identity_epoch,
        gateway.activation_at,
        gateway.retire_active_at,
        gateway.published,
        gateway.active_service_rollback(now_unix).is_some(),
        now_unix,
    )
}

pub(super) fn select_served_identity_slot(
    revoked: bool,
    next_epoch: Option<u64>,
    activation_at: Option<u64>,
    retire_active_at: Option<u64>,
    published: bool,
    rolled_back: bool,
    now_unix: u64,
) -> Result<ServedIdentitySlot> {
    anyhow::ensure!(
        !revoked,
        "the gateway certificate identity is revoked; the negotiation listener stays closed"
    );
    let Some(epoch) = next_epoch else {
        return Ok(ServedIdentitySlot::Active);
    };
    let activation_at = activation_at.context("a staged gateway identity has no activation_at")?;
    let retire_active_at =
        retire_active_at.context("a staged gateway identity has no retire_active_at")?;
    // Never offered to a workstation: the identity in service is the only one
    // they expect, whatever the clock says (spec §6.3).
    if !published {
        return Ok(ServedIdentitySlot::Active);
    }
    anyhow::ensure!(
        now_unix < retire_active_at,
        "gateway identity epoch {epoch} reached not_after without being promoted"
    );
    if now_unix < activation_at {
        return Ok(ServedIdentitySlot::Active);
    }
    // The selection is bounded and the promotion is not: at `not_after` the
    // ensure above still fires, so a rollback can postpone which leaf is
    // served but never the end of the decision it lives in.
    if rolled_back {
        return Ok(ServedIdentitySlot::Active);
    }
    Ok(ServedIdentitySlot::Candidate { epoch })
}

/// The gateway signs staging receipts with the leaf it already serves.
///
/// Not a second copy of the sealed key: the certificate lifecycle asks the
/// negotiation handler, which unsealed it once at startup and is the only
/// holder for the life of the process.
impl crate::certificates::StageReceiptSigner for GatewayHandler {
    fn sign_stage_receipt(
        &self,
        mut receipt: aether::certificates::client::GatewayCertificateStageReceipt,
    ) -> Result<
        aether::certificates::client::GatewayCertificateStageReceipt,
        aether::certificates::CertificateError,
    > {
        // The receipt names the leaf that signs it. After a restart inside a
        // rotation that is the successor, which the registry does not yet
        // call active (spec §7.3).
        receipt.gateway_certificate_fingerprint =
            aether::certificates::gateway::pq_certificate_fingerprint(
                &self.gateway_pq_certificate,
            )?;
        receipt.sign(&self.gateway_pq_private_key)
    }

    fn served_pq_certificate(&self) -> PqCertificate {
        self.gateway_pq_certificate.clone()
    }
}

/// Object context of the negotiation identity: the gateway WireGuard public
/// key it serves.
///
/// **Limite connue** : ADR-006 §2 demande d'y joindre l'époque du certificat.
/// Aucune époque n'est modelée aujourd'hui — l'ajouter suppose de versionner le
/// certificat de négociation, ce qui relève du lot gateway. La liaison au pair
/// est en place ; la fraîcheur du certificat ne l'est pas encore.
pub(super) fn negotiation_identity_context(gateway_wg_public_key: &str) -> helios_tpm::Context {
    helios_tpm::Context::new().field("gateway_wg_public_key", gateway_wg_public_key.as_bytes())
}

/// The two sealed slots a served identity is opened from.
pub(super) struct IdentityKeystores {
    pub(super) active: std::path::PathBuf,
    pub(super) candidate: std::path::PathBuf,
}

/// Seals an active identity made of the two given byte strings at `keystore`.
#[cfg(test)]
pub(crate) fn seal_active_identity_for_test(
    secret: &SecretKey,
    gateway_wg_public_key: &str,
    keystore: &Path,
    tls_private_key: &[u8],
    pq_private_key: &[u8],
) -> Result<()> {
    let encode = |key: &[u8]| base64::engine::general_purpose::STANDARD.encode(key);
    let identity = serde_json::to_vec(&StoredPrivateIdentity {
        tls_private_key: encode(tls_private_key),
        pq_private_key: encode(pq_private_key),
    })?;
    SealedKeystore::new(keystore, helios_tpm::DOMAIN_KEY_NEGOTIATION_IDENTITY).store(
        secret,
        &negotiation_identity_context(gateway_wg_public_key),
        &identity,
    )?;
    Ok(())
}

/// The TLS leaf, the PQ leaf, then the TLS and PQ private keys.
#[cfg(test)]
pub(crate) type ServedForTest = (Vec<u8>, PqCertificate, Vec<u8>, Vec<u8>);

/// What a start would serve from these slots: the TLS leaf, the PQ leaf, then
/// the TLS and PQ private keys.
#[cfg(test)]
pub(crate) fn served_identity_for_test(
    secret: &SecretKey,
    gateway: &aether::certificates::state::GatewayCertificateState,
    now_unix: u64,
    active: &Path,
) -> Result<ServedForTest> {
    let keystores = IdentityKeystores {
        active: active.into(),
        candidate: next_private_keystore_path(),
    };
    let loaded = load_served_identity_at(
        Some(secret),
        false,
        &gateway.gateway_wg_public_key.to_base64(),
        Some(gateway),
        now_unix,
        &keystores,
    )?;
    Ok((
        loaded.tls.certificate_chain.concat(),
        loaded.pq_certificate,
        loaded.tls.private_key.clone(),
        loaded.pq_private_key.to_vec(),
    ))
}

pub(super) fn load_served_identity(
    secret: Option<&SecretKey>,
    dry_run: bool,
    gateway_wg_public_key: &str,
    gateway: Option<&aether::certificates::state::GatewayCertificateState>,
    now_unix: u64,
) -> Result<LoadedIdentity> {
    let keystores = IdentityKeystores {
        active: PRIVATE_KEYSTORE_PATH.into(),
        candidate: next_private_keystore_path(),
    };
    load_served_identity_at(
        secret,
        dry_run,
        gateway_wg_public_key,
        gateway,
        now_unix,
        &keystores,
    )
}

pub(super) fn load_served_identity_at(
    secret: Option<&SecretKey>,
    dry_run: bool,
    gateway_wg_public_key: &str,
    gateway: Option<&aether::certificates::state::GatewayCertificateState>,
    now_unix: u64,
    keystores: &IdentityKeystores,
) -> Result<LoadedIdentity> {
    match served_identity_slot(gateway, now_unix)? {
        ServedIdentitySlot::Active => load_active_identity(
            secret,
            dry_run,
            gateway_wg_public_key,
            gateway,
            &keystores.active,
        ),
        ServedIdentitySlot::Candidate { epoch } => {
            let gateway = gateway.context("candidate selection requires a certificate registry")?;
            let active = load_active_private_identity_at(
                secret,
                dry_run,
                gateway_wg_public_key,
                &keystores.active,
            )?;
            let candidate = load_candidate_private_identity_at(
                &keystores.candidate,
                secret.context(
                    "TPM secret unavailable: the scheduled gateway identity stays sealed",
                )?,
                gateway_wg_public_key,
                epoch,
            )?;
            let stored = compose_private_identity(
                active,
                candidate,
                gateway.next_gateway_tls_certificate.is_some(),
                gateway.next_gateway_certificate.is_some(),
            )?;
            let (tls, pq) = certificates_of(gateway, ServedIdentitySlot::Candidate { epoch });
            let (tls_certificate, pq_certificate) = (tls.as_bytes().to_vec(), pq.clone());
            decode_loaded_identity(stored, tls_certificate, pq_certificate, false)
        }
    }
}

fn load_active_identity(
    secret: Option<&SecretKey>,
    dry_run: bool,
    gateway_wg_public_key: &str,
    gateway: Option<&aether::certificates::state::GatewayCertificateState>,
    keystore: &Path,
) -> Result<LoadedIdentity> {
    let stored = load_active_private_identity_at(secret, dry_run, gateway_wg_public_key, keystore)?;
    let (tls_certificate, pq_certificate, verify_self_signed) = match gateway {
        Some(gateway) => {
            let (tls, pq) = certificates_of(gateway, ServedIdentitySlot::Active);
            (tls.as_bytes().to_vec(), pq.clone(), false)
        }
        None => (
            std::fs::read(CERTIFICATE_PATH).context("reading key-negotiation certificate")?,
            serde_json::from_slice(
                &std::fs::read(PQ_CERTIFICATE_PATH)
                    .context("reading key-negotiation PQ certificate")?,
            )
            .context("decoding the key-negotiation PQ certificate")?,
            true,
        ),
    };
    decode_loaded_identity(stored, tls_certificate, pq_certificate, verify_self_signed)
}

pub(super) fn load_active_private_identity(
    secret: Option<&SecretKey>,
    dry_run: bool,
    gateway_wg_public_key: &str,
) -> Result<StoredPrivateIdentity> {
    load_active_private_identity_at(
        secret,
        dry_run,
        gateway_wg_public_key,
        Path::new(PRIVATE_KEYSTORE_PATH),
    )
}

fn load_active_private_identity_at(
    secret: Option<&SecretKey>,
    dry_run: bool,
    gateway_wg_public_key: &str,
    keystore: &Path,
) -> Result<StoredPrivateIdentity> {
    let encoded = match secret {
        Some(secret) => return unseal_active_identity(keystore, secret, gateway_wg_public_key),
        None if dry_run => {
            let path = std::env::var("HELIOS_KEY_NEGO_DEV_KEY_DER")
                .context("HELIOS_KEY_NEGO_DEV_KEY_DER is required in dev mode")?;
            check_private_permissions(Path::new(&path))?;
            std::fs::read(path).context("reading development key-negotiation private key")?
        }
        None => anyhow::bail!("TPM secret unavailable: key-negotiation identity stays sealed"),
    };
    serde_json::from_slice(&encoded).context("decoding the sealed key-negotiation identity")
}

pub(super) fn unseal_active_identity(
    keystore: &Path,
    secret: &SecretKey,
    gateway_wg_public_key: &str,
) -> Result<StoredPrivateIdentity> {
    let encoded = SealedKeystore::new(keystore, helios_tpm::DOMAIN_KEY_NEGOTIATION_IDENTITY)
        .load(secret, &negotiation_identity_context(gateway_wg_public_key))
        .context("unsealing key-negotiation private key")?;
    serde_json::from_slice(&encoded).context("decoding the sealed key-negotiation identity")
}

pub(super) fn load_candidate_private_identity(
    secret: &SecretKey,
    gateway_wg_public_key: &str,
    gateway_identity_epoch: u64,
) -> Result<StoredCandidateIdentity> {
    load_candidate_private_identity_at(
        &next_private_keystore_path(),
        secret,
        gateway_wg_public_key,
        gateway_identity_epoch,
    )
}

fn load_candidate_private_identity_at(
    keystore: &Path,
    secret: &SecretKey,
    gateway_wg_public_key: &str,
    gateway_identity_epoch: u64,
) -> Result<StoredCandidateIdentity> {
    let encoded = SealedKeystore::new(keystore, helios_tpm::DOMAIN_KEY_NEGOTIATION_IDENTITY)
        .load(
            secret,
            &candidate_identity_context(gateway_wg_public_key, gateway_identity_epoch),
        )
        .context("unsealing the candidate gateway identity")?;
    serde_json::from_slice(&encoded).context("decoding the candidate gateway identity")
}

pub(super) fn compose_private_identity(
    active: StoredPrivateIdentity,
    candidate: StoredCandidateIdentity,
    rotate_tls: bool,
    rotate_pq: bool,
) -> Result<StoredPrivateIdentity> {
    let tls_private_key = if rotate_tls {
        candidate.tls_private_key.as_ref().cloned().context(
            "the transition rotates TLS, but the sealed candidate has no TLS private key",
        )?
    } else {
        active.tls_private_key.clone()
    };
    let pq_private_key = if rotate_pq {
        candidate.pq_private_key.clone()
    } else {
        active.pq_private_key.clone()
    };
    Ok(StoredPrivateIdentity {
        tls_private_key,
        pq_private_key,
    })
}

pub(super) fn decode_loaded_identity(
    private_identity: StoredPrivateIdentity,
    tls_certificate: Vec<u8>,
    pq_certificate: PqCertificate,
    verify_self_signed: bool,
) -> Result<LoadedIdentity> {
    let tls_private_key = base64::engine::general_purpose::STANDARD
        .decode(&private_identity.tls_private_key)
        .context("decoding the sealed TLS private key")?;
    let pq_private_key = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(&private_identity.pq_private_key)
            .context("decoding the sealed PQ private key")?,
    );
    if verify_self_signed {
        pq_certificate
            .verify_self_signed(
                PqCertificateRole::Gateway,
                None,
                &pq_certificate.wireguard_public_key,
                unix_time_now()?,
            )
            .context("verifying the gateway PQ certificate")?;
    }
    Ok(LoadedIdentity {
        tls: TlsIdentity {
            certificate_chain: vec![tls_certificate],
            private_key: tls_private_key,
        },
        pq_certificate,
        pq_private_key,
    })
}

#[cfg(unix)]
fn check_private_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
    anyhow::ensure!(
        mode & 0o077 == 0,
        "development private key permissions are {mode:o}; expected 0600 or stricter"
    );
    Ok(())
}

#[cfg(not(unix))]
fn check_private_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// Creates the gateway TLS key locally, seals it, and installs public trust
/// material. The private key never exists as a plaintext filesystem object.
pub fn initialize(
    server_name: &str,
    gateway_wg_public_key: &str,
    client_ca_path: &Path,
    client_pq_ca_path: &Path,
    boot: &BootDecision,
    rotate: bool,
) -> Result<InitializedIdentity> {
    initialize_at(
        server_name,
        gateway_wg_public_key,
        client_ca_path,
        client_pq_ca_path,
        boot,
        rotate,
        &ActiveIdentityFiles {
            tls_certificate: CERTIFICATE_PATH.into(),
            client_tls_ca: CLIENT_CA_PATH.into(),
            pq_certificate: PQ_CERTIFICATE_PATH.into(),
            bootstrap_request: GATEWAY_BOOTSTRAP_REQUEST_PATH.into(),
            client_pq_ca: CLIENT_PQ_CA_PATH.into(),
            private_keystore: PRIVATE_KEYSTORE_PATH.into(),
        },
    )
}

/// The destinations that together hold the gateway identity and its anchors.
pub(super) struct ActiveIdentityFiles {
    pub(super) tls_certificate: std::path::PathBuf,
    pub(super) client_tls_ca: std::path::PathBuf,
    pub(super) pq_certificate: std::path::PathBuf,
    pub(super) bootstrap_request: std::path::PathBuf,
    pub(super) client_pq_ca: std::path::PathBuf,
    pub(super) private_keystore: std::path::PathBuf,
}

/// The name of the identity being replaced: its served leaf, otherwise its
/// bootstrap request. An unreadable file carries no name.
fn carried_server_name(files: &ActiveIdentityFiles) -> Option<String> {
    let leaf = std::fs::read(&files.pq_certificate)
        .ok()
        .and_then(|encoded| serde_json::from_slice::<PqCertificate>(&encoded).ok())
        .map(|certificate| certificate.subject);
    leaf.or_else(|| {
        read_gateway_bootstrap_request(&files.bootstrap_request)
            .ok()
            .flatten()
            .map(|request| request.server_name)
    })
}

pub(super) fn initialize_at(
    server_name: &str,
    gateway_wg_public_key: &str,
    client_ca_path: &Path,
    client_pq_ca_path: &Path,
    boot: &BootDecision,
    rotate: bool,
    files: &ActiveIdentityFiles,
) -> Result<InitializedIdentity> {
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

    let keystore = SealedKeystore::new(
        &files.private_keystore,
        helios_tpm::DOMAIN_KEY_NEGOTIATION_IDENTITY,
    );
    let already_initialized = keystore.exists()
        || files.tls_certificate.exists()
        || files.client_tls_ca.exists()
        || files.pq_certificate.exists()
        || files.bootstrap_request.exists()
        || files.client_pq_ca.exists();
    anyhow::ensure!(
        rotate || !already_initialized,
        "a key-negotiation identity already exists; use --rotate to replace it explicitly"
    );
    // A rotation may keep the name its identity already carries, whatever its
    // form: the trust domain and every client profile are bound to it. Any
    // other name is a new one.
    if !(rotate && carried_server_name(files).as_deref() == Some(server_name.trim())) {
        aether::certificates::validate_new_gateway_name(server_name.trim()).context(
            "--server-name must be a lowercase DNS name, never an IP address; clients dial the \
             endpoint, so the name does not have to resolve",
        )?;
    }
    let secret = boot
        .secret()
        .context("TPM secret unavailable: cannot seal the key-negotiation identity")?;
    let client_ca = std::fs::read(client_ca_path)
        .with_context(|| format!("reading client CA {}", client_ca_path.display()))?;
    let client_pq_ca = std::fs::read(client_pq_ca_path)
        .with_context(|| format!("reading client PQ CA {}", client_pq_ca_path.display()))?;
    anyhow::ensure!(
        client_pq_ca.len() == aether::key_negotiation::ML_DSA_87_PUBLIC_KEY_LEN,
        "client PQ CA public key is {} bytes; an ML-DSA-87 public key is {}",
        client_pq_ca.len(),
        aether::key_negotiation::ML_DSA_87_PUBLIC_KEY_LEN
    );
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(client_ca.clone()))
        .context("client CA is not a valid DER certificate")?;

    let mut params = CertificateParams::new(vec![server_name.trim().to_string()])
        .context("server name is not valid for an X.509 certificate")?;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now
        .checked_sub(time::Duration::minutes(5))
        .context("the gateway TLS certificate's start date is out of range")?;
    params.not_after = now
        .checked_add(time::Duration::days(825))
        .context("the gateway TLS certificate's expiry date is out of range")?;
    let key_pair = KeyPair::generate().context("generating the gateway TLS key")?;
    let certificate = params
        .self_signed(&key_pair)
        .context("creating the gateway TLS certificate")?;
    let tls_private_key = Zeroizing::new(key_pair.serialize_der());
    let (pq_private_key, pq_public_key) =
        generate_ml_dsa_87_keypair().context("generating the gateway PQ identity")?;
    aether::wg::validate_key(gateway_wg_public_key)
        .context("gateway WireGuard identity is unavailable")?;
    let bootstrap_request = aether::certificates::gateway::GatewayBootstrapRequest {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        gateway_wg_public_key: aether::certificates::encoding::WireGuardKey::parse(
            gateway_wg_public_key,
        )
        .context("reading the gateway WireGuard identity")?,
        server_name: server_name.trim().to_string(),
        ml_dsa_87_public_key: aether::certificates::encoding::MlDsa87PublicKey::parse(
            &base64::engine::general_purpose::STANDARD.encode(pq_public_key),
        )
        .context("reading the generated gateway PQ public key")?,
        key_possession_proof: aether::certificates::encoding::MlDsa87Signature::placeholder(),
    }
    .sign(pq_private_key.as_slice())
    .context("signing the gateway bootstrap request")?;
    let private_identity = Zeroizing::new(
        serde_json::to_vec(&StoredPrivateIdentity {
            tls_private_key: base64::engine::general_purpose::STANDARD
                .encode(tls_private_key.as_slice()),
            pq_private_key: base64::engine::general_purpose::STANDARD
                .encode(pq_private_key.as_slice()),
        })
        .context("encoding the private key-negotiation identity")?,
    );
    keystore
        .store(
            secret,
            &negotiation_identity_context(gateway_wg_public_key),
            private_identity.as_slice(),
        )
        .context("sealing the gateway TLS and PQ keys")?;

    write_public_atomic(&files.tls_certificate, certificate.der().as_ref())
        .context("installing the gateway TLS certificate")?;
    write_public_atomic(&files.client_tls_ca, &client_ca)
        .context("installing the Orion client CA")?;
    write_public_atomic(
        &files.bootstrap_request,
        &serde_json::to_vec_pretty(&bootstrap_request)
            .context("encoding the gateway bootstrap request")?,
    )
    .context("installing the gateway bootstrap request")?;
    // A replacement must not leave the previous self-signed leaf looking like
    // the answer to this new request. Without a registry the loader still
    // requires self-signature, so absence fails closed until CA-PQ answers;
    // with a registry, the persisted active leaf remains authoritative.
    remove_if_present(&files.pq_certificate)
        .context("retiring the previous gateway PQ certificate")?;
    write_public_atomic(&files.client_pq_ca, &client_pq_ca)
        .context("installing the Orion client PQ CA")?;

    if rotate {
        tracing::warn!(
            "key-negotiation identity replaced; a CA-PQ bootstrap leaf must be issued before restart"
        );
    }
    Ok(InitializedIdentity {
        certificate_sha256: aether_key_negotiation::certificate_fingerprint_der(
            certificate.der().as_ref(),
        ),
        certificate_path: files.tls_certificate.clone(),
        bootstrap_request_fingerprint: bootstrap_request.fingerprint().to_hex(),
        bootstrap_request_path: files.bootstrap_request.clone(),
    })
}
