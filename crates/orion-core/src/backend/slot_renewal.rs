//! Renewing the negotiated PSK in place, inside the tunnel (design
//! 2026-10-09 §3): install, prove by a fresh handshake, commit — or restore
//! the previous slot however the task ends. When to renew is `renewal`'s
//! decision.

use super::*;

/// How long a restored PSK is given to complete a handshake before its silence
/// counts again (§12.5). WireGuard starts one at once and retries every 5 s.
const RESTORE_PROOF_WINDOW: Duration = Duration::from_secs(15);

/// What a renewal needs from a prepared negotiation.
///
/// Implemented by [`crate::key_negotiation::NegotiatedKey`]; tests substitute
/// a fake to drive the failure and cancellation paths without a gateway.
#[async_trait]
pub(crate) trait PendingRenewal: Send {
    fn psk(&self) -> Option<&aether::SecretString>;
    fn transaction_id(&self) -> [u8; 16];
    /// The client PQ leaf this negotiation presented, for the receipt.
    fn presented_client_pq_fingerprint(&self) -> Option<String>;
    fn confirmation_timeout(&self) -> Duration;
    async fn confirm(self: Box<Self>) -> anyhow::Result<()>;
}

#[async_trait]
impl PendingRenewal for crate::key_negotiation::NegotiatedKey {
    fn psk(&self) -> Option<&aether::SecretString> {
        self.psk.as_ref()
    }
    fn transaction_id(&self) -> [u8; 16] {
        crate::key_negotiation::NegotiatedKey::transaction_id(self)
    }
    fn presented_client_pq_fingerprint(&self) -> Option<String> {
        Some(
            crate::key_negotiation::NegotiatedKey::presented_client_pq_fingerprint(self).to_owned(),
        )
    }
    fn confirmation_timeout(&self) -> Duration {
        self.confirmation_timeout
    }
    async fn confirm(self: Box<Self>) -> anyhow::Result<()> {
        crate::key_negotiation::NegotiatedKey::confirm(*self).await
    }
}

/// What became of the PSK of one receipt, shared by the receipt and by every
/// task holding a copy of it that could reach the data plane.
///
/// The lock is held across each write to the data plane that depends on it, so
/// an expiry is ordered against a candidate's pose and against a rollback.
#[derive(Debug, Default)]
pub(super) struct PskFate {
    /// 100 % of a limit reached: this PSK never goes back to the data plane.
    pub(super) expired: bool,
    /// The driver no longer holds it: a candidate, or the key an expiry poses,
    /// was put over it.
    pub(super) replaced: bool,
    /// A negotiation or a renewal started posing over it, and no restore has
    /// succeeded since: the driver can no longer be said to carry it.
    pub(super) pose_attempted: bool,
}

pub(super) type SharedPskFate = Arc<Mutex<PskFate>>;

/// Takes an expired PSK off the data plane by posing the peer under a key of
/// its own that nobody else holds. Clearing the slot would let the tunnel go
/// on without any PSK; the adapter and its routes stay.
///
/// The copy posed from serves this withdrawal alone and is dropped with it. It
/// carries no negotiation block: a withdrawal negotiates nothing, and must not
/// be refused because the pinned gateway certificate has expired, which the
/// lifetime of a PSK may well outlast.
pub(super) async fn pose_unshared_key(
    backend: &Arc<dyn VpnBackend>,
    data_plane: &ClientProfile,
    sink: &EventSink,
) -> anyhow::Result<()> {
    backend
        .rekey_peer(&under_unshared_key(data_plane)?, sink)
        .await
}

/// A copy of `data_plane` whose peer is given a random key nobody else holds:
/// no handshake can complete with it.
pub(super) fn under_unshared_key(data_plane: &ClientProfile) -> anyhow::Result<ClientProfile> {
    use base64::Engine as _;

    let key = aether::random::secret_bytes::<32>().context("drawing a random PresharedKey")?;
    let mut withdrawn = data_plane.duplicate();
    withdrawn.key_negotiation = None;
    withdrawn.profile_type = None;
    withdrawn.preshared_key = Some(aether::SecretString::new(
        base64::engine::general_purpose::STANDARD.encode(key.as_slice()),
    ));
    Ok(withdrawn)
}

/// Re-registers the previous peer unless disarmed.
///
/// On an error return **and** when the renewal future is dropped mid-way: a
/// cancelled future runs no exit path of its own, so the restore is spawned
/// from `Drop`. Dropping the pending negotiation before the confirmation
/// closes its QUIC session and the gateway restores its own previous slot —
/// both ends land on the old PSK.
///
/// Armed only until the renewed PSK is proven by a handshake. From the
/// confirmation on, the gateway may commit (§11.5): putting the old PSK back
/// then could only break a tunnel that works (AUD-08 D-39). If the gateway
/// rolled back instead, the handshake ages and §12.5 renegotiates.
///
/// Only while the renewal still owns the data plane: after a connection or a
/// disconnection took it over, re-registering the previous peer would
/// overwrite the newer tunnel with a PSK its gateway slot no longer holds.
///
/// The narrow-link renewal reuses it with a [`NegotiationProgress`]: it
/// restores only when a candidate reached the data plane and its confirmation
/// never left (nothing to put back before; possibly committed after).
///
/// Once the previous PSK has expired (§12.2) it is never put back. The
/// candidate, which the gateway rolls back since no confirmation left, is then
/// taken off the driver under an unshared key: nothing else would age it.
pub(super) struct RestorePrevious {
    backend: Arc<dyn VpnBackend>,
    previous: Option<ClientProfile>,
    sink: EventSink,
    owner: DataPlaneOwner,
    progress: Option<Arc<NegotiationProgress>>,
    /// Of `previous`'s PSK, when `progress` does not carry it.
    fate: Option<SharedPskFate>,
}

impl RestorePrevious {
    fn disarm(mut self) {
        self.previous = None;
    }
}

/// Runs a public-port renegotiation, putting `previous` back when a candidate
/// reached the data plane and the negotiation then fails before its
/// confirmation was sent, however the future ends (an error return or a
/// cancellation).
///
/// The candidate PSK is installed on the data plane before it is proven; if
/// the attempts then fail the gateway rolls back to its old slot, and a client
/// left on the candidate would stay dead with key life to spare.
pub(super) async fn restoring_on_failure<F>(
    backend: &Arc<dyn VpnBackend>,
    previous: ClientProfile,
    sink: &EventSink,
    owner: DataPlaneOwner,
    progress: Arc<NegotiationProgress>,
    negotiation: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    let restore = RestorePrevious {
        backend: Arc::clone(backend),
        previous: Some(previous),
        sink: Arc::clone(sink),
        owner,
        progress: Some(progress),
        fate: None,
    };
    let outcome = negotiation.await;
    if outcome.is_ok() {
        restore.disarm();
    }
    outcome
}

impl Drop for RestorePrevious {
    fn drop(&mut self) {
        let Some(previous) = self.previous.take() else {
            return;
        };
        if self
            .progress
            .as_ref()
            .is_some_and(|progress| !progress.needs_restore())
        {
            return;
        }
        // Read here: the negotiation records it only once it has started.
        let fate = self.fate.clone().or_else(|| {
            self.progress
                .as_ref()
                .and_then(|progress| progress.replaced_fate())
        });
        let backend = Arc::clone(&self.backend);
        let sink = Arc::clone(&self.sink);
        let owner = self.owner.clone();
        // Counted from here, while the renewal still is: no gap in between.
        let restoring = owner.count_in_flight();
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    let _restoring = restoring;
                    if !owner.still_held() {
                        tracing::info!(
                            "renewal rollback skipped: a connection or a disconnection took the \
                             data plane over meanwhile"
                        );
                        return;
                    }
                    let mut fate = match &fate {
                        Some(fate) => Some(fate.lock().await),
                        None => None,
                    };
                    if fate.as_ref().is_some_and(|fate| fate.expired) {
                        let posed = pose_unshared_key(&backend, &previous, &sink).await;
                        // Refused: the expiry retries it at every tick.
                        if let Some(fate) = fate.as_mut() {
                            fate.replaced = posed.is_ok();
                        }
                        let candidate = match posed {
                            Ok(()) => "le candidat est retiré du pilote".to_string(),
                            Err(error) => format!(
                                "le retrait du candidat est non confirmé ({error:#}), nouvel essai \
                                 à chaque sondage"
                            ),
                        };
                        sink(ClientEvent::log(
                            "warn",
                            format!(
                                "renouvellement non abouti : l'ancienne clé post-quantique est \
                                 arrivée à échéance, elle n'est pas remise en place ; {candidate}."
                            ),
                        ));
                        return;
                    }
                    // Before the call: it may fail after the pose, and the
                    // expiry must then still take this PSK off. At worst it
                    // overwrites a candidate the gateway has rolled back.
                    if let Some(fate) = fate.as_mut() {
                        fate.replaced = false;
                    }
                    match backend.rekey_peer(&previous, &sink).await {
                        Ok(()) => {
                            // Only now is the driver known to carry it again.
                            if let Some(fate) = fate.as_mut() {
                                fate.pose_attempted = false;
                            }
                            sink(ClientEvent::log(
                                "warn",
                                "renouvellement non abouti : l'ancienne clé post-quantique est \
                                 remise en place"
                                    .to_string(),
                            ));
                        }
                        Err(error) => sink(ClientEvent::log(
                            "error",
                            format!(
                                "renouvellement non abouti, et remise en place de l'ancienne clé \
                                 post-quantique non confirmée ({error:#}) : la reconnexion \
                                 automatique prendra le relais"
                            ),
                        )),
                    }
                    drop(fate);
                    if !backend.adapter_is_up() {
                        return;
                    }
                    // The peer was just re-registered: any handshake is new.
                    wait_for_new_handshake(&backend, HandshakeReading::Never, RESTORE_PROOF_WINDOW)
                        .await;
                });
            }
            Err(_) => {
                tracing::error!("renewal rollback: no runtime left to restore the previous peer");
            }
        }
    }
}

/// Installs a renewed PSK by re-registering the peer, proves it with a fresh
/// handshake, then commits (design 2026-10-09 §3).
pub(super) async fn renew_slot(
    backend: &Arc<dyn VpnBackend>,
    current: &InstalledNegotiation,
    pending: Box<dyn PendingRenewal>,
    sink: &EventSink,
    owner: DataPlaneOwner,
) -> anyhow::Result<Renewed> {
    if !owner.still_held() {
        anyhow::bail!("a connection or a disconnection took the tunnel over before the renewal");
    }
    let psk = pending
        .psk()
        .context("an in-tunnel renewal must derive an ml_kem PSK")?
        .duplicate();
    let renewed = ClientProfile {
        preshared_key: Some(psk),
        preshared_key_is_negotiated: true,
        ..current.data_plane.duplicate()
    };
    let timeout = pending.confirmation_timeout();
    let transaction_id = pending.transaction_id();
    let presented = pending.presented_client_pq_fingerprint();
    let restore = RestorePrevious {
        backend: Arc::clone(backend),
        previous: Some(current.data_plane.duplicate()),
        sink: Arc::clone(sink),
        owner,
        progress: None,
        fate: Some(Arc::clone(&current.fate)),
    };
    let pose = rekey_and_await_proof(backend, &renewed, sink, timeout, Some(&current.fate)).await?;
    restore.disarm();
    let confirmed = pending.confirm().await.context("confirming the renewal");
    let receipt = InstalledNegotiation::posed(
        transaction_id,
        current.profile.duplicate(),
        renewed,
        backend.transfer_bytes().await,
        pose,
        presented,
    );
    Ok(match confirmed {
        Ok(()) => Renewed::Committed(receipt),
        Err(error) => Renewed::Unconfirmed { receipt, error },
    })
}

/// Re-registers the peer with the renewed PSK, then waits for a handshake that
/// proves it. Returns the instant of the pose.
///
/// The reference is the one `rekey_peer` recorded: re-registering the peer
/// drops its session, so no handshake made with the previous PSK can stand as
/// proof (spec §12.3, §11.2).
pub(super) async fn rekey_and_await_proof(
    backend: &Arc<dyn VpnBackend>,
    renewed: &ClientProfile,
    sink: &EventSink,
    timeout: Duration,
    replaces: Option<&SharedPskFate>,
) -> anyhow::Result<Pose> {
    {
        let mut replaces = match replaces {
            Some(fate) => Some(fate.lock().await),
            None => None,
        };
        // Before the call, as for a negotiation's pose: only a restore that
        // succeeds proves the driver carries the previous PSK again.
        if let Some(fate) = replaces.as_mut() {
            fate.pose_attempted = true;
        }
        backend
            .rekey_peer(renewed, sink)
            .await
            .context("re-registering the peer with the renewed PSK")?;
        if let Some(fate) = replaces.as_mut() {
            fate.replaced = true;
        }
    }
    let reference = backend.take_pose_reference();
    let pose = Pose::now();
    if !wait_for_new_handshake(backend, reference, timeout).await {
        anyhow::bail!(
            "no WireGuard handshake with the renewed PSK within {} s",
            timeout.as_secs()
        );
    }
    Ok(pose)
}

/// How a renewal that reached the data plane ended.
pub(super) enum Renewed {
    /// The gateway's commit arrived and verified.
    Committed(InstalledNegotiation),
    /// Proven by a handshake, then the confirmation failed: the commit was
    /// lost or did not verify, and the gateway may hold either PSK (§11.5).
    /// The renewed one stays posed, since it is the one a working tunnel
    /// uses; the receipt names its transaction so a release can still find
    /// the slot.
    Unconfirmed {
        receipt: InstalledNegotiation,
        error: anyhow::Error,
    },
}

/// Applies a renewal outcome to the receipt it started from — and only to it.
pub(super) fn settle_renewal(
    slot: &mut Option<InstalledNegotiation>,
    renewed_from: [u8; 16],
    outcome: anyhow::Result<Renewed>,
    sink: &EventSink,
) {
    // A disconnection or a reconnection meanwhile owns the slot now.
    let Some(receipt) = slot
        .as_mut()
        .filter(|receipt| receipt.transaction_id == renewed_from)
    else {
        return;
    };
    match outcome {
        Ok(Renewed::Committed(renewed)) => {
            *receipt = renewed;
            sink(ClientEvent::protection(PskKind::MlKem));
            sink(ClientEvent::log(
                "info",
                "clé post-quantique renouvelée — nouvelle clé ML-KEM en place, durée et volume \
                 remis à zéro"
                    .to_string(),
            ));
        }
        Ok(Renewed::Unconfirmed {
            receipt: renewed,
            error,
        }) => {
            // §11.5: a new transaction poses a fresh PSK on both sides and
            // ends the disagreement. Scheduled like any failed renewal.
            let failures = receipt.failures.saturating_add(1);
            let delay = renewal::retry_delay(failures);
            *receipt = renewed;
            // It serves the release and the expiry; it proves no later `Up`.
            receipt.commit_verified = false;
            receipt.failures = failures;
            receipt.next_attempt = Some(renewal::Backoff::start(Pose::now(), delay));
            sink(ClientEvent::log(
                "warn",
                format!(
                    "renouvellement de la clé post-quantique : confirmation sans réponse vérifiée \
                     — {error:#}. Un handshake a prouvé la nouvelle clé et elle reste en place : la \
                     gateway a pu la valider comme l'annuler. Nouveau renouvellement dans {} min ; \
                     si la gateway l'a annulée, le handshake vieillira et une renégociation \
                     reprendra.",
                    delay.as_secs() / 60
                ),
            ));
        }
        Err(error) if receipt.expired => sink(ClientEvent::log(
            "warn",
            format!(
                "renouvellement de la clé post-quantique : échec — {error:#}. L'ancienne clé est \
                 arrivée à échéance : plus de nouvel essai dans le tunnel."
            ),
        )),
        Err(error) => {
            let delay = receipt.defer_next_attempt(Pose::now());
            sink(ClientEvent::log(
                "warn",
                format!(
                    "renouvellement de la clé post-quantique : échec — {error:#}. Nouvel essai dans \
                     {} min ; l'ancienne clé reste en place jusqu'à son échéance.",
                    delay.as_secs() / 60
                ),
            ));
        }
    }
}

pub(super) async fn run_renewal(
    backend: &Arc<dyn VpnBackend>,
    identities: &dyn crate::key_negotiation::IdentityProvider,
    installed: &Mutex<Option<InstalledNegotiation>>,
    trigger: renewal::RenewalTrigger,
    sink: &EventSink,
    owner: DataPlaneOwner,
) {
    let Some(current) = installed
        .lock()
        .await
        .as_ref()
        .map(InstalledNegotiation::duplicate)
    else {
        return;
    };
    sink(ClientEvent::log(
        "info",
        format!(
            "renouvellement de la clé post-quantique déclenché ({}) — négociation ML-KEM dans \
             le tunnel",
            trigger.describe()
        ),
    ));
    let outcome = async {
        let negotiated =
            crate::key_negotiation::prepare_renewal_for_profile(&current.profile, identities)
                .await?;
        renew_slot(backend, &current, Box::new(negotiated), sink, owner).await
    }
    .await;
    settle_renewal(
        &mut *installed.lock().await,
        current.transaction_id,
        outcome,
        sink,
    );
}

/// After a narrow-link renegotiation failed once its confirmation had left,
/// re-points the receipt to that attempt's candidate, as the `Unconfirmed`
/// arm of [`settle_renewal`] does: the candidate stays on the data plane, and
/// the next renewal and the release must name the transaction the gateway may
/// have committed. `failures` and `next_attempt` are kept as already deferred.
///
/// Only while the run still owns the data plane and the receipt is still the
/// one it started from.
pub(super) fn repoint_to_candidate(
    slot: &mut Option<InstalledNegotiation>,
    started_from: [u8; 16],
    attempt: ConfirmedAttempt,
    bytes: Option<u64>,
    owner: &DataPlaneOwner,
) {
    if !owner.still_held() {
        return;
    }
    let Some(receipt) = slot
        .as_mut()
        .filter(|receipt| receipt.transaction_id == started_from)
    else {
        return;
    };
    let mut candidate = InstalledNegotiation::posed(
        attempt.transaction_id,
        receipt.profile.duplicate(),
        attempt.data_plane,
        bytes,
        attempt.pose,
        Some(attempt.presented_client_pq),
    );
    // The confirmation left, but no commit came back verified: the receipt
    // serves the release and the expiry, and proves no `Up`.
    candidate.commit_verified = false;
    candidate.failures = receipt.failures;
    candidate.next_attempt = receipt.next_attempt;
    *receipt = candidate;
}
