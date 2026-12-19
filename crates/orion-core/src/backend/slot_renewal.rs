//! Renewing the negotiated PSK in place, inside the tunnel (design
//! 2026-10-09 §3): install, prove by a fresh handshake, commit — or restore
//! the previous slot however the task ends. When to renew is `renewal`'s
//! decision.

use super::*;
use crate::deadline;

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
pub(super) struct RestorePrevious {
    backend: Arc<dyn VpnBackend>,
    previous: Option<ClientProfile>,
    sink: EventSink,
    owner: DataPlaneOwner,
    progress: Option<Arc<NegotiationProgress>>,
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
        let backend = Arc::clone(&self.backend);
        let sink = Arc::clone(&self.sink);
        let owner = self.owner.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    if !owner.still_held() {
                        tracing::info!(
                            "renewal rollback skipped: a connection or a disconnection took the \
                             data plane over meanwhile"
                        );
                        return;
                    }
                    match backend.rekey_peer(&previous, &sink).await {
                        Ok(()) => sink(ClientEvent::log(
                            "warn",
                            "renouvellement non abouti : l'ancienne clé post-quantique est remise en place"
                                .to_string(),
                        )),
                        Err(error) => sink(ClientEvent::log(
                            "error",
                            format!(
                                "renouvellement non abouti et ancienne clé post-quantique non remise en place \
                                 ({error:#}) : la reconnexion automatique prendra le relais"
                            ),
                        )),
                    }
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
    };
    let pose = rekey_and_await_proof(backend, &renewed, sink, timeout).await?;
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
) -> anyhow::Result<Pose> {
    backend
        .rekey_peer(renewed, sink)
        .await
        .context("re-registering the peer with the renewed PSK")?;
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
            receipt.failures = failures;
            receipt.next_attempt = Some(deadline::after(std::time::Instant::now(), delay));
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
        Err(error) => {
            let delay = receipt.defer_next_attempt(std::time::Instant::now());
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
    candidate.failures = receipt.failures;
    candidate.next_attempt = receipt.next_attempt;
    *receipt = candidate;
}
