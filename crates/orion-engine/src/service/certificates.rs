//! Certificate work the tunnel starts on its own: the trust requests of a
//! connection, the automatic renewal that follows the first one, and the
//! renewal step both share. The actions the user asks for drive the same
//! renewal map.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aether::certificates::approval::AstraRenewalApproval;
use aether::TunnelState;
use orion_core::certificate_approval::{ApprovalManifest, ApprovalMaterial, VerifiedApproval};
use orion_core::trust_update::{TrustUpdateError, TrustUpdateOutcome};
use orion_core::{backend::EventSink, ClientEvent, VpnController};
use tokio::sync::{oneshot, Mutex};

use super::{EngineService, InFlightRecovery, InFlightRenewal};
use crate::view::{ActionOutcome, ProfileCertificates, RenewalProgress};

/// Wall clock in Unix seconds, for the lifecycle's own arithmetic.
///
/// A clock behind the certificate's `not_before` reads as "not yet valid" and
/// one far ahead reads as expired, which is exactly what the connection would
/// conclude: the panel is wrong in the same direction as the failure, rather
/// than reassuring while the handshake refuses.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// When the gateway is asked again during a session.
pub(super) struct TrustSchedule {
    /// Between two answered requests.
    period: Duration,
    /// Taken off the period, at random, so that a fleet does not ask at once.
    jitter: Duration,
    /// After a `503` or a transport failure, before the period takes over.
    retries: [Duration; 3],
    /// Longest wait while a revoked gateway identity awaits its replacement,
    /// less its own jitter.
    awaiting: Duration,
    awaiting_jitter: Duration,
    /// How often the deadline and the tunnel are looked at.
    tick: Duration,
}

impl Default for TrustSchedule {
    /// A preparation lasts seven days by default and one at least (§9.2): six
    /// hours leave about four requests in the shortest one.
    fn default() -> Self {
        let minutes = |count: u64| Duration::from_secs(count.saturating_mul(60));
        Self {
            period: minutes(360),
            jitter: minutes(10),
            retries: [minutes(5), minutes(15), minutes(60)],
            awaiting: minutes(5),
            awaiting_jitter: minutes(1),
            tick: minutes(1),
        }
    }
}

/// Requests made at once, in a row, after batches that carried something.
const AT_ONCE: u8 = 4;

/// Asks the gateway whether this profile is behind, at once and then for as
/// long as the profile stays mounted (§8.1.1).
///
/// # Why a loop
///
/// The gateway offers a rotation only when asked, while it prepares it. Asked
/// once per connection, a machine that stayed connected through the whole
/// preparation missed it, and nothing repairs that after the old authority
/// expires.
///
/// What one batch carries may be what the next one waits for: an authority
/// serves a gateway revocation alone, and the replacement it names only
/// afterwards. An applied batch is therefore followed by the next request at
/// once, [`AT_ONCE`] times at most before the period.
///
/// While `awaiting` says the gateway identity is revoked and not yet replaced,
/// no wait exceeds five minutes (ROTATION §10.2): the replacement exists from
/// the authority's decision on, which no schedule foresees.
///
/// `tunnel` answers `Some(true)` while the tunnel is up for this profile,
/// `Some(false)` while it is not up and nothing is to be asked, `None` once the
/// profile is no longer mounted. `first_done` fires after the first request,
/// whatever its outcome.
///
/// The deadline is read on the monotonic clock **and** on the wall clock, at
/// each tick. A timer wakes no machine: after a sleep, during which the
/// monotonic clock may stand still, the first tick finds the wall clock past
/// the deadline and asks once.
pub(super) async fn follow_gateway_trust<T, TF, R, RF>(
    schedule: TrustSchedule,
    mut tunnel: T,
    mut refresh: R,
    awaiting: impl Fn() -> bool,
    wall: impl Fn() -> SystemTime,
    sink: EventSink,
    first_done: oneshot::Sender<()>,
) where
    T: FnMut() -> TF,
    TF: Future<Output = Option<bool>>,
    R: FnMut() -> RF,
    RF: Future<Output = Result<TrustUpdateOutcome, TrustUpdateError>>,
{
    let mut episode = TrustEpisode::default();
    let mut first_done = Some(first_done);
    loop {
        let next = episode.report(refresh().await, &schedule, &sink);
        if let Some(done) = first_done.take() {
            // The renewal waiting for it may already be gone.
            let _ = done.send(());
        }
        let mut delay = match next {
            Next::Retry(delay) => delay,
            Next::Period => schedule
                .period
                .saturating_sub(jitter_up_to(schedule.jitter)),
        };
        // A request due at once stays so.
        if !delay.is_zero() && awaiting() {
            delay = delay.min(
                schedule
                    .awaiting
                    .saturating_sub(jitter_up_to(schedule.awaiting_jitter)),
            );
        }

        let since = tokio::time::Instant::now();
        let since_on_the_wall = wall();
        loop {
            let waited = since
                .elapsed()
                .max(wall().duration_since(since_on_the_wall).unwrap_or_default());
            if waited >= delay {
                match tunnel().await {
                    None => return,
                    Some(true) => break,
                    Some(false) => {}
                }
            } else if tunnel().await.is_none() {
                return;
            }
            let left = delay.saturating_sub(waited);
            tokio::time::sleep(if left.is_zero() {
                schedule.tick
            } else {
                left.min(schedule.tick)
            })
            .await;
        }
    }
}

/// A random duration under `bound`; none if the generator fails, which only
/// means asking on time.
fn jitter_up_to(bound: Duration) -> Duration {
    let mut random = [0u8; 4];
    let bound = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
    if aether::random::fill_public(&mut random).is_err() {
        return Duration::ZERO;
    }
    u64::from(u32::from_le_bytes(random))
        .checked_rem(bound)
        .map_or(Duration::ZERO, Duration::from_millis)
}

/// When to ask next.
enum Next {
    Period,
    Retry(Duration),
}

/// What has been said and tried since the last answered request.
#[derive(Default)]
struct TrustEpisode {
    /// Requests to make again soon: no answer reached, a `503` included, or
    /// a base state that moved.
    unanswered: usize,
    /// The last failure the user was warned of.
    warned: Option<String>,
    /// Requests made at once since the last one left to the period.
    at_once: u8,
}

impl TrustEpisode {
    /// Says the outcome in the log the user reads, including the refusals: a
    /// client that silently never catches up on a revocation is the one failure
    /// this whole path exists to prevent. A failure that comes back is warned
    /// about once, not at every request.
    fn report(
        &mut self,
        outcome: Result<TrustUpdateOutcome, TrustUpdateError>,
        schedule: &TrustSchedule,
        sink: &EventSink,
    ) -> Next {
        let error = match outcome {
            Ok(outcome) => {
                let at_once = self.at_once;
                *self = Self::default();
                match outcome {
                    TrustUpdateOutcome::UpToDate => {
                        tracing::debug!("mise à jour de confiance : rien à récupérer");
                    }
                    // Objects already held, such as a revocation offered again,
                    // change nothing: not worth a line at every request.
                    TrustUpdateOutcome::Applied { objects: 0 } => {
                        tracing::debug!("mise à jour de confiance : aucun objet nouveau");
                    }
                    TrustUpdateOutcome::Applied { objects } => {
                        tracing::info!(objects, "mise à jour de confiance appliquée");
                        sink(ClientEvent::log(
                            "info",
                            format!(
                                "confiance mise à jour : {objects} objet(s) signé(s) \
                                 appliqué(s) depuis la gateway"
                            ),
                        ));
                        if at_once < AT_ONCE {
                            self.at_once = at_once.saturating_add(1);
                            return Next::Retry(Duration::ZERO);
                        }
                    }
                }
                return Next::Period;
            }
            Err(error) => error,
        };

        let unanswered = matches!(
            error,
            TrustUpdateError::Transport(_) | TrustUpdateError::Status { status: 503 }
        );
        // Another writer moved the store during the round trip, a renewal for
        // one: the same request against the new state is due soon.
        let moved = error.base_state_moved();
        let what = if unanswered {
            "sans réponse".to_string()
        } else {
            error.to_string()
        };
        if self.warned.as_ref() == Some(&what) {
            tracing::debug!(%error, "mise à jour de confiance toujours impossible");
        } else {
            self.warned = Some(what);
            tracing::warn!(%error, "mise à jour de confiance refusée");
            sink(ClientEvent::log(
                "warn",
                format!(
                    "mise à jour de confiance impossible : {error}. Le tunnel n'est pas \
                     affecté ; Orion redemandera."
                ),
            ));
        }
        let retry = if unanswered || moved {
            let retry = schedule.retries.get(self.unanswered);
            self.unanswered = self.unanswered.saturating_add(1);
            retry
        } else {
            None
        };
        match retry {
            Some(delay) => Next::Retry(*delay),
            None => {
                self.at_once = 0;
                Next::Period
            }
        }
    }
}

/// Starts [`follow_gateway_trust`] for the profile just mounted. Returns the
/// task, to be aborted with the connection, and one that ends with its first
/// request: the renewal waits for it.
///
/// Spawned and never awaited: it starts from the event sink, which the tunnel's
/// own state machine drives, and a gateway that accepts the connection and then
/// stalls must not hold up the client's notion of being connected.
pub(super) fn spawn_gateway_trust(
    controller: Arc<VpnController>,
    profile_name: String,
    settings: orion_core::KeyNegotiationSettings,
    heliosd_url: String,
    renewals: Arc<Mutex<std::collections::HashMap<String, InFlightRenewal>>>,
    replay: ReplaySchedule,
    sink: EventSink,
) -> (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let (first_done, first) = oneshot::channel();
    let tunnel = mounted_tunnel(Arc::clone(&controller), profile_name.clone());
    let pending = {
        let (renewals, name, settings) = (
            Arc::clone(&renewals),
            profile_name.clone(),
            settings.clone(),
        );
        move || {
            let (renewals, name, settings) =
                (Arc::clone(&renewals), name.clone(), settings.clone());
            async move { renewal_unanswered(&renewals, &name, &settings).await }
        }
    };
    let send = {
        let (name, settings, url, sink) = (
            profile_name.clone(),
            settings.clone(),
            heliosd_url.clone(),
            sink.clone(),
        );
        move || {
            let (renewals, name, settings, url, sink) = (
                Arc::clone(&renewals),
                name.clone(),
                settings.clone(),
                url.clone(),
                sink.clone(),
            );
            async move { retry_unanswered_renewal(&renewals, &name, &settings, &url, &sink).await }
        }
    };
    let unanswered = follow_unanswered_renewal(
        replay,
        mounted_tunnel(controller, profile_name),
        pending,
        send,
    );
    let awaiting = {
        let settings = settings.clone();
        move || {
            orion_core::trust_update::gateway_awaits_replacement(&settings).unwrap_or_else(
                |error| {
                    // The request has just said why the store cannot be read.
                    tracing::warn!(%error, "état de la gateway illisible : période ordinaire");
                    false
                },
            )
        }
    };
    let refresh = move || {
        let settings = settings.clone();
        let heliosd_url = heliosd_url.clone();
        async move { orion_core::trust_update::refresh(&settings, &heliosd_url, now_unix()).await }
    };
    let trust = follow_gateway_trust(
        TrustSchedule::default(),
        tunnel,
        refresh,
        awaiting,
        SystemTime::now,
        sink,
        first_done,
    );
    // One task: the replay lives exactly as long as the trust requests, from
    // each `Up` to the next `Down` or `Failed`.
    let task = tokio::spawn(async move {
        tokio::join!(trust, unanswered);
    });
    let first = tokio::spawn(async move {
        let _ = first.await;
    });
    (task, first)
}

/// `Some(true)` while the tunnel is up for this profile, `Some(false)` while
/// it is not up, `None` once the profile is no longer mounted.
fn mounted_tunnel(
    controller: Arc<VpnController>,
    profile_name: String,
) -> impl FnMut() -> std::pin::Pin<Box<dyn Future<Output = Option<bool>> + Send>> {
    move || {
        let controller = Arc::clone(&controller);
        let name = profile_name.clone();
        Box::pin(async move {
            (controller.mounted_profile().await == Some(name))
                .then(|| controller.state() == TunnelState::Up)
        })
    }
}

/// Runs the ordinary client renewal at the fixed 80 % threshold.
///
/// The task is tied to the mounted connection. It first lets the authenticated
/// trust refresh finish, then waits for the locally computed threshold. A
/// reconnect cancels this task and creates a new one from the current durable
/// state, so no timer can act for a profile that is no longer mounted.
pub(super) fn spawn_automatic_certificate_renewal(
    prerequisite: tokio::task::JoinHandle<()>,
    controller: Arc<VpnController>,
    renewals: Arc<Mutex<std::collections::HashMap<String, InFlightRenewal>>>,
    profile_name: String,
    settings: orion_core::KeyNegotiationSettings,
    heliosd_url: String,
    sink: EventSink,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _ = prerequisite.await;
        let now = now_unix();
        let inventory = orion_core::certificate_inventory::inventory(Some(&settings), now);
        run_automatic_certificate_renewal(
            &controller,
            &profile_name,
            inventory.client_pq,
            now,
            &sink,
            drive_renewal_in_map(&renewals, &profile_name, settings, heliosd_url),
        )
        .await;
    })
}

async fn run_automatic_certificate_renewal(
    controller: &VpnController,
    profile_name: &str,
    client: Option<orion_core::CertificateFacts>,
    now: u64,
    sink: &EventSink,
    renewal: impl Future<Output = Result<RenewalProgress, String>>,
) {
    let Some(client) = client else {
        tracing::warn!(profile = %profile_name, "automatic renewal skipped: client PQ certificate is unavailable");
        return;
    };
    if client.phase == orion_core::certificate_inventory::CertificatePhase::Expired {
        sink(ClientEvent::log(
            "warn",
            format!(
                "certificat du profil « {profile_name} » expiré : le renouvellement automatique ne peut plus prouver une identité active ; utiliser la récupération YubiKey"
            ),
        ));
        return;
    }

    let wait = client.renewal_at.saturating_sub(now);
    if wait > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
    if controller.state() != TunnelState::Up
        || controller.mounted_profile().await.as_deref() != Some(profile_name)
    {
        return;
    }

    match renewal.await {
        Ok(RenewalProgress::Committed { generation }) => {
            tracing::info!(profile = %profile_name, generation, "automatic certificate renewal committed");
            sink(ClientEvent::log(
                "info",
                format!(
                    "certificats du profil « {profile_name} » renouvelés automatiquement ; génération {generation} prête pour le chevauchement"
                ),
            ));
        }
        Ok(progress) => {
            tracing::warn!(profile = %profile_name, ?progress, "automatic certificate renewal remains in progress");
            sink(ClientEvent::log(
                "warn",
                format!(
                    "renouvellement automatique du profil « {profile_name} » incomplet ; Orion réessaiera à la prochaine connexion"
                ),
            ));
        }
        Err(error) => {
            tracing::warn!(profile = %profile_name, %error, "automatic certificate renewal failed");
            sink(ClientEvent::log(
                "warn",
                format!(
                    "renouvellement automatique du profil « {profile_name} » impossible : {error}. Orion réessaiera à la prochaine connexion"
                ),
            ));
        }
    }
}

/// Between two sends of a renewal commit that got no answer.
#[derive(Debug, Clone, Copy)]
pub(super) struct ReplaySchedule {
    /// Before the first send; doubled after each one.
    pub first: Duration,
    pub ceiling: Duration,
    /// Between two looks at what is kept, which touch no network.
    pub idle: Duration,
}

impl Default for ReplaySchedule {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(30),
            ceiling: Duration::from_secs(3_600),
            idle: Duration::from_secs(30),
        }
    }
}

/// Sends again, with a growing delay, for as long as something is `pending`.
///
/// `tunnel` answers as for [`follow_gateway_trust`].
pub(super) async fn follow_unanswered_renewal<T, TF, P, PF, S, SF>(
    schedule: ReplaySchedule,
    mut tunnel: T,
    mut pending: P,
    mut send: S,
) where
    T: FnMut() -> TF,
    TF: Future<Output = Option<bool>>,
    P: FnMut() -> PF,
    PF: Future<Output = bool>,
    S: FnMut() -> SF,
    SF: Future<Output = ()>,
{
    let mut delay = schedule.first;
    let mut since = None;
    loop {
        let Some(up) = tunnel().await else {
            return;
        };
        if up {
            if !pending().await {
                (since, delay) = (None, schedule.first);
            } else if since.is_none_or(|at: tokio::time::Instant| at.elapsed() >= delay) {
                // The first sight of it only starts the delay: whoever just
                // sent it is not followed at once.
                if since.is_some() {
                    send().await;
                    delay = delay.saturating_mul(2).min(schedule.ceiling);
                }
                since = Some(tokio::time::Instant::now());
            }
        }
        let due = since.map(|at| delay.saturating_sub(at.elapsed()));
        let pause = due
            .filter(|left| !left.is_zero())
            .map_or(schedule.idle, |left| left.min(schedule.idle));
        tokio::time::sleep(pause).await;
    }
}

/// Takes one more step on the open recovery of `name`, and retires it once it
/// has succeeded or is over.
async fn resume_recovery(
    recoveries: &mut std::collections::HashMap<String, InFlightRecovery>,
    name: &str,
) -> Result<RenewalProgress, String> {
    let in_flight = recoveries
        .get(name)
        .ok_or_else(|| "aucune récupération ouverte pour ce profil".to_string())?;
    let outcome = orion_core::certificate_recovery::resume(
        &in_flight.session,
        &in_flight.settings,
        now_unix(),
    )
    .await;
    let finished = match &outcome {
        Ok(step) => {
            tracing::info!(
                profile = %name,
                operation = %in_flight.session.operation_id().to_hex(),
                ?step,
                "récupération §7.5 reprise"
            );
            matches!(
                step,
                orion_core::certificate_recovery::RecoveryStep::Recovered { .. }
            )
        }
        Err(error) => in_flight.session.is_over(Some(error), now_unix()),
    };
    if finished {
        recoveries.remove(name);
    }
    outcome
        .map(|step| RenewalProgress::of_recovery(&step))
        .map_err(|error| error.to_string())
}

/// Advances the renewal of `name` by one step, opening it if none is in flight.
///
/// The renewal map is the one the user's actions also drive, so a
/// step taken by either is the step the other resumes.
async fn drive_renewal_in_map(
    renewals: &Arc<Mutex<std::collections::HashMap<String, InFlightRenewal>>>,
    name: &str,
    settings: orion_core::KeyNegotiationSettings,
    url: String,
) -> Result<RenewalProgress, String> {
    let mut renewals = renewals.lock().await;
    if renewals
        .get(name)
        .is_some_and(|in_flight| in_flight.session.is_over(None, now_unix()))
    {
        renewals.remove(name);
    }
    if renewals.contains_key(name) {
        return resume_renewal(&mut renewals, name).await;
    }

    // A commit an earlier process sent, or was about to: the gateway refuses
    // a new renewal while it holds that candidate.
    if let Some(progress) = send_kept_renewal(name, &settings, &url).await? {
        return Ok(progress);
    }

    let (session, store, outcome) =
        orion_core::certificate_renewal::begin(&settings, &url, now_unix())
            .await
            .map_err(|error| error.to_string())?;
    renewals.insert(
        name.to_string(),
        InFlightRenewal {
            session,
            store,
            settings,
            approval: None,
        },
    );
    settle_renewal(&mut renewals, name, outcome, now_unix())
}

/// Takes one more step on the open renewal of `name`.
async fn resume_renewal(
    renewals: &mut std::collections::HashMap<String, InFlightRenewal>,
    name: &str,
) -> Result<RenewalProgress, String> {
    let in_flight = renewals
        .get_mut(name)
        .ok_or_else(|| "aucun renouvellement ouvert pour ce profil".to_string())?;
    let outcome = orion_core::certificate_renewal::resume(
        &mut in_flight.session,
        &mut in_flight.store,
        &in_flight.settings,
        now_unix(),
    )
    .await;
    settle_renewal(renewals, name, outcome, now_unix())
}

/// Sends the renewal commit kept on disk, if there is one.
async fn send_kept_renewal(
    name: &str,
    settings: &orion_core::KeyNegotiationSettings,
    url: &str,
) -> Result<Option<RenewalProgress>, String> {
    let generation = orion_core::certificate_renewal::replay_kept_commit(settings, url, now_unix())
        .await
        .map_err(|error| error.to_string())?;
    Ok(generation.map(|generation| {
        tracing::info!(profile = %name, generation, "renouvellement : validation gardée confirmée");
        RenewalProgress::Committed { generation }
    }))
}

/// Whether a renewal commit of this profile is still waiting for an answer.
async fn renewal_unanswered(
    renewals: &Mutex<std::collections::HashMap<String, InFlightRenewal>>,
    name: &str,
    settings: &orion_core::KeyNegotiationSettings,
) -> bool {
    // Held while looking: a sender writes the file before its call.
    let _sender = renewals.lock().await;
    orion_core::certificate_renewal::has_kept_commit(settings, now_unix()).unwrap_or_else(|error| {
        tracing::warn!(profile = %name, %error, "renouvellement : validation gardée illisible");
        false
    })
}

/// Sends an unanswered renewal commit once more. Never opens a renewal.
async fn retry_unanswered_renewal(
    renewals: &Mutex<std::collections::HashMap<String, InFlightRenewal>>,
    name: &str,
    settings: &orion_core::KeyNegotiationSettings,
    url: &str,
    sink: &EventSink,
) {
    let outcome = {
        let mut renewals = renewals.lock().await;
        // Decided by someone else between the look and this lock: nothing more.
        if !matches!(
            orion_core::certificate_renewal::has_kept_commit(settings, now_unix()),
            Ok(true)
        ) {
            return;
        }
        if renewals
            .get(name)
            .is_some_and(|in_flight| in_flight.session.is_over(None, now_unix()))
        {
            renewals.remove(name);
        }
        if renewals.contains_key(name) {
            resume_renewal(&mut renewals, name).await.map(Some)
        } else {
            send_kept_renewal(name, settings, url).await
        }
    };
    match outcome {
        Ok(Some(RenewalProgress::Committed { generation })) => sink(ClientEvent::log(
            "info",
            format!(
                "certificats du profil « {name} » : renouvellement confirmé ; génération {generation} prête pour le chevauchement"
            ),
        )),
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(profile = %name, %error, "renouvellement : validation non confirmée");
        }
    }
}

/// Between two attempts at a kept recovery commit that got no decision.
const RECOVERY_REPLAY_RETRY: Duration = Duration::from_secs(10);

/// Sends again the recovery commits an earlier process kept, without waiting
/// for the user: the operation they belong to lives five minutes at most.
///
/// A passing failure is tried again every `retry` until that time has gone by,
/// so the last attempt finds an expired file and removes it.
async fn replay_kept_recoveries(
    config: Arc<Mutex<orion_core::ClientConfig>>,
    recoveries: Arc<Mutex<std::collections::HashMap<String, InFlightRecovery>>>,
    retry: Duration,
) {
    let mut pending: Vec<(String, orion_core::KeyNegotiationSettings)> = config
        .lock()
        .await
        .profiles
        .iter()
        .filter_map(|profile| Some((profile.name.clone(), profile.key_negotiation.clone()?)))
        .collect();
    let started = tokio::time::Instant::now();
    let window = Duration::from_secs(aether::certificates::approval::MAX_APPROVAL_LIFETIME_SECS)
        .saturating_add(retry);

    loop {
        let mut failed = Vec::new();
        for (name, settings) in pending {
            // Held across the call, as `drive_recovery` does: one sender.
            let recoveries = recoveries.lock().await;
            if recoveries.contains_key(&name) {
                continue;
            }
            match orion_core::certificate_recovery::replay_kept_commit(&settings, now_unix()).await
            {
                Ok(Some(step)) => {
                    tracing::info!(profile = %name, ?step, "récupération §7.5 : validation gardée confirmée");
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(profile = %name, %error, "récupération §7.5 : validation gardée non confirmée");
                    failed.push((name, settings));
                }
            }
        }
        if failed.is_empty() || started.elapsed() >= window {
            return;
        }
        pending = failed;
        tokio::time::sleep(retry).await;
    }
}

/// Records what one step of the renewal of `name` answered, and retires the
/// session once it has nothing left to do.
fn settle_renewal(
    renewals: &mut std::collections::HashMap<String, InFlightRenewal>,
    name: &str,
    outcome: Result<
        orion_core::certificate_renewal::RenewalStep,
        orion_core::certificate_renewal::RenewalError,
    >,
    now_unix: u64,
) -> Result<RenewalProgress, String> {
    let finished = match &outcome {
        Ok(step) => matches!(
            step,
            orion_core::certificate_renewal::RenewalStep::Committed { .. }
        ),
        Err(error) => renewals
            .get(name)
            .is_some_and(|in_flight| in_flight.session.is_over(Some(error), now_unix)),
    };
    if finished {
        renewals.remove(name);
    }
    outcome
        .map(|step| RenewalProgress::of(&step))
        .map_err(|error| error.to_string())
}

impl EngineService {
    /// Starts sending the kept recovery commits, in place of any earlier task.
    pub(super) fn start_recovery_replay(&self) {
        let task = tokio::spawn(replay_kept_recoveries(
            Arc::clone(&self.config),
            Arc::clone(&self.recoveries),
            RECOVERY_REPLAY_RETRY,
        ));
        let mut slot = self
            .recovery_replay_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(previous) = slot.replace(task) {
            previous.abort();
        }
    }

    pub(super) fn stop_recovery_replay(&self) {
        let mut slot = self
            .recovery_replay_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(task) = slot.take() {
            task.abort();
        }
    }

    /// The four certificates a connection depends on, with their dates.
    ///
    /// # Why the engine reads them rather than the screen
    ///
    /// Two of them live in the protected identity store, which the WebView has no
    /// business reaching, and all four are parsed by the same validator the
    /// negotiation uses — `aether::certificates::x509` and the v5 PQ format. A
    /// screen that decoded base64 and read dates itself would be a second
    /// implementation of the lifecycle's arithmetic, and the day the two disagreed
    /// the interface would be the one lying.
    ///
    /// Nothing secret crosses back. The bundle is unsealed inside `orion-core`,
    /// which keeps the two private halves and returns subjects, fingerprints and
    /// instants (ADR-006 §5).
    pub fn certificate_inventory(
        &self,
        key_negotiation: Option<orion_core::KeyNegotiationSettings>,
    ) -> orion_core::CertificateInventory {
        orion_core::certificate_inventory::inventory(key_negotiation.as_ref(), now_unix())
    }

    pub async fn certificate_overview(&self) -> Result<Vec<ProfileCertificates>, String> {
        let profiles: Vec<(String, Option<orion_core::KeyNegotiationSettings>)> = {
            let cfg = self.config.lock().await;
            cfg.profiles
                .iter()
                .map(|profile| (profile.name.clone(), profile.key_negotiation.clone()))
                .collect()
        };
        let errors = self.last_certificate_error.lock().await.clone();
        let identity_store = self.controller.key_negotiation_ready();
        let protected_identities = orion_core::ProtectedIdentityStore::at(self.identities.clone());
        let now = now_unix();

        Ok(profiles
            .into_iter()
            .map(|(name, settings)| {
                let promotion_error = settings.as_ref().and_then(|settings| {
                    orion_core::certificate_renewal::promote_local_identity_if_due(
                        settings,
                        &protected_identities,
                        now,
                    )
                    .err()
                });
                let mut inventory =
                    orion_core::certificate_inventory::inventory(settings.as_ref(), now);
                if let Some(error) = promotion_error {
                    inventory
                        .faults
                        .push(format!("promotion de l'identité cliente : {error}"));
                }
                let actions = orion_core::certificate_actions::action_states(
                    settings.as_ref(),
                    &inventory,
                    identity_store,
                );
                ProfileCertificates {
                    identity: settings
                        .as_ref()
                        .map(|block| block.identity.clone())
                        .unwrap_or_default(),
                    negotiates: settings.is_some(),
                    last_error: errors.get(&name).cloned(),
                    name,
                    inventory,
                    actions,
                }
            })
            .collect())
    }

    /// State of the four certificate actions of spec §12.2, for one profile.
    ///
    /// Decided in `orion-core`, beside the state it reads. The screen renders the
    /// reason it is given; a button greyed out with no sentence leaves the user
    /// with the question they opened the screen to answer.
    pub fn certificate_actions(
        &self,
        key_negotiation: Option<orion_core::KeyNegotiationSettings>,
    ) -> Vec<orion_core::CertificateActionState> {
        let inventory =
            orion_core::certificate_inventory::inventory(key_negotiation.as_ref(), now_unix());
        orion_core::certificate_actions::action_states(
            key_negotiation.as_ref(),
            &inventory,
            self.controller.key_negotiation_ready(),
        )
    }

    /// Runs one of the four actions, or reports why it cannot run.
    ///
    /// The refusal happens **before** a key pair is generated or an authority is
    /// asked to certify anything: a press that produced a key and then discovered
    /// it could not finish would leave a half-rotation behind every time.
    ///
    /// The reason is recorded as this profile's last error, which is what §12.2
    /// asks the surface to display.
    pub async fn run_certificate_action(
        &self,
        name: String,
        action: orion_core::CertificateAction,
    ) -> Result<ActionOutcome, String> {
        match action {
            orion_core::CertificateAction::RenewEveryProfile => self.renew_every_profile().await,
            // The other three each concern one profile.
            _ => {
                let step = self.run_for_one(&name, action).await?;
                Ok(ActionOutcome::of(&name, step))
            }
        }
    }

    /// One action, one profile.
    async fn run_for_one(
        &self,
        name: &str,
        action: orion_core::CertificateAction,
    ) -> Result<RenewalProgress, String> {
        let (settings, heliosd_url) = {
            let cfg = self.config.lock().await;
            let profile = cfg.find(name);
            (
                profile.and_then(|profile| profile.key_negotiation.clone()),
                profile.and_then(|profile| profile.heliosd_url.clone()),
            )
        };
        let inventory = orion_core::certificate_inventory::inventory(settings.as_ref(), now_unix());
        if let Err(block) = orion_core::certificate_actions::admits(
            action,
            settings.as_ref(),
            &inventory,
            self.controller.key_negotiation_ready(),
        ) {
            return Err(self.record_certificate_error(name, block.message()).await);
        }

        let outcome = match action {
            orion_core::CertificateAction::RenewNow => {
                self.drive_renewal(name, settings, heliosd_url).await
            }
            orion_core::CertificateAction::RenewEveryProfile => {
                Err("l'action de flotte ne se traite pas profil par profil".to_string())
            }
            orion_core::CertificateAction::RecoverExpired => {
                self.drive_recovery(name, settings).await
            }
            orion_core::CertificateAction::RollbackToPrevious => {
                let settings =
                    settings.ok_or_else(|| "ce profil ne négocie pas de clé".to_string())?;
                let rollback =
                    orion_core::certificate_renewal::rollback_to_previous(&settings, now_unix())
                        .map_err(|error| error.to_string())?;
                Ok(RenewalProgress::RolledBack {
                    generation: rollback.selected_generation,
                    available_until: rollback.available_until,
                })
            }
        };
        match outcome {
            Ok(progress) => {
                self.last_certificate_error.lock().await.remove(name);
                Ok(progress)
            }
            Err(message) => Err(self.record_certificate_error(name, message).await),
        }
    }

    /// Advances **every** Helios profile of this device by one step (§12.2).
    ///
    /// # Why one step and not «until finished»
    ///
    /// A renewal is not a call, it is a sequence that waits on a human: the
    /// authority opens an operation, a security key answers its challenge, and
    /// only then is anything issued. Driving one profile to completion before
    /// starting the next would leave the other five untouched behind a touch that
    /// may never come. Each press therefore advances all of them by one step,
    /// exactly as a press on a single profile does — which also makes this action
    /// the same shape as the one beside it, and resumable for the same reason.
    ///
    /// # Why one profile's failure does not end the run
    ///
    /// The profiles are independent: a gateway that is down, a block that is too
    /// old to renew, a missing tunnel address — each concerns its own profile, and
    /// stopping at the first would make the outcome depend on the order of a list.
    /// Every refusal is recorded against **its** profile, where the screen already
    /// shows it.
    async fn renew_every_profile(&self) -> Result<ActionOutcome, String> {
        let profiles: Vec<String> = {
            let cfg = self.config.lock().await;
            cfg.profiles
                .iter()
                .filter(|profile| profile.negotiates())
                .map(|profile| profile.name.clone())
                .collect()
        };
        if profiles.is_empty() {
            return Err("aucun profil Helios sur cet appareil".to_string());
        }

        let mut outcome = ActionOutcome::default();
        for name in profiles {
            match self
                .run_for_one(&name, orion_core::CertificateAction::RenewNow)
                .await
            {
                Ok(step) => {
                    outcome.progress.insert(name, step);
                }
                // Already recorded against this profile by `run_for_one`; carried
                // here too so the press that caused it reports it without waiting
                // for the overview to be read again.
                Err(message) => {
                    outcome.refused.insert(name, message);
                }
            }
        }
        Ok(outcome)
    }

    /// Opens a renewal, or takes one more step on the one already open.
    ///
    /// Resuming rather than restarting is the whole reason the session is kept:
    /// a second `begin` would generate a second key pair and open a second
    /// operation, burning a generation for nothing while the first one still waits
    /// on the same operator.
    async fn drive_renewal(
        &self,
        name: &str,
        settings: Option<orion_core::KeyNegotiationSettings>,
        heliosd_url: Option<String>,
    ) -> Result<RenewalProgress, String> {
        let settings = settings.ok_or_else(|| "ce profil ne négocie pas de clé".to_string())?;
        let url = heliosd_url.ok_or_else(|| {
            "ce profil ne porte pas l'adresse de l'API de la gateway dans le tunnel : sans elle il n'y a aucune route de renouvellement à appeler."
                .to_string()
        })?;

        drive_renewal_in_map(&self.renewals, name, settings, url).await
    }

    /// Opens a §7.5 recovery, or takes one more step on the one already open.
    ///
    /// # Why resuming matters even more here than for a renewal
    ///
    /// A recovery burns the one historical proof this machine has: the expired
    /// private key signs a request naming a specific generation, and Astra
    /// consumes the challenge it answered. Starting a second one while the first
    /// still waits would leave an operator holding an identifier that no longer
    /// matches what the client will present — and the operator is on another
    /// machine, with no way to see that.
    async fn drive_recovery(
        &self,
        name: &str,
        settings: Option<orion_core::KeyNegotiationSettings>,
    ) -> Result<RenewalProgress, String> {
        let settings = settings.ok_or_else(|| "ce profil ne négocie pas de clé".to_string())?;

        let mut recoveries = self.recoveries.lock().await;
        if recoveries
            .get(name)
            .is_some_and(|in_flight| in_flight.session.is_over(None, now_unix()))
        {
            recoveries.remove(name);
        }
        if recoveries.contains_key(name) {
            return resume_recovery(&mut recoveries, name).await;
        }

        // The same for a recovery, whose session did not survive either.
        if let Some(step) =
            orion_core::certificate_recovery::replay_kept_commit(&settings, now_unix())
                .await
                .map_err(|error| error.to_string())?
        {
            tracing::info!(profile = %name, ?step, "récupération §7.5 : validation gardée confirmée");
            return Ok(RenewalProgress::of_recovery(&step));
        }

        let (session, step) = orion_core::certificate_recovery::begin(&settings, now_unix())
            .await
            .map_err(|error| error.to_string())?;
        let progress = RenewalProgress::of_recovery(&step);
        tracing::info!(
            profile = %name,
            operation = %session.operation_id().to_hex(),
            autorite = %session.authority_url(),
            ?step,
            "récupération §7.5 ouverte"
        );
        if !matches!(
            step,
            orion_core::certificate_recovery::RecoveryStep::Recovered { .. }
        ) {
            recoveries.insert(name.to_string(), InFlightRecovery { session, settings });
        }
        Ok(progress)
    }

    /// Resumes the recovery whose operator ceremony has just released its grant.
    ///
    /// The operation id is only a selector over sessions this Orion process
    /// already owns. The WebView cannot name a profile, settings or authority.
    pub async fn resume_certificate_recovery(
        &self,
        operation_id: String,
    ) -> Result<ActionOutcome, String> {
        let operation = aether::certificates::encoding::Id16::parse_hex(&operation_id)
            .map_err(|_| "identifiant de récupération illisible".to_string())?;
        let mut recoveries = self.recoveries.lock().await;
        let (name, over) = recoveries
            .iter()
            .find(|(_, recovery)| recovery.session.operation_id() == operation)
            .map(|(name, recovery)| (name.clone(), recovery.session.is_over(None, now_unix())))
            .ok_or_else(|| {
                "aucune récupération ouverte dans Orion ne correspond à cette opération".to_string()
            })?;
        // Never `drive_recovery`: a ceremony answers one operation, and an
        // expired one must not be replaced by another behind its back.
        let outcome = if over {
            recoveries.remove(&name);
            Err("cette récupération a échu : la relancer".to_string())
        } else {
            resume_recovery(&mut recoveries, &name).await
        };
        drop(recoveries);

        match outcome {
            Ok(progress) => {
                self.last_certificate_error.lock().await.remove(&name);
                Ok(ActionOutcome::of(&name, progress))
            }
            Err(message) => Err(self.record_certificate_error(&name, message).await),
        }
    }

    async fn record_certificate_error(&self, name: &str, message: String) -> String {
        self.last_certificate_error
            .lock()
            .await
            .insert(name.to_string(), message.clone());
        message
    }

    /// The last certificate action that failed on this profile, if any.
    ///
    /// Kept in memory rather than persisted: it describes an attempt made in this
    /// session, and a message surviving a restart would outlive the situation it
    /// described — a missing identity imported since, a store now available.
    pub async fn last_certificate_error(&self, name: String) -> Option<String> {
        self.last_certificate_error.lock().await.get(&name).cloned()
    }

    /// Reads the approval request the open renewal is waiting on (§8.1.2 step 4a).
    ///
    /// Verified before it comes back, against what the profile pins — so what the
    /// screen shows is attested rather than announced. Nothing touches a security
    /// key here: the manifest exists precisely so the user decides *before* the
    /// ceremony, not during it.
    pub async fn certificate_approval_manifest(
        &self,
        name: String,
    ) -> Result<ApprovalManifest, String> {
        let mut renewals = self.renewals.lock().await;
        let in_flight = renewals
            .get_mut(&name)
            .ok_or_else(|| "aucun renouvellement ouvert pour ce profil".to_string())?;
        let verified = in_flight
            .session
            .fetch_approval(&in_flight.store, now_unix())
            .await
            .map_err(|error| error.to_string())?;
        let manifest = verified.manifest();
        in_flight.approval = Some(verified);
        Ok(manifest)
    }

    /// Hands out the public material the interface process needs to perform
    /// the ceremony (§8.1.2 step 4b).
    ///
    /// The verified request is **kept**: the material can be asked for again
    /// until an approval is deposited, and what is signed stays what was shown.
    pub async fn certificate_approval_material(
        &self,
        name: String,
    ) -> Result<ApprovalMaterial, String> {
        let renewals = self.renewals.lock().await;
        let in_flight = renewals
            .get(&name)
            .ok_or_else(|| NO_OPEN_RENEWAL.to_string())?;
        read_verified(&in_flight.approval, VerifiedApproval::material)
    }

    /// Checks the approval the interface process obtained, then posts it
    /// (§8.1.2 step 4b).
    ///
    /// The approval is input like any other: it must answer the request the
    /// engine verified, and a mismatch refuses it with the request kept. Once
    /// it is accepted the verified request is **consumed**, so a second
    /// deposit is refused rather than posted against a window the authority
    /// has since closed. The approval is never logged.
    ///
    /// A `submit_approval` that fails after the request was taken consumes it
    /// too: that is fail-closed, one approval per verification, so the
    /// interface must re-read the request before it can try again.
    pub async fn submit_certificate_approval(
        &self,
        name: String,
        approval: AstraRenewalApproval,
    ) -> Result<RenewalProgress, String> {
        let mut renewals = self.renewals.lock().await;
        let in_flight = renewals
            .get_mut(&name)
            .ok_or_else(|| NO_OPEN_RENEWAL.to_string())?;
        take_accepted(&mut in_flight.approval, |verified| {
            verified.accepts(&approval)
        })?;
        let step = in_flight
            .session
            .submit_approval(&approval)
            .await
            .map_err(|error| error.to_string())?;
        Ok(RenewalProgress::of(&step))
    }
}

const NO_OPEN_RENEWAL: &str = "aucun renouvellement ouvert pour ce profil";
const READ_THE_REQUEST_FIRST: &str = "lire d'abord la demande d'approbation : c'est elle qui est vérifiée, et ce qui est signé est ce qui a été montré";

/// Reads the verified request without emptying its slot, so the same request
/// can be read as often as the interface needs until an approval is deposited.
fn read_verified<V, T>(slot: &Option<V>, read: impl FnOnce(&V) -> T) -> Result<T, String> {
    slot.as_ref()
        .map(read)
        .ok_or_else(|| READ_THE_REQUEST_FIRST.to_string())
}

/// Takes the verified request out of its slot once `accepts` agrees with the
/// approval; a refusal, or an empty slot, leaves the slot as it was.
fn take_accepted<V, E: ToString>(
    slot: &mut Option<V>,
    accepts: impl FnOnce(&V) -> Result<(), E>,
) -> Result<V, String> {
    let verified = slot
        .as_ref()
        .ok_or_else(|| READ_THE_REQUEST_FIRST.to_string())?;
    accepts(verified).map_err(|error| error.to_string())?;
    slot.take()
        .ok_or_else(|| READ_THE_REQUEST_FIRST.to_string())
}

#[cfg(test)]
mod tests;
