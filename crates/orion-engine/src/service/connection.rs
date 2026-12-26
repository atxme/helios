//! The tunnel's connection: mounting it, unmounting it, renewing its PSK, and
//! the background work a connection starts once it is up.
//!
//! The shell reaches these through the engine's session. Their bodies are the
//! ones that used to run beside the window; what they report goes out through
//! the session's events.

use std::sync::Arc;

use aether::TunnelState;
use orion_core::{
    backend::EventSink, dns::follow_gateway_proposal, dns::PROPOSAL_RETRY_DELAY,
    vault::PromptPurpose, ClientConfig, ClientEvent, ClientProfile, ProfileKind,
};
use tokio::sync::Mutex;

use super::certificates::{
    spawn_automatic_certificate_renewal, spawn_gateway_trust, ReplaySchedule,
};
use super::EngineService;
use crate::events::EventQueue;

/// Polling interval for the last WireGuard handshake.
///
/// WireGuard is connectionless: the `Up` state is inferred from handshake
/// freshness, it's never notified (ADR-001 §3). Without this loop, the UI
/// would stay stuck on the last known state.
///
/// Three seconds rather than ten: this loop is what turns a tunnel that has
/// stopped answering into a visible state change, and ten seconds of a
/// screen claiming a dead tunnel is alive is ten seconds too many. A
/// negotiated connection no longer waits on it to *reach* `Up` — the
/// negotiation announces it itself, having just observed the handshake — but it
/// is still what makes it leave that state, a lost session link included.
const HANDSHAKE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);

/// Aborts and forgets the task a slot holds.
fn abort_slot(slot: &std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>) {
    if let Some(task) = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
    {
        task.abort();
    }
}

impl EngineService {
    /// Mounts the tunnel. The engine's `Connect` runs it, and so does the
    /// selection from the notification area, through the same command: the two
    /// must not differ by one step, since a connection started from a hidden
    /// window has no screen to report a discrepancy on.
    pub async fn start_connection(
        &self,
        events: &EventQueue,
        name: Option<String>,
    ) -> Result<(), String> {
        // A locked `nomade` profile is not in the configuration, and is opened
        // here, with its passphrase, when it is the one to mount. Only a name the
        // configuration lists as locked is asked for: a profile already open in
        // this session asks nothing, and a plain one never reaches the vault.
        // Read before the passphrase dialog, and checked once the tunnel is
        // mounted: a lock that lands in between must win (see below).
        let generation = self.generation();
        let locked_target = {
            let cfg = self.config.lock().await;
            name.clone()
                .or_else(|| cfg.selected.clone())
                .filter(|target| cfg.locked.iter().any(|locked| &locked.name == target))
        };
        if let Some(target) = locked_target {
            self.unlock_if_nomad(&target, PromptPurpose::Unlock).await?;
        }

        let profile = {
            let cfg = self.config.lock().await;
            match name {
                Some(n) => cfg.find(&n).map(ClientProfile::duplicate),
                None => cfg
                    .selected
                    .as_deref()
                    .and_then(|n| cfg.find(n))
                    .map(ClientProfile::duplicate),
            }
            .ok_or_else(|| "aucun profil sélectionné".to_string())?
        };

        // Validates the WireGuard profile (endpoint + keys) BEFORE any side effect.
        profile.validate().map_err(|e| e.to_string())?;

        // # Signalé, jamais bloqué (arbitrage du 2 août 2026)
        //
        // Un profil repris de `profiles.toml` a eu sa clé en clair sur le disque,
        // et le sceller ne rappelle pas les copies déjà parties en sauvegarde. La
        // décision initiale en faisait un **refus de connexion**, ce qui était une
        // erreur de périmètre : Orion constate l'historique d'un fichier, il ne
        // sait rien de la clé elle-même — elle peut n'avoir jamais quitté la
        // machine, ou être une clé de développement dont personne ne se soucie.
        // Décider à la place de l'utilisateur qu'elle est perdue, et lui interdire
        // son propre tunnel sur cette présomption, dépasse ce que le client a à
        // arbitrer. La rotation reste la bonne pratique ; elle n'est pas à lui
        // imposer.
        //
        // Ce qui reste : la posture le montre, le journal le dit, et l'écran
        // Profils propose la manœuvre en un clic.
        let rotation_required = self.store.rotation_required().unwrap_or_default();
        let presumed_exposed = rotation_required.contains(&profile.name);
        if presumed_exposed {
            tracing::warn!(
                profil = %profile.name,
                "connexion avec une clé reprise de profiles.toml, où elle était en clair : \
                 une rotation reste recommandée"
            );
        }

        // Sink combining relay to the frontend AND telemetry control: telemetry
        // only starts on transition to Up (web behind the tunnel).
        let base = events.sink();
        let telemetry = Arc::clone(&self.telemetry);
        let heliosd_url = profile.heliosd_url.clone();
        let negotiating = profile.negotiates();
        // The trust update of §8.1.1 lives inside the tunnel, so the moment it
        // becomes reachable is the moment it is worth asking. Captured here rather
        // than read later: by the time the tunnel is up, the configuration may
        // already describe a different profile.
        let trust_settings = profile.key_negotiation.clone();
        let trust_url = profile.heliosd_url.clone();
        // The trust requests of a previous connection end here: its profile may
        // not be this one. Its inference goes first: it emits `Up` on the sink
        // of that connection.
        self.stop_handshake_poll().await;
        let generation_of_trust = self.stop_trust_work();
        let trust_generation = Arc::clone(&self.trust_generation);
        let trust_task = Arc::clone(&self.gateway_trust_task);
        // Once per connection. `Up` is re-emitted whenever the inference loop sees
        // a fresh handshake after a stall, and each of those is the same tunnel.
        let renewal_asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let renewal_task = Arc::clone(&self.certificate_renewal_task);
        let renewal_controller = Arc::clone(&self.controller);
        // The gateway's resolver proposal: a Helios profile whose gateway is
        // reachable through the tunnel, asked once per connection.
        // Captured before the profile moves into the controller.
        let dns_target = (profile.kind() == ProfileKind::HeliosKeyNegotiation)
            .then(|| profile.heliosd_url.clone())
            .flatten()
            .map(|url| (profile.duplicate(), url));
        let dns_asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dns_task_slot = Arc::clone(&self.gateway_dns_task);
        let dns_controller = Arc::clone(&self.controller);
        let renewal_sessions = Arc::clone(&self.renewals);
        let negotiated_profile = profile.name.clone();
        let config = Arc::clone(&self.config);
        let store = Arc::clone(&self.store);
        let events = events.clone();
        let sink: EventSink = Arc::new(move |ev: ClientEvent| {
            // Mirror of the gateway rule: a committed negotiation raises this
            // profile's floor for good. Helios does the same on its side and
            // would refuse a weaker mode afterwards — a client that kept
            // offering one would only produce a failed connection the user
            // couldn't explain.
            if negotiating {
                if let ClientEvent::Protection { psk } = &ev {
                    raise_key_negotiation_floor(
                        Arc::clone(&config),
                        Arc::clone(&store),
                        negotiated_profile.clone(),
                        *psk,
                    );
                }
            }
            if let ClientEvent::StateChanged { state } = &ev {
                match state {
                    TunnelState::Up => {
                        if let Some(url) = heliosd_url.clone() {
                            telemetry.start(url, events.sink());
                        }
                        if let (Some((dns_profile, url)), false) = (
                            dns_target.as_ref(),
                            dns_asked.swap(true, std::sync::atomic::Ordering::SeqCst),
                        ) {
                            let controller = Arc::clone(&dns_controller);
                            let profile = dns_profile.duplicate();
                            let url = url.clone();
                            let dns_sink = events.sink();
                            let task = tokio::spawn(async move {
                                follow_gateway_proposal(
                                    &controller,
                                    &profile,
                                    &url,
                                    PROPOSAL_RETRY_DELAY,
                                    &dns_sink,
                                )
                                .await;
                            });
                            if let Some(previous) = dns_task_slot
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .replace(task)
                            {
                                previous.abort();
                            }
                        }
                        if let (Some(settings), Some(url)) =
                            (trust_settings.clone(), trust_url.clone())
                        {
                            let mut trust = trust_task
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            // One loop while the tunnel is up: a repeated `Up`
                            // starts nothing, nor does the sink of a connection
                            // since replaced.
                            if trust.is_none()
                                && trust_generation.load(std::sync::atomic::Ordering::SeqCst)
                                    == generation_of_trust
                            {
                                let (requests, first) = spawn_gateway_trust(
                                    Arc::clone(&renewal_controller),
                                    negotiated_profile.clone(),
                                    settings.clone(),
                                    url.clone(),
                                    Arc::clone(&renewal_sessions),
                                    ReplaySchedule::default(),
                                    events.sink(),
                                );
                                *trust = Some(requests);
                                if !renewal_asked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                                    let renewal = spawn_automatic_certificate_renewal(
                                        first,
                                        Arc::clone(&renewal_controller),
                                        Arc::clone(&renewal_sessions),
                                        negotiated_profile.clone(),
                                        settings,
                                        url,
                                        events.sink(),
                                    );
                                    if let Some(previous) = renewal_task
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .replace(renewal)
                                    {
                                        previous.abort();
                                    }
                                }
                            }
                        }
                    }
                    TunnelState::Down | TunnelState::Failed => {
                        telemetry.stop();
                        // A lost tunnel keeps its adapter on `Failed`, and a
                        // `Failed -> Up` recovery reads the proposal retained by the
                        // DNS task: only `Down` ends it, which the removal of the
                        // adapter always announces.
                        if matches!(state, TunnelState::Down) {
                            if let Some(task) = dns_task_slot
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .take()
                            {
                                task.abort();
                            }
                        }
                        // The renewal first: it would otherwise take the end
                        // of the requests for the answer it waits for. A later
                        // `Up` starts the requests again.
                        let mut trust = trust_task
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if trust_generation.load(std::sync::atomic::Ordering::SeqCst)
                            == generation_of_trust
                        {
                            abort_slot(&renewal_task);
                            if let Some(task) = trust.take() {
                                task.abort();
                            }
                        }
                    }
                    _ => {}
                }
            }
            base(ev);
        });

        // Said in the event log the user is actually looking at, not only in the
        // file. A recommendation nobody reads is not a recommendation.
        if presumed_exposed {
            sink(ClientEvent::log(
                "warn",
                "clé reprise de profiles.toml, où elle était en clair : une rotation reste \
                 recommandée — onglet Profils, « Générer une nouvelle clé »."
                    .to_string(),
            ));
        }

        #[cfg(test)]
        {
            *self
                .last_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sink.clone());
        }

        #[cfg(test)]
        if let Some(hook) = self
            .before_mount
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            hook();
        }
        let mounted_name = profile.name.clone();
        self.controller.connect(profile, sink.clone()).await;
        // A lock that landed since the generation was read, whether during the
        // dialog or in the copy and validation above, outran this mount. The
        // keys are forgotten, so the tunnel does not stay up on a locked session.
        self.settle_mount(&mounted_name, generation, sink.clone())
            .await?;

        // State inference loop: WireGuard notifies nothing, we poll the age of
        // the last handshake. Never touches the adapter (ADR-001 §3 bis).
        //
        // `Down` ends it — but only once the connection has left that state. The
        // first tick of a `tokio` interval fires immediately, and reading `Down`
        // there is what a starting connection looks like, not a finished one: the
        // loop used to end on that very tick and infer nothing for the rest of the
        // session. A lost session link then kept the screen on «Connecté» while the
        // log announced the tunnel was over.
        let controller = Arc::clone(&self.controller);
        let poll = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(HANDSHAKE_POLL_INTERVAL);
            let mut started = false;
            loop {
                ticker.tick().await;
                match controller.state() {
                    // Explicit disconnection: nothing left to infer.
                    TunnelState::Down if started => break,
                    TunnelState::Down => continue,
                    _ => started = true,
                }
                controller.poll_handshake(sink.clone()).await;
                controller.poll_renewal(sink.clone()).await;
            }
        });
        let previous = self
            .handshake_poll
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(poll);
        if let Some(previous) = previous {
            previous.abort();
        }

        Ok(())
    }

    /// Unmounts the tunnel. The engine's `Disconnect` runs it, and so does
    /// `teardown` when the session ends, with the event side discarded. One
    /// function for both, for the same reason as [`Self::start_connection`]: two paths
    /// that differ by one step end up differing by more.
    pub async fn stop_connection(&self, sink: EventSink) -> Result<(), String> {
        self.telemetry.stop();
        // The inference stops before the state moves, not after: a poll that read
        // `Up` and lands once the tunnel is down would re-announce `Connecting`
        // behind the disconnection the user just asked for.
        self.stop_handshake_poll().await;
        // After the poll: a late `Up` from the poll would otherwise spawn a DNS
        // task that nothing aborts.
        if let Some(task) = self
            .gateway_dns_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
        self.stop_trust_work();
        self.controller
            .disconnect(sink)
            .await
            .map_err(|error| error.to_string())
    }

    /// Ends the automatic renewal and the trust requests of the connection,
    /// in that order: the renewal waits for the first request. Returns the
    /// generation the next connection's sink acts under.
    fn stop_trust_work(&self) -> u64 {
        let mut trust = self
            .gateway_trust_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = self
            .trust_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .wrapping_add(1);
        abort_slot(&self.certificate_renewal_task);
        if let Some(task) = trust.take() {
            task.abort();
        }
        next
    }

    /// Ends the inference loop and waits until it has: nothing it was emitting
    /// lands afterwards.
    async fn stop_handshake_poll(&self) {
        let poll = self
            .handshake_poll
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(poll) = poll {
            poll.abort();
            let _ = poll.await;
        }
    }

    /// Renews the ML-KEM PSK now, through the tunnel (design 2026-10-09).
    ///
    /// Returns once the renewal is started: it runs in the background and reports
    /// its outcome on the event stream, like the scheduled one.
    pub async fn renew_psk(&self, events: &EventQueue) -> Result<(), String> {
        self.controller
            .renew_now(events.sink())
            .await
            .map_err(|error| error.to_string())
    }
}

/// Persists a floor raise announced by a committed negotiation.
///
/// Runs in a task because the sink is synchronous while the configuration is
/// behind an async lock. A failed write is logged and nothing else: the
/// session in progress stays valid, and the gateway keeps its own floor —
/// which is the one that actually refuses a downgrade.
///
/// # Why this goes through the vault and not through `ClientConfig::save`
///
/// It used to call `cfg.save()`, which writes `profiles.toml` — the **legacy
/// plaintext file** ADR-006 exists to retire, in the very directory the store
/// occupies. Every negotiated connection that raised a floor therefore rewrote
/// the client's private key and static PSK in the clear on disk, undoing the
/// whole lot; the next start then found the file, migrated it again, and
/// marked the profile as having lived in plaintext. Raising a floor is a
/// security event, and it must be recorded the way every other one is.
fn raise_key_negotiation_floor(
    config: Arc<Mutex<ClientConfig>>,
    store: Arc<orion_core::vault::ProfileStore>,
    name: String,
    observed: orion_core::PskKind,
) {
    use aether::key_negotiation::ProtectionMode;

    let reached = match observed {
        orion_core::PskKind::MlKem => ProtectionMode::MlKem,
        orion_core::PskKind::Static => ProtectionMode::StaticPsk,
        // Classic commits nothing to raise.
        orion_core::PskKind::None => return,
    };
    tokio::spawn(async move {
        let mut cfg = config.lock().await;
        let Some(profile) = cfg.profiles.iter_mut().find(|profile| profile.name == name) else {
            return;
        };
        let Some(settings) = profile.key_negotiation.as_mut() else {
            return;
        };
        if settings.minimum_mode.satisfies(reached) {
            return;
        }
        settings.minimum_mode = reached;
        // Cloned out of the guard so the sealed write does not hold the lock
        // across an I/O the UI is waiting behind.
        let raised = profile.duplicate();
        drop(cfg);
        if let Err(error) = store.save_profile(&raised) {
            tracing::warn!(%error, "unable to persist the raised key-negotiation floor");
        }
    });
}

#[cfg(test)]
mod tests;
