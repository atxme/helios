//! The connection controller: one tunnel's lifecycle, from the classic
//! data plane to the post-quantum upgrade, and who owns the data plane.

use super::*;
use crate::deadline;

/// Maximum wait time for the first handshake before attempting
/// post-quantum provisioning.
///
/// The provisioning channel lives *inside* the tunnel: no point calling it
/// before the classic tunnel carries traffic. Beyond that, we give up for
/// this session — without breaking anything, the classic tunnel stays up.
const PROVISION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Handshake polling period during the wait above.
const PROVISION_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How often a PSK left by a failed disconnection is asked off the driver again.
const WITHDRAWAL_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Waits for a handshake recent enough to prove the classic tunnel carries
/// traffic.
///
/// Returns `false` if the timeout expires: the caller must then give up on
/// provisioning without breaking anything.
async fn wait_for_handshake(backend: &Arc<dyn VpnBackend>) -> bool {
    let deadline = deadline::after(tokio::time::Instant::now(), PROVISION_HANDSHAKE_TIMEOUT);
    while tokio::time::Instant::now() < deadline {
        if matches!(
            backend.last_handshake_age().await,
            Some(age) if age < HANDSHAKE_STALE_AFTER
        ) {
            return true;
        }
        tokio::time::sleep(PROVISION_POLL_INTERVAL).await;
    }
    false
}

/// Did the classic tunnel just mounted ever get an answer?
enum FirstHandshake {
    Obtained,
    Absent,
    /// The data plane could not be read: that says nothing about the tunnel.
    Unreadable,
}

/// Waits for the first handshake of a classic connection, at most
/// [`PROVISION_HANDSHAKE_TIMEOUT`]. The peer has just been created: any
/// handshake is its own.
async fn first_handshake(backend: &Arc<dyn VpnBackend>) -> FirstHandshake {
    let deadline = deadline::after(tokio::time::Instant::now(), PROVISION_HANDSHAKE_TIMEOUT);
    loop {
        let reading = backend.last_handshake().await;
        if matches!(reading, Ok(Some(_))) {
            return FirstHandshake::Obtained;
        }
        if tokio::time::Instant::now() >= deadline {
            return match reading {
                Ok(_) => FirstHandshake::Absent,
                Err(_) => FirstHandshake::Unreadable,
            };
        }
        tokio::time::sleep(PROVISION_POLL_INTERVAL).await;
    }
}

/// Does this classic tunnel start a handshake on its own? Without a keep-alive
/// and without the default route, it stays silent until the user sends
/// something, and that silence is not a failure.
pub(super) fn handshakes_by_itself(profile: &ClientProfile) -> bool {
    profile.persistent_keepalive > 0
        || crate::profile_import::tunnel_capture(&profile.allowed_ips)
            != crate::profile_import::TunnelCapture::Partial
}

/// Who asked for a connection, which decides what its failure leaves behind
/// (ADR-001 §3 bis).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionCause {
    /// The user: a failure removes the adapter (rule 2).
    Asked,
    /// The repair of a tunnel that was up: the adapter stays (rule 3).
    Repair,
}

/// Everything it takes to take a tunnel down: the only holder of
/// [`VpnBackend::down`].
#[derive(Clone)]
pub(super) struct Teardown {
    backend: Arc<dyn VpnBackend>,
    identities: Option<Arc<dyn crate::key_negotiation::IdentityProvider>>,
    installed: Arc<Mutex<Option<InstalledNegotiation>>>,
    to_release: Arc<Mutex<Vec<InstalledNegotiation>>>,
    orphaned: OrphanSlot,
    mounted_profile: Arc<Mutex<Option<String>>>,
}

impl Teardown {
    /// Moves the receipt held to the ones awaiting their release.
    ///
    /// The queue is locked before the receipt is taken: a cancellation while
    /// waiting for it leaves the receipt in `installed`. Lock order, here and
    /// in `connect`: `installed`, `orphaned`, then `to_release`.
    pub(super) async fn give_up_receipt(&self) {
        let mut installed = self.installed.lock().await;
        // Its PSK stays tracked until the adapter is known to be gone: a
        // failed or cancelled removal leaves it on the interface. A candidate
        // already tracked is what the driver carries, and stays.
        if installed.is_some() {
            let mut orphaned = self.orphaned.lock().await;
            let mut pending = self.to_release.lock().await;
            if orphaned.is_none() {
                *orphaned = installed.as_ref().map(OrphanedPsk::previous);
            }
            pending.extend(installed.take());
        }
    }

    /// Releases what is held on the gateway, then removes the adapter.
    ///
    /// Say it explicitly, before unmounting. This is the message that
    /// replaces v4's closing link, and it is best-effort by construction:
    /// a host being powered off sends nothing, and the gateway then falls
    /// back on reclaiming the slot once handshakes go quiet. A failure
    /// here must never stop a disconnection — refusing to disconnect
    /// because a courtesy message did not land would be worse than the
    /// courtesy.
    async fn remove_adapter(&self, sink: &EventSink) -> anyhow::Result<()> {
        release_pending(self.identities.as_ref(), &self.to_release, sink).await;
        self.backend.down(sink).await?;
        self.mounted_profile.lock().await.take();
        self.orphaned.lock().await.take();
        Ok(())
    }

    /// The removal failed: the interface stayed, with whatever PSK it carries.
    /// Takes that PSK off once, under a key of its own, and says whether it is
    /// gone.
    async fn withdraw_left_behind(&self, sink: &EventSink) -> bool {
        if let Some(orphan) = self.orphaned.lock().await.as_mut() {
            orphan.due = true;
            orphan.left_by_disconnection = true;
        }
        withdraw_orphaned_psk(&self.backend, &self.orphaned, sink).await;
        self.orphaned.lock().await.is_none()
    }

    /// Retries that withdrawal until it succeeds. Nothing may poll after a
    /// removal that failed, so the retries run in the connection task, until
    /// the next connection or disconnection ends them.
    async fn keep_withdrawing(&self, sink: &EventSink) {
        while self.orphaned.lock().await.is_some() {
            tokio::time::sleep(WITHDRAWAL_RETRY_INTERVAL).await;
            withdraw_orphaned_psk(&self.backend, &self.orphaned, sink).await;
        }
    }

    /// A connection the user asked for has failed: the adapter goes first,
    /// then the failure is shown (ADR-001 §3 bis, rule 2). `negotiation` is
    /// held until the state is settled.
    async fn abandon_connection(
        &self,
        negotiation: Option<NegotiationInFlight>,
        message: String,
        sink: &EventSink,
    ) {
        self.give_up_receipt().await;
        // Nothing was mounted when the gateway's name did not resolve.
        let removed = if self.backend.adapter_is_up() {
            self.remove_adapter(sink).await
        } else {
            self.mounted_profile.lock().await.take();
            self.orphaned.lock().await.take();
            Ok(())
        };
        sink(ClientEvent::state(TunnelState::Failed));
        drop(negotiation);
        match removed {
            Ok(()) => sink(ClientEvent::Error { message }),
            Err(error) => {
                sink(ClientEvent::Error {
                    message: format!(
                        "{message}. L'adaptateur n'a pas pu être retiré ({error}) : le trafic \
                         du profil reste bloqué. Se déconnecter pour rétablir l'accès."
                    ),
                });
                if !self.withdraw_left_behind(sink).await {
                    self.keep_withdrawing(sink).await;
                }
            }
        }
    }
}

/// Post-quantum upgrade: obtains the PSK from the gateway and installs it.
///
/// # Timing (ADR-001)
///
/// Only runs **after** the classic tunnel is mounted, since the provisioning
/// channel lives inside that tunnel. Once the PSK is derived on both sides,
/// it is set on the peer via an `up()` call — documented as idempotent: it
/// reconfigures the peer without recreating the adapter, therefore **never
/// unmounting it**. The anti-leak invariant at the top of the module remains
/// intact.
///
/// # Why failure is never fatal
///
/// A failed provisioning leaves the classic tunnel operational: we lose
/// post-quantum protection, not the connection. Propagating the error would
/// flip the state to `Failed` for a tunnel that works — far worse than
/// logging.
///
/// # Installation order
///
/// The gateway sets the PSK **before** responding (it refuses the request
/// otherwise). By the time this code runs, the PSK is therefore already in
/// place on the gateway side, and the window where only one end carries it
/// closes within milliseconds — well before the next handshake (≤ 2 min), the
/// only moment a unilateral PSK would be noticeable.
pub(super) async fn upgrade_to_post_quantum(
    backend: &Arc<dyn VpnBackend>,
    profile: &ClientProfile,
    sink: &EventSink,
) {
    // Already protected: a manually declared static PSK remains sovereign.
    // It's a PSK, not a PQC PSK: it protects, but it doesn't rotate and isn't
    // derived from any exchange. The UI must be able to name it differently.
    if profile.preshared_key.is_some() {
        sink(ClientEvent::protection(PskKind::Static));
        sink(ClientEvent::log(
            "info",
            "PSK statique au profil : la négociation ML-KEM est désactivée. \
             Le tunnel est protégé par un secret partagé hors bande, non renouvelé."
                .to_string(),
        ));
        return;
    }

    let Some(url) = profile.heliosd_url.clone() else {
        sink(ClientEvent::protection(PskKind::None));
        sink(ClientEvent::log(
            "info",
            "Pas d'URL Helios interne au profil : le tunnel reste classique, \
             Curve25519 seul, sans clé post-quantique ML-KEM"
                .to_string(),
        ));
        return;
    };

    if !wait_for_handshake(backend).await {
        sink(ClientEvent::protection(PskKind::None));
        sink(ClientEvent::log(
            "warn",
            "Aucun handshake WireGuard dans le délai imparti : clé post-quantique reportée à la \
             prochaine connexion — le tunnel reste classique"
                .to_string(),
        ));
        return;
    }

    let outcome = match crate::provisioning::provision(profile, &url).await {
        Ok(outcome) => outcome,
        Err(e) => {
            sink(ClientEvent::protection(PskKind::None));
            sink(ClientEvent::log(
                "warn",
                format!(
                    "Négociation de la clé post-quantique ML-KEM impossible : {e} — le tunnel \
                     reste classique"
                ),
            ));
            return;
        }
    };

    if let Some(warning) = stale_profile_address(profile.address.as_deref(), &outcome.address) {
        sink(ClientEvent::log("warn", warning));
    }
    if let Some(warning) =
        stale_profile_address_v6(profile.address_v6.as_deref(), outcome.address_v6.as_deref())
    {
        sink(ClientEvent::log("warn", warning));
    }

    let upgraded = ClientProfile {
        preshared_key: Some(outcome.preshared_key.duplicate()),
        // Same rule as the pre-WireGuard negotiation: this PSK is the result
        // of an ML-KEM exchange, not a secret typed into the profile.
        preshared_key_is_negotiated: true,
        ..profile.duplicate()
    };

    match backend.up(&upgraded, sink).await {
        Ok(()) => {
            sink(ClientEvent::protection(PskKind::MlKem));
            sink(ClientEvent::log(
                "info",
                format!(
                    "clé post-quantique ML-KEM-1024 installée (valable {} s) — \
                     le prochain handshake WireGuard sera protégé",
                    outcome.lifetime.as_secs()
                ),
            ));
        }
        // The PSK is set on the gateway side but not here: the next handshake
        // will fail. Saying so explicitly is the only way for the user to
        // understand a disconnection that will happen two minutes later. And
        // above all: don't announce anything as protected. The local slot
        // is empty, this tunnel has no PSK.
        Err(e) => {
            sink(ClientEvent::protection(PskKind::None));
            sink(ClientEvent::log(
                "error",
                format!(
                    "clé post-quantique ML-KEM négociée mais non installée sur cette machine : {e}. \
                     La gateway l'a déjà installée de son côté — se reconnecter pour resynchroniser \
                     les deux slots."
                ),
            ));
        }
    }
}

/// What to tell the user when the profile's VIP is not the one the gateway
/// announced, or `None` when they agree.
///
/// The gateway announces the address persisted for this peer at admission —
/// the one its `AllowedIPs` carry — and no longer a re-derivation that could
/// disagree with it (`ADRESSAGE-IPV6.md` §3 bis.2). A difference therefore
/// means this profile is stale: it was emitted for another address, or
/// before the peer was readmitted. Its traffic leaves from an address the
/// gateway drops. The fix is a profile re-emitted by the operator, from the
/// gateway's own record; Orion neither edits the address by hand nor
/// rewrites the profile on its own, like for `AllowedIPs`: the adapter's
/// address is already set, and changing it under a live session's feet would
/// do more harm than good.
pub(super) fn stale_profile_address(
    profile_address: Option<&str>,
    announced: &str,
) -> Option<String> {
    let declared = profile_address?;
    (declared != announced).then(|| {
        format!(
            "Profil périmé : la gateway a enregistré {announced} pour ce poste, le profil \
             déclare {declared}. La gateway rejette le trafic émis depuis {declared}. Demander \
             à l'opérateur un profil réémis (helios profile emit) puis le réimporter ; \
             Orion ne modifie pas le profil de lui-même."
        )
    })
}

/// The same question for the IPv6 VIP, which either side may lack.
///
/// The gateway announces `assigned_address_v6` from the same record as the
/// IPv4 VIP (`ADRESSAGE-IPV6.md` §7.1), and its absence means it holds none
/// for this peer — a gateway without IPv6, or one older than the field. All
/// three disagreements name a stale profile, in the same words as the IPv4
/// one, and none rewrites it:
///
/// - another address: the gateway drops the IPv6 traffic this profile emits;
/// - an address the gateway does not hold: the same, for the same reason;
/// - no address where the gateway holds one: nothing is dropped, the tunnel
///   simply stays IPv4-only until the profile is re-emitted (§8).
///
/// Addresses are compared as addresses: `FD3C::2/128` and `fd3c::2/128` are
/// one VIP, and calling that a divergence would send the user to the
/// operator for nothing.
pub(super) fn stale_profile_address_v6(
    profile_address: Option<&str>,
    announced: Option<&str>,
) -> Option<String> {
    let same = |declared: &str, announced: &str| match (
        aether::net::parse_vip_v6(declared.trim()),
        aether::net::parse_vip_v6(announced.trim()),
    ) {
        (Ok(declared), Ok(announced)) => declared == announced,
        _ => declared.trim() == announced.trim(),
    };
    let reissue = "Demander à l'opérateur un profil réémis (helios profile emit) puis le \
                   réimporter ; Orion ne modifie pas le profil de lui-même.";
    match (profile_address, announced) {
        (None, None) => None,
        (Some(declared), Some(announced)) if same(declared, announced) => None,
        (Some(declared), Some(announced)) => Some(format!(
            "Profil périmé : la gateway a enregistré {announced} pour ce poste, le profil \
             déclare {declared}. La gateway rejette le trafic IPv6 émis depuis {declared}. \
             {reissue}"
        )),
        (Some(declared), None) => Some(format!(
            "Profil périmé : la gateway n'a enregistré aucune adresse IPv6 pour ce poste, le \
             profil déclare {declared}. La gateway rejette le trafic IPv6 émis depuis \
             {declared}. {reissue}"
        )),
        (None, Some(announced)) => Some(format!(
            "Profil périmé : la gateway a enregistré {announced} pour ce poste, le profil ne \
             déclare aucune adresse IPv6 : le tunnel reste en IPv4 seule. {reissue}"
        )),
    }
}

/// Sends the signed release for a PSK this controller had installed.
///
/// Goes out on the internal API **through the tunnel that is still up**,
/// which is why this runs before `down()` and not after. The attempt is
/// bounded to two seconds, including against a step that never yields
/// (see [`crate::key_negotiation::release_for_profile`]). Failures, timeouts
/// included, are reported and swallowed: the gateway's own reclamation —
/// five minutes of handshake silence — is the backstop, and it exists
/// precisely because this message cannot be guaranteed.
async fn release_receipt(
    identities: Option<&Arc<dyn crate::key_negotiation::IdentityProvider>>,
    installed: &InstalledNegotiation,
    sink: &EventSink,
) {
    let Some(identities) = identities else {
        return;
    };
    if !installed.profile.negotiates() {
        return;
    }
    match crate::key_negotiation::release_for_profile(
        &installed.profile,
        Arc::clone(identities),
        installed.transaction_id,
    )
    .await
    {
        // "Received", not "released". A 204 only says that the gateway
        // read the command, not that a slot changed: it deliberately sends
        // the same response when the named transaction no longer owns the
        // slot. Only the gateway log knows whether anything was removed,
        // and the UI must not claim more than it knows.
        Ok(()) => sink(ClientEvent::log(
            "info",
            "PSK release request received by the gateway".to_string(),
        )),
        Err(error) => sink(ClientEvent::log(
            "warn",
            format!(
                "PSK release requested without confirmation ({error:#}) — the gateway will \
                 remove it after handshakes stop"
            ),
        )),
    }
}

/// Releases every receipt waiting for it, oldest first (§12.2).
///
/// A receipt leaves `to_release` only once its attempt has ended, whatever the
/// outcome. A connection task cancelled in the middle therefore leaves it
/// there, and the connection or disconnection that cancelled it takes it over
/// before touching the adapter.
async fn release_pending(
    identities: Option<&Arc<dyn crate::key_negotiation::IdentityProvider>>,
    to_release: &Mutex<Vec<InstalledNegotiation>>,
    sink: &EventSink,
) {
    let mut to_release = to_release.lock().await;
    while let Some(receipt) = to_release.first() {
        release_receipt(identities, receipt, sink).await;
        to_release.remove(0);
    }
}

/// Says what an expiry did: once when the PSK expires, and once more when a
/// withdrawal that had failed succeeds. `withdrawal` is `None` when the driver
/// no longer held that PSK.
fn report_expiry(
    sink: &EventSink,
    up: bool,
    just_expired: bool,
    withdrawal: Option<anyhow::Result<()>>,
) {
    // Outside `Up`, no handshake ageing is left to trigger §12.5.
    let what_next = if up {
        "Une nouvelle négociation reprendra dès que le handshake sera constaté absent."
    } else {
        "Si aucune négociation n'est en cours, se déconnecter puis se reconnecter pour en \
         lancer une."
    };
    let outcome = match withdrawal {
        Some(Ok(())) => format!(
            "PSK échu retiré du pilote : le pair reçoit une clé aléatoire que la gateway n'a pas, \
             le tunnel ne transporte plus rien, l'adaptateur et ses routes restent montés. \
             {what_next}"
        ),
        Some(Err(error)) => {
            tracing::warn!(
                error = format!("{error:#}"),
                "removal of the expired PSK not confirmed, retried at the next tick"
            );
            if !just_expired {
                return;
            }
            format!(
                "Le retrait du PSK échu n'a pas pu être confirmé ({error:#}). Nouvel essai à \
                 chaque sondage."
            )
        }
        None if just_expired => "La copie du reçu est effacée ; le pilote porte déjà la clé d'une \
                                 négociation plus récente, laissée en place."
            .to_string(),
        None => return,
    };
    let message = if just_expired {
        format!(
            "PSK post-quantique arrivé à échéance (durée de vie ou volume) : la gateway retire \
             son slot à cette échéance, plus aucun renouvellement dans le tunnel. {outcome}"
        )
    } else {
        outcome
    };
    sink(ClientEvent::log("warn", message));
}

/// A PSK the driver may carry and no receipt ages (§12.2): the peer of a
/// receipt a connection gave up, until that connection poses its own, or the
/// `ml_kem` candidate of a negotiation, until it commits or its deadline.
pub(super) struct OrphanedPsk {
    pub(super) data_plane: ClientProfile,
    /// The connection failed without posing anything: withdraw it.
    pub(super) due: bool,
    /// A refused withdrawal has been said once.
    reported: bool,
    /// The deadline of an `ml_kem` candidate no receipt holds yet, counted
    /// from its pose (D-132). `None` for the PSK of a receipt given up.
    pub(super) ageing: Option<renewal::RenewalClock>,
    /// Left on an interface whose removal failed: says why it is withdrawn.
    pub(super) left_by_disconnection: bool,
}

impl OrphanedPsk {
    /// The PSK of a receipt given up, not due yet.
    fn previous(receipt: &InstalledNegotiation) -> Self {
        Self {
            data_plane: receipt.data_plane.duplicate(),
            due: false,
            reported: false,
            ageing: None,
            left_by_disconnection: false,
        }
    }

    /// The candidate about to be posed from `data_plane`.
    pub(super) fn candidate(data_plane: ClientProfile) -> Self {
        Self {
            data_plane,
            due: false,
            reported: false,
            ageing: Some(renewal::RenewalClock::start(Pose::now(), None)),
            left_by_disconnection: false,
        }
    }
}

pub(super) type OrphanSlot = Arc<Mutex<Option<OrphanedPsk>>>;

/// Takes a due or aged orphaned PSK off the data plane, keeping it for the next tick
/// if the backend refuses. The lock is held across the write, so a connection
/// starting meanwhile poses after it, never under it.
async fn withdraw_orphaned_psk(
    backend: &Arc<dyn VpnBackend>,
    orphaned: &OrphanSlot,
    sink: &EventSink,
) {
    let mut slot = orphaned.lock().await;
    let Some(orphan) = slot.as_mut() else {
        return;
    };
    if let Some(clock) = orphan.ageing.as_mut() {
        let bytes = backend.transfer_bytes().await;
        let now = renewal::Clocks::now();
        // `due` first: it settles the byte baseline `expired` reads.
        let _ = clock.due(now, bytes);
        orphan.due |= clock.expired(now, bytes);
    }
    if !orphan.due {
        return;
    }
    if !backend.adapter_is_up() {
        *slot = None;
        return;
    }
    match pose_unshared_key(backend, &orphan.data_plane, sink).await {
        Ok(()) => {
            let cause = if orphan.left_by_disconnection {
                "La déconnexion a échoué : le PSK resté sur l'interface est retiré"
            } else if orphan.ageing.is_some() {
                "Une clé négociée sans commit vérifié arrive à échéance : elle est retirée"
            } else {
                "La connexion a échoué sans rien poser : le PSK de la connexion précédente \
                 est retiré"
            };
            sink(ClientEvent::log(
                "warn",
                format!(
                    "{cause} du pilote (le pair reçoit une clé aléatoire que la gateway \
                     n'a pas), l'adaptateur et ses routes restent montés."
                ),
            ));
            *slot = None;
        }
        Err(error) => {
            tracing::warn!(
                error = format!("{error:#}"),
                "removal of the previous PSK not confirmed, retried at the next tick"
            );
            if !std::mem::replace(&mut orphan.reported, true) {
                let which = if orphan.ageing.is_some() {
                    "de la clé échue"
                } else {
                    "du PSK de la connexion précédente"
                };
                sink(ClientEvent::log(
                    "warn",
                    format!(
                        "Le retrait {which} est non confirmé ({error:#}). Nouvel essai à \
                         chaque sondage."
                    ),
                ));
            }
        }
    }
}

/// The screen reads the adapter again on a state event only. An adapter gone
/// takes its routes with it: said at once. Never `Up`, which nothing proves any
/// more; the poll remounts from there, and from `Failed` too while a receipt is
/// kept.
fn announce_vanished_adapter(
    backend: &dyn VpnBackend,
    state: &std::sync::RwLock<TunnelState>,
    adapter_lost: &AtomicBool,
    user_sink: &EventSink,
) {
    if !backend.take_vanished_adapter() {
        return;
    }
    #[expect(
        clippy::expect_used,
        reason = "a poisoned state lock means a thread panicked while updating it; propagating that panic is intended"
    )]
    let mut guard = state.write().expect("tunnel state lock poisoned");
    if *guard == TunnelState::Up {
        *guard = TunnelState::Connecting;
        adapter_lost.store(true, Ordering::SeqCst);
    } else if *guard == TunnelState::Failed {
        adapter_lost.store(true, Ordering::SeqCst);
    }
    let current = *guard;
    drop(guard);
    user_sink(ClientEvent::state(current));
}

/// A connection ended without posing anything: the PSK of the receipt it gave
/// up is now due for withdrawal. A candidate keeps its own deadline, the
/// gateway may have committed it, unless a disconnection already asked for it
/// to go.
async fn give_up_orphaned_psk(
    backend: &Arc<dyn VpnBackend>,
    orphaned: &OrphanSlot,
    sink: &EventSink,
) {
    if let Some(orphan) = orphaned
        .lock()
        .await
        .as_mut()
        .filter(|orphan| orphan.ageing.is_none() || orphan.left_by_disconnection)
    {
        orphan.due = true;
    }
    withdraw_orphaned_psk(backend, orphaned, sink).await;
}

/// Why §12.5 renegotiates.
#[derive(Clone, Copy)]
enum RepairCause {
    /// The handshake of a tunnel that was up has aged.
    StaleHandshake,
    /// The interface of a tunnel that was up is gone, its routes with it.
    LostAdapter,
    /// A negotiation left a PSK the gateway has not confirmed (§11.5).
    UnverifiedCommit,
}

impl RepairCause {
    fn describe(self) -> &'static str {
        match self {
            Self::StaleHandshake => {
                "le PSK négocié a disparu côté gateway — redémarrage ou récupération du slot. \
                 Cause : handshake vieilli, pas échec de négociation."
            }
            Self::LostAdapter => {
                "l'interface WireGuard a disparu : remontage. Le trafic du profil est de nouveau \
                 bloqué dès qu'elle est remise en place."
            }
            Self::UnverifiedCommit => {
                "le PSK du pilote a un commit non vérifié : la gateway a pu l'annuler. Cause : \
                 négociation non aboutie, pas vieillissement du handshake."
            }
        }
    }
}

/// How long a reading of the identity that would be presented stays good.
///
/// The read opens the protected store: the renewal poll ticks every few
/// seconds and must not do that each time (D-37).
const PRESENTED_IDENTITY_REFRESH: Duration = Duration::from_secs(60);

/// The last reading of the client PQ leaf a negotiation would present now.
///
/// Kept outside the receipt lock, like the transfer counters: the provider
/// reads the protected store.
#[derive(Default)]
struct PresentedIdentityCache {
    /// The receipt this reading was started for. A renewal that replaced the
    /// receipt since makes the reading stale at once: comparing a reading
    /// taken before the renewal with the fingerprint the renewal recorded
    /// would start a second renewal for nothing.
    for_transaction: Option<[u8; 16]>,
    read_at: Option<tokio::time::Instant>,
    /// `None`: the provider cannot tell, or the read failed — no trigger.
    fingerprint: Option<String>,
}

impl PresentedIdentityCache {
    fn is_fresh(&self, transaction_id: [u8; 16], now: tokio::time::Instant) -> bool {
        self.for_transaction == Some(transaction_id)
            && self.read_at.is_some_and(|read_at| {
                now.saturating_duration_since(read_at) < PRESENTED_IDENTITY_REFRESH
            })
    }
}

/// Connection controller: holds the tunnel's current state and orchestrates
/// the backend. Single source of truth for [`TunnelState`] on the client side.
pub struct VpnController {
    backend: Arc<dyn VpnBackend>,
    pub(super) state: Arc<RwLock<TunnelState>>,
    /// The connection task, and the lifecycle lock (D-134): whoever starts or
    /// stops work on the data plane holds it throughout. A connection and a
    /// disconnection wait for it; a poll gives up when it is taken, so that
    /// nothing inferred before a user's gesture is acted on after it. Taken
    /// before every other lock of the controller. A gesture waits for whoever
    /// holds it, and for the tasks it aborts, at most as long as the backend
    /// call they have under way (handshake read, `rekey_peer`, `up`).
    pub(super) task: Mutex<Option<JoinHandle<()>>>,
    /// Receipt for the PSK currently posed, if any.
    ///
    /// Held here rather than in the connection task because it must outlive
    /// it: the task ends once the tunnel is up, while the receipt is needed
    /// at disconnection, arbitrarily later.
    pub(super) installed: Arc<Mutex<Option<InstalledNegotiation>>>,
    /// Receipts of PSKs being given up, until their release attempt has ended
    /// (§12.2). Apart from `installed`: they no longer describe this tunnel's
    /// next PSK, and nothing renews them.
    pub(super) to_release: Arc<Mutex<Vec<InstalledNegotiation>>>,
    /// The PSK of a receipt given up, while the driver may still carry it.
    pub(super) orphaned: OrphanSlot,
    /// Has the liveness link of the current tunnel died on its own?
    ///
    /// The handshake age cannot express this. When the link closes, the
    /// gateway drops the negotiated PSK, but the WireGuard session already
    /// established keeps carrying traffic until its next rekey — so the last
    /// handshake stays fresh for up to two more minutes while the tunnel is
    /// already condemned. Inferring the state from freshness alone left the
    /// UI showing a healthy connection the client knew was over.
    pub(super) link_lost: Arc<AtomicBool>,
    /// An `Up` tunnel, or a failed one that is still repaired, lost its adapter
    /// and has no new one yet. A connection or a disconnection asked by the user
    /// forgets it, and so does a failed tunnel that holds no receipt.
    pub(super) adapter_lost: Arc<AtomicBool>,
    /// Name of the profile the current tunnel was mounted for.
    ///
    /// Separate from `installed`, which only exists once a negotiation has
    /// committed: a classic tunnel has no receipt, and the shell still has to
    /// be able to ask "is this the profile that is up?". Set as soon as a
    /// connection starts, so a profile removed while its negotiation is still
    /// running is recognised too.
    pub(super) mounted_profile: Arc<Mutex<Option<String>>>,
    /// Renegotiations already triggered by a stale handshake, since the last
    /// one that succeeded.
    ///
    /// Bounds the repair of spec §12.5. A gateway that is durably gone must
    /// not produce an aggressive negotiation loop, and the counter is reset
    /// only by what proves the repair worked — a fresh handshake on a tunnel
    /// that is up, with no negotiation running — never by having attempted
    /// one.
    pub(super) stale_renegotiations: Arc<AtomicU32>,
    /// The wait before the next attempt of that repair from `Failed`, counted
    /// from the end of the previous one (D-133). Cleared by every connection.
    repair_pause: std::sync::Mutex<Option<tokio::time::Instant>>,
    /// Negotiations running, each counted by a [`NegotiationInFlight`]. While
    /// there is one, a handshake promotes nothing: `Up` is announced by the
    /// negotiation itself, on a verified commit (spec §13 étape 9).
    pub(super) negotiations: Arc<AtomicU32>,
    /// Is a PSK renewal in flight? At most one at a time.
    pub(super) renewing: Arc<AtomicBool>,
    /// What a negotiation would present now, read at most once a minute.
    presented_identity: std::sync::Mutex<PresentedIdentityCache>,
    /// The renewal in flight, so a connection or a disconnection can stop it.
    pub(super) renewal_task: Mutex<Option<JoinHandle<()>>>,
    /// Bumped by every connection and disconnection: see [`DataPlaneOwner`].
    data_plane_epoch: Arc<AtomicU64>,
    key_negotiation_identities: Option<Arc<dyn crate::key_negotiation::IdentityProvider>>,
}

/// When a PSK reached the data plane, on every clock it is aged on.
pub(super) type Pose = renewal::Clocks;

/// The PSK currently posed for this tunnel, and which transaction posed it.
///
/// v4 kept a live QUIC link here and treated its closure as the end of the
/// tunnel. v5 keeps a receipt instead: the transaction identifier the gateway
/// recorded as the slot's owner, which is what a signed release must name to
/// be accepted. Nothing about the tunnel depends on a connection any more.
pub(super) struct InstalledNegotiation {
    pub(super) transaction_id: [u8; 16],
    /// The profile that negotiated it — the release has to be signed with the
    /// same identity and aimed at the same gateway, and the profile in use
    /// may have changed by the time the user disconnects.
    pub(super) profile: ClientProfile,
    /// The copy the data plane received — literal endpoint, PSK in place.
    ///
    /// A renewal re-registers the peer from it with the new PSK, and puts it
    /// back as it was if the renewal does not commit.
    pub(super) data_plane: ClientProfile,
    pub(super) clock: renewal::RenewalClock,
    /// Renewals failed since this PSK was committed.
    pub(super) failures: u32,
    /// No automatic renewal while this pause lasts (back-off).
    pub(super) next_attempt: Option<renewal::Backoff>,
    /// The PSK reached 100 % of a limit: the gateway withdrew its slot, the
    /// in-memory copy is erased and nothing is renewed any more (§12.2).
    pub(super) expired: bool,
    /// Did the gateway's commit of this PSK come back and verify? Only such a
    /// receipt can bring a failed tunnel back to `Up` (§13 étape 9).
    pub(super) commit_verified: bool,
    /// What became of the PSK on the data plane, shared with every duplicate.
    pub(super) fate: SharedPskFate,
    /// Fingerprint of the client PQ leaf the negotiation of this PSK presented
    /// (D-37). Compared with what a negotiation would present now: a renewed
    /// identity that became the one presented since asks for a renewal.
    /// `None` when unknown, which never triggers.
    pub(super) presented_client_pq: Option<String>,
}

impl InstalledNegotiation {
    /// A receipt posed now: the tests' shorthand for [`Self::posed`].
    #[cfg(test)]
    pub(super) fn new(
        transaction_id: [u8; 16],
        profile: ClientProfile,
        data_plane: ClientProfile,
        bytes: Option<u64>,
    ) -> Self {
        Self::posed(
            transaction_id,
            profile,
            data_plane,
            bytes,
            Pose::now(),
            None,
        )
    }

    /// A receipt whose lifetime counts from `pose`, when the PSK reached the
    /// data plane (§12.3, AUD-08 D-35), not from the commit that follows it
    /// by up to the confirmation delay. `bytes` is read at the commit.
    pub(super) fn posed(
        transaction_id: [u8; 16],
        profile: ClientProfile,
        data_plane: ClientProfile,
        bytes: Option<u64>,
        pose: Pose,
        presented_client_pq: Option<String>,
    ) -> Self {
        Self {
            transaction_id,
            profile,
            data_plane,
            clock: renewal::RenewalClock::start(pose, bytes),
            failures: 0,
            next_attempt: None,
            expired: false,
            commit_verified: true,
            fate: SharedPskFate::default(),
            presented_client_pq,
        }
    }

    pub(super) fn duplicate(&self) -> Self {
        Self {
            transaction_id: self.transaction_id,
            profile: self.profile.duplicate(),
            data_plane: self.data_plane.duplicate(),
            clock: self.clock.clone(),
            failures: self.failures,
            next_attempt: self.next_attempt,
            expired: self.expired,
            commit_verified: self.commit_verified,
            fate: Arc::clone(&self.fate),
            presented_client_pq: self.presented_client_pq.clone(),
        }
    }

    /// Counts a failed renewal and schedules the next attempt after the
    /// back-off, from `now`. Returns the pause.
    pub(super) fn defer_next_attempt(&mut self, now: renewal::Clocks) -> std::time::Duration {
        self.failures = self.failures.saturating_add(1);
        let delay = renewal::retry_delay(self.failures);
        self.next_attempt = Some(renewal::Backoff::start(now, delay));
        delay
    }
}

impl VpnController {
    pub fn new(backend: Arc<dyn VpnBackend>) -> Self {
        Self {
            backend,
            state: Arc::new(RwLock::new(TunnelState::Down)),
            task: Mutex::new(None),
            installed: Arc::new(Mutex::new(None)),
            to_release: Arc::new(Mutex::new(Vec::new())),
            orphaned: OrphanSlot::default(),
            link_lost: Arc::new(AtomicBool::new(false)),
            adapter_lost: Arc::default(),
            mounted_profile: Arc::new(Mutex::new(None)),
            stale_renegotiations: Arc::new(AtomicU32::new(0)),
            repair_pause: std::sync::Mutex::new(None),
            negotiations: Arc::new(AtomicU32::new(0)),
            renewing: Arc::new(AtomicBool::new(false)),
            presented_identity: std::sync::Mutex::new(PresentedIdentityCache::default()),
            renewal_task: Mutex::new(None),
            data_plane_epoch: Arc::new(AtomicU64::new(0)),
            key_negotiation_identities: None,
        }
    }

    /// Supplies the protected client-certificate store used before WireGuard.
    pub fn with_key_negotiation_identities(
        mut self,
        identities: Arc<dyn crate::key_negotiation::IdentityProvider>,
    ) -> Self {
        self.key_negotiation_identities = Some(identities);
        self
    }

    /// Can this client actually negotiate a key before WireGuard?
    ///
    /// One condition, now that the negotiation is part of every build: the
    /// shell must have supplied a protected identity store. A profile
    /// carrying the block would otherwise fail at connection time, after the
    /// user has been promised a mode the client cannot honor.
    pub fn key_negotiation_ready(&self) -> bool {
        self.key_negotiation_identities.is_some()
    }

    /// Current tunnel state.
    pub fn state(&self) -> TunnelState {
        #[expect(
            clippy::expect_used,
            reason = "a poisoned state lock means a thread panicked while updating it; propagating that panic is intended"
        )]
        let state = *self.state.read().expect("tunnel state lock poisoned");
        state
    }

    /// Active backend (diagnostics).
    pub fn backend_kind(&self) -> &'static str {
        self.backend.kind()
    }

    /// Is the adapter mounted? Lets the UI distinguish a lost tunnel whose
    /// traffic is blocked (adapter up, WireGuard drops) from "exposed".
    pub fn adapter_is_up(&self) -> bool {
        self.backend.adapter_is_up()
    }

    /// The profile this tunnel was mounted for, while it is mounted.
    ///
    /// The shell asks this before removing a profile: uninstalling the one
    /// that is up has to release its slot **through the tunnel that is still
    /// up** (spec §12.2), and afterwards there is no profile left to sign the
    /// release with. Answering `None` means no connection is in progress, not
    /// that the tunnel is down — the two differ during a negotiation.
    pub async fn mounted_profile(&self) -> Option<String> {
        self.mounted_profile.lock().await.clone()
    }

    fn negotiating(&self) -> bool {
        self.negotiations.load(Ordering::SeqCst) > 0
    }

    /// Builds a sink that synchronizes internal state **before** relaying
    /// the event to `user_sink`. Guarantees that `state()` always reflects
    /// the last transition seen by the UI.
    pub(super) fn wrap_sink(&self, user_sink: EventSink) -> EventSink {
        let state = Arc::clone(&self.state);
        let backend = Arc::clone(&self.backend);
        let adapter_lost = Arc::clone(&self.adapter_lost);
        Arc::new(move |ev: ClientEvent| {
            if let ClientEvent::StateChanged { state: s } = &ev {
                #[expect(
                    clippy::expect_used,
                    reason = "a poisoned state lock means a thread panicked while updating it; propagating that panic is intended"
                )]
                let mut guard = state.write().expect("tunnel state lock poisoned");
                *guard = *s;
            }
            user_sink(ev);
            announce_vanished_adapter(backend.as_ref(), &state, &adapter_lost, &user_sink);
        })
    }

    /// Launches the connection as a background task (doesn't wait for full
    /// mount). Cancels any previous connection.
    ///
    /// Switching to another profile releases the previous profile's PSK first
    /// (spec §12.2): the release is bounded and travels inside the old tunnel,
    /// which stays up until the new profile is mounted. The release runs in the
    /// spawned task, so this function still returns right after `Connecting`.
    ///
    /// The profile's traffic is held from here on, and the adapter is removed
    /// if this connection fails: see the lifecycle rules at the top of the
    /// module.
    pub async fn connect(&self, profile: ClientProfile, user_sink: EventSink) {
        let mut task = self.task.lock().await;
        self.adapter_lost.store(false, Ordering::SeqCst);
        self.connect_locked(&mut task, profile, ConnectionCause::Asked, user_sink)
            .await;
    }

    /// The connection the repair of a lost tunnel makes (tests only).
    #[cfg(test)]
    pub(super) async fn repair(&self, profile: ClientProfile, user_sink: EventSink) {
        let mut task = self.task.lock().await;
        self.connect_locked(&mut task, profile, ConnectionCause::Repair, user_sink)
            .await;
    }

    /// [`Self::connect`], for a caller already holding the lifecycle lock.
    async fn connect_locked(
        &self,
        task: &mut Option<JoinHandle<()>>,
        profile: ClientProfile,
        cause: ConnectionCause,
        user_sink: EventSink,
    ) {
        self.abort_task(task).await;
        *self
            .repair_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        // No link to hang up any more. A receipt for this same Helios profile
        // stays valid until a replacement actually commits. Dropping it merely
        // because a renegotiation started lost the only signed handle able to
        // release the old slot when the new dial failed before preparation.
        // A different profile's receipt is released first, inside the old
        // tunnel, by the connection task (§12.2); it stays in `to_release`
        // until that attempt has ended.
        let mut installed = self.installed.lock().await;
        let keep_previous_receipt = profile.negotiates()
            && installed
                .as_ref()
                .is_some_and(|receipt| receipt.profile.name == profile.name);
        // A receipt that is not kept is released first, inside the old tunnel,
        // by the connection task (§12.2), whether it belongs to another profile
        // or to this one reconnected as classic: the receipt carries its own
        // copy of the profile (URL, identity), which the release needs.
        // Whatever an earlier failure left to withdraw waits for this
        // connection's own outcome.
        if let Some(orphan) = self.orphaned.lock().await.as_mut() {
            orphan.due = false;
        }
        if !keep_previous_receipt && installed.is_some() {
            // Lock and queue first, take second: see `disconnect`.
            let mut orphaned = self.orphaned.lock().await;
            let mut pending = self.to_release.lock().await;
            // A candidate tracked there was posed over that receipt's PSK:
            // it is what the driver carries, and it stays.
            if orphaned.is_none() {
                *orphaned = installed.as_ref().map(OrphanedPsk::previous);
            }
            pending.extend(installed.take());
        }
        // The receipt kept is what says which prefixes the adapter captures.
        // Without one, a mounted adapter may be another profile's.
        let captured = self.backend.adapter_is_up()
            && installed
                .as_ref()
                .is_some_and(|receipt| receipt.data_plane.allowed_ips == profile.allowed_ips);
        drop(installed);
        self.link_lost.store(false, Ordering::SeqCst);
        *self.mounted_profile.lock().await = Some(profile.name.clone());
        let sink = self.wrap_sink(user_sink);
        // Says a connection has begun, before anything long happens.
        //
        // A negotiated connection reaches its backend only *after* the ML-KEM
        // exchange — several seconds during which nothing was emitted at all.
        // The state therefore stayed on `Down` while a connection was under
        // way, and every consumer reading it concluded there was none: the
        // screen showed «Déconnecté», and the shell's inference loop, whose
        // stop condition is precisely that state, ended on its first tick and
        // never downgraded anything afterwards.
        //
        // Emitting it here rather than in the spawned task is deliberate: the
        // caller must be able to observe the transition as soon as `connect`
        // returns, without racing the task it just started.
        // Raised before `Connecting` is announced, lowered when the task ends
        // or is aborted.
        let negotiation = profile
            .negotiates()
            .then(|| NegotiationInFlight::begin(&self.negotiations));
        sink(ClientEvent::state(TunnelState::Connecting));
        let backend = Arc::clone(&self.backend);
        let identities = self.key_negotiation_identities.clone();
        let installed = Arc::clone(&self.installed);
        let to_release = Arc::clone(&self.to_release);
        let link_lost = Arc::clone(&self.link_lost);
        let orphaned = Arc::clone(&self.orphaned);
        let teardown = self.teardown();
        // No suspension point between the spawn and the store: a caller
        // cancelled here must not leave a task nothing can abort.
        *task = Some(tokio::spawn(async move {
            // Before anything else: the previous profile's release goes out
            // through the tunnel that is still up.
            release_pending(identities.as_ref(), &to_release, &sink).await;
            // The discriminant, not the presence of the block. A Helios
            // profile that lost its block is refused by `validate()` inside
            // the negotiation path; reading the block here would instead have
            // sent it down the classic path, mounting a tunnel with no
            // pre-WireGuard authentication and reporting nothing wrong.
            if profile.negotiates() {
                let asked = cause == ConnectionCause::Asked;
                let progress = NegotiationProgress::over(Arc::clone(&orphaned))
                    .asked_by_the_user(asked)
                    .holding_traffic_first(!captured);
                if let Err(error) = negotiate_and_mount(
                    &backend,
                    &profile,
                    &sink,
                    identities.as_deref(),
                    &installed,
                    &link_lost,
                    &progress,
                )
                .await
                {
                    let message = format!("key negotiation failed: {error}");
                    if asked {
                        teardown
                            .abandon_connection(negotiation, message, &sink)
                            .await;
                        return;
                    }
                    sink(ClientEvent::state(TunnelState::Failed));
                    sink(ClientEvent::Error { message });
                    // Only now, and only if nothing was posed: until then the
                    // previous tunnel may be what carries the negotiation.
                    give_up_orphaned_psk(&backend, &orphaned, &sink).await;
                }
                return;
            }

            // A classic connection is always one the user asked for: only a
            // negotiated tunnel is repaired.
            //
            // The copy the data plane receives: the endpoint is a literal,
            // resolved once here. The profile itself keeps its name.
            let mounted = match classic_data_plane_profile(&profile, &sink).await {
                Ok(mounted) => mounted,
                Err(e) => {
                    teardown
                        .abandon_connection(None, format!("échec de connexion: {e}"), &sink)
                        .await;
                    return;
                }
            };
            // From this pose on, the previous peer is never registered again,
            // even if the pose fails: it may have gone through in part. Only a
            // failure that posed nothing gives its entry back. Taken out before
            // the call, so that a cancellation leaves nothing to register, and
            // the slot held until the answer.
            let mut slot = orphaned.lock().await;
            let previous = slot.take();
            if let Err(e) = backend.up(&mounted, &sink).await {
                if NothingPosed::marks(&e) {
                    *slot = previous;
                }
                drop(slot);
                teardown
                    .abandon_connection(None, format!("échec de connexion: {e}"), &sink)
                    .await;
                return;
            }
            drop(slot);
            if handshakes_by_itself(&mounted)
                && matches!(first_handshake(&backend).await, FirstHandshake::Absent)
            {
                teardown
                    .abandon_connection(
                        None,
                        format!(
                            "échec de connexion: aucun handshake WireGuard en {} s",
                            PROVISION_HANDSHAKE_TIMEOUT.as_secs()
                        ),
                        &sink,
                    )
                    .await;
                return;
            }
            // Classic tunnel up: attempt the post-quantum upgrade. This step
            // is long (waiting for a handshake) but stays within the
            // connection task, so it's cleanly cancelled by `abort_task` on
            // reconnection or disconnection. It remounts from the same copy,
            // so the peer keeps the address it was given.
            upgrade_to_post_quantum(&backend, &mounted, &sink).await;
        }));
    }

    pub(super) fn teardown(&self) -> Teardown {
        Teardown {
            backend: Arc::clone(&self.backend),
            identities: self.key_negotiation_identities.clone(),
            installed: Arc::clone(&self.installed),
            to_release: Arc::clone(&self.to_release),
            orphaned: Arc::clone(&self.orphaned),
            mounted_profile: Arc::clone(&self.mounted_profile),
        }
    }

    /// Unmounts the tunnel because the user asked for it.
    pub async fn disconnect(&self, user_sink: EventSink) -> anyhow::Result<()> {
        // Held until the adapter is down.
        let mut task = self.task.lock().await;
        self.abort_task(&mut task).await;
        let teardown = self.teardown();
        teardown.give_up_receipt().await;
        self.link_lost.store(false, Ordering::SeqCst);
        self.adapter_lost.store(false, Ordering::SeqCst);
        let sink = self.wrap_sink(user_sink);
        if let Err(error) = teardown.remove_adapter(&sink).await {
            // The profile still names a mounted adapter. Keep that ownership
            // visible so a deletion retries the disconnection instead of
            // destroying the only local material able to clean it up.
            sink(ClientEvent::state(TunnelState::Failed));
            sink(ClientEvent::Error {
                message: format!("échec de déconnexion: {error}"),
            });
            if !teardown.withdraw_left_behind(&sink).await {
                *task = Some(tokio::spawn(async move {
                    teardown.keep_withdrawing(&sink).await;
                }));
            }
            return Err(error);
        }
        self.stale_renegotiations.store(0, Ordering::SeqCst);
        // Guarantees a return to Down even if the backend emitted nothing.
        if self.state() != TunnelState::Down {
            sink(ClientEvent::state(TunnelState::Down));
        }
        Ok(())
    }

    /// Re-evaluates state from the age of the last handshake (WireGuard is
    /// connectionless: `Up` is inferred, not received).
    ///
    /// **Never** touches the adapter: this inference drives the UI and
    /// telemetry, not the anti-leak protection (ADR-001 §3).
    ///
    /// # Why freshness is not the only input
    ///
    /// A closed session link is invisible to the handshake age: the gateway has
    /// already released the negotiated PSK, but the WireGuard session in place
    /// keeps its last handshake recent until the rekey that will fail, up to
    /// two minutes later. Freshness alone therefore kept answering `Up` for a
    /// tunnel whose end was already decided — the screen said connected while
    /// the log said the session was over. A closed link outranks freshness, and
    /// it also has to: without it, this poll would hoist the tunnel back to
    /// `Up` three seconds after the closure was announced.
    ///
    /// # Not while a negotiation runs
    ///
    /// Its candidate completes a handshake before the gateway commits (§13):
    /// that handshake promotes nothing. Its pose drops the previous one: that
    /// silence starts no §12.5 renegotiation.
    ///
    /// # Two outcomes, because the two situations differ
    ///
    /// A stale handshake is recoverable: WireGuard renegotiates on its own once
    /// the endpoint answers again, so the state falls back to `Connecting` and
    /// this poll keeps watching. A closed session link is not: the gateway
    /// released the PSK and only a new negotiation installs another one, so the
    /// state goes to `Down` — there is no tunnel left, and saying anything else
    /// would promise a recovery that cannot happen. Neither outcome unmounts the
    /// adapter; that stays the privilege of an explicit disconnection.
    pub async fn poll_handshake(&self, user_sink: EventSink) {
        // A connection or a disconnection under way decides instead of this
        // poll. Held until the repair it may start has its task.
        let Ok(mut task) = self.task.try_lock() else {
            return;
        };
        let link_lost = self.link_lost.load(Ordering::SeqCst);
        // Read on both sides of the handshake and the state: a negotiation
        // ending between the reads has already written its outcome, and one
        // starting has already raised the count.
        let was_negotiating = self.negotiating();
        // An unreadable data plane says nothing about the tunnel. Reading it
        // as "no handshake" announced a dead tunnel and spent the §12.5
        // renegotiation budget on a read error (AUD-08 D-53).
        let last_handshake = match self.backend.last_handshake().await {
            Ok(last_handshake) => last_handshake,
            Err(error) => {
                if !link_lost {
                    self.wrap_sink(user_sink)(ClientEvent::log(
                        "warn",
                        format!(
                            "lecture du handshake WireGuard impossible ({error:#}) : état du \
                             tunnel inchangé jusqu'à la prochaine lecture"
                        ),
                    ));
                    return;
                }
                None
            }
        };
        // The read itself may have found the adapter gone, with nothing else
        // to say it through.
        announce_vanished_adapter(
            self.backend.as_ref(),
            &self.state,
            &self.adapter_lost,
            &user_sink,
        );
        // A stamp too far ahead of the clock counts as a stale one: see
        // `handshake_age`.
        let fresh = !link_lost
            && last_handshake
                .and_then(|last| handshake_age(last, std::time::SystemTime::now()))
                .is_some_and(|age| age < HANDSHAKE_STALE_AFTER);
        let current = self.state();
        let negotiating = was_negotiating || self.negotiating();
        // Read after the above, and only when it decides something: a pose in
        // progress holds the lock of the PSK's fate.
        let receipt_proves_up = if current == TunnelState::Failed && !negotiating {
            self.receipt_proves_up().await
        } else {
            None
        };
        if fresh && current == TunnelState::Up && !negotiating {
            // The repair worked — or none was ever needed. The budget of §12.5
            // is restored by the handshake of a tunnel that is up, never by
            // having attempted a renegotiation, nor by the handshake a
            // candidate completes before its commit.
            self.stale_renegotiations.store(0, Ordering::SeqCst);
        }
        // Mounted again for a tunnel: what follows is that tunnel's own story.
        // During the negotiation, or once it has failed, the adapter only holds
        // the traffic, and the tunnel has yet to come back.
        if self.backend.adapter_is_up() && !negotiating && current != TunnelState::Failed {
            self.adapter_lost.store(false, Ordering::SeqCst);
        }
        // No receipt: the user's own connection or disconnection failed, and
        // nothing is to be mounted again behind it.
        if current == TunnelState::Failed && self.installed.lock().await.is_none() {
            self.adapter_lost.store(false, Ordering::SeqCst);
        }
        let lost = self.adapter_lost.load(Ordering::SeqCst);
        let raw_sink = Arc::clone(&user_sink);
        let sink = self.wrap_sink(user_sink);

        // §11.5: the driver may carry a PSK the gateway rolled back, and no
        // handshake ageing is watched from `Failed`. A new negotiation settles
        // it, within the budget of §12.5. Once the budget is spent, one more
        // call says so.
        let spent = self.stale_renegotiations.load(Ordering::SeqCst);
        if receipt_proves_up == Some(false)
            && !link_lost
            && spent <= STALE_RENEGOTIATIONS_ALLOWED
            && self.repair_is_due(spent, &sink)
        {
            let cause = if lost {
                RepairCause::LostAdapter
            } else {
                RepairCause::UnverifiedCommit
            };
            self.renegotiate(cause, &mut task, &sink, raw_sink).await;
            return;
        }

        match (current, fresh) {
            (TunnelState::Connecting, true) if !negotiating => {
                sink(ClientEvent::state(TunnelState::Up));
            }
            // A same-profile renegotiation may fail before replacing the old
            // slot. If that slot was merely unreachable and its handshake
            // returns, the retained receipt proves which negotiated tunnel is
            // carrying traffic; keeping `Failed` would contradict the data
            // plane and would also strand a releasable gateway slot.
            (TunnelState::Failed, true) if receipt_proves_up == Some(true) => {
                sink(ClientEvent::state(TunnelState::Up));
            }
            // The closure has just been announced by the link watcher, with the
            // detail this transition cannot carry. Repeating it would only push
            // that explanation further up the log.
            (TunnelState::Up, false) if link_lost => {
                sink(ClientEvent::state(TunnelState::Down));
            }
            // A renewal drops the handshake while it poses its PSK: §12.5 waits
            // for its outcome. Every negotiation is bounded by its own
            // timeouts, and a restore by `RESTORE_PROOF_WINDOW`.
            (TunnelState::Up | TunnelState::Connecting, false)
                if !negotiating && (current == TunnelState::Up || lost) =>
            {
                let adapter = if self.backend.adapter_is_up() {
                    "L'adaptateur reste monté et bloque les paquets."
                } else {
                    "L'adaptateur n'est plus monté : le trafic n'est plus bloqué et sort hors \
                     du tunnel."
                };
                sink(ClientEvent::log(
                    "warn",
                    format!(
                        "aucun handshake WireGuard de moins de {} s : le tunnel ne transporte plus \
                         de trafic. {adapter}",
                        HANDSHAKE_STALE_AFTER.as_secs()
                    ),
                ));
                let cause = if lost {
                    RepairCause::LostAdapter
                } else {
                    RepairCause::StaleHandshake
                };
                if self.renegotiate(cause, &mut task, &sink, raw_sink).await {
                    // `connect` has already announced its own transition.
                    return;
                }
                // No receipt: nothing can remount, now or at a later poll.
                self.adapter_lost.store(false, Ordering::SeqCst);
                sink(ClientEvent::state(TunnelState::Connecting));
            }
            // The remount failed: the traffic is held at best, and still
            // leaves in clear when even that was refused. Tried again within
            // the budget and the spacing of §12.5.
            (TunnelState::Failed, _)
                if lost
                    && !negotiating
                    && !link_lost
                    && spent <= STALE_RENEGOTIATIONS_ALLOWED
                    && self.repair_is_due(spent, &sink) =>
            {
                self.renegotiate(RepairCause::LostAdapter, &mut task, &sink, raw_sink)
                    .await;
            }
            _ => {}
        }
    }

    /// Does the retained receipt prove that the tunnel now handshaking is the
    /// one whose commit was verified (§13 étape 9)? Not once its PSK expired,
    /// nor when its confirmation went unanswered, nor when the driver may carry
    /// another PSK: a candidate that the gateway has rolled back. `None` when
    /// no unexpired receipt is held.
    async fn receipt_proves_up(&self) -> Option<bool> {
        let (verified, fate) = self
            .installed
            .lock()
            .await
            .as_ref()
            .filter(|receipt| !receipt.expired)
            .map(|receipt| (receipt.commit_verified, Arc::clone(&receipt.fate)))?;
        let fate = fate.lock().await;
        Some(verified && !fate.replaced && !fate.pose_attempted)
    }

    /// May the repair from `Failed` go on, `spent` attempts in? The first one
    /// is immediate, and so is the message that follows the last. The others
    /// wait, so that an outage of a few minutes does not spend the budget in a
    /// few seconds (D-133): the wait starts at the first poll that finds the
    /// previous attempt failed, and no poll sleeps through it.
    fn repair_is_due(&self, spent: u32, sink: &EventSink) -> bool {
        if spent == 0 || spent >= STALE_RENEGOTIATIONS_ALLOWED {
            return true;
        }
        let now = tokio::time::Instant::now();
        let mut pause = self
            .repair_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(until) = *pause {
            return now >= until;
        }
        let delay = renewal::retry_delay(spent);
        *pause = Some(deadline::after(now, delay));
        drop(pause);
        sink(ClientEvent::log(
            "info",
            format!(
                "La renégociation n'a pas abouti : nouvel essai automatique ({}/\
                 {STALE_RENEGOTIATIONS_ALLOWED}) dans {} s.",
                spent.saturating_add(1),
                delay.as_secs()
            ),
        ));
        false
    }

    /// Repairs a negotiated tunnel whose gateway slot is gone (spec §12.5).
    ///
    /// # The failure this exists for
    ///
    /// A negotiated PSK is never persisted, so a `heliosd` restart empties
    /// every slot — and the 300-second reclamation empties one. The client
    /// keeps a PSK the gateway no longer has, keeps working on the transport
    /// keys already derived, then fails silently at its next rekey up to two
    /// minutes later. Nothing tells it: there is no control link any more, by
    /// design. Without this, the user sees a tunnel displayed as up that
    /// simply stops carrying traffic, two minutes after the cause.
    ///
    /// # Why only a negotiated slot
    ///
    /// A receipt exists only for `ml_kem`. A `static_psk` slot is the
    /// operator's configuration: it is read back from `network.toml` at every
    /// restart, so it is still there and a stale handshake means something
    /// else entirely — renegotiating would repair nothing and cost a round of
    /// ML-DSA-87. A classic tunnel has no slot at all, and WireGuard retries
    /// on its own.
    ///
    /// The same repair serves a failed tunnel left on an unconfirmed PSK
    /// (§11.5), which no handshake ageing would ever reach.
    ///
    /// Returns whether a renegotiation was started, so the caller does not
    /// also announce a transition `connect` has just made.
    async fn renegotiate(
        &self,
        cause: RepairCause,
        task: &mut Option<JoinHandle<()>>,
        sink: &EventSink,
        raw_sink: EventSink,
    ) -> bool {
        let Some(installed) = self
            .installed
            .lock()
            .await
            .as_ref()
            .map(InstalledNegotiation::duplicate)
        else {
            return false;
        };
        // A counter: saturating keeps it from wrapping back below the limit.
        let attempt = self
            .stale_renegotiations
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        if attempt > STALE_RENEGOTIATIONS_ALLOWED {
            let exposed = if self.backend.adapter_is_up() {
                ""
            } else {
                " L'adaptateur n'est plus monté : le trafic sort hors du tunnel."
            };
            sink(ClientEvent::log(
                "error",
                format!(
                    "{STALE_RENEGOTIATIONS_ALLOWED} renégociations n'ont pas rétabli le \
                     tunnel : la gateway est durablement injoignable ou refuse la clé. Plus \
                     aucun essai automatique. Se reconnecter quand elle répond de nouveau.\
                     {exposed}"
                ),
            ));
            sink(ClientEvent::state(TunnelState::Failed));
            return true;
        }
        let last = if attempt == STALE_RENEGOTIATIONS_ALLOWED {
            " C'est le dernier essai automatique."
        } else {
            ""
        };
        sink(ClientEvent::log(
            "info",
            format!(
                "renégociation {attempt}/{STALE_RENEGOTIATIONS_ALLOWED} : {}{last}",
                cause.describe()
            ),
        ));
        self.connect_locked(task, installed.profile, ConnectionCause::Repair, raw_sink)
            .await;
        true
    }

    /// Renews the negotiated PSK through the tunnel once it is due, and erases
    /// it at 100 % of a limit.
    ///
    /// Called by the shell's state loop beside [`Self::poll_handshake`]. The
    /// 100 % deadline applies to any receipt held, whatever the state (§12.2),
    /// and takes the PSK off the data plane, again at every tick until the
    /// backend accepts it;
    /// renewing, reading the presented identity and retrying are for a tunnel
    /// that is up. Never unmounts the adapter: a narrow tunnel renews on the public port
    /// instead of in the tunnel (see [`Self::renegotiate_on_narrow_link`]).
    pub async fn poll_renewal(&self, user_sink: EventSink) {
        withdraw_orphaned_psk(
            &self.backend,
            &self.orphaned,
            &self.wrap_sink(Arc::clone(&user_sink)),
        )
        .await;
        let up = self.state() == TunnelState::Up;
        // Read before taking the receipt lock: the counters come from the
        // data plane, and the lock is not held across that call. The receipt
        // they are read for is named first: one that replaced it meanwhile
        // counts from another peer.
        let held = self
            .installed
            .lock()
            .await
            .as_ref()
            .map(|receipt| receipt.transaction_id);
        let bytes = self.backend.transfer_bytes().await;
        // Same reason, and the provider reads the protected store: refreshed
        // at most once a minute, outside the receipt lock.
        if up {
            self.refresh_presented_identity().await;
        }
        // Taken after the reads above, which may be slow and must not hold up
        // a disconnection. A gesture under way skips this tick.
        let Ok(mut task) = self.task.try_lock() else {
            return;
        };
        let up = self.state() == TunnelState::Up;
        let (trigger, path) = {
            let mut installed = self.installed.lock().await;
            let Some(receipt) = installed
                .as_mut()
                .filter(|receipt| Some(receipt.transaction_id) == held)
            else {
                return;
            };
            let now = renewal::Clocks::now();
            // `due` first: it settles the byte baseline `expired` reads.
            let due = (!receipt.expired)
                .then(|| receipt.clock.due(now, bytes))
                .flatten();
            let just_expired = !receipt.expired && receipt.clock.expired(now, bytes);
            if just_expired {
                // §12.2: at 100 % the gateway withdraws its slot and Orion
                // erases the PSK; §12.3: retries stop there.
                receipt.expired = true;
                receipt.next_attempt = None;
                receipt.data_plane.preshared_key = None;
            }
            if receipt.expired {
                let sink = self.wrap_sink(user_sink);
                let fate = Arc::clone(&receipt.fate);
                let mut fate = fate.lock().await;
                fate.expired = true;
                let withdrawal = if fate.replaced {
                    None
                } else {
                    let posed = pose_unshared_key(&self.backend, &receipt.data_plane, &sink).await;
                    fate.replaced = posed.is_ok();
                    Some(posed)
                };
                drop(fate);
                drop(installed);
                report_expiry(&sink, up, just_expired, withdrawal);
                return;
            }
            if !up {
                return;
            }
            if receipt.next_attempt.is_some_and(|pause| pause.holds(now)) {
                return;
            }
            // The 80 % deadlines first; failing that, a renewed client identity
            // that became the one presented since this PSK was negotiated. No
            // "once" flag: the condition holds until a renewal succeeds, and
            // the back-off above spaces the attempts.
            let Some(trigger) = due.or_else(|| self.identity_activation(receipt)) else {
                return;
            };
            (
                trigger,
                renewal::renewal_path(self.backend.tunnel_mtu(), &receipt.profile),
            )
        };
        match path {
            renewal::RenewalPath::InTunnel => {
                self.start_renewal(&task, trigger, user_sink).await;
            }
            renewal::RenewalPath::PublicPort {
                tunnel_mtu,
                required,
            } => {
                self.renegotiate_on_narrow_link(
                    &mut task, trigger, tunnel_mtu, required, user_sink,
                )
                .await;
            }
        }
    }

    /// Does the identity a negotiation would present now differ from the one
    /// this receipt's negotiation presented?
    fn identity_activation(
        &self,
        receipt: &InstalledNegotiation,
    ) -> Option<renewal::RenewalTrigger> {
        let recorded = receipt.presented_client_pq.as_deref()?;
        let cache = self
            .presented_identity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A reading made for another receipt says nothing about this one.
        if cache.for_transaction != Some(receipt.transaction_id) {
            return None;
        }
        (cache.fingerprint.as_deref()? != recorded)
            .then_some(renewal::RenewalTrigger::IdentityActivation)
    }

    /// Reads, when the last reading is older than a minute or belongs to
    /// another receipt, which client PQ leaf a negotiation would present now.
    ///
    /// Never takes the receipt lock across the provider call, and never runs
    /// without a tunnel up (the caller checks): a disconnected Orion has
    /// nothing to renew, and the next connection presents the right identity
    /// by itself.
    async fn refresh_presented_identity(&self) {
        let Some(identities) = self.key_negotiation_identities.clone() else {
            return;
        };
        let now = tokio::time::Instant::now();
        let (profile, transaction_id) = {
            let installed = self.installed.lock().await;
            let Some(receipt) = installed.as_ref().filter(|receipt| !receipt.expired) else {
                return;
            };
            let cache = self
                .presented_identity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.is_fresh(receipt.transaction_id, now) {
                return;
            }
            (receipt.profile.duplicate(), receipt.transaction_id)
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let fingerprint = match identities
            .presented_client_pq_fingerprint(&profile, now_unix)
            .await
        {
            Ok(fingerprint) => fingerprint,
            Err(error) => {
                // Not a tunnel fault: the next reading is a minute away.
                tracing::warn!(
                    error = format!("{error:#}"),
                    "renewal: cannot tell which client identity would be presented"
                );
                None
            }
        };
        *self
            .presented_identity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = PresentedIdentityCache {
            for_transaction: Some(transaction_id),
            read_at: Some(now),
            fingerprint,
        };
    }

    /// Renews the PSK by a full renegotiation on the public port, because the
    /// tunnel is too narrow to carry the renewal's QUIC datagram.
    ///
    /// **The adapter stays mounted.** This is the kill-switch: nothing on this
    /// path disconnects or calls `down()`. The renegotiation is a connection to
    /// the same profile run in its own task, which keeps the current receipt
    /// until a replacement commits. It counts as a renewal in flight (same
    /// flag and announcement as an in-tunnel one), so neither a click nor the
    /// next tick starts a second one over it. The failed attempt is counted
    /// and backed off like any other renewal failure.
    ///
    /// The candidate PSK is installed before it is proven. If a candidate
    /// reached the data plane and the attempts then fail before the
    /// confirmation was sent, the gateway rolls back to its old slot, so the
    /// previous data plane is put back — the way `RestorePrevious` does for an
    /// in-tunnel renewal, surviving cancellation and skipped once a connection
    /// or a disconnection took the data plane over. A failure before any
    /// candidate was installed touches nothing. After the confirmation the
    /// gateway may have committed: the candidate stays and the receipt is
    /// re-pointed to it, as `settle_renewal` does for an unconfirmed renewal.
    ///
    /// Says whether it started; `false` means a renewal or a connection is
    /// already in flight (nothing is counted then).
    /// Design: docs/superpowers/specs/2026-12-06-renouvellement-mtu-design.md.
    async fn renegotiate_on_narrow_link(
        &self,
        task: &mut Option<JoinHandle<()>>,
        trigger: renewal::RenewalTrigger,
        tunnel_mtu: u32,
        required: u32,
        user_sink: EventSink,
    ) -> bool {
        // A connection still negotiating (a user one, or the §12.5 repair) owns
        // the data plane: this renewal would race it. Nothing is counted.
        if task.as_ref().is_some_and(|task| !task.is_finished()) {
            return false;
        }
        if self.renewing.swap(true, Ordering::SeqCst) {
            return false;
        }
        let mut flag = ClearOnDrop {
            flag: Arc::clone(&self.renewing),
            announce: None,
        };
        let identities = self.key_negotiation_identities.clone();
        let (profile, previous, started_from) = {
            let mut installed = self.installed.lock().await;
            let Some(receipt) = installed.as_mut() else {
                return false;
            };
            receipt.defer_next_attempt(renewal::Clocks::now());
            (
                receipt.profile.duplicate(),
                receipt.data_plane.duplicate(),
                receipt.transaction_id,
            )
        };
        let sink = self.wrap_sink(user_sink);
        sink(ClientEvent::Renewal { in_flight: true });
        flag.announce = Some(Arc::clone(&sink));
        let negotiation = NegotiationInFlight::begin(&self.negotiations);
        sink(ClientEvent::log(
            "info",
            format!(
                "renouvellement de la clé post-quantique ({}) par le port public : la MTU du \
                 tunnel ({tunnel_mtu}) ne laisse pas passer la négociation dans le tunnel \
                 ({required} requis). Coupure de quelques secondes.",
                trigger.describe()
            ),
        ));
        sink(ClientEvent::state(TunnelState::Connecting));
        let owner = DataPlaneOwner::claim(&self.data_plane_epoch).holding(&self.negotiations);
        let backend = Arc::clone(&self.backend);
        let installed = Arc::clone(&self.installed);
        let link_lost = Arc::clone(&self.link_lost);
        let handle = tokio::spawn(async move {
            let _flag = flag;
            let _negotiation = negotiation;
            let progress = Arc::new(NegotiationProgress::renewal());
            let outcome = restoring_on_failure(
                &backend,
                previous,
                &sink,
                owner.clone(),
                Arc::clone(&progress),
                negotiate_and_mount(
                    &backend,
                    &profile,
                    &sink,
                    identities.as_deref(),
                    &installed,
                    &link_lost,
                    &progress,
                ),
            )
            .await;
            if let Err(error) = outcome {
                if let Some(attempt) = progress.take_confirmed() {
                    let bytes = backend.transfer_bytes().await;
                    repoint_to_candidate(
                        &mut *installed.lock().await,
                        started_from,
                        attempt,
                        bytes,
                        &owner,
                    );
                }
                sink(ClientEvent::state(TunnelState::Failed));
                sink(ClientEvent::Error {
                    message: format!("key negotiation failed: {error}"),
                });
            }
        });
        *self.renewal_task.lock().await = Some(handle);
        true
    }

    /// Hands the gateway's DNS proposal to the backend, which applies it when
    /// the adapter is up (see [`VpnBackend::apply_gateway_dns`]).
    pub async fn apply_gateway_dns(
        &self,
        profile: &ClientProfile,
        proposal: ClientDnsProposal,
        sink: &EventSink,
    ) -> anyhow::Result<()> {
        self.backend
            .apply_gateway_dns(profile, proposal, sink)
            .await
    }

    /// Renews now, at the user's request (and for the V1 measurement).
    pub async fn renew_now(&self, user_sink: EventSink) -> anyhow::Result<()> {
        let mut task = self.task.lock().await;
        if self.state() != TunnelState::Up || self.installed.lock().await.is_none() {
            anyhow::bail!("aucun tunnel ML-KEM monté : rien à renouveler");
        }
        if self
            .installed
            .lock()
            .await
            .as_ref()
            .is_some_and(|receipt| receipt.expired)
        {
            anyhow::bail!(
                "le PSK post-quantique est arrivé à échéance et la gateway a retiré son slot : \
                 se reconnecter pour en négocier un nouveau"
            );
        }
        if self.key_negotiation_identities.is_none() {
            anyhow::bail!("aucun magasin d'identités protégé : renouvellement impossible");
        }
        let road = {
            let installed = self.installed.lock().await;
            installed
                .as_ref()
                .map(|receipt| renewal::renewal_path(self.backend.tunnel_mtu(), &receipt.profile))
        };
        if let Some(renewal::RenewalPath::PublicPort {
            tunnel_mtu,
            required,
        }) = road
        {
            if !self
                .renegotiate_on_narrow_link(
                    &mut task,
                    renewal::RenewalTrigger::Manual,
                    tunnel_mtu,
                    required,
                    user_sink,
                )
                .await
            {
                anyhow::bail!(
                    "un renouvellement ou une connexion est déjà en cours : attendre son issue, qui est annoncée dans le journal"
                );
            }
            return Ok(());
        }
        // Said, not swallowed: a click during the wait for the renewed
        // handshake otherwise reads as "requested" and does nothing.
        if !self
            .start_renewal(&task, renewal::RenewalTrigger::Manual, user_sink)
            .await
        {
            anyhow::bail!(
                "un renouvellement est déjà en cours : attendre son issue, qui est annoncée dans le journal"
            );
        }
        Ok(())
    }

    /// Starts a renewal unless one is in flight; says whether it started.
    async fn start_renewal(
        &self,
        _lifecycle: &Option<JoinHandle<()>>,
        trigger: renewal::RenewalTrigger,
        user_sink: EventSink,
    ) -> bool {
        if self.renewing.swap(true, Ordering::SeqCst) {
            return false;
        }
        let mut flag = ClearOnDrop {
            flag: Arc::clone(&self.renewing),
            announce: None,
        };
        let Some(identities) = self.key_negotiation_identities.clone() else {
            return false;
        };
        let backend = Arc::clone(&self.backend);
        let installed = Arc::clone(&self.installed);
        let sink = self.wrap_sink(user_sink);
        sink(ClientEvent::Renewal { in_flight: true });
        flag.announce = Some(Arc::clone(&sink));
        let owner = DataPlaneOwner::claim(&self.data_plane_epoch).holding(&self.negotiations);
        let negotiation = NegotiationInFlight::begin(&self.negotiations);
        let handle = tokio::spawn(async move {
            let _flag = flag;
            let _negotiation = negotiation;
            run_renewal(
                &backend,
                identities.as_ref(),
                &installed,
                trigger,
                &sink,
                owner,
            )
            .await;
        });
        *self.renewal_task.lock().await = Some(handle);
        true
    }

    /// Stops the connection task and any renewal in flight, and takes the data
    /// plane over: whatever either of them was about to do to the peer, the
    /// caller — a connection or a disconnection — now decides instead.
    ///
    /// Returns once both have ended: an aborted task runs on until its next
    /// suspension point.
    async fn abort_task(&self, task: &mut Option<JoinHandle<()>>) {
        self.data_plane_epoch.fetch_add(1, Ordering::SeqCst);
        let renewal = self.renewal_task.lock().await.take();
        let handles: Vec<_> = renewal.into_iter().chain(task.take()).collect();
        // All aborted before the first wait: a caller cancelled while waiting
        // leaves none of them running detached.
        for handle in &handles {
            handle.abort();
        }
        for handle in handles {
            // Cancelled is the expected outcome.
            let _ = handle.await;
        }
    }
}

/// Which connection currently owns the data plane.
///
/// [`VpnController::abort_task`] bumps the epoch on every connection and
/// disconnection. A renewal records the value it started under and touches
/// the peer only while it still holds.
#[derive(Clone)]
pub(super) struct DataPlaneOwner {
    epoch: Arc<AtomicU64>,
    held: u64,
    negotiations: Arc<AtomicU32>,
}

impl DataPlaneOwner {
    pub(super) fn claim(epoch: &Arc<AtomicU64>) -> Self {
        Self {
            epoch: Arc::clone(epoch),
            held: epoch.load(Ordering::SeqCst),
            negotiations: Arc::default(),
        }
    }

    /// Counts what this owner still does to the data plane after its task —
    /// the restore of a previous PSK — among the negotiations running.
    pub(super) fn holding(mut self, negotiations: &Arc<AtomicU32>) -> Self {
        self.negotiations = Arc::clone(negotiations);
        self
    }

    /// A negotiation counted until dropped, for work outliving its task.
    pub(super) fn count_in_flight(&self) -> NegotiationInFlight {
        NegotiationInFlight::begin(&self.negotiations)
    }

    pub(super) fn still_held(&self) -> bool {
        self.epoch.load(Ordering::SeqCst) == self.held
    }
}

/// One negotiation counted as running, until dropped: on success, on error
/// and when its task is aborted alike.
pub(super) struct NegotiationInFlight(Arc<AtomicU32>);

impl NegotiationInFlight {
    fn begin(count: &Arc<AtomicU32>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for NegotiationInFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Clears the in-flight flag however the renewal task ends, aborted
/// included, and says so to the screen that was told it started.
struct ClearOnDrop {
    flag: Arc<AtomicBool>,
    announce: Option<EventSink>,
}

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        // Cleared first: the screen re-offers a renewal only once a click
        // would be accepted.
        self.flag.store(false, Ordering::SeqCst);
        if let Some(sink) = self.announce.take() {
            sink(ClientEvent::Renewal { in_flight: false });
        }
    }
}
