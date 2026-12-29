//! Connecting through the pre-WireGuard key negotiation: bounded attempts,
//! the WireGuard endpoint they settle on, and the commit after a fresh
//! handshake.

use super::*;
use crate::deadline;
use crate::key_negotiation::{GatewayRotationWindow, GatewayTrustRevoked};

/// Handshake polling period while a negotiation waits to be confirmed.
///
/// Four times a second rather than once: here the poll is on the critical
/// path of the connection — the confirmation cannot be sent before a fresh
/// handshake is seen, so every tick spent waiting is a tick the user spends
/// looking at «connexion…». The read is a local query on the interface, and
/// the wait it shortens lasts a second or two.
const NEGOTIATION_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Renegotiations a stale handshake may trigger before the tunnel gives up.
///
/// Three, and the bound matters as much as the repair: a gateway that is
/// durably absent must not be met with a permanent negotiation loop. Each
/// attempt is itself the bounded loop of [`KEY_NEGOTIATION_ATTEMPTS`], so the
/// spacing the specification asks for is already there — and wider than the
/// two seconds it names, because §4.5 arms ten seconds of rest after a
/// rollback and a retry inside that window is rejected by construction.
pub(super) const STALE_RENEGOTIATIONS_ALLOWED: u32 = 3;

/// Negotiations attempted before giving up.
///
/// Three, because the failure this exists for is a **lost message**, and a
/// lost message is not repeated by a fourth try if the first two retries did
/// not carry it.
const KEY_NEGOTIATION_ATTEMPTS: u32 = 3;

/// Pause between two negotiations.
///
/// The gateway arms ten seconds of rest after rolling back a candidate that
/// reached the data plane (v5, sections 4.5 and 11.3). Retrying sooner cannot
/// succeed: it is deliberately rejected, and used to consume Orion's two
/// remaining attempts in four seconds. One extra second keeps the client past
/// the boundary despite scheduling and transport jitter.
pub(super) const KEY_NEGOTIATION_RETRY_DELAY: Duration = Duration::from_secs(11);

/// Errors that cannot be repaired by opening the same authenticated session
/// again.  In particular, a `BadSignature` means that the certificate the
/// gateway serves does not match the one pinned by the profile; retrying it
/// only keeps the UI in `Connexion…` while no state can change.
///
/// Transport timeouts, refused UDP packets and lost responses remain
/// retryable: those are the desynchronisation and transient-network cases the
/// bounded retry loop exists to recover from.
pub(super) fn is_terminal_negotiation_error(error: &anyhow::Error) -> bool {
    if error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<crate::certificate_renewal::RenewalError>(),
            Some(crate::certificate_renewal::RenewalError::ActivationPending { .. })
        )
    }) {
        return true;
    }
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<GatewayTrustRevoked>().is_some())
    {
        return true;
    }
    let rendered = format!("{error:#}");
    // The gateway may have switched to its next certificate a moment before
    // this clock reached `activation_at`: while the attempt is flagged with
    // that window, a refused peer certificate is retried like a network error.
    // Every other terminal cause stays terminal, and outside the window the
    // refusal is final.
    let in_rotation_window = error.downcast_ref::<GatewayRotationWindow>().is_some();
    (!in_rotation_window
        && (rendered.contains("invalid peer certificate")
            || rendered.contains("BadSignature")
            || rendered.contains("invalid certificate")))
        || rendered.contains("TLS configuration failed")
        || rendered.contains("invalid PKCS#8 private key")
        || rendered.contains("peer did not present a certificate")
}

/// [`negotiate_and_mount`] for a caller with nothing to report back to.
#[cfg(test)]
pub(super) async fn connect_with_key_negotiation(
    backend: &Arc<dyn VpnBackend>,
    profile: &ClientProfile,
    sink: &EventSink,
    identities: Option<&dyn crate::key_negotiation::IdentityProvider>,
    installed: &Mutex<Option<InstalledNegotiation>>,
    link_lost: &Arc<AtomicBool>,
) -> anyhow::Result<()> {
    negotiate_and_mount(
        backend,
        profile,
        sink,
        identities,
        installed,
        link_lost,
        &NegotiationProgress::default(),
    )
    .await
}

/// What a negotiation run did to the data plane, as far as its caller needs.
///
/// Raised **before** each step it names, so a caller that cancels the future
/// mid-way still reads it: from the confirmation on the gateway may have
/// committed (§11.5), and putting a previous PSK back could only break a
/// tunnel that works; before the candidate reached the data plane there is
/// nothing to put back. The narrow-link renewal reads it to decide whether to
/// restore the PSK it replaced and whether to keep the candidate's receipt.
#[derive(Default)]
pub(super) struct NegotiationProgress {
    /// A renewal of a tunnel already up: the final log then speaks of the
    /// tunnel in place rather than of a fresh connection.
    renewal: bool,
    /// The user asked for this connection: once it has failed, its caller
    /// removes the adapter (ADR-001 §3 bis, rule 2).
    asked: bool,
    /// Nothing captures the profile's traffic yet: hold it before negotiating
    /// (rule 1).
    hold: bool,
    candidate_installed: AtomicBool,
    /// Some `up` of this run may have reached the driver.
    driver_touched: AtomicBool,
    confirmation_sent: AtomicBool,
    confirmed: std::sync::Mutex<Option<ConfirmedAttempt>>,
    /// The PSK this run's candidate is put over, if a receipt holds one.
    replaced: std::sync::Mutex<Option<SharedPskFate>>,
    /// The PSK no receipt ages: replaced by a pose, emptied by a commit.
    orphaned: Option<OrphanSlot>,
}

/// The attempt whose confirmation left: what a receipt for it would carry.
pub(super) struct ConfirmedAttempt {
    pub(super) transaction_id: [u8; 16],
    pub(super) data_plane: ClientProfile,
    pub(super) pose: Pose,
    /// Fingerprint of the client PQ leaf the attempt presented.
    pub(super) presented_client_pq: String,
}

impl NegotiationProgress {
    pub(super) fn renewal() -> Self {
        Self {
            renewal: true,
            ..Self::default()
        }
    }

    pub(super) fn over(orphaned: OrphanSlot) -> Self {
        Self {
            orphaned: Some(orphaned),
            ..Self::default()
        }
    }

    pub(super) fn asked_by_the_user(mut self, asked: bool) -> Self {
        self.asked = asked;
        self
    }

    pub(super) fn holding_traffic_first(mut self, hold: bool) -> Self {
        self.hold = hold;
        self
    }

    pub(super) fn replaces_the_psk_of(&self, receipt: Option<&InstalledNegotiation>) {
        *self
            .replaced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            receipt.map(|receipt| Arc::clone(&receipt.fate));
    }

    pub(super) fn replaced_fate(&self) -> Option<SharedPskFate> {
        self.replaced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn candidate_going_up(&self) {
        self.candidate_installed.store(true, Ordering::SeqCst);
    }

    pub(super) fn confirmation_leaving(&self, attempt: ConfirmedAttempt) {
        *self
            .confirmed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(attempt);
        self.confirmation_sent.store(true, Ordering::SeqCst);
    }

    pub(super) fn candidate_installed(&self) -> bool {
        self.candidate_installed.load(Ordering::SeqCst)
    }

    pub(super) fn confirmation_sent(&self) -> bool {
        self.confirmation_sent.load(Ordering::SeqCst)
    }

    /// Whether the previous PSK must be put back: a candidate reached the data
    /// plane and its confirmation never left.
    pub(super) fn needs_restore(&self) -> bool {
        self.candidate_installed() && !self.confirmation_sent()
    }

    pub(super) fn take_confirmed(&self) -> Option<ConfirmedAttempt> {
        self.confirmed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// Negotiates, mounts, and recovers from a desynchronised slot.
///
/// # The failure this guards against
///
/// The transaction is only committed once Helios receives the signed
/// confirmation. If that message — or the commit answering it — is lost, the
/// two ends disagree in the worst possible way: Helios restores the previous
/// slot while Orion keeps the PSK it just installed. Every WireGuard handshake
/// then fails, and nothing in either log says why, because **both sides did
/// exactly what they were supposed to do**.
///
/// Retrying resolves it, because a fresh negotiation installs a new PSK on
/// both ends at once. Without this loop the tunnel stayed dead until the user
/// happened to disconnect and reconnect by hand.
///
/// Preparation failures with a deterministic local or certificate cause are
/// not retried: nothing has been installed yet, so there is nothing to
/// resynchronise, and repeating a missing identity three times would only
/// delay an error the user needs now. Network and response failures still use
/// the bounded retry loop below.
///
/// # The traffic meanwhile
///
/// The gateway's names are resolved first, once: they no longer resolve when a
/// full tunnel captures everything. The adapter is then mounted, before the
/// first message to the gateway, unless it already captures this profile.
/// Nothing is removed here when every attempt fails: the caller decides, since
/// only a connection the user asked for gives the access back.
///
/// What it did to the data plane is reported through `progress`.
pub(super) async fn negotiate_and_mount(
    backend: &Arc<dyn VpnBackend>,
    profile: &ClientProfile,
    sink: &EventSink,
    identities: Option<&dyn crate::key_negotiation::IdentityProvider>,
    installed: &Mutex<Option<InstalledNegotiation>>,
    link_lost: &Arc<AtomicBool>,
    progress: &NegotiationProgress,
) -> anyhow::Result<()> {
    let identities = identities
        .context("the Orion shell did not provide a protected key-negotiation identity store")?;

    let endpoint = profile
        .key_negotiation
        .as_ref()
        .map(|settings| settings.endpoint.clone())
        .unwrap_or_default();

    progress.replaces_the_psk_of(installed.lock().await.as_ref());

    let mut last_error = None;
    let mut gateway = None;
    for attempt in 1..=KEY_NEGOTIATION_ATTEMPTS {
        sink(ClientEvent::log(
            "info",
            format!("négociation {attempt}/{KEY_NEGOTIATION_ATTEMPTS} : ouverture vers {endpoint}"),
        ));
        // A failed preparation installed nothing — but it is retried all the
        // same. It used to abort the loop outright, so a transient failure on
        // the second attempt discarded the third: the log showed one warning
        // then a final error, and the retry the user was promised never
        // happened.
        let (negotiated, wireguard_endpoint) =
            match prepare_attempt(backend, profile, identities, sink, progress, &mut gateway).await
            {
                Ok(prepared) => prepared,
                Err(error) => {
                    // Also to `tracing`, and not only to the UI: the event sink
                    // feeds a window the user has usually already closed, while
                    // the file is what gets pasted into a bug report. Without
                    // this line `orion.log` showed three dial attempts two
                    // seconds apart and not one word about why any of them
                    // failed — the retry looked like the whole story.
                    tracing::warn!(
                        attempt,
                        attempts = KEY_NEGOTIATION_ATTEMPTS,
                        %endpoint,
                        error = format!("{error:#}"),
                        "key negotiation: attempt failed, nothing installed on the data plane"
                    );
                    sink(ClientEvent::log(
                        "warn",
                        format!(
                            "négociation {attempt}/{KEY_NEGOTIATION_ATTEMPTS} : échec — \
                         {error:#}. Aucun PSK installé sur le plan de données."
                        ),
                    ));
                    let terminal = is_terminal_negotiation_error(&error);
                    if terminal {
                        sink(ClientEvent::log(
                            "error",
                            "échec cryptographique définitif : aucune nouvelle tentative de \
                         négociation ne peut réparer l’identité présentée."
                                .to_string(),
                        ));
                        return Err(error);
                    }
                    last_error = Some(error);
                    if attempt < KEY_NEGOTIATION_ATTEMPTS {
                        tokio::time::sleep(KEY_NEGOTIATION_RETRY_DELAY).await;
                    }
                    continue;
                }
            };
        let mode = negotiated.mode;
        // Which address answered, in which family, and what was passed over
        // on the way: a broken IPv6 path that IPv4 replaced is said here, as
        // a warning, never absorbed in silence.
        let (level, route) = negotiated.selection().describe();
        sink(ClientEvent::log(
            level,
            format!("négociation {attempt}/{KEY_NEGOTIATION_ATTEMPTS} : {route}"),
        ));
        sink(ClientEvent::log(
            "info",
            format!(
                "négociation {attempt}/{KEY_NEGOTIATION_ATTEMPTS} : {}",
                wireguard_endpoint.describe(&profile.endpoint)
            ),
        ));
        sink(ClientEvent::log(
            "info",
            format!(
                "négociation {attempt}/{KEY_NEGOTIATION_ATTEMPTS} : PSK négocié ({mode:?}) — \
                 installation puis attente d'un handshake WireGuard réussi avec ce PSK \
                 ({} s au plus)",
                negotiated.confirmation_timeout.as_secs()
            ),
        ));
        let confirmation_timeout = negotiated.confirmation_timeout;
        let prepared_at = tokio::time::Instant::now();
        let negotiated_profile = ClientProfile {
            // The literal chosen above, never the name: the data plane must
            // not resolve it a second time. Only this ephemeral copy carries
            // it; the receipt below keeps the profile as stored, so a
            // renegotiation resolves the name afresh.
            endpoint: wireguard_endpoint.address.to_string(),
            preshared_key: negotiated.psk.as_ref().map(aether::SecretString::duplicate),
            // Says where that PSK comes from. Without it, the copy
            // contradicted its own settings — a PSK plus a non-static mode —
            // and the `validate()` inside every `up()` refused the tunnel the
            // negotiation had just succeeded in preparing.
            preshared_key_is_negotiated: negotiated.psk.is_some(),
            ..profile.duplicate()
        };

        match commit_negotiated_slot(
            backend,
            &negotiated_profile,
            sink,
            negotiated,
            prepared_at,
            confirmation_timeout,
            progress,
        )
        .await
        {
            Ok((transaction_id, pose, presented_client_pq)) => {
                // The receipt the gateway will require to accept a release.
                // It replaces any previous one: the slot has a single owner,
                // and a renegotiation is precisely a change of owner.
                //
                // Only `ml_kem` produces one. A `static_psk` negotiation
                // proves possession of a value both peers were configured
                // with; it leaves the gateway's slot in `configured_static`,
                // owned by nobody. Sending a release for it would ask the
                // gateway to delete an operator's configuration — which it
                // refuses — so recording a receipt here would only schedule a
                // round trip that announces the disconnection and changes
                // nothing (spec §12.2).
                let bytes = backend.transfer_bytes().await;
                {
                    // Both under the receipt lock: the receipt, or the
                    // operator's configuration, now answers for the PSK.
                    let mut held = installed.lock().await;
                    if let Some(orphaned) = &progress.orphaned {
                        orphaned.lock().await.take();
                    }
                    *held = (mode == aether::key_negotiation::ProtectionMode::MlKem).then(|| {
                        InstalledNegotiation::posed(
                            transaction_id,
                            profile.duplicate(),
                            negotiated_profile.duplicate(),
                            bytes,
                            pose,
                            Some(presented_client_pq),
                        )
                    });
                }
                link_lost.store(false, Ordering::SeqCst);
                let protection = match mode {
                    aether::key_negotiation::ProtectionMode::StaticPsk => PskKind::Static,
                    aether::key_negotiation::ProtectionMode::MlKem => PskKind::MlKem,
                };
                sink(ClientEvent::protection(protection));
                sink(ClientEvent::log(
                    "info",
                    format!(
                        "négociation confirmée ({mode:?}) — un handshake WireGuard a réussi \
                         avec le PSK négocié, tunnel établi"
                    ),
                ));
                // The commit's precondition was a handshake that succeeded
                // with this PSK, a second ago: the tunnel is up, and saying
                // so now spares the
                // user the ten seconds the state poller would have taken to
                // reach the same conclusion.
                sink(ClientEvent::state(TunnelState::Up));
                return Ok(());
            }
            Err(error) => {
                // `{error:#}` and not `{error}`: anyhow only prints the outermost
                // context by default, so the message read «confirming the
                // key-negotiation transaction» and dropped the cause — the one
                // thing worth reading.
                sink(ClientEvent::log(
                    "warn",
                    format!(
                        "négociation {attempt}/{KEY_NEGOTIATION_ATTEMPTS} : non confirmée — \
                         {error:#}. {}",
                        gateway_slot_after(&error)
                    ),
                ));
                last_error = Some(error);
                if attempt < KEY_NEGOTIATION_ATTEMPTS {
                    tokio::time::sleep(KEY_NEGOTIATION_RETRY_DELAY).await;
                }
            }
        }
    }

    let error = last_error
        .unwrap_or_else(|| anyhow::anyhow!("key negotiation failed without a reported cause"));
    // What the user is left with, said plainly. A connection they asked for
    // leaves nothing: its caller removes the adapter. After the repair of a
    // lost tunnel, the client holds a PSK the gateway does not, and WireGuard
    // drops everything (rule 3). A renewal of a tunnel already up leaves
    // something different, which depends on how far it got.
    let previous_expired = match progress.replaced_fate() {
        Some(fate) => fate.lock().await.expired,
        None => false,
    };
    let left = if progress.asked {
        "La connexion est abandonnée."
    } else if !progress.renewal && !progress.driver_touched.load(Ordering::SeqCst) {
        "Aucun PSK de cette connexion n'a été posé côté client."
    } else if !progress.renewal {
        "Le PSK du dernier essai reste posé côté client. Tant que les deux bouts ne tiennent \
         pas le même PSK, aucun handshake n'aboutira. Se déconnecter puis se reconnecter en \
         repart proprement."
    } else if progress.confirmation_sent() {
        "Le PSK du dernier essai reste posé côté client : la gateway a pu le valider. Si le \
         handshake vieillit, une renégociation reprendra."
    } else if previous_expired {
        "L'ancienne clé est arrivée à échéance : elle n'est pas remise en place."
    } else if progress.candidate_installed() {
        "L'ancienne clé est remise en place ; un nouvel essai suivra selon le calendrier de \
         renouvellement."
    } else {
        "Aucun PSK n'a été installé : le tunnel garde sa clé actuelle et un nouvel essai \
         suivra selon le calendrier de renouvellement."
    };
    sink(ClientEvent::log(
        "error",
        format!(
            "négociation abandonnée après {KEY_NEGOTIATION_ATTEMPTS} tentatives : {error:#}. \
             {} {left}",
            gateway_slot_after(&error)
        ),
    ));
    Err(error)
}

/// The literal address the tunnel's peer is given, and how it was chosen.
///
/// `defguard_wireguard_rs` resolves a name on its own, synchronously, and
/// keeps the first answer: a second `getaddrinfo`, free to return the other
/// family than the one the negotiation just reached. Handing it a literal is
/// what makes the negotiation and the tunnel agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WireGuardEndpoint {
    pub(super) address: SocketAddr,
    pub(super) origin: EndpointOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EndpointOrigin {
    /// The WireGuard endpoint names the negotiation's host: the address that
    /// negotiated, on the WireGuard port.
    Negotiated,
    /// No negotiation on that host — a classic profile, or a negotiation
    /// endpoint naming another host: the first candidate of the WireGuard
    /// host's own single resolution. WireGuard offers one peer endpoint, so
    /// there is nothing to race there.
    FirstCandidate,
}

impl WireGuardEndpoint {
    /// The log line naming the address and family, for the user.
    pub(super) fn describe(&self, endpoint: &str) -> String {
        let origin = match self.origin {
            EndpointOrigin::Negotiated => "l'adresse qui a négocié",
            EndpointOrigin::FirstCandidate => "premier candidat de sa résolution",
        };
        format!(
            "endpoint WireGuard {endpoint} : {} {} ({origin})",
            crate::endpoint_resolution::family(&self.address),
            self.address
        )
    }
}

/// The copy of `profile` the data plane receives: identical, but for an
/// endpoint that is now the literal `address`.
///
/// A copy, never an edit: the stored profile keeps the name the operator
/// wrote, so the next connection resolves it again — the gateway may have
/// moved, or the network may have gained or lost a family.
pub(super) fn with_wireguard_endpoint(
    profile: &ClientProfile,
    address: SocketAddr,
) -> ClientProfile {
    ClientProfile {
        endpoint: address.to_string(),
        ..profile.duplicate()
    }
}

/// Resolves the WireGuard endpoint once and keeps its first RFC 8305
/// candidate.
///
/// The error keeps the wording the backend used when it resolved the name
/// itself, so a profile pointing nowhere reads as it always did.
async fn resolve_wireguard_endpoint(endpoint: &str) -> anyhow::Result<SocketAddr> {
    let candidates = crate::endpoint_resolution::resolve_candidates(endpoint)
        .await
        .map_err(|e| anyhow::anyhow!("endpoint `{endpoint}` invalide : {e:#}"))?;
    candidates.first().copied().ok_or_else(|| {
        anyhow::anyhow!("endpoint `{endpoint}` invalide : aucune adresse utilisable")
    })
}

/// A classic connection's data-plane copy: validated, then resolved once.
///
/// The validation is the one `up()` starts with, made **before** the
/// resolver is asked, so an incomplete profile is still refused before any
/// network activity. `up()` runs it again on the copy, unchanged.
pub(super) async fn classic_data_plane_profile(
    profile: &ClientProfile,
    sink: &EventSink,
) -> anyhow::Result<ClientProfile> {
    profile.validate_for_data_plane()?;
    let target = WireGuardEndpoint {
        address: resolve_wireguard_endpoint(&profile.endpoint).await?,
        origin: EndpointOrigin::FirstCandidate,
    };
    sink(ClientEvent::log("info", target.describe(&profile.endpoint)));
    Ok(with_wireguard_endpoint(profile, target.address))
}

/// Where the gateway answers, resolved once for a whole connection.
struct Gateway {
    negotiation: Vec<SocketAddr>,
    wireguard: WireGuardTarget,
}

/// Where the tunnel goes once a negotiation has succeeded.
enum WireGuardTarget {
    /// To the address that negotiated, on this port.
    FollowsNegotiation(u16),
    /// To another host than the negotiation's: two names are never merged.
    Resolved(SocketAddr),
}

impl Gateway {
    async fn resolve(profile: &ClientProfile) -> anyhow::Result<Self> {
        let settings = profile
            .key_negotiation
            .as_ref()
            .context("profile has no key-negotiation settings")?;
        let wireguard =
            if crate::endpoint_resolution::same_host(&profile.endpoint, &settings.endpoint) {
                let port =
                    crate::endpoint_resolution::port_of(&profile.endpoint).ok_or_else(|| {
                        anyhow::anyhow!(
                            "endpoint `{}` invalide : port UDP absent ou nul",
                            profile.endpoint
                        )
                    })?;
                WireGuardTarget::FollowsNegotiation(port)
            } else {
                WireGuardTarget::Resolved(resolve_wireguard_endpoint(&profile.endpoint).await?)
            };
        let negotiation = crate::endpoint_resolution::resolve_candidates(&settings.endpoint)
            .await
            .with_context(|| format!("resolving key-negotiation endpoint {}", settings.endpoint))?;
        Ok(Self {
            negotiation,
            wireguard,
        })
    }

    /// The tunnel's endpoint once `negotiated` has answered.
    fn wireguard_after(&self, negotiated: SocketAddr) -> WireGuardEndpoint {
        match self.wireguard {
            WireGuardTarget::FollowsNegotiation(port) => {
                // `set_port` rather than a new address: an IPv6 candidate
                // keeps its scope identifier.
                let mut address = negotiated;
                address.set_port(port);
                WireGuardEndpoint {
                    address,
                    origin: EndpointOrigin::Negotiated,
                }
            }
            WireGuardTarget::Resolved(address) => WireGuardEndpoint {
                address,
                origin: EndpointOrigin::FirstCandidate,
            },
        }
    }

    /// The address the adapter is mounted with before anything has answered.
    fn expected_wireguard(&self) -> anyhow::Result<SocketAddr> {
        let first = self
            .negotiation
            .first()
            .context("the key-negotiation endpoint resolved to no address")?;
        Ok(self.wireguard_after(*first).address)
    }
}

/// One negotiation attempt's preparation: the gateway resolved and the traffic
/// held, unless an earlier attempt did both, then the negotiation, then the
/// WireGuard endpoint that follows from both.
///
/// The WireGuard host is resolved **before** negotiating when it differs
/// from the negotiation host. A name that does not resolve is then refused
/// with nothing prepared on the gateway; resolving it afterwards would drop
/// a prepared transaction, and the gateway arms ten seconds of rest after
/// every such rollback.
async fn prepare_attempt(
    backend: &Arc<dyn VpnBackend>,
    profile: &ClientProfile,
    identities: &dyn crate::key_negotiation::IdentityProvider,
    sink: &EventSink,
    progress: &NegotiationProgress,
    gateway: &mut Option<Gateway>,
) -> anyhow::Result<(crate::key_negotiation::NegotiatedKey, WireGuardEndpoint)> {
    let gateway = match gateway {
        Some(gateway) => gateway,
        None => {
            let resolved = Gateway::resolve(profile).await?;
            if progress.hold {
                hold_traffic(
                    backend,
                    &with_wireguard_endpoint(profile, resolved.expected_wireguard()?),
                    sink,
                    progress,
                )
                .await?;
            }
            gateway.insert(resolved)
        }
    };
    let candidates = addresses_off_tunnel(backend.as_ref(), profile, gateway, sink)?;
    let negotiated =
        crate::key_negotiation::prepare_for_profile_at(profile, identities, &candidates).await?;
    let wireguard = gateway.wireguard_after(negotiated.remote());
    Ok((negotiated, wireguard))
}

/// The addresses to negotiate with: those the mounted tunnel does not swallow
/// (D-197). Fails with the network at fault when none is left, rather than let
/// every attempt time out without a reason.
///
/// A swallowed address is not tried at all: through a tunnel still alive it
/// could answer first, and the tunnel would then follow it into itself. Asked
/// at each attempt: the local network may have changed since the adapter was
/// mounted, in either direction.
fn addresses_off_tunnel(
    backend: &dyn VpnBackend,
    profile: &ClientProfile,
    gateway: &Gateway,
    sink: &EventSink,
) -> anyhow::Result<Vec<SocketAddr>> {
    let refusal = |address: &SocketAddr| {
        let ip = address.ip();
        backend
            .swallowing_network(profile, ip)
            .map(|network| super::swallowed_gateway(&network, ip))
    };
    if let WireGuardTarget::Resolved(address) = &gateway.wireguard {
        if let Some(refused) = refusal(address) {
            return Err(refused);
        }
    }
    let mut reachable = Vec::new();
    let mut swallowed = None;
    for address in &gateway.negotiation {
        match refusal(address) {
            None => reachable.push(*address),
            Some(refused) => {
                sink(ClientEvent::log(
                    "warn",
                    format!("adresse {} écartée : {refused}", address.ip()),
                ));
                swallowed = Some(refused);
            }
        }
    }
    match swallowed {
        Some(refused) if reachable.is_empty() => Err(refused),
        _ => Ok(reachable),
    }
}

/// Mounts the adapter before the gateway is asked anything (ADR-001 §3 bis,
/// rule 1). A refusal fails the attempt: nothing is negotiated while the
/// profile's traffic leaves in clear.
async fn hold_traffic(
    backend: &Arc<dyn VpnBackend>,
    data_plane: &ClientProfile,
    sink: &EventSink,
    progress: &NegotiationProgress,
) -> anyhow::Result<()> {
    let held = under_unshared_key(data_plane)?;
    // No context added: the screen shows the outermost message only, and this
    // one names what the user can act on.
    replace_peer(progress, None, backend.hold_traffic(&held, sink)).await?;
    // The screen reads the adapter again on a state event only: without one, it
    // would say the machine exposed until the negotiation ends.
    sink(ClientEvent::state(TunnelState::Connecting));
    Ok(())
}

/// Installs the negotiated slot and commits it, or reports why it could not.
///
/// Split out so the caller can tell a failure that left the slot
/// desynchronised — everything below — from one that touched nothing.
async fn commit_negotiated_slot(
    backend: &Arc<dyn VpnBackend>,
    negotiated_profile: &ClientProfile,
    sink: &EventSink,
    negotiated: crate::key_negotiation::NegotiatedKey,
    prepared_at: tokio::time::Instant,
    confirmation_timeout: Duration,
    progress: &NegotiationProgress,
) -> anyhow::Result<([u8; 16], Pose, String)> {
    let pose = pose_and_await_proof(
        backend,
        negotiated_profile,
        sink,
        progress,
        confirmation_timeout,
    )
    .await?;
    sink(ClientEvent::log(
        "info",
        format!(
            "handshake WireGuard obtenu en {} s — envoi de la confirmation",
            prepared_at.elapsed().as_secs()
        ),
    ));
    let transaction_id = negotiated.transaction_id();
    let presented_client_pq = negotiated.presented_client_pq_fingerprint().to_owned();
    // Raised before the message leaves: a cancellation during the send must
    // still read as "the gateway may have committed".
    progress.confirmation_leaving(ConfirmedAttempt {
        transaction_id,
        data_plane: negotiated_profile.duplicate(),
        pose,
        presented_client_pq: presented_client_pq.clone(),
    });
    negotiated.confirm().await.context(ConfirmationSent)?;
    Ok((transaction_id, pose, presented_client_pq))
}

/// Runs `pose`, which replaces the driver's peer, and keeps what is known of
/// the PSK it replaces true whatever its outcome. `tracked` is the PSK it
/// poses, when no receipt ages it yet.
async fn replace_peer(
    progress: &NegotiationProgress,
    tracked: Option<OrphanedPsk>,
    pose: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    // Held until the pose answers, so that the entry put back after a failure
    // that posed nothing is the one that was there.
    let mut slot = match &progress.orphaned {
        Some(orphaned) => Some(orphaned.lock().await),
        None => None,
    };
    let previous = slot
        .as_mut()
        .map(|slot| std::mem::replace(&mut **slot, tracked));
    let replaced = progress.replaced_fate();
    let mut replaced = match &replaced {
        Some(fate) => Some(fate.lock().await),
        None => None,
    };
    // Raised before the call too: see `PskFate::pose_attempted`.
    let attempted_before = replaced.as_ref().map(|fate| fate.pose_attempted);
    if let Some(fate) = replaced.as_mut() {
        fate.pose_attempted = true;
    }
    let posed = pose.await;
    if posed.as_ref().is_err_and(NothingPosed::marks) {
        if let (Some(slot), Some(previous)) = (slot.as_mut(), previous) {
            **slot = previous;
        }
        // The driver carries what it carried: an earlier attempt made in
        // part still counts.
        if let (Some(fate), Some(attempted)) = (replaced.as_mut(), attempted_before) {
            fate.pose_attempted = attempted;
        }
    }
    if posed.is_ok() {
        if let Some(fate) = replaced.as_mut() {
            fate.replaced = true;
        }
    }
    posed
}

/// Poses the negotiated PSK on the data plane, then waits for a handshake
/// that proves it. Returns the instant of the pose.
pub(super) async fn pose_and_await_proof(
    backend: &Arc<dyn VpnBackend>,
    negotiated_profile: &ClientProfile,
    sink: &EventSink,
    progress: &NegotiationProgress,
    confirmation_timeout: Duration,
) -> anyhow::Result<Pose> {
    // Raised before the call: a failing `up` may have applied it in part.
    progress.candidate_going_up();
    // Tracked before the call, which may fail or be cancelled with the
    // candidate posed. A static PSK is the operator's: nothing ages it.
    let ages = negotiated_profile
        .key_negotiation
        .as_ref()
        .is_some_and(|settings| settings.mode == aether::key_negotiation::ProtectionMode::MlKem);
    let candidate = ages.then(|| OrphanedPsk::candidate(negotiated_profile.duplicate()));
    let posed = replace_peer(progress, candidate, backend.up(negotiated_profile, sink)).await;
    if !posed.as_ref().is_err_and(NothingPosed::marks) {
        progress.driver_touched.store(true, Ordering::SeqCst);
    }
    // No context added, for the same reason as in `hold_traffic`.
    posed?;
    // The reference was recorded by the pose itself: `up` (re)creates the peer
    // with the candidate, or reads it in place, before any routing or DNS
    // work. No read happens here, so no handshake of an earlier PSK can stand
    // in for it, and a pose that recorded nothing gives `Unknown`, which fails
    // the proof (spec §11.2, §13 étape 8).
    let reference = backend.take_pose_reference();
    let pose = Pose::now();
    if !wait_for_new_handshake(backend, reference, confirmation_timeout).await {
        anyhow::bail!(
            "no WireGuard handshake succeeded with the negotiated PSK within {} s: the gateway \
             either did not receive the client's handshakes, or answered with a PSK that does \
             not match — check UDP {} reaches the gateway",
            confirmation_timeout.as_secs(),
            negotiated_profile
                .endpoint
                .rsplit_once(':')
                .map(|(_, port)| port)
                .unwrap_or("51820")
        );
    }
    Ok(pose)
}

/// Marks a failure that happened once the confirmation was on its way.
///
/// Up to then the gateway still holds an unconfirmed candidate and rolls it
/// back. From then on it may have committed and signed (§11.5): a lost or
/// unverifiable answer leaves Orion unable to say which, and the log must not
/// claim the gateway restored its previous slot (AUD-08 D-38).
#[derive(Debug)]
pub(super) struct ConfirmationSent;

impl std::fmt::Display for ConfirmationSent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("confirming the key-negotiation transaction")
    }
}

/// What the gateway's slot became after a failed attempt, as far as Orion
/// can know it.
pub(super) fn gateway_slot_after(error: &anyhow::Error) -> &'static str {
    if error.downcast_ref::<ConfirmationSent>().is_some() {
        "La confirmation est partie sans réponse vérifiée : la gateway a pu valider le PSK \
         négocié comme l'annuler, Orion ne peut pas le savoir."
    } else {
        "La gateway annule le candidat non confirmé et garde son slot précédent."
    }
}

/// Waits for a handshake strictly later than `reference`.
///
/// Raw values are compared, never an age against elapsed time (§11.2, §13):
/// the age is read on the wall clock and the wait on a monotonic one, so a
/// clock step back made an earlier handshake look like the awaited one
/// (AUD-08 D-33). A read that fails proves nothing and the wait goes on.
///
/// An unknown reference proves nothing at all (D-56): the handshake that
/// would be awaited cannot be told from one that predates the pose.
pub(super) async fn wait_for_new_handshake(
    backend: &Arc<dyn VpnBackend>,
    reference: HandshakeReading,
    confirmation_timeout: Duration,
) -> bool {
    if reference == HandshakeReading::Unknown {
        return false;
    }
    let deadline = deadline::after(tokio::time::Instant::now(), confirmation_timeout);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(observed)) = backend.last_handshake().await {
            let proven = match reference {
                HandshakeReading::Never => true,
                HandshakeReading::At(previous) => observed > previous,
                HandshakeReading::Unknown => false,
            };
            if proven {
                return true;
            }
        }
        tokio::time::sleep(NEGOTIATION_POLL_INTERVAL).await;
    }
    false
}

#[cfg(test)]
mod tests;
