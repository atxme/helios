use super::*;
use crate::backend::dryrun::DryRunBackend;

#[test]
fn negotiation_retry_waits_out_the_gateway_rollback_rest() {
    assert!(
        KEY_NEGOTIATION_RETRY_DELAY > Duration::from_secs(10),
        "a retry inside the gateway's ten-second rest period is guaranteed to be rejected"
    );
}

#[test]
fn certificate_signature_failure_is_terminal() {
    let error = anyhow::anyhow!(
            "performing key negotiation: QUIC connection failed: invalid peer certificate: BadSignature"
        );
    assert!(is_terminal_negotiation_error(&error));
}

#[test]
fn a_committed_recovery_waiting_for_activation_is_not_retried() {
    let error = anyhow::Error::new(
        crate::certificate_renewal::RenewalError::ActivationPending {
            generation: 5,
            activation_at: "12 septembre 2026 à 14:00:00 CEST".into(),
        },
    )
    .context("promoting a due key-negotiation identity before connecting");
    assert!(is_terminal_negotiation_error(&error));
}

#[test]
fn network_timeout_remains_retryable() {
    let error = anyhow::anyhow!(
        "no answer from the key-negotiation service after 10 s — check its UDP port"
    );
    assert!(!is_terminal_negotiation_error(&error));
}

/// §9 criterion 11, client side: the gateway now announces the address it
/// persisted, which is the one a profile emitted from its record carries —
/// so a connection made with that profile reports no divergence.
#[test]
fn a_profile_carrying_the_persisted_address_raises_no_warning() {
    assert_eq!(
        stale_profile_address(Some("100.64.1.2/32"), "100.64.1.2/32"),
        None
    );
    assert_eq!(stale_profile_address(None, "100.64.1.2/32"), None);
}

/// A divergence names both addresses, calls the profile stale and asks for a
/// re-emitted one, without telling the user to type the announced address in.
#[test]
fn a_profile_with_another_address_is_reported_stale() {
    let warning = stale_profile_address(Some("100.98.165.218/32"), "100.124.38.30/32")
        .expect("a divergence is reported");
    assert!(warning.contains("100.98.165.218/32"), "{warning}");
    assert!(warning.contains("100.124.38.30/32"), "{warning}");
    assert!(warning.contains("périmé"), "{warning}");
    assert!(warning.contains("réémis"), "{warning}");
    assert!(!warning.contains("corriger le profil"), "{warning}");
}

/// Agreement in either shape raises nothing: both without IPv6 — every
/// profile of a gateway without it (§8) — or the same VIP in two spellings.
#[test]
fn a_profile_agreeing_on_the_ipv6_address_raises_no_warning() {
    assert_eq!(stale_profile_address_v6(None, None), None);
    assert_eq!(
        stale_profile_address_v6(Some("fd3c:91a2:7e04::2/128"), Some("fd3c:91a2:7e04::2/128")),
        None
    );
    assert_eq!(
        stale_profile_address_v6(
            Some("FD3C:91A2:7E04:0::2/128"),
            Some("fd3c:91a2:7e04::2/128")
        ),
        None
    );
}

/// Each IPv6 divergence names the stale profile in the IPv4 message's words
/// and asks for a re-emitted one; none tells the user to edit it.
#[test]
fn a_profile_with_another_ipv6_address_is_reported_stale() {
    for (declared, announced, names) in [
        (
            Some("fd3c:91a2:7e04::2/128"),
            Some("fd3c:91a2:7e04::9/128"),
            vec!["fd3c:91a2:7e04::2/128", "fd3c:91a2:7e04::9/128", "rejette"],
        ),
        (
            Some("fd3c:91a2:7e04::2/128"),
            None,
            vec!["fd3c:91a2:7e04::2/128", "aucune adresse IPv6", "rejette"],
        ),
        (
            None,
            Some("fd3c:91a2:7e04::9/128"),
            vec!["fd3c:91a2:7e04::9/128", "IPv4 seule"],
        ),
    ] {
        let warning = stale_profile_address_v6(declared, announced)
            .unwrap_or_else(|| panic!("{declared:?} / {announced:?} must be reported"));
        assert!(warning.starts_with("Profil périmé"), "{warning}");
        assert!(warning.contains("réémis"), "{warning}");
        assert!(warning.contains("ne modifie pas le profil"), "{warning}");
        for name in names {
            assert!(warning.contains(name), "{name}: {warning}");
        }
    }
}

fn sink() -> EventSink {
    Arc::new(|_| {})
}

#[test]
fn the_dry_run_backend_reports_the_mtu_it_was_given() {
    let backend = DryRunBackend::default();
    assert_eq!(backend.tunnel_mtu(), None);
    backend.set_tunnel_mtu(Some(1200));
    assert_eq!(backend.tunnel_mtu(), Some(1200));
}

fn profile() -> ClientProfile {
    ClientProfile {
        name: "test".into(),
        endpoint: "203.0.113.10:51820".into(),
        private_key: "cHJpdmF0ZQ==".into(),
        peer_public_key: "cHVibGlj".into(),
        ..ClientProfile::default()
    }
}

struct RefusingDownBackend;

#[async_trait::async_trait]
impl VpnBackend for RefusingDownBackend {
    async fn up(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        Ok(())
    }

    async fn hold_traffic(
        &self,
        _profile: &ClientProfile,
        _sink: &EventSink,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn down(&self, _sink: &EventSink) -> anyhow::Result<()> {
        anyhow::bail!("adapter is still mounted")
    }

    async fn rekey_peer(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        Ok(())
    }

    async fn transfer_bytes(&self) -> Option<u64> {
        None
    }

    async fn last_handshake_age(&self) -> Option<Duration> {
        None
    }

    async fn last_handshake(&self) -> anyhow::Result<Option<std::time::SystemTime>> {
        Ok(None)
    }

    fn adapter_is_up(&self) -> bool {
        true
    }

    fn kind(&self) -> &'static str {
        "refusing-down"
    }
}

/// A connection announces itself before it does anything long.
///
/// The bug this guards against was silent on this side and fatal on the
/// other: a negotiated connection reaches its backend only after the ML-KEM
/// exchange, so the state stayed `Down` for seconds while the tunnel was
/// being built. The shell's inference loop stops on that state — it ended
/// on its first tick, and nothing downgraded the tunnel for the rest of the
/// session. A lost session link then left the screen on «Connecté».
#[tokio::test]
async fn connecting_is_announced_before_the_backend_is_reached() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());
    let seen: Arc<std::sync::Mutex<Vec<TunnelState>>> = Arc::default();
    let recorder = Arc::clone(&seen);

    ctrl.connect(
        profile(),
        Arc::new(move |ev: ClientEvent| {
            if let ClientEvent::StateChanged { state } = ev {
                recorder.lock().unwrap().push(state);
            }
        }),
    )
    .await;

    assert_eq!(
        seen.lock().unwrap().first().copied(),
        Some(TunnelState::Connecting),
        "the transition must be visible as soon as `connect` returns, without \
             waiting for the task it started"
    );
    assert_ne!(
        ctrl.state(),
        TunnelState::Down,
        "a connection under way may not read as no connection at all"
    );
}

/// The shell has to be able to name the profile that is up.
///
/// Uninstalling a profile whose tunnel is mounted must release the
/// gateway's slot first (spec §12.2), and the release travels inside that
/// tunnel signed by that profile. Both disappear at deletion, so the
/// question "is this the one that is up?" has to be answerable **before**
/// anything is removed — and it has to be answerable for a classic profile
/// too, which owns no negotiation receipt at all.
#[tokio::test]
async fn the_mounted_profile_is_named_from_the_start_and_forgotten_at_disconnection() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());

    assert_eq!(ctrl.mounted_profile().await, None, "nothing is mounted yet");

    ctrl.connect(profile(), sink()).await;
    assert_eq!(
            ctrl.mounted_profile().await.as_deref(),
            Some("test"),
            "a connection under way already owns the profile — a negotiation              takes seconds, and a profile removed during it must be recognised"
        );

    ctrl.disconnect(sink()).await.unwrap();
    assert_eq!(
        ctrl.mounted_profile().await,
        None,
        "the tunnel is down: no profile is mounted any more"
    );
}

/// A failed unmount must leave the profile associated with its adapter.
///
/// The shell uses this fact to refuse deleting the profile: destroying its
/// identity while the adapter still exists would violate the normative
/// "disconnect first, then remove" order.
#[tokio::test]
async fn a_failed_disconnection_keeps_the_mounted_profile_owned() {
    let ctrl = VpnController::new(Arc::new(RefusingDownBackend));
    *ctrl.mounted_profile.lock().await = Some("test".into());
    *ctrl.state.write().unwrap() = TunnelState::Up;

    assert!(ctrl.disconnect(sink()).await.is_err());
    assert_eq!(ctrl.mounted_profile().await.as_deref(), Some("test"));
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(ctrl.adapter_is_up());
}

/// A failed same-profile renegotiation must not erase the old receipt.
///
/// Network loss can stale a handshake while the gateway still owns the
/// previous slot. Until the replacement commits, that transaction remains
/// the only value a signed release can name.
#[tokio::test]
async fn starting_a_same_profile_renegotiation_keeps_the_previous_receipt() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend);
    let mut helios = profile();
    helios.profile_type = Some(crate::config::ProfileKind::HeliosKeyNegotiation);
    helios.key_negotiation = Some(crate::config::KeyNegotiationSettings {
        mode: aether::key_negotiation::ProtectionMode::MlKem,
        minimum_mode: aether::key_negotiation::ProtectionMode::MlKem,
        endpoint: "203.0.113.10:51821".into(),
        server_name: "gateway.example".into(),
        gateway_ca_der: "Q0E=".into(),
        gateway_pq_certificate: "Q0VSVA==".into(),
        identity: "test".into(),
        trust: None,
    });
    *ctrl.installed.lock().await = Some(InstalledNegotiation::new(
        [9; 16],
        helios.duplicate(),
        helios.duplicate(),
        None,
    ));

    // No identity provider: the spawned negotiation fails, but only after
    // `connect` has made its receipt-retention decision.
    ctrl.repair(helios, sink()).await;
    tokio::task::yield_now().await;

    assert_eq!(
        ctrl.installed
            .lock()
            .await
            .as_ref()
            .map(|receipt| receipt.transaction_id),
        Some([9; 16])
    );
}

#[tokio::test]
async fn a_returning_old_handshake_recovers_a_failed_renegotiation() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());
    *ctrl.installed.lock().await = Some(InstalledNegotiation::new(
        [9; 16],
        profile(),
        profile(),
        None,
    ));
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    backend.set_handshake_age(Some(Duration::from_secs(1)));

    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Up);
}

/// Refuses every identity, after recording the load in a shared event log.
///
/// Both the previous receipt's release and the new profile's negotiation load
/// their identity from here, so the log shows which one ran first.
struct RecordingIdentityProvider {
    events: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl crate::key_negotiation::IdentityProvider for RecordingIdentityProvider {
    async fn load(&self, identity: &str) -> anyhow::Result<crate::key_negotiation::ClientIdentity> {
        self.events.lock().unwrap().push(format!("load:{identity}"));
        anyhow::bail!("identity store unavailable in this test")
    }
}

/// Records every mount and unmount in the same event log as the identity
/// loads, so a test sees whether the old adapter was touched during a release.
struct OrderedBackend {
    events: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl VpnBackend for OrderedBackend {
    async fn up(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        self.events.lock().unwrap().push("up".into());
        Ok(())
    }

    async fn hold_traffic(
        &self,
        _profile: &ClientProfile,
        _sink: &EventSink,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn down(&self, _sink: &EventSink) -> anyhow::Result<()> {
        self.events.lock().unwrap().push("down".into());
        Ok(())
    }

    async fn rekey_peer(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        Ok(())
    }

    async fn transfer_bytes(&self) -> Option<u64> {
        None
    }

    async fn last_handshake_age(&self) -> Option<Duration> {
        None
    }

    async fn last_handshake(&self) -> anyhow::Result<Option<std::time::SystemTime>> {
        Ok(None)
    }

    fn adapter_is_up(&self) -> bool {
        true
    }

    fn kind(&self) -> &'static str {
        "ordered"
    }
}

/// A controller holding the receipt of a negotiated profile named `test`,
/// with the event log shared by its identity provider and its backend.
async fn controller_holding_a_negotiated_receipt(
) -> (VpnController, Arc<std::sync::Mutex<Vec<String>>>) {
    let events: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let identities = Arc::new(RecordingIdentityProvider {
        events: Arc::clone(&events),
    });
    let backend = Arc::new(OrderedBackend {
        events: Arc::clone(&events),
    });
    let ctrl = VpnController::new(backend).with_key_negotiation_identities(identities);

    let mut previous = negotiation_profile();
    previous.heliosd_url = Some("https://10.0.0.1:51821".into());
    previous.allowed_ips = "10.0.0.0/8".into();
    previous.key_negotiation.as_mut().expect("fixture").identity = "old".into();
    *ctrl.installed.lock().await = Some(InstalledNegotiation::new(
        [9; 16],
        previous.duplicate(),
        previous.duplicate(),
        None,
    ));
    (ctrl, events)
}

/// A sink whose log lines land in the shared event log.
fn event_log_sink(events: &Arc<std::sync::Mutex<Vec<String>>>) -> EventSink {
    let recorder = Arc::clone(events);
    Arc::new(move |ev: ClientEvent| {
        if let ClientEvent::Log { message, .. } = ev {
            recorder.lock().unwrap().push(format!("log:{message}"));
        }
    })
}

/// Waits for the connection task spawned by `connect`, deterministically.
async fn await_connection(ctrl: &VpnController) {
    let task = ctrl
        .task
        .lock()
        .await
        .take()
        .expect("connecting spawns the connection task");
    task.await.expect("the connection task completes");
}

/// Checks that the previous receipt was released before anything else, and
/// that the old adapter was neither unmounted nor remounted meanwhile.
/// Returns the position of the release outcome in the log.
fn assert_released_first(events: &[String]) -> usize {
    assert_eq!(
        events.first().map(String::as_str),
        Some("load:old"),
        "the previous receipt is released before anything else, got {events:?}"
    );
    let released = events
        .iter()
        .position(|event| event.contains("PSK release requested"))
        .expect("the release outcome is reported");
    assert!(
        !events[..released]
            .iter()
            .any(|event| event == "down" || event == "up"),
        "the old adapter must stay up during the release: {events:?}"
    );
    released
}

/// §12.2: switching profiles is a disconnection of the previous one first.
///
/// The previous receipt is released through its own tunnel before the new
/// profile negotiates, and the receipt is gone afterwards. Runs on a paused
/// clock: the new profile's failing negotiation retries with backoff.
#[tokio::test(start_paused = true)]
async fn connecting_another_profile_releases_the_previous_receipt_first() {
    let (ctrl, events) = controller_holding_a_negotiated_receipt().await;
    let mut next = negotiation_profile();
    next.name = "other".into();

    ctrl.connect(next, event_log_sink(&events)).await;
    await_connection(&ctrl).await;

    let events = events.lock().unwrap().clone();
    let released = assert_released_first(&events);
    let negotiated = events
        .iter()
        .position(|event| event == "load:test")
        .expect("the new profile negotiates after the release");
    assert!(
        released < negotiated,
        "the release must finish before the new profile negotiates: {events:?}"
    );
    assert!(ctrl.installed.lock().await.is_none());
}

/// A profile turned classic keeps its name, but its old receipt still
/// carries the negotiated copy, so the release goes out before the classic
/// tunnel mounts.
#[tokio::test(start_paused = true)]
async fn reconnecting_a_profile_turned_classic_releases_its_receipt_first() {
    let (ctrl, events) = controller_holding_a_negotiated_receipt().await;

    ctrl.connect(profile(), event_log_sink(&events)).await;
    await_connection(&ctrl).await;

    let events = events.lock().unwrap().clone();
    let released = assert_released_first(&events);
    let mounted = events
        .iter()
        .position(|event| event == "up")
        .expect("the classic tunnel mounts after the release");
    assert!(
        released < mounted,
        "the release must finish before the classic tunnel mounts: {events:?}"
    );
    assert!(ctrl.installed.lock().await.is_none());
}

/// Never answers the first identity load, so a release can be cancelled in the
/// middle of it; refuses every later one.
struct StallingOnceIdentityProvider {
    events: Arc<std::sync::Mutex<Vec<String>>>,
    stalled: AtomicBool,
}

#[async_trait::async_trait]
impl crate::key_negotiation::IdentityProvider for StallingOnceIdentityProvider {
    async fn load(&self, identity: &str) -> anyhow::Result<crate::key_negotiation::ClientIdentity> {
        self.events.lock().unwrap().push(format!("load:{identity}"));
        if !self.stalled.swap(true, Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        anyhow::bail!("identity store unavailable in this test")
    }
}

/// A controller that has started switching to another profile and whose
/// release of the previous receipt is still under way.
async fn controller_releasing_the_previous_receipt(
) -> (VpnController, Arc<std::sync::Mutex<Vec<String>>>) {
    let (ctrl, events) = controller_holding_a_negotiated_receipt().await;
    let ctrl = ctrl.with_key_negotiation_identities(Arc::new(StallingOnceIdentityProvider {
        events: Arc::clone(&events),
        stalled: AtomicBool::new(false),
    }));
    let mut next = negotiation_profile();
    next.name = "other".into();
    ctrl.connect(next, event_log_sink(&events)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while events.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the release of the previous receipt starts");
    (ctrl, events)
}

fn loads_of_the_previous_identity(events: &[String]) -> usize {
    events.iter().filter(|event| *event == "load:old").count()
}

/// §12.2: a disconnection that cancels a profile switch takes over the release
/// of the previous PSK, through the tunnel that is still up.
#[tokio::test]
async fn disconnecting_during_a_profile_switch_still_releases_the_previous_receipt() {
    let (ctrl, events) = controller_releasing_the_previous_receipt().await;

    ctrl.disconnect(event_log_sink(&events)).await.unwrap();

    let seen = events.lock().unwrap().clone();
    let down = seen
        .iter()
        .position(|event| event == "down")
        .expect("the adapter comes down");
    assert_eq!(
        loads_of_the_previous_identity(&seen[..down]),
        2,
        "the cancelled release is attempted again before the adapter goes: {seen:?}"
    );
    assert!(
        seen[..down]
            .iter()
            .any(|event| event.contains("PSK release requested")),
        "the release outcome is reported before the adapter goes: {seen:?}"
    );

    // An attempt that ran to its end is not repeated, even though it failed.
    ctrl.disconnect(event_log_sink(&events)).await.unwrap();
    assert_eq!(loads_of_the_previous_identity(&events.lock().unwrap()), 2);
}

/// §12.2: a second connection that cancels a profile switch releases the
/// previous PSK before it mounts anything.
#[tokio::test]
async fn connecting_again_during_a_profile_switch_still_releases_the_previous_receipt() {
    let (ctrl, events) = controller_releasing_the_previous_receipt().await;

    ctrl.connect(profile(), event_log_sink(&events)).await;
    await_connection(&ctrl).await;

    let seen = events.lock().unwrap().clone();
    let mounted = seen
        .iter()
        .position(|event| event == "up")
        .expect("the classic tunnel mounts");
    assert_eq!(
        loads_of_the_previous_identity(&seen[..mounted]),
        2,
        "the cancelled release is attempted again before the new tunnel: {seen:?}"
    );
}

/// A disconnection or a switch cancelled while it waits for the release queue
/// leaves the receipt where the next one finds it.
#[tokio::test(start_paused = true)]
async fn a_cancellation_while_queueing_a_receipt_does_not_lose_it() {
    for switching in [false, true] {
        let (ctrl, _events) = controller_holding_a_negotiated_receipt().await;
        let queue = ctrl.to_release.lock().await;
        let cancelled = tokio::time::timeout(Duration::from_millis(100), async {
            if switching {
                let mut next = negotiation_profile();
                next.name = "other".into();
                ctrl.connect(next, sink()).await;
            } else {
                ctrl.disconnect(sink()).await.unwrap();
            }
        })
        .await;
        assert!(cancelled.is_err(), "the queue is held: the call must wait");

        let installed = ctrl.installed.lock().await;
        assert!(
            installed.is_some() || !queue.is_empty(),
            "the receipt is lost (switching: {switching})"
        );
    }
}

/// Records every log line, so a test can assert on what the user reads.
fn logging_sink() -> (EventSink, Arc<std::sync::Mutex<Vec<String>>>) {
    let lines: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let recorder = Arc::clone(&lines);
    (
        Arc::new(move |ev: ClientEvent| {
            if let ClientEvent::Log { message, .. } = ev {
                recorder.lock().unwrap().push(message);
            }
        }),
        lines,
    )
}

/// Puts the controller in the exact state §12.5 is about: a tunnel that
/// reads as up, holding a negotiated receipt, with no handshake in sight.
async fn stalled_with_receipt(ctrl: &VpnController, backend: &Arc<DryRunBackend>) {
    *ctrl.installed.lock().await = Some(InstalledNegotiation::new(
        [7; 16],
        profile(),
        profile(),
        None,
    ));
    *ctrl.state.write().unwrap() = TunnelState::Up;
    backend.set_handshake_age(Some(Duration::from_secs(300)));
}

/// A gateway restart empties every negotiated slot, and says nothing.
///
/// The client keeps a PSK the gateway no longer has, keeps working on the
/// transport keys already derived, then fails at its next rekey up to two
/// minutes later. Falling back to `Connecting` and waiting described that
/// tunnel truthfully but repaired nothing: only a new negotiation installs
/// another PSK.
#[tokio::test]
async fn a_stale_handshake_on_a_negotiated_tunnel_renegotiates_by_itself() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());
    stalled_with_receipt(&ctrl, &backend).await;
    let (sink, lines) = logging_sink();

    ctrl.poll_handshake(sink).await;

    assert_eq!(
        ctrl.stale_renegotiations.load(Ordering::SeqCst),
        1,
        "the repair must be counted, or its bound cannot hold"
    );
    let lines = lines.lock().unwrap();
    assert!(
        lines.iter().any(|line| line.contains("renégociation 1/3")),
        "the log must name the cause as a stale handshake, not a failed \
             negotiation: {lines:?}"
    );
}

/// A `static_psk` slot is the operator's configuration, not a negotiation.
///
/// It is read back from `network.toml` at every restart, so it is still
/// there — a stale handshake means something else, and renegotiating would
/// repair nothing while costing a round of ML-DSA-87. No receipt, no
/// repair: that is the whole test.
#[tokio::test]
async fn a_tunnel_without_a_receipt_only_falls_back() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());
    *ctrl.state.write().unwrap() = TunnelState::Up;
    backend.set_handshake_age(Some(Duration::from_secs(300)));

    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Connecting);
    assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
}

/// A gateway that is durably gone must not be met with a permanent loop.
#[tokio::test]
async fn the_repair_gives_up_after_its_budget_instead_of_looping() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());
    stalled_with_receipt(&ctrl, &backend).await;
    ctrl.stale_renegotiations
        .store(STALE_RENEGOTIATIONS_ALLOWED, Ordering::SeqCst);
    let (sink, lines) = logging_sink();

    ctrl.poll_handshake(sink).await;

    assert_eq!(
        ctrl.state(),
        TunnelState::Failed,
        "past the budget the tunnel must say it is over, not keep trying"
    );
    let lines = lines.lock().unwrap();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("durablement injoignable")),
        "giving up must name why: {lines:?}"
    );
}

/// Only a handshake restores the budget — never having attempted a repair.
#[tokio::test]
async fn a_successful_handshake_restores_the_repair_budget() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());
    ctrl.stale_renegotiations.store(2, Ordering::SeqCst);
    *ctrl.state.write().unwrap() = TunnelState::Up;
    backend.set_handshake_age(Some(Duration::from_secs(5)));

    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
}

/// A disconnection the user asked for removes the adapter.
#[tokio::test]
async fn a_disconnection_unmounts() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());

    ctrl.connect(profile(), sink()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(ctrl.adapter_is_up());

    ctrl.disconnect(sink()).await.unwrap();
    assert!(!ctrl.adapter_is_up(), "disconnect must unmount the adapter");
    assert_eq!(ctrl.state(), TunnelState::Down);
}

#[tokio::test]
async fn polling_infers_up_then_falls_back_if_stale() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());

    ctrl.connect(profile(), sink()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Fresh handshake → Up.
    backend.set_handshake_age(Some(Duration::from_secs(10)));
    ctrl.poll_handshake(sink()).await;
    assert_eq!(ctrl.state(), TunnelState::Up);

    // Stale handshake → back to Connecting, without touching the adapter.
    backend.set_handshake_age(Some(Duration::from_secs(200)));
    ctrl.poll_handshake(sink()).await;
    assert_eq!(ctrl.state(), TunnelState::Connecting);
    assert!(ctrl.adapter_is_up(), "polling must never unmount");
}

/// The bug this guards against: the session link closed, the log said so,
/// and the screen kept showing a healthy connection.
///
/// Nothing in the handshake age can express it. The gateway has released
/// the negotiated PSK, but the WireGuard session already established keeps
/// its last handshake recent until the rekey that will fail — so freshness
/// answered `Up` for a tunnel whose end was already decided.
///
/// `Down` rather than `Connecting`, and the difference is not cosmetic:
/// nothing is being connected. Only a new negotiation installs a PSK the
/// gateway also holds, so the screen states a tunnel that is over and offers
/// to build another one.
#[tokio::test]
async fn a_lost_session_link_ends_the_up_state_despite_a_fresh_handshake() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());

    ctrl.connect(profile(), sink()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    backend.set_handshake_age(Some(Duration::from_secs(10)));
    ctrl.poll_handshake(sink()).await;
    assert_eq!(ctrl.state(), TunnelState::Up);

    // The gateway hung up. The handshake stays recent — that is the whole
    // difficulty.
    ctrl.link_lost.store(true, Ordering::SeqCst);
    ctrl.poll_handshake(sink()).await;
    assert_eq!(
        ctrl.state(),
        TunnelState::Down,
        "a closed link must leave the `Up` state: the session is over and the \
             screen may not keep claiming otherwise"
    );

    // And it must stay there. Freshness alone would hoist the tunnel back
    // up on the very next poll, three seconds later — the screen would
    // flicker between the two answers instead of settling on the true one.
    ctrl.poll_handshake(sink()).await;
    assert_eq!(ctrl.state(), TunnelState::Down);
    assert!(
        ctrl.adapter_is_up(),
        "the inference must never unmount: only an explicit disconnection may"
    );
}

/// The verdict belongs to one session. A reconnection must be able to
/// reach `Up` again, otherwise the first lost link would pin the client
/// to `Connecting` for as long as the process lives.
#[tokio::test]
async fn reconnecting_clears_the_lost_link_verdict() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());

    ctrl.connect(profile(), sink()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    ctrl.link_lost.store(true, Ordering::SeqCst);

    ctrl.connect(profile(), sink()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    backend.set_handshake_age(Some(Duration::from_secs(10)));
    ctrl.poll_handshake(sink()).await;
    assert_eq!(ctrl.state(), TunnelState::Up);
}

/// A profile already carrying a static PSK must not be renegotiated:
/// the upgrade returns immediately, without touching the network.
#[tokio::test]
async fn static_psk_already_present_short_circuits_the_upgrade() {
    let backend: Arc<dyn VpnBackend> = Arc::new(DryRunBackend::default());
    let mut p = profile();
    p.preshared_key = Some("manually-declared-psk".into());
    // `heliosd_url` set: only the PSK's presence should stop it.
    p.heliosd_url = Some("http://127.0.0.1:1".into());

    // Without the short circuit, the handshake wait would take 30 s.
    tokio::time::timeout(
        Duration::from_millis(200),
        upgrade_to_post_quantum(&backend, &p, &sink()),
    )
    .await
    .expect("an already-present PSK must return immediately without waiting");
}

/// Without an internal URL, the upgrade is impossible: it must say so and
/// give up, not wait for a handshake that would serve no purpose.
#[tokio::test]
async fn absence_of_internal_url_gives_up_while_reporting_it() {
    let backend: Arc<dyn VpnBackend> = Arc::new(DryRunBackend::default());
    let p = profile(); // `heliosd_url` defaults to None.

    let journal = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = Arc::clone(&journal);
    let sink: EventSink = Arc::new(move |ev| {
        if let ClientEvent::Log { message, .. } = ev {
            capture.lock().unwrap().push(message);
        }
    });

    tokio::time::timeout(
        Duration::from_millis(200),
        upgrade_to_post_quantum(&backend, &p, &sink),
    )
    .await
    .expect("without a URL, the upgrade must give up immediately");

    let journal = journal.lock().unwrap();
    assert!(
        journal.iter().any(|m| m.contains("tunnel reste classique")),
        "the user must be warned they don't have post-quantum protection, \
             otherwise they'd believe it's already in place: {journal:?}"
    );
}

/// Captures the PSK kind announced by an upgrade.
async fn announced_protection(profile: &ClientProfile) -> Vec<PskKind> {
    let backend: Arc<dyn VpnBackend> = Arc::new(DryRunBackend::default());
    let vu = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = Arc::clone(&vu);
    let sink: EventSink = Arc::new(move |ev| {
        if let ClientEvent::Protection { psk } = ev {
            capture.lock().unwrap().push(psk);
        }
    });

    tokio::time::timeout(
        Duration::from_millis(200),
        upgrade_to_post_quantum(&backend, profile, &sink),
    )
    .await
    .expect("both tested cases must return without waiting");

    let vu = vu.lock().unwrap();
    vu.clone()
}

/// A static PSK and a PQC PSK occupy the same WireGuard slot, but don't
/// protect the same way: one never rotates. The UI can't tell them apart
/// on its own — if the upgrade stayed silent, it would display
/// "post-quantum" for a manually copied secret.
#[tokio::test]
async fn a_static_psk_announces_itself_as_static_not_pqc() {
    let mut p = profile();
    p.preshared_key = Some("manually-declared-psk".into());
    p.heliosd_url = Some("http://127.0.0.1:1".into());

    assert_eq!(announced_protection(&p).await, vec![PskKind::Static]);
}

/// Without an internal URL, no PSK will be set: it must be said, or the
/// UI would stay stuck on its waiting display indefinitely.
#[tokio::test]
async fn a_tunnel_without_psk_announces_itself_as_lacking_one() {
    let p = profile(); // neither a static PSK nor `heliosd_url`.

    assert_eq!(announced_protection(&p).await, vec![PskKind::None]);
}

/// The anti-leak invariant also holds during the upgrade: whatever the
/// fate of provisioning, the adapter must never be unmounted.
#[tokio::test]
async fn the_upgrade_never_unmounts_the_adapter() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());
    let mut p = profile();
    // Unreachable URL: provisioning will fail for sure.
    p.heliosd_url = Some("http://127.0.0.1:1".into());

    ctrl.connect(p, sink()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    backend.set_handshake_age(Some(Duration::from_secs(1)));
    tokio::time::sleep(Duration::from_millis(1500)).await;

    assert!(
        ctrl.adapter_is_up(),
        "INVARIANT VIOLATED: a failed provisioning unmounted the adapter — \
             the default route falls back to the physical interface (ADR-001 §3 bis)"
    );
}

#[test]
fn incomplete_profile_rejected_before_the_network() {
    let mut p = profile();
    p.private_key = aether::SecretString::default();
    assert!(p.validate().is_err());

    let mut p = profile();
    p.endpoint = String::new();
    assert!(p.validate().is_err());

    assert!(profile().validate().is_ok());
}

/// Records the endpoint of every profile `up()` receives.
#[derive(Default)]
struct EndpointRecorder {
    endpoints: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl VpnBackend for EndpointRecorder {
    async fn up(&self, profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        self.endpoints
            .lock()
            .unwrap()
            .push(profile.endpoint.clone());
        Ok(())
    }

    async fn hold_traffic(
        &self,
        _profile: &ClientProfile,
        _sink: &EventSink,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn down(&self, _sink: &EventSink) -> anyhow::Result<()> {
        Ok(())
    }

    async fn rekey_peer(&self, _profile: &ClientProfile, _sink: &EventSink) -> anyhow::Result<()> {
        Ok(())
    }

    async fn transfer_bytes(&self) -> Option<u64> {
        None
    }

    async fn last_handshake_age(&self) -> Option<Duration> {
        None
    }

    async fn last_handshake(&self) -> anyhow::Result<Option<std::time::SystemTime>> {
        Ok(Some(std::time::SystemTime::now()))
    }

    fn adapter_is_up(&self) -> bool {
        false
    }

    fn kind(&self) -> &'static str {
        "endpoint-recorder"
    }
}

/// Lets the connection task run to its end: classic, no URL, no PSK.
async fn connect_classic(profile: ClientProfile) -> (Arc<EndpointRecorder>, Vec<String>) {
    let backend = Arc::new(EndpointRecorder::default());
    let ctrl = VpnController::new(backend.clone());
    let (sink, lines) = logging_sink();
    ctrl.connect(profile, sink).await;
    if let Some(task) = ctrl.task.lock().await.take() {
        task.await.unwrap();
    }
    let lines = lines.lock().unwrap().clone();
    (backend, lines)
}

/// A literal endpoint reaches the data plane as written, in both families.
#[tokio::test]
async fn a_literal_endpoint_is_mounted_as_written() {
    for literal in ["[2001:db8::1]:51820", "203.0.113.10:51820"] {
        let mut p = profile();
        p.endpoint = literal.into();
        let (backend, _) = connect_classic(p).await;
        assert_eq!(
            *backend.endpoints.lock().unwrap(),
            vec![literal.to_string()]
        );
    }
}

/// A name is resolved once by the controller, and the backend receives the
/// literal it chose — never the name, which would be resolved a second time.
/// `localhost` resolves from the hosts file: no network involved.
#[tokio::test]
async fn a_hostname_endpoint_is_mounted_as_the_literal_it_resolved_to() {
    let mut p = profile();
    p.endpoint = "localhost:51820".into();
    let stored = p.duplicate();
    let (backend, lines) = connect_classic(p).await;

    let mounted = backend.endpoints.lock().unwrap().clone();
    assert_eq!(mounted.len(), 1, "{mounted:?}");
    let literal: SocketAddr = mounted[0]
        .parse()
        .unwrap_or_else(|_| panic!("{} is not a literal", mounted[0]));
    assert!(literal.ip().is_loopback(), "{literal}");
    assert_eq!(literal.port(), 51820);
    assert_eq!(stored.endpoint, "localhost:51820");
    let named = format!(
        "endpoint WireGuard localhost:51820 : {} {literal} (premier candidat de sa résolution)",
        crate::endpoint_resolution::family(&literal)
    );
    assert!(lines.contains(&named), "{lines:?}");
}

/// A name that cannot be resolved fails the connection explicitly, naming
/// the endpoint, and the backend is never reached.
#[tokio::test]
async fn an_unresolvable_endpoint_fails_explicitly_before_the_backend() {
    let backend = Arc::new(EndpointRecorder::default());
    let ctrl = VpnController::new(backend.clone());
    let errors: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let recorder = Arc::clone(&errors);
    let mut p = profile();
    // No port: refused by the resolver itself, without a DNS query.
    p.endpoint = "not-an-endpoint".into();
    ctrl.connect(
        p,
        Arc::new(move |ev: ClientEvent| {
            if let ClientEvent::Error { message } = ev {
                recorder.lock().unwrap().push(message);
            }
        }),
    )
    .await;
    if let Some(task) = ctrl.task.lock().await.take() {
        task.await.unwrap();
    }

    assert_eq!(ctrl.state(), TunnelState::Failed);
    let errors = errors.lock().unwrap().clone();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with("échec de connexion: endpoint `not-an-endpoint` invalide"),
        "{errors:?}"
    );
    assert!(backend.endpoints.lock().unwrap().is_empty());
}

/// The data-plane copy differs from the stored profile by its endpoint and
/// nothing else, and the stored profile is left as written.
#[test]
fn the_data_plane_copy_only_replaces_the_endpoint() {
    let mut stored = profile();
    stored.endpoint = "gateway.example:51820".into();
    stored.heliosd_url = Some("http://100.64.0.1:8080".into());
    let copy = with_wireguard_endpoint(&stored, "[2001:db8::1]:51820".parse().unwrap());

    assert_eq!(copy.endpoint, "[2001:db8::1]:51820");
    assert_eq!(stored.endpoint, "gateway.example:51820");
    assert_eq!(
        format!(
            "{:?}",
            ClientProfile {
                endpoint: stored.endpoint.clone(),
                ..copy
            }
        ),
        format!("{stored:?}")
    );
}

#[test]
fn the_wireguard_endpoint_log_names_the_family_and_its_origin() {
    let negotiated = WireGuardEndpoint {
        address: "203.0.113.10:51820".parse().unwrap(),
        origin: EndpointOrigin::Negotiated,
    };
    assert_eq!(
        negotiated.describe("gateway.example:51820"),
        "endpoint WireGuard gateway.example:51820 : IPv4 203.0.113.10:51820 \
         (l'adresse qui a négocié)"
    );
    let resolved = WireGuardEndpoint {
        address: "[2001:db8::1]:51820".parse().unwrap(),
        origin: EndpointOrigin::FirstCandidate,
    };
    assert_eq!(
        resolved.describe("gateway.example:51820"),
        "endpoint WireGuard gateway.example:51820 : IPv6 [2001:db8::1]:51820 \
         (premier candidat de sa résolution)"
    );
}

// ---- In-tunnel PSK renewal ----------------------------------------------------

use crate::backend::renewal::RenewalTrigger;

const NEW_PSK: &str = "bmV3cHNrbmV3cHNrbmV3cHNrbmV3cHNrbmV3cHNrMTI=";
const OLD_PSK: &str = "b2xkcHNrb2xkcHNrb2xkcHNrb2xkcHNrb2xkcHNrMTI=";

fn secret(value: &str) -> Option<aether::SecretString> {
    Some(aether::SecretString::new(value))
}

struct FakePending {
    psk: aether::SecretString,
    presented: Option<String>,
    confirm: Result<(), String>,
    hang: bool,
}

#[async_trait::async_trait]
impl PendingRenewal for FakePending {
    fn psk(&self) -> Option<&aether::SecretString> {
        Some(&self.psk)
    }
    fn transaction_id(&self) -> [u8; 16] {
        [9; 16]
    }
    fn presented_client_pq_fingerprint(&self) -> Option<String> {
        self.presented.clone()
    }
    fn confirmation_timeout(&self) -> Duration {
        Duration::from_secs(1)
    }
    async fn confirm(self: Box<Self>) -> anyhow::Result<()> {
        if self.hang {
            std::future::pending::<()>().await;
        }
        self.confirm.map_err(|e| anyhow::anyhow!(e))
    }
}

fn pending(confirm: Result<(), String>) -> Box<dyn PendingRenewal> {
    Box::new(FakePending {
        psk: aether::SecretString::new(NEW_PSK),
        presented: None,
        confirm,
        hang: false,
    })
}

/// A data plane nobody else has claimed since the renewal started.
fn owner() -> DataPlaneOwner {
    DataPlaneOwner::claim(&Arc::new(std::sync::atomic::AtomicU64::new(0)))
}

async fn mounted() -> (
    Arc<DryRunBackend>,
    Arc<dyn VpnBackend>,
    InstalledNegotiation,
) {
    let mut instant = DryRunBackend::default();
    instant.negotiate_delay = Duration::ZERO;
    let dry = Arc::new(instant);
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let data_plane = ClientProfile {
        preshared_key: secret(OLD_PSK),
        ..profile()
    };
    backend.up(&data_plane, &sink()).await.unwrap();
    let receipt = InstalledNegotiation::new([7; 16], profile(), data_plane, Some(0));
    (dry, backend, receipt)
}

#[tokio::test]
async fn a_confirmed_renewal_installs_the_new_psk_and_a_new_receipt() {
    let (dry, backend, current) = mounted().await;
    let renewed = committed(
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner())
            .await
            .unwrap(),
    );
    assert_eq!(renewed.transaction_id, [9; 16]);
    assert_eq!(dry.rekeyed_psks(), vec![secret(NEW_PSK)]);
    assert_eq!(renewed.data_plane.preshared_key, secret(NEW_PSK));
    assert!(renewed.data_plane.preshared_key_is_negotiated);
}

#[tokio::test]
async fn a_renewal_restarts_the_volume_count_from_the_re_registered_peer() {
    let (dry, backend, current) = mounted().await;
    dry.set_transfer_bytes(Some(70 * 1024 * 1024 * 1024));
    let mut renewed = committed(
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner())
            .await
            .unwrap(),
    );
    // `rekey_peer` restarted the client counters at zero; 80 GiB from there.
    let now = Pose::now();
    assert_eq!(renewed.clock.due(now, Some(79 * 1024 * 1024 * 1024)), None);
    assert_eq!(
        renewed.clock.due(now, Some(80 * 1024 * 1024 * 1024)),
        Some(RenewalTrigger::Volume)
    );
}

/// Unwraps a renewal the gateway committed.
fn committed(renewed: Renewed) -> InstalledNegotiation {
    match renewed {
        Renewed::Committed(receipt) => receipt,
        Renewed::Unconfirmed { error, .. } => panic!("renewal not confirmed: {error:#}"),
    }
}

/// AUD-08 D-39: a confirmation that fails after the handshake proved the
/// renewed PSK used to put the old one back. The gateway may have committed
/// the new one (§11.5), and the tunnel then fell until the handshake aged.
#[tokio::test]
async fn a_failed_confirmation_after_the_proof_keeps_the_renewed_psk() {
    let (dry, backend, current) = mounted().await;
    let outcome = renew_slot(
        &backend,
        &current,
        pending(Err("lost".into())),
        &sink(),
        owner(),
    )
    .await
    .expect("the renewal reached the data plane");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        dry.rekeyed_psks(),
        vec![secret(NEW_PSK)],
        "no restore once a handshake proved the renewed PSK"
    );

    let mut slot = Some(current);
    let (log, lines) = logging_sink();
    settle_renewal(&mut slot, [7; 16], Ok(outcome), &log);
    let receipt = slot.expect("receipt");
    assert_eq!(receipt.transaction_id, [9; 16], "the slot's possible owner");
    assert_eq!(receipt.data_plane.preshared_key, secret(NEW_PSK));
    assert_eq!(receipt.failures, 1);
    assert!(
        receipt.next_attempt.is_some(),
        "a new transaction will settle it"
    );
    assert!(lines
        .lock()
        .unwrap()
        .iter()
        .any(|line| line.contains("confirmation sans réponse vérifiée")));
}

/// Before the proof, nothing has changed at the gateway's end: a renewal
/// without a handshake still puts the previous PSK back (§12.3).
#[tokio::test(start_paused = true)]
async fn a_renewal_without_a_handshake_puts_the_previous_psk_back() {
    let (dry, backend, current) = mounted().await;
    dry.hold_handshakes();
    assert!(
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner())
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        dry.rekeyed_psks(),
        vec![secret(NEW_PSK), secret(OLD_PSK)],
        "the rollback re-registers the peer with the PSK it had"
    );
}

/// A renewal cancelled while it waits for its handshake has proven nothing:
/// the previous PSK goes back, as on an error return.
#[tokio::test]
async fn a_renewal_cancelled_before_its_proof_puts_the_previous_psk_back() {
    let (dry, backend, current) = mounted().await;
    dry.hold_handshakes();
    let task = tokio::spawn(async move {
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner()).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(dry.rekeyed_psks().last(), Some(&secret(OLD_PSK)));
}

/// Cancelled during the confirmation, the renewal may already have been
/// committed by the gateway (§11.5, AUD-08 D-39): the proven PSK stays.
#[tokio::test]
async fn a_renewal_cancelled_while_confirming_keeps_the_proven_psk() {
    let (dry, backend, current) = mounted().await;
    let task = tokio::spawn(async move {
        let hanging = Box::new(FakePending {
            psk: aether::SecretString::new(NEW_PSK),
            presented: None,
            confirm: Ok(()),
            hang: true,
        });
        renew_slot(&backend, &current, hanging, &sink(), owner()).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(dry.rekeyed_psks(), vec![secret(NEW_PSK)]);
}

#[tokio::test]
async fn a_renewal_outcome_never_overwrites_a_newer_receipt() {
    let (_dry, _backend, current) = mounted().await;
    let newer = InstalledNegotiation::new([8; 16], profile(), current.data_plane.duplicate(), None);
    let mut slot = Some(newer);
    let renewed =
        InstalledNegotiation::new([9; 16], profile(), current.data_plane.duplicate(), None);
    settle_renewal(&mut slot, [7; 16], Ok(Renewed::Committed(renewed)), &sink());
    assert_eq!(
        slot.unwrap().transaction_id,
        [8; 16],
        "a reconnection owns the slot now"
    );
}

#[tokio::test]
async fn a_failed_renewal_schedules_the_next_attempt() {
    let (_dry, _backend, current) = mounted().await;
    let mut slot = Some(current);
    settle_renewal(&mut slot, [7; 16], Err(anyhow::anyhow!("refused")), &sink());
    let receipt = slot.unwrap();
    assert_eq!(receipt.failures, 1);
    assert!(receipt
        .next_attempt
        .is_some_and(|pause| pause.holds(Pose::now())));
}

#[tokio::test]
async fn nothing_is_renewed_before_the_threshold_or_without_a_tunnel() {
    let (dry, _backend, receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    *ctrl.installed.lock().await = Some(receipt);
    ctrl.poll_renewal(sink()).await; // state is Down
    *ctrl.state.write().unwrap() = TunnelState::Up;
    ctrl.poll_renewal(sink()).await; // fresh receipt
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(dry.rekeyed_psks().is_empty());
    assert!(!ctrl.renewing.load(Ordering::SeqCst));

    *ctrl.state.write().unwrap() = TunnelState::Down;
    assert!(
        ctrl.renew_now(sink()).await.is_err(),
        "no tunnel up: nothing to renew"
    );
}

/// AUD-08 D-36: at 100 % of a limit the gateway withdraws its slot. Orion
/// kept the PSK in its receipt and went on retrying a renewal there was
/// nothing left to renew, against §12.2 and §12.3.
#[tokio::test]
async fn at_one_hundred_percent_the_psk_is_erased_and_renewals_stop() {
    let (dry, _backend, receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Up;
    dry.set_transfer_bytes(Some(aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT));
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;
    ctrl.poll_renewal(sink()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    {
        let installed = ctrl.installed.lock().await;
        let receipt = installed
            .as_ref()
            .expect("the receipt still names the slot");
        assert!(receipt.expired);
        assert!(receipt.data_plane.preshared_key.is_none());
        assert!(receipt.next_attempt.is_none());
    }
    assert!(!ctrl.renewing.load(Ordering::SeqCst));
    // One re-registration, under a key that is not the expired PSK.
    let rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 1);
    assert!(rekeyed[0].is_some() && rekeyed[0] != secret(OLD_PSK));
    assert_eq!(
        lines
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains("arrivé à échéance"))
            .count(),
        1
    );
    let error = ctrl
        .renew_now(sink())
        .await
        .expect_err("an expired PSK has no slot left to renew");
    assert!(error.to_string().contains("échéance"), "{error}");
}

/// A second request while a renewal waits for its handshake used to return
/// `Ok` and do nothing: the screen said "requested" for a click that was
/// swallowed, which reads as renewal being stuck after the first one.
#[tokio::test]
async fn a_manual_renewal_requested_while_one_runs_is_refused_aloud() {
    let (dry, _backend, receipt) = mounted().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let store = crate::ProtectedIdentityStore::at(directory.path().join("identities"));
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(Arc::new(store));
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Up;
    ctrl.renewing.store(true, Ordering::SeqCst);

    let error = ctrl
        .renew_now(sink())
        .await
        .expect_err("a renewal is already running");
    assert!(error.to_string().contains("déjà en cours"), "{error}");
    assert!(dry.rekeyed_psks().is_empty());
}

/// The refusal above only answers a click; the screen has to know for the
/// whole run, so that it never offers a second renewal at all.
#[tokio::test]
async fn a_renewal_announces_when_it_starts_and_when_it_ends() {
    let (dry, _backend, receipt) = mounted().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let store = crate::ProtectedIdentityStore::at(directory.path().join("identities"));
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(Arc::new(store));
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Up;

    let announced = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorder: EventSink = {
        let announced = Arc::clone(&announced);
        Arc::new(move |event| {
            if let ClientEvent::Renewal { in_flight } = event {
                announced.lock().unwrap().push(in_flight);
            }
        })
    };
    ctrl.renew_now(recorder).await.expect("the renewal starts");
    for _ in 0..500 {
        if !ctrl.renewing.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(!ctrl.renewing.load(Ordering::SeqCst), "the renewal ends");
    assert_eq!(*announced.lock().unwrap(), vec![true, false]);
}

/// A reconnection or a disconnection takes the data plane over while a
/// renewal is in flight. The renewal's rollback must then leave the peer
/// alone: re-registering the previous PSK would overwrite the newer tunnel.
#[tokio::test]
async fn a_rollback_never_touches_a_tunnel_that_changed_hands() {
    let (dry, backend, current) = mounted().await;
    let epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let owner = DataPlaneOwner::claim(&epoch);
    let task = tokio::spawn(async move {
        let hanging = Box::new(FakePending {
            psk: aether::SecretString::new(NEW_PSK),
            presented: None,
            confirm: Ok(()),
            hang: true,
        });
        renew_slot(&backend, &current, hanging, &sink(), owner).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    epoch.fetch_add(1, Ordering::SeqCst);
    task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        dry.rekeyed_psks(),
        vec![secret(NEW_PSK)],
        "only the renewal's own re-registration; no restore over the newer tunnel"
    );
}

/// A renewal that lost the data plane before installing its PSK installs
/// nothing at all.
#[tokio::test]
async fn a_renewal_that_lost_the_data_plane_installs_nothing() {
    let (dry, backend, current) = mounted().await;
    let epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let owner = DataPlaneOwner::claim(&epoch);
    epoch.fetch_add(1, Ordering::SeqCst);
    assert!(
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner)
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(dry.rekeyed_psks().is_empty());
}

struct FailingIdentityProvider {
    calls: std::sync::atomic::AtomicUsize,
    message: &'static str,
}

#[async_trait::async_trait]
impl crate::key_negotiation::IdentityProvider for FailingIdentityProvider {
    async fn load(
        &self,
        _identity: &str,
    ) -> anyhow::Result<crate::key_negotiation::ClientIdentity> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!("{}", self.message)
    }
}

fn negotiation_profile() -> ClientProfile {
    let mut profile = profile();
    profile.profile_type = Some(crate::config::ProfileKind::HeliosKeyNegotiation);
    profile.endpoint = "localhost:51820".into();
    profile.private_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into();
    let gateway_pq_certificate = aether::key_negotiation::PqCertificate {
        version: aether::key_negotiation::PQ_CERTIFICATE_VERSION,
        serial: [3; 16],
        subject: "gateway.example".into(),
        issuer: "gateway.example".into(),
        role: aether::key_negotiation::PqCertificateRole::Gateway,
        wireguard_public_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        ml_dsa_87_public_key: String::new(),
        not_before_unix: 0,
        not_after_unix: u64::MAX,
        ml_dsa_87_signature: String::new(),
    };
    profile.key_negotiation = Some(crate::config::KeyNegotiationSettings {
        mode: aether::key_negotiation::ProtectionMode::MlKem,
        minimum_mode: aether::key_negotiation::ProtectionMode::MlKem,
        endpoint: "localhost:51821".into(),
        server_name: "gateway.example".into(),
        gateway_ca_der: "Q0E=".into(),
        gateway_pq_certificate: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&gateway_pq_certificate).expect("serialize gateway PQ fixture"),
        ),
        identity: "test".into(),
        trust: None,
    });
    profile
}

#[tokio::test]
async fn key_negotiation_fails_closed_without_a_protected_identity_provider() {
    let backend: Arc<dyn VpnBackend> = Arc::new(DryRunBackend::default());
    let (sink, logs) = logging_sink();
    let installed = Mutex::new(None);
    let link_lost = Arc::new(AtomicBool::new(true));

    let error = connect_with_key_negotiation(
        &backend,
        &negotiation_profile(),
        &sink,
        None,
        &installed,
        &link_lost,
    )
    .await
    .expect_err("the shell must supply its protected identity store");

    assert!(error
        .to_string()
        .contains("protected key-negotiation identity store"));
    assert!(!backend.adapter_is_up());
    assert!(installed.lock().await.is_none());
    assert!(link_lost.load(Ordering::SeqCst));
    assert!(logs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn terminal_certificate_failure_stops_negotiation_after_one_attempt() {
    let backend: Arc<dyn VpnBackend> = Arc::new(DryRunBackend::default());
    let identities = FailingIdentityProvider {
        calls: std::sync::atomic::AtomicUsize::new(0),
        message: "invalid peer certificate: BadSignature",
    };
    let (sink, logs) = logging_sink();
    let installed = Mutex::new(None);
    let link_lost = Arc::new(AtomicBool::new(true));

    let error = connect_with_key_negotiation(
        &backend,
        &negotiation_profile(),
        &sink,
        Some(&identities),
        &installed,
        &link_lost,
    )
    .await
    .expect_err("a pinned certificate failure is terminal");

    assert!(
        format!("{error:#}").contains("invalid peer certificate"),
        "{error:#}"
    );
    assert_eq!(identities.calls.load(Ordering::SeqCst), 1);
    assert!(!backend.adapter_is_up());
    assert!(installed.lock().await.is_none());
    assert!(link_lost.load(Ordering::SeqCst));
    let logs = logs.lock().unwrap();
    assert!(logs
        .iter()
        .any(|line| line.contains("échec cryptographique définitif")));
    assert!(!logs.iter().any(|line| line.contains("négociation 2/3")));
}

#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn transient_identity_failures_use_the_bounded_negotiation_retries() {
    let backend: Arc<dyn VpnBackend> = Arc::new(DryRunBackend::default());
    let identities = FailingIdentityProvider {
        calls: std::sync::atomic::AtomicUsize::new(0),
        message: "identity store temporarily unavailable",
    };
    let (sink, logs) = logging_sink();
    let installed = Mutex::new(None);
    let link_lost = Arc::new(AtomicBool::new(true));

    let error = connect_with_key_negotiation(
        &backend,
        &negotiation_profile(),
        &sink,
        Some(&identities),
        &installed,
        &link_lost,
    )
    .await
    .expect_err("the identity store keeps failing");

    assert!(
        format!("{error:#}").contains("identity store temporarily unavailable"),
        "{error:#}"
    );
    assert_eq!(identities.calls.load(Ordering::SeqCst), 3);
    assert!(!backend.adapter_is_up());
    assert!(installed.lock().await.is_none());
    assert!(link_lost.load(Ordering::SeqCst));
    let logs = logs.lock().unwrap();
    for attempt in 1..=3 {
        assert!(logs
            .iter()
            .any(|line| line.contains(&format!("négociation {attempt}/3"))));
    }
    assert!(logs
        .iter()
        .any(|line| line.contains("négociation abandonnée après 3 tentatives")));
    assert!(logs
        .iter()
        .all(|line| !line.contains("échec cryptographique définitif")));
}

#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn only_a_handshake_later_than_the_reference_confirms_negotiation() {
    let backend = Arc::new(DryRunBackend::default());
    let backend_trait: Arc<dyn VpnBackend> = backend.clone();

    backend.set_handshake_age(Some(Duration::from_secs(10)));
    let reference = live_reference(&backend_trait).await;
    assert!(
        !wait_for_new_handshake(&backend_trait, reference, Duration::from_secs(2)).await,
        "the handshake the reference already holds proves nothing"
    );

    backend.set_handshake_age(Some(Duration::ZERO));
    assert!(wait_for_new_handshake(&backend_trait, reference, Duration::from_secs(2)).await);

    backend.set_handshake_age(None);
    assert!(
        !wait_for_new_handshake(
            &backend_trait,
            HandshakeReading::Never,
            Duration::from_secs(2)
        )
        .await
    );
}

/// The reference a live reading gives, for tests of the proof's wait.
async fn live_reference(backend: &Arc<dyn VpnBackend>) -> HandshakeReading {
    match backend.last_handshake().await.unwrap() {
        Some(at) => HandshakeReading::At(at),
        None => HandshakeReading::Never,
    }
}

/// AUD-08 D-33: the proof compared the handshake age, read on the wall
/// clock, with the time elapsed since the negotiation, read on a monotonic
/// one. A handshake completed just before the pose then passed for the
/// awaited one. Raw values make it the reference instead.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn a_recent_handshake_from_before_the_pose_does_not_confirm() {
    let backend = Arc::new(DryRunBackend::default());
    let backend_trait: Arc<dyn VpnBackend> = backend.clone();
    backend.set_handshake_age(Some(Duration::ZERO));
    let reference = live_reference(&backend_trait).await;

    assert!(!wait_for_new_handshake(&backend_trait, reference, Duration::from_secs(2)).await);
}

/// A data plane that cannot be read proves nothing either way.
#[tokio::test(start_paused = true, flavor = "current_thread")]
async fn an_unreadable_data_plane_never_confirms() {
    let backend = Arc::new(DryRunBackend::default());
    let backend_trait: Arc<dyn VpnBackend> = backend.clone();
    backend.set_handshake_age(Some(Duration::ZERO));
    backend.fail_handshake_reads();

    assert!(
        !wait_for_new_handshake(
            &backend_trait,
            HandshakeReading::Never,
            Duration::from_secs(2)
        )
        .await
    );
}

/// AUD-08 D-53: a read error used to read as "no handshake", announcing a
/// dead tunnel and spending the renegotiation budget of §12.5.
#[tokio::test]
async fn an_unreadable_data_plane_neither_renegotiates_nor_drops_the_tunnel() {
    let backend = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone());
    stalled_with_receipt(&ctrl, &backend).await;
    backend.fail_handshake_reads();
    let (sink, lines) = logging_sink();

    ctrl.poll_handshake(sink).await;

    assert_eq!(ctrl.state(), TunnelState::Up);
    assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
    assert!(lines
        .lock()
        .unwrap()
        .iter()
        .any(|line| line.contains("lecture du handshake WireGuard impossible")));
}

/// AUD-08 D-38: every failed attempt was logged as "the gateway restored its
/// previous slot". Once the confirmation has left, the gateway may have
/// committed instead (§11.5), and the log must not say otherwise.
#[test]
fn only_a_failure_before_the_confirmation_claims_the_gateway_kept_its_slot() {
    let before = anyhow::anyhow!("no WireGuard handshake");
    assert!(gateway_slot_after(&before).contains("garde son slot précédent"));

    let after = anyhow::anyhow!("commit lost").context(ConfirmationSent);
    let said = gateway_slot_after(&after);
    assert!(!said.contains("garde son slot précédent"), "{said}");
    assert!(said.contains("a pu valider"), "{said}");
    assert!(format!("{after:#}").contains("commit lost"));
}

/// AUD-08 D-35: §12.3 has Orion measure the lifetime from its own pose. The
/// clock started when the receipt was created, after the commit, up to the
/// confirmation delay later. A receipt now carries the pose it was given.
#[test]
fn a_receipt_counts_its_lifetime_from_the_pose() {
    let mut pose = Pose::now();
    pose.wall -= Duration::from_secs(aether::key_negotiation::psk_renewal_after_secs());
    let mut receipt =
        InstalledNegotiation::posed([7; 16], profile(), profile(), Some(0), pose, None);
    assert_eq!(
        receipt.clock.due(Pose::now(), Some(0)),
        Some(RenewalTrigger::Lifetime)
    );
}

/// A negotiated Helios profile whose gateway is an IPv4 literal inside its
/// own tunnel, so that the renewal route resolves.
fn narrow_link_profile() -> ClientProfile {
    let mut helios = negotiation_profile();
    helios.heliosd_url = Some("http://100.64.0.1:8080".into());
    helios.allowed_ips = "100.64.0.1/32".into();
    helios.address = Some("100.64.0.2/32".into());
    if let Some(settings) = helios.key_negotiation.as_mut() {
        settings.endpoint = "203.0.113.10:51821".into();
    }
    helios
}

/// A negotiated tunnel up on `tunnel_mtu`, holding its receipt, with the
/// volume threshold reached so that a renewal is due.
async fn due_on_a_tunnel_of_mtu(tunnel_mtu: u32) -> (Arc<DryRunBackend>, VpnController) {
    let dry = Arc::new(DryRunBackend::default());
    dry.set_tunnel_mtu(Some(tunnel_mtu));
    let backend: Arc<dyn VpnBackend> = dry.clone();
    // The adapter is mounted as `mounted()` does; the receipt carries the
    // negotiated profile that renewals read.
    // As in `mounted()`: the data-plane copy is a plain profile (the dry-run
    // backend cannot validate the fixture's pinned PQ certificate).
    let data_plane = ClientProfile {
        preshared_key: secret(OLD_PSK),
        ..profile()
    };
    backend.up(&profile(), &sink()).await.unwrap();
    let ctrl = VpnController::new(dry.clone());
    *ctrl.installed.lock().await = Some(InstalledNegotiation::new(
        [7; 16],
        narrow_link_profile(),
        data_plane,
        Some(0),
    ));
    *ctrl.state.write().unwrap() = TunnelState::Up;
    dry.set_transfer_bytes(Some(aether::key_negotiation::psk_renewal_after_bytes()));
    (dry, ctrl)
}

fn lines_naming(lines: &Arc<std::sync::Mutex<Vec<String>>>, needle: &str) -> usize {
    lines
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.contains(needle))
        .count()
}

#[tokio::test]
async fn a_narrow_tunnel_renews_through_the_public_port() {
    let (dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;

    // Read before any yield: `connect` announces itself synchronously.
    assert!(
        lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("port public")
                && line.contains("1200")
                && line.contains("1228")),
        "{:?}",
        lines.lock().unwrap()
    );
    assert_eq!(ctrl.state(), TunnelState::Connecting);
    assert!(dry.rekeyed_psks().is_empty());
    assert!(
        ctrl.renewing.load(Ordering::SeqCst),
        "the renegotiation is a renewal in flight"
    );
    assert!(ctrl.adapter_is_up());
    let installed = ctrl.installed.lock().await;
    let receipt = installed.as_ref().expect("the receipt is kept");
    assert_eq!(receipt.transaction_id, [7; 16]);
    assert_eq!(receipt.failures, 1);
    assert!(receipt
        .next_attempt
        .is_some_and(|pause| pause.holds(Pose::now())));
    drop(installed);

    // The renegotiation has no identity to run with, so it fails. Whatever
    // it does, the adapter stays mounted and the receipt stays in place.
    for _ in 0..200 {
        if ctrl.state() == TunnelState::Failed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(
        ctrl.adapter_is_up(),
        "the kill-switch: the adapter stays mounted"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        dry.rekeyed_psks().is_empty(),
        "a failed preparation installed nothing: nothing is put back"
    );
    let installed = ctrl.installed.lock().await;
    let receipt = installed
        .as_ref()
        .expect("a failed renegotiation keeps the receipt");
    assert_eq!(receipt.transaction_id, [7; 16]);
}

#[tokio::test]
async fn a_narrow_renewal_is_not_retried_on_the_next_tick() {
    let (_dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log.clone()).await;
    *ctrl.state.write().unwrap() = TunnelState::Up;
    ctrl.poll_renewal(log).await;

    assert_eq!(lines_naming(&lines, "port public"), 1);
}

#[tokio::test]
async fn a_manual_renewal_on_a_narrow_tunnel_uses_the_public_port() {
    let (dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    dry.set_transfer_bytes(Some(0));
    let directory = tempfile::tempdir().expect("tempdir");
    let store = crate::ProtectedIdentityStore::at(directory.path().join("identities"));
    let ctrl = ctrl.with_key_negotiation_identities(Arc::new(store));
    let (log, lines) = logging_sink();

    ctrl.renew_now(log)
        .await
        .expect("the public port renewal starts");

    assert_eq!(lines_naming(&lines, "port public"), 1);
    assert_eq!(lines_naming(&lines, "demande manuelle"), 1);
    assert!(dry.rekeyed_psks().is_empty());
}

#[tokio::test]
async fn an_expired_psk_on_a_narrow_link_starts_nothing() {
    let (dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    dry.set_transfer_bytes(Some(aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT));
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;

    assert_eq!(lines_naming(&lines, "port public"), 0);
    assert_eq!(ctrl.state(), TunnelState::Up);
    assert!(ctrl
        .installed
        .lock()
        .await
        .as_ref()
        .is_some_and(|receipt| receipt.expired));
}

#[tokio::test]
async fn a_wide_tunnel_still_renews_inside() {
    let (_dry, ctrl) = due_on_a_tunnel_of_mtu(1420).await;
    let directory = tempfile::tempdir().expect("tempdir");
    let store = crate::ProtectedIdentityStore::at(directory.path().join("identities"));
    let ctrl = ctrl.with_key_negotiation_identities(Arc::new(store));
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;
    assert!(ctrl.renewing.load(Ordering::SeqCst));
    for _ in 0..200 {
        if lines_naming(&lines, "dans le tunnel") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(lines_naming(&lines, "port public"), 0);
    assert_eq!(lines_naming(&lines, "dans le tunnel"), 1);
}

fn confirmed_attempt() -> ConfirmedAttempt {
    ConfirmedAttempt {
        transaction_id: [9; 16],
        data_plane: ClientProfile {
            preshared_key: secret(NEW_PSK),
            ..profile()
        },
        pose: Pose::now(),
        presented_client_pq: "presented-by-the-attempt".into(),
    }
}

/// A failed preparation (dial, QUIC, identity) installed nothing: putting the
/// previous PSK back would only reset a session that never changed.
#[tokio::test]
async fn a_narrow_renegotiation_failing_before_any_install_restores_nothing() {
    let (dry, backend, current) = mounted().await;

    let outcome = restoring_on_failure(
        &backend,
        current.data_plane.duplicate(),
        &sink(),
        owner(),
        Arc::new(NegotiationProgress::renewal()),
        async { anyhow::bail!("dial failed") },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(outcome.is_err());
    assert!(dry.rekeyed_psks().is_empty());
}

/// After the confirmation left, the receipt follows the candidate that stays
/// on the data plane, keeping the back-off already deferred.
#[test]
fn a_receipt_follows_the_candidate_whose_confirmation_left() {
    let mut started = InstalledNegotiation::new([7; 16], profile(), profile(), Some(0));
    started.failures = 2;
    let deferred = renewal::Backoff::start(Pose::now(), Duration::from_secs(120));
    started.next_attempt = Some(deferred);
    let mut slot = Some(started);

    repoint_to_candidate(&mut slot, [7; 16], confirmed_attempt(), Some(0), &owner());

    let receipt = slot.unwrap();
    assert_eq!(receipt.transaction_id, [9; 16]);
    assert_eq!(
        receipt
            .data_plane
            .preshared_key
            .as_ref()
            .map(|k| k.expose().to_owned()),
        Some(NEW_PSK.to_owned())
    );
    assert_eq!(
        receipt.presented_client_pq.as_deref(),
        Some("presented-by-the-attempt"),
        "the repointed receipt names the identity the confirmed attempt presented"
    );
    assert_eq!(receipt.failures, 2);
    assert_eq!(receipt.next_attempt, Some(deferred));
}

#[test]
fn a_receipt_is_not_repointed_once_another_owner_or_receipt_took_over() {
    let epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let claimed = DataPlaneOwner::claim(&epoch);
    epoch.fetch_add(1, Ordering::SeqCst);
    let mut slot = Some(InstalledNegotiation::new(
        [7; 16],
        profile(),
        profile(),
        Some(0),
    ));
    repoint_to_candidate(&mut slot, [7; 16], confirmed_attempt(), Some(0), &claimed);
    assert_eq!(slot.as_ref().unwrap().transaction_id, [7; 16]);

    repoint_to_candidate(&mut slot, [1; 16], confirmed_attempt(), Some(0), &owner());
    assert_eq!(slot.as_ref().unwrap().transaction_id, [7; 16]);
}

/// The candidate PSK is installed on the data plane, then the attempts fail
/// before the confirmation: the gateway rolls back to its old slot, so the
/// previous PSK goes back rather than leaving a healthy tunnel dead.
#[tokio::test]
async fn a_narrow_renegotiation_failing_after_the_install_puts_the_previous_psk_back() {
    let (dry, backend, current) = mounted().await;
    let candidate = ClientProfile {
        preshared_key: secret(NEW_PSK),
        ..current.data_plane.duplicate()
    };

    let progress = Arc::new(NegotiationProgress::renewal());
    let progress_of_install = Arc::clone(&progress);
    let outcome = restoring_on_failure(
        &backend,
        current.data_plane.duplicate(),
        &sink(),
        owner(),
        progress,
        async {
            progress_of_install.candidate_going_up();
            backend.up(&candidate, &sink()).await?;
            anyhow::bail!("no WireGuard handshake succeeded with the negotiated PSK")
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(outcome.is_err());
    assert_eq!(dry.rekeyed_psks(), vec![secret(OLD_PSK)]);
    assert!(backend.adapter_is_up());
}

/// Once the confirmation left, the gateway may have committed (§11.5): the
/// candidate stays, as an in-tunnel renewal does after its proof.
#[tokio::test]
async fn a_narrow_renegotiation_failing_after_the_confirmation_keeps_the_candidate() {
    let (dry, backend, current) = mounted().await;
    let progress = Arc::new(NegotiationProgress::renewal());
    let raised = Arc::clone(&progress);

    let outcome = restoring_on_failure(
        &backend,
        current.data_plane.duplicate(),
        &sink(),
        owner(),
        progress,
        async move {
            raised.candidate_going_up();
            raised.confirmation_leaving(confirmed_attempt());
            anyhow::bail!("commit lost")
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(outcome.is_err());
    assert!(dry.rekeyed_psks().is_empty());
}

#[tokio::test]
async fn a_narrow_renegotiation_that_commits_restores_nothing() {
    let (dry, backend, current) = mounted().await;

    restoring_on_failure(
        &backend,
        current.data_plane.duplicate(),
        &sink(),
        owner(),
        Arc::new(NegotiationProgress::renewal()),
        async { Ok(()) },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(dry.rekeyed_psks().is_empty());
}

/// Cancelled before the confirmation, the restore still happens: it is spawned
/// from `Drop`, as `RestorePrevious` does.
#[tokio::test]
async fn a_narrow_renegotiation_cancelled_before_the_confirmation_puts_the_previous_psk_back() {
    let (dry, backend, current) = mounted().await;
    let previous = current.data_plane.duplicate();
    let progress = Arc::new(NegotiationProgress::renewal());
    let raised = Arc::clone(&progress);
    let task = tokio::spawn(async move {
        restoring_on_failure(&backend, previous, &sink(), owner(), progress, async move {
            raised.candidate_going_up();
            std::future::pending().await
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(dry.rekeyed_psks(), vec![secret(OLD_PSK)]);
}

#[tokio::test]
async fn a_narrow_renegotiation_cancelled_during_the_confirmation_keeps_the_candidate() {
    let (dry, backend, current) = mounted().await;
    let previous = current.data_plane.duplicate();
    let progress = Arc::new(NegotiationProgress::renewal());
    let raised = Arc::clone(&progress);
    let task = tokio::spawn(async move {
        restoring_on_failure(&backend, previous, &sink(), owner(), progress, async move {
            raised.candidate_going_up();
            raised.confirmation_leaving(confirmed_attempt());
            std::future::pending().await
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(dry.rekeyed_psks().is_empty());
}

/// A connection or a disconnection that took the data plane over decides
/// instead: the restore would overwrite its tunnel.
#[tokio::test]
async fn a_narrow_renegotiation_does_not_restore_over_a_newer_connection() {
    let (dry, backend, current) = mounted().await;
    let epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let claimed = DataPlaneOwner::claim(&epoch);

    let progress = Arc::new(NegotiationProgress::renewal());
    let raised = Arc::clone(&progress);
    let outcome = restoring_on_failure(
        &backend,
        current.data_plane.duplicate(),
        &sink(),
        claimed,
        progress,
        async {
            raised.candidate_going_up();
            epoch.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("superseded")
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(outcome.is_err());
    assert!(dry.rekeyed_psks().is_empty());
}

/// A click during the renegotiation must not abort it: the old session is
/// still fresh, so nothing else says a renewal is under way.
#[tokio::test]
async fn a_second_renewal_is_refused_while_a_narrow_renegotiation_runs() {
    let (dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    dry.set_transfer_bytes(Some(0));
    let directory = tempfile::tempdir().expect("tempdir");
    let store = crate::ProtectedIdentityStore::at(directory.path().join("identities"));
    let ctrl = ctrl.with_key_negotiation_identities(Arc::new(store));
    let events: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let recorder = Arc::clone(&events);
    let log: EventSink = Arc::new(move |event| {
        if let ClientEvent::Renewal { in_flight } = event {
            recorder.lock().unwrap().push(in_flight);
        }
    });

    ctrl.renew_now(log.clone())
        .await
        .expect("the public port renewal starts");
    assert_eq!(events.lock().unwrap().as_slice(), &[true]);

    // The poller flips the state back to `Up` while the old session is fresh.
    *ctrl.state.write().unwrap() = TunnelState::Up;
    let error = ctrl
        .renew_now(log.clone())
        .await
        .expect_err("a renewal is already in flight");
    assert!(error.to_string().contains("déjà en cours"), "{error}");

    ctrl.poll_renewal(log).await;
    assert_eq!(
        events.lock().unwrap().as_slice(),
        &[true],
        "no second renewal started"
    );
    assert!(ctrl.renewing.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_narrow_renegotiation_announces_its_end() {
    let (_dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    let events: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let recorder = Arc::clone(&events);
    let log: EventSink = Arc::new(move |event| {
        if let ClientEvent::Renewal { in_flight } = event {
            recorder.lock().unwrap().push(in_flight);
        }
    });

    ctrl.poll_renewal(log).await;
    for _ in 0..200 {
        if !ctrl.renewing.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(events.lock().unwrap().as_slice(), &[true, false]);
}

/// Design §6: with the tunnel MTU unknown the renewal keeps its current
/// path, in the tunnel.
#[tokio::test]
async fn an_unknown_tunnel_mtu_renews_inside_the_tunnel() {
    let (dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    dry.set_tunnel_mtu(None);
    let directory = tempfile::tempdir().expect("tempdir");
    let store = crate::ProtectedIdentityStore::at(directory.path().join("identities"));
    let ctrl = ctrl.with_key_negotiation_identities(Arc::new(store));
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;
    for _ in 0..200 {
        if lines_naming(&lines, "dans le tunnel") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(lines_naming(&lines, "port public"), 0);
    assert_eq!(lines_naming(&lines, "dans le tunnel"), 1);
}

/// A connection still negotiating owns the data plane: the narrow renewal
/// neither starts nor counts a failure.
#[tokio::test]
async fn a_narrow_renewal_waits_for_a_connection_still_negotiating() {
    let (_dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    let running = tokio::spawn(std::future::pending::<()>());
    *ctrl.task.lock().await = Some(running);
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;

    assert_eq!(lines_naming(&lines, "port public"), 0);
    assert!(!ctrl.renewing.load(Ordering::SeqCst));
    let installed = ctrl.installed.lock().await;
    let receipt = installed.as_ref().unwrap();
    assert_eq!(receipt.failures, 0);
    assert!(receipt.next_attempt.is_none());
}

mod access;
mod activation;
mod expired_certificate;
mod expiry;
mod failed_disconnect;
mod failed_repair;
mod future_handshake;
mod lifecycle;
mod orphaned_psk;
mod promotion;
#[cfg(all(feature = "wireguard", any(target_os = "linux", windows)))]
mod real_driver;
mod renewal_window;
mod test_gateway;
mod unproven_receipt;
mod vanished_adapter;

/// D-197: a family captured as two halves makes its first handshake due, like
/// one written `/0`, even without a keep-alive.
#[test]
fn halves_without_a_keepalive_still_owe_a_first_handshake() {
    let silent = |allowed_ips: &str| ClientProfile {
        allowed_ips: allowed_ips.into(),
        persistent_keepalive: 0,
        ..profile()
    };
    assert!(controller::handshakes_by_itself(&silent(
        "0.0.0.0/1, 128.0.0.0/1"
    )));
    assert!(!controller::handshakes_by_itself(&silent(
        "0.0.0.0/1, 128.0.0.0/2"
    )));
}

/// A build that carries the real driver opens it or fails: it never gives the
/// simulation instead, which encrypts nothing.
#[cfg(feature = "wireguard")]
#[test]
fn a_build_with_the_driver_never_falls_back_to_the_simulation() {
    if let Ok(backend) = super::default_backend() {
        assert_ne!(backend.kind(), DryRunBackend::default().kind());
    }
}
