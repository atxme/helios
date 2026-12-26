//! D-160: an adapter found gone by a re-registration takes its routes with it.
//! The screen must hear of it at once, and the repair must still remount.

use super::*;

/// Every event, in order.
fn recording() -> (EventSink, Arc<std::sync::Mutex<Vec<ClientEvent>>>) {
    let events: Arc<std::sync::Mutex<Vec<ClientEvent>>> = Arc::default();
    let recorder = Arc::clone(&events);
    (
        Arc::new(move |ev: ClientEvent| recorder.lock().unwrap().push(ev)),
        events,
    )
}

fn announced(events: &std::sync::Mutex<Vec<ClientEvent>>) -> Vec<TunnelState> {
    events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            ClientEvent::StateChanged { state } => Some(*state),
            _ => None,
        })
        .collect()
}

fn said(events: &std::sync::Mutex<Vec<ClientEvent>>, needle: &str) -> bool {
    events
        .lock()
        .unwrap()
        .iter()
        .any(|event| matches!(event, ClientEvent::Log { message, .. } if message.contains(needle)))
}

/// An `Up` tunnel holding the receipt of the gateway profile, `age` old.
async fn up_with_a_receipt(age: u64) -> (Arc<DryRunBackend>, VpnController) {
    let (next, identities) = test_gateway::serve_a_gateway();
    let (dry, _backend, receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(identities);
    let mut pose = Pose::now();
    pose.wall -= Duration::from_secs(age);
    *ctrl.installed.lock().await = Some(InstalledNegotiation::posed(
        [7; 16],
        next,
        receipt.data_plane.duplicate(),
        Some(0),
        pose,
        None,
    ));
    *ctrl.state.write().unwrap() = TunnelState::Up;
    (dry, ctrl)
}

const EXPIRED: u64 = aether::key_negotiation::NEGOTIATED_PSK_LIFETIME_SECS as u64;

#[tokio::test]
async fn an_expiry_that_finds_the_adapter_gone_says_it_and_the_repair_remounts() {
    let (dry, ctrl) = up_with_a_receipt(EXPIRED).await;
    dry.vanish_after_rekeys(0);
    let (sink, events) = recording();

    ctrl.poll_renewal(sink.clone()).await;

    assert!(!ctrl.adapter_is_up());
    assert_eq!(announced(&events), vec![TunnelState::Connecting]);

    ctrl.poll_handshake(sink.clone()).await;

    assert!(said(&events, "n'est plus bloqué"));
    assert!(!said(&events, "reste monté"));
    await_connection(&ctrl).await;
    assert!(ctrl.adapter_is_up(), "the repair remounts it");
}

#[tokio::test(start_paused = true)]
async fn a_withdrawal_after_a_failed_disconnection_says_the_adapter_is_gone() {
    let (dry, _backend, receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Up;
    dry.refuse_down(true);
    dry.vanish_after_rekeys(0);
    let (sink, events) = recording();

    ctrl.disconnect(sink).await.expect_err("refused");

    assert_eq!(
        announced(&events),
        vec![TunnelState::Failed, TunnelState::Failed],
        "announced again, for the adapter to be read again"
    );
    assert!(!ctrl.adapter_is_up());
}

/// The renewal's own pose (`0`), then the restore of one that was not proven
/// (`1`): whichever finds the adapter gone says it, once.
#[tokio::test(start_paused = true)]
async fn a_renewal_or_its_restore_that_finds_the_adapter_gone_says_it() {
    for accepted_before in [0, 1] {
        let (dry, backend, current) = mounted().await;
        let ctrl = VpnController::new(dry.clone());
        *ctrl.state.write().unwrap() = TunnelState::Up;
        dry.hold_handshakes();
        dry.vanish_after_rekeys(accepted_before);
        let (user, events) = recording();
        let sink = ctrl.wrap_sink(user);

        renew_slot(&backend, &current, pending(Ok(())), &sink, owner())
            .await
            .map(|_| ())
            .expect_err("no proof");
        tokio::time::sleep(Duration::from_secs(60)).await;

        assert_eq!(
            announced(&events),
            vec![TunnelState::Connecting],
            "{accepted_before}"
        );
    }
}

/// Nothing re-registered: the stale handshake alone must not claim a block.
#[tokio::test]
async fn a_stale_tunnel_without_an_adapter_is_not_said_to_block() {
    let (dry, _backend, _receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    dry.down(&sink()).await.unwrap();
    *ctrl.state.write().unwrap() = TunnelState::Up;
    let (sink, events) = recording();

    ctrl.poll_handshake(sink).await;

    assert!(said(&events, "n'est plus bloqué"));
    assert!(!said(&events, "reste monté"));
}

/// Nothing is left to prove once the restore found no adapter: waiting for a
/// handshake would only put the remount off.
#[tokio::test(start_paused = true)]
async fn a_restore_without_an_adapter_does_not_wait_for_a_handshake() {
    for accepted_before in [0, 1] {
        let (dry, backend, current) = mounted().await;
        let ctrl = VpnController::new(dry.clone());
        dry.hold_handshakes();
        dry.vanish_after_rekeys(accepted_before);
        let owner = owner().holding(&ctrl.negotiations);

        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner)
            .await
            .map(|_| ())
            .expect_err("no proof");
        tokio::time::sleep(Duration::from_secs(1)).await;

        assert_eq!(
            ctrl.negotiations.load(Ordering::SeqCst),
            0,
            "{accepted_before}"
        );
    }
}

/// The gateway identity, unavailable while told to be: a negotiation then fails
/// before it poses anything.
struct SwitchableIdentities {
    refuse: Arc<AtomicBool>,
    real: Arc<dyn crate::key_negotiation::IdentityProvider>,
}

#[async_trait::async_trait]
impl crate::key_negotiation::IdentityProvider for SwitchableIdentities {
    async fn load(&self, identity: &str) -> anyhow::Result<crate::key_negotiation::ClientIdentity> {
        if self.refuse.load(Ordering::SeqCst) {
            anyhow::bail!("identity store unavailable in this test");
        }
        self.real.load(identity).await
    }
}

/// A tunnel whose expired receipt's withdrawal found the adapter gone, with a
/// remount that cannot negotiate.
async fn gone_and_unable_to_remount() -> (
    Arc<DryRunBackend>,
    VpnController,
    Arc<AtomicBool>,
    ClientProfile,
) {
    let (next, real) = test_gateway::serve_a_gateway();
    let (dry, _backend, receipt) = mounted().await;
    let refuse = Arc::new(AtomicBool::new(true));
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(Arc::new(
        SwitchableIdentities {
            refuse: Arc::clone(&refuse),
            real,
        },
    ));
    let mut pose = Pose::now();
    pose.wall -= Duration::from_secs(EXPIRED);
    *ctrl.installed.lock().await = Some(InstalledNegotiation::posed(
        [7; 16],
        next.duplicate(),
        receipt.data_plane.duplicate(),
        Some(0),
        pose,
        None,
    ));
    *ctrl.state.write().unwrap() = TunnelState::Up;
    dry.vanish_after_rekeys(0);
    (dry, ctrl, refuse, next)
}

/// Polls every two seconds, as the shell does, and returns when each automatic
/// renegotiation was started.
async fn poll_for(
    ctrl: &VpnController,
    sink: &EventSink,
    events: &std::sync::Mutex<Vec<ClientEvent>>,
    span: Duration,
) -> Vec<Duration> {
    let count = || {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| {
                matches!(event, ClientEvent::Log { message, .. }
                    if message.starts_with("renégociation "))
            })
            .count()
    };
    let start = tokio::time::Instant::now();
    let mut seen = count();
    let mut at = Vec::new();
    while start.elapsed() < span {
        ctrl.poll_handshake(Arc::clone(sink)).await;
        if count() > seen {
            seen = count();
            at.push(start.elapsed());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    at
}

/// The gateway stays out of reach: the adapter is back at once, holding the
/// traffic, and the tunnel is retried. When even the adapter is refused, the
/// traffic leaves in clear and the last line says so.
#[tokio::test(start_paused = true)]
async fn a_remount_that_posed_nothing_is_retried_within_the_budget() {
    for hold_refused in [false, true] {
        retried_within_the_budget(hold_refused).await;
    }
}

async fn retried_within_the_budget(hold_refused: bool) {
    let (dry, ctrl, _refuse, _next) = gone_and_unable_to_remount().await;
    dry.refuse_hold(hold_refused);
    let (sink, events) = recording();
    ctrl.poll_renewal(sink.clone()).await;

    let at = poll_for(&ctrl, &sink, &events, Duration::from_secs(900)).await;

    assert_eq!(at.len(), 3, "{at:?}");
    assert!(at[1] - at[0] >= Duration::from_secs(60), "{at:?}");
    assert!(at[2] - at[1] >= Duration::from_secs(120), "{at:?}");
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert_eq!(dry.adapter_is_up(), !hold_refused);
    assert!(!announced(&events).contains(&TunnelState::Up));
    assert!(said(&events, "Se reconnecter"));
    assert_eq!(said(&events, "le trafic sort hors du tunnel"), hold_refused);
}

#[tokio::test(start_paused = true)]
async fn a_later_attempt_remounts_and_ends_the_retries() {
    let (dry, ctrl, refuse, _next) = gone_and_unable_to_remount().await;
    let (sink, events) = recording();
    ctrl.poll_renewal(sink.clone()).await;
    assert_eq!(
        poll_for(&ctrl, &sink, &events, Duration::from_secs(30))
            .await
            .len(),
        1
    );

    refuse.store(false, Ordering::SeqCst);
    let at = poll_for(&ctrl, &sink, &events, Duration::from_secs(600)).await;

    assert_eq!(at.len(), 1, "{at:?}");
    assert!(dry.adapter_is_up());
}

/// A connection asked by the user takes over: what it leaves is its own, not
/// the loss that came before it.
#[tokio::test(start_paused = true)]
async fn a_connection_asked_for_forgets_the_loss() {
    let (_dry, ctrl, _refuse, next) = gone_and_unable_to_remount().await;
    let (sink, events) = recording();
    ctrl.poll_renewal(sink.clone()).await;
    poll_for(&ctrl, &sink, &events, Duration::from_secs(30)).await;

    ctrl.connect(next, sink.clone()).await;
    await_connection(&ctrl).await;
    let at = poll_for(&ctrl, &sink, &events, Duration::from_secs(600)).await;

    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(at.is_empty(), "{at:?}");
}

/// Once remounted, the loss is over: a handshake ageing later is the ordinary
/// stale tunnel of §12.5, not a remount to retry.
#[tokio::test(start_paused = true)]
async fn a_remounted_tunnel_no_longer_retries_the_loss() {
    let (dry, ctrl, refuse, _next) = gone_and_unable_to_remount().await;
    refuse.store(false, Ordering::SeqCst);
    let (sink, events) = recording();
    ctrl.poll_renewal(sink.clone()).await;
    poll_for(&ctrl, &sink, &events, Duration::from_secs(60)).await;
    assert_eq!(ctrl.state(), TunnelState::Up);

    refuse.store(true, Ordering::SeqCst);
    dry.set_handshake_age(Some(Duration::from_secs(3600)));
    let at = poll_for(&ctrl, &sink, &events, Duration::from_secs(900)).await;

    assert_eq!(at.len(), 1, "{at:?}");
}

/// D-187: the loss found once the tunnel had already failed is remounted too,
/// within the same budget, and never said `Up` before a verified commit.
#[tokio::test(start_paused = true)]
async fn an_adapter_found_gone_from_failed_is_remounted() {
    let (dry, ctrl, _refuse, _next) = gone_and_unable_to_remount().await;
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    let (sink, events) = recording();
    ctrl.poll_renewal(sink.clone()).await;
    assert!(!dry.adapter_is_up());

    let at = poll_for(&ctrl, &sink, &events, Duration::from_secs(900)).await;

    assert_eq!(at.len(), 3, "{at:?}");
    assert!(dry.adapter_is_up(), "the traffic is held again");
    assert!(!announced(&events).contains(&TunnelState::Up));
}

/// Without a receipt, the failure is that of a gesture of the user: the adapter
/// gone after it is not mounted again.
#[tokio::test(start_paused = true)]
async fn a_failed_disconnection_whose_adapter_goes_is_not_remounted() {
    let (dry, _backend, receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Up;
    dry.refuse_down(true);
    dry.vanish_after_rekeys(0);
    let (sink, events) = recording();
    ctrl.disconnect(sink.clone()).await.expect_err("refused");
    assert!(ctrl.adapter_lost.load(Ordering::SeqCst));

    let at = poll_for(&ctrl, &sink, &events, Duration::from_secs(600)).await;

    assert!(at.is_empty(), "{at:?}");
    assert!(!ctrl.adapter_lost.load(Ordering::SeqCst));
    assert!(!dry.adapter_is_up());
}

/// D-187: found gone while the state already says `Failed`, with a receipt
/// kept, the adapter is remounted like one lost from `Up` (§12.5).
#[tokio::test(start_paused = true)]
async fn an_adapter_found_gone_from_failed_is_remounted_too() {
    let (dry, ctrl, refuse, _next) = gone_and_unable_to_remount().await;
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    refuse.store(false, Ordering::SeqCst);
    let (sink, events) = recording();

    // The expired PSK's withdrawal is what finds it gone.
    ctrl.poll_renewal(sink.clone()).await;
    assert!(!ctrl.adapter_is_up());
    assert_eq!(announced(&events), vec![TunnelState::Failed]);
    let at = poll_for(&ctrl, &sink, &events, Duration::from_secs(60)).await;

    assert_eq!(at.len(), 1, "{at:?}");
    assert!(dry.adapter_is_up());
    assert_eq!(ctrl.state(), TunnelState::Up, "a verified commit, then Up");
}

/// Without a receipt there is nothing to remount with: no attempt, and no
/// announcement of one.
#[tokio::test(start_paused = true)]
async fn a_loss_from_failed_without_a_receipt_retries_nothing() {
    let (dry, ctrl, _refuse, _next) = gone_and_unable_to_remount().await;
    let (sink, events) = recording();
    ctrl.disconnect(sink.clone()).await.expect("down");
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    // A spent attempt would otherwise be followed by an announced next one.
    ctrl.stale_renegotiations.store(1, Ordering::SeqCst);
    ctrl.adapter_lost.store(true, Ordering::SeqCst);

    let at = poll_for(&ctrl, &sink, &events, Duration::from_secs(600)).await;

    assert!(at.is_empty(), "{at:?}");
    assert!(!said(&events, "nouvel essai automatique"));
    assert!(!dry.adapter_is_up());
}
