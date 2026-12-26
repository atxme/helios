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
