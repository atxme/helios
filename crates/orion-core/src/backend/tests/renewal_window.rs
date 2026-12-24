//! D-121: a renewal drops the handshake while it poses its PSK; §12.5 waits
//! for the negotiation to be over.

use super::*;

/// The state and the §12.5 attempts after one poll of a silent data plane.
async fn poll_a_silent_tunnel(dry: &DryRunBackend, ctrl: &VpnController) -> (TunnelState, u32) {
    dry.set_handshake_age(None);
    ctrl.poll_handshake(sink()).await;
    (
        ctrl.state(),
        ctrl.stale_renegotiations.load(Ordering::SeqCst),
    )
}

#[tokio::test]
async fn a_renewal_in_flight_is_not_taken_for_a_lost_slot() {
    let (dry, ctrl) = due_on_a_tunnel_of_mtu(1420).await;
    let events: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let ctrl = ctrl.with_key_negotiation_identities(Arc::new(StallingOnceIdentityProvider {
        events: Arc::clone(&events),
        stalled: AtomicBool::new(false),
    }));
    ctrl.renew_now(sink()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while events.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the renewal reads its identity");

    let polled = poll_a_silent_tunnel(&dry, &ctrl).await;

    assert_eq!(polled, (TunnelState::Up, 0));
    assert!(ctrl.renewing.load(Ordering::SeqCst), "nothing cancelled it");
}

/// The restore re-registers the peer after its renewal task has ended: it is
/// waited for until a handshake, and no longer than a bounded window.
#[tokio::test(start_paused = true)]
async fn a_restore_is_waited_for_until_a_handshake_or_a_bound() {
    for handshake_returns in [false, true] {
        let (dry, backend, current) = mounted().await;
        let ctrl = VpnController::new(dry.clone());
        *ctrl.installed.lock().await = Some(current.duplicate());
        *ctrl.state.write().unwrap() = TunnelState::Up;
        dry.hold_handshakes();
        let owner = owner().holding(&ctrl.negotiations);
        assert!(
            renew_slot(&backend, &current, pending(Ok(())), &sink(), owner)
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(dry.rekeyed_psks(), vec![secret(NEW_PSK), secret(OLD_PSK)]);

        let polled = poll_a_silent_tunnel(&dry, &ctrl).await;
        assert_eq!(polled, (TunnelState::Up, 0));

        if handshake_returns {
            dry.set_handshake_age(Some(Duration::ZERO));
            tokio::time::sleep(Duration::from_secs(1)).await;
        } else {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        assert_eq!(ctrl.negotiations.load(Ordering::SeqCst), 0);
        let polled = poll_a_silent_tunnel(&dry, &ctrl).await;
        assert_eq!(polled.1, 1, "§12.5 applies again");
    }
}

/// A negotiation that ends between the handshake reading and the state reading
/// was running when that handshake was read.
#[tokio::test]
async fn a_negotiation_ending_during_a_poll_still_holds_it_back() {
    let dry = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(dry.clone());
    stalled_with_receipt(&ctrl, &dry).await;
    ctrl.negotiations.store(1, Ordering::SeqCst);
    let negotiations = Arc::clone(&ctrl.negotiations);
    dry.after_next_handshake_read(move || negotiations.store(0, Ordering::SeqCst));

    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Up);
    assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
}

/// D-121 (2): the handshake of a candidate proves no repair before its commit,
/// nor after the negotiation that posed it has failed.
#[tokio::test]
async fn a_candidate_handshake_does_not_restore_the_repair_budget() {
    let dry = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(dry.clone());
    ctrl.stale_renegotiations.store(2, Ordering::SeqCst);
    ctrl.negotiations.store(1, Ordering::SeqCst);
    for state in [TunnelState::Connecting, TunnelState::Up] {
        *ctrl.state.write().unwrap() = state;
        dry.set_handshake_age(Some(Duration::ZERO));
        ctrl.poll_handshake(sink()).await;
        assert_eq!(
            ctrl.stale_renegotiations.load(Ordering::SeqCst),
            2,
            "negotiating, {state:?}"
        );
    }

    ctrl.negotiations.store(0, Ordering::SeqCst);
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    ctrl.poll_handshake(sink()).await;
    assert_eq!(
        ctrl.stale_renegotiations.load(Ordering::SeqCst),
        2,
        "failed"
    );

    // Verified: the tunnel is up and nothing negotiates.
    *ctrl.state.write().unwrap() = TunnelState::Up;
    ctrl.poll_handshake(sink()).await;
    assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
}
