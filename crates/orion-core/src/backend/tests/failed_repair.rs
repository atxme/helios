//! §11.5: a failed tunnel whose driver may carry a PSK the gateway does not
//! is renegotiated, within the budget of §12.5.

use super::*;

/// A failed tunnel holding the receipt of a negotiated profile, its identity
/// store refusing every read.
async fn failed_with_a_receipt(
    verified: bool,
) -> (
    Arc<DryRunBackend>,
    VpnController,
    Arc<FailingIdentityProvider>,
) {
    let (dry, _backend, mut receipt) = mounted().await;
    receipt.profile = negotiation_profile();
    receipt.commit_verified = verified;
    let identities = Arc::new(FailingIdentityProvider {
        calls: std::sync::atomic::AtomicUsize::new(0),
        message: "identity store unavailable in this test",
    });
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(identities.clone());
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    (dry, ctrl, identities)
}

/// Nothing was started by the poll.
async fn assert_left_failed(ctrl: &VpnController) {
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
    assert!(ctrl.task.lock().await.is_none());
}

/// The gateway rolled the candidate back: the tunnel is dead and §12.5 cannot
/// see it from `Failed`. Repaired, three times at most.
#[tokio::test(start_paused = true)]
async fn a_cancelled_candidate_is_renegotiated_within_the_budget() {
    let (dry, ctrl, identities) = failed_with_a_receipt(true).await;
    ctrl.installed
        .lock()
        .await
        .as_ref()
        .unwrap()
        .fate
        .lock()
        .await
        .pose_attempted = true;
    dry.set_handshake_age(None);
    let (log, lines) = logging_sink();

    for attempt in 1..=STALE_RENEGOTIATIONS_ALLOWED {
        if attempt > 1 {
            ctrl.poll_handshake(log.clone()).await;
            tokio::time::advance(Duration::from_secs(600)).await;
        }
        ctrl.poll_handshake(log.clone()).await;
        assert_eq!(ctrl.state(), TunnelState::Connecting, "attempt {attempt}");
        assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), attempt);
        await_connection(&ctrl).await;
        assert_eq!(ctrl.state(), TunnelState::Failed, "attempt {attempt}");
    }
    let loads = identities.calls.load(Ordering::SeqCst);
    for _ in 0..3 {
        ctrl.poll_handshake(log.clone()).await;
    }

    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(ctrl.task.lock().await.is_none(), "no loop");
    assert_eq!(identities.calls.load(Ordering::SeqCst), loads);
    assert_eq!(lines_naming(&lines, "commit non vérifié"), 3, "{lines:?}");
    assert_eq!(lines_naming(&lines, "handshake vieilli"), 0, "{lines:?}");
}

/// D-133: an outage of a few minutes does not burn the budget in a few
/// seconds. The first attempt is immediate, the next ones are spaced from the
/// end of the previous one, and the last failure says what is left to do.
#[tokio::test(start_paused = true)]
async fn repair_attempts_are_spaced_and_the_exhaustion_is_said() {
    let (dry, ctrl, _identities) = failed_with_a_receipt(false).await;
    dry.set_handshake_age(None);
    let (log, lines) = logging_sink();
    let spent = || ctrl.stale_renegotiations.load(Ordering::SeqCst);

    ctrl.poll_handshake(log.clone()).await;
    assert_eq!(spent(), 1, "immediate");
    await_connection(&ctrl).await;

    for (attempt, pause) in [(2, 60), (3, 120)] {
        ctrl.poll_handshake(log.clone()).await;
        tokio::time::advance(Duration::from_secs(pause - 1)).await;
        ctrl.poll_handshake(log.clone()).await;
        assert_eq!(spent(), attempt - 1, "attempt {attempt} came too soon");
        assert_eq!(ctrl.state(), TunnelState::Failed);
        tokio::time::advance(Duration::from_secs(1)).await;
        ctrl.poll_handshake(log.clone()).await;
        assert_eq!(spent(), attempt, "attempt {attempt}");
        assert_eq!(lines_naming(&lines, "Se reconnecter"), 0, "{lines:?}");
        await_connection(&ctrl).await;
    }
    assert_eq!(
        lines_naming(&lines, "dernier essai automatique"),
        1,
        "{lines:?}"
    );
    // Each wait is said once, however many polls it spans.
    assert_eq!(lines_naming(&lines, "essai automatique (2/3) dans 60 s"), 1);
    assert_eq!(
        lines_naming(&lines, "essai automatique (3/3) dans 120 s"),
        1
    );

    for _ in 0..3 {
        ctrl.poll_handshake(log.clone()).await;
        tokio::time::advance(Duration::from_secs(600)).await;
    }
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(ctrl.task.lock().await.is_none(), "no loop");
    assert_eq!(lines_naming(&lines, "Se reconnecter"), 1, "{lines:?}");
}

/// The confirmation was lost but the gateway had committed: the tunnel carries
/// traffic and `up` waits for a commit that verifies, which the repair brings.
#[tokio::test]
async fn a_lost_confirmation_is_repaired_up_to_a_verified_commit() {
    let (profile, identities) = test_gateway::serve_a_gateway();
    let mut instant = DryRunBackend::default();
    instant.negotiate_delay = Duration::ZERO;
    let dry = Arc::new(instant);
    dry.up(&super::profile(), &sink()).await.unwrap();
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(identities);
    let mut receipt = InstalledNegotiation::new([9; 16], profile, super::profile(), None);
    receipt.commit_verified = false;
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    dry.set_handshake_age(Some(Duration::ZERO));
    let (log, lines) = logging_sink();

    ctrl.poll_handshake(log.clone()).await;
    assert_eq!(ctrl.state(), TunnelState::Connecting);
    tokio::time::timeout(Duration::from_secs(20), await_connection(&ctrl))
        .await
        .expect("the loopback negotiation ends");

    assert_eq!(ctrl.state(), TunnelState::Up, "{lines:?}");
    assert_eq!(
        lines_naming(&lines, "négociation confirmée"),
        1,
        "{lines:?}"
    );
    {
        let installed = ctrl.installed.lock().await;
        let receipt = installed.as_ref().expect("the committed receipt");
        assert_ne!(receipt.transaction_id, [9; 16]);
        assert!(receipt.commit_verified);
    }
    assert!(
        ctrl.orphaned.lock().await.is_none(),
        "the receipt ages the committed PSK"
    );
    ctrl.poll_handshake(log).await;
    assert_eq!(ctrl.state(), TunnelState::Up);
    assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
}

/// A failure that posed nothing is not turned into a reconnection loop.
#[tokio::test]
async fn a_failure_that_left_nothing_unproven_starts_nothing() {
    // A verified receipt whose PSK is untouched, silent data plane.
    let (dry, ctrl, _identities) = failed_with_a_receipt(true).await;
    dry.set_handshake_age(None);
    ctrl.poll_handshake(sink()).await;
    assert_left_failed(&ctrl).await;

    // No receipt at all: authentication failure, invalid profile.
    ctrl.installed.lock().await.take();
    dry.set_handshake_age(Some(Duration::ZERO));
    ctrl.poll_handshake(sink()).await;
    assert_left_failed(&ctrl).await;

    // An expired receipt.
    let (dry, ctrl, _identities) = failed_with_a_receipt(false).await;
    ctrl.installed.lock().await.as_mut().unwrap().expired = true;
    dry.set_handshake_age(None);
    ctrl.poll_handshake(sink()).await;
    assert_left_failed(&ctrl).await;
}

#[tokio::test]
async fn a_lost_link_starts_no_repair() {
    let (dry, ctrl, _identities) = failed_with_a_receipt(false).await;
    ctrl.link_lost.store(true, Ordering::SeqCst);
    dry.set_handshake_age(None);

    ctrl.poll_handshake(sink()).await;

    assert_left_failed(&ctrl).await;
}
