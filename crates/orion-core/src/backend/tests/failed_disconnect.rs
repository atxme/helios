//! D-155: a disconnection whose adapter removal fails leaves an interface that
//! still carries a negotiated PSK. It stays tracked until it is withdrawn.

use super::*;

/// A tunnel holding a receipt, whose adapter refuses to go.
async fn refusing_to_go() -> (Arc<DryRunBackend>, VpnController) {
    let (dry, _backend, receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(Arc::new(
        FailingIdentityProvider {
            calls: std::sync::atomic::AtomicUsize::new(0),
            message: "identity store unavailable in this test",
        },
    ));
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Up;
    dry.refuse_down(true);
    (dry, ctrl)
}

/// Every re-registration asked of the driver carried a key of its own, never
/// the negotiated one and never none.
fn assert_only_unshared_keys(dry: &DryRunBackend) {
    let rekeyed = dry.rekeyed_psks();
    assert!(!rekeyed.is_empty(), "the PSK is taken off the driver");
    for key in rekeyed {
        assert!(key.is_some(), "never without a PSK");
        assert!(key != secret(OLD_PSK), "never the previous PSK again");
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_disconnection_withdraws_the_psk_of_its_receipt() {
    let (dry, ctrl) = refusing_to_go().await;

    ctrl.disconnect(sink()).await.expect_err("refused");

    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(dry.adapter_is_up());
    assert_only_unshared_keys(&dry);
    assert!(ctrl.orphaned.lock().await.is_none());
}

/// Nothing polls after a disconnection: the retry is the controller's own.
#[tokio::test(start_paused = true)]
async fn a_refused_withdrawal_is_retried_without_a_poll() {
    let (dry, ctrl) = refusing_to_go().await;
    dry.fail_rekeys(true);
    ctrl.disconnect(sink()).await.expect_err("refused");
    assert!(ctrl.orphaned.lock().await.is_some());
    assert!(ctrl
        .task
        .lock()
        .await
        .as_ref()
        .is_some_and(|task| !task.is_finished()));

    dry.fail_rekeys(false);
    tokio::time::sleep(Duration::from_secs(30)).await;

    assert_only_unshared_keys(&dry);
    assert!(ctrl.orphaned.lock().await.is_none());
}

/// The retry belongs to the controller's own task: a connection ends it before
/// it can re-register over the newer peer.
#[tokio::test(start_paused = true)]
async fn a_connection_ends_the_retry_of_a_failed_disconnection() {
    let (dry, ctrl) = refusing_to_go().await;
    dry.fail_rekeys(true);
    ctrl.disconnect(sink()).await.expect_err("refused");
    let retry = ctrl
        .task
        .lock()
        .await
        .as_ref()
        .expect("the retry is a task of the controller")
        .abort_handle();
    assert!(!retry.is_finished());

    ctrl.connect(profile(), sink()).await;

    assert!(retry.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_second_disconnection_takes_the_adapter_down() {
    let (dry, ctrl) = refusing_to_go().await;
    dry.fail_rekeys(true);
    ctrl.disconnect(sink()).await.expect_err("refused");

    dry.refuse_down(false);
    ctrl.disconnect(sink()).await.expect("accepted");

    assert_eq!(ctrl.state(), TunnelState::Down);
    assert!(!dry.adapter_is_up());
    assert!(ctrl.orphaned.lock().await.is_none());
    assert!(ctrl.task.lock().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_reconnection_after_a_failed_disconnection_goes_through() {
    let (dry, ctrl) = refusing_to_go().await;
    dry.fail_rekeys(true);
    ctrl.disconnect(sink()).await.expect_err("refused");

    ctrl.connect(profile(), sink()).await;
    await_connection(&ctrl).await;
    dry.fail_rekeys(false);
    let asked = dry.rekeyed_psks().len();
    tokio::time::sleep(Duration::from_secs(30)).await;
    ctrl.poll_renewal(sink()).await;

    assert_ne!(ctrl.state(), TunnelState::Failed);
    assert!(ctrl.orphaned.lock().await.is_none());
    assert_eq!(
        dry.rekeyed_psks().len(),
        asked,
        "the newer peer is left alone"
    );
}

/// A candidate not yet due is what the driver carries: it is not overwritten
/// by the older receipt, and leaves with the failed disconnection.
#[tokio::test(start_paused = true)]
async fn a_failed_disconnection_withdraws_a_tracked_candidate() {
    let (dry, ctrl) = refusing_to_go().await;
    let candidate = ClientProfile {
        preshared_key: secret(NEW_PSK),
        ..profile()
    };
    *ctrl.orphaned.lock().await = Some(OrphanedPsk::candidate(candidate));
    dry.fail_rekeys(true);
    ctrl.disconnect(sink()).await.expect_err("refused");
    assert!(ctrl
        .orphaned
        .lock()
        .await
        .as_ref()
        .is_some_and(|orphan| orphan.data_plane.preshared_key == secret(NEW_PSK)));

    dry.fail_rekeys(false);
    tokio::time::sleep(Duration::from_secs(30)).await;

    assert_only_unshared_keys(&dry);
    assert!(ctrl.orphaned.lock().await.is_none());
}

/// Cancelled while the adapter is being removed, the PSK stays tracked for the
/// next connection to give up.
#[tokio::test(start_paused = true)]
async fn a_disconnection_cancelled_during_down_keeps_the_psk_tracked() {
    let (dry, ctrl) = refusing_to_go().await;
    let gate = dry.hold_down();
    tokio::time::timeout(Duration::from_secs(1), ctrl.disconnect(sink()))
        .await
        .expect_err("held");
    drop(gate);

    let unresolvable = ClientProfile {
        endpoint: "no-such-gateway.invalid:51820".into(),
        ..profile()
    };
    ctrl.connect(unresolvable, sink()).await;
    await_connection(&ctrl).await;

    assert_only_unshared_keys(&dry);
}

/// The user asked for that candidate to go: a connection that then poses
/// nothing does not hand it back to its deadline.
#[tokio::test(start_paused = true)]
async fn a_pose_that_did_nothing_still_withdraws_a_candidate_left_behind() {
    let (dry, ctrl) = refusing_to_go().await;
    let candidate = ClientProfile {
        preshared_key: secret(NEW_PSK),
        ..profile()
    };
    *ctrl.orphaned.lock().await = Some(OrphanedPsk::candidate(candidate));
    dry.fail_rekeys(true);
    ctrl.disconnect(sink()).await.expect_err("refused");
    dry.refuse_before_posing();
    ctrl.connect(profile(), sink()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(ctrl.state(), TunnelState::Failed);

    dry.fail_rekeys(false);
    tokio::time::sleep(Duration::from_secs(30)).await;

    assert_only_unshared_keys(&dry);
    assert!(ctrl.orphaned.lock().await.is_none());
}
