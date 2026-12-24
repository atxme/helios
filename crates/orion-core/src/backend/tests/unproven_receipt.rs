//! D-120: a retained receipt brings `Failed` back to `Up` only while the
//! driver carries its PSK and its commit was verified (spec §13 étape 9).

use super::*;

/// A mounted tunnel holding the receipt of its committed PSK.
async fn holding_a_committed_receipt() -> (Arc<DryRunBackend>, VpnController) {
    let (dry, _backend, mut receipt) = mounted().await;
    // Only a negotiated profile is renegotiated (§12.5).
    receipt.profile = negotiation_profile();
    let ctrl = VpnController::new(dry.clone());
    *ctrl.installed.lock().await = Some(receipt);
    (dry, ctrl)
}

/// Poses a candidate over the retained receipt, as a negotiation does, and
/// reports whether the pose and its proof went through.
async fn pose_a_candidate(
    dry: &Arc<DryRunBackend>,
    ctrl: &VpnController,
    progress: &NegotiationProgress,
) -> bool {
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let candidate = ClientProfile {
        preshared_key: secret(NEW_PSK),
        ..profile()
    };
    progress.replaces_the_psk_of(ctrl.installed.lock().await.as_ref());
    pose_and_await_proof(
        &backend,
        &candidate,
        &sink(),
        progress,
        Duration::from_millis(10),
    )
    .await
    .is_ok()
}

/// The state once the failed negotiation is announced and a handshake is read.
async fn after_a_failure_with_a_fresh_handshake(
    dry: &DryRunBackend,
    ctrl: &VpnController,
) -> TunnelState {
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    dry.set_handshake_age(Some(Duration::ZERO));
    ctrl.poll_handshake(sink()).await;
    ctrl.state()
}

/// The gateway rolls the unconfirmed candidate back and the driver carries the
/// candidate's PSK: the old receipt proves nothing about it.
#[tokio::test(start_paused = true)]
async fn a_candidate_left_on_the_driver_keeps_the_tunnel_failed() {
    let (dry, ctrl) = holding_a_committed_receipt().await;
    assert!(pose_a_candidate(&dry, &ctrl, &NegotiationProgress::default()).await);

    let state = after_a_failure_with_a_fresh_handshake(&dry, &ctrl).await;

    // Not `Up`: renegotiated instead.
    assert_eq!(state, TunnelState::Connecting);
}

/// An `up` that fails may have posed the candidate already.
#[tokio::test(start_paused = true)]
async fn a_pose_that_failed_midway_keeps_the_tunnel_failed() {
    let (dry, ctrl) = holding_a_committed_receipt().await;
    dry.fail_routing_after_up();
    assert!(!pose_a_candidate(&dry, &ctrl, &NegotiationProgress::default()).await);

    let state = after_a_failure_with_a_fresh_handshake(&dry, &ctrl).await;

    assert_eq!(state, TunnelState::Connecting);
}

/// Once the previous PSK is put back, the old tunnel is the one the receipt
/// proves. A restore that reports a failure, even after its pose, proves
/// nothing: it cannot be told from one refused before it.
#[tokio::test(start_paused = true)]
async fn a_restored_psk_brings_the_tunnel_back_up() {
    for routing_fails in [false, true] {
        let (dry, ctrl) = holding_a_committed_receipt().await;
        let backend: Arc<dyn VpnBackend> = dry.clone();
        dry.fail_routing_after_rekey(routing_fails);
        let previous = ctrl
            .installed
            .lock()
            .await
            .as_ref()
            .unwrap()
            .data_plane
            .duplicate();
        let progress = Arc::new(NegotiationProgress::renewal());
        let outcome = restoring_on_failure(
            &backend,
            previous,
            &sink(),
            owner(),
            Arc::clone(&progress),
            async {
                assert!(pose_a_candidate(&dry, &ctrl, &progress).await);
                anyhow::bail!("failed before the confirmation")
            },
        )
        .await;
        assert!(outcome.is_err());
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(dry.rekeyed_psks(), vec![secret(OLD_PSK)]);

        let state = after_a_failure_with_a_fresh_handshake(&dry, &ctrl).await;

        let expected = if routing_fails {
            TunnelState::Connecting
        } else {
            TunnelState::Up
        };
        assert_eq!(state, expected, "routing fails: {routing_fails}");
    }
}

/// The confirmation left and its answer was lost: the receipt follows the
/// candidate, for the release and the expiry, but no commit was verified.
#[tokio::test]
async fn a_repointed_receipt_does_not_announce_up() {
    let (dry, ctrl) = holding_a_committed_receipt().await;
    repoint_to_candidate(
        &mut *ctrl.installed.lock().await,
        [7; 16],
        confirmed_attempt(),
        Some(0),
        &owner(),
    );

    let state = after_a_failure_with_a_fresh_handshake(&dry, &ctrl).await;

    assert_eq!(state, TunnelState::Connecting);
    assert_eq!(
        ctrl.installed
            .lock()
            .await
            .as_ref()
            .map(|receipt| receipt.transaction_id),
        Some([9; 16]),
        "the receipt still names the slot the gateway may have committed"
    );
}

/// A renewal in the tunnel whose confirmation went unanswered: the tunnel stays
/// `up`, but its receipt proves no `Up` after a later failure.
#[tokio::test]
async fn an_unconfirmed_renewal_does_not_announce_up_after_a_failure() {
    let (dry, backend, current) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    let outcome = renew_slot(
        &backend,
        &current,
        pending(Err("lost".into())),
        &sink(),
        owner(),
    )
    .await;
    let mut receipt = current;
    receipt.profile = negotiation_profile();
    *ctrl.installed.lock().await = Some(receipt);
    settle_renewal(&mut *ctrl.installed.lock().await, [7; 16], outcome, &sink());

    let state = after_a_failure_with_a_fresh_handshake(&dry, &ctrl).await;

    assert_eq!(state, TunnelState::Connecting);
}

/// A restore the backend refuses before any pose leaves the candidate on the
/// driver, after a public-port negotiation as after a renewal in the tunnel.
#[tokio::test(start_paused = true)]
async fn a_refused_restore_keeps_the_tunnel_from_being_announced_up() {
    // Public port: the candidate is posed with `up`.
    let (dry, ctrl) = holding_a_committed_receipt().await;
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let previous = ctrl
        .installed
        .lock()
        .await
        .as_ref()
        .unwrap()
        .data_plane
        .duplicate();
    let progress = Arc::new(NegotiationProgress::renewal());
    dry.fail_rekeys(true);
    let outcome = restoring_on_failure(
        &backend,
        previous,
        &sink(),
        owner(),
        Arc::clone(&progress),
        async {
            assert!(pose_a_candidate(&dry, &ctrl, &progress).await);
            anyhow::bail!("failed before the confirmation")
        },
    )
    .await;
    assert!(outcome.is_err());
    tokio::time::sleep(Duration::from_secs(60)).await;

    let state = after_a_failure_with_a_fresh_handshake(&dry, &ctrl).await;

    assert_eq!(state, TunnelState::Connecting, "public port");

    // In the tunnel: the candidate is posed with `rekey_peer`.
    let (dry, ctrl) = holding_a_committed_receipt().await;
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let current = ctrl.installed.lock().await.as_ref().unwrap().duplicate();
    dry.hold_handshakes();
    let renewal = tokio::spawn(async move {
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner())
            .await
            .map(|_| ())
    });
    while dry.rekeyed_psks().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    dry.fail_rekeys(true);
    assert!(renewal.await.unwrap().is_err(), "no handshake proved it");
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(dry.rekeyed_psks(), vec![secret(NEW_PSK)], "not restored");

    let state = after_a_failure_with_a_fresh_handshake(&dry, &ctrl).await;

    assert_eq!(state, TunnelState::Connecting, "in the tunnel");
}
