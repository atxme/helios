//! D-121 (3): a connection that gives up the previous receipt and then fails
//! leaves nothing of the previous PSK (§12.2): it goes with the adapter, or off
//! the driver when the adapter refuses to go.

use super::*;

/// A mounted negotiated tunnel holding its receipt, with identities that
/// always refuse.
async fn holding_a_previous_psk() -> (Arc<DryRunBackend>, VpnController) {
    let (dry, _backend, receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(Arc::new(
        FailingIdentityProvider {
            calls: std::sync::atomic::AtomicUsize::new(0),
            message: "identity store unavailable in this test",
        },
    ));
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Up;
    (dry, ctrl)
}

fn another_negotiated_profile() -> ClientProfile {
    ClientProfile {
        name: "another gateway".into(),
        ..negotiation_profile()
    }
}

/// A classic profile that fails before the backend is reached.
fn unresolvable_classic_profile() -> ClientProfile {
    ClientProfile {
        endpoint: "no-such-gateway.invalid:51820".into(),
        ..profile()
    }
}

/// One re-registration, under a key that is neither PSK of the test.
fn assert_previous_psk_withdrawn(dry: &DryRunBackend) {
    let rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 1, "one re-registration");
    assert!(rekeyed[0].is_some(), "never without a PSK");
    assert!(rekeyed[0] != secret(OLD_PSK));
    assert!(dry.adapter_is_up());
}

#[tokio::test(start_paused = true)]
async fn a_failed_switch_takes_the_previous_psk_away_with_the_adapter() {
    for next in [another_negotiated_profile(), unresolvable_classic_profile()] {
        let (dry, ctrl) = holding_a_previous_psk().await;

        ctrl.connect(next, sink()).await;
        await_connection(&ctrl).await;
        ctrl.poll_renewal(sink()).await;

        assert_eq!(ctrl.state(), TunnelState::Failed);
        assert!(!dry.adapter_is_up());
        assert!(ctrl.orphaned.lock().await.is_none());
        assert!(dry.rekeyed_psks().is_empty(), "no peer left to withdraw");
    }
}

/// Nothing was posed and the adapter refuses to go: the previous PSK, still on
/// it, is withdrawn.
#[tokio::test(start_paused = true)]
async fn a_failed_switch_withdraws_the_previous_psk_from_an_adapter_that_stays() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    dry.refuse_down(true);

    ctrl.connect(unresolvable_classic_profile(), sink()).await;
    await_connection(&ctrl).await;

    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert_previous_psk_withdrawn(&dry);
    ctrl.poll_renewal(sink()).await;
    assert_previous_psk_withdrawn(&dry);
}

/// A switch holds the new profile's traffic first, which replaces the previous
/// peer: its PSK is gone before the next negotiation starts.
#[tokio::test]
async fn a_switch_replaces_the_previous_psk_before_it_negotiates() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    let events: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let ctrl = ctrl.with_key_negotiation_identities(Arc::new(StallingOnceIdentityProvider {
        events: Arc::clone(&events),
        stalled: AtomicBool::new(false),
    }));

    ctrl.connect(another_negotiated_profile(), sink()).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while events.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the connection task runs");
    ctrl.poll_renewal(sink()).await;

    assert_eq!(dry.held().len(), 1);
    assert!(dry.held()[0].preshared_key != secret(OLD_PSK));
    assert!(ctrl.orphaned.lock().await.is_none());
    assert!(dry.rekeyed_psks().is_empty());
}

/// A connection cancelled midway hands the previous PSK over to the next one.
#[tokio::test(start_paused = true)]
async fn a_cancelled_switch_leaves_the_previous_psk_to_the_next_failure() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    dry.refuse_down(true);

    ctrl.connect(another_negotiated_profile(), sink()).await;
    ctrl.connect(unresolvable_classic_profile(), sink()).await;
    await_connection(&ctrl).await;

    assert_previous_psk_withdrawn(&dry);
}

#[tokio::test(start_paused = true)]
async fn a_refused_withdrawal_is_retried_until_it_goes_through() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    dry.refuse_down(true);
    dry.fail_rekeys(true);
    let (log, lines) = logging_sink();

    ctrl.connect(unresolvable_classic_profile(), log.clone())
        .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    ctrl.poll_renewal(log.clone()).await;
    assert!(dry.rekeyed_psks().is_empty());
    assert_eq!(
        lines_naming(&lines, "précédente est non confirmé"),
        1,
        "{lines:?}"
    );

    dry.fail_rekeys(false);
    ctrl.poll_renewal(log.clone()).await;
    ctrl.poll_renewal(log).await;

    assert_previous_psk_withdrawn(&dry);
}

/// Once something else was posed, or the adapter went down, the previous peer
/// is never registered again: it would take the routes of the newer one.
#[tokio::test(start_paused = true)]
async fn nothing_is_withdrawn_after_a_newer_mount_or_a_disconnection() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    ctrl.connect(profile(), sink()).await;
    await_connection(&ctrl).await;
    ctrl.connect(unresolvable_classic_profile(), sink()).await;
    await_connection(&ctrl).await;
    ctrl.poll_renewal(sink()).await;
    assert!(dry.rekeyed_psks().is_empty());

    let (dry, ctrl) = holding_a_previous_psk().await;
    dry.fail_rekeys(true);
    ctrl.connect(another_negotiated_profile(), sink()).await;
    await_connection(&ctrl).await;
    dry.fail_rekeys(false);
    ctrl.disconnect(sink()).await.unwrap();
    dry.up(&profile(), &sink()).await.unwrap();
    ctrl.poll_renewal(sink()).await;
    assert!(dry.rekeyed_psks().is_empty());
}

/// The candidate of a negotiation empties the slot, as a classic mount does.
#[tokio::test(start_paused = true)]
async fn a_negotiated_pose_ends_the_claim_on_the_previous_psk() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    ctrl.teardown().give_up_receipt().await;
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let candidate = ClientProfile {
        preshared_key: secret(NEW_PSK),
        ..profile()
    };
    pose_and_await_proof(
        &backend,
        &candidate,
        &sink(),
        &NegotiationProgress::over(Arc::clone(&ctrl.orphaned)),
        Duration::from_millis(10),
    )
    .await
    .unwrap();

    ctrl.poll_renewal(sink()).await;

    assert!(dry.rekeyed_psks().is_empty());
}

/// A new connection ends the withdrawal a failed one still owed: it replaces
/// the peer itself.
#[tokio::test(start_paused = true)]
async fn a_new_connection_ends_a_withdrawal_still_due() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    dry.refuse_down(true);
    dry.fail_rekeys(true);
    ctrl.connect(unresolvable_classic_profile(), sink()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(ctrl.orphaned.lock().await.is_some(), "a withdrawal is due");
    let events: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let ctrl = ctrl.with_key_negotiation_identities(Arc::new(StallingOnceIdentityProvider {
        events: Arc::clone(&events),
        stalled: AtomicBool::new(false),
    }));
    ctrl.connect(another_negotiated_profile(), sink()).await;
    tokio::task::yield_now().await;
    dry.fail_rekeys(false);

    ctrl.poll_renewal(sink()).await;

    assert!(dry.rekeyed_psks().is_empty());
}

/// An `ml_kem` candidate as the data plane receives it, its pinned gateway
/// certificate valid.
fn candidate() -> ClientProfile {
    ClientProfile {
        preshared_key: secret(NEW_PSK),
        preshared_key_is_negotiated: true,
        ..test_gateway::serve_a_gateway().0
    }
}

/// A candidate posed by a connection, which no handshake ever proves.
async fn pose_an_unproven_candidate(
    dry: &Arc<DryRunBackend>,
    ctrl: &VpnController,
    profile: ClientProfile,
) {
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let data_plane = ClientProfile {
        endpoint: "127.0.0.1:51820".into(),
        ..profile
    };
    dry.hold_handshakes();
    let failure = pose_and_await_proof(
        &backend,
        &data_plane,
        &sink(),
        &NegotiationProgress::over(Arc::clone(&ctrl.orphaned)),
        Duration::from_millis(10),
    )
    .await
    .expect_err("no handshake proves it");
    assert!(
        failure.to_string().contains("no WireGuard handshake"),
        "the candidate reached the data plane: {failure:#}"
    );
}

/// Makes the tracked candidate as old as a PSK may get.
async fn age_out_the_candidate(ctrl: &VpnController) {
    let mut pose = Pose::now();
    pose.wall -= Duration::from_secs(aether::key_negotiation::NEGOTIATED_PSK_LIFETIME_SECS.into());
    ctrl.orphaned
        .lock()
        .await
        .as_mut()
        .expect("the candidate is tracked")
        .ageing = Some(renewal::RenewalClock::start(pose, None));
}

/// D-132: a candidate no receipt holds gets its own deadline, from its pose.
/// Not withdrawn at once: the gateway may have committed it.
#[tokio::test(start_paused = true)]
async fn a_candidate_without_a_receipt_is_withdrawn_at_its_deadline() {
    let (dry, _backend, _receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    pose_an_unproven_candidate(&dry, &ctrl, candidate()).await;

    ctrl.poll_renewal(sink()).await;
    assert!(dry.rekeyed_psks().is_empty(), "not before its deadline");

    age_out_the_candidate(&ctrl).await;
    ctrl.poll_renewal(sink()).await;
    ctrl.poll_renewal(sink()).await;

    let rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 1, "one re-registration");
    assert!(rekeyed[0].is_some(), "never without a PSK");
    assert!(rekeyed[0] != secret(NEW_PSK));
    assert!(dry.adapter_is_up());
}

/// A later repair failing before any pose neither hurries that deadline nor
/// replaces the candidate by the peer of an older receipt.
#[tokio::test(start_paused = true)]
async fn a_failed_repair_leaves_the_candidate_to_its_deadline() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    pose_an_unproven_candidate(&dry, &ctrl, candidate()).await;
    let same = ClientProfile {
        name: profile().name,
        ..negotiation_profile()
    };

    ctrl.repair(same, sink()).await;
    await_connection(&ctrl).await;
    ctrl.poll_renewal(sink()).await;

    assert!(dry.rekeyed_psks().is_empty());
    let orphaned = ctrl.orphaned.lock().await;
    assert!(orphaned
        .as_ref()
        .is_some_and(|orphan| orphan.ageing.is_some()));
}

/// A `static_psk` candidate is the operator's configured key: nothing ages it.
#[tokio::test(start_paused = true)]
async fn a_static_candidate_is_not_aged() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    let mut fixed = candidate();
    fixed.preshared_key_is_negotiated = false;
    if let Some(settings) = fixed.key_negotiation.as_mut() {
        settings.mode = aether::key_negotiation::ProtectionMode::StaticPsk;
        settings.minimum_mode = aether::key_negotiation::ProtectionMode::StaticPsk;
    }

    pose_an_unproven_candidate(&dry, &ctrl, fixed).await;

    assert!(ctrl.orphaned.lock().await.is_none());
}

// D-145: an `up` that posed nothing leaves the previous peer on the driver.

/// The previous receipt given up, with nothing posed since: its PSK is
/// tracked, not yet due.
async fn tracking_the_previous_psk() -> (Arc<DryRunBackend>, VpnController) {
    let (dry, ctrl) = holding_a_previous_psk().await;
    ctrl.teardown().give_up_receipt().await;
    (dry, ctrl)
}

/// A candidate of either negotiated mode, as the data plane receives it.
fn candidate_of(mode: aether::key_negotiation::ProtectionMode) -> ClientProfile {
    let mut candidate = ClientProfile {
        endpoint: "127.0.0.1:51820".into(),
        ..candidate()
    };
    candidate.preshared_key_is_negotiated = mode == aether::key_negotiation::ProtectionMode::MlKem;
    if let Some(settings) = candidate.key_negotiation.as_mut() {
        settings.mode = mode;
        settings.minimum_mode = mode;
    }
    candidate
}

const NEGOTIATED_MODES: [aether::key_negotiation::ProtectionMode; 2] = [
    aether::key_negotiation::ProtectionMode::StaticPsk,
    aether::key_negotiation::ProtectionMode::MlKem,
];

async fn pose(
    dry: &Arc<DryRunBackend>,
    ctrl: &VpnController,
    candidate: &ClientProfile,
) -> anyhow::Result<Pose> {
    let backend: Arc<dyn VpnBackend> = dry.clone();
    pose_and_await_proof(
        &backend,
        candidate,
        &sink(),
        &NegotiationProgress::over(Arc::clone(&ctrl.orphaned)),
        Duration::from_millis(10),
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn a_classic_mount_that_posed_nothing_withdraws_the_previous_psk() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    dry.refuse_before_posing();
    dry.refuse_down(true);

    ctrl.connect(profile(), sink()).await;
    await_connection(&ctrl).await;

    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert_previous_psk_withdrawn(&dry);
    ctrl.poll_renewal(sink()).await;
    assert_previous_psk_withdrawn(&dry);
}

/// The same when the traffic could not be held at any attempt.
#[tokio::test(start_paused = true)]
async fn a_negotiated_mount_that_posed_nothing_withdraws_the_previous_psk() {
    let (next, identities) = test_gateway::serve_a_gateway();
    let (dry, ctrl) = holding_a_previous_psk().await;
    let ctrl = ctrl.with_key_negotiation_identities(identities);
    dry.refuse_hold(true);
    dry.refuse_down(true);

    ctrl.connect(
        ClientProfile {
            name: "another gateway".into(),
            ..next
        },
        sink(),
    )
    .await;
    await_connection(&ctrl).await;

    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert_previous_psk_withdrawn(&dry);
    assert!(ctrl.orphaned.lock().await.is_none());
}

/// A refused candidate, of either mode, leaves the previous entry as it was:
/// not due yet, and withdrawn once the connection ends without a pose.
#[tokio::test(start_paused = true)]
async fn a_refused_pose_keeps_the_previous_psk_tracked() {
    for mode in NEGOTIATED_MODES {
        let (dry, ctrl) = tracking_the_previous_psk().await;
        dry.refuse_before_posing();

        pose(&dry, &ctrl, &candidate_of(mode))
            .await
            .expect_err("refused");

        assert!(
            ctrl.orphaned.lock().await.as_ref().is_some_and(|orphan| {
                orphan.ageing.is_none() && orphan.data_plane.preshared_key == secret(OLD_PSK)
            }),
            "{mode:?}"
        );
        ctrl.poll_renewal(sink()).await;
        assert!(
            dry.rekeyed_psks().is_empty(),
            "not before the connection ends"
        );

        dry.refuse_down(true);
        ctrl.connect(unresolvable_classic_profile(), sink()).await;
        await_connection(&ctrl).await;
        assert_previous_psk_withdrawn(&dry);
    }
}

/// Any other failure may follow a pose made in part: the previous peer is
/// never registered again, it would take the routes of the newer one.
#[tokio::test(start_paused = true)]
async fn an_ordinary_failure_never_brings_the_previous_peer_back() {
    let (dry, ctrl) = holding_a_previous_psk().await;
    dry.fail_routing_after_up();
    ctrl.connect(profile(), sink()).await;
    await_connection(&ctrl).await;
    ctrl.connect(unresolvable_classic_profile(), sink()).await;
    await_connection(&ctrl).await;
    ctrl.poll_renewal(sink()).await;
    assert!(dry.rekeyed_psks().is_empty());

    for mode in NEGOTIATED_MODES {
        let (dry, ctrl) = tracking_the_previous_psk().await;
        dry.fail_routing_after_up();
        pose(&dry, &ctrl, &candidate_of(mode))
            .await
            .expect_err("refused");
        ctrl.connect(unresolvable_classic_profile(), sink()).await;
        await_connection(&ctrl).await;
        ctrl.poll_renewal(sink()).await;
        assert!(dry.rekeyed_psks().is_empty(), "{mode:?}");
    }
}

/// Cancelled during `up`, nothing says what reached the driver: the entry was
/// taken out of the slot, which stays held until the answer.
#[tokio::test(start_paused = true)]
async fn a_mount_cancelled_during_up_does_not_bring_the_previous_peer_back() {
    let (mut dry, backend, receipt) = mounted().await;
    drop(backend);
    Arc::get_mut(&mut dry).expect("only handle").negotiate_delay = Duration::from_secs(3_600);
    let ctrl = VpnController::new(dry.clone());
    *ctrl.installed.lock().await = Some(receipt);
    dry.refuse_before_posing();

    ctrl.connect(profile(), sink()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(ctrl.orphaned.try_lock().is_err(), "held while `up` runs");
    ctrl.connect(unresolvable_classic_profile(), sink()).await;
    await_connection(&ctrl).await;
    ctrl.poll_renewal(sink()).await;

    assert!(dry.rekeyed_psks().is_empty());
}

/// The same profile keeps its receipt, which ages as before.
#[tokio::test]
async fn a_refused_reconnection_of_the_same_profile_still_ages_its_receipt() {
    let (next, identities) = test_gateway::serve_a_gateway();
    let (dry, _backend, mut receipt) = mounted().await;
    receipt.profile.name = next.name.clone();
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(identities);
    *ctrl.installed.lock().await = Some(receipt);
    dry.refuse_before_posing();

    ctrl.repair(next, sink()).await;
    await_connection(&ctrl).await;

    assert!(ctrl.orphaned.lock().await.is_none());
    assert!(dry.rekeyed_psks().is_empty());
    let mut pose = Pose::now();
    pose.wall -= Duration::from_secs(aether::key_negotiation::NEGOTIATED_PSK_LIFETIME_SECS.into());
    ctrl.installed
        .lock()
        .await
        .as_mut()
        .expect("the receipt is kept")
        .clock = renewal::RenewalClock::start(pose, None);
    ctrl.poll_renewal(sink()).await;
    assert_eq!(dry.rekeyed_psks().len(), 1, "withdrawn at its deadline");
}

// D-154: an `up` that posed nothing gives the receipt back what it could prove.

/// A receipt of the gateway profile, whose negotiated reconnections stop at a
/// pose that posed nothing once the backend is told to.
async fn holding_a_receipt_of_the_same_profile(
    verified: bool,
) -> (Arc<DryRunBackend>, VpnController, ClientProfile) {
    let (next, identities) = test_gateway::serve_a_gateway();
    let (dry, _backend, mut receipt) = mounted().await;
    receipt.profile.name = next.name.clone();
    receipt.commit_verified = verified;
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(identities);
    *ctrl.installed.lock().await = Some(receipt);
    (dry, ctrl, next)
}

async fn poll_on_a_fresh_handshake(dry: &DryRunBackend, ctrl: &VpnController) {
    dry.set_handshake_age(Some(Duration::ZERO));
    ctrl.poll_handshake(sink()).await;
}

#[tokio::test]
async fn a_reconnection_that_posed_nothing_leaves_the_tunnel_up() {
    let (dry, ctrl, next) = holding_a_receipt_of_the_same_profile(true).await;
    dry.refuse_before_posing();
    ctrl.repair(next, sink()).await;
    await_connection(&ctrl).await;
    assert_eq!(ctrl.state(), TunnelState::Failed);

    poll_on_a_fresh_handshake(&dry, &ctrl).await;

    assert_eq!(ctrl.state(), TunnelState::Up);
    assert!(ctrl
        .task
        .lock()
        .await
        .as_ref()
        .is_none_or(|task| task.is_finished()));
}

/// The first reconnection may have posed its candidate in part: the second,
/// which posed nothing, says nothing about what the driver carries.
#[tokio::test]
async fn a_pose_made_in_part_still_asks_for_a_repair() {
    let (dry, ctrl, next) = holding_a_receipt_of_the_same_profile(true).await;
    dry.fail_routing_after_up();
    ctrl.repair(next.duplicate(), sink()).await;
    await_connection(&ctrl).await;
    dry.refuse_before_posing();
    ctrl.repair(next, sink()).await;
    await_connection(&ctrl).await;

    poll_on_a_fresh_handshake(&dry, &ctrl).await;

    assert_ne!(ctrl.state(), TunnelState::Up);
}

#[tokio::test]
async fn a_pose_that_did_nothing_proves_no_unverified_receipt() {
    let (dry, ctrl, next) = holding_a_receipt_of_the_same_profile(false).await;
    dry.refuse_before_posing();
    ctrl.repair(next, sink()).await;
    await_connection(&ctrl).await;

    poll_on_a_fresh_handshake(&dry, &ctrl).await;

    assert_ne!(ctrl.state(), TunnelState::Up);
}

/// The closing message of an abandoned negotiation speaks of a PSK left posed
/// only when a pose may have reached the driver.
#[tokio::test]
async fn an_abandoned_negotiation_claims_no_psk_it_did_not_pose() {
    for posed_in_part in [false, true] {
        let (dry, ctrl, next) = holding_a_receipt_of_the_same_profile(true).await;
        if posed_in_part {
            dry.fail_routing_after_up();
        } else {
            dry.refuse_before_posing();
        }
        let (log, lines) = logging_sink();

        ctrl.repair(next, log).await;
        await_connection(&ctrl).await;

        let claims = lines_naming(&lines, "reste posé côté client");
        assert_eq!(claims, usize::from(posed_in_part), "{posed_in_part}");
        let denials = lines_naming(&lines, "Aucun PSK de cette connexion");
        assert_eq!(denials, usize::from(!posed_in_part), "{posed_in_part}");
    }
}
