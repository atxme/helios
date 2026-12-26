//! D-114: `up` is reserved to the verified commit (spec §13 étape 9). A fresh
//! handshake alone promotes nothing while a negotiation runs.

use super::*;

fn stalling() -> (
    Arc<StallingOnceIdentityProvider>,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let events: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let provider = StallingOnceIdentityProvider {
        events: Arc::clone(&events),
        stalled: AtomicBool::new(false),
    };
    (Arc::new(provider), events)
}

async fn until_loading(events: &std::sync::Mutex<Vec<String>>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while events.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the negotiation reads its identity");
}

/// Poses a candidate as a negotiation does, leaving a handshake behind. The
/// sink is not the controller's: the simulation announces `Up` at the pose,
/// which a real data plane never does.
async fn handshake_of_a_candidate(dry: &DryRunBackend) {
    let candidate = ClientProfile {
        preshared_key: secret(NEW_PSK),
        ..profile()
    };
    dry.up(&candidate, &sink()).await.unwrap();
}

#[tokio::test]
async fn a_handshake_before_the_commit_does_not_announce_up() {
    let dry = Arc::new(DryRunBackend::default());
    let (identities, events) = stalling();
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(identities);

    ctrl.connect(negotiation_profile(), sink()).await;
    until_loading(&events).await;
    handshake_of_a_candidate(&dry).await;
    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Connecting);
}

#[tokio::test]
async fn a_renegotiation_on_the_public_port_is_not_announced_up_before_its_commit() {
    let (dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    let (identities, events) = stalling();
    let ctrl = ctrl.with_key_negotiation_identities(identities);

    ctrl.renew_now(sink()).await.unwrap();
    until_loading(&events).await;
    dry.set_handshake_age(Some(Duration::ZERO));
    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Connecting);
}

#[tokio::test]
async fn a_renewal_in_the_tunnel_is_not_announced_up_before_its_commit() {
    let (dry, ctrl) = due_on_a_tunnel_of_mtu(1420).await;
    let (identities, _events) = stalling();
    let ctrl = ctrl.with_key_negotiation_identities(identities);

    ctrl.renew_now(sink()).await.unwrap();
    // The tunnel had fallen back while the renewal waited.
    *ctrl.state.write().unwrap() = TunnelState::Connecting;
    dry.set_handshake_age(Some(Duration::ZERO));
    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Connecting);
}

/// A negotiation abandoned midway leaves nothing behind that would hold the
/// state down.
#[tokio::test]
async fn an_abandoned_negotiation_no_longer_holds_the_promotion_back() {
    let dry = Arc::new(DryRunBackend::default());
    let (identities, events) = stalling();
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(identities);
    ctrl.connect(negotiation_profile(), sink()).await;
    until_loading(&events).await;

    ctrl.disconnect(sink()).await.unwrap();
    *ctrl.state.write().unwrap() = TunnelState::Connecting;
    handshake_of_a_candidate(&dry).await;

    tokio::time::timeout(Duration::from_secs(5), async {
        while ctrl.state() != TunnelState::Up {
            tokio::task::yield_now().await;
            ctrl.poll_handshake(sink()).await;
        }
    })
    .await
    .expect("the cancelled task releases its hold");
}

/// A negotiation that fails ends in `Failed`, and the previous tunnel, still
/// named by a valid receipt, is `Up` again when its handshake returns.
#[tokio::test(start_paused = true)]
async fn a_failed_negotiation_releases_the_promotion() {
    let dry = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(Arc::new(
        FailingIdentityProvider {
            calls: std::sync::atomic::AtomicUsize::new(0),
            message: "identity store unavailable in this test",
        },
    ));
    let same = negotiation_profile();
    *ctrl.installed.lock().await = Some(InstalledNegotiation::new(
        [7; 16],
        same.duplicate(),
        profile(),
        None,
    ));
    dry.up(&profile(), &sink()).await.unwrap();

    ctrl.repair(same, sink()).await;
    await_connection(&ctrl).await;
    assert_eq!(ctrl.state(), TunnelState::Failed);
    handshake_of_a_candidate(&dry).await;
    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Up);
}

/// The retained receipt proves nothing once its PSK has expired.
#[tokio::test]
async fn an_expired_receipt_does_not_announce_up_after_a_failure() {
    let dry = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(dry.clone());
    let mut receipt = InstalledNegotiation::new([7; 16], profile(), profile(), None);
    receipt.expired = true;
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    dry.set_handshake_age(Some(Duration::ZERO));

    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Failed);
}

/// Nor does it bring `Failed` back up while another negotiation runs.
#[tokio::test]
async fn a_valid_receipt_does_not_announce_up_while_a_negotiation_runs() {
    let dry = Arc::new(DryRunBackend::default());
    let (identities, events) = stalling();
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(identities);
    let same = negotiation_profile();
    *ctrl.installed.lock().await = Some(InstalledNegotiation::new(
        [7; 16],
        same.duplicate(),
        profile(),
        None,
    ));
    ctrl.connect(same, sink()).await;
    until_loading(&events).await;
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    handshake_of_a_candidate(&dry).await;

    ctrl.poll_handshake(sink()).await;

    assert_eq!(ctrl.state(), TunnelState::Failed);
}

/// A PSK written in the profile involves no negotiation: unchanged.
#[tokio::test]
async fn a_static_psk_profile_comes_back_up_after_a_silence() {
    let dry = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(dry.clone());
    let with_psk = ClientProfile {
        preshared_key: secret(OLD_PSK),
        ..profile()
    };
    ctrl.connect(with_psk, sink()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    for (age, expected) in [
        (10, TunnelState::Up),
        (200, TunnelState::Connecting),
        (10, TunnelState::Up),
    ] {
        dry.set_handshake_age(Some(Duration::from_secs(age)));
        ctrl.poll_handshake(sink()).await;
        assert_eq!(ctrl.state(), expected, "handshake {age} s old");
    }
}
