//! D-104: the 100 % deadline of a negotiated PSK applies in every state that
//! holds its receipt, not only while the tunnel is up.

use super::*;

/// The states a tunnel holding a receipt can be left in besides `Up`: a
/// renegotiation in progress or without a handshake, and one given up.
const NOT_UP: [TunnelState; 2] = [TunnelState::Connecting, TunnelState::Failed];

/// A tunnel in `state` whose receipt was posed `age` seconds ago on the wall
/// clock, with an identity provider that records every load.
async fn holding_a_receipt(
    state: TunnelState,
    age: u64,
) -> (
    Arc<DryRunBackend>,
    VpnController,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let dry = Arc::new(DryRunBackend::default());
    dry.set_tunnel_mtu(Some(1200));
    let data_plane = ClientProfile {
        preshared_key: secret(OLD_PSK),
        ..profile()
    };
    dry.up(&data_plane, &sink()).await.unwrap();
    let loads: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(Arc::new(
        RecordingIdentityProvider {
            events: Arc::clone(&loads),
        },
    ));
    let mut pose = Pose::now();
    pose.wall -= Duration::from_secs(age);
    *ctrl.installed.lock().await = Some(InstalledNegotiation::posed(
        [7; 16],
        narrow_link_profile(),
        data_plane,
        Some(0),
        pose,
        Some("presented-at-the-negotiation".into()),
    ));
    *ctrl.state.write().unwrap() = state;
    (dry, ctrl, loads)
}

/// Three ticks of the engine's poll, then what an expiry leaves behind.
async fn assert_expired_once(dry: &DryRunBackend, ctrl: &VpnController, state: TunnelState) {
    let (log, lines) = logging_sink();
    for _ in 0..3 {
        ctrl.poll_renewal(log.clone()).await;
    }

    {
        let installed = ctrl.installed.lock().await;
        let receipt = installed
            .as_ref()
            .expect("the receipt still names the slot");
        assert!(receipt.expired, "{state:?}");
        assert!(receipt.data_plane.preshared_key.is_none(), "{state:?}");
        assert!(receipt.next_attempt.is_none(), "{state:?}");
    }
    assert_eq!(lines.lock().unwrap().len(), 1, "{state:?}: {lines:?}");
    assert_eq!(lines_naming(&lines, "arrivé à échéance"), 1);
    // Neither released, nor renegotiated, nor taken off the data plane.
    assert!(ctrl.to_release.lock().await.is_empty());
    assert!(dry.rekeyed_psks().is_empty());
    assert!(dry.adapter_is_up());
    assert!(!ctrl.renewing.load(Ordering::SeqCst));
    assert_eq!(ctrl.state(), state);
}

#[tokio::test]
async fn the_lifetime_expires_the_psk_of_a_tunnel_that_is_not_up() {
    for state in NOT_UP {
        let lifetime = u64::from(aether::key_negotiation::NEGOTIATED_PSK_LIFETIME_SECS);
        let (dry, ctrl, loads) = holding_a_receipt(state, lifetime).await;
        assert_expired_once(&dry, &ctrl, state).await;
        assert!(loads.lock().unwrap().is_empty(), "{loads:?}");
    }
}

#[tokio::test]
async fn the_volume_expires_the_psk_of_a_tunnel_that_is_not_up() {
    for state in NOT_UP {
        let (dry, ctrl, loads) = holding_a_receipt(state, 0).await;
        dry.set_transfer_bytes(Some(aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT));
        assert_expired_once(&dry, &ctrl, state).await;
        assert!(loads.lock().unwrap().is_empty(), "{loads:?}");
    }
}

/// Only the 100 % deadline leaves `Up`: at 80 % nothing is renewed, no identity
/// is read and the receipt keeps its PSK.
#[tokio::test]
async fn a_tunnel_that_is_not_up_renews_nothing_below_one_hundred_percent() {
    for state in NOT_UP {
        let due = aether::key_negotiation::psk_renewal_after_secs();
        let (dry, ctrl, loads) = holding_a_receipt(state, due).await;
        dry.set_transfer_bytes(Some(aether::key_negotiation::psk_renewal_after_bytes()));
        let (log, lines) = logging_sink();

        ctrl.poll_renewal(log).await;

        assert!(lines.lock().unwrap().is_empty(), "{state:?}: {lines:?}");
        assert!(loads.lock().unwrap().is_empty(), "{state:?}: {loads:?}");
        assert!(!ctrl.renewing.load(Ordering::SeqCst));
        assert!(dry.rekeyed_psks().is_empty());
        let installed = ctrl.installed.lock().await;
        let receipt = installed.as_ref().unwrap();
        assert!(!receipt.expired);
        assert!(receipt.data_plane.preshared_key.is_some());
        assert_eq!(receipt.failures, 0);
    }
}

/// A pause begun before a suspend is over after it: the next tick renews.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn a_pause_slept_through_does_not_delay_the_next_attempt() {
    let (_dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
    let mut before_the_suspend = Pose::now();
    before_the_suspend.boot = before_the_suspend
        .boot
        .and_then(|boot| boot.checked_sub(Duration::from_secs(60)));
    {
        let mut installed = ctrl.installed.lock().await;
        let receipt = installed.as_mut().unwrap();
        receipt.failures = 1;
        receipt.next_attempt = Some(renewal::Backoff::start(
            before_the_suspend,
            Duration::from_secs(60),
        ));
    }
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;

    assert_eq!(lines_naming(&lines, "port public"), 1, "{lines:?}");
}

/// A receipt that replaces the one the counters were read for, between that
/// reading and its use, is neither expired nor renewed on them: they are the
/// previous peer's.
#[tokio::test]
async fn a_receipt_replaced_meanwhile_is_not_judged_on_the_previous_counter() {
    for state in [
        TunnelState::Up,
        TunnelState::Connecting,
        TunnelState::Failed,
    ] {
        for counter in [
            aether::key_negotiation::psk_renewal_after_bytes(),
            aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT,
        ] {
            let (dry, ctrl) = due_on_a_tunnel_of_mtu(1200).await;
            *ctrl.state.write().unwrap() = state;
            dry.set_transfer_bytes(Some(counter));
            let installed = Arc::clone(&ctrl.installed);
            let replacement = InstalledNegotiation::new(
                [8; 16],
                narrow_link_profile(),
                ClientProfile {
                    preshared_key: secret(NEW_PSK),
                    ..profile()
                },
                Some(0),
            );
            dry.after_next_transfer_read(move || {
                *installed.try_lock().expect("the lock is not held") = Some(replacement);
            });
            let (log, lines) = logging_sink();

            ctrl.poll_renewal(log).await;

            assert!(lines.lock().unwrap().is_empty(), "{state:?}: {lines:?}");
            assert!(!ctrl.renewing.load(Ordering::SeqCst), "{state:?}");
            let installed = ctrl.installed.lock().await;
            let receipt = installed.as_ref().unwrap();
            assert_eq!(receipt.transaction_id, [8; 16]);
            assert!(!receipt.expired, "{state:?} {counter}");
            assert!(receipt.data_plane.preshared_key.is_some());
            assert_eq!(receipt.failures, 0);
        }
    }
}
