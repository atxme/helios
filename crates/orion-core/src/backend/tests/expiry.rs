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

/// The single PSK the peer was re-registered with at the expiry: a key of its
/// own, neither a negotiated one nor the all-zero value WireGuard reads as
/// "no PSK".
fn assert_withdrawn(dry: &DryRunBackend) -> aether::SecretString {
    use base64::Engine as _;

    let mut rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 1, "one re-registration");
    let key = rekeyed
        .remove(0)
        .expect("a peer without a PSK would let the tunnel go on");
    assert!(key != aether::SecretString::new(OLD_PSK));
    assert!(key != aether::SecretString::new(NEW_PSK));
    let raw = base64::engine::general_purpose::STANDARD
        .decode(key.expose())
        .expect("a WireGuard key is base64");
    assert_eq!(raw.len(), 32);
    assert!(raw.iter().any(|byte| *byte != 0));
    key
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
    assert_eq!(lines_naming(&lines, "arrivé à échéance"), 1, "{lines:?}");
    // Neither released nor renegotiated; the adapter stays, the PSK does not.
    assert!(ctrl.to_release.lock().await.is_empty());
    let key = assert_withdrawn(dry);
    assert_eq!(
        lines_naming(&lines, key.expose()),
        0,
        "no secret in the log"
    );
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

#[tokio::test]
async fn an_expiry_while_up_takes_the_psk_off_the_data_plane() {
    let lifetime = u64::from(aether::key_negotiation::NEGOTIATED_PSK_LIFETIME_SECS);
    let (dry, ctrl, _loads) = holding_a_receipt(TunnelState::Up, lifetime).await;
    assert_expired_once(&dry, &ctrl, TunnelState::Up).await;
}

/// The expired receipt is no reason to give up: the driver still holds the
/// PSK until a re-registration succeeds.
#[tokio::test]
async fn a_withdrawal_that_fails_is_retried_on_the_next_tick() {
    let lifetime = u64::from(aether::key_negotiation::NEGOTIATED_PSK_LIFETIME_SECS);
    for state in [TunnelState::Up, TunnelState::Failed] {
        let (dry, ctrl, _loads) = holding_a_receipt(state, lifetime).await;
        dry.fail_rekeys(true);
        let (log, lines) = logging_sink();

        ctrl.poll_renewal(log.clone()).await;
        ctrl.poll_renewal(log.clone()).await;

        assert!(dry.rekeyed_psks().is_empty());
        assert_eq!(
            lines_naming(&lines, "n'a pas pu être confirmé"),
            1,
            "{lines:?}"
        );
        assert_eq!(lines_naming(&lines, "réinscription du pair refusée"), 1);

        dry.fail_rekeys(false);
        ctrl.poll_renewal(log.clone()).await;
        ctrl.poll_renewal(log).await;

        assert_withdrawn(&dry);
        assert_eq!(
            lines_naming(&lines, "PSK échu retiré du pilote"),
            1,
            "{lines:?}"
        );
    }
}

/// §12.5 still repairs the tunnel after the expiry: the renegotiation goes to
/// the public port, which needs no working tunnel.
#[tokio::test]
async fn an_expiry_while_up_is_followed_by_the_renegotiation_of_12_5() {
    let lifetime = u64::from(aether::key_negotiation::NEGOTIATED_PSK_LIFETIME_SECS);
    let (dry, ctrl, loads) = holding_a_receipt(TunnelState::Up, lifetime).await;
    // As on a real tunnel: no gateway holds the random key.
    dry.hold_handshakes();
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log.clone()).await;
    ctrl.poll_handshake(log).await;

    assert_eq!(lines_naming(&lines, "renégociation 1/3"), 1, "{lines:?}");
    assert_eq!(ctrl.state(), TunnelState::Connecting);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !loads.lock().unwrap().iter().any(|l| l.starts_with("load:")) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the negotiation on the public port starts");
    assert_withdrawn(&dry);
    assert!(ctrl.adapter_is_up());
}

/// The byte ceiling, reached on the peer the data plane currently has.
fn expire_by_volume(dry: &DryRunBackend) {
    dry.set_transfer_bytes(Some(aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT));
}

async fn until_rekeyed(dry: &DryRunBackend) {
    while dry.rekeyed_psks().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A key that is neither PSK of the test: what takes a peer off the air.
fn assert_unshared(key: Option<&Option<aether::SecretString>>) {
    let key = key.expect("one more re-registration");
    assert!(key.is_some(), "never without a PSK");
    assert!(
        *key != secret(OLD_PSK),
        "the expired PSK must not come back"
    );
    assert!(*key != secret(NEW_PSK), "the dead candidate must not stay");
}

/// The candidate of a renewal in flight is not overwritten by the expiry. The
/// renewal that then fails puts no expired PSK back: it takes the candidate,
/// which the gateway rolls back, off the driver.
#[tokio::test(start_paused = true)]
async fn an_expiry_during_a_renewal_that_fails_withdraws_the_candidate() {
    let (dry, ctrl, _loads) = holding_a_receipt(TunnelState::Up, 0).await;
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let current = ctrl.installed.lock().await.as_ref().unwrap().duplicate();
    dry.hold_handshakes();
    let renewal = tokio::spawn(async move {
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner())
            .await
            .map(|_| ())
    });
    until_rekeyed(&dry).await;
    expire_by_volume(&dry);
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;

    assert_eq!(lines_naming(&lines, "arrivé à échéance"), 1, "{lines:?}");
    assert_eq!(dry.rekeyed_psks(), vec![secret(NEW_PSK)]);

    assert!(renewal.await.unwrap().is_err(), "no handshake proved it");
    tokio::time::sleep(Duration::from_millis(50)).await;
    ctrl.poll_renewal(sink()).await;
    let rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 2, "one withdrawal");
    assert_unshared(rekeyed.get(1));
}

/// The same for a negotiation through the public port.
#[tokio::test(start_paused = true)]
async fn an_expiry_during_a_negotiation_that_fails_withdraws_the_candidate() {
    let (dry, ctrl, _loads) = holding_a_receipt(TunnelState::Up, 0).await;
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let previous = ctrl
        .installed
        .lock()
        .await
        .as_ref()
        .unwrap()
        .data_plane
        .duplicate();
    let candidate = ClientProfile {
        preshared_key: secret(NEW_PSK),
        ..profile()
    };
    let progress = Arc::new(NegotiationProgress::renewal());
    progress.replaces_the_psk_of(ctrl.installed.lock().await.as_ref());
    dry.hold_handshakes();
    let (posed, on_pose) = tokio::sync::oneshot::channel::<()>();
    let (release, resume) = tokio::sync::oneshot::channel::<()>();
    let run = Arc::clone(&progress);
    let data_plane = Arc::clone(&backend);
    let negotiation = tokio::spawn(async move {
        restoring_on_failure(
            &data_plane,
            previous,
            &sink(),
            owner(),
            Arc::clone(&run),
            async {
                pose_and_await_proof(
                    &data_plane,
                    &candidate,
                    &sink(),
                    &run,
                    Duration::from_millis(10),
                )
                .await
                .expect_err("no handshake proves the candidate");
                posed.send(()).unwrap();
                resume.await.unwrap();
                anyhow::bail!("negotiation failed")
            },
        )
        .await
    });
    on_pose.await.unwrap();
    // `pose_and_await_proof` poses with `up`: nothing was re-registered yet.
    expire_by_volume(&dry);
    let (log, lines) = logging_sink();

    ctrl.poll_renewal(log).await;

    assert_eq!(lines_naming(&lines, "arrivé à échéance"), 1, "{lines:?}");
    assert!(dry.rekeyed_psks().is_empty(), "the candidate stays");

    release.send(()).unwrap();
    assert!(negotiation.await.unwrap().is_err());
    tokio::time::sleep(Duration::from_millis(50)).await;
    ctrl.poll_renewal(sink()).await;
    let rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 1, "one withdrawal");
    assert_unshared(rekeyed.first());
}

/// A refused withdrawal of that candidate is retried by the expiry at every
/// tick.
#[tokio::test(start_paused = true)]
async fn a_refused_withdrawal_of_the_candidate_is_retried_by_the_expiry() {
    let (dry, ctrl, _loads) = holding_a_receipt(TunnelState::Up, 0).await;
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let current = ctrl.installed.lock().await.as_ref().unwrap().duplicate();
    dry.hold_handshakes();
    let renewal = tokio::spawn(async move {
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner())
            .await
            .map(|_| ())
    });
    until_rekeyed(&dry).await;
    expire_by_volume(&dry);
    ctrl.poll_renewal(sink()).await;
    dry.fail_rekeys(true);
    assert!(renewal.await.unwrap().is_err(), "no handshake proved it");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(dry.rekeyed_psks().len(), 1, "refused");

    dry.fail_rekeys(false);
    ctrl.poll_renewal(sink()).await;
    ctrl.poll_renewal(sink()).await;

    let rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 2, "one withdrawal");
    assert_unshared(rekeyed.get(1));
}

/// A rollback whose pose reaches the driver before it fails leaves the
/// previous PSK there: the expiry still takes it off.
#[tokio::test(start_paused = true)]
async fn an_expiry_removes_a_psk_restored_by_a_rollback_that_then_failed() {
    let (dry, ctrl, _loads) = holding_a_receipt(TunnelState::Up, 0).await;
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let current = ctrl.installed.lock().await.as_ref().unwrap().duplicate();
    dry.hold_handshakes();
    let renewal = tokio::spawn(async move {
        renew_slot(&backend, &current, pending(Ok(())), &sink(), owner())
            .await
            .map(|_| ())
    });
    until_rekeyed(&dry).await;
    dry.fail_routing_after_rekey(true);
    assert!(renewal.await.unwrap().is_err(), "no handshake proved it");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(dry.rekeyed_psks(), vec![secret(NEW_PSK), secret(OLD_PSK)]);
    dry.fail_routing_after_rekey(false);
    expire_by_volume(&dry);

    ctrl.poll_renewal(sink()).await;

    let rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 3, "the restored PSK is withdrawn");
    assert!(rekeyed[2].is_some());
    assert!(rekeyed[2] != secret(OLD_PSK) && rekeyed[2] != secret(NEW_PSK));
}
