//! D-134: the §12.5 repair the poll starts is ordered against a connection or
//! a disconnection the user asks for at the same moment, which wins.

use super::*;

/// A failed tunnel whose receipt proves nothing: the next poll repairs it.
async fn repairable() -> (Arc<DryRunBackend>, VpnController) {
    let (dry, _backend, mut receipt) = mounted().await;
    receipt.profile = negotiation_profile();
    receipt.commit_verified = false;
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(Arc::new(
        FailingIdentityProvider {
            calls: std::sync::atomic::AtomicUsize::new(0),
            message: "identity store unavailable in this test",
        },
    ));
    *ctrl.installed.lock().await = Some(receipt);
    *ctrl.state.write().unwrap() = TunnelState::Failed;
    dry.set_handshake_age(None);
    (dry, ctrl)
}

/// Holding the orphan slot suspends a `connect` halfway: after it took the
/// data plane over, before its task exists.
#[tokio::test]
async fn a_disconnection_cancels_the_repair_it_interrupts() {
    let (dry, ctrl) = repairable().await;
    let gate = ctrl.orphaned.lock().await;

    let ((), disconnected, ()) = tokio::join!(
        ctrl.poll_handshake(sink()),
        ctrl.disconnect(sink()),
        async move { drop(gate) },
    );
    disconnected.expect("disconnect");

    assert!(ctrl.task.lock().await.is_none(), "the repair outlived it");
    assert_eq!(ctrl.negotiations.load(Ordering::SeqCst), 0);
    assert_eq!(ctrl.state(), TunnelState::Down);
    assert!(!dry.adapter_is_up());
}

#[tokio::test]
async fn a_connection_to_another_profile_replaces_the_repair() {
    let (_dry, ctrl) = repairable().await;
    let mut other = negotiation_profile();
    other.name = "other".into();
    let gate = ctrl.orphaned.lock().await;

    tokio::join!(
        ctrl.poll_handshake(sink()),
        ctrl.connect(other, sink()),
        async move { drop(gate) },
    );

    assert_eq!(
        ctrl.negotiations.load(Ordering::SeqCst),
        1,
        "only the user's connection negotiates"
    );
    assert_eq!(ctrl.mounted_profile().await.as_deref(), Some("other"));
}

/// The user's connection has begun: the poll decides nothing over it.
#[tokio::test]
async fn a_poll_during_a_connection_starts_no_repair() {
    let (_dry, ctrl) = repairable().await;
    let gate = ctrl.orphaned.lock().await;

    tokio::join!(
        ctrl.connect(negotiation_profile(), sink()),
        ctrl.poll_handshake(sink()),
        async move { drop(gate) },
    );

    assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
    assert_eq!(ctrl.negotiations.load(Ordering::SeqCst), 1);
}

/// The lock is held until the adapter is down: a poll during the unmount
/// decides and announces nothing.
#[tokio::test]
async fn a_poll_while_the_adapter_is_unmounting_does_nothing() {
    let (dry, ctrl) = repairable().await;
    *ctrl.state.write().unwrap() = TunnelState::Up;
    let gate = dry.hold_down();
    let (log, lines) = logging_sink();

    let (disconnected, ()) = tokio::join!(ctrl.disconnect(sink()), async {
        ctrl.poll_handshake(log).await;
        assert!(lines.lock().unwrap().is_empty(), "{lines:?}");
        assert_eq!(ctrl.state(), TunnelState::Up);
        assert!(ctrl.task.try_lock().is_err(), "held during the unmount");
        drop(gate);
    });
    disconnected.expect("disconnect");

    assert!(ctrl.task.lock().await.is_none());
    assert!(!dry.adapter_is_up());
    assert_eq!(ctrl.state(), TunnelState::Down);
}

/// A caller cancelled while waiting for one aborted task leaves none running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_disconnection_leaves_no_task_running() {
    let ctrl = VpnController::new(Arc::new(DryRunBackend::default()));
    let (started, running) = tokio::sync::oneshot::channel();
    *ctrl.renewal_task.lock().await = Some(tokio::spawn(async move {
        started.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
    }));
    let (alive, ended) = tokio::sync::oneshot::channel::<()>();
    *ctrl.task.lock().await = Some(tokio::spawn(async move {
        let _alive = alive;
        std::future::pending::<()>().await;
    }));
    running.await.unwrap();

    tokio::time::timeout(Duration::from_millis(50), ctrl.disconnect(sink()))
        .await
        .expect_err("still waiting for the first task");

    tokio::time::timeout(Duration::from_secs(2), ended)
        .await
        .expect("the second task was aborted")
        .expect_err("it never completes");
}

/// An aborted task runs on until its next suspension point: the data plane is
/// the caller's only once it has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disconnection_waits_for_the_task_it_aborts() {
    let dry = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(dry);
    let ended = Arc::new(AtomicBool::new(false));
    let (started, running) = tokio::sync::oneshot::channel();
    let writer = Arc::clone(&ended);
    *ctrl.task.lock().await = Some(tokio::spawn(async move {
        started.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        writer.store(true, Ordering::SeqCst);
    }));
    running.await.unwrap();

    ctrl.disconnect(sink()).await.expect("disconnect");

    assert!(ended.load(Ordering::SeqCst));
}
