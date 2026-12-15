//! D-37: Orion renegotiates its PSK as soon as a renewed client identity
//! becomes the one it would present, instead of waiting for the next
//! scheduled renewal.
//!
//! The provider below makes the presented identity observable, which the
//! backend tests' no-op provider cannot: it keeps an active identity and an
//! optional next one, and records what each negotiation would have presented.

use super::*;
use std::sync::atomic::AtomicUsize;

const OLD_IDENTITY: &str = "fingerprint-of-the-active-leaf";
const NEW_IDENTITY: &str = "fingerprint-of-the-renewed-leaf";

#[derive(Default)]
struct Identities {
    /// The renewed identity, once committed.
    committed: bool,
    /// `activation_at` has been reached.
    active: bool,
    /// The user selected the outgoing identity back during the overlap.
    rolled_back: bool,
    /// What each negotiation presented, in order.
    presented: Vec<String>,
}

#[derive(Default)]
struct ActivationProvider {
    state: std::sync::Mutex<Identities>,
    reads: AtomicUsize,
}

impl ActivationProvider {
    fn would_present(state: &Identities) -> String {
        if state.committed && state.active && !state.rolled_back {
            NEW_IDENTITY.into()
        } else {
            OLD_IDENTITY.into()
        }
    }

    fn commit_next(&self) {
        self.state.lock().unwrap().committed = true;
    }

    fn reach_activation(&self) {
        self.state.lock().unwrap().active = true;
    }

    fn roll_back(&self) {
        self.state.lock().unwrap().rolled_back = true;
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn presented(&self) -> Vec<String> {
        self.state.lock().unwrap().presented.clone()
    }
}

#[async_trait::async_trait]
impl crate::key_negotiation::IdentityProvider for ActivationProvider {
    /// What the protected store does on a negotiation: promote what is due,
    /// after which the identity loaded is the one that is presented.
    async fn prepare_for_profile(&self, _profile: &ClientProfile) -> anyhow::Result<()> {
        let mut state = self.state.lock().unwrap();
        let presented = Self::would_present(&state);
        state.presented.push(presented);
        Ok(())
    }

    async fn load(
        &self,
        _identity: &str,
    ) -> anyhow::Result<crate::key_negotiation::ClientIdentity> {
        anyhow::bail!("no gateway to negotiate with in this test")
    }

    async fn presented_client_pq_fingerprint(
        &self,
        _profile: &ClientProfile,
        _now_unix: u64,
    ) -> anyhow::Result<Option<String>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(Some(Self::would_present(&self.state.lock().unwrap())))
    }
}

struct Tunnel {
    dry: Arc<DryRunBackend>,
    backend: Arc<dyn VpnBackend>,
    provider: Arc<ActivationProvider>,
    ctrl: VpnController,
}

/// A negotiated tunnel up on `tunnel_mtu`, whose receipt records that the
/// active identity was presented. Nothing is due on the 80 % clocks.
async fn tunnel_presenting_the_active_identity(tunnel_mtu: u32) -> Tunnel {
    let mut instant = DryRunBackend::default();
    instant.negotiate_delay = Duration::ZERO;
    let dry = Arc::new(instant);
    dry.set_tunnel_mtu(Some(tunnel_mtu));
    let backend: Arc<dyn VpnBackend> = dry.clone();
    let data_plane = ClientProfile {
        preshared_key: secret(OLD_PSK),
        ..profile()
    };
    backend.up(&data_plane, &sink()).await.unwrap();
    let provider = Arc::new(ActivationProvider::default());
    let ctrl = VpnController::new(dry.clone()).with_key_negotiation_identities(provider.clone());
    *ctrl.installed.lock().await = Some(InstalledNegotiation::posed(
        [7; 16],
        narrow_link_profile(),
        data_plane,
        Some(0),
        Pose::now(),
        Some(OLD_IDENTITY.into()),
    ));
    *ctrl.state.write().unwrap() = TunnelState::Up;
    Tunnel {
        dry,
        backend,
        provider,
        ctrl,
    }
}

/// One tick of the engine's poll, a minute later than the previous one.
async fn tick_after_a_minute(ctrl: &VpnController, sink: &EventSink) {
    tokio::time::advance(Duration::from_secs(61)).await;
    ctrl.poll_renewal(sink.clone()).await;
    // Lets the renewal task the tick may have spawned say why it started.
    tokio::task::yield_now().await;
}

/// Waits for the renewal in flight to end.
async fn until_idle(ctrl: &VpnController) {
    for _ in 0..500 {
        if !ctrl.renewing.load(Ordering::SeqCst) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the renewal never ended");
}

fn started(lines: &Arc<std::sync::Mutex<Vec<String>>>) -> usize {
    lines_naming(lines, "déclenché")
}

fn by_activation(lines: &Arc<std::sync::Mutex<Vec<String>>>) -> usize {
    lines_naming(lines, "changement de l'identité cliente présentée")
}

/// The renewed identity is committed after the receipt was installed; once it
/// is the one presented, one renewal starts, presents it, and the receipt it
/// leaves records it, so nothing starts again.
#[tokio::test(start_paused = true)]
async fn an_identity_committed_after_the_receipt_triggers_one_renewal_at_activation() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    let (log, lines) = logging_sink();

    tunnel.ctrl.poll_renewal(log.clone()).await;
    tunnel.provider.commit_next();
    tick_after_a_minute(&tunnel.ctrl, &log).await;
    assert_eq!(
        started(&lines),
        0,
        "committed, but not yet the presented one"
    );

    tunnel.provider.reach_activation();
    tick_after_a_minute(&tunnel.ctrl, &log).await;
    assert_eq!(by_activation(&lines), 1, "{:?}", lines.lock().unwrap());
    until_idle(&tunnel.ctrl).await;
    assert_eq!(
        tunnel.provider.presented().last().map(String::as_str),
        Some(NEW_IDENTITY),
        "the renewal presents the renewed identity"
    );

    // What a committed renewal leaves: a receipt naming the renewed identity.
    let current = tunnel.ctrl.installed.lock().await.take().unwrap();
    let renewed = committed(
        renew_slot(
            &tunnel.backend,
            &current,
            Box::new(FakePending {
                psk: aether::SecretString::new(NEW_PSK),
                presented: Some(NEW_IDENTITY.into()),
                confirm: Ok(()),
                hang: false,
            }),
            &sink(),
            owner(),
        )
        .await
        .unwrap(),
    );
    assert_eq!(renewed.presented_client_pq.as_deref(), Some(NEW_IDENTITY));
    *tunnel.ctrl.installed.lock().await = Some(renewed);

    for _ in 0..3 {
        tick_after_a_minute(&tunnel.ctrl, &log).await;
    }
    assert_eq!(started(&lines), 1, "no further trigger");
    assert!(!tunnel.ctrl.renewing.load(Ordering::SeqCst));
}

/// A rollback selected during the overlap keeps presenting the outgoing
/// identity: the receipt that records it is not a stale one, so no renewal
/// repeats at every tick for the length of the overlap.
#[tokio::test(start_paused = true)]
async fn a_rollback_during_the_overlap_triggers_at_most_one_renewal() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    tunnel.provider.commit_next();
    tunnel.provider.reach_activation();
    let (log, lines) = logging_sink();

    // The receipt names the renewed identity, then the user rolls back.
    tunnel
        .ctrl
        .installed
        .lock()
        .await
        .as_mut()
        .unwrap()
        .presented_client_pq = Some(NEW_IDENTITY.into());
    tunnel.provider.roll_back();

    tick_after_a_minute(&tunnel.ctrl, &log).await;
    until_idle(&tunnel.ctrl).await;
    assert_eq!(by_activation(&lines), 1, "{:?}", lines.lock().unwrap());
    assert_eq!(
        tunnel.provider.presented().last().map(String::as_str),
        Some(OLD_IDENTITY),
        "the renewal presents the outgoing identity"
    );

    // What the committed renewal leaves: a receipt naming the outgoing one.
    let current = tunnel.ctrl.installed.lock().await.take().unwrap();
    let renewed = committed(
        renew_slot(
            &tunnel.backend,
            &current,
            Box::new(FakePending {
                psk: aether::SecretString::new(NEW_PSK),
                presented: Some(OLD_IDENTITY.into()),
                confirm: Ok(()),
                hang: false,
            }),
            &sink(),
            owner(),
        )
        .await
        .unwrap(),
    );
    *tunnel.ctrl.installed.lock().await = Some(renewed);

    for _ in 0..5 {
        tick_after_a_minute(&tunnel.ctrl, &log).await;
    }
    assert_eq!(started(&lines), 1, "no repeated trigger after the rollback");
}

/// The receipt is posed after the next identity was committed and before its
/// `activation_at`: nothing before, one renewal at it.
#[tokio::test(start_paused = true)]
async fn an_identity_committed_before_the_receipt_triggers_at_its_activation_and_not_before() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    tunnel.provider.commit_next();
    let (log, lines) = logging_sink();

    for _ in 0..5 {
        tick_after_a_minute(&tunnel.ctrl, &log).await;
    }
    assert_eq!(started(&lines), 0);

    tunnel.provider.reach_activation();
    tick_after_a_minute(&tunnel.ctrl, &log).await;
    assert_eq!(by_activation(&lines), 1, "{:?}", lines.lock().unwrap());
    until_idle(&tunnel.ctrl).await;
    assert_eq!(started(&lines), 1);
}

/// A failed renewal is not the end of the trigger: it is retried on the
/// calendar of the others, after `next_attempt`, and not before.
#[tokio::test(start_paused = true)]
async fn a_failed_activation_renewal_is_retried_after_its_back_off() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    tunnel.provider.commit_next();
    tunnel.provider.reach_activation();
    let (log, lines) = logging_sink();

    tick_after_a_minute(&tunnel.ctrl, &log).await;
    until_idle(&tunnel.ctrl).await;
    assert_eq!(by_activation(&lines), 1);
    {
        let installed = tunnel.ctrl.installed.lock().await;
        let receipt = installed.as_ref().unwrap();
        assert_eq!(receipt.failures, 1, "the attempt failed and was counted");
        assert!(receipt
            .next_attempt
            .is_some_and(|at| at > std::time::Instant::now()));
    }

    tick_after_a_minute(&tunnel.ctrl, &log).await;
    until_idle(&tunnel.ctrl).await;
    assert_eq!(started(&lines), 1, "still inside the back-off");

    tunnel
        .ctrl
        .installed
        .lock()
        .await
        .as_mut()
        .unwrap()
        .next_attempt = Some(std::time::Instant::now());
    tick_after_a_minute(&tunnel.ctrl, &log).await;
    until_idle(&tunnel.ctrl).await;
    assert_eq!(by_activation(&lines), 2, "retried, not abandoned");
}

/// At 100 % of a limit the gateway withdrew the slot: there is nothing left
/// to renew, whatever identity is presented now.
#[tokio::test(start_paused = true)]
async fn an_expired_psk_is_not_renewed_for_an_identity_change() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    tunnel.provider.commit_next();
    tunnel.provider.reach_activation();
    let (log, lines) = logging_sink();

    tunnel.ctrl.installed.lock().await.as_mut().unwrap().expired = true;
    tick_after_a_minute(&tunnel.ctrl, &log).await;
    assert_eq!(started(&lines), 0);
    assert_eq!(tunnel.provider.reads(), 0, "the store is not even read");

    // The same, when the expiry is only found by this very tick.
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    tunnel.provider.commit_next();
    tunnel.provider.reach_activation();
    tunnel
        .dry
        .set_transfer_bytes(Some(aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT));
    let (log, lines) = logging_sink();
    tick_after_a_minute(&tunnel.ctrl, &log).await;
    assert_eq!(started(&lines), 0);
    assert!(tunnel.ctrl.installed.lock().await.as_ref().unwrap().expired);
}

/// A narrow tunnel cannot carry the renewal's QUIC datagram: the renewal goes
/// to the public port, as it does at 80 %.
#[tokio::test(start_paused = true)]
async fn on_a_narrow_link_the_activation_renewal_uses_the_public_port() {
    let tunnel = tunnel_presenting_the_active_identity(1200).await;
    tunnel.provider.commit_next();
    tunnel.provider.reach_activation();
    let (log, lines) = logging_sink();

    tick_after_a_minute(&tunnel.ctrl, &log).await;

    assert_eq!(
        lines_naming(&lines, "port public"),
        1,
        "{:?}",
        lines.lock().unwrap()
    );
    assert_eq!(started(&lines), 0, "no renewal inside the tunnel");
    assert_eq!(tunnel.ctrl.state(), TunnelState::Connecting);
    assert!(tunnel.dry.rekeyed_psks().is_empty());
    assert!(tunnel.ctrl.adapter_is_up(), "the adapter stays mounted");
}

/// The 80 % deadline and the activation fall due together: one renewal, not
/// two.
#[tokio::test(start_paused = true)]
async fn the_deadline_and_the_activation_together_start_one_renewal() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    {
        let mut installed = tunnel.ctrl.installed.lock().await;
        let receipt = installed.as_mut().unwrap();
        let mut pose = Pose::now();
        pose.wall -= Duration::from_secs(aether::key_negotiation::psk_renewal_after_secs());
        receipt.clock = renewal::RenewalClock::start(pose.at, pose.wall, Some(0));
    }
    tunnel.provider.commit_next();
    tunnel.provider.reach_activation();
    let (log, lines) = logging_sink();

    tunnel.ctrl.poll_renewal(log.clone()).await;
    tunnel.ctrl.poll_renewal(log.clone()).await;
    until_idle(&tunnel.ctrl).await;
    tunnel.ctrl.poll_renewal(log.clone()).await;
    until_idle(&tunnel.ctrl).await;

    // The second tick met the renewal in flight, the third the back-off of
    // its failure: a single start throughout.
    assert_eq!(started(&lines), 1, "{:?}", lines.lock().unwrap());
}

/// Disconnected at `activation_at`: nothing runs, and the store is not read.
/// The next connection promotes and presents the new identity by itself.
#[tokio::test(start_paused = true)]
async fn nothing_is_renewed_while_disconnected_at_the_activation() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    *tunnel.ctrl.state.write().unwrap() = TunnelState::Down;
    tunnel.provider.commit_next();
    tunnel.provider.reach_activation();
    let (log, lines) = logging_sink();

    for _ in 0..3 {
        tick_after_a_minute(&tunnel.ctrl, &log).await;
    }

    assert_eq!(started(&lines), 0);
    assert_eq!(tunnel.provider.reads(), 0);
    assert!(!tunnel.ctrl.renewing.load(Ordering::SeqCst));
}

/// The poll survives a `Failed -> Up` recovery: the trigger is evaluated on
/// the controller's tick, not by a task the failure aborted.
#[tokio::test(start_paused = true)]
async fn the_trigger_survives_a_failure_and_a_recovery_before_the_activation() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    let (log, lines) = logging_sink();
    tunnel.ctrl.poll_renewal(log.clone()).await;

    *tunnel.ctrl.state.write().unwrap() = TunnelState::Failed;
    tunnel.provider.commit_next();
    tunnel.provider.reach_activation();
    tick_after_a_minute(&tunnel.ctrl, &log).await;
    assert_eq!(started(&lines), 0, "no renewal while the tunnel is failed");

    *tunnel.ctrl.state.write().unwrap() = TunnelState::Up;
    tick_after_a_minute(&tunnel.ctrl, &log).await;
    assert_eq!(by_activation(&lines), 1, "{:?}", lines.lock().unwrap());
}

/// The protected store is not opened on every tick, and the release never
/// asks which identity would be presented.
#[tokio::test(start_paused = true)]
async fn the_store_is_read_once_a_minute_at_most_and_never_by_the_release() {
    let tunnel = tunnel_presenting_the_active_identity(1420).await;
    let (log, _lines) = logging_sink();

    // Five minutes of the engine's 5-second ticks.
    for _ in 0..60 {
        tunnel.ctrl.poll_renewal(log.clone()).await;
        tokio::time::advance(Duration::from_secs(5)).await;
    }
    let reads = tunnel.provider.reads();
    assert!(
        (1..=5).contains(&reads),
        "{reads} reads in five minutes, at most one a minute allowed"
    );

    let before = tunnel.provider.reads();
    let _ = tunnel.ctrl.disconnect(log).await;
    assert_eq!(
        tunnel.provider.reads(),
        before,
        "the release never reads the presented identity"
    );
}
