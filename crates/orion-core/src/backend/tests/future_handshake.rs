//! D-109: a handshake dated after the wall clock is fresh only while it is
//! ahead by no more than the staleness threshold.

use super::*;
use std::time::SystemTime;

/// Ahead by little enough to be a clock stepped back.
const TOLERATED: [u64; 2] = [5, 150];
/// Ahead by too much to prove any presence.
const REFUSED: [u64; 2] = [151, 365 * 86_400];

/// A controller in `state` whose data plane reports a handshake dated `ahead`
/// seconds after now, holding a negotiated receipt if asked to.
async fn reading_ahead(
    state: TunnelState,
    ahead: u64,
    receipt: bool,
) -> (Arc<DryRunBackend>, VpnController) {
    let dry = Arc::new(DryRunBackend::default());
    let ctrl = VpnController::new(dry.clone());
    if receipt {
        *ctrl.installed.lock().await = Some(InstalledNegotiation::new(
            [9; 16],
            negotiation_profile(),
            profile(),
            None,
        ));
    }
    *ctrl.state.write().unwrap() = state;
    dry.set_handshake_at(SystemTime::now() + Duration::from_secs(ahead));
    (dry, ctrl)
}

#[tokio::test]
async fn a_handshake_slightly_ahead_of_the_clock_is_fresh() {
    for ahead in TOLERATED {
        for state in [TunnelState::Connecting, TunnelState::Up] {
            let (_dry, ctrl) = reading_ahead(state, ahead, true).await;
            ctrl.poll_handshake(sink()).await;
            assert_eq!(ctrl.state(), TunnelState::Up, "{ahead} s from {state:?}");
            assert_eq!(ctrl.stale_renegotiations.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn a_handshake_far_ahead_of_the_clock_does_not_bring_a_tunnel_up() {
    for ahead in REFUSED {
        let (_dry, ctrl) = reading_ahead(TunnelState::Connecting, ahead, false).await;
        ctrl.poll_handshake(sink()).await;
        assert_eq!(ctrl.state(), TunnelState::Connecting, "{ahead} s");

        let (_dry, ctrl) = reading_ahead(TunnelState::Failed, ahead, true).await;
        ctrl.poll_handshake(sink()).await;
        assert_eq!(ctrl.state(), TunnelState::Failed, "{ahead} s");
    }
}

/// From `Up` it is treated as a stale one: the state falls back, and a
/// negotiated tunnel renegotiates (§12.5).
#[tokio::test]
async fn a_handshake_far_ahead_of_the_clock_is_stale_for_a_tunnel_that_is_up() {
    for ahead in REFUSED {
        for receipt in [false, true] {
            let (_dry, ctrl) = reading_ahead(TunnelState::Up, ahead, receipt).await;
            let (log, lines) = logging_sink();
            ctrl.poll_handshake(log).await;
            assert_eq!(ctrl.state(), TunnelState::Connecting, "{ahead} s");
            assert_eq!(lines_naming(&lines, "aucun handshake WireGuard"), 1);
            assert_eq!(
                ctrl.stale_renegotiations.load(Ordering::SeqCst),
                u32::from(receipt)
            );
        }
    }
}

#[tokio::test]
async fn a_past_handshake_ages_as_before() {
    for (age, state) in [(149, TunnelState::Up), (151, TunnelState::Connecting)] {
        let dry = Arc::new(DryRunBackend::default());
        let ctrl = VpnController::new(dry.clone());
        *ctrl.state.write().unwrap() = TunnelState::Up;
        dry.set_handshake_age(Some(Duration::from_secs(age)));
        ctrl.poll_handshake(sink()).await;
        assert_eq!(ctrl.state(), state, "{age} s");
    }
}

/// The wait before provisioning reads the age: same rule.
#[tokio::test]
async fn the_handshake_age_follows_the_same_rule() {
    let dry = DryRunBackend::default();
    for ahead in TOLERATED {
        dry.set_handshake_at(SystemTime::now() + Duration::from_secs(ahead));
        assert_eq!(dry.last_handshake_age().await, Some(Duration::ZERO));
    }
    for ahead in REFUSED {
        dry.set_handshake_at(SystemTime::now() + Duration::from_secs(ahead));
        assert_eq!(dry.last_handshake_age().await, None, "{ahead} s");
    }
}
