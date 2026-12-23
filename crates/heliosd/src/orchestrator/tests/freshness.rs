//! Handshake freshness across wall clock steps and suspends (D-83).
//!
//! Each test is one line of the table: a peer's first sighting or a later one,
//! against a forward step, a backward step, a suspend, real silence or a peer
//! that keeps speaking.

use super::*;
use std::time::SystemTime;

const STALE: Duration = HANDSHAKE_STALE_AFTER;
const POLL: Duration = Duration::from_secs(10);
const JUMP: Duration = Duration::from_secs(3600);
const SECOND: Duration = Duration::from_secs(1);

/// The clocks the test drives. `up` is the time on the suspend-inclusive
/// clock; the wall clock is set independently.
fn at(up: Duration, wall: SystemTime) -> Clocks {
    Clocks {
        monotonic: std::time::Instant::now(),
        boot: Some(Duration::from_secs(1_000) + up),
        wall,
    }
}

fn start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

fn shook_at(handshake: SystemTime) -> PeerStatus {
    let mut peer = connected_peer("192.0.2.1:51820");
    peer.last_handshake = Some(handshake);
    peer
}

/// A watch that saw the peer's handshake change once: the peer speaks. Returns
/// it with that handshake, read at `up = POLL`, wall `start() + POLL`.
fn speaking() -> (HandshakeWatch, PeerStatus) {
    let mut watch = HandshakeWatch::default();
    let t0 = start();
    assert!(watch.is_fresh(&shook_at(t0 - 60 * SECOND), at(Duration::ZERO, t0)));
    let peer = shook_at(t0 + POLL - SECOND);
    assert!(watch.is_fresh(&peer, at(POLL, t0 + POLL)));
    (watch, peer)
}

fn first_sight(peer: &PeerStatus, wall: SystemTime) -> bool {
    HandshakeWatch::default().is_fresh(peer, at(Duration::ZERO, wall))
}

#[test]
fn a_first_sighting_is_judged_on_the_wall_clock_alone() {
    let t0 = start();
    assert!(first_sight(&shook_at(t0 - SECOND), t0), "speaking");
    // Real silence, and a suspend the wall clock ran through.
    assert!(!first_sight(&shook_at(t0 - STALE), t0), "silent");
    assert!(
        !first_sight(&shook_at(t0 - SECOND), t0 + JUMP),
        "forward step"
    );
    assert!(
        !first_sight(&shook_at(t0 - SECOND), t0 - JUMP),
        "backward step"
    );
}

#[test]
fn a_speaking_peer_stays_fresh() {
    let (mut watch, peer) = speaking();
    assert!(watch.is_fresh(&peer, at(2 * POLL, start() + 2 * POLL)));
}

#[test]
fn a_speaking_peer_stays_fresh_across_a_forward_step() {
    let (mut watch, peer) = speaking();
    let wall = start() + 2 * POLL + JUMP;
    assert!(watch.is_fresh(&peer, at(2 * POLL, wall)));
    // Its next handshake is stamped by the stepped clock.
    let next = shook_at(wall + POLL - SECOND);
    assert!(watch.is_fresh(&next, at(3 * POLL, wall + POLL)));
}

/// The handshake was stamped before the step and is only read after it.
#[test]
fn a_change_read_after_a_forward_step_is_fresh() {
    let (mut watch, _) = speaking();
    let peer = shook_at(start() + 2 * POLL - SECOND);
    assert!(watch.is_fresh(&peer, at(2 * POLL, start() + 2 * POLL + JUMP)));
}

#[test]
fn real_silence_goes_stale_at_the_threshold() {
    let (mut watch, peer) = speaking();
    // The handshake was one second old at `up = POLL`.
    let last = STALE - 2 * SECOND;
    assert!(watch.is_fresh(&peer, at(POLL + last, start() + POLL + last)));
    let due = STALE - SECOND;
    assert!(!watch.is_fresh(&peer, at(POLL + due, start() + POLL + due)));
}

/// A forward step does not move the instant silence is noticed.
#[test]
fn a_peer_gone_across_a_forward_step_goes_stale_after_the_threshold() {
    let (mut watch, peer) = speaking();
    let wall = start() + POLL + JUMP;
    assert!(watch.is_fresh(&peer, at(STALE, wall)));
    assert!(!watch.is_fresh(&peer, at(POLL + STALE, wall)));
}

#[test]
fn a_backward_step_behind_the_handshake_is_stale() {
    let (mut watch, peer) = speaking();
    assert!(!watch.is_fresh(&peer, at(2 * POLL, start() - JUMP)));
}

/// A step too small to date the handshake in the future extends nothing.
#[test]
fn a_backward_step_never_prolongs_freshness() {
    let (mut watch, peer) = speaking();
    let wall_back = start() + POLL + 30 * SECOND;
    assert!(!watch.is_fresh(&peer, at(POLL + STALE, wall_back)));

    let mut found = HandshakeWatch::default();
    let peer = shook_at(start() - SECOND);
    assert!(found.is_fresh(&peer, at(Duration::ZERO, start())));
    assert!(!found.is_fresh(&peer, at(STALE, start() + 30 * SECOND)));
}

#[test]
fn a_suspend_makes_the_handshake_stale() {
    let (mut watch, peer) = speaking();
    assert!(!watch.is_fresh(&peer, at(POLL + JUMP, start() + POLL + JUMP)));
}

#[test]
fn a_suspend_is_stale_even_if_the_wall_clock_did_not_follow() {
    let (mut watch, peer) = speaking();
    assert!(!watch.is_fresh(&peer, at(POLL + JUMP, start() + 2 * POLL)));
}

/// Until a change has been seen, the wall clock still counts, as at the first
/// sighting.
#[test]
fn a_peer_never_seen_to_speak_goes_stale_on_a_forward_step() {
    let mut watch = HandshakeWatch::default();
    let peer = shook_at(start() - SECOND);
    assert!(watch.is_fresh(&peer, at(Duration::ZERO, start())));
    assert!(!watch.is_fresh(&peer, at(POLL, start() + POLL + JUMP)));
}

/// A value that moves back is not a handshake made since the last reading.
#[test]
fn a_change_to_an_older_handshake_is_dated_by_the_wall_clock() {
    let (mut watch, _) = speaking();
    let older = shook_at(start() - STALE);
    assert!(!watch.is_fresh(&older, at(2 * POLL, start() + 2 * POLL)));
}

/// A change read after a suspend is bounded by the previous reading, which the
/// suspend made old.
#[test]
fn a_change_read_after_a_suspend_is_dated_by_its_age() {
    let (mut watch, _) = speaking();
    let up = 2 * POLL + JUMP;
    let wall = start() + up;
    let before = shook_at(start() + 2 * POLL - SECOND);
    assert!(!watch.is_fresh(&before, at(up, wall)));
    let after = shook_at(wall + POLL - SECOND);
    assert!(watch.is_fresh(&after, at(up + POLL, wall + POLL)));
}

/// The previous reading bounds a new handshake from the moment the data plane
/// was asked, not from the moment it had answered.
#[test]
fn a_new_handshake_is_bounded_from_when_the_data_plane_was_asked() {
    let t0 = start();
    let mut watch = HandshakeWatch::default();
    let slow = 100 * SECOND;
    watch.reading_starts(at(Duration::ZERO, t0).boot);
    watch.is_fresh(&shook_at(t0 - STALE), at(slow, t0 + slow));

    watch.reading_starts(at(STALE, t0).boot);
    let later = shook_at(t0 + slow);
    assert!(!watch.is_fresh(&later, at(STALE, t0 + STALE + JUMP)));
}

#[test]
fn an_unreadable_boot_clock_at_the_first_sighting_stays_stale_until_a_change() {
    let t0 = start();
    let mut watch = HandshakeWatch::default();
    let peer = shook_at(t0 - SECOND);
    let unread = Clocks {
        boot: None,
        ..at(Duration::ZERO, t0)
    };
    assert!(!watch.is_fresh(&peer, unread));
    assert!(!watch.is_fresh(&peer, at(POLL, t0 + POLL)));
    let next = shook_at(t0 + 2 * POLL - SECOND);
    assert!(watch.is_fresh(&next, at(2 * POLL, t0 + 2 * POLL)));
}

#[test]
fn an_unreadable_boot_clock_is_stale() {
    let (mut watch, peer) = speaking();
    let unread = Clocks {
        boot: None,
        ..at(2 * POLL, start() + 2 * POLL)
    };
    assert!(!watch.is_fresh(&peer, unread));
}
