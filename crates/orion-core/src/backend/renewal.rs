//! When the negotiated PSK is renewed (design 2026-10-09 §2).
//!
//! At 80 % of its lifetime or of its byte ceiling, whichever comes first. The
//! gateway reclaims at 100 %; the remaining 20 % is the room failed renewals
//! are retried in.

use std::time::{Duration, Instant, SystemTime};

use aether::key_negotiation::{
    psk_renewal_after_bytes, psk_renewal_after_secs, NEGOTIATED_PSK_BYTE_LIMIT,
    NEGOTIATED_PSK_LIFETIME_SECS,
};
use aether::mtu::quic_tunnel_mtu_floor;

use super::suspend_clock;
use crate::config::ClientProfile;
use crate::key_negotiation::renewal_route;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalTrigger {
    Lifetime,
    Volume,
    Manual,
    /// The client identity a negotiation presents changed: a renewed identity
    /// activated, or the outgoing one was selected back.
    IdentityActivation,
}

impl RenewalTrigger {
    /// The cause, as the event log names it.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Lifetime => "durée de vie à 80 %",
            Self::Volume => "volume à 80 %",
            Self::Manual => "demande manuelle",
            Self::IdentityActivation => "changement de l'identité cliente présentée",
        }
    }
}

/// One reading of the clocks a PSK is aged on. Passed to [`RenewalClock`] so
/// that a test can choose each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clocks {
    /// `Instant`: whether it counts a suspend is up to the platform.
    pub at: Instant,
    pub wall: SystemTime,
    /// Time elapsed on a clock documented to run through a suspend, from an
    /// arbitrary origin. `None` when this platform has none or it could not be
    /// read: the two clocks above then decide alone.
    pub boot: Option<Duration>,
}

impl Clocks {
    pub fn now() -> Self {
        Self {
            at: Instant::now(),
            wall: SystemTime::now(),
            boot: suspend_clock::suspend_inclusive_now(),
        }
    }

    /// Time elapsed from this reading to `now` on the two clocks that no step
    /// of the system time moves, the longer of the two.
    fn elapsed_until(&self, now: Clocks) -> Duration {
        let monotonic = now.at.saturating_duration_since(self.at);
        let booted = match (now.boot, self.boot) {
            (Some(now), Some(since)) => now.saturating_sub(since),
            _ => Duration::ZERO,
        };
        monotonic.max(booted)
    }
}

/// Age of the PSK in place, measured from its pose on the data plane, and
/// its transfer, measured from its commit (§12.3).
#[derive(Debug, Clone)]
pub struct RenewalClock {
    posed: Clocks,
    bytes_baseline: Option<u64>,
    /// The previous reading, to tell a counter that went backwards (peer
    /// re-created) from one that is merely below the baseline.
    last_bytes: Option<u64>,
}

impl RenewalClock {
    pub fn start(posed: Clocks, bytes: Option<u64>) -> Self {
        Self {
            posed,
            bytes_baseline: bytes,
            last_bytes: bytes,
        }
    }

    /// Is a renewal due, and why?
    ///
    /// The lifetime is judged on [`Self::age`].
    pub fn due(&mut self, now: Clocks, bytes: Option<u64>) -> Option<RenewalTrigger> {
        if self.age(now) >= Duration::from_secs(psk_renewal_after_secs()) {
            return Some(RenewalTrigger::Lifetime);
        }
        let total = bytes?;
        let went_backwards = self.last_bytes.is_some_and(|last| total < last);
        self.last_bytes = Some(total);
        match self.bytes_baseline {
            Some(baseline) if total >= baseline && !went_backwards => {
                // The guard above gives `total >= baseline`, so the difference is never negative.
                (total.saturating_sub(baseline) >= psk_renewal_after_bytes())
                    .then_some(RenewalTrigger::Volume)
            }
            // First reading, or a counter that went backwards: count from here.
            _ => {
                self.bytes_baseline = Some(total);
                None
            }
        }
    }
}

impl RenewalClock {
    /// Age of the PSK since its pose, the longest any clock says, so that the
    /// earliest deadline wins (spec §12.3): `Instant` may skip a suspend, the
    /// wall clock may be moved back, and the suspend-inclusive reading covers
    /// both where there is one. A wall clock behind the pose reads as
    /// no time at all, never as a later deadline.
    fn age(&self, now: Clocks) -> Duration {
        let elapsed = self.posed.elapsed_until(now);
        let walled = now
            .wall
            .duration_since(self.posed.wall)
            .unwrap_or(Duration::ZERO);
        elapsed.max(walled)
    }

    /// Has the PSK reached 100 % of its lifetime or of its byte ceiling?
    ///
    /// The gateway withdraws its slot there (§12.3), so retrying a renewal
    /// past this point has nothing left to renew. Read after [`Self::due`],
    /// which settles the byte baseline; the same [`Self::age`] applies.
    pub fn expired(&self, now: Clocks, bytes: Option<u64>) -> bool {
        if self.age(now) >= Duration::from_secs(NEGOTIATED_PSK_LIFETIME_SECS.into()) {
            return true;
        }
        matches!(
            (bytes, self.bytes_baseline),
            (Some(total), Some(baseline))
                if total.checked_sub(baseline).is_some_and(|used| used >= NEGOTIATED_PSK_BYTE_LIMIT)
        )
    }
}

/// The road a PSK renewal takes to the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalPath {
    /// Over the tunnel, in QUIC, as before.
    InTunnel,
    /// A full renegotiation on the public port: the tunnel is too narrow to
    /// carry the renewal's QUIC datagram, so the adapter stays mounted and
    /// the tunnel is not used for the exchange.
    PublicPort { tunnel_mtu: u32, required: u32 },
}

/// Chooses the renewal path from the tunnel MTU the backend retains.
///
/// Anything unknown keeps the renewal in the tunnel, as it was before this
/// choice existed: an unreadable MTU, or a gateway address that cannot be
/// routed, never sends the renewal down a path it was not checked for.
pub(crate) fn renewal_path(tunnel_mtu: Option<u32>, profile: &ClientProfile) -> RenewalPath {
    let Some(tunnel_mtu) = tunnel_mtu else {
        return RenewalPath::InTunnel;
    };
    let Ok(route) = renewal_route(profile) else {
        return RenewalPath::InTunnel;
    };
    let required = quic_tunnel_mtu_floor(route.remote.ip());
    if tunnel_mtu < required {
        RenewalPath::PublicPort {
            tunnel_mtu,
            required,
        }
    } else {
        RenewalPath::InTunnel
    }
}

/// Upper bound between two renewal attempts.
pub const RETRY_CEILING: Duration = Duration::from_secs(15 * 60);

/// Pause before attempt `failures + 1`: 1, 2, 4, 8, then 15 minutes.
pub fn retry_delay(failures: u32) -> Duration {
    let minutes = 1u64
        .checked_shl(failures.saturating_sub(1))
        .unwrap_or(u64::MAX);
    Duration::from_secs(minutes.saturating_mul(60)).min(RETRY_CEILING)
}

/// The pause after a failed renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    since: Clocks,
    delay: Duration,
}

impl Backoff {
    pub fn start(since: Clocks, delay: Duration) -> Self {
        Self { since, delay }
    }

    /// Is the next attempt still to wait?
    ///
    /// Time slept counts, from `Instant` or the suspend-inclusive reading. The
    /// wall clock does not: stepped forward, it would bring the attempts closer
    /// than the back-off, and nothing here protects a deadline.
    pub fn holds(&self, now: Clocks) -> bool {
        self.since.elapsed_until(now) < self.delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    /// Readings at the pose. The boot origin is arbitrary and chosen here.
    fn posed() -> Clocks {
        Clocks {
            at: Instant::now(),
            wall: SystemTime::now(),
            boot: Some(Duration::from_secs(1000)),
        }
    }

    /// Readings after `at`, `wall` and `boot` have each advanced by their own
    /// amount since `from`.
    fn after(from: Clocks, at: u64, wall: u64, boot: u64) -> Clocks {
        Clocks {
            at: from.at + Duration::from_secs(at),
            wall: from.wall + Duration::from_secs(wall),
            boot: from.boot.map(|b| b + Duration::from_secs(boot)),
        }
    }

    fn clock() -> (RenewalClock, Clocks) {
        let posed = posed();
        (RenewalClock::start(posed, Some(0)), posed)
    }

    /// The production reading must carry the third clock: every other test
    /// chooses its own.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_reading_now_carries_the_suspend_inclusive_clock() {
        assert!(Clocks::now().boot.is_some());
    }

    #[test]
    fn the_psk_expires_at_one_hundred_percent_of_either_limit() {
        let (mut clock, posed) = clock();
        let almost = after(posed, 86_399, 86_399, 86_399);
        assert!(!clock.expired(almost, Some(99 * GIB)));
        assert!(clock.expired(after(posed, 86_400, 0, 0), Some(0)));
        assert!(clock.expired(after(posed, 0, 86_400, 0), Some(0)));
        assert!(clock.expired(after(posed, 0, 0, 86_400), Some(0)));
        assert_eq!(
            clock.due(posed, Some(100 * GIB)),
            Some(RenewalTrigger::Volume)
        );
        assert!(clock.expired(posed, Some(100 * GIB)));
    }

    #[test]
    fn nothing_is_due_before_eighty_percent() {
        let (mut clock, posed) = clock();
        let later = after(posed, 69_119, 69_119, 69_119);
        assert_eq!(clock.due(later, Some(79 * GIB)), None);
    }

    #[test]
    fn the_lifetime_triggers_at_nineteen_hours_twelve() {
        let (mut clock, posed) = clock();
        let later = after(posed, 69_120, 69_120, 69_120);
        assert_eq!(clock.due(later, Some(0)), Some(RenewalTrigger::Lifetime));
    }

    #[test]
    fn a_suspend_seen_only_by_the_wall_clock_still_counts() {
        let (mut clock, posed) = clock();
        let later = after(posed, 10, 70_000, 10);
        assert_eq!(clock.due(later, Some(0)), Some(RenewalTrigger::Lifetime));
        assert!(clock.expired(after(posed, 10, 86_400, 10), Some(0)));
    }

    /// The machine slept for hours and the wall clock was set back by as much:
    /// only the suspend-inclusive clock saw the time pass.
    #[test]
    fn a_suspend_hidden_by_a_wall_clock_moved_back_still_counts() {
        let (mut clock, posed) = clock();
        let due = after(posed, 10, 10, 69_120);
        assert_eq!(clock.due(due, Some(0)), Some(RenewalTrigger::Lifetime));
        assert!(!clock.expired(after(posed, 10, 10, 86_399), Some(0)));
        let mut expired = after(posed, 10, 0, 86_400);
        expired.wall -= Duration::from_secs(3600);
        assert!(clock.expired(expired, Some(0)));
    }

    /// Without the reading, at the pose or later, the other two clocks decide.
    #[test]
    fn an_unreadable_suspend_clock_leaves_the_other_two_clocks() {
        let readable = posed();
        let unreadable = Clocks {
            boot: None,
            ..readable
        };
        for (pose, now_readable) in [(unreadable, true), (readable, false)] {
            let mut clock = RenewalClock::start(pose, Some(0));
            let at = |monotonic, wall| {
                let mut now = after(readable, monotonic, wall, 200_000);
                if !now_readable {
                    now.boot = None;
                }
                now
            };
            assert_eq!(clock.due(at(10, 10), Some(0)), None);
            assert!(!clock.expired(at(10, 10), Some(0)));
            for later in [at(69_120, 0), at(0, 69_120)] {
                assert_eq!(clock.due(later, Some(0)), Some(RenewalTrigger::Lifetime));
            }
            assert!(clock.expired(at(86_400, 0), Some(0)));
            assert!(clock.expired(at(0, 86_400), Some(0)));
        }
    }

    #[test]
    fn a_wall_clock_moved_back_never_delays_the_deadline() {
        let (mut clock, posed) = clock();
        let mut later = after(posed, 69_120, 0, 69_120);
        later.wall -= Duration::from_secs(3600);
        assert_eq!(clock.due(later, Some(0)), Some(RenewalTrigger::Lifetime));
    }

    #[test]
    fn the_volume_triggers_at_eighty_gib() {
        let (mut clock, now) = clock();
        assert_eq!(clock.due(now, Some(80 * GIB)), Some(RenewalTrigger::Volume));
    }

    #[test]
    fn an_unreadable_counter_only_leaves_the_lifetime() {
        let now = posed();
        let mut clock = RenewalClock::start(now, None);
        assert_eq!(clock.due(now, None), None);
        assert_eq!(
            clock.due(now, Some(500 * GIB)),
            None,
            "first reading is a baseline"
        );
        assert_eq!(
            clock.due(now, Some(580 * GIB)),
            Some(RenewalTrigger::Volume)
        );
    }

    #[test]
    fn a_counter_that_went_backwards_rebases() {
        let (mut clock, now) = clock();
        clock.due(now, Some(70 * GIB));
        assert_eq!(clock.due(now, Some(GIB)), None);
        assert_eq!(
            clock.due(now, Some(80 * GIB)),
            None,
            "79 GiB since the rebase"
        );
    }

    /// `Instant` stands still while Linux is suspended: the suspend-inclusive
    /// reading must end the pause on its own.
    #[test]
    fn a_suspend_counts_towards_the_pause_between_attempts() {
        let since = posed();
        let pause = Backoff::start(since, Duration::from_secs(900));
        assert!(pause.holds(after(since, 10, 10, 899)));
        assert!(!pause.holds(after(since, 10, 10, 900)));
    }

    /// Away from a suspend, a step of the wall clock never brings an attempt
    /// closer, and without the third reading `Instant` decides alone.
    #[test]
    fn only_elapsed_time_clocks_end_the_pause_between_attempts() {
        let since = posed();
        let pause = Backoff::start(since, Duration::from_secs(900));
        assert!(pause.holds(after(since, 899, 100_000, 899)));
        assert!(!pause.holds(after(since, 900, 0, 900)));
        let mut unreadable = after(since, 899, 100_000, 100_000);
        unreadable.boot = None;
        assert!(pause.holds(unreadable));
        unreadable.at = since.at + Duration::from_secs(900);
        assert!(!pause.holds(unreadable));
    }

    #[test]
    fn retries_back_off_up_to_fifteen_minutes() {
        let minutes: Vec<u64> = (1..=7).map(|n| retry_delay(n).as_secs() / 60).collect();
        assert_eq!(minutes, vec![1, 2, 4, 8, 15, 15, 15]);
        assert_eq!(retry_delay(u32::MAX), Duration::from_secs(15 * 60));
    }

    fn helios_profile(heliosd_url: Option<&str>, allowed_ips: &str) -> ClientProfile {
        ClientProfile {
            name: "helios".into(),
            endpoint: "203.0.113.10:51820".into(),
            heliosd_url: heliosd_url.map(str::to_owned),
            allowed_ips: allowed_ips.into(),
            address: Some("100.64.0.2/32".into()),
            address_v6: Some("fd3c:91a2:7e04::2/128".into()),
            key_negotiation: Some(crate::config::KeyNegotiationSettings {
                mode: aether::key_negotiation::ProtectionMode::MlKem,
                minimum_mode: aether::key_negotiation::ProtectionMode::MlKem,
                endpoint: "203.0.113.10:51821".into(),
                server_name: "gateway.example".into(),
                gateway_ca_der: "Q0E=".into(),
                gateway_pq_certificate: "Q0VSVA==".into(),
                identity: "test".into(),
                trust: None,
            }),
            ..ClientProfile::default()
        }
    }

    fn ipv4_gateway() -> ClientProfile {
        helios_profile(Some("http://100.64.0.1:8080"), "100.64.0.1/32")
    }

    fn ipv6_gateway() -> ClientProfile {
        let mut profile = helios_profile(
            Some("http://[fd3c:91a2:7e04::1]:8080"),
            "fd3c:91a2:7e04::1/128",
        );
        profile.address = None;
        profile
    }

    #[test]
    fn renewal_path_keeps_the_tunnel_when_the_mtu_is_unknown() {
        assert_eq!(renewal_path(None, &ipv4_gateway()), RenewalPath::InTunnel);
    }

    #[test]
    fn renewal_path_keeps_the_tunnel_at_the_ipv4_floor() {
        for mtu in [1228, 1420] {
            assert_eq!(
                renewal_path(Some(mtu), &ipv4_gateway()),
                RenewalPath::InTunnel,
                "MTU {mtu}"
            );
        }
    }

    #[test]
    fn renewal_path_leaves_through_the_public_port_below_the_ipv4_floor() {
        assert_eq!(
            renewal_path(Some(1227), &ipv4_gateway()),
            RenewalPath::PublicPort {
                tunnel_mtu: 1227,
                required: 1228
            }
        );
        assert_eq!(
            renewal_path(Some(1200), &ipv4_gateway()),
            RenewalPath::PublicPort {
                tunnel_mtu: 1200,
                required: 1228
            }
        );
    }

    #[test]
    fn renewal_path_uses_the_ipv6_floor_for_an_ipv6_gateway() {
        assert_eq!(
            renewal_path(Some(1247), &ipv6_gateway()),
            RenewalPath::PublicPort {
                tunnel_mtu: 1247,
                required: 1248
            }
        );
        assert_eq!(
            renewal_path(Some(1248), &ipv6_gateway()),
            RenewalPath::InTunnel
        );
    }

    #[test]
    fn renewal_path_keeps_the_tunnel_without_a_routable_heliosd_url() {
        let without_url = helios_profile(None, "100.64.0.1/32");
        let by_name = helios_profile(Some("http://gateway.example:8080"), "100.64.0.1/32");
        assert_eq!(
            renewal_path(Some(1200), &without_url),
            RenewalPath::InTunnel
        );
        assert_eq!(renewal_path(Some(1200), &by_name), RenewalPath::InTunnel);
    }
}
