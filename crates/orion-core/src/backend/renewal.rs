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

/// Age of the PSK in place, measured from its pose on the data plane, and
/// its transfer, measured from its commit (§12.3).
#[derive(Debug, Clone)]
pub struct RenewalClock {
    committed_at: Instant,
    committed_wall: SystemTime,
    bytes_baseline: Option<u64>,
    /// The previous reading, to tell a counter that went backwards (peer
    /// re-created) from one that is merely below the baseline.
    last_bytes: Option<u64>,
}

impl RenewalClock {
    pub fn start(now: Instant, wall: SystemTime, bytes: Option<u64>) -> Self {
        Self {
            committed_at: now,
            committed_wall: wall,
            bytes_baseline: bytes,
            last_bytes: bytes,
        }
    }

    /// Is a renewal due, and why?
    ///
    /// Two clocks, the earliest deadline wins (spec §12.3): the monotonic one
    /// may skip a suspend, the wall one may be moved back. A wall clock behind
    /// the commit reads as no time at all, never as a later deadline.
    pub fn due(
        &mut self,
        now: Instant,
        wall: SystemTime,
        bytes: Option<u64>,
    ) -> Option<RenewalTrigger> {
        let monotonic = now.saturating_duration_since(self.committed_at);
        let walled = wall
            .duration_since(self.committed_wall)
            .unwrap_or(Duration::ZERO);
        if monotonic.max(walled) >= Duration::from_secs(psk_renewal_after_secs()) {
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
    /// Has the PSK reached 100 % of its lifetime or of its byte ceiling?
    ///
    /// The gateway withdraws its slot there (§12.3), so retrying a renewal
    /// past this point has nothing left to renew. Read after [`Self::due`],
    /// which settles the byte baseline; the same earliest-deadline rule
    /// applies to the two clocks.
    pub fn expired(&self, now: Instant, wall: SystemTime, bytes: Option<u64>) -> bool {
        let monotonic = now.saturating_duration_since(self.committed_at);
        let walled = wall
            .duration_since(self.committed_wall)
            .unwrap_or(Duration::ZERO);
        if monotonic.max(walled) >= Duration::from_secs(NEGOTIATED_PSK_LIFETIME_SECS.into()) {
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

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn clock() -> (RenewalClock, Instant, SystemTime) {
        let now = Instant::now();
        let wall = SystemTime::now();
        (RenewalClock::start(now, wall, Some(0)), now, wall)
    }

    #[test]
    fn the_psk_expires_at_one_hundred_percent_of_either_limit() {
        let (mut clock, now, wall) = clock();
        let almost = Duration::from_secs(86_399);
        assert!(!clock.expired(now + almost, wall + almost, Some(99 * GIB)));
        let full = Duration::from_secs(86_400);
        assert!(clock.expired(now + full, wall, Some(0)));
        assert!(clock.expired(now, wall + full, Some(0)));
        assert_eq!(
            clock.due(now, wall, Some(100 * GIB)),
            Some(RenewalTrigger::Volume)
        );
        assert!(clock.expired(now, wall, Some(100 * GIB)));
    }

    #[test]
    fn nothing_is_due_before_eighty_percent() {
        let (mut clock, now, wall) = clock();
        let later = Duration::from_secs(69_119);
        assert_eq!(clock.due(now + later, wall + later, Some(79 * GIB)), None);
    }

    #[test]
    fn the_lifetime_triggers_at_nineteen_hours_twelve() {
        let (mut clock, now, wall) = clock();
        let later = Duration::from_secs(69_120);
        assert_eq!(
            clock.due(now + later, wall + later, Some(0)),
            Some(RenewalTrigger::Lifetime)
        );
    }

    #[test]
    fn a_suspend_seen_only_by_the_wall_clock_still_counts() {
        let (mut clock, now, wall) = clock();
        let asleep = Duration::from_secs(70_000);
        assert_eq!(
            clock.due(now + Duration::from_secs(10), wall + asleep, Some(0)),
            Some(RenewalTrigger::Lifetime)
        );
    }

    #[test]
    fn a_wall_clock_moved_back_never_delays_the_deadline() {
        let (mut clock, now, wall) = clock();
        let later = Duration::from_secs(69_120);
        assert_eq!(
            clock.due(now + later, wall - Duration::from_secs(3600), Some(0)),
            Some(RenewalTrigger::Lifetime)
        );
    }

    #[test]
    fn the_volume_triggers_at_eighty_gib() {
        let (mut clock, now, wall) = clock();
        assert_eq!(
            clock.due(now, wall, Some(80 * GIB)),
            Some(RenewalTrigger::Volume)
        );
    }

    #[test]
    fn an_unreadable_counter_only_leaves_the_lifetime() {
        let now = Instant::now();
        let wall = SystemTime::now();
        let mut clock = RenewalClock::start(now, wall, None);
        assert_eq!(clock.due(now, wall, None), None);
        assert_eq!(
            clock.due(now, wall, Some(500 * GIB)),
            None,
            "first reading is a baseline"
        );
        assert_eq!(
            clock.due(now, wall, Some(580 * GIB)),
            Some(RenewalTrigger::Volume)
        );
    }

    #[test]
    fn a_counter_that_went_backwards_rebases() {
        let (mut clock, now, wall) = clock();
        clock.due(now, wall, Some(70 * GIB));
        assert_eq!(clock.due(now, wall, Some(GIB)), None);
        assert_eq!(
            clock.due(now, wall, Some(80 * GIB)),
            None,
            "79 GiB since the rebase"
        );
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
