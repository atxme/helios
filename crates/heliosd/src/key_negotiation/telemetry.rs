//! Read-only projections of the PSK slots and of the rotation tally, for the
//! console.
//!
//! Nothing in this module changes a slot. It reads the table under its lock
//! and answers, and what it answers is only ever the fields the console
//! names: never key material, transaction identifiers or addresses.

use super::*;
use helios_api::key_negotiation::{PskSlotKind, PskSlotView, PskTelemetry, RotationSummary};

/// The tally's window: a day, which is the window the console names.
const ROTATION_WINDOW: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Ceiling on the journal, so a storm of refusals cannot grow it without
/// bound. The oldest entry goes first, which keeps the newest counts exact.
const MAX_ROTATION_EVENTS: usize = 100_000;

/// A rotation outcome the tally counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RotationEvent {
    Committed,
    RolledBack,
    Expired,
}

/// Timestamped rotation outcomes, from the last day.
///
/// A standard mutex, deliberately: it is held for one push or one scan and
/// never across an await, so it cannot stall the runtime, and nothing about
/// it needs the async lock the slot table uses.
#[derive(Clone, Default)]
pub(super) struct RotationLog {
    /// Shared, so that the task finishing a restore can record into it after
    /// its caller is gone.
    events: std::sync::Arc<std::sync::Mutex<VecDeque<(std::time::Instant, RotationEvent)>>>,
}

impl RotationLog {
    /// Records one outcome and drops what has aged out of the window.
    ///
    /// Pruning happens on every write, so the journal holds at most a day of
    /// events plus the ceiling, whether or not anyone reads the tally.
    pub(super) fn record(&self, event: RotationEvent, at: std::time::Instant) {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while events
            .front()
            .is_some_and(|(earlier, _)| at.saturating_duration_since(*earlier) > ROTATION_WINDOW)
        {
            events.pop_front();
        }
        if events.len() >= MAX_ROTATION_EVENTS {
            events.pop_front();
        }
        events.push_back((at, event));
    }

    /// The tally as of `now`, for a handler built at `started`.
    ///
    /// The window is the real one: a daemon up for ten minutes reports
    /// ten minutes, so the console can say "depuis le démarrage" instead of
    /// presenting a short sample as a day.
    pub(super) fn summary(
        &self,
        now: std::time::Instant,
        started: std::time::Instant,
    ) -> RotationSummary {
        let events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut summary = RotationSummary {
            window_seconds: ROTATION_WINDOW
                .min(now.saturating_duration_since(started))
                .as_secs(),
            ..RotationSummary::default()
        };
        for (at, event) in events.iter() {
            if now.saturating_duration_since(*at) > ROTATION_WINDOW {
                continue;
            }
            let counter = match event {
                RotationEvent::Committed => &mut summary.committed,
                RotationEvent::RolledBack => &mut summary.rolled_back,
                RotationEvent::Expired => &mut summary.expired,
            };
            *counter = counter.saturating_add(1);
        }
        summary
    }
}

/// What the console may see of one peer's slot.
///
/// Every field of [`PskSlotView`] is named here and nothing else of the slot
/// is read: a `Preparing` slot's previous PSK and transaction identifier, and
/// a `Committed` slot's transaction and address, stay where they are. A
/// revoked peer holds no PSK, so it projects as empty.
fn project(public_key: &str, slot: &PeerSlot, now: Clocks) -> PskSlotView {
    let (kind, age_seconds, bytes_baseline) = match &slot.state {
        SlotState::Empty | SlotState::Revoked => (PskSlotKind::Empty, None, None),
        SlotState::ConfiguredStatic => (PskSlotKind::Static, None, None),
        SlotState::Committed(installed) => (
            PskSlotKind::Committed,
            // The age the lifetime is judged on, which counts a suspend.
            // Without the suspend-inclusive clock it is unknown.
            now.boot
                .and(installed.installed_boot)
                .map(|_| installed.age(now).as_secs()),
            installed.bytes_baseline,
        ),
        SlotState::Preparing { .. } => (PskSlotKind::Preparing, None, None),
    };
    PskSlotView {
        public_key: public_key.to_string(),
        slot: kind,
        generation: slot.generation,
        age_seconds,
        bytes_baseline,
    }
}

/// How long the console's read waits for the slot table before answering
/// from the last projection. A negotiation holds the table for a round trip
/// at most; the status page must not wait on one.
const SLOTS_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

#[async_trait::async_trait]
impl PskTelemetry for GatewayHandler {
    async fn slots(&self) -> Vec<PskSlotView> {
        let now = Clocks::read();
        // Projected under the lock and returned as owned values, so nothing
        // borrowed from the table outlives it.
        match tokio::time::timeout(SLOTS_LOCK_WAIT, self.transactions.lock()).await {
            Ok(state) => {
                let projection: Vec<PskSlotView> = state
                    .peer_slots()
                    .map(|(public_key, slot)| project(public_key, slot, now))
                    .collect();
                *self
                    .slot_projection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = projection.clone();
                projection
            }
            Err(_) => self
                .slot_projection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        }
    }

    async fn rotations(&self) -> RotationSummary {
        self.rotations
            .summary(std::time::Instant::now(), self.started)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An instant far enough in the future that subtracting a day from it
    /// stays representable on every platform, whatever the machine's uptime.
    fn base() -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(3 * 86_400)
    }

    fn hours(count: u64) -> std::time::Duration {
        std::time::Duration::from_secs(count * 3600)
    }

    #[test]
    fn summary_counts_the_last_24_hours() {
        let now = base();
        let log = RotationLog::default();
        log.record(RotationEvent::Committed, now - hours(25));
        log.record(RotationEvent::Committed, now - hours(1));
        log.record(RotationEvent::RolledBack, now - hours(1));

        let summary = log.summary(now, now - hours(48));
        assert_eq!(summary.window_seconds, 86_400);
        assert_eq!(summary.committed, 1, "the 25 h-old commit is outside");
        assert_eq!(summary.rolled_back, 1);
        assert_eq!(summary.expired, 0);
    }

    #[test]
    fn window_is_capped_by_uptime() {
        let now = base();
        let log = RotationLog::default();
        log.record(
            RotationEvent::Expired,
            now - std::time::Duration::from_secs(60),
        );

        let summary = log.summary(now, now - std::time::Duration::from_secs(600));
        assert_eq!(summary.window_seconds, 600);
        assert_eq!(summary.expired, 1);
    }

    #[test]
    fn slots_never_expose_more_than_the_view() {
        let now = base();
        let wall = std::time::SystemTime::now();
        let clocks = Clocks {
            monotonic: now,
            boot: Some(hours(1) + std::time::Duration::from_secs(120)),
            wall,
        };
        let installed = InstalledPsk {
            transaction_id: [9; 16],
            public_key: "peer".into(),
            address: "100.64.1.2/32".into(),
            installed_at: now - std::time::Duration::from_secs(120),
            installed_boot: Some(hours(1)),
            installed_wall: wall - std::time::Duration::from_secs(120),
            bytes_baseline: Some(42),
            ceiling: Default::default(),
            handshake_seen: HandshakeSighting {
                value: None,
                at: std::time::Instant::now(),
            },
        };
        let committed = PeerSlot {
            admission_epoch: 0,
            generation: 7,
            state: SlotState::Committed(installed),
            resting_until: None,
        };

        let view = project("peer", &committed, clocks);
        assert_eq!(view.public_key, "peer");
        assert_eq!(view.slot, PskSlotKind::Committed);
        assert_eq!(view.generation, 7);
        assert_eq!(view.age_seconds, Some(120));
        assert_eq!(view.bytes_baseline, Some(42));

        let revoked = PeerSlot {
            admission_epoch: 0,
            generation: 8,
            state: SlotState::Revoked,
            resting_until: None,
        };
        let view = project("peer", &revoked, clocks);
        assert_eq!(view.slot, PskSlotKind::Empty, "a revoked peer holds no PSK");
        assert_eq!(view.age_seconds, None);
        assert_eq!(view.bytes_baseline, None);
    }

    /// A committed slot posed two minutes of running time ago, the system
    /// having been suspended for an hour since: `Instant` did not count it.
    fn committed_before_a_suspend(clocks: Clocks, boot: Option<std::time::Duration>) -> PeerSlot {
        let ran = std::time::Duration::from_secs(120);
        PeerSlot {
            admission_epoch: 0,
            generation: 1,
            state: SlotState::Committed(InstalledPsk {
                transaction_id: [9; 16],
                public_key: "peer".into(),
                address: "100.64.1.2/32".into(),
                installed_at: clocks.monotonic - ran,
                installed_boot: boot,
                // Stepped back by the hour since: only the suspend-inclusive
                // clock still tells it.
                installed_wall: clocks.wall - ran,
                bytes_baseline: None,
                ceiling: Default::default(),
                handshake_seen: HandshakeSighting {
                    value: None,
                    at: clocks.monotonic,
                },
            }),
            resting_until: None,
        }
    }

    #[test]
    fn the_slot_age_counts_a_suspend() {
        let clocks = Clocks {
            monotonic: base(),
            boot: Some(hours(10)),
            wall: std::time::SystemTime::now(),
        };
        let posed = hours(9) - std::time::Duration::from_secs(120);
        let slot = committed_before_a_suspend(clocks, Some(posed));

        assert_eq!(project("peer", &slot, clocks).age_seconds, Some(3_720));
    }

    #[test]
    fn a_slot_age_posed_without_the_suspend_inclusive_clock_is_unknown() {
        let clocks = Clocks {
            monotonic: base(),
            boot: Some(hours(10)),
            wall: std::time::SystemTime::now(),
        };
        let slot = committed_before_a_suspend(clocks, None);

        assert_eq!(project("peer", &slot, clocks).age_seconds, None);
    }

    #[test]
    fn a_slot_age_without_the_suspend_inclusive_clock_is_unknown() {
        let clocks = Clocks {
            monotonic: base(),
            boot: None,
            wall: std::time::SystemTime::now(),
        };
        let slot = committed_before_a_suspend(clocks, Some(hours(1)));

        assert_eq!(project("peer", &slot, clocks).age_seconds, None);
    }
}
