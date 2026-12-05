//! Gateway supervision for the operator console: what has been refused lately,
//! and for how long the daemon has been up to say so.
//!
//! Everything here is held in memory and starts empty with the daemon. The
//! console says so: a window shorter than 24 h is reported as « depuis le
//! démarrage », never as a 24 h count it cannot back.

use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{extract::State, Json};
use serde::Serialize;

use crate::certificates::TrustUpdateRefusal;
use crate::AppState;

/// Bounded so that a client retrying in a loop cannot grow the gateway's
/// memory: the newest refusals are what an operator needs, the rest is
/// already in the protected log.
const TRUST_REFUSAL_CAPACITY: usize = 64;
/// How many of the newest refusals the console lists.
const RECENT_LIMIT: usize = 10;
/// The longest window any aggregate reports.
const WINDOW_CAP_SECONDS: u64 = 86_400;

/// One refused trust update, as the console shows it.
///
/// `class` is the refusal's variant, the same coarse answer the peer received
/// as an HTTP status. The reason stays in the protected log (spec
/// NEGOCIATION-DE-CLE-V5 §5.3): a free-text reason here would be an oracle.
#[derive(Debug, Clone, Serialize)]
pub struct TrustRefusalEntry {
    /// The peer's name in `network.toml`, `None` when the key is unknown to it.
    pub peer: Option<String>,
    pub public_key: String,
    pub class: &'static str,
    pub at_unix: u64,
}

/// The refusals in one window, and the newest of them.
#[derive(Debug, Serialize)]
pub struct TrustRefusalsView {
    pub window_seconds: u64,
    pub count: u32,
    pub recent: Vec<TrustRefusalEntry>,
}

/// Newest refusals, bounded at [`TRUST_REFUSAL_CAPACITY`].
///
/// A `Mutex` rather than an `RwLock`: a handful of writes per minute at most,
/// and no reader holds it across an await point.
#[derive(Default)]
pub struct TrustRefusalLog {
    entries: Mutex<VecDeque<TrustRefusalEntry>>,
}

impl TrustRefusalLog {
    pub fn record(
        &self,
        public_key: &str,
        peer: Option<String>,
        class: &'static str,
        at_unix: u64,
    ) {
        // A poisoned lock still holds a valid queue: the only operations are
        // push and pop, so a panic elsewhere cannot leave it half-written.
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries.len() == TRUST_REFUSAL_CAPACITY {
            entries.pop_front();
        }
        entries.push_back(TrustRefusalEntry {
            peer,
            public_key: public_key.to_string(),
            class,
            at_unix,
        });
    }

    pub fn view(&self, now_unix: u64, window_seconds: u64) -> TrustRefusalsView {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let since = now_unix.saturating_sub(window_seconds);
        let count = entries.iter().filter(|e| e.at_unix >= since).count();
        TrustRefusalsView {
            window_seconds,
            count: u32::try_from(count).unwrap_or(u32::MAX),
            recent: entries.iter().rev().take(RECENT_LIMIT).cloned().collect(),
        }
    }
}

/// The stable name of a refusal class, as the console and its tests read it.
pub fn refusal_class(refusal: &TrustUpdateRefusal) -> &'static str {
    match refusal {
        TrustUpdateRefusal::Protocol => "protocol",
        TrustUpdateRefusal::Rejected => "rejected",
        TrustUpdateRefusal::Unavailable => "unavailable",
        TrustUpdateRefusal::Throttled => "throttled",
        TrustUpdateRefusal::Conflict => "conflict",
        TrustUpdateRefusal::Stale => "stale",
        TrustUpdateRefusal::Internal => "internal",
    }
}

/// Seconds since the Unix epoch. A clock before 1970 reads as 0 rather than
/// failing a supervision read.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[derive(Serialize)]
pub struct SupervisionResponse {
    pub since_start_seconds: u64,
    pub trust_refusals: TrustRefusalsView,
}

/// `GET /api/supervision`, on the read-only surface beside `/api/status`.
///
/// The window is the time the daemon has actually been up, capped at 24 h:
/// a count over a window the daemon did not live through would overstate
/// what it observed.
pub async fn supervision(State(s): State<AppState>) -> Json<SupervisionResponse> {
    let now = unix_now();
    let since_start_seconds = now.saturating_sub(s.started_at_unix);
    let window = since_start_seconds.min(WINDOW_CAP_SECONDS);
    Json(SupervisionResponse {
        since_start_seconds,
        trust_refusals: s.trust_refusals.view(now, window),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_keeps_the_64_newest() {
        let log = TrustRefusalLog::default();
        for i in 0..70u64 {
            log.record(&format!("key{i}"), None, "rejected", i);
        }

        let view = log.view(100, 86_400);
        assert_eq!(
            view.recent.len(),
            10,
            "the console shows at most 10 refusals"
        );
        assert_eq!(view.recent[0].public_key, "key69", "newest first");
        assert_eq!(
            view.count, 64,
            "the first 6 entries fell out of a ring of 64, so they are not counted"
        );
    }

    #[test]
    fn count_only_covers_the_window() {
        let log = TrustRefusalLog::default();
        let now = 100_000;
        log.record("old", None, "throttled", now - 90_000);
        log.record("recent", None, "throttled", now - 10);

        let view = log.view(now, 86_400);
        assert_eq!(view.count, 1);
        assert_eq!(view.window_seconds, 86_400);
        assert_eq!(view.recent.len(), 2, "recent is not limited by the window");
    }

    #[test]
    fn classes_are_stable() {
        for (refusal, class) in [
            (TrustUpdateRefusal::Protocol, "protocol"),
            (TrustUpdateRefusal::Rejected, "rejected"),
            (TrustUpdateRefusal::Unavailable, "unavailable"),
            (TrustUpdateRefusal::Throttled, "throttled"),
            (TrustUpdateRefusal::Conflict, "conflict"),
            (TrustUpdateRefusal::Stale, "stale"),
            (TrustUpdateRefusal::Internal, "internal"),
        ] {
            assert_eq!(refusal_class(&refusal), class, "{refusal:?}");
        }
    }
}
