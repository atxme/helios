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
use crate::key_negotiation::RotationSummary;
use crate::AppState;

/// Bounded so that a client retrying in a loop cannot grow the gateway's
/// memory: the newest refusals are what an operator needs, the rest is
/// already in the protected log.
const TRUST_REFUSAL_CAPACITY: usize = 64;
/// How many of the newest refusals the console lists.
const RECENT_LIMIT: usize = 10;
/// The longest window any aggregate reports.
const WINDOW_CAP_SECONDS: u64 = 86_400;
/// Hard bound on the times kept for the window count. Past it the oldest
/// refusal is dropped, so a flood cannot grow the gateway's memory; the count
/// is then exact up to this many refusals in the window.
const WINDOW_TIMES_CAPACITY: usize = 100_000;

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

#[derive(Default)]
struct Refusals {
    /// Newest refusals, bounded at [`TRUST_REFUSAL_CAPACITY`]: what the
    /// console lists.
    recent: VecDeque<TrustRefusalEntry>,
    /// Times only, for the window count. Kept apart from `recent` so a burst
    /// longer than the ring does not make the 24 h count undercount.
    times: VecDeque<u64>,
}

/// Newest refusals, plus the times the window count is taken from.
///
/// A `Mutex` rather than an `RwLock`: a handful of writes per minute at most,
/// and no reader holds it across an await point.
#[derive(Default)]
pub struct TrustRefusalLog {
    inner: Mutex<Refusals>,
}

impl TrustRefusalLog {
    pub fn record(
        &self,
        public_key: &str,
        peer: Option<String>,
        class: &'static str,
        at_unix: u64,
    ) {
        // A poisoned lock still holds valid queues: the only operations are
        // push and pop, so a panic elsewhere cannot leave them half-written.
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.recent.len() == TRUST_REFUSAL_CAPACITY {
            inner.recent.pop_front();
        }
        inner.recent.push_back(TrustRefusalEntry {
            peer,
            public_key: public_key.to_string(),
            class,
            at_unix,
        });
        // Only what can still fall in a window is kept. Relative to the newest
        // refusal, so a daemon whose clock is read only on refusals still prunes.
        let horizon = at_unix.saturating_sub(WINDOW_CAP_SECONDS);
        while inner.times.front().is_some_and(|&t| t < horizon) {
            inner.times.pop_front();
        }
        if inner.times.len() == WINDOW_TIMES_CAPACITY {
            inner.times.pop_front();
        }
        inner.times.push_back(at_unix);
    }

    pub fn view(&self, now_unix: u64, window_seconds: u64) -> TrustRefusalsView {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let since = now_unix.saturating_sub(window_seconds);
        let count = inner.times.iter().filter(|&&t| t >= since).count();
        TrustRefusalsView {
            window_seconds,
            count: u32::try_from(count).unwrap_or(u32::MAX),
            recent: inner
                .recent
                .iter()
                .rev()
                .take(RECENT_LIMIT)
                .cloned()
                .collect(),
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

/// The private channel to Astra, as the gateway's supervision reads it.
///
/// Implemented by the daemon, which knows where the channel is configured and
/// which exchanges it has made. The API only reads the view.
pub trait AstraChannelStatus: Send + Sync {
    fn view(&self) -> AstraChannelView;
}

/// What the console shows about Astra's side of the private channel.
///
/// The health is what this gateway last observed on its own outgoing
/// exchanges: it is not a probe, and a channel nobody has dialled yet has no
/// times at all.
#[derive(Debug, Default, Serialize)]
pub struct AstraChannelView {
    /// `true` when the gateway can dial Astra, whatever the health says.
    pub configured: bool,
    /// Where the gateway dials Astra. `None` when not configured.
    pub address: Option<String>,
    pub last_success_unix: Option<u64>,
    pub last_failure_unix: Option<u64>,
    /// The class of the last failure to reach Astra (`tls`, `pin`, `io`).
    pub last_failure_class: Option<&'static str>,
    /// How the most recent exchange, of either kind, ended: `success` or
    /// `failure`. `None` until the gateway has dialled Astra.
    pub last_outcome: Option<&'static str>,
    /// When that most recent exchange happened, in Unix seconds.
    pub last_exchange_unix: Option<u64>,
}

impl AstraChannelView {
    /// The answer for a gateway with no channel. Every field but `configured`
    /// is absent, so the console cannot read a stale time from nowhere.
    pub fn not_configured() -> Self {
        Self::default()
    }
}

#[derive(Serialize)]
pub struct SupervisionResponse {
    pub since_start_seconds: u64,
    pub trust_refusals: TrustRefusalsView,
    /// `None` on a gateway that runs no key-negotiation service.
    pub rotations: Option<RotationSummary>,
    pub astra_channel: AstraChannelView,
}

/// `GET /api/supervision`, on the read-only surface beside `/api/status`.
///
/// The window is the time the daemon has actually been up, capped at 24 h:
/// a count over a window the daemon did not live through would overstate
/// what it observed. Uptime comes from the monotonic clock, so a wall-clock
/// jump cannot widen it.
pub async fn supervision(State(s): State<AppState>) -> Json<SupervisionResponse> {
    let now = unix_now();
    let since_start_seconds = s.started.elapsed().as_secs();
    let window = since_start_seconds.min(WINDOW_CAP_SECONDS);
    let rotations = match &s.psk_telemetry {
        Some(telemetry) => Some(telemetry.rotations().await),
        None => None,
    };
    let astra_channel = match &s.astra_channel {
        Some(channel) => channel.view(),
        None => AstraChannelView::not_configured(),
    };
    Json(SupervisionResponse {
        since_start_seconds,
        trust_refusals: s.trust_refusals.view(now, window),
        rotations,
        astra_channel,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether::{NetworkConfig, TunnelState};
    use axum::body::to_bytes;
    use axum::response::IntoResponse;
    use std::sync::Arc;
    use tokio::sync::{broadcast, mpsc, RwLock};

    fn test_state() -> AppState {
        let network = NetworkConfig::default();
        let policy = network.firewall_policy();
        let (event_tx, _) = broadcast::channel(4);
        let (cmd_tx, _) = mpsc::channel(4);
        let (psk_tx, _) = mpsc::channel(4);
        AppState::new(
            Arc::new(RwLock::new(network)),
            true,
            Arc::new(RwLock::new(TunnelState::Down)),
            event_tx,
            cmd_tx,
            psk_tx,
            Arc::new(RwLock::new(policy)),
        )
    }

    #[tokio::test]
    async fn uptime_is_measured_on_the_monotonic_clock() {
        let mut state = test_state();
        state.started = std::time::Instant::now() - std::time::Duration::from_secs(600);
        let response = supervision(State(state)).await.into_response();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");

        let since_start = value["since_start_seconds"].as_u64().expect("seconds");
        assert!((600..=601).contains(&since_start), "uptime {since_start}");
        assert_eq!(value["trust_refusals"]["window_seconds"], since_start);
    }

    #[tokio::test]
    async fn supervision_without_channel_reads_not_configured() {
        let response = supervision(State(test_state())).await.into_response();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");

        assert_eq!(value["astra_channel"]["configured"], false);
        assert!(value["astra_channel"]["address"].is_null());
        assert!(value["astra_channel"]["last_success_unix"].is_null());
        assert!(value["astra_channel"]["last_failure_unix"].is_null());
        assert!(value["astra_channel"]["last_failure_class"].is_null());
        assert!(value["astra_channel"]["last_outcome"].is_null());
        assert!(value["astra_channel"]["last_exchange_unix"].is_null());
    }

    #[test]
    fn channel_view_names_the_last_exchange_and_its_outcome() {
        let view = AstraChannelView {
            configured: true,
            address: Some("10.0.0.2:8443".into()),
            last_success_unix: Some(1_000),
            last_failure_unix: Some(900),
            last_failure_class: Some("io"),
            last_outcome: Some("success"),
            last_exchange_unix: Some(1_000),
        };
        let value = serde_json::to_value(&view).expect("json");

        assert_eq!(value["last_outcome"], "success");
        assert_eq!(value["last_exchange_unix"], 1_000);
        assert_eq!(value["last_failure_class"], "io");
    }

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
            view.count, 70,
            "the ring forgets the oldest 6, the window count does not"
        );
    }

    #[test]
    fn count_stays_exact_past_the_ring() {
        let log = TrustRefusalLog::default();
        for i in 0..100u64 {
            log.record(&format!("key{i}"), None, "throttled", 1_000 + i);
        }

        let view = log.view(1_100, 86_400);
        assert_eq!(
            view.count, 100,
            "a burst longer than the ring is still counted"
        );
        assert_eq!(view.recent.len(), 10);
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
