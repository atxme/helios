//! Throughput of the primary uplink over the last 24 hours, one point per
//! minute, for the operator console's traffic chart.
//!
//! Held in memory and starts empty with the daemon: the console labels a
//! shorter history as « depuis le démarrage » rather than inventing the rest.

use std::collections::VecDeque;

use axum::{extract::State, Json};
use serde::Serialize;

use crate::AppState;

/// One day of finished minutes. Bounds the gateway's memory whatever the
/// uptime; the oldest minute goes first.
pub const THROUGHPUT_MINUTES: usize = 1440;

/// Width of one point, in seconds.
const MINUTE_SECONDS: u64 = 60;

/// The furthest back a served point may sit behind the newest one: 24 h of
/// minutes, counted from the first to the last.
const MAX_SERVED_SPAN_SECONDS: u64 = 86_340;

/// Bytes carried over one minute, by direction.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThroughputPoint {
    /// Start of the minute, a multiple of 60.
    pub minute_unix: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// The history as the console reads it. Only finished minutes are served;
/// minutes without a sample are absent rather than zero, so the chart does not
/// draw a line across a gap the daemon did not observe.
#[derive(Serialize)]
pub struct ThroughputView {
    pub interval_seconds: u64,
    pub iface: String,
    pub points: Vec<ThroughputPoint>,
    /// Sums over `points` only, never over the minute in progress.
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
}

/// Finished minutes, plus the minute still accumulating.
#[derive(Default)]
pub struct ThroughputHistory {
    finished: VecDeque<ThroughputPoint>,
    current: Option<ThroughputPoint>,
}

impl ThroughputHistory {
    /// Adds bytes observed at `now_unix`. When the minute changes, the
    /// previous minute is closed and becomes servable.
    pub fn record(&mut self, rx_bytes: u64, tx_bytes: u64, now_unix: u64) {
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "the remainder of now_unix is at most now_unix, so the subtraction cannot underflow"
        )]
        let minute_unix = now_unix - now_unix % MINUTE_SECONDS;
        if let Some(current) = self.current.as_mut() {
            // A clock stepped backwards is folded into the minute in progress
            // rather than reopening a minute already closed.
            if minute_unix <= current.minute_unix {
                current.rx_bytes = current.rx_bytes.saturating_add(rx_bytes);
                current.tx_bytes = current.tx_bytes.saturating_add(tx_bytes);
                return;
            }
        }
        if let Some(done) = self.current.take() {
            self.push_finished(done);
        }
        self.current = Some(ThroughputPoint {
            minute_unix,
            rx_bytes,
            tx_bytes,
        });
    }

    fn push_finished(&mut self, point: ThroughputPoint) {
        if self.finished.len() == THROUGHPUT_MINUTES {
            self.finished.pop_front();
        }
        self.finished.push_back(point);
    }

    pub fn view(&self, iface: &str) -> ThroughputView {
        // Served span: at most 24 h, measured from the newest finished minute.
        // A point further back is what a clock step left behind, and the
        // chart must not stretch its window over it.
        let horizon = self
            .finished
            .back()
            .map(|newest| newest.minute_unix.saturating_sub(MAX_SERVED_SPAN_SECONDS));
        let points: Vec<ThroughputPoint> = self
            .finished
            .iter()
            .filter(|point| horizon.is_none_or(|horizon| point.minute_unix >= horizon))
            .copied()
            .collect();
        let rx_bytes_total = points
            .iter()
            .fold(0u64, |sum, p| sum.saturating_add(p.rx_bytes));
        let tx_bytes_total = points
            .iter()
            .fold(0u64, |sum, p| sum.saturating_add(p.tx_bytes));
        ThroughputView {
            interval_seconds: MINUTE_SECONDS,
            iface: iface.to_owned(),
            points,
            rx_bytes_total,
            tx_bytes_total,
        }
    }
}

/// `GET /api/throughput`, an administrator's read beside `/api/status`.
///
/// The interface is whatever the network config names as the primary uplink
/// now, which is what the telemetry loop samples after a restart.
pub async fn throughput(State(s): State<AppState>) -> Json<ThroughputView> {
    let iface = s
        .network
        .read()
        .await
        .primary_wan_iface()
        .unwrap_or_default()
        .to_owned();
    let history = s.feeds.throughput.read().await;
    Json(history.view(&iface))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minutes(view: &ThroughputView) -> Vec<u64> {
        view.points.iter().map(|p| p.minute_unix).collect()
    }

    #[test]
    fn keeps_at_most_1440_minutes() {
        let mut history = ThroughputHistory::default();
        for minute in 0..1500u64 {
            history.record(1, 1, minute * 60 + 1);
        }
        let view = history.view("eth0");

        assert_eq!(view.points.len(), THROUGHPUT_MINUTES);
        // Minutes 0..=1498 are finished; the oldest 59 are gone.
        assert_eq!(view.points[0].minute_unix, 59 * 60);
        assert_eq!(view.points.last().map(|p| p.minute_unix), Some(1498 * 60));
    }

    #[test]
    fn partial_minute_is_not_served() {
        let mut history = ThroughputHistory::default();
        history.record(500, 700, 120);
        history.record(100, 100, 130);

        let view = history.view("eth0");
        assert!(view.points.is_empty());
        assert_eq!(view.rx_bytes_total, 0);
        assert_eq!(view.tx_bytes_total, 0);
    }

    #[test]
    fn missing_minutes_are_not_invented() {
        let mut history = ThroughputHistory::default();
        history.record(1, 2, 0);
        history.record(3, 4, 300);
        history.record(5, 6, 360);

        let view = history.view("eth0");
        assert_eq!(minutes(&view), vec![0, 300]);
    }

    #[test]
    fn samples_within_a_minute_accumulate() {
        let mut history = ThroughputHistory::default();
        history.record(10, 20, 61);
        history.record(30, 40, 119);
        history.record(1, 1, 120);

        let view = history.view("eth0");
        assert_eq!(view.points.len(), 1);
        assert_eq!(view.points[0].minute_unix, 60);
        assert_eq!(view.points[0].rx_bytes, 40);
        assert_eq!(view.points[0].tx_bytes, 60);
    }

    #[test]
    fn totals_cover_the_served_points() {
        let mut history = ThroughputHistory::default();
        history.record(100, 10, 0);
        history.record(200, 20, 60);
        history.record(999, 999, 120);

        let view = history.view("eth0");
        assert_eq!(view.interval_seconds, 60);
        assert_eq!(view.iface, "eth0");
        assert_eq!(view.points.len(), 2);
        assert_eq!(view.rx_bytes_total, 300);
        assert_eq!(view.tx_bytes_total, 30);
    }

    #[test]
    fn a_point_more_than_24_hours_behind_the_newest_is_not_served() {
        let mut history = ThroughputHistory::default();
        history.record(1, 1, 0);
        history.record(1, 1, 60);
        history.record(1, 1, 86_400);
        history.record(1, 1, 86_460);

        let view = history.view("eth0");
        assert_eq!(minutes(&view), vec![60, 86_400]);
        assert_eq!(view.rx_bytes_total, 2);
        assert_eq!(view.tx_bytes_total, 2);
    }

    #[test]
    fn backwards_clock_does_not_reopen_a_finished_minute() {
        let mut history = ThroughputHistory::default();
        history.record(1, 1, 60);
        history.record(1, 1, 120);
        history.record(5, 5, 30);

        let view = history.view("eth0");
        assert_eq!(minutes(&view), vec![60]);
        assert_eq!(view.points[0].rx_bytes, 1);
    }
}
