//! The telemetry loop.

use super::*;

use helios_api::throughput::ThroughputHistory;

/// Interface byte and packet counters, as `/proc/net/dev` reports them:
/// `(rx_bytes, tx_bytes, rx_packets, tx_packets)`.
type Sample = (u64, u64, u64, u64);

pub(super) fn spawn_telemetry_loop(
    iface: String,
    event_tx: broadcast::Sender<HeliosEvent>,
    throughput: Arc<RwLock<ThroughputHistory>>,
) {
    tokio::spawn(async move {
        let mut prev: Option<(Sample, Instant)> = None;
        let mut ticker = time::interval(Duration::from_secs(1));
        // A late tick is not followed by a burst of catch-up ticks: those
        // would read near-empty deltas and publish them as rates.
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let Ok(content) = tokio::fs::read_to_string("/proc/net/dev").await else {
                continue;
            };
            let Some(cur) = parse_proc_net_dev(&content, &iface) else {
                continue;
            };
            let now = Instant::now();
            if let Some(event) = telemetry_event(&iface, prev, cur, now) {
                let _ = event_tx.send(event);
            }
            // Short critical section: `record` is synchronous, and the guard
            // is dropped before the next tick.
            record_throughput(
                &mut *throughput.write().await,
                prev.map(|(sample, _)| sample),
                cur,
                unix_now(),
            );
            prev = Some((cur, now));
        }
    });
}

/// Bytes received and sent between two samples. Saturating: a counter reset
/// (interface recreated, module reloaded) reads as zero, not as a wrap.
fn byte_deltas(previous: Sample, current: Sample) -> (u64, u64) {
    (
        current.0.saturating_sub(previous.0),
        current.1.saturating_sub(previous.1),
    )
}

/// Rates over the interval actually elapsed between two samples. The ticker
/// asks for one second, but a busy runtime or a slow `/proc` read stretches
/// it: dividing by a nominal second would overstate the rate by as much.
fn telemetry_event(
    iface: &str,
    previous: Option<(Sample, Instant)>,
    current: Sample,
    now: Instant,
) -> Option<HeliosEvent> {
    let (previous, at) = previous?;
    let micros = now.checked_duration_since(at)?.as_micros();
    if micros == 0 {
        return None;
    }
    let per_second = |count: u64| {
        u128::from(count)
            .saturating_mul(1_000_000)
            .checked_div(micros)
            .and_then(|bps| u64::try_from(bps).ok())
            .unwrap_or(u64::MAX)
    };
    let (rx_bytes, tx_bytes) = byte_deltas(previous, current);
    Some(HeliosEvent::Telemetry {
        iface: iface.to_owned(),
        rx_bps: per_second(rx_bytes.saturating_mul(8)),
        tx_bps: per_second(tx_bytes.saturating_mul(8)),
        rx_pps: per_second(current.2.saturating_sub(previous.2)),
        tx_pps: per_second(current.3.saturating_sub(previous.3)),
    })
}

/// Feeds the per-minute history with the byte deltas, not the bit rates of
/// the event: the console sums bytes.
fn record_throughput(
    history: &mut ThroughputHistory,
    previous: Option<Sample>,
    current: Sample,
    now_unix: u64,
) {
    if let Some(previous) = previous {
        let (rx_bytes, tx_bytes) = byte_deltas(previous, current);
        history.record(rx_bytes, tx_bytes, now_unix);
    }
}

/// Seconds since the Unix epoch; a clock before 1970 reads as 0.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_sample_does_not_report_a_rate() {
        assert!(telemetry_event("eth0", None, (100, 200, 3, 4), Instant::now()).is_none());
    }

    /// The previous sample, taken `elapsed` before `now`.
    fn sampled(sample: Sample, elapsed: Duration) -> (Option<(Sample, Instant)>, Instant) {
        let at = Instant::now();
        (Some((sample, at)), at + elapsed)
    }

    #[test]
    fn telemetry_reports_byte_deltas_as_bits_per_second_and_packet_deltas() {
        let (previous, now) = sampled((100, 200, 3, 4), Duration::from_secs(1));
        assert!(matches!(
            telemetry_event("eth0", previous, (110, 220, 8, 10), now),
            Some(HeliosEvent::Telemetry {
                iface,
                rx_bps: 80,
                tx_bps: 160,
                rx_pps: 5,
                tx_pps: 6,
            }) if iface == "eth0"
        ));
    }

    /// A tick that came 2 s after the previous one carries two seconds of
    /// traffic: read as one second, it would double the rate.
    #[test]
    fn rates_are_divided_by_the_interval_actually_elapsed() {
        let (previous, now) = sampled((0, 0, 0, 0), Duration::from_secs(2));
        assert!(matches!(
            telemetry_event("eth0", previous, (1_000, 500, 40, 20), now),
            Some(HeliosEvent::Telemetry {
                rx_bps: 4_000,
                tx_bps: 2_000,
                rx_pps: 20,
                tx_pps: 10,
                ..
            })
        ));

        let (previous, now) = sampled((0, 0, 0, 0), Duration::from_millis(500));
        assert!(matches!(
            telemetry_event("eth0", previous, (1_000, 0, 10, 0), now),
            Some(HeliosEvent::Telemetry {
                rx_bps: 16_000,
                rx_pps: 20,
                ..
            })
        ));
    }

    #[test]
    fn samples_taken_at_the_same_instant_report_no_rate() {
        let (previous, now) = sampled((0, 0, 0, 0), Duration::ZERO);
        assert!(telemetry_event("eth0", previous, (1_000, 0, 10, 0), now).is_none());
    }

    #[test]
    fn deltas_feed_the_history() {
        let mut history = ThroughputHistory::default();
        record_throughput(&mut history, None, (100, 200, 3, 4), 60);
        record_throughput(&mut history, Some((100, 200, 3, 4)), (110, 220, 8, 10), 60);
        record_throughput(
            &mut history,
            Some((110, 220, 8, 10)),
            (110, 220, 8, 10),
            120,
        );

        let view = history.view("eth0");
        assert_eq!(view.points.len(), 1);
        assert_eq!(view.points[0].minute_unix, 60);
        assert_eq!(view.points[0].rx_bytes, 10);
        assert_eq!(view.points[0].tx_bytes, 20);
    }

    #[test]
    fn counter_resets_do_not_feed_wrapped_bytes_to_the_history() {
        let mut history = ThroughputHistory::default();
        record_throughput(&mut history, Some((100, 200, 3, 4)), (50, 100, 1, 2), 60);
        record_throughput(&mut history, Some((50, 100, 1, 2)), (50, 100, 1, 2), 120);

        let view = history.view("eth0");
        assert_eq!(view.points[0].rx_bytes, 0);
        assert_eq!(view.points[0].tx_bytes, 0);
    }

    #[test]
    fn counter_resets_saturate_instead_of_wrapping_rates() {
        let (previous, now) = sampled((100, 200, 3, 4), Duration::from_secs(1));
        assert!(matches!(
            telemetry_event("eth0", previous, (50, 100, 1, 2), now),
            Some(HeliosEvent::Telemetry {
                rx_bps: 0,
                tx_bps: 0,
                rx_pps: 0,
                tx_pps: 0,
                ..
            })
        ));
    }
}
