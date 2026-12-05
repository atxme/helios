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
        let mut prev: Option<Sample> = None;
        let mut ticker = time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            let Ok(content) = tokio::fs::read_to_string("/proc/net/dev").await else {
                continue;
            };
            let Some(cur) = parse_proc_net_dev(&content, &iface) else {
                continue;
            };
            if let Some(event) = telemetry_event(&iface, prev, cur) {
                let _ = event_tx.send(event);
            }
            // Short critical section: `record` is synchronous, and the guard
            // is dropped before the next tick.
            record_throughput(&mut *throughput.write().await, prev, cur, unix_now());
            prev = Some(cur);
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

fn telemetry_event(iface: &str, previous: Option<Sample>, current: Sample) -> Option<HeliosEvent> {
    let previous = previous?;
    let (rx_bytes, tx_bytes) = byte_deltas(previous, current);
    Some(HeliosEvent::Telemetry {
        iface: iface.to_owned(),
        rx_bps: rx_bytes * 8,
        tx_bps: tx_bytes * 8,
        rx_pps: current.2.saturating_sub(previous.2),
        tx_pps: current.3.saturating_sub(previous.3),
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
        assert!(telemetry_event("eth0", None, (100, 200, 3, 4)).is_none());
    }

    #[test]
    fn telemetry_reports_byte_deltas_as_bits_per_second_and_packet_deltas() {
        assert!(matches!(
            telemetry_event("eth0", Some((100, 200, 3, 4)), (110, 220, 8, 10)),
            Some(HeliosEvent::Telemetry {
                iface,
                rx_bps: 80,
                tx_bps: 160,
                rx_pps: 5,
                tx_pps: 6,
            }) if iface == "eth0"
        ));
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
        assert!(matches!(
            telemetry_event("eth0", Some((100, 200, 3, 4)), (50, 100, 1, 2)),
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
