//! The raw engine: one session driven over plain sockets, its latency
//! probe and its TCP transfers, and the progress it reports.

use super::*;
use crate::deadline;

pub(super) fn run_raw_blocking(
    mode: SpeedTestMode,
    duration_secs: u16,
    quality_rate_mbps: Option<f64>,
    progress: SpeedTestProgressSink,
) -> Result<SpeedTestResult, SpeedTestError> {
    let target: SocketAddr = aether::DEFAULT_WG_SPEEDTEST_ADDR
        .parse()
        .map_err(|error| SpeedTestError::InvalidUrl(format!("cible socket invalide : {error}")))?;
    run_raw_blocking_at(target, mode, duration_secs, quality_rate_mbps, progress)
}

pub(super) fn run_raw_blocking_at(
    target: SocketAddr,
    mode: SpeedTestMode,
    duration_secs: u16,
    quality_rate_mbps: Option<f64>,
    progress: SpeedTestProgressSink,
) -> Result<SpeedTestResult, SpeedTestError> {
    let started = Instant::now();
    emit_progress(
        &progress,
        SpeedTestPhase::Preparing,
        0.0,
        0.0,
        0,
        started,
        "Préparation des sockets directes",
    );

    emit_progress(
        &progress,
        SpeedTestPhase::Latency,
        0.0,
        0.0,
        0,
        started,
        "Mesure de la latence UDP",
    );
    let latency = measure_raw_latency(target)?;
    let (latency_ms, jitter_ms, latency_p95_ms) = (latency.median, latency.mad, latency.p95);
    // From here on every frame carries the ping, the first one included.
    let progress = with_latency(progress, latency_ms);
    emit_progress(
        &progress,
        SpeedTestPhase::Latency,
        1.0,
        0.0,
        0,
        started,
        "Mesure de la latence UDP",
    );

    let tcp_download = if matches!(mode, SpeedTestMode::Tcp | SpeedTestMode::Full) {
        Some(measure_raw_tcp(
            target,
            aether::speedtest::SPEEDTEST_MODE_DOWNLOAD,
            duration_secs,
            SpeedTestPhase::TcpDownload,
            &progress,
            started,
        )?)
    } else {
        None
    };
    let tcp_upload = if matches!(mode, SpeedTestMode::Tcp | SpeedTestMode::Full) {
        Some(measure_raw_tcp(
            target,
            aether::speedtest::SPEEDTEST_MODE_UPLOAD,
            duration_secs,
            SpeedTestPhase::TcpUpload,
            &progress,
            started,
        )?)
    } else {
        None
    };
    // Each quality leg is driven just under the throughput its own direction
    // reached. Reusing one figure for both would probe a 500/50 line at 425
    // Mb/s upstream and report the pacer's own loss as the path's.
    let quality_rate = |measured: Option<&RawMeasurement>| -> Result<f64, SpeedTestError> {
        match (measured, quality_rate_mbps) {
            (Some(reference), _) => Ok(aether::speedtest::quality_rate_mbps(reference.mbps)),
            (None, Some(explicit)) => Ok(aether::speedtest::quality_rate_mbps(explicit)),
            (None, None) => Err(SpeedTestError::MissingQualityRate("udp")),
        }
    };
    // Shorter than a throughput leg: loss and jitter at a known rate settle in
    // seconds, and four full-length legs made the run a 80-second wait.
    let quality_secs = duration_secs.min(aether::speedtest::SPEEDTEST_QUALITY_DURATION_SECS);
    let udp_download = if matches!(mode, SpeedTestMode::Udp | SpeedTestMode::Full) {
        Some(measure_raw_udp(
            target,
            aether::speedtest::SPEEDTEST_MODE_DOWNLOAD,
            quality_secs,
            quality_rate(tcp_download.as_ref())?,
            SpeedTestPhase::UdpDownload,
            &progress,
            started,
        )?)
    } else {
        None
    };
    let udp_upload = if matches!(mode, SpeedTestMode::Udp | SpeedTestMode::Full) {
        Some(measure_raw_udp(
            target,
            aether::speedtest::SPEEDTEST_MODE_UPLOAD,
            quality_secs,
            quality_rate(tcp_upload.as_ref())?,
            SpeedTestPhase::UdpUpload,
            &progress,
            started,
        )?)
    } else {
        None
    };

    let tcp_down_mbps = tcp_download.as_ref().map(|measurement| measurement.mbps);
    let tcp_up_mbps = tcp_upload.as_ref().map(|measurement| measurement.mbps);
    let udp_down_quality = udp_download.as_ref().map(|measurement| measurement.quality);
    let udp_up_quality = udp_upload.as_ref().map(|measurement| measurement.quality);
    let udp_down_mbps = udp_down_quality.and_then(|quality| quality.received_mbps);
    let udp_up_mbps = udp_up_quality.and_then(|quality| quality.received_mbps);
    // Keep the old combined projection for consumers that have no
    // directional fields. Its denominator is the total offered packet count.
    let udp_loss_pct = udp_down_quality.zip(udp_up_quality).and_then(|(down, up)| {
        packet_loss(
            down.sent_packets
                .zip(up.sent_packets)
                .and_then(|(a, b)| a.checked_add(b)),
            down.received_packets
                .zip(up.received_packets)
                .and_then(|(a, b)| a.checked_add(b)),
        )
    });
    let udp_jitter_ms = udp_down_quality.and_then(|quality| quality.jitter_ms);
    let download_mbps = tcp_down_mbps.or(udp_down_mbps).unwrap_or_default();
    let upload_mbps = tcp_up_mbps.or(udp_up_mbps).unwrap_or_default();
    let download_bytes = tcp_download
        .as_ref()
        .map_or(0, |measurement| measurement.bytes)
        .saturating_add(
            udp_download
                .as_ref()
                .map_or(0, |measurement| measurement.bytes),
        );
    let upload_bytes = tcp_upload
        .as_ref()
        .map_or(0, |measurement| measurement.bytes)
        .saturating_add(
            udp_upload
                .as_ref()
                .map_or(0, |measurement| measurement.bytes),
        );
    let duration_ms = saturating_millis(started.elapsed());
    // A UDP-only run opened no TCP stream: announcing the default four would
    // describe a leg that never ran.
    let tcp_streams = if tcp_download.is_some() || tcp_upload.is_some() {
        aether::speedtest::SPEEDTEST_TCP_STREAMS
    } else {
        0
    };
    let result = SpeedTestResult {
        latency_ms,
        jitter_ms,
        latency_p95_ms,
        download_mbps,
        upload_mbps,
        download_variation_pct: 0.0,
        upload_variation_pct: 0.0,
        duration_ms,
        download_bytes,
        upload_bytes,
        parallel_streams: tcp_streams,
        measurement_rounds: 1,
        mode,
        tcp_download_mbps: tcp_down_mbps,
        tcp_upload_mbps: tcp_up_mbps,
        udp_download_mbps: udp_down_mbps,
        udp_upload_mbps: udp_up_mbps,
        udp_loss_pct,
        udp_jitter_ms,
        udp_download: udp_down_quality,
        udp_upload: udp_up_quality,
        tcp_streams,
        test_duration_secs: duration_secs,
        latency_replies: Some(latency.replies),
        latency_lost: Some(latency.lost),
    };
    emit_progress(
        &progress,
        SpeedTestPhase::Complete,
        1.0,
        result
            .tcp_download_mbps
            .or(result.udp_download_mbps)
            .unwrap_or_default(),
        result.download_bytes.saturating_add(result.upload_bytes),
        started,
        "Mesure terminée",
    );
    Ok(result)
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RawMeasurement {
    pub(super) mbps: f64,
    pub(super) bytes: u64,
}

/// Round trips of the UDP ping, over the probes that came back.
pub(super) struct RawLatency {
    pub(super) median: f64,
    /// Median absolute deviation, reported as the run's jitter.
    pub(super) mad: f64,
    pub(super) p95: f64,
    pub(super) replies: u32,
    pub(super) lost: u32,
}

/// How long one ping waits for its pong before it counts as lost.
const LATENCY_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// Pings sent without a single answer before the service is declared
/// unreachable: past them, silence is no longer loss on the path.
const LATENCY_FIRST_REPLY_ATTEMPTS: usize = 3;

/// Sends [`LATENCY_SAMPLES`] pings, one at a time.
///
/// A ping that gets no answer is **lost**, not fatal: one dropped datagram on
/// a Wi-Fi link used to abort the whole run as an unreachable service. Only
/// a service that answers none of the first pings is refused. A late pong of
/// an earlier, lost probe is skipped rather than read as this probe's.
pub(super) fn measure_raw_latency(target: SocketAddr) -> Result<RawLatency, SpeedTestError> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(raw_transport)?;
    socket.connect(target).map_err(raw_transport)?;
    let mut samples = Vec::with_capacity(LATENCY_SAMPLES);
    let mut lost = 0u32;
    let mut silence = None;
    let mut response = [0u8; aether::speedtest::SPEEDTEST_UDP_HEADER_BYTES];
    for attempt in 0..LATENCY_SAMPLES {
        if samples.is_empty() && attempt == LATENCY_FIRST_REPLY_ATTEMPTS {
            break;
        }
        let session = next_session();
        let mut request = [0; aether::speedtest::SPEEDTEST_UDP_HEADER_BYTES];
        write_udp_header(
            &mut request,
            aether::speedtest::UDP_KIND_PING,
            0,
            session,
            0,
            0,
            0,
        );
        let started = Instant::now();
        let deadline = deadline::after(started, LATENCY_PROBE_TIMEOUT);
        socket.send(&request).map_err(raw_udp_transport)?;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                lost = lost.saturating_add(1);
                break;
            }
            socket
                .set_read_timeout(Some(remaining))
                .map_err(raw_transport)?;
            match socket.recv(&mut response) {
                Ok(length) => {
                    let frame = parse_client_udp_frame(received_datagram(&response, length)?)
                        .ok_or_else(|| service_absent("réponse UDP illisible"))?;
                    if frame.session != session {
                        continue;
                    }
                    if frame.kind != aether::speedtest::UDP_KIND_PONG {
                        return Err(SpeedTestError::BadResponse("pong UDP inattendu".into()));
                    }
                    samples.push(started.elapsed().as_secs_f64() * 1_000.0);
                    break;
                }
                Err(error) if looks_unanswered(&error) => {
                    lost = lost.saturating_add(1);
                    silence = Some(error);
                    break;
                }
                Err(error) => return Err(raw_udp_transport(error)),
            }
        }
    }
    if samples.is_empty() {
        return Err(match silence {
            Some(error) => raw_udp_transport(error),
            None => unreachable("aucun pong UDP reçu"),
        });
    }
    samples.sort_by(f64::total_cmp);
    let median = percentile_sorted(&samples, 0.5);
    let mut deviations: Vec<f64> = samples
        .iter()
        .map(|sample| (sample - median).abs())
        .collect();
    deviations.sort_by(f64::total_cmp);
    Ok(RawLatency {
        median,
        mad: percentile_sorted(&deviations, 0.5),
        p95: percentile_sorted(&samples, 0.95),
        replies: u32::try_from(samples.len())
            .map_err(|_| SpeedTestError::BadResponse("trop de réponses UDP mesurées".into()))?,
        lost,
    })
}

fn measure_raw_tcp(
    target: SocketAddr,
    mode: u8,
    duration_secs: u16,
    phase: SpeedTestPhase,
    progress: &SpeedTestProgressSink,
    global_started: Instant,
) -> Result<RawMeasurement, SpeedTestError> {
    let counters = Arc::new(<[AtomicU64; aether::speedtest::SPEEDTEST_TCP_STREAMS]>::default());
    let finished = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(aether::speedtest::SPEEDTEST_TCP_STREAMS + 1));
    let mut workers = Vec::with_capacity(aether::speedtest::SPEEDTEST_TCP_STREAMS);
    for index in 0..aether::speedtest::SPEEDTEST_TCP_STREAMS {
        let counters = Arc::clone(&counters);
        let barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            // `index` ranges over 0..SPEEDTEST_TCP_STREAMS, the length of `counters`.
            #[expect(clippy::indexing_slicing, reason = "index ranges over 0..SPEEDTEST_TCP_STREAMS, the length of the counters array")]
            let counter = &counters[index];
            raw_tcp_stream(target, mode, duration_secs, barrier, counter)
        }));
    }
    // All TCP connections and their control handshakes are complete. The
    // timed interval starts only now, exactly like an iperf3 data interval;
    // TCP setup latency cannot dilute the throughput number.
    barrier.wait();
    let measurement_started = Instant::now();
    let phase_progress = Arc::clone(progress);
    let phase_counters = Arc::clone(&counters);
    let phase_finished = Arc::clone(&finished);
    let monitor_started = measurement_started;
    let monitor = thread::spawn(move || {
        let leg = Duration::from_secs(u64::from(duration_secs));
        while !phase_finished.load(Ordering::Acquire) {
            let elapsed = monitor_started.elapsed();
            // Past the leg, nothing more is sent: an upload is waiting for the
            // gateway's count while its send buffers drain. A live rate kept
            // dividing by a growing time would sink on screen for as long as
            // the drain lasts, then jump to the result. The last live frame
            // stands until the result frame replaces it.
            if elapsed >= leg {
                break;
            }
            let bytes = phase_counters
                .iter()
                .map(|counter| counter.load(Ordering::Relaxed))
                .sum();
            emit_progress(
                &phase_progress,
                phase,
                (elapsed.as_secs_f64() / f64::from(duration_secs as u32)).min(1.0),
                rate_mbps(bytes, elapsed),
                bytes,
                global_started,
                phase_message(phase),
            );
            thread::park_timeout(Duration::from_millis(250));
        }
    });
    let mut streams = Vec::with_capacity(aether::speedtest::SPEEDTEST_TCP_STREAMS);
    let mut first_error = None;
    for worker in workers {
        match worker.join() {
            Ok(Ok(counters)) => streams.push(counters),
            Ok(Err(error)) if first_error.is_none() => first_error = Some(error),
            Ok(Err(_)) => {}
            Err(_) if first_error.is_none() => first_error = Some("flux TCP interrompu".into()),
            Err(_) => {}
        }
    }
    finished.store(true, Ordering::Release);
    monitor.thread().unpark();
    let _ = monitor.join();
    if let Some(error) = first_error {
        return Err(SpeedTestError::Transport(error));
    }
    let bytes = streams
        .iter()
        .fold(0u64, |sum, stream| sum.saturating_add(stream.total_bytes));
    if bytes == 0 {
        return Err(SpeedTestError::BadResponse("aucun octet TCP mesuré".into()));
    }
    // Counted where the bytes arrived, warm-up set aside, each stream over
    // its own window: the figure `iperf3 -P 4 -O 2` prints on its receiver
    // line.
    let mbps = aether::speedtest::tcp_rate_mbps(&streams).ok_or_else(|| {
        SpeedTestError::BadResponse("aucun octet TCP reçu après la mise en régime".into())
    })?;
    emit_progress(
        progress,
        phase,
        1.0,
        mbps,
        bytes,
        global_started,
        phase_message(phase),
    );
    Ok(RawMeasurement { mbps, bytes })
}

/// One TCP leg, without the latency probe or the progress a run carries.
#[cfg(test)]
pub(super) fn measure_raw_tcp_for_test(
    target: SocketAddr,
    mode: u8,
    duration_secs: u16,
) -> Result<RawMeasurement, SpeedTestError> {
    measure_raw_tcp_with_progress_for_test(target, mode, duration_secs, Arc::new(|_| {}))
}

/// As [`measure_raw_tcp_for_test`], with the leg's progress frames.
#[cfg(test)]
pub(super) fn measure_raw_tcp_with_progress_for_test(
    target: SocketAddr,
    mode: u8,
    duration_secs: u16,
    progress: SpeedTestProgressSink,
) -> Result<RawMeasurement, SpeedTestError> {
    let phase = if mode == aether::speedtest::SPEEDTEST_MODE_UPLOAD {
        SpeedTestPhase::TcpUpload
    } else {
        SpeedTestPhase::TcpDownload
    };
    measure_raw_tcp(
        target,
        mode,
        duration_secs,
        phase,
        &progress,
        Instant::now(),
    )
}

fn raw_tcp_stream(
    target: SocketAddr,
    mode: u8,
    duration_secs: u16,
    barrier: Arc<Barrier>,
    counter: &AtomicU64,
) -> Result<aether::speedtest::TcpReceiveCounters, String> {
    let session = next_session();
    // Every worker reaches the barrier, even when its connection or control
    // handshake fails. Otherwise the parent and the other streams could wait
    // forever for a peer that already returned an error.
    let prepared = (|| -> Result<TcpStream, String> {
        // A connection that never completes is the same fact as a latency
        // probe that never answers, and deserves the same sentence rather than
        // « os error 10060 ».
        let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5))
            .map_err(foreign_or_transport)?;
        stream
            .set_nodelay(true)
            .and_then(|_| {
                stream.set_read_timeout(Some(Duration::from_secs(u64::from(duration_secs) + 5)))
            })
            .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(5))))
            .map_err(|error| error.to_string())?;
        stream
            .write_all(&tcp_control(
                aether::speedtest::TCP_KIND_HELLO,
                mode,
                duration_secs,
                session,
            ))
            .map_err(foreign_or_transport)?;
        let mut ready = [0u8; aether::speedtest::TCP_CONTROL_BYTES];
        // The one place a foreign listener shows itself: the connection was
        // accepted, our control frame went out, and the answer never came —
        // because whatever is on this port does not speak this protocol.
        stream
            .read_exact(&mut ready)
            .map_err(foreign_or_transport)?;
        let (kind, ready_mode, ready_duration, ready_session) =
            parse_tcp_control(&ready).map_err(|error| {
                // Sixteen bytes arrived and they are not ours. Same conclusion
                // as a reset, reached from the other side: the port answers,
                // and not with Helios.
                foreign_service(&error.to_string())
            })?;
        if (kind, ready_mode, ready_duration, ready_session)
            != (
                aether::speedtest::TCP_KIND_READY,
                mode,
                duration_secs,
                session,
            )
        {
            return Err("réponse de préparation TCP invalide".into());
        }
        Ok(stream)
    })();
    let mut receive_buffer =
        if prepared.is_ok() && mode == aether::speedtest::SPEEDTEST_MODE_DOWNLOAD {
            vec![0; aether::speedtest::SPEEDTEST_TCP_BUFFER_BYTES]
        } else {
            if prepared.is_ok() {
                aether::speedtest::tcp_payload();
            }
            Vec::new()
        };
    barrier.wait();
    let mut stream = prepared?;
    let started = Instant::now();
    stream
        .write_all(&tcp_control(
            aether::speedtest::TCP_KIND_GO,
            mode,
            duration_secs,
            session,
        ))
        .map_err(|error| error.to_string())?;
    let mut total_bytes = 0u64;
    let mut next_report = started;
    match mode {
        aether::speedtest::SPEEDTEST_MODE_DOWNLOAD => {
            let mut meter = aether::speedtest::TcpReceiveMeter::new(started, duration_secs);
            loop {
                match stream.read(&mut receive_buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        let now = Instant::now();
                        meter.record(read, now);
                        total_bytes = total_bytes.saturating_add(read as u64);
                        publish_tcp_progress(counter, total_bytes, now, &mut next_report);
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        break
                    }
                    Err(error) => return Err(error.to_string()),
                }
            }
            counter.store(total_bytes, Ordering::Relaxed);
            Ok(meter.finish())
        }
        aether::speedtest::SPEEDTEST_MODE_UPLOAD => {
            let buffer = aether::speedtest::tcp_payload();
            let deadline = deadline::after(started, Duration::from_secs(u64::from(duration_secs)));
            let mut now = started;
            while now < deadline {
                let written = stream.write(buffer).map_err(|error| error.to_string())?;
                if written == 0 {
                    break;
                }
                // Live progress only: these bytes were handed to the socket,
                // not delivered. The result comes from the gateway's summary.
                total_bytes = total_bytes.saturating_add(written as u64);
                now = Instant::now();
                publish_tcp_progress(counter, total_bytes, now, &mut next_report);
            }
            counter.store(total_bytes, Ordering::Relaxed);
            stream
                .shutdown(Shutdown::Write)
                .map_err(|error| error.to_string())?;
            read_upload_summary(&mut stream, mode, duration_secs, session)
        }
        _ => Err("direction TCP invalide".into()),
    }
}

fn publish_tcp_progress(counter: &AtomicU64, bytes: u64, now: Instant, next_report: &mut Instant) {
    if now >= *next_report {
        counter.store(bytes, Ordering::Relaxed);
        *next_report = deadline::after(now, Duration::from_millis(50));
    }
}

/// What the gateway received on an upload stream.
///
/// The gateway sends it once it has read the end of the stream, so waiting
/// for it also waits for the send buffer to drain: the leg ends when the last
/// byte arrived, not when it was queued.
fn read_upload_summary(
    stream: &mut TcpStream,
    mode: u8,
    duration_secs: u16,
    session: u64,
) -> Result<aether::speedtest::TcpReceiveCounters, String> {
    let mut summary = [0u8; aether::speedtest::TCP_SUMMARY_BYTES];
    stream.read_exact(&mut summary).map_err(|error| {
        // The stream was served, so the port is ours: a close here is a
        // gateway that did not count, not a foreign listener.
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            "la passerelle a fermé le flux sans rendre son décompte de réception".to_string()
        } else {
            foreign_or_transport(error)
        }
    })?;
    let (control, counters) = summary.split_at(aether::speedtest::TCP_CONTROL_BYTES);
    let control: &[u8; aether::speedtest::TCP_CONTROL_BYTES] =
        control.try_into().map_err(|_| "résumé TCP tronqué")?;
    let header = parse_tcp_control(control).map_err(|error| error.to_string())?;
    if header
        != (
            aether::speedtest::TCP_KIND_SUMMARY,
            mode,
            duration_secs,
            session,
        )
    {
        return Err("résumé TCP de la passerelle invalide".into());
    }
    let counters: &[u8; aether::speedtest::TCP_COUNTERS_BYTES] =
        counters.try_into().map_err(|_| "résumé TCP tronqué")?;
    aether::speedtest::TcpReceiveCounters::decode(counters)
        .ok_or_else(|| "compteurs TCP de la passerelle incohérents".into())
}

pub(super) fn emit_progress(
    sink: &SpeedTestProgressSink,
    phase: SpeedTestPhase,
    fraction: f64,
    current_mbps: f64,
    bytes: u64,
    started: Instant,
    message: &str,
) {
    sink(SpeedTestProgress {
        phase,
        fraction: fraction.clamp(0.0, 1.0),
        current_mbps,
        bytes,
        elapsed_ms: saturating_millis(started.elapsed()),
        message: message.to_string(),
        latency_ms: None,
    });
}

/// The same sink, with the measured ping stamped on every frame it forwards.
fn with_latency(sink: SpeedTestProgressSink, latency_ms: f64) -> SpeedTestProgressSink {
    Arc::new(move |mut update: SpeedTestProgress| {
        update.latency_ms = Some(latency_ms);
        sink(update)
    })
}

pub(super) fn phase_message(phase: SpeedTestPhase) -> &'static str {
    match phase {
        SpeedTestPhase::Preparing => "Préparation des sockets directes",
        SpeedTestPhase::Latency => "Mesure de la latence UDP",
        SpeedTestPhase::TcpDownload => "TCP descendant · flux continus",
        SpeedTestPhase::TcpUpload => "TCP montant · flux continus",
        SpeedTestPhase::UdpDownload => "UDP descendant · perte et jitter",
        SpeedTestPhase::UdpUpload => "UDP montant · perte et jitter",
        SpeedTestPhase::Complete => "Mesure terminée",
    }
}

pub(super) fn validate_raw_duration(duration_secs: u16) -> Result<(), SpeedTestError> {
    if !(1..=aether::speedtest::SPEEDTEST_MAX_DURATION_SECS).contains(&duration_secs) {
        return Err(SpeedTestError::BadResponse(format!(
            "durée comprise entre 1 et {} secondes",
            aether::speedtest::SPEEDTEST_MAX_DURATION_SECS
        )));
    }
    Ok(())
}

pub(super) fn next_session() -> u64 {
    static SESSION: AtomicU64 = AtomicU64::new(1);
    SESSION.fetch_add(1, Ordering::Relaxed)
}
