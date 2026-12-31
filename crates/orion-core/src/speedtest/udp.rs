//! Paced UDP quality measurements over the raw v3 service.

use aether::speedtest::*;

use super::*;
use crate::deadline;

const UDP_READ_TIMEOUT: Duration = Duration::from_millis(100);
const UDP_END_WAIT: Duration = Duration::from_secs(2);
const UDP_SUMMARY_WAIT: Duration = Duration::from_secs(1);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

pub(super) struct UdpMeasurement {
    pub(super) bytes: u64,
    pub(super) quality: UdpQuality,
}

struct UdpLeg<'a> {
    socket: UdpSocket,
    session: u64,
    seconds: u16,
    rate: u16,
    phase: SpeedTestPhase,
    progress: &'a SpeedTestProgressSink,
    global_started: Instant,
    started: Instant,
}

pub(super) fn measure_raw_udp(
    target: SocketAddr,
    mode: u8,
    duration_secs: u16,
    rate_mbps: f64,
    phase: SpeedTestPhase,
    progress: &SpeedTestProgressSink,
    global_started: Instant,
) -> Result<UdpMeasurement, SpeedTestError> {
    let rate = encode_rate(rate_mbps);
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(raw_transport)?;
    socket.connect(target).map_err(raw_transport)?;
    socket
        .set_read_timeout(Some(UDP_READ_TIMEOUT))
        .map_err(raw_transport)?;
    if mode == SPEEDTEST_MODE_DOWNLOAD {
        enlarge_receive_buffer(&socket);
    }
    let mut leg = UdpLeg {
        socket,
        session: next_session(),
        seconds: duration_secs,
        rate,
        phase,
        progress,
        global_started,
        started: Instant::now(),
    };
    leg.start(mode)?;
    let result = match mode {
        SPEEDTEST_MODE_DOWNLOAD => leg.download()?,
        SPEEDTEST_MODE_UPLOAD => leg.upload()?,
        _ => return Err(SpeedTestError::BadResponse("direction UDP invalide".into())),
    };
    emit_progress(
        progress,
        phase,
        1.0,
        result.quality.received_mbps.unwrap_or_default(),
        result.bytes,
        global_started,
        phase_message(phase),
    );
    Ok(result)
}

impl UdpLeg<'_> {
    fn duration(&self) -> Duration {
        Duration::from_secs(self.seconds.into())
    }

    fn header(&self, kind: u8, mode: u8, sequence: u64) -> [u8; SPEEDTEST_UDP_HEADER_BYTES] {
        let mut frame = [0; SPEEDTEST_UDP_HEADER_BYTES];
        let (seconds, rate) = if kind == UDP_KIND_FINISH {
            (0, 0)
        } else {
            (self.seconds, self.rate)
        };
        write_udp_header(
            &mut frame,
            kind,
            mode,
            self.session,
            sequence,
            seconds,
            rate,
        );
        frame
    }

    fn start(&mut self, mode: u8) -> Result<(), SpeedTestError> {
        let hello = self.header(UDP_KIND_HELLO, mode, 0);
        self.socket.send(&hello).map_err(raw_udp_transport)?;
        let mut received = [0; SPEEDTEST_UDP_DATAGRAM_BYTES + 1];
        let deadline = deadline::after(Instant::now(), UDP_HANDSHAKE_TIMEOUT);
        let mut last_hello = Instant::now();
        loop {
            match self.socket.recv(&mut received) {
                Ok(length) => {
                    let frame = parse_client_udp_frame(received_datagram(&received, length)?)
                        .ok_or_else(|| {
                            SpeedTestError::BadResponse("préparation UDP invalide".into())
                        })?;
                    if frame.kind == UDP_KIND_READY
                        && frame.session == self.session
                        && frame.mode == mode
                        && frame.duration == self.seconds
                    {
                        break;
                    }
                }
                Err(error) if looks_unanswered(&error) => {}
                Err(error) => return Err(raw_udp_transport(error)),
            }
            if Instant::now() >= deadline {
                return Err(unreachable(&format!(
                    "la session UDP n'a pas été acceptée en {} s",
                    UDP_HANDSHAKE_TIMEOUT.as_secs()
                )));
            }
            if last_hello.elapsed() >= UDP_HANDSHAKE_RETRY {
                self.socket.send(&hello).map_err(raw_udp_transport)?;
                last_hello = Instant::now();
            }
        }
        self.socket
            .send(&self.header(UDP_KIND_GO, mode, 0))
            .map_err(raw_udp_transport)?;
        self.started = Instant::now();
        Ok(())
    }

    fn download(&self) -> Result<UdpMeasurement, SpeedTestError> {
        let mut packet = [0; SPEEDTEST_UDP_DATAGRAM_BYTES + 1];
        let mut deadline =
            deadline::after(self.started, self.duration().saturating_add(UDP_END_WAIT));
        let mut sequences = UdpSequences::default();
        let mut packets = 0u64;
        let mut sent = None;
        let mut jitter = ArrivalJitter::default();
        let mut last_report = self.started;
        while Instant::now() < deadline {
            match self.socket.recv(&mut packet) {
                Ok(length) => {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let Some(frame) = parse_client_udp_frame(received_datagram(&packet, length)?)
                    else {
                        continue;
                    };
                    if frame.session != self.session || frame.mode != SPEEDTEST_MODE_DOWNLOAD {
                        continue;
                    }
                    if frame.kind == UDP_KIND_DATA
                        && frame.payload.len() == SPEEDTEST_UDP_PAYLOAD_BYTES
                        && sent.is_none_or(|sent| frame.sequence < sent)
                        && sequences.insert(frame.sequence)
                    {
                        packets = packets.saturating_add(1);
                        jitter.record(now);
                    } else if frame.kind == UDP_KIND_END
                        && sent.is_none()
                        && frame.duration == self.seconds
                    {
                        if let Some((count, bytes)) = counters(frame.payload) {
                            if count == frame.sequence
                                && payload_matches(count, bytes)
                                && sequences.highest().is_none_or(|highest| highest < count)
                            {
                                sent = Some(count);
                                deadline = deadline.min(deadline::after(now, UDP_DRAIN));
                            }
                        }
                    }
                    if sent == Some(packets) {
                        break;
                    }
                }
                Err(error) if looks_unanswered(&error) => {}
                Err(error) => return Err(raw_udp_transport(error)),
            }
            self.report(
                packets.saturating_mul(SPEEDTEST_UDP_PAYLOAD_BYTES as u64),
                &mut last_report,
            );
        }
        // If END is lost, the local data still supplies a received rate, but
        // there is no denominator for loss or evidence of the offered rate.
        let received = (packets != 0 || sent.is_some()).then_some(packets);
        Ok(self.result(sent, received, jitter.millis()))
    }

    fn upload(&self) -> Result<UdpMeasurement, SpeedTestError> {
        let mut packet = [0; SPEEDTEST_UDP_DATAGRAM_BYTES];
        fill_payload(&mut packet[SPEEDTEST_UDP_HEADER_BYTES..]);
        // Payload preparation takes place outside the sender's pacing window.
        let started = Instant::now();
        let deadline = deadline::after(started, self.duration());
        let pacer = Pacer::new(decode_rate(self.rate), packet.len(), started);
        let mut sent = 0u64;
        let mut last_report = started;
        let mut header = [0; SPEEDTEST_UDP_HEADER_BYTES];
        write_udp_header(
            &mut header,
            UDP_KIND_DATA,
            SPEEDTEST_MODE_UPLOAD,
            self.session,
            0,
            self.seconds,
            self.rate,
        );
        packet[..SPEEDTEST_UDP_HEADER_BYTES].copy_from_slice(&header);
        while Instant::now() < deadline {
            packet[20..28].copy_from_slice(&sent.to_be_bytes());
            self.socket.send(&packet).map_err(raw_udp_transport)?;
            sent = sent.saturating_add(1);
            pacer.after_sending(sent, deadline);
            self.report(
                sent.saturating_mul(SPEEDTEST_UDP_PAYLOAD_BYTES as u64),
                &mut last_report,
            );
        }

        let finish = self.header(UDP_KIND_FINISH, SPEEDTEST_MODE_UPLOAD, sent);
        self.socket.send(&finish).map_err(raw_udp_transport)?;
        let mut last_finish = Instant::now();
        let deadline = deadline::after(last_finish, UDP_SUMMARY_WAIT);
        let mut summary = [0; SPEEDTEST_UDP_DATAGRAM_BYTES + 1];
        while Instant::now() < deadline {
            match self.socket.recv(&mut summary) {
                Ok(length) => {
                    if let Some(frame) =
                        parse_client_udp_frame(received_datagram(&summary, length)?)
                    {
                        if frame.kind == UDP_KIND_SUMMARY
                            && frame.session == self.session
                            && frame.mode == SPEEDTEST_MODE_UPLOAD
                        {
                            if let Some((bytes, packets)) = counters(frame.payload) {
                                if packets == frame.sequence
                                    && packets <= sent
                                    && payload_matches(packets, bytes)
                                {
                                    return Ok(self.result(Some(sent), Some(packets), None));
                                }
                            }
                        }
                    }
                }
                Err(error) if looks_unanswered(&error) => {}
                Err(error) => return Err(raw_udp_transport(error)),
            }
            if Instant::now() < deadline && last_finish.elapsed() >= UDP_HANDSHAKE_RETRY {
                self.socket.send(&finish).map_err(raw_udp_transport)?;
                last_finish = Instant::now();
            }
        }
        Ok(self.result(Some(sent), None, None))
    }

    fn result(
        &self,
        sent: Option<u64>,
        received: Option<u64>,
        jitter_ms: Option<f64>,
    ) -> UdpMeasurement {
        let bytes = |packets: u64| packets.saturating_mul(SPEEDTEST_UDP_PAYLOAD_BYTES as u64);
        let rate = |packets| rate_mbps(bytes(packets), self.duration());
        UdpMeasurement {
            bytes: received.map_or(0, bytes),
            quality: UdpQuality {
                offered_mbps: sent.map(rate),
                received_mbps: received.map(rate),
                sent_packets: sent,
                received_packets: received,
                loss_pct: packet_loss(sent, received),
                jitter_ms,
            },
        }
    }

    fn report(&self, bytes: u64, last_report: &mut Instant) {
        let now = Instant::now();
        if now.duration_since(*last_report) >= PROGRESS_INTERVAL {
            let elapsed = now.duration_since(self.started);
            emit_progress(
                self.progress,
                self.phase,
                (elapsed.as_secs_f64() / f64::from(self.seconds)).min(1.0),
                rate_mbps(bytes, elapsed),
                bytes,
                self.global_started,
                phase_message(self.phase),
            );
            *last_report = now;
        }
    }
}

pub(super) fn packet_loss(sent: Option<u64>, received: Option<u64>) -> Option<f64> {
    let (sent, received) = (sent?, received?);
    // `received <= sent` is checked first, so the difference is never negative.
    (sent != 0 && received <= sent)
        .then(|| sent.saturating_sub(received) as f64 * 100.0 / sent as f64)
}

fn counters(payload: &[u8]) -> Option<(u64, u64)> {
    let words: &[u8; 16] = payload.try_into().ok()?;
    Some((
        u64::from_be_bytes(words[..8].try_into().ok()?),
        u64::from_be_bytes(words[8..].try_into().ok()?),
    ))
}

fn payload_matches(packets: u64, bytes: u64) -> bool {
    packets.checked_mul(SPEEDTEST_UDP_PAYLOAD_BYTES as u64) == Some(bytes)
}

#[derive(Default)]
struct ArrivalJitter {
    last: Option<Instant>,
    interval: Option<Duration>,
    sum: Duration,
    samples: u64,
}

impl ArrivalJitter {
    fn record(&mut self, now: Instant) {
        if let Some(previous) = self.last.replace(now) {
            let interval = now.duration_since(previous);
            if let Some(previous) = self.interval.replace(interval) {
                self.sum = self.sum.saturating_add(interval.abs_diff(previous));
                self.samples = self.samples.saturating_add(1);
            }
        }
    }

    fn millis(&self) -> Option<f64> {
        (self.samples != 0).then_some(self.sum.as_secs_f64() * 1_000.0 / self.samples as f64)
    }
}

/// The part of a receive buffer that `recv` filled: `recv` never reports more
/// bytes than the buffer holds, so a missing part is a broken socket contract.
pub(super) fn received_datagram(buffer: &[u8], length: usize) -> Result<&[u8], SpeedTestError> {
    buffer.get(..length).ok_or_else(|| {
        SpeedTestError::BadResponse("datagramme UDP hors du tampon de réception".into())
    })
}

fn enlarge_receive_buffer(socket: &UdpSocket) {
    let socket = socket2::SockRef::from(socket);
    if let Err(error) = socket.set_recv_buffer_size(SPEEDTEST_UDP_RECV_BUFFER_BYTES) {
        tracing::warn!(%error, "raw speedtest UDP: receive buffer left at its default size");
    }
    if let Ok(granted) = socket.recv_buffer_size() {
        tracing::debug!(granted, "raw speedtest UDP receive buffer");
    }
}
