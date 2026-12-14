//! Event-driven UDP service for the raw v3 speedtest.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use aether::speedtest::*;
use tokio::{
    net::UdpSocket,
    sync::watch,
    task::JoinSet,
    time::{self, Instant},
};

use super::{auth, stopping, validate_duration, validate_mode, AppState};

const MAX_SESSIONS: usize = 32;
const MAX_SESSIONS_PER_SOURCE: usize = 4;
const HELLO_LIFETIME: Duration = Duration::from_secs(3);
const SUMMARY_LIFETIME: Duration = Duration::from_secs(2);
const SUMMARY_RETRY_GAP: Duration = Duration::from_millis(100);
const END_REPETITIONS: usize = 5;
const END_GAP: Duration = Duration::from_millis(20);

type SessionKey = (SocketAddr, u64);
type Sessions = std::collections::HashMap<SessionKey, Session>;

pub(super) async fn run_udp_server(
    socket: UdpSocket,
    state: &AppState,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    enlarge_receive_buffer(&socket);
    let socket = Arc::new(socket);
    let mut buffer = [0; SPEEDTEST_UDP_DATAGRAM_BYTES + 1];
    let mut sessions = Sessions::new();
    let mut downloads = JoinSet::new();
    let timer = time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let mut armed = false;
    loop {
        tokio::select! {
            biased;
            _ = stopping(&mut shutdown) => return Ok(()),
            _ = &mut timer, if armed => {
                expire_sessions(&socket, &mut sessions).await;
            }
            Some(result) = downloads.join_next() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "raw speedtest UDP download worker stopped");
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let (length, address) = match received {
                    Ok(received) => received,
                    // Windows surfaces ICMP port-unreachable and oversized datagrams as errors.
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset
                        || (cfg!(windows) && error.raw_os_error() == Some(10040)) => continue,
                    Err(error) => return Err(error.into()),
                };
                // recv_from reports at most the buffer's length: anything else
                // is a broken socket contract, not a datagram to skip.
                let Some(datagram) = buffer.get(..length) else {
                    return Err(anyhow::anyhow!(
                        "UDP receive reported {length} bytes into a {}-byte buffer",
                        buffer.len()
                    ));
                };
                let Some(frame) = parse_udp_frame(datagram) else {
                    continue;
                };
                let key = (address, frame.session);
                if frame.kind == UDP_KIND_DATA {
                    // The transfer path does one lookup. No sweep, timer
                    // reset, allocation or authorization lookup per datagram.
                    if let Some(session) = sessions.get_mut(&key) {
                        session.record_data(&frame, Instant::now());
                    }
                    continue;
                }
                handle_control(&socket, state, &mut sessions, &mut downloads, key, frame).await;
            }
        }
        let deadline = sessions.values().map(|session| session.deadline).min();
        armed = deadline.is_some();
        if let Some(deadline) = deadline {
            timer.as_mut().reset(deadline);
        }
    }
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

struct Session {
    mode: u8,
    duration: u16,
    rate: u16,
    deadline: Instant,
    phase: SessionPhase,
}

enum SessionPhase {
    Ready,
    Download,
    Upload(Box<Upload>),
    Complete {
        summary: Summary,
        last_reply: Instant,
    },
}

#[derive(Default)]
struct Upload {
    sequences: UdpSequences,
    summary: Summary,
    sent: Option<u64>,
}

#[derive(Clone, Copy, Default)]
struct Summary {
    bytes: u64,
    packets: u64,
}

impl Session {
    fn record_data(&mut self, frame: &UdpFrame<'_>, now: Instant) {
        if frame.mode != self.mode || now >= self.deadline || frame.payload.is_empty() {
            return;
        }
        if let SessionPhase::Upload(upload) = &mut self.phase {
            if upload.sent.is_none_or(|sent| frame.sequence < sent)
                && upload.sequences.insert(frame.sequence)
            {
                // Statistics: saturate rather than wrap; 2^64 datagrams cannot arrive.
                upload.summary.packets = upload.summary.packets.saturating_add(1);
                upload.summary.bytes = upload
                    .summary
                    .bytes
                    .saturating_add(frame.payload.len() as u64);
            }
        }
    }
}

async fn handle_control(
    socket: &Arc<UdpSocket>,
    state: &AppState,
    sessions: &mut Sessions,
    downloads: &mut JoinSet<()>,
    key: SessionKey,
    mut frame: UdpFrame<'_>,
) {
    let (address, session_id) = key;
    let now = Instant::now();
    if matches!(frame.kind, UDP_KIND_PING | UDP_KIND_HELLO) {
        if auth::resolve_source(state, address.ip()).await.is_none() {
            return;
        }
        if frame.kind == UDP_KIND_PING {
            frame.kind = UDP_KIND_PONG;
            let response = UdpFrame {
                mode: 0,
                sequence: 0,
                duration: 0,
                rate: 0,
                payload: &[],
                ..frame
            };
            send_control(socket, address, response).await;
            return;
        }
        if validate_mode(frame.mode).is_err() || validate_duration(frame.duration).is_err() {
            return;
        }
        if !sessions.contains_key(&key)
            && (sessions.len() >= MAX_SESSIONS
                || sessions
                    .keys()
                    .filter(|(peer, _)| peer.ip() == address.ip())
                    .count()
                    >= MAX_SESSIONS_PER_SOURCE)
        {
            return;
        }
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "HELLO_LIFETIME is 3 s; a monotonic instant plus 3 s stays inside the Instant range"
        )]
        let deadline = now + HELLO_LIFETIME;
        let session = sessions.entry(key).or_insert(Session {
            mode: frame.mode,
            duration: frame.duration,
            rate: frame.rate,
            deadline,
            phase: SessionPhase::Ready,
        });
        if matches!(session.phase, SessionPhase::Ready)
            && now < session.deadline
            && (session.mode, session.duration, session.rate)
                == (frame.mode, frame.duration, frame.rate)
        {
            send_control(
                socket,
                address,
                UdpFrame {
                    kind: UDP_KIND_READY,
                    sequence: 0,
                    rate: 0,
                    payload: &[],
                    ..frame
                },
            )
            .await;
        }
        return;
    }

    let Some(session) = sessions.get_mut(&key) else {
        return;
    };
    if now >= session.deadline || frame.mode != session.mode {
        return;
    }
    match (frame.kind, &mut session.phase) {
        (UDP_KIND_GO, SessionPhase::Ready) if frame.duration == session.duration => {
            if auth::resolve_source(state, address.ip()).await.is_none() {
                sessions.remove(&key);
                return;
            }
            // The duration was validated at HELLO (at most 30 s), so these
            // sums stay a few tens of seconds past `now`.
            let duration = Duration::from_secs(u64::from(session.duration));
            if session.mode == SPEEDTEST_MODE_UPLOAD {
                #[expect(
                    clippy::arithmetic_side_effects,
                    reason = "duration is at most 30 s (validated at HELLO) plus 100 ms; stays inside the Instant range"
                )]
                let deadline = now + duration + UDP_DRAIN;
                session.deadline = deadline;
                session.phase = SessionPhase::Upload(Box::default());
            } else if downloads.len() < MAX_SESSIONS {
                #[expect(
                    clippy::arithmetic_side_effects,
                    reason = "duration is at most 30 s (validated at HELLO) plus 2 s; stays inside the Instant range"
                )]
                let deadline = now + duration + SUMMARY_LIFETIME;
                session.deadline = deadline;
                session.phase = SessionPhase::Download;
                let socket = Arc::clone(socket);
                let seconds = session.duration;
                let rate = session.rate;
                downloads.spawn(async move {
                    send_download(&socket, address, session_id, seconds, rate).await;
                });
            }
        }
        (UDP_KIND_FINISH, SessionPhase::Upload(upload))
            if upload.sent.is_none()
                && upload
                    .sequences
                    .highest()
                    .is_none_or(|highest| highest < frame.sequence) =>
        {
            upload.sent = Some(frame.sequence);
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "100 ms past a monotonic instant stays inside the Instant range"
            )]
            let drain_end = now + UDP_DRAIN;
            session.deadline = session.deadline.min(drain_end);
        }
        (
            UDP_KIND_FINISH,
            SessionPhase::Complete {
                summary,
                last_reply,
            },
        ) if now.duration_since(*last_reply) >= SUMMARY_RETRY_GAP => {
            *last_reply = now;
            send_summary(socket, key, *summary).await;
        }
        _ => {}
    }
}

async fn expire_sessions(socket: &UdpSocket, sessions: &mut Sessions) {
    let now = Instant::now();
    let mut summaries = Vec::new();
    sessions.retain(|key, session| {
        if session.deadline > now {
            return true;
        }
        if let SessionPhase::Upload(upload) = &session.phase {
            let summary = upload.summary;
            session.phase = SessionPhase::Complete {
                summary,
                last_reply: now,
            };
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "SUMMARY_LIFETIME is 2 s; a monotonic instant plus 2 s stays inside the Instant range"
            )]
            let deadline = now + SUMMARY_LIFETIME;
            session.deadline = deadline;
            summaries.push((*key, summary));
            return true;
        }
        false
    });
    for (key, summary) in summaries {
        send_summary(socket, key, summary).await;
    }
}

async fn send_download(
    socket: &UdpSocket,
    address: SocketAddr,
    session: u64,
    duration: u16,
    rate: u16,
) {
    let mut packet = [0; SPEEDTEST_UDP_DATAGRAM_BYTES];
    fill_payload(&mut packet[SPEEDTEST_UDP_HEADER_BYTES..]);
    let started = std::time::Instant::now();
    // `duration` was validated at HELLO (at most 30 s).
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "duration is at most 30 s (validated at HELLO); the deadline stays inside the Instant range"
    )]
    let deadline = started + Duration::from_secs(u64::from(duration));
    let pacer = Pacer::new(decode_rate(rate), packet.len(), started);
    let mut sequence = 0u64;
    let header = UdpFrame {
        kind: UDP_KIND_DATA,
        mode: SPEEDTEST_MODE_DOWNLOAD,
        session,
        sequence,
        duration,
        rate,
        payload: &[],
    }
    .header();
    packet[..SPEEDTEST_UDP_HEADER_BYTES].copy_from_slice(&header);
    let transfer = async {
        while std::time::Instant::now() < deadline {
            packet[20..28].copy_from_slice(&sequence.to_be_bytes());
            socket.send_to(&packet, address).await?;
            sequence = sequence.checked_add(1).ok_or_else(|| {
                std::io::Error::other("raw speedtest UDP download sequence exhausted")
            })?;
            if let Some(delay) = pacer.delay_after_sending(sequence, deadline) {
                time::sleep(delay).await;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    if matches!(
        time::timeout_at(deadline.into(), transfer).await,
        Ok(Err(_))
    ) {
        return;
    }
    let mut payload = [0; 16];
    payload[..8].copy_from_slice(&sequence.to_be_bytes());
    // A byte count reported to the client: saturate, as for any statistic.
    payload[8..].copy_from_slice(
        &sequence
            .saturating_mul(SPEEDTEST_UDP_PAYLOAD_BYTES as u64)
            .to_be_bytes(),
    );
    let end = UdpFrame {
        kind: UDP_KIND_END,
        mode: SPEEDTEST_MODE_DOWNLOAD,
        session,
        sequence,
        duration,
        rate: 0,
        payload: &payload,
    };
    for attempt in 0..END_REPETITIONS {
        if attempt != 0 {
            time::sleep(END_GAP).await;
        }
        send_control(socket, address, end).await;
    }
}

async fn send_summary(socket: &UdpSocket, (address, session): SessionKey, summary: Summary) {
    let mut payload = [0; 16];
    payload[..8].copy_from_slice(&summary.bytes.to_be_bytes());
    payload[8..].copy_from_slice(&summary.packets.to_be_bytes());
    send_control(
        socket,
        address,
        UdpFrame {
            kind: UDP_KIND_SUMMARY,
            mode: SPEEDTEST_MODE_UPLOAD,
            session,
            sequence: summary.packets,
            duration: 0,
            rate: 0,
            payload: &payload,
        },
    )
    .await;
}

async fn send_control(socket: &UdpSocket, address: SocketAddr, frame: UdpFrame<'_>) {
    let mut buffer = [0; SPEEDTEST_UDP_HEADER_BYTES + 16];
    let packet = match frame.encode(&mut buffer) {
        Ok(packet) => packet,
        Err(error) => {
            tracing::warn!(%error, "raw speedtest UDP control frame not sent");
            return;
        }
    };
    // Control traffic is expendable on UDP. A congested socket must not stall
    // reception, session expiry or shutdown for long.
    let _ = time::timeout(UDP_DRAIN, socket.send_to(packet, address)).await;
}

#[derive(Clone, Copy)]
pub(super) struct UdpFrame<'a> {
    pub(super) kind: u8,
    pub(super) mode: u8,
    pub(super) session: u64,
    pub(super) sequence: u64,
    pub(super) duration: u16,
    pub(super) rate: u16,
    pub(super) payload: &'a [u8],
}

impl UdpFrame<'_> {
    /// The fixed header in wire order. Its fields add up to exactly
    /// `SPEEDTEST_UDP_HEADER_BYTES` (8 + 1 + 1 + 1 + 1 + 8 + 8 + 2 + 2).
    pub(super) fn header(self) -> [u8; SPEEDTEST_UDP_HEADER_BYTES] {
        let fields: [&[u8]; 9] = [
            &SPEEDTEST_MAGIC,
            &[SPEEDTEST_PROTOCOL_VERSION],
            &[self.kind],
            &[self.mode],
            &[0],
            &self.session.to_be_bytes(),
            &self.sequence.to_be_bytes(),
            &self.duration.to_be_bytes(),
            &self.rate.to_be_bytes(),
        ];
        let mut header = [0; SPEEDTEST_UDP_HEADER_BYTES];
        for (byte, source) in header.iter_mut().zip(fields.into_iter().flatten()) {
            *byte = *source;
        }
        header
    }

    pub(super) fn encode(self, packet: &mut [u8]) -> std::io::Result<&[u8]> {
        let too_small = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDP control frame does not fit its packet buffer",
            )
        };
        let length = SPEEDTEST_UDP_HEADER_BYTES
            .checked_add(self.payload.len())
            .ok_or_else(too_small)?;
        let frame = packet.get_mut(..length).ok_or_else(too_small)?;
        let (header, payload) = frame
            .split_at_mut_checked(SPEEDTEST_UDP_HEADER_BYTES)
            .ok_or_else(too_small)?;
        header.copy_from_slice(&self.header());
        payload.copy_from_slice(self.payload);
        Ok(frame)
    }
}

pub(super) fn parse_udp_frame(packet: &[u8]) -> Option<UdpFrame<'_>> {
    if !(SPEEDTEST_UDP_HEADER_BYTES..=SPEEDTEST_UDP_DATAGRAM_BYTES).contains(&packet.len()) {
        return None;
    }
    let (header, payload) = packet.split_first_chunk::<SPEEDTEST_UDP_HEADER_BYTES>()?;
    if header[..8] != SPEEDTEST_MAGIC || header[8] != SPEEDTEST_PROTOCOL_VERSION {
        return None;
    }
    Some(UdpFrame {
        kind: header[9],
        mode: header[10],
        session: u64::from_be_bytes(header[12..20].try_into().ok()?),
        sequence: u64::from_be_bytes(header[20..28].try_into().ok()?),
        duration: u16::from_be_bytes(header[28..30].try_into().ok()?),
        rate: u16::from_be_bytes(header[30..32].try_into().ok()?),
        payload,
    })
}
