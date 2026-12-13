//! Bounded in-tunnel transfers used by Orion's performance screen.
//!
//! These routes are behind [`crate::auth::require_peer`]. The source VIP is
//! therefore the authentication; no profile name, public key or additional
//! token is accepted from the client. Bodies are streamed in both directions:
//! allocating an entire test payload on every request would benchmark the
//! gateway allocator as much as the WireGuard path.

use std::{
    collections::HashMap,
    convert::Infallible,
    io::{Read as _, Write as _},
    net::{Shutdown, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    extract::{Query, Request},
    http::{header, HeaderValue, StatusCode},
    response::Response,
};
use futures_util::{stream, StreamExt as _};
use serde::Deserialize;

use aether::speedtest::{self as protocol, TcpReceiveMeter};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
    task::{Id, JoinSet},
    time::{self, Instant as TokioInstant},
};

use crate::{auth, AppState};

mod udp;

const TCP_READ_TIMEOUT: Duration = Duration::from_secs(35);
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TCP_STREAMS: usize = 32;
// Covers HELLO/GO and the maximum leg plus drain, including a peer that
// supplies bytes just often enough to avoid its socket's inactivity timeout.
const TCP_SESSION_LIFETIME: Duration = Duration::from_secs(75);

/// Starts the raw TCP/UDP service used by Orion's primary speedtest.
/// Both listeners wait on socket readiness. The timed TCP transfer still uses
/// the blocking socket directly, with a bounded number of workers.
pub async fn serve_raw(
    state: AppState,
    bind: SocketAddr,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let tcp = TcpListener::bind(bind)
        .await
        .map_err(|error| anyhow::anyhow!("binding raw speedtest TCP on {bind}: {error}"))?;
    let udp = UdpSocket::bind(bind)
        .await
        .map_err(|error| anyhow::anyhow!("binding raw speedtest UDP on {bind}: {error}"))?;
    tracing::info!("raw speedtest TCP/UDP listening on {bind}");

    tokio::try_join!(
        run_tcp_server(tcp, &state, shutdown.clone()),
        udp::run_udp_server(udp, &state, shutdown),
    )?;
    Ok(())
}

async fn stopping(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopping| *stopping).await;
}

#[derive(Default)]
struct TcpWorkers {
    tasks: JoinSet<()>,
    sockets: HashMap<Id, (TcpStream, TokioInstant)>,
}

impl TcpWorkers {
    fn close(&self) {
        for (socket, _) in self.sockets.values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    fn expire(&mut self, now: TokioInstant) {
        self.sockets.retain(|_, (socket, deadline)| {
            if *deadline > now {
                return true;
            }
            let _ = socket.shutdown(Shutdown::Both);
            false
        });
    }
}

impl Drop for TcpWorkers {
    fn drop(&mut self) {
        // Blocking tasks cannot be aborted, but closing their sockets wakes
        // readers and writers even if the peer left a frame unfinished.
        self.close();
    }
}

async fn run_tcp_server(
    listener: TcpListener,
    state: &AppState,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut workers = TcpWorkers::default();
    loop {
        let expiry = workers
            .sockets
            .values()
            .map(|(_, deadline)| *deadline)
            .min();
        let expire = async {
            match expiry {
                Some(expiry) => time::sleep_until(expiry).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            _ = stopping(&mut shutdown) => break,
            _ = expire => workers.expire(TokioInstant::now()),
            Some(result) = workers.tasks.join_next_with_id() => {
                match result {
                    Ok((id, ())) => { workers.sockets.remove(&id); }
                    Err(error) => {
                        workers.sockets.remove(&error.id());
                        tracing::warn!(%error, "raw speedtest TCP worker stopped");
                    }
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                if workers.tasks.len() >= MAX_TCP_STREAMS {
                    continue;
                }
                if auth::resolve_source(state, peer.ip()).await.is_none() {
                    tracing::warn!(source = %peer, "raw speedtest TCP refused: unknown WireGuard peer");
                    continue;
                }
                let stream = stream.into_std()?;
                stream.set_nonblocking(false)?;
                let close = stream.try_clone()?;
                let task = workers.tasks.spawn_blocking(move || {
                    if let Err(error) = handle_tcp_session(stream) {
                        tracing::debug!(source = %peer, %error, "raw speedtest TCP session ended");
                    }
                });
                #[expect(
                    clippy::arithmetic_side_effects,
                    reason = "TCP_SESSION_LIFETIME is the fixed 75-second constant; the tokio instant plus it stays in range"
                )]
                let until = TokioInstant::now() + TCP_SESSION_LIFETIME;
                workers.sockets.insert(task.id(), (close, until));
            }
        }
    }
    workers.close();
    while let Some(result) = workers.tasks.join_next().await {
        if let Err(error) = result {
            tracing::warn!(%error, "raw speedtest TCP worker stopped during shutdown");
        }
    }
    Ok(())
}

fn handle_tcp_session(mut stream: TcpStream) -> anyhow::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(TCP_READ_TIMEOUT))?;
    stream.set_write_timeout(Some(TCP_WRITE_TIMEOUT))?;
    let mut hello = [0u8; aether::speedtest::TCP_CONTROL_BYTES];
    stream.read_exact(&mut hello)?;
    let (kind, mode, duration, session) = parse_tcp_control(&hello)?;
    anyhow::ensure!(
        kind == aether::speedtest::TCP_KIND_HELLO,
        "invalid speedtest TCP hello"
    );
    validate_mode(mode)?;
    let duration = validate_duration(duration)?;
    let mut receive_buffer = if mode == protocol::SPEEDTEST_MODE_UPLOAD {
        vec![0u8; protocol::SPEEDTEST_TCP_BUFFER_BYTES]
    } else {
        protocol::tcp_payload();
        Vec::new()
    };
    stream.write_all(&tcp_control(
        aether::speedtest::TCP_KIND_READY,
        mode,
        duration,
        session,
    ))?;
    let mut go = [0u8; aether::speedtest::TCP_CONTROL_BYTES];
    stream.read_exact(&mut go)?;
    let (kind, go_mode, go_duration, go_session) = parse_tcp_control(&go)?;
    anyhow::ensure!(
        kind == aether::speedtest::TCP_KIND_GO,
        "invalid speedtest TCP start"
    );
    anyhow::ensure!(
        (go_mode, go_duration, go_session) == (mode, duration, session),
        "speedtest TCP start does not match its hello"
    );

    let started = Instant::now();
    // `duration` was validated above (at most SPEEDTEST_MAX_DURATION_SECS).
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "duration is at most 30 s (validate_duration above); the deadline stays inside the Instant range"
    )]
    let deadline = started + Duration::from_secs(u64::from(duration));
    match mode {
        aether::speedtest::SPEEDTEST_MODE_DOWNLOAD => {
            let buffer = protocol::tcp_payload();
            while Instant::now() < deadline {
                if stream.write(buffer)? == 0 {
                    break;
                }
            }
            stream.shutdown(Shutdown::Write)?;
        }
        aether::speedtest::SPEEDTEST_MODE_UPLOAD => {
            // The client counts nothing itself: what it handed to its socket
            // includes its send buffer. This end is where the bytes arrive,
            // so this end reports them.
            let mut meter = TcpReceiveMeter::new(started, duration);
            loop {
                match stream.read(&mut receive_buffer) {
                    Ok(0) => break,
                    Ok(read) => meter.record(read, Instant::now()),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        break
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            let mut summary = [0u8; aether::speedtest::TCP_SUMMARY_BYTES];
            summary[..aether::speedtest::TCP_CONTROL_BYTES].copy_from_slice(&tcp_control(
                aether::speedtest::TCP_KIND_SUMMARY,
                mode,
                duration,
                session,
            ));
            summary[aether::speedtest::TCP_CONTROL_BYTES..]
                .copy_from_slice(&meter.finish().encode());
            stream.write_all(&summary)?;
        }
        _ => anyhow::bail!("unsupported speedtest direction"),
    }
    Ok(())
}

fn tcp_control(
    kind: u8,
    mode: u8,
    duration: u16,
    session: u64,
) -> [u8; aether::speedtest::TCP_CONTROL_BYTES] {
    let mut frame = [0u8; aether::speedtest::TCP_CONTROL_BYTES];
    frame[..8].copy_from_slice(&aether::speedtest::SPEEDTEST_MAGIC);
    frame[8] = aether::speedtest::SPEEDTEST_PROTOCOL_VERSION;
    frame[9] = kind;
    frame[10] = mode;
    frame[12..14].copy_from_slice(&duration.to_be_bytes());
    frame[16..24].copy_from_slice(&session.to_be_bytes());
    frame
}

fn parse_tcp_control(
    frame: &[u8; aether::speedtest::TCP_CONTROL_BYTES],
) -> anyhow::Result<(u8, u8, u16, u64)> {
    anyhow::ensure!(
        frame[..8] == aether::speedtest::SPEEDTEST_MAGIC,
        "invalid speedtest TCP magic"
    );
    anyhow::ensure!(
        frame[8] == aether::speedtest::SPEEDTEST_PROTOCOL_VERSION,
        "unsupported speedtest TCP version"
    );
    Ok((
        frame[9],
        frame[10],
        u16::from_be_bytes(frame[12..14].try_into()?),
        u64::from_be_bytes(frame[16..24].try_into()?),
    ))
}

fn validate_mode(mode: u8) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(
            mode,
            aether::speedtest::SPEEDTEST_MODE_DOWNLOAD | aether::speedtest::SPEEDTEST_MODE_UPLOAD
        ),
        "unsupported speedtest direction"
    );
    Ok(())
}

fn validate_duration(duration: u16) -> anyhow::Result<u16> {
    anyhow::ensure!(
        (1..=aether::speedtest::SPEEDTEST_MAX_DURATION_SECS).contains(&duration),
        "invalid speedtest duration"
    );
    Ok(duration)
}

/// Maximum payload accepted in either direction of one request.
pub const MAX_TRANSFER_BYTES: usize = 64 * 1024 * 1024;
/// Safe default for a manual probe. Orion always sends its calibrated size.
pub const DEFAULT_TRANSFER_BYTES: usize = 8 * 1024 * 1024;
// Large frames keep userspace polling and reference-count churn negligible on
// multi-gigabit links; socket backpressure still slices them for the network.
const STREAM_CHUNK_BYTES: usize = 1024 * 1024;

const _: () = assert!(STREAM_CHUNK_BYTES <= protocol::SPEEDTEST_TCP_BUFFER_BYTES);
/// One deterministic non-repeating chunk, generated once for the process.
/// WireGuard itself does not compress, but a realistic payload also prevents a
/// future HTTP middleware from making the benchmark accidentally optimistic.
#[expect(
    clippy::indexing_slicing,
    reason = "tcp_payload() holds SPEEDTEST_TCP_BUFFER_BYTES bytes, and the const assert above keeps STREAM_CHUNK_BYTES within that"
)]
static DOWNLOAD_CHUNK: std::sync::LazyLock<Bytes> =
    std::sync::LazyLock::new(|| Bytes::from_static(&protocol::tcp_payload()[..STREAM_CHUNK_BYTES]));

#[derive(Debug, Deserialize)]
pub struct TransferQuery {
    bytes: Option<usize>,
}

impl TransferQuery {
    fn requested_bytes(&self) -> Result<usize, (StatusCode, String)> {
        let bytes = self.bytes.unwrap_or(DEFAULT_TRANSFER_BYTES);
        if bytes == 0 || bytes > MAX_TRANSFER_BYTES {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "la taille du speedtest doit être comprise entre 1 et {MAX_TRANSFER_BYTES} octets"
                ),
            ));
        }
        Ok(bytes)
    }
}

/// A cheap authenticated round-trip probe.
pub async fn ping() -> StatusCode {
    StatusCode::NO_CONTENT
}

/// Streams a bounded payload to the client without a per-request large buffer.
pub async fn download(
    Query(query): Query<TransferQuery>,
) -> Result<Response, (StatusCode, String)> {
    let bytes = query.requested_bytes()?;
    let stream = stream::unfold(
        (bytes, DOWNLOAD_CHUNK.clone()),
        |(remaining, chunk)| async move {
            if remaining == 0 {
                return None;
            }
            let emitted = remaining.min(chunk.len());
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "emitted is the minimum of remaining and a chunk length, so it is at most remaining"
            )]
            let left = remaining - emitted;
            Some((
                Ok::<Bytes, Infallible>(chunk.slice(..emitted)),
                (left, chunk),
            ))
        },
    );
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let length = u64::try_from(bytes).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            format!("taille du speedtest invalide : {error}"),
        )
    })?;
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-transform"),
    );
    Ok(response)
}

/// Streams and discards a bounded upload, acknowledging only after every byte
/// reached the application. The response therefore cannot race ahead of data
/// still buffered in the server's socket.
pub async fn upload(
    Query(query): Query<TransferQuery>,
    request: Request,
) -> Result<StatusCode, (StatusCode, String)> {
    let expected = query.requested_bytes()?;
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or_else(|| {
            (
                StatusCode::LENGTH_REQUIRED,
                "le speedtest exige une taille de corps explicite".to_string(),
            )
        })?;
    if declared != expected {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("le speedtest annonce {declared} octets, {expected} étaient attendus"),
        ));
    }

    let mut received = 0usize;
    let mut body = request.into_body().into_data_stream();
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("corps du speedtest interrompu : {error}"),
            )
        })?;
        received = received.checked_add(chunk.len()).ok_or_else(|| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "taille du speedtest débordée".to_string(),
            )
        })?;
        if received > expected {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "le corps du speedtest dépasse la taille annoncée".to_string(),
            ));
        }
    }
    if received != expected {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("le speedtest a reçu {received} octets, {expected} étaient attendus"),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    mod protocol_tests;

    fn test_state() -> AppState {
        let network = Arc::new(tokio::sync::RwLock::new(aether::NetworkConfig::default()));
        let tunnel_state = Arc::new(tokio::sync::RwLock::new(aether::TunnelState::Down));
        let policy = Arc::new(tokio::sync::RwLock::new(
            aether::NetworkConfig::default().firewall_policy(),
        ));
        let (event_tx, _) = tokio::sync::broadcast::channel(4);
        let (cmd_tx, _) = tokio::sync::mpsc::channel(4);
        let (psk_tx, _) = tokio::sync::mpsc::channel(4);
        AppState::new(
            network,
            true,
            tunnel_state,
            event_tx,
            cmd_tx,
            psk_tx,
            policy,
        )
    }

    #[test]
    fn transfer_sizes_are_bounded_before_stream_creation() {
        assert!(TransferQuery { bytes: Some(0) }.requested_bytes().is_err());
        assert!(TransferQuery {
            bytes: Some(MAX_TRANSFER_BYTES + 1)
        }
        .requested_bytes()
        .is_err());
        assert_eq!(
            TransferQuery { bytes: None }
                .requested_bytes()
                .expect("default size"),
            DEFAULT_TRANSFER_BYTES
        );
    }

    #[tokio::test]
    async fn download_streams_exact_length_with_non_cacheable_headers() {
        let length = STREAM_CHUNK_BYTES + 7;
        let response = download(Query(TransferQuery {
            bytes: Some(length),
        }))
        .await
        .expect("valid download");
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            length.to_string()
        );
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store, no-transform"
        );
        let body = axum::body::to_bytes(response.into_body(), length)
            .await
            .expect("complete body");
        assert_eq!(body.len(), length);
        assert_eq!(&body[..STREAM_CHUNK_BYTES], DOWNLOAD_CHUNK.as_ref());
        assert_eq!(&body[STREAM_CHUNK_BYTES..], &DOWNLOAD_CHUNK[..7]);
        assert_eq!(
            download(Query(TransferQuery { bytes: Some(0) }))
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn upload_requires_matching_length_and_a_complete_bounded_body() {
        async fn send(
            declared: Option<&str>,
            body: Body,
        ) -> Result<StatusCode, (StatusCode, String)> {
            let mut builder = Request::builder();
            if let Some(length) = declared {
                builder = builder.header(header::CONTENT_LENGTH, length);
            }
            upload(
                Query(TransferQuery { bytes: Some(4) }),
                builder.body(body).expect("request"),
            )
            .await
        }
        assert_eq!(
            send(None, Body::from("data")).await.unwrap_err().0,
            StatusCode::LENGTH_REQUIRED
        );
        assert_eq!(
            send(Some("invalid"), Body::from("data"))
                .await
                .unwrap_err()
                .0,
            StatusCode::LENGTH_REQUIRED
        );
        assert_eq!(
            send(Some("3"), Body::from("data")).await.unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(Some("4"), Body::from("abc")).await.unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(Some("4"), Body::from("abcde")).await.unwrap_err().0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let chunks = stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from_static(b"ab")),
            Ok(Bytes::from_static(b"cd")),
        ]);
        assert_eq!(
            send(Some("4"), Body::from_stream(chunks)).await.unwrap(),
            StatusCode::NO_CONTENT
        );
        let broken = stream::iter(vec![
            Ok(Bytes::from_static(b"ab")),
            Err(std::io::Error::other("connection lost")),
        ]);
        assert_eq!(
            send(Some("4"), Body::from_stream(broken))
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn download_chunk_is_not_a_repeated_byte_pattern() {
        assert_eq!(DOWNLOAD_CHUNK.len(), STREAM_CHUNK_BYTES);
        assert!(DOWNLOAD_CHUNK.windows(2).any(|pair| pair[0] != pair[1]));
    }

    #[tokio::test]
    async fn raw_server_stops_its_idle_listeners_on_shutdown() {
        let (stop, shutdown) = watch::channel(false);
        let served = tokio::spawn(serve_raw(
            test_state(),
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            shutdown,
        ));
        tokio::task::yield_now().await;
        stop.send_replace(true);

        tokio::time::timeout(Duration::from_secs(1), served)
            .await
            .expect("raw listeners must not keep heliosd alive")
            .expect("raw server task")
            .expect("clean raw server shutdown");
    }
}
