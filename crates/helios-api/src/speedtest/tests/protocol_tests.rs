//! Loopback coverage of the gateway's raw speedtest protocol.
use super::*;
use aether::speedtest::*;
use std::{
    net::{TcpListener, UdpSocket},
    thread,
};

use super::super::udp::{parse_udp_frame, run_udp_server, UdpFrame};
use tokio::time;

fn tcp_session() -> (TcpStream, thread::JoinHandle<anyhow::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("TCP listener");
    let client = TcpStream::connect(listener.local_addr().expect("address")).expect("client");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    let (server, _) = listener.accept().expect("server connection");
    (client, thread::spawn(move || handle_tcp_session(server)))
}

fn read_control(client: &mut TcpStream) -> (u8, u8, u16, u64) {
    let mut frame = [0; TCP_CONTROL_BYTES];
    client.read_exact(&mut frame).expect("control frame");
    parse_tcp_control(&frame).expect("valid control")
}

#[test]
fn tcp_upload_accepts_a_matching_start_and_the_entire_stream() {
    let (mut client, server) = tcp_session();
    client
        .write_all(&tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 42))
        .unwrap();
    assert_eq!(
        read_control(&mut client),
        (TCP_KIND_READY, SPEEDTEST_MODE_UPLOAD, 1, 42)
    );
    client
        .write_all(&tcp_control(TCP_KIND_GO, SPEEDTEST_MODE_UPLOAD, 1, 42))
        .unwrap();
    client.write_all(b"test payload").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    // The receiver reports what arrived: the client counts nothing itself.
    let mut summary = [0; TCP_SUMMARY_BYTES];
    client.read_exact(&mut summary).expect("upload summary");
    let control: [u8; TCP_CONTROL_BYTES] = summary[..TCP_CONTROL_BYTES].try_into().unwrap();
    assert_eq!(
        parse_tcp_control(&control).expect("valid summary"),
        (TCP_KIND_SUMMARY, SPEEDTEST_MODE_UPLOAD, 1, 42)
    );
    let counters: [u8; TCP_COUNTERS_BYTES] = summary[TCP_CONTROL_BYTES..].try_into().unwrap();
    let counters = TcpReceiveCounters::decode(&counters).expect("coherent counters");
    assert_eq!(counters.total_bytes, b"test payload".len() as u64);
    server
        .join()
        .expect("server thread")
        .expect("upload accepted");
}

#[test]
fn tcp_download_sends_payload_then_closes_its_write_side() {
    let (mut client, server) = tcp_session();
    client
        .write_all(&tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_DOWNLOAD, 1, 13))
        .unwrap();
    assert_eq!(
        read_control(&mut client),
        (TCP_KIND_READY, SPEEDTEST_MODE_DOWNLOAD, 1, 13)
    );
    client
        .write_all(&tcp_control(TCP_KIND_GO, SPEEDTEST_MODE_DOWNLOAD, 1, 13))
        .unwrap();
    let mut buf = [0; 16384];
    let mut total = 0usize;
    loop {
        let n = client.read(&mut buf).expect("download data");
        if n == 0 {
            break;
        }
        total += n;
    }
    assert!(total > 0, "a download must carry data");
    server
        .join()
        .expect("server thread")
        .expect("download accepted");
}

#[test]
fn tcp_refuses_invalid_hellos_before_ready() {
    let mut bad_magic = tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 1);
    bad_magic[0] ^= 1;
    let mut bad_version = tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 1);
    bad_version[8] = SPEEDTEST_PROTOCOL_VERSION.wrapping_add(1);
    let cases = [
        bad_magic,
        bad_version,
        tcp_control(TCP_KIND_GO, SPEEDTEST_MODE_UPLOAD, 1, 1),
        tcp_control(TCP_KIND_HELLO, 0, 1, 1),
        tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 0, 1),
        tcp_control(
            TCP_KIND_HELLO,
            SPEEDTEST_MODE_UPLOAD,
            SPEEDTEST_MAX_DURATION_SECS + 1,
            1,
        ),
    ];
    for frame in cases {
        let (mut client, server) = tcp_session();
        client.write_all(&frame).unwrap();
        let error = server
            .join()
            .expect("server thread")
            .expect_err("invalid hello");
        let mut response = [0; TCP_CONTROL_BYTES];
        assert_eq!(
            client.read(&mut response).unwrap(),
            0,
            "rejected hello returned ready: {error}"
        );
    }
}

#[test]
fn tcp_refuses_starts_that_do_not_match_the_accepted_hello() {
    for go in [
        tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 42),
        tcp_control(TCP_KIND_GO, SPEEDTEST_MODE_DOWNLOAD, 1, 42),
        tcp_control(TCP_KIND_GO, SPEEDTEST_MODE_UPLOAD, 2, 42),
        tcp_control(TCP_KIND_GO, SPEEDTEST_MODE_UPLOAD, 1, 43),
    ] {
        let (mut client, server) = tcp_session();
        client
            .write_all(&tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 42))
            .unwrap();
        assert_eq!(
            read_control(&mut client),
            (TCP_KIND_READY, SPEEDTEST_MODE_UPLOAD, 1, 42)
        );
        client.write_all(&go).unwrap();
        assert!(server.join().expect("server thread").is_err());
    }
}

#[test]
fn udp_parser_refuses_truncated_bad_magic_and_wrong_version() {
    let frame = UdpFrame {
        kind: UDP_KIND_HELLO,
        mode: SPEEDTEST_MODE_UPLOAD,
        session: 7,
        sequence: 0,
        duration: 1,
        rate: encode_rate(12.5),
        payload: &[],
    }
    .header();
    assert_eq!(parse_udp_frame(&frame).unwrap().rate, 125);
    assert!(parse_udp_frame(&frame[..SPEEDTEST_UDP_HEADER_BYTES - 1]).is_none());
    let mut bad = frame;
    bad[0] ^= 1;
    assert!(parse_udp_frame(&bad).is_none());
    bad = frame;
    bad[8] = SPEEDTEST_PROTOCOL_VERSION.wrapping_add(1);
    assert!(parse_udp_frame(&bad).is_none());
}

#[test]
fn udp_parser_rejects_every_datagram_outside_the_header_to_datagram_range() {
    let header = UdpFrame {
        kind: UDP_KIND_DATA,
        mode: SPEEDTEST_MODE_DOWNLOAD,
        session: 9,
        sequence: 3,
        duration: 1,
        rate: 0,
        payload: &[],
    }
    .header();
    for length in [0, 1, SPEEDTEST_UDP_HEADER_BYTES - 1] {
        let mut short = vec![0; length];
        let copied = length.min(header.len());
        short[..copied].copy_from_slice(&header[..copied]);
        assert!(parse_udp_frame(&short).is_none(), "length {length}");
    }
    let mut oversized = vec![0; SPEEDTEST_UDP_DATAGRAM_BYTES + 1];
    oversized[..SPEEDTEST_UDP_HEADER_BYTES].copy_from_slice(&header);
    assert!(parse_udp_frame(&oversized).is_none());
    let exact = parse_udp_frame(&header).expect("a bare header is a valid frame");
    assert_eq!(
        (exact.kind, exact.session, exact.sequence),
        (UDP_KIND_DATA, 9, 3)
    );
    assert!(exact.payload.is_empty());
}

#[test]
fn control_frame_that_does_not_fit_its_buffer_is_an_error_not_a_panic() {
    let payload = [7u8; 16];
    let frame = UdpFrame {
        kind: UDP_KIND_SUMMARY,
        mode: SPEEDTEST_MODE_UPLOAD,
        session: 4,
        sequence: 0,
        duration: 0,
        rate: 0,
        payload: &payload,
    };
    let mut short = [0; SPEEDTEST_UDP_HEADER_BYTES + 15];
    assert!(frame.encode(&mut short).is_err());
    let mut exact = [0; SPEEDTEST_UDP_HEADER_BYTES + 16];
    let encoded = frame
        .encode(&mut exact)
        .expect("a buffer of the frame's size");
    assert_eq!(
        parse_udp_frame(encoded).expect("round trip").payload,
        &payload
    );
}

struct UdpServer {
    address: SocketAddr,
    _stop: watch::Sender<bool>,
}
impl UdpServer {
    async fn start(state: AppState) -> Self {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("server socket");
        let address = socket.local_addr().unwrap();
        let (stop, shutdown) = watch::channel(false);
        tokio::spawn(async move {
            run_udp_server(socket, &state, shutdown)
                .await
                .expect("UDP server stops");
        });
        Self {
            address,
            _stop: stop,
        }
    }
}
fn udp_client() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(350)))
        .unwrap();
    socket
}
fn udp_send(
    socket: &UdpSocket,
    address: SocketAddr,
    kind: u8,
    mode: u8,
    (session, sequence): (u64, u64),
    duration: u16,
    payload: &[u8],
) {
    let mut packet = [0; SPEEDTEST_UDP_DATAGRAM_BYTES];
    let frame = UdpFrame {
        kind,
        mode,
        session,
        sequence,
        duration,
        rate: 0,
        payload,
    };
    socket
        .send_to(frame.encode(&mut packet).unwrap(), address)
        .unwrap();
}
fn udp_receive(socket: &UdpSocket) -> Vec<u8> {
    let mut packet = vec![0; SPEEDTEST_UDP_DATAGRAM_BYTES + 64];
    let (n, _) = socket.recv_from(&mut packet).expect("UDP response");
    packet.truncate(n);
    packet
}
fn no_udp_response(socket: &UdpSocket) {
    let mut packet = [0; SPEEDTEST_UDP_DATAGRAM_BYTES + 64];
    let error = socket
        .recv_from(&mut packet)
        .expect_err("no response expected");
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_rejects_unknown_sources_even_for_ping_and_hello() {
    let mut state = test_state();
    state.dry_run = false;
    let server = UdpServer::start(state).await;
    let client = udp_client();
    udp_send(&client, server.address, UDP_KIND_PING, 0, (1, 0), 0, &[]);
    no_udp_response(&client);
    udp_send(
        &client,
        server.address,
        UDP_KIND_HELLO,
        SPEEDTEST_MODE_UPLOAD,
        (1, 0),
        1,
        &[],
    );
    no_udp_response(&client);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_ping_and_hello_check_protocol_and_limits_before_ready() {
    let server = UdpServer::start(test_state()).await;
    let client = udp_client();
    client.send_to(b"truncated", server.address).unwrap();
    udp_send(&client, server.address, UDP_KIND_HELLO, 0, (5, 0), 1, &[]);
    udp_send(
        &client,
        server.address,
        UDP_KIND_HELLO,
        SPEEDTEST_MODE_UPLOAD,
        (5, 0),
        0,
        &[],
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_HELLO,
        SPEEDTEST_MODE_UPLOAD,
        (5, 0),
        SPEEDTEST_MAX_DURATION_SECS + 1,
        &[],
    );
    no_udp_response(&client);
    udp_send(&client, server.address, UDP_KIND_PING, 0, (7, 0), 0, &[]);
    let pong = udp_receive(&client);
    let frame = parse_udp_frame(&pong).unwrap();
    assert_eq!((frame.kind, frame.session), (UDP_KIND_PONG, 7));
    udp_send(
        &client,
        server.address,
        UDP_KIND_HELLO,
        SPEEDTEST_MODE_UPLOAD,
        (5, 0),
        1,
        &[],
    );
    let ready = udp_receive(&client);
    let frame = parse_udp_frame(&ready).unwrap();
    assert_eq!(
        (frame.kind, frame.mode, frame.session, frame.duration),
        (UDP_KIND_READY, SPEEDTEST_MODE_UPLOAD, 5, 1)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_upload_counts_only_started_data_from_the_owning_socket_and_session() {
    let server = UdpServer::start(test_state()).await;
    let client = udp_client();
    let stranger = udp_client();
    udp_send(
        &client,
        server.address,
        UDP_KIND_HELLO,
        SPEEDTEST_MODE_UPLOAD,
        (8, 0),
        1,
        &[],
    );
    assert_eq!(
        parse_udp_frame(&udp_receive(&client)).unwrap().kind,
        UDP_KIND_READY
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_DATA,
        SPEEDTEST_MODE_UPLOAD,
        (8, 0),
        1,
        b"before",
    );
    udp_send(
        &stranger,
        server.address,
        UDP_KIND_GO,
        SPEEDTEST_MODE_UPLOAD,
        (8, 0),
        1,
        &[],
    );
    udp_send(
        &stranger,
        server.address,
        UDP_KIND_DATA,
        SPEEDTEST_MODE_UPLOAD,
        (8, 0),
        1,
        b"foreign",
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_GO,
        SPEEDTEST_MODE_UPLOAD,
        (9, 0),
        1,
        &[],
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_GO,
        SPEEDTEST_MODE_UPLOAD,
        (8, 0),
        1,
        &[],
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_DATA,
        SPEEDTEST_MODE_UPLOAD,
        (8, 0),
        1,
        b"abc",
    );
    for _ in 0..2 {
        udp_send(
            &client,
            server.address,
            UDP_KIND_DATA,
            SPEEDTEST_MODE_UPLOAD,
            (8, 1),
            1,
            b"de",
        );
    }
    udp_send(
        &client,
        server.address,
        UDP_KIND_FINISH,
        SPEEDTEST_MODE_UPLOAD,
        (8, 2),
        1,
        &[],
    );
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let summary = udp_receive(&client);
    let frame = parse_udp_frame(&summary).unwrap();
    assert_eq!((frame.kind, frame.session), (UDP_KIND_SUMMARY, 8));
    assert_eq!(
        u64::from_be_bytes(frame.payload[..8].try_into().unwrap()),
        5
    );
    assert_eq!(
        u64::from_be_bytes(frame.payload[8..16].try_into().unwrap()),
        2
    );
    no_udp_response(&stranger);
}

#[test]
fn tcp_incomplete_control_frame_is_rejected() {
    let (mut client, server) = tcp_session();
    client
        .write_all(&tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 42)[..8])
        .unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert!(server.join().expect("server thread").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_download_reports_the_data_it_sent() {
    let server = UdpServer::start(test_state()).await;
    let client = udp_client();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let hello = UdpFrame {
        kind: UDP_KIND_HELLO,
        mode: SPEEDTEST_MODE_DOWNLOAD,
        session: 18,
        sequence: 0,
        duration: 1,
        rate: encode_rate(1.0),
        payload: &[],
    }
    .header();
    client.send_to(&hello, server.address).unwrap();
    assert_eq!(
        parse_udp_frame(&udp_receive(&client)).unwrap().kind,
        UDP_KIND_READY
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_GO,
        SPEEDTEST_MODE_DOWNLOAD,
        (18, 0),
        1,
        &[],
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_GO,
        SPEEDTEST_MODE_DOWNLOAD,
        (18, 0),
        1,
        &[],
    );
    let mut seen = std::collections::HashSet::new();
    let mut packets = 0u64;
    let mut bytes = 0u64;
    loop {
        let datagram = udp_receive(&client);
        let frame = parse_udp_frame(&datagram).expect("gateway datagram");
        assert_eq!(frame.session, 18);
        match frame.kind {
            UDP_KIND_DATA => {
                assert!(
                    seen.insert(frame.sequence),
                    "repeated GO started a second sender"
                );
                packets += 1;
                bytes += frame.payload.len() as u64;
                assert_eq!(frame.rate, encode_rate(1.0));
            }
            UDP_KIND_END => {
                let sent_packets = u64::from_be_bytes(frame.payload[..8].try_into().unwrap());
                let sent_bytes = u64::from_be_bytes(frame.payload[8..16].try_into().unwrap());
                assert!(packets > 0);
                assert!(
                    (40..=400).contains(&sent_packets),
                    "paced leg sent {sent_packets}"
                );
                assert!(
                    sent_packets >= packets,
                    "UDP may lose data, never create it"
                );
                assert_eq!(
                    sent_bytes,
                    sent_packets
                        * (SPEEDTEST_UDP_DATAGRAM_BYTES - SPEEDTEST_UDP_HEADER_BYTES) as u64
                );
                assert_eq!(
                    bytes,
                    packets * (SPEEDTEST_UDP_DATAGRAM_BYTES - SPEEDTEST_UDP_HEADER_BYTES) as u64
                );
                break;
            }
            other => panic!("unexpected UDP frame kind {other}"),
        }
    }
}

/// The server's TCP and UDP listeners bind the same tunnel address. Reserve
/// both protocols first so this test never needs the production port.
fn free_raw_address() -> SocketAddr {
    let tcp = TcpListener::bind("127.0.0.1:0").expect("reserve TCP port");
    let address = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(address).expect("reserve UDP port");
    drop((tcp, udp));
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_listeners_accept_loopback_only_in_development_mode() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    for dry_run in [true, false] {
        let mut state = test_state();
        state.dry_run = dry_run;
        let address = free_raw_address();
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_raw(state, address, shutdown));
        let mut tcp = time::timeout(Duration::from_secs(3), async {
            loop {
                match tokio::net::TcpStream::connect(address).await {
                    Ok(stream) => break stream,
                    Err(_) => time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("TCP listener starts");
        tcp.write_all(&tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 52))
            .await
            .unwrap();
        let mut answer = [0; TCP_CONTROL_BYTES];
        let received = time::timeout(Duration::from_secs(2), tcp.read_exact(&mut answer))
            .await
            .expect("TCP decision");
        if dry_run {
            received.expect("ready for loopback development client");
            assert_eq!(
                parse_tcp_control(&answer).unwrap(),
                (TCP_KIND_READY, SPEEDTEST_MODE_UPLOAD, 1, 52)
            );
        } else {
            assert!(
                received.is_err(),
                "unknown source must not receive TCP ready"
            );
        }
        drop(tcp);

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ping = UdpFrame {
            kind: UDP_KIND_PING,
            mode: 0,
            session: 53,
            sequence: 0,
            duration: 0,
            rate: 0,
            payload: &[],
        }
        .header();
        udp.send_to(&ping, address).await.unwrap();
        let mut buffer = [0; SPEEDTEST_UDP_DATAGRAM_BYTES];
        let result = time::timeout(Duration::from_millis(400), udp.recv_from(&mut buffer)).await;
        if dry_run {
            let (length, _) = result.expect("UDP decision").unwrap();
            assert_eq!(
                parse_udp_frame(&buffer[..length]).unwrap().kind,
                UDP_KIND_PONG
            );
        } else {
            assert!(result.is_err(), "unknown source must not receive UDP pong");
        }
        stop.send_replace(true);
        time::timeout(Duration::from_secs(3), task)
            .await
            .expect("server stops")
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn raw_shutdown_closes_an_admitted_tcp_worker_waiting_for_go() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, shutdown) = watch::channel(false);
    let server = tokio::spawn(async move {
        run_tcp_server(listener, &test_state(), shutdown)
            .await
            .unwrap();
    });
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(&tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 21))
        .await
        .unwrap();
    let mut response = [0; TCP_CONTROL_BYTES];
    time::timeout(Duration::from_secs(2), client.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parse_tcp_control(&response).unwrap().0, TCP_KIND_READY);

    stop.send_replace(true);
    time::timeout(Duration::from_secs(1), server)
        .await
        .expect("stop wakes a blocked worker")
        .unwrap();
    assert_eq!(client.read(&mut response).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unstarted_udp_reservations_are_bounded_and_do_not_accept_finish() {
    let server = UdpServer::start(test_state()).await;
    let client = udp_client();
    for session in 1..=4 {
        udp_send(
            &client,
            server.address,
            UDP_KIND_HELLO,
            SPEEDTEST_MODE_UPLOAD,
            (session, 0),
            1,
            &[],
        );
        let ready = udp_receive(&client);
        assert_eq!(parse_udp_frame(&ready).unwrap().kind, UDP_KIND_READY);
    }
    udp_send(
        &client,
        server.address,
        UDP_KIND_HELLO,
        SPEEDTEST_MODE_UPLOAD,
        (5, 0),
        1,
        &[],
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_FINISH,
        SPEEDTEST_MODE_UPLOAD,
        (1, 0),
        0,
        &[],
    );
    no_udp_response(&client);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_upload_drains_late_data_and_can_replay_the_same_summary() {
    let server = UdpServer::start(test_state()).await;
    let client = udp_client();
    udp_send(
        &client,
        server.address,
        UDP_KIND_HELLO,
        SPEEDTEST_MODE_UPLOAD,
        (29, 0),
        1,
        &[],
    );
    assert_eq!(
        parse_udp_frame(&udp_receive(&client)).unwrap().kind,
        UDP_KIND_READY
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_GO,
        SPEEDTEST_MODE_UPLOAD,
        (29, 0),
        1,
        &[],
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_DATA,
        SPEEDTEST_MODE_UPLOAD,
        (29, 0),
        1,
        b"abc",
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_FINISH,
        SPEEDTEST_MODE_UPLOAD,
        (29, 2),
        1,
        &[],
    );
    udp_send(
        &client,
        server.address,
        UDP_KIND_DATA,
        SPEEDTEST_MODE_UPLOAD,
        (29, 1),
        1,
        b"late",
    );
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let summary = udp_receive(&client);
    let frame = parse_udp_frame(&summary).unwrap();
    assert_eq!(frame.kind, UDP_KIND_SUMMARY);
    assert_eq!(
        u64::from_be_bytes(frame.payload[..8].try_into().unwrap()),
        7
    );
    assert_eq!(
        u64::from_be_bytes(frame.payload[8..16].try_into().unwrap()),
        2
    );
    time::sleep(Duration::from_millis(110)).await;
    udp_send(
        &client,
        server.address,
        UDP_KIND_FINISH,
        SPEEDTEST_MODE_UPLOAD,
        (29, 2),
        1,
        &[],
    );
    client
        .set_read_timeout(Some(Duration::from_millis(350)))
        .unwrap();
    assert_eq!(
        udp_receive(&client),
        summary,
        "a lost summary can be recovered"
    );
}

/// SPEEDTEST: one TCP stream too many is closed without an answer, and a place
/// given back is a place available.
#[tokio::test]
async fn a_tcp_stream_past_the_maximum_is_refused_until_one_ends() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, shutdown) = watch::channel(false);
    let server = tokio::spawn(async move {
        run_tcp_server(listener, &test_state(), shutdown)
            .await
            .unwrap();
    });
    // The stream once ready, or `None` when it was closed instead.
    let open = || async {
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let hello = tcp_control(TCP_KIND_HELLO, SPEEDTEST_MODE_UPLOAD, 1, 21);
        // A server closing at once may refuse the write as well as the read.
        client.write_all(&hello).await.ok()?;
        let mut answer = [0; TCP_CONTROL_BYTES];
        time::timeout(Duration::from_secs(2), client.read_exact(&mut answer))
            .await
            .expect("an answer or a closure")
            .ok()?;
        assert_eq!(parse_tcp_control(&answer).unwrap().0, TCP_KIND_READY);
        Some(client)
    };

    let mut held = Vec::new();
    for index in 0..MAX_TCP_STREAMS {
        held.push(open().await.unwrap_or_else(|| panic!("stream {index}")));
    }
    assert!(open().await.is_none(), "one stream too many was served");

    drop(held.pop());
    let mut admitted = false;
    for _ in 0..20 {
        time::sleep(Duration::from_millis(50)).await;
        if open().await.is_some() {
            admitted = true;
            break;
        }
    }
    assert!(admitted, "a place given back is available again");

    drop(held);
    stop.send_replace(true);
    time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the server stops")
        .unwrap();
}
