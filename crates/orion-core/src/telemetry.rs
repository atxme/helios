//! Consumption of heliosd's web API — **only after the tunnel is mounted**.
//!
//! Reminder of the invariant: heliosd's web server lives *behind* WireGuard.
//! It's only reachable once the tunnel is `Up`. This loop is therefore only
//! started by the shell on the transition to `Up`, and cancelled as soon as
//! disconnection occurs.
//!
//! The probe asks `GET /api/speedtest/ping`, an empty `204` behind the same
//! peer authentication as the rest of the tunnel API, and reports only
//! reachable/unreachable transitions. It used to fetch `/api/status`, which
//! the gateway builds from every declared peer, observation and PSK slot,
//! only to read the status line and drop the body. Reachability of the API
//! is not tunnel liveness: that stays proven by WireGuard handshakes.

use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::backend::EventSink;
use crate::events::ClientEvent;

/// Polling period of the internal heliosd API.
const POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Max delay of a status request.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);

/// Keeps the terminal diagnostic useful when reqwest wraps the operating
/// system error in several transport layers. The IHM receives only the short
/// transition message below; this chain is for the operator at the terminal.
pub(crate) fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![error.to_string()];
    let mut source = error.source();
    while let Some(cause) = source {
        parts.push(cause.to_string());
        source = cause.source();
    }
    parts.join(" ← ")
}

/// Path of the reachability probe. Served by every gateway that has the HTTP
/// speedtest, hence by those this Orion can talk to.
const PROBE_PATH: &str = "/api/speedtest/ping";

/// Telemetry loop: polls `heliosd_url` + [`PROBE_PATH`] until cancelled via
/// `cancel`. Only emits a log on a **change** of reachability (anti-noise).
///
/// `heliosd_url` must be the internal URL reachable behind the tunnel
/// (e.g. `http://10.10.0.1:8080`).
pub async fn run(heliosd_url: String, sink: EventSink, mut cancel: watch::Receiver<bool>) {
    run_with_timing(
        heliosd_url,
        sink,
        &mut cancel,
        POLL_INTERVAL,
        REQUEST_TIMEOUT,
    )
    .await;
}

async fn run_with_timing(
    heliosd_url: String,
    sink: EventSink,
    cancel: &mut watch::Receiver<bool>,
    poll_interval: Duration,
    request_timeout: Duration,
) {
    let client = match reqwest::Client::builder()
        .timeout(request_timeout)
        // This URL is deliberately inside WireGuard. An inherited HTTP(S)
        // proxy would move the request onto the physical network (or simply
        // fail because a proxy cannot route the tunnel VIP), while the log
        // would misleadingly say only "heliosd injoignable".
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            sink(ClientEvent::Error {
                message: format!("client HTTP télémétrie: {e}"),
            });
            return;
        }
    };
    let status_url = format!("{}{PROBE_PATH}", heliosd_url.trim_end_matches('/'));
    let mut last_reachable: Option<bool> = None;

    loop {
        let started = Instant::now();
        let failure = match client.get(&status_url).send().await {
            Ok(response) if response.status().is_success() => None,
            Ok(response) => Some(format!("réponse HTTP {}", response.status())),
            Err(error) => {
                let kind = if error.is_timeout() {
                    "délai dépassé"
                } else if error.is_connect() {
                    "connexion TCP refusée ou injoignable"
                } else {
                    "erreur de transport HTTP"
                };
                Some(format!("{kind} : {}", error_chain(&error)))
            }
        };
        let reachable = failure.is_none();
        let elapsed_ms = started.elapsed().as_millis();
        if let Some(detail) = failure.as_deref() {
            tracing::debug!(
                target: "orion_core::telemetry",
                url = %status_url,
                elapsed_ms,
                detail,
                "heliosd API probe failed"
            );
        } else if last_reachable != Some(true) {
            tracing::debug!(
                target: "orion_core::telemetry",
                url = %status_url,
                elapsed_ms,
                "heliosd API probe succeeded"
            );
        }
        if last_reachable != Some(reachable) {
            last_reachable = Some(reachable);
            if reachable {
                sink(ClientEvent::log(
                    "info",
                    "télémétrie : heliosd joignable".to_string(),
                ));
            } else {
                sink(ClientEvent::log(
                    "warn",
                    "télémétrie : heliosd injoignable derrière le tunnel".to_string(),
                ));
            }
        }

        tokio::select! {
            _ = cancel.changed() => break,
            _ = tokio::time::sleep(poll_interval) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    async fn status_server(
        statuses: Vec<u16>,
        stop: watch::Sender<bool>,
        paths: Arc<Mutex<Vec<String>>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local listener");
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            for status in statuses {
                let (mut stream, _) = listener.accept().await.expect("status request");
                let mut reader = BufReader::new(&mut stream);
                let mut request_line = String::new();
                reader
                    .read_line(&mut request_line)
                    .await
                    .expect("read request");
                paths.lock().unwrap().push(request_line);
                loop {
                    let mut header = String::new();
                    let read = reader.read_line(&mut header).await.expect("read header");
                    assert_ne!(read, 0, "request ended before the end of the headers");
                    if header == "\r\n" {
                        break;
                    }
                }
                let reason = if status < 400 {
                    "No Content"
                } else {
                    "Unavailable"
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("write response");
            }
            let _ = stop.send(true);
        });
        (format!("http://{address}/"), task)
    }

    #[tokio::test]
    async fn reports_only_reachability_transitions_and_uses_the_probe_path() {
        let (stop, mut cancel) = watch::channel(false);
        let paths = Arc::new(Mutex::new(Vec::new()));
        let (url, server) = status_server(vec![503, 204, 204], stop, Arc::clone(&paths)).await;
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let sink: EventSink = Arc::new(move |event| captured.lock().unwrap().push(event));

        tokio::time::timeout(
            Duration::from_secs(15),
            run_with_timing(
                url,
                sink,
                &mut cancel,
                Duration::from_millis(1),
                Duration::from_secs(5),
            ),
        )
        .await
        .expect("telemetry must poll all scripted responses");
        server.await.unwrap();

        let messages: Vec<String> = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                ClientEvent::Log { message, .. } => Some(message.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(messages.len(), 2, "the repeated success must stay silent");
        assert_eq!(
            messages[0],
            "télémétrie : heliosd injoignable derrière le tunnel"
        );
        assert_eq!(messages[1], "télémétrie : heliosd joignable");
        assert!(
            paths
                .lock()
                .unwrap()
                .iter()
                .all(|line| line.starts_with("GET /api/speedtest/ping ")),
            "trailing slashes must not produce a double slash"
        );
    }

    #[tokio::test]
    async fn a_connection_failure_is_reported_and_cancellation_stops_the_loop() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reserve local address");
        let address = listener.local_addr().unwrap();
        drop(listener);

        let (stop, mut cancel) = watch::channel(false);
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let stop_from_sink = stop.clone();
        let sink: EventSink = Arc::new(move |event| {
            captured.lock().unwrap().push(event);
            let _ = stop_from_sink.send(true);
        });

        run_with_timing(
            format!("http://{address}"),
            sink,
            &mut cancel,
            Duration::from_secs(1),
            Duration::from_millis(100),
        )
        .await;

        assert!(matches!(
            events.lock().unwrap().as_slice(),
            [ClientEvent::Log { level, message }] if level == "warn" && message.contains("injoignable")
        ));
    }
}
