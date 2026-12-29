//! What a connection captures before it negotiates, and what its failure
//! gives back (ADR-001 §3 bis, amendment of 2026-12-24).

use super::*;

/// Refuses every identity, and records whether the adapter was up each time.
struct WatchingIdentities {
    backend: Arc<DryRunBackend>,
    adapter_up: std::sync::Mutex<Vec<bool>>,
    message: &'static str,
}

impl WatchingIdentities {
    fn refusing(backend: &Arc<DryRunBackend>, message: &'static str) -> Arc<Self> {
        Arc::new(Self {
            backend: Arc::clone(backend),
            adapter_up: std::sync::Mutex::default(),
            message,
        })
    }

    fn seen(&self) -> Vec<bool> {
        self.adapter_up.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl crate::key_negotiation::IdentityProvider for WatchingIdentities {
    async fn load(
        &self,
        _identity: &str,
    ) -> anyhow::Result<crate::key_negotiation::ClientIdentity> {
        self.adapter_up
            .lock()
            .unwrap()
            .push(self.backend.adapter_is_up());
        anyhow::bail!("{}", self.message)
    }
}

const TRANSIENT: &str = "identity store temporarily unavailable";
const TERMINAL: &str = "invalid peer certificate: BadSignature";

/// A negotiated profile that asks no resolver.
fn negotiated() -> ClientProfile {
    let mut profile = negotiation_profile();
    profile.endpoint = "127.0.0.1:51820".into();
    profile.key_negotiation.as_mut().unwrap().endpoint = "127.0.0.1:51821".into();
    profile
}

fn quick(mut backend: DryRunBackend) -> Arc<DryRunBackend> {
    backend.negotiate_delay = Duration::ZERO;
    Arc::new(backend)
}

/// Every event, with whether the adapter was up when it was emitted.
type Seen = Arc<std::sync::Mutex<Vec<(ClientEvent, bool)>>>;

fn watching_sink(backend: &Arc<DryRunBackend>) -> (EventSink, Seen) {
    let seen = Seen::default();
    let (recorder, backend) = (Arc::clone(&seen), Arc::clone(backend));
    (
        Arc::new(move |event| {
            recorder
                .lock()
                .unwrap()
                .push((event, backend.adapter_is_up()));
        }),
        seen,
    )
}

/// The adapter's presence when `Failed` was announced, and the error shown.
fn failure(seen: &Seen) -> (bool, String) {
    let seen = seen.lock().unwrap();
    let up = seen
        .iter()
        .find_map(|(event, up)| {
            matches!(
                event,
                ClientEvent::StateChanged {
                    state: TunnelState::Failed
                }
            )
            .then_some(*up)
        })
        .expect("the failure is announced");
    let message = seen
        .iter()
        .find_map(|(event, _)| match event {
            ClientEvent::Error { message } => Some(message.clone()),
            _ => None,
        })
        .expect("the failure is shown");
    (up, message)
}

async fn settle(ctrl: &VpnController) {
    let task = ctrl.task.lock().await.take();
    if let Some(task) = task {
        task.await.unwrap();
    }
}

/// Rule 2, with a blocked WireGuard port: the adapter is gone by the time the
/// failure is shown, and nothing is left for a gesture to undo.
#[tokio::test]
async fn a_failed_connection_gives_the_access_back() {
    let backend = quick(DryRunBackend::failing());
    let ctrl = VpnController::new(backend.clone());
    let (sink, seen) = watching_sink(&backend);

    ctrl.connect(profile(), sink).await;
    settle(&ctrl).await;

    assert_eq!(ctrl.state(), TunnelState::Failed);
    let (up_when_shown, message) = failure(&seen);
    assert!(
        !up_when_shown,
        "the access is back before the failure shows"
    );
    assert!(message.contains("handshake impossible"), "{message}");
    assert_eq!(ctrl.mounted_profile().await, None);
}

/// Rules 1 and 2 for a negotiation: captured before the gateway is asked
/// anything, throughout the retries, then given back.
#[tokio::test(start_paused = true)]
async fn the_traffic_is_held_from_the_first_attempt_to_the_last() {
    let backend = quick(DryRunBackend::default());
    let identities = WatchingIdentities::refusing(&backend, TRANSIENT);
    let ctrl =
        VpnController::new(backend.clone()).with_key_negotiation_identities(identities.clone());
    let (sink, seen) = watching_sink(&backend);

    ctrl.connect(negotiated(), sink).await;
    settle(&ctrl).await;

    assert_eq!(identities.seen(), [true, true, true]);
    assert_eq!(backend.held().len(), 1, "mounted once for the connection");
    let connecting: Vec<bool> = seen
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(event, up)| {
            matches!(
                event,
                ClientEvent::StateChanged {
                    state: TunnelState::Connecting
                }
            )
            .then_some(*up)
        })
        .collect();
    assert_eq!(
        connecting,
        [false, true],
        "the screen hears of the adapter as soon as it holds the traffic"
    );
    let (up_when_shown, message) = failure(&seen);
    assert!(!up_when_shown);
    assert!(message.contains("key negotiation failed"), "{message}");
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert_eq!(ctrl.mounted_profile().await, None);
    assert!(
        !seen.lock().unwrap().iter().any(|(event, _)| matches!(
            event,
            ClientEvent::StateChanged {
                state: TunnelState::Up
            }
        )),
        "holding the traffic is not being connected"
    );
}

/// The adapter that only captures is mounted for the gateway's literal
/// address, under a key drawn for it: never the profile's, never twice the
/// same.
#[tokio::test]
async fn the_held_traffic_goes_to_a_peer_whose_key_nobody_shares() {
    let backend = quick(DryRunBackend::default());
    let identities = WatchingIdentities::refusing(&backend, TERMINAL);
    let ctrl = VpnController::new(backend.clone()).with_key_negotiation_identities(identities);

    for _ in 0..2 {
        ctrl.connect(negotiated(), sink()).await;
        settle(&ctrl).await;
    }

    let held = backend.held();
    assert_eq!(held.len(), 2);
    let keys: Vec<&str> = held
        .iter()
        .map(|profile| profile.preshared_key.as_ref().expect("a key").expose())
        .collect();
    assert_ne!(keys[0], keys[1]);
    for profile in &held {
        assert_eq!(profile.endpoint, "127.0.0.1:51820");
        assert_eq!(profile.allowed_ips, negotiated().allowed_ips);
        assert!(profile.key_negotiation.is_none());
        aether::wg::validate_key(profile.preshared_key.as_ref().unwrap().expose()).unwrap();
    }
}

/// An adapter that cannot be mounted leaves the traffic in clear: nothing is
/// negotiated then.
#[tokio::test(start_paused = true)]
async fn nothing_is_negotiated_while_the_traffic_cannot_be_held() {
    let backend = quick(DryRunBackend::default());
    backend.refuse_hold(true);
    let identities = WatchingIdentities::refusing(&backend, TRANSIENT);
    let ctrl =
        VpnController::new(backend.clone()).with_key_negotiation_identities(identities.clone());
    let (sink, seen) = watching_sink(&backend);

    ctrl.connect(negotiated(), sink).await;
    settle(&ctrl).await;

    assert!(identities.seen().is_empty(), "the gateway was asked");
    assert_eq!(backend.held().len(), 3, "each attempt tries again");
    // The screen shows the cause itself, not the step that met it.
    let (_, message) = failure(&seen);
    assert!(
        message.contains("création de l'interface refusée"),
        "{message}"
    );
    assert_eq!(ctrl.state(), TunnelState::Failed);
}

/// A tunnel established, then lost: receipt held, handshake aged.
async fn lost_tunnel(
    message: &'static str,
) -> (Arc<DryRunBackend>, VpnController, Arc<WatchingIdentities>) {
    let backend = quick(DryRunBackend::default());
    let identities = WatchingIdentities::refusing(&backend, message);
    let ctrl =
        VpnController::new(backend.clone()).with_key_negotiation_identities(identities.clone());
    let stored = negotiated();
    let mut posed = stored.duplicate();
    posed.key_negotiation = None;
    posed.profile_type = None;
    posed.preshared_key = Some("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into());
    backend.up(&posed, &sink()).await.unwrap();
    *ctrl.installed.lock().await = Some(InstalledNegotiation::new([7; 16], stored, posed, None));
    *ctrl.mounted_profile.lock().await = Some("test".into());
    *ctrl.state.write().unwrap() = TunnelState::Up;
    backend.set_handshake_age(Some(HANDSHAKE_STALE_AFTER + Duration::from_secs(1)));
    (backend, ctrl, identities)
}

/// Rule 3: a repair that fails, then a spent budget, leave the adapter in
/// place. Blocking the port under an established tunnel yields no clear text.
#[tokio::test]
async fn a_lost_tunnel_keeps_the_adapter_after_its_repairs_failed() {
    let (backend, ctrl, identities) = lost_tunnel(TERMINAL).await;

    ctrl.poll_handshake(sink()).await;
    settle(&ctrl).await;

    assert_eq!(identities.seen(), [true], "the repair did try");
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(ctrl.adapter_is_up(), "a lost tunnel must keep its adapter");
    assert_eq!(ctrl.mounted_profile().await.as_deref(), Some("test"));
    assert!(backend.held().is_empty(), "it already captured");

    ctrl.stale_renegotiations
        .store(STALE_RENEGOTIATIONS_ALLOWED, Ordering::SeqCst);
    *ctrl.state.write().unwrap() = TunnelState::Up;
    ctrl.poll_handshake(sink()).await;
    settle(&ctrl).await;
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(ctrl.adapter_is_up(), "nor does the end of the repairs");
}

/// The user asks again over a lost tunnel: what captured goes on capturing,
/// and the failure of that request gives the access back.
#[tokio::test]
async fn asking_again_over_a_lost_tunnel_gives_the_access_back_when_it_fails() {
    let (backend, ctrl, identities) = lost_tunnel(TERMINAL).await;
    let (sink, seen) = watching_sink(&backend);

    ctrl.connect(negotiated(), sink).await;
    settle(&ctrl).await;

    assert_eq!(
        identities.seen().first(),
        Some(&true),
        "captured throughout"
    );
    assert!(
        backend.held().is_empty(),
        "the tunnel in place already captures these prefixes"
    );
    assert!(!failure(&seen).0);
    assert!(!ctrl.adapter_is_up());
    assert!(ctrl.installed.lock().await.is_none());
    assert!(ctrl.orphaned.lock().await.is_none());
    assert_eq!(ctrl.mounted_profile().await, None);
}

/// The receipt vouches for the prefixes it was posed with, not for those the
/// profile gained since.
#[tokio::test]
async fn a_profile_whose_prefixes_changed_is_held_again() {
    let (backend, ctrl, _) = lost_tunnel(TERMINAL).await;
    let mut edited = negotiated();
    edited.allowed_ips = "10.0.0.0/8, 192.0.2.0/24".into();

    ctrl.connect(edited, sink()).await;
    settle(&ctrl).await;

    let held = backend.held();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].allowed_ips, "10.0.0.0/8, 192.0.2.0/24");
}

/// A name that does not resolve leaves no address to mount with: the failure
/// is shown, and nothing was ever mounted.
#[tokio::test(start_paused = true)]
async fn an_unresolved_gateway_mounts_nothing() {
    let backend = quick(DryRunBackend::default());
    let identities = WatchingIdentities::refusing(&backend, TRANSIENT);
    let ctrl =
        VpnController::new(backend.clone()).with_key_negotiation_identities(identities.clone());
    let mut unresolvable = negotiated();
    unresolvable.endpoint = "not-an-endpoint".into();
    let (sink, seen) = watching_sink(&backend);

    ctrl.connect(unresolvable, sink).await;
    settle(&ctrl).await;

    assert!(backend.held().is_empty());
    assert!(identities.seen().is_empty());
    assert!(!failure(&seen).0);
    assert_eq!(ctrl.mounted_profile().await, None);
}

/// Rule 2 for a classic tunnel nobody answers, which WireGuard alone would
/// retry in silence for ever.
#[tokio::test(start_paused = true)]
async fn a_classic_connection_nobody_answers_gives_the_access_back() {
    let backend = quick(DryRunBackend::default());
    backend.hold_handshakes();
    let ctrl = VpnController::new(backend.clone());
    let (sink, seen) = watching_sink(&backend);
    let start = tokio::time::Instant::now();

    ctrl.connect(profile(), sink).await;
    settle(&ctrl).await;

    assert!(start.elapsed() >= Duration::from_secs(30));
    assert_eq!(ctrl.state(), TunnelState::Failed);
    let (up_when_shown, message) = failure(&seen);
    assert!(!up_when_shown);
    assert!(message.contains("aucun handshake"), "{message}");
}

/// Two silences that prove nothing: a split tunnel that sends nothing by
/// itself, and a data plane that cannot be read.
#[tokio::test(start_paused = true)]
async fn a_silence_that_proves_nothing_keeps_the_classic_tunnel() {
    let mut silent = profile();
    silent.persistent_keepalive = 0;
    silent.allowed_ips = "10.0.0.0/8".into();
    let quiet = quick(DryRunBackend::default());
    quiet.hold_handshakes();
    let unreadable = quick(DryRunBackend::default());
    unreadable.fail_handshake_reads();

    for (backend, profile) in [(quiet, silent), (unreadable, profile())] {
        let ctrl = VpnController::new(backend);
        ctrl.connect(profile, sink()).await;
        settle(&ctrl).await;
        assert!(ctrl.adapter_is_up());
        assert_ne!(ctrl.state(), TunnelState::Failed);
    }
}

/// Without a keep-alive, a full tunnel still talks: the machine's own traffic
/// starts the handshake.
#[test]
fn a_full_tunnel_handshakes_without_a_keep_alive() {
    let mut full = profile();
    full.persistent_keepalive = 0;
    full.allowed_ips = "0.0.0.0/0, ::/0".into();
    assert!(handshakes_by_itself(&full));
    full.allowed_ips = "10.0.0.0/8".into();
    assert!(!handshakes_by_itself(&full));
    full.persistent_keepalive = 25;
    assert!(handshakes_by_itself(&full));
}

/// A removal the driver refuses is said, with the way out, and the profile
/// still owns the adapter.
#[tokio::test]
async fn an_adapter_that_cannot_be_removed_is_said() {
    let backend = quick(DryRunBackend::failing());
    backend.refuse_down(true);
    let ctrl = VpnController::new(backend.clone());
    let (sink, seen) = watching_sink(&backend);

    ctrl.connect(profile(), sink.clone()).await;
    settle(&ctrl).await;

    let (up_when_shown, message) = failure(&seen);
    assert!(up_when_shown);
    assert!(message.contains("n'a pas pu être retiré"), "{message}");
    assert!(message.contains("Se déconnecter"), "{message}");
    assert_eq!(ctrl.mounted_profile().await.as_deref(), Some("test"));

    backend.refuse_down(false);
    ctrl.disconnect(sink).await.unwrap();
    assert!(!ctrl.adapter_is_up());
    assert_eq!(ctrl.state(), TunnelState::Down);
}

/// The success of the whole path: the adapter that captured receives the
/// negotiated peer, and is never taken down in between.
#[tokio::test]
async fn a_successful_negotiation_gives_the_held_adapter_its_peer() {
    let (next, identities) = test_gateway::serve_a_gateway();
    let backend = quick(DryRunBackend::default());
    let ctrl = VpnController::new(backend.clone()).with_key_negotiation_identities(identities);
    let (sink, seen) = watching_sink(&backend);

    ctrl.connect(next, sink).await;
    settle(&ctrl).await;

    assert_eq!(ctrl.state(), TunnelState::Up);
    let held = backend.held();
    assert_eq!(held.len(), 1);
    let posed = backend.last_upped().expect("the negotiated peer is posed");
    assert_eq!(posed.endpoint, held[0].endpoint);
    assert_eq!(posed.allowed_ips, held[0].allowed_ips);
    assert!(posed.preshared_key != held[0].preshared_key);
    assert!(!seen.lock().unwrap().iter().any(|(event, _)| matches!(
        event,
        ClientEvent::StateChanged {
            state: TunnelState::Down
        }
    )));
}

/// D-197: the network at fault is on the screen, the gateway is not asked, and
/// a connection asked for gives the access back.
#[tokio::test(start_paused = true)]
async fn a_gateway_inside_the_tunnel_is_named_and_never_asked() {
    let backend = quick(DryRunBackend::default());
    backend.swallow(&["127.0.0.1".parse().unwrap()]);
    let identities = WatchingIdentities::refusing(&backend, TRANSIENT);
    let ctrl =
        VpnController::new(backend.clone()).with_key_negotiation_identities(identities.clone());
    let (sink, seen) = watching_sink(&backend);

    ctrl.connect(negotiated(), sink).await;
    settle(&ctrl).await;

    assert!(identities.seen().is_empty(), "the gateway was asked");
    let (up_when_shown, message) = failure(&seen);
    assert!(!up_when_shown);
    assert!(message.contains(&negotiated().allowed_ips), "{message}");
}

/// D-197: the same after a change of local network, when the repair finds the
/// adapter mounted and holds nothing again. The adapter stays.
#[tokio::test(start_paused = true)]
async fn a_repair_names_the_network_that_swallows_the_gateway() {
    let (backend, ctrl, identities) = lost_tunnel(TRANSIENT).await;
    backend.swallow(&["127.0.0.1".parse().unwrap()]);
    let (sink, seen) = watching_sink(&backend);

    ctrl.poll_handshake(sink).await;
    settle(&ctrl).await;

    assert!(identities.seen().is_empty(), "the gateway was asked");
    assert!(backend.held().is_empty(), "nothing to hold again");
    let (_, message) = failure(&seen);
    assert!(message.contains(&negotiated().allowed_ips), "{message}");
    assert!(ctrl.adapter_is_up(), "a lost tunnel must keep its adapter");
}
