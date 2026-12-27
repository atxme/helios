//! The rules of ADR-001 §3 bis on the real WireGuard driver (VTP-SYS-12): what
//! this machine sends, and where, before, during and after a connection.
//!
//! Every test mounts `orion0` and moves the default route of the machine it runs
//! on: ignored unless asked for, one at a time, on a machine of its own. See
//! `scripts/orion-driver-trial.sh` (Linux, isolated network namespaces) and the
//! `orion-windows` CI job.

use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{atomic::AtomicU64, LazyLock};
use std::time::Instant;

use defguard_wireguard_rs::{
    key::Key, peer::Peer, InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi as _,
};

use super::*;
use crate::backend::wireguard::WireGuardBackend;
use test_gateway::{serve_a_gateway_posing, GatewaySlot, PoseSlot};

/// Never answers: TEST-NET-3.
const SILENT: &str = "203.0.113.10";
/// Outside any partial tunnel: TEST-NET-2, nothing is sent to it.
const OUTSIDE: &str = "198.51.100.7:443";
/// The same in IPv6: documentation range.
const OUTSIDE_V6: &str = "[2001:db8::7]:443";
/// In the network behind the gateway.
const INSIDE: &str = "100.64.7.9:443";
/// Set where the machine reaches the Internet: real connections are then tried.
const INTERNET: &str = "ORION_TRIAL_INTERNET";
const PUBLIC_SERVICE: &str = "1.1.1.1:443";
const GATEWAY_WG_PORT: u16 = 51820;
const ANOTHER_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

/// The address this machine would send from towards `remote`, `None` without a
/// route.
fn source_towards(remote: &str) -> Option<IpAddr> {
    let remote: SocketAddr = remote.parse().expect("an address");
    let any = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = a_socket(any);
    socket.connect(remote).ok()?;
    Some(socket.local_addr().expect("a bound socket").ip())
}

/// How long no socket was to be had, in milliseconds: nothing was watched then.
static UNWATCHED: AtomicU64 = AtomicU64::new(0);
/// More than this in one watch, and it proves nothing.
const UNWATCHED_AT_MOST: u64 = 100;

/// The watch opens hundreds of sockets a second, and Windows was seen to refuse
/// one for an instant.
fn a_socket(any: &str) -> UdpSocket {
    let began = Instant::now();
    let mut refused = false;
    loop {
        match UdpSocket::bind(any) {
            Ok(socket) => {
                if refused {
                    let lasted = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
                    say(&format!("nothing watched for {lasted} ms: no socket"));
                    // One at least: a refusal under a millisecond is still one.
                    UNWATCHED.fetch_add(lasted.max(1), Ordering::SeqCst);
                }
                return socket;
            }
            Err(error) => assert!(
                began.elapsed() < Duration::from_secs(1),
                "a socket: {error}"
            ),
        }
        refused = true;
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn reaches_the_internet() -> bool {
    let service = PUBLIC_SERVICE.parse().expect("an address");
    TcpStream::connect_timeout(&service, Duration::from_millis(1_500)).is_ok()
}

fn on_the_internet() -> bool {
    std::env::var_os(INTERNET).is_some()
}

/// Prints one line of the trial with its instant: events, changes of path and
/// connections that got through are then read together.
fn say(what: &str) {
    static BEGAN: LazyLock<Instant> = LazyLock::new(Instant::now);
    println!("+{} ms {what}", BEGAN.elapsed().as_millis());
}

/// The successive sources used towards one destination.
type Path = Vec<IpAddr>;

/// Watches where the traffic leaves, without a pause, until it is stopped.
struct Watch {
    stop: Arc<AtomicBool>,
    /// [`UNWATCHED`] when it started.
    unwatched: u64,
    routes: std::thread::JoinHandle<(Path, Path)>,
    /// When each connection to the Internet that succeeded began and ended.
    reached: Option<std::thread::JoinHandle<Vec<(Instant, Instant)>>>,
}

impl Watch {
    fn start() -> Self {
        let unwatched = UNWATCHED.load(Ordering::SeqCst);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let routes = std::thread::spawn(move || {
            let (mut outside, mut inside) = (Path::new(), Path::new());
            let note = |path: &mut Path, remote: &str| {
                if let Some(source) = source_towards(remote) {
                    if path.last() != Some(&source) {
                        say(&format!("{remote} from {source}"));
                        path.push(source);
                    }
                }
            };
            while !stopped.load(Ordering::SeqCst) {
                note(&mut outside, OUTSIDE);
                note(&mut inside, INSIDE);
                std::thread::sleep(Duration::from_millis(2));
            }
            (outside, inside)
        });
        let stopped = Arc::clone(&stop);
        let reached = on_the_internet().then(|| {
            std::thread::spawn(move || {
                let mut reached = Vec::new();
                while !stopped.load(Ordering::SeqCst) {
                    let began = Instant::now();
                    if reaches_the_internet() {
                        say(&format!(
                            "Internet, asked {} ms ago",
                            began.elapsed().as_millis()
                        ));
                        reached.push((began, Instant::now()));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                reached
            })
        });
        Self {
            stop,
            unwatched,
            routes,
            reached,
        }
    }

    /// The paths taken outside and inside, and the connections that got through.
    fn stop(self) -> (Path, Path, Vec<(Instant, Instant)>) {
        self.stop.store(true, Ordering::SeqCst);
        let (outside, inside) = self.routes.join().expect("the watch");
        let reached = self.reached.map(|watch| watch.join().expect("the watch"));
        let unwatched = UNWATCHED
            .load(Ordering::SeqCst)
            .saturating_sub(self.unwatched);
        assert!(
            unwatched <= UNWATCHED_AT_MOST,
            "nothing watched for {unwatched} ms"
        );
        (outside, inside, reached.unwrap_or_default())
    }
}

/// Every event with its instant.
type Dated = Arc<std::sync::Mutex<Vec<(Instant, ClientEvent)>>>;

fn dated_sink() -> (EventSink, Dated) {
    let events = Dated::default();
    let recorder = Arc::clone(&events);
    (
        Arc::new(move |event: ClientEvent| {
            say(&format!("{event:?}"));
            recorder.lock().unwrap().push((Instant::now(), event));
        }),
        events,
    )
}

/// When the profile's traffic was first held.
fn held_at(events: &Dated) -> Instant {
    dated(
        events,
        |event| matches!(event, ClientEvent::Log { message, .. } if message.starts_with("trafic du profil retenu")),
    )
}

/// When the connection was given up. The adapter is removed from then on, which
/// was seen to take two seconds on Windows, and the failure is shown last: the
/// access is back in between, by design (SDD-MEC-19).
fn given_up_at(events: &Dated) -> Instant {
    dated(
        events,
        |event| matches!(event, ClientEvent::Log { message, .. } if message.starts_with("négociation abandonnée")),
    )
}

fn dated(events: &Dated, wanted: impl Fn(&ClientEvent) -> bool) -> Instant {
    events
        .lock()
        .unwrap()
        .iter()
        .find_map(|(at, event)| wanted(event).then_some(*at))
        .expect("the event was announced")
}

async fn ended(ctrl: &VpnController) {
    let task = ctrl.task.lock().await.take();
    if let Some(task) = task {
        task.await.unwrap();
    }
}

struct Trial {
    backend: Arc<WireGuardBackend>,
    physical: IpAddr,
    vip: IpAddr,
}

impl Trial {
    fn begin(profile: &ClientProfile) -> Self {
        let physical = source_towards(OUTSIDE).expect("this machine has a default route");
        if on_the_internet() {
            assert!(reaches_the_internet(), "the Internet, before");
        }
        let vip = profile.address.as_deref().expect("an address");
        Self {
            backend: Arc::new(WireGuardBackend::new().expect("the WireGuard API")),
            physical,
            vip: vip.trim_end_matches("/32").parse().expect("an address"),
        }
    }

    /// Connects, and expects a failure that leaves the machine as it was.
    /// Returns the paths the traffic took meanwhile, outside and inside.
    async fn fails_and_gives_back(
        &self,
        profile: ClientProfile,
        identities: Arc<dyn crate::key_negotiation::IdentityProvider>,
    ) -> (Path, Path) {
        let full = profile.allowed_ips.contains("0.0.0.0/0");
        let negotiates = profile.negotiates();
        let ctrl =
            VpnController::new(self.backend.clone()).with_key_negotiation_identities(identities);
        let (sink, events) = dated_sink();
        let watch = Watch::start();

        ctrl.connect(profile, sink).await;
        ended(&ctrl).await;

        assert_eq!(ctrl.state(), TunnelState::Failed);
        assert!(!self.backend.adapter_is_up(), "removed without a gesture");
        assert_eq!(source_towards(OUTSIDE), Some(self.physical), "given back");
        let (outside, inside, reached) = watch.stop();
        if on_the_internet() {
            assert!(reaches_the_internet(), "the Internet is back");
            if negotiates {
                let (held, given_up) = (held_at(&events), given_up_at(&events));
                let during = reached
                    .iter()
                    .filter(|(began, end)| *began > held && *end < given_up)
                    .count();
                if full {
                    assert_eq!(during, 0, "nothing left in clear while connecting");
                } else {
                    assert!(during > 0, "a partial tunnel cuts nothing else");
                }
            }
        }
        (outside, inside)
    }

    /// Out, in, out: once captured, not a single instant outside the tunnel
    /// before the end.
    fn captured_then_given_back(&self) -> Path {
        vec![self.physical, self.vip, self.physical]
    }
}

fn full_tunnel(profile: ClientProfile) -> ClientProfile {
    ClientProfile {
        allowed_ips: "0.0.0.0/0, ::/0".into(),
        persistent_keepalive: 5,
        ..profile
    }
}

/// The same profile, its negotiation port answering nothing.
fn silent(mut profile: ClientProfile) -> ClientProfile {
    profile.endpoint = format!("{SILENT}:{GATEWAY_WG_PORT}");
    profile.key_negotiation.as_mut().unwrap().endpoint = format!("{SILENT}:51821");
    profile
}

fn gateway_interface(private_key: &str, peers: Vec<Peer>) -> InterfaceConfiguration {
    InterfaceConfiguration {
        name: "trialgw0".into(),
        prvkey: private_key.into(),
        addresses: vec!["100.64.0.1/32".parse().expect("an address")],
        port: GATEWAY_WG_PORT,
        peers,
        mtu: None,
        fwmark: None,
    }
}

/// The WireGuard side of the test gateway: an interface that answers on the
/// loopback under the key it negotiated.
fn answering(gateway: &Arc<std::sync::Mutex<Option<WGApi<Kernel>>>>) -> PoseSlot {
    let gateway = Arc::clone(gateway);
    Arc::new(move |slot: GatewaySlot<'_>| {
        let mut peer = Peer::new(Key::try_from(slot.client_public_key).expect("a key"));
        peer.preshared_key = slot.psk.map(|psk| Key::try_from(psk).expect("a key"));
        peer.set_allowed_ips(vec!["100.64.0.2/32".parse().expect("a prefix")]);
        // Windows refuses a peer without one. The client's port is not known
        // here: WireGuard takes the real one from its first handshake.
        peer.endpoint = Some("127.0.0.1:1".parse().expect("an endpoint"));
        let mut held = gateway.lock().unwrap();
        let api = held.get_or_insert_with(|| {
            let mut api = WGApi::<Kernel>::new("trialgw0").expect("the WireGuard API");
            api.create_interface().expect("the gateway's interface");
            api
        });
        // The driver of Windows may still refuse an adapter it has just made
        // ("Access is denied"). This gateway is scaffolding: it asks again, for
        // two seconds at most. What is on trial, the client, gets no such grace.
        let configuration = gateway_interface(slot.gateway_private_key, vec![peer]);
        let mut attempts = 1;
        while let Err(error) = api.configure_interface(&configuration) {
            assert!(attempts < 10, "the gateway's slot: {error}");
            attempts += 1;
            std::thread::sleep(Duration::from_millis(200));
        }
    })
}

/// Step 1: the negotiation port is blocked, full tunnel.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn a_blocked_negotiation_port_holds_everything_then_gives_it_back() {
    let (profile, identities) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let profile = silent(full_tunnel(profile));
    let trial = Trial::begin(&profile);

    let (outside, inside) = trial.fails_and_gives_back(profile, identities).await;

    assert_eq!(outside, trial.captured_then_given_back());
    assert_eq!(inside, trial.captured_then_given_back());
}

/// Step 2: the negotiation succeeds and the WireGuard port is blocked, so the
/// failure comes after the key was posed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn a_blocked_wireguard_port_holds_everything_then_gives_it_back() {
    let (profile, identities) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let profile = full_tunnel(profile);
    let trial = Trial::begin(&profile);

    let (outside, _) = trial.fails_and_gives_back(profile, identities).await;

    assert_eq!(outside, trial.captured_then_given_back());
}

/// Steps 3 and 4: a connection that succeeds lets nothing out between the
/// request and `up`, the pose of the real key included, nor does the renewal
/// that registers the peer again; once lost, its repair
/// fails and keeps the traffic blocked until the user disconnects.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn a_connection_lets_nothing_out_and_a_lost_tunnel_keeps_blocking() {
    let gateway = Arc::new(std::sync::Mutex::new(None));
    let (profile, identities) =
        serve_a_gateway_posing(Duration::from_secs(15), answering(&gateway));
    let profile = full_tunnel(profile);
    let trial = Trial::begin(&profile);
    let ctrl =
        VpnController::new(trial.backend.clone()).with_key_negotiation_identities(identities);
    let (sink, events) = dated_sink();
    let watch = Watch::start();

    ctrl.connect(profile.duplicate(), Arc::clone(&sink)).await;
    ended(&ctrl).await;
    assert_eq!(ctrl.state(), TunnelState::Up);
    assert!(trial.backend.last_handshake().await.unwrap().is_some());

    let carried = ctrl
        .installed
        .lock()
        .await
        .as_ref()
        .expect("a receipt")
        .data_plane
        .duplicate();
    trial
        .backend
        .rekey_peer(&carried, &sink)
        .await
        .expect("a renewal registers the peer again");

    let lost = gateway.lock().unwrap().take().expect("it answered");
    lost.configure_interface(&gateway_interface(ANOTHER_KEY, Vec::new()))
        .expect("the gateway knows nobody any more");
    ctrl.repair(silent(profile), Arc::clone(&sink)).await;
    ended(&ctrl).await;
    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(trial.backend.adapter_is_up(), "it still blocks");
    let (outside, _, reached) = watch.stop();
    assert_eq!(outside, [trial.physical, trial.vip]);
    let held = held_at(&events);
    assert!(reached.iter().all(|(began, _)| *began < held));

    ctrl.disconnect(sink).await.expect("removed");
    assert_eq!(source_towards(OUTSIDE), Some(trial.physical), "given back");
    if on_the_internet() {
        assert!(reaches_the_internet(), "the Internet is back");
    }
}

/// Step 5: a partial tunnel holds the remote network only.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn a_partial_tunnel_blocks_the_remote_network_only() {
    let (profile, identities) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let profile = ClientProfile {
        allowed_ips: "100.64.0.0/10".into(),
        ..silent(full_tunnel(profile))
    };
    let trial = Trial::begin(&profile);

    let (outside, inside) = trial.fails_and_gives_back(profile, identities).await;

    assert_eq!(outside, [trial.physical]);
    assert_eq!(inside, trial.captured_then_given_back());
}

/// Step 6: an ordinary WireGuard profile whose port is blocked.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn a_classic_profile_nobody_answers_gives_the_access_back() {
    let (profile, identities) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let mut profile = silent(full_tunnel(profile));
    profile.profile_type = Some(crate::config::ProfileKind::Classic);
    profile.key_negotiation = None;
    let trial = Trial::begin(&profile);

    let (outside, _) = trial.fails_and_gives_back(profile, identities).await;

    assert_eq!(outside, trial.captured_then_given_back());
}

/// Another address on a mounted adapter has the whole interface configured
/// again: the profile's traffic stays held meanwhile (ECA-61). Ten times, for
/// the watch to meet a gap of a few milliseconds.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn a_mounted_adapter_configured_again_lets_nothing_out() {
    let (profile, _) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let mut profile = silent(full_tunnel(profile));
    profile.profile_type = Some(crate::config::ProfileKind::Classic);
    profile.key_negotiation = None;
    let another = ClientProfile {
        address: Some("100.64.0.9/32".into()),
        ..profile.duplicate()
    };
    let trial = Trial::begin(&profile);
    let (sink, events) = dated_sink();
    trial.backend.up(&profile, &sink).await.expect("mounted");
    // The system may take a moment to use the routes of a new adapter.
    let deadline = Instant::now() + Duration::from_secs(5);
    while [OUTSIDE, INSIDE].map(source_towards) != [Some(trial.vip); 2] {
        assert!(Instant::now() < deadline, "the profile is not captured");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mtu = trial.backend.tunnel_mtu();
    let watch = Watch::start();

    for _ in 0..5 {
        for next in [&another, &profile] {
            trial.backend.up(next, &sink).await.expect("posed again");
        }
    }

    let (outside, inside, reached) = watch.stop();
    let carried = [trial.vip, IpAddr::from([100, 64, 0, 9])];
    for path in [outside, inside] {
        assert!(
            !path.is_empty() && path.iter().all(|source| carried.contains(source)),
            "{path:?}"
        );
    }
    assert!(reached.is_empty(), "nothing left in clear");
    // What the backend remembers is no proof that the adapter took it.
    assert_eq!(trial.backend.tunnel_mtu(), mtu);
    assert!(
        !events.lock().unwrap().iter().any(|(_, event)| matches!(
            event,
            ClientEvent::Log { message, .. } if message.starts_with("MTU du tunnel non adaptée")
        )),
        "the adapter took each MTU"
    );
    trial.backend.down(&sink).await.expect("removed");
    assert_eq!(source_towards(OUTSIDE), Some(trial.physical), "given back");
}

/// Another profile on a mounted adapter leaves nothing of the former one: the
/// machine sends from the new address, and what only the former profile captured
/// is given back (ECA-65).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn another_profile_on_a_mounted_adapter_replaces_the_former_one() {
    let (profile, _) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let mut profile = silent(full_tunnel(profile));
    profile.profile_type = Some(crate::config::ProfileKind::Classic);
    profile.key_negotiation = None;
    let trial = Trial::begin(&profile);
    let before = source_towards(OUTSIDE_V6);
    let carrying = |v4: &str, v6: &str, allowed_ips: &str| ClientProfile {
        address: Some(v4.into()),
        address_v6: Some(format!("{v6}/128")),
        allowed_ips: allowed_ips.into(),
        ..profile.duplicate()
    };
    let (sink, _) = dated_sink();
    let everything = "0.0.0.0/0, ::/0";
    let first = carrying("100.64.0.2/32", "fd64::2", everything);
    let second = carrying("100.64.0.9/32", "fd64::9", everything);
    let partial = carrying("100.64.0.9/32", "fd64::9", "100.64.0.0/10, fd64::/64");
    // Its network is the one the partial tunnel captures: the system routes it
    // for this address, and drops that route with it.
    let networked = carrying("100.64.0.2/10", "fd64::2", everything);

    trial.backend.up(&first, &sink).await.expect("mounted");
    settles(
        "the first",
        [OUTSIDE, INSIDE, OUTSIDE_V6],
        ["100.64.0.2", "100.64.0.2", "fd64::2"].map(|ip| Some(ip.parse().expect("an address"))),
    )
    .await;

    // Every one of these profiles captures the inside.
    let watch = Watch::start();
    trial.backend.up(&second, &sink).await.expect("changed");
    settles(
        "another address",
        [OUTSIDE, INSIDE, OUTSIDE_V6],
        ["100.64.0.9", "100.64.0.9", "fd64::9"].map(|ip| Some(ip.parse().expect("an address"))),
    )
    .await;

    // The same, the former profile having asked for that route itself.
    let narrow_networked = ClientProfile {
        allowed_ips: partial.allowed_ips.clone(),
        ..networked.duplicate()
    };
    for (from, wide) in [
        ("another address", None),
        ("a network", Some(&networked)),
        ("its own network", Some(&narrow_networked)),
    ] {
        if let Some(wide) = wide {
            trial.backend.up(wide, &sink).await.expect("widened");
        }
        trial.backend.up(&partial, &sink).await.expect("narrowed");
        settles(
            &format!("a partial tunnel after {from}"),
            [OUTSIDE, INSIDE, OUTSIDE_V6],
            [
                Some(trial.physical),
                Some("100.64.0.9".parse().expect("an address")),
                before,
            ],
        )
        .await;
        // What the system takes off with an address, it may take off late.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let (_, inside, _) = watch.stop();
    assert!(!inside.contains(&trial.physical), "{inside:?}");
    if on_the_internet() {
        assert!(reaches_the_internet(), "a partial tunnel cuts nothing else");
    }
    trial.backend.down(&sink).await.expect("removed");
    assert_eq!(source_towards(OUTSIDE), Some(trial.physical), "given back");
}

/// The sources the machine ends up using, within five seconds.
async fn settles(what: &str, remotes: [&str; 3], wanted: [Option<IpAddr>; 3]) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let seen = remotes.map(source_towards);
        if seen == wanted {
            return say(&format!("{what}: {seen:?}"));
        }
        assert!(
            Instant::now() < deadline,
            "{what}: {seen:?} instead of {wanted:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Mounted for a connection, then given its real peer, thirty times: a new
/// adapter captures as soon as it is announced, and the pose of the key changes
/// no path. Once is not enough, a late capture is rare.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn every_new_adapter_captures_at_once_and_keeps_the_traffic() {
    const PAUSE: Duration = Duration::from_millis(300);

    let (profile, _) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let mut profile = silent(full_tunnel(profile));
    profile.profile_type = Some(crate::config::ProfileKind::Classic);
    profile.key_negotiation = None;
    let keyed = ClientProfile {
        preshared_key: Some(ANOTHER_KEY.into()),
        ..profile.duplicate()
    };
    let trial = Trial::begin(&profile);
    let (sink, _) = dated_sink();
    let mut late = Vec::new();

    for round in 0..30 {
        let hold = trial.backend.hold_traffic(&profile, &sink).await;
        hold.expect("held");
        let watch = Watch::start();
        tokio::time::sleep(PAUSE).await;
        trial.backend.up(&keyed, &sink).await.expect("the real key");
        tokio::time::sleep(PAUSE).await;
        let (outside, inside, reached) = watch.stop();
        let captured = [vec![trial.vip], vec![trial.vip]];
        if [&outside, &inside] != [&captured[0], &captured[1]] || !reached.is_empty() {
            late.push((round, outside, inside, reached.len()));
        }
        trial.backend.down(&sink).await.expect("removed");
    }

    assert!(late.is_empty(), "left in clear: {late:?}");
}

/// A machine without IPv6 never carries `::/0`: that gap must not have the
/// whole interface configured again, in clear for a moment, at the pose of the
/// key.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn a_machine_without_ipv6_lets_nothing_out_either() {
    std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1").expect("no IPv6");
    let (profile, identities) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let profile = full_tunnel(profile);
    let trial = Trial::begin(&profile);

    let (outside, _) = trial.fails_and_gives_back(profile, identities).await;

    assert_eq!(outside, trial.captured_then_given_back());
}

/// The machine moves to a narrower link: the mounted interface follows, and
/// nothing leaves in clear meanwhile.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "moves the default route of this machine: see the module"]
async fn a_narrower_link_narrows_the_tunnel_without_a_gap() {
    let mtu_of = |link: &str| format!("/sys/class/net/{link}/mtu");
    let (profile, _) = serve_a_gateway_posing(Duration::from_secs(5), Arc::new(|_| {}));
    let mut profile = silent(full_tunnel(profile));
    profile.profile_type = Some(crate::config::ProfileKind::Classic);
    profile.key_negotiation = None;
    let trial = Trial::begin(&profile);
    let (sink, _) = dated_sink();
    trial.backend.up(&profile, &sink).await.expect("mounted");
    assert_eq!(trial.backend.tunnel_mtu(), Some(1420));
    let watch = Watch::start();

    std::fs::write(mtu_of("phy"), "1300").expect("a narrower link");
    trial
        .backend
        .up(&profile, &sink)
        .await
        .expect("posed again");

    // The profile captures IPv6, which the system drops below 1280.
    let carried = std::fs::read_to_string(mtu_of("orion0")).expect("mounted");
    assert_eq!(carried.trim(), "1280");
    assert_eq!(trial.backend.tunnel_mtu(), Some(1220), "what really passes");
    let (outside, ..) = watch.stop();
    assert_eq!(outside, [trial.vip]);

    // Another program takes the addresses off: the next pose puts them back.
    let ip = |args: &[&str]| {
        let run = std::process::Command::new("ip").args(args).output();
        String::from_utf8(run.expect("ip").stdout).expect("text")
    };
    ip(&["address", "flush", "dev", "orion0"]);
    assert!(!ip(&["address", "show", "dev", "orion0"]).contains(&trial.vip.to_string()));
    trial
        .backend
        .up(&profile, &sink)
        .await
        .expect("posed again");
    assert!(ip(&["address", "show", "dev", "orion0"]).contains(&trial.vip.to_string()));
    trial.backend.down(&sink).await.expect("removed");

    // Mounted on the narrow link from the start: the same floor.
    trial.backend.up(&profile, &sink).await.expect("mounted");
    let carried = std::fs::read_to_string(mtu_of("orion0")).expect("mounted");
    assert_eq!(carried.trim(), "1280");
    assert_eq!(trial.backend.tunnel_mtu(), Some(1220));
    trial.backend.down(&sink).await.expect("removed");
}
