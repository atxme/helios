//! The sequence of a pose against a driver that only records it: what the
//! guards must hold without a kernel to show it (D-190). The same on the real
//! driver is in the ignored tests of the parent module.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use defguard_wireguard_rs::{error::WireguardInterfaceError, host::Host};

use super::routes::{Link, Route, Routing};
use super::*;

const INDEX: u32 = 7;

/// An interface, its routes and its guards, and what was asked of them.
#[derive(Default)]
struct Model {
    log: Vec<&'static str>,
    addresses: Vec<(IpAddr, u8)>,
    mtu: Option<u32>,
    /// Routing answers success and poses nothing, as `defguard` does when an
    /// IPv6 default route is refused.
    mute_routing: bool,
    /// The kernel refuses to take a route off.
    stuck: bool,
    /// The link the kernel says a packet to the gateway leaves by, or the error
    /// it answers.
    exit: Option<Result<u32, std::io::ErrorKind>>,
    key: Option<Key>,
    peers: HashMap<Key, Peer>,
    routed: Vec<Route>,
    guards: Vec<Route>,
    /// Every route the tunnel had since it last gave the traffic back.
    captured: Vec<Route>,
    /// The operations that left one of them neither routed nor guarded.
    uncovered: Vec<&'static str>,
}

impl Model {
    fn record(&mut self, operation: &'static str) {
        self.log.push(operation);
        let covered = |route| self.routed.contains(route) || self.guards.contains(route);
        if !self.captured.iter().all(covered) {
            self.uncovered.push(operation);
        }
    }
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Model>>);

impl Fake {
    fn model(&self) -> MutexGuard<'_, Model> {
        self.0.lock().expect("model")
    }

    fn asked(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.model().log)
    }
}

impl WireguardInterfaceApi for Fake {
    fn create_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }

    fn assign_address(&self, _: &IpAddrMask) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }

    fn configure_interface(
        &self,
        config: &InterfaceConfiguration,
    ) -> Result<(), WireguardInterfaceError> {
        let mut model = self.model();
        // The addresses are flushed, and the IPv4 routes go with them.
        model.routed.retain(|route| route.destination.is_ipv6());
        model.record("configure");
        model.addresses = config
            .addresses
            .iter()
            .map(|a| (a.address, a.cidr))
            .collect();
        model.mtu = Some(config.mtu.unwrap_or(1420));
        model.key = Key::try_from(config.prvkey.as_str()).ok();
        model.peers = config
            .peers
            .iter()
            .map(|peer| (peer.public_key.clone(), peer.clone()))
            .collect();
        Ok(())
    }

    fn configure_peer_routing(&self, peers: &[Peer]) -> Result<(), WireguardInterfaceError> {
        let mut model = self.model();
        if model.mute_routing {
            model.record("route");
            return Ok(());
        }
        for prefix in peers.iter().flat_map(|peer| &peer.allowed_ips) {
            let route = Route {
                destination: prefix.address,
                prefix: prefix.cidr,
                table: 254,
            };
            let model = &mut *model;
            for list in [&mut model.routed, &mut model.captured] {
                if !list.contains(&route) {
                    list.push(route);
                }
            }
        }
        model.record("route");
        Ok(())
    }

    fn remove_interface(&self) -> Result<(), WireguardInterfaceError> {
        let mut model = self.model();
        model.routed.clear();
        model.captured.clear();
        model.record("remove");
        Ok(())
    }

    fn configure_peer(&self, peer: &Peer) -> Result<(), WireguardInterfaceError> {
        let mut model = self.model();
        model.peers.insert(peer.public_key.clone(), peer.clone());
        model.record("add peer");
        Ok(())
    }

    fn remove_peer(&self, key: &Key) -> Result<(), WireguardInterfaceError> {
        let mut model = self.model();
        model.peers.remove(key);
        model.record("remove peer");
        Ok(())
    }

    fn read_interface_data(&self) -> Result<Host, WireguardInterfaceError> {
        let model = self.model();
        Ok(Host {
            private_key: model.key.clone(),
            peers: model.peers.clone(),
            ..Host::default()
        })
    }

    fn set_dns(&self, _: &DnsConfig<'_>) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }
}

impl Routing for Fake {
    fn link(&self, _: &str) -> std::io::Result<Link> {
        Ok(Link {
            index: INDEX,
            mtu: self.model().mtu,
        })
    }

    fn addresses(&self, _: u32) -> std::io::Result<Vec<(IpAddr, u8)>> {
        Ok(self.model().addresses.clone())
    }

    fn through(&self, _: u32) -> std::io::Result<Vec<Route>> {
        Ok(self.model().routed.clone())
    }

    fn guards(&self) -> std::io::Result<Vec<Route>> {
        Ok(self.model().guards.clone())
    }

    fn block(&self, routes: &[Route]) -> std::io::Result<()> {
        if routes.is_empty() {
            return Ok(());
        }
        let mut model = self.model();
        for route in routes {
            if !model.guards.contains(route) {
                model.guards.push(*route);
            }
        }
        model.record("guard");
        Ok(())
    }

    fn unblock(&self, routes: &[Route]) -> std::io::Result<()> {
        if routes.is_empty() {
            return Ok(());
        }
        let mut model = self.model();
        model.guards.retain(|guard| !routes.contains(guard));
        model.record("lift");
        Ok(())
    }

    fn unroute(&self, _: u32, routes: &[Route]) -> std::io::Result<()> {
        if routes.is_empty() {
            return Ok(());
        }
        let mut model = self.model();
        if model.stuck {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        model.routed.retain(|route| !routes.contains(route));
        model.captured.retain(|route| !routes.contains(route));
        model.record("unroute");
        Ok(())
    }

    fn exit_towards(&self, _: IpAddr) -> std::io::Result<Option<u32>> {
        self.model().exit.transpose().map_err(Into::into)
    }
}

#[tokio::test]
async fn a_pose_keeps_every_captured_prefix_routed_or_guarded() {
    let fake = Fake::default();
    let left_behind = Route {
        destination: IpAddr::from([203, 0, 113, 0]),
        prefix: 24,
        table: 254,
    };
    fake.model().guards.push(left_behind);
    let backend =
        WireGuardBackend::with_driver("orion9", Box::new(fake.clone()), Box::new(fake.clone()));
    assert!(fake.model().guards.is_empty(), "swept at start");
    assert_eq!(fake.asked(), ["lift"]);

    let sink: EventSink = Arc::new(|_| {});
    let held = |address: &str| {
        let profile = ClientProfile {
            name: "bench".into(),
            endpoint: "203.0.113.10:51820".into(),
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            address: Some(address.into()),
            allowed_ips: "198.51.100.0/24".into(),
            ..ClientProfile::default()
        };
        super::super::slot_renewal::under_unshared_key(&profile).expect("a key")
    };
    let failing = || {
        *backend.mid_pose.lock().expect("hook") = Some(Box::new(|| {
            Err(anyhow::anyhow!("injected after the configuration"))
        }));
    };
    let succeeding = || *backend.mid_pose.lock().expect("hook") = None;

    backend
        .up(&held("100.64.7.9/32"), &sink)
        .await
        .expect("mounted");
    assert_eq!(fake.asked(), ["configure", "route"], "first mount");

    backend
        .up(&held("100.64.7.9/32"), &sink)
        .await
        .expect("same");
    assert_eq!(
        fake.asked(),
        ["remove peer", "add peer", "route"],
        "the same configuration only takes its peer"
    );

    backend
        .up(&held("100.64.7.10/32"), &sink)
        .await
        .expect("moved");
    assert_eq!(fake.asked(), ["guard", "configure", "route", "lift"]);
    assert!(fake.model().guards.is_empty(), "lifted");

    // Another program took the address off: only a configuration puts it back.
    fake.model().addresses.clear();
    backend
        .up(&held("100.64.7.10/32"), &sink)
        .await
        .expect("address back");
    assert_eq!(fake.asked(), ["guard", "configure", "route", "lift"]);

    failing();
    backend
        .up(&held("100.64.7.11/32"), &sink)
        .await
        .expect_err("injected");
    assert_eq!(fake.asked(), ["guard", "configure"]);
    assert!(!fake.model().guards.is_empty(), "the guard stays");

    succeeding();
    backend
        .up(&held("100.64.7.11/32"), &sink)
        .await
        .expect("posed again");
    assert_eq!(
        fake.asked(),
        ["remove peer", "add peer", "route", "lift"],
        "routes back"
    );

    failing();
    backend
        .up(&held("100.64.7.12/32"), &sink)
        .await
        .expect_err("injected");
    backend.down(&sink).await.expect("removed");
    assert_eq!(fake.asked(), ["guard", "configure", "remove", "lift"]);
    assert!(fake.model().guards.is_empty(), "nothing stays blocked");
    assert_eq!(fake.model().uncovered, Vec::<&str>::new());
}

/// D-187: once the interface is configured and already blocks, the state is
/// announced again for the screen to read it. Never `Up` from the driver.
#[tokio::test]
async fn a_mount_is_announced_once_the_interface_blocks() {
    let fake = Fake::default();
    let backend =
        WireGuardBackend::with_driver("orion9", Box::new(fake.clone()), Box::new(fake.clone()));
    let seen: Arc<Mutex<Vec<(aether::TunnelState, bool)>>> = Arc::default();
    let (record, driver) = (Arc::clone(&seen), fake.clone());
    let sink: EventSink = Arc::new(move |event| {
        if let ClientEvent::StateChanged { state } = event {
            let routed = !driver.model().routed.is_empty();
            record.lock().expect("record").push((state, routed));
        }
    });
    let profile = ClientProfile {
        name: "bench".into(),
        endpoint: "203.0.113.10:51820".into(),
        private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
        address: Some("100.64.7.9/32".into()),
        allowed_ips: "198.51.100.0/24".into(),
        ..ClientProfile::default()
    };
    let held = super::super::slot_renewal::under_unshared_key(&profile).expect("a key");

    backend.hold_traffic(&held, &sink).await.expect("mounted");

    assert_eq!(
        *seen.lock().expect("record"),
        vec![
            (aether::TunnelState::Connecting, false),
            (aether::TunnelState::Connecting, true),
        ]
    );
}

/// D-192: a full tunnel written as two halves is routed as its default route,
/// and the guard of that route holds when the routing poses nothing.
#[tokio::test]
async fn two_halves_are_routed_and_guarded_as_a_default_route() {
    let fake = Fake::default();
    let backend =
        WireGuardBackend::with_driver("orion9", Box::new(fake.clone()), Box::new(fake.clone()));
    let sink: EventSink = Arc::new(|_| {});
    let held = |address: &str| {
        let profile = ClientProfile {
            name: "bench".into(),
            endpoint: "203.0.113.10:51820".into(),
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            address: Some(address.into()),
            allowed_ips: "0.0.0.0/1, 128.0.0.0/1".into(),
            ..ClientProfile::default()
        };
        super::super::slot_renewal::under_unshared_key(&profile).expect("a key")
    };
    let default = Route {
        destination: IpAddr::from([0, 0, 0, 0]),
        prefix: 0,
        table: 254,
    };

    backend
        .up(&held("100.64.7.9/32"), &sink)
        .await
        .expect("mounted");
    assert_eq!(fake.model().routed, [default]);

    fake.model().mute_routing = true;
    // Another address: the addresses, and the route with them, are flushed.
    backend
        .up(&held("100.64.7.10/32"), &sink)
        .await
        .expect("nothing said");
    assert!(fake.model().routed.is_empty());
    assert_eq!(fake.model().guards, [default]);
    assert!(fake.model().uncovered.is_empty());
}

/// ECA-65: an IPv6 route outlives the addresses, and would go on capturing for
/// a profile that is gone. A route that stays is said, and tried again.
#[tokio::test]
async fn what_only_the_former_profile_captured_is_given_back() {
    let fake = Fake::default();
    let backend =
        WireGuardBackend::with_driver("orion9", Box::new(fake.clone()), Box::new(fake.clone()));
    let warnings = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&warnings);
    let sink: EventSink = Arc::new(move |event| {
        if matches!(&event, ClientEvent::Log { message, .. } if message.contains("profil précédent"))
        {
            *counted.lock().expect("count") += 1;
        }
    });
    let capturing = |allowed_ips: &str| ClientProfile {
        name: "bench".into(),
        endpoint: "203.0.113.10:51820".into(),
        private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
        address: Some("100.64.7.9/32".into()),
        allowed_ips: allowed_ips.into(),
        ..ClientProfile::default()
    };
    let routed = || -> Vec<(IpAddr, u8)> {
        let model = fake.model();
        model
            .routed
            .iter()
            .map(|r| (r.destination, r.prefix))
            .collect()
    };
    let v4 = (IpAddr::from([198, 51, 100, 0]), 24);
    let v6 = ("2001:db8:1::".parse().expect("an address"), 48);

    let wide = capturing("198.51.100.0/24, 2001:db8:1::/48");
    backend.up(&wide, &sink).await.expect("mounted");
    assert_eq!(routed(), [v4, v6]);

    let narrow = capturing("198.51.100.0/24");
    fake.model().stuck = true;
    backend.up(&narrow, &sink).await.expect("carried anyway");
    assert_eq!(routed(), [v6, v4], "the kernel refused");
    assert_eq!(*warnings.lock().expect("count"), 1);

    fake.model().stuck = false;
    backend.up(&narrow, &sink).await.expect("tried again");
    assert_eq!(routed(), [v4]);
    assert_eq!(*warnings.lock().expect("count"), 1);
    assert_eq!(fake.model().uncovered, [] as [&str; 0]);
}

/// D-197: under a split tunnel that covers the gateway, the encrypted packets
/// go back into the tunnel. Said with the network at fault, never mounted mute.
#[tokio::test]
async fn a_split_tunnel_that_swallows_its_gateway_fails_and_names_the_network() {
    let mounting = |allowed_ips: &'static str, endpoint: &'static str, exit| async move {
        let fake = Fake::default();
        fake.model().exit = exit;
        let backend =
            WireGuardBackend::with_driver("orion9", Box::new(fake.clone()), Box::new(fake.clone()));
        let sink: EventSink = Arc::new(|_| {});
        let profile = ClientProfile {
            name: "bench".into(),
            endpoint: endpoint.into(),
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            address: Some("100.64.7.9/32".into()),
            allowed_ips: allowed_ips.into(),
            ..ClientProfile::default()
        };
        let gateway = profile.endpoint.parse::<std::net::SocketAddr>();
        let gateway = gateway.expect("a literal").ip();
        assert_eq!(backend.swallowing_network(&profile, gateway), None, "down");
        // Another address of the gateway may still answer.
        let held = super::super::slot_renewal::under_unshared_key(&profile).expect("a key");
        backend.hold_traffic(&held, &sink).await.expect("held");
        let outcome = backend.up(&profile, &sink).await;
        assert!(backend.adapter_is_up(), "what is captured stays captured");
        assert_eq!(
            backend.swallowing_network(&profile, gateway).is_some(),
            outcome.is_err(),
            "the negotiation is told the same"
        );
        assert!(!fake.model().routed.is_empty());
        outcome.map_err(|error| {
            assert!(!crate::backend::NothingPosed::marks(&error));
            error.to_string()
        })
    };
    let tunnel = Some(Ok(INDEX));

    for (allowed_ips, endpoint, network) in [
        (
            "10.0.0.0/8, 10.50.0.0/16",
            "10.50.0.1:51820",
            "10.50.0.0/16",
        ),
        ("10.50.7.7/8", "10.50.0.1:51820", "10.0.0.0/8"),
        (
            "0.0.0.0/0, 2001:db8::/32",
            "[2001:db8::1]:51820",
            "2001:db8::/32",
        ),
    ] {
        let error = mounting(allowed_ips, endpoint, tunnel)
            .await
            .expect_err(allowed_ips);
        assert!(error.contains(network), "{error}");
    }

    for (allowed_ips, endpoint, exit, why) in [
        (
            "10.0.0.0/8",
            "10.50.0.1:51820",
            Some(Ok(INDEX + 1)),
            "a local route",
        ),
        ("10.0.0.0/8", "10.50.0.1:51820", None, "no route at all"),
        (
            "10.0.0.0/8",
            "10.50.0.1:51820",
            Some(Err(std::io::ErrorKind::NetworkUnreachable)),
            "no answer proves nothing",
        ),
        // Marked: an unmarked lookup says nothing of these packets.
        (
            "0.0.0.0/0, 10.0.0.0/8",
            "10.50.0.1:51820",
            tunnel,
            "full tunnel",
        ),
        (
            "0.0.0.0/1, 128.0.0.0/1",
            "10.50.0.1:51820",
            tunnel,
            "two halves",
        ),
        (
            "10.0.0.0/8, 2001:db8::/32",
            "203.0.113.10:51820",
            tunnel,
            "not covered",
        ),
    ] {
        mounting(allowed_ips, endpoint, exit).await.expect(why);
    }
    // Its own interface, whatever the routes say.
    let fake = Fake::default();
    fake.model().exit = tunnel;
    let link_local = "fe80::1".parse().expect("an address");
    let prefixes = ["fe80::/10".parse().expect("a prefix")];
    let swallowed = prefix_swallowing_the_gateway(&fake, "orion9", &prefixes, link_local);
    assert!(swallowed.is_none());
}
