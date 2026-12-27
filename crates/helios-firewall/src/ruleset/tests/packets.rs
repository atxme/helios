//! What the rendered ruleset does to a packet, in every tunnel state.
//!
//! The other tests look for a rule. These hand a packet to the ruleset and read
//! the verdict, so that they also say what is refused: a rule can be present and
//! still be wider than its requirement.
//!
//! [`verdict`] walks the chain as nftables does: the first rule whose matches
//! all hold decides, then the chain policy. It judges the rules Helios renders,
//! not their translation for the kernel, which `netlink` tests.

use std::net::IpAddr;

use super::super::*;
use super::support::{every_state, policy, render};
use aether::NordvpnMeshnetPolicy;

const WANS: [&str; 2] = ["enp3s0", "wlo1"];
const LAN: &str = "eth1";
const TUNNEL: &str = "helios0";
const OVERLAY: &str = "tailscale0";
/// Named by no rule: a second LAN card nobody declared, for instance.
const UNDECLARED: &str = "eth7";

const V4: [&str; 2] = ["198.51.100.7", "203.0.113.9"];
const V6: [&str; 2] = ["2001:db8:1::7", "2001:db8:2::9"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Payload {
    Tcp { source: u16, dest: u16 },
    Udp { source: u16, dest: u16 },
    Icmpv6 { kind: u8 },
}

#[derive(Debug, Clone, Copy)]
struct Packet {
    from: Option<&'static str>,
    to: Option<&'static str>,
    source: IpAddr,
    dest: IpAddr,
    hop_limit: u8,
    state: ConnectionState,
    payload: Payload,
}

const fn tcp(dest: u16) -> Payload {
    Payload::Tcp {
        source: 40_000,
        dest,
    }
}

const fn udp(dest: u16) -> Payload {
    Payload::Udp {
        source: 40_000,
        dest,
    }
}

/// A packet opening a connection.
fn packet(
    from: Option<&'static str>,
    to: Option<&'static str>,
    [source, dest]: [&str; 2],
    payload: Payload,
) -> Packet {
    Packet {
        from,
        to,
        source: source.parse().expect("an address"),
        dest: dest.parse().expect("an address"),
        hop_limit: 64,
        state: ConnectionState::New,
        payload,
    }
}

fn arriving(iface: &'static str, addresses: [&str; 2], payload: Payload) -> Packet {
    packet(Some(iface), None, addresses, payload)
}

fn leaving(iface: &'static str, addresses: [&str; 2], payload: Payload) -> Packet {
    packet(None, Some(iface), addresses, payload)
}

fn relayed(from: &'static str, to: &'static str, addresses: [&str; 2], payload: Payload) -> Packet {
    packet(Some(from), Some(to), addresses, payload)
}

/// The chain a packet goes through, from the interfaces it names.
fn chain_of(packet: &Packet) -> ChainKind {
    match (packet.from, packet.to) {
        (Some(_), None) => ChainKind::Input,
        (None, _) => ChainKind::Output,
        (Some(_), Some(_)) => ChainKind::Forward,
    }
}

/// No wildcard: a new match criterion must be judged here before it is used.
fn holds(criterion: &Match, packet: &Packet) -> bool {
    let port = |proto: L4, wanted: &[u16], dest_side: bool| {
        let (carried, source, dest) = match packet.payload {
            Payload::Tcp { source, dest } => (L4::Tcp, source, dest),
            Payload::Udp { source, dest } => (L4::Udp, source, dest),
            Payload::Icmpv6 { .. } => return false,
        };
        carried == proto && wanted.contains(if dest_side { &dest } else { &source })
    };
    let family = |family: AddressFamily| match family {
        AddressFamily::Ipv4 => packet.dest.is_ipv4(),
        AddressFamily::Ipv6 => packet.dest.is_ipv6(),
    };
    match criterion {
        Match::ConnectionState(states) => states.contains(packet.state),
        Match::InIface(iface) => packet.from == Some(iface.as_str()),
        Match::OutIface(iface) => packet.to == Some(iface.as_str()),
        // Routing itself is not modelled: the packet names where it goes.
        Match::FibDestinationOutIface(iface) => packet.to == Some(iface.as_str()),
        Match::DestPort {
            port: wanted,
            proto,
        } => port(*proto, &[*wanted], true),
        Match::SourcePort {
            port: wanted,
            proto,
        } => port(*proto, &[*wanted], false),
        Match::DestPortSet { ports, proto } => port(*proto, ports, true),
        Match::DestNet(network) => network.contains(packet.dest),
        Match::SourceNet(network) => network.contains(packet.source),
        Match::Family(wanted) => family(*wanted),
        Match::Icmpv4 | Match::Icmpv4Type(_) => false,
        Match::Icmpv6Type(wanted) => {
            matches!(packet.payload, Payload::Icmpv6 { kind } if kind == wanted.number())
        }
        Match::Ipv6HopLimit(wanted) => packet.dest.is_ipv6() && packet.hop_limit == *wanted,
        Match::PacketMark(mark) => *mark == 0,
        Match::FibSourceRoute { .. } => panic!("no policy renders a source route lookup"),
    }
}

fn first_match(rs: &Ruleset, chain: ChainKind, packet: &Packet) -> Option<Verdict> {
    rs.chain(chain)
        .find(|rule| {
            rule.matches
                .iter()
                .all(|criterion| holds(criterion, packet))
        })
        .map(|rule| rule.verdict)
}

/// The verdict of the ruleset on a packet, `prerouting` included.
fn verdict(rs: &Ruleset, packet: &Packet) -> Verdict {
    if packet.from.is_some() {
        if let Some(refusal) =
            first_match(rs, ChainKind::Prerouting, packet).filter(|v| *v != Verdict::Accept)
        {
            return refusal;
        }
    }
    first_match(rs, chain_of(packet), packet).unwrap_or(match rs.default_verdict {
        DefaultVerdict::Accept => Verdict::Accept,
        DefaultVerdict::Drop => Verdict::Drop,
    })
}

fn passes(rs: &Ruleset, packet: &Packet) -> bool {
    verdict(rs, packet) == Verdict::Accept
}

/// Two uplinks, a LAN, the tunnel and an out-of-band overlay.
fn gateway() -> FirewallPolicy {
    let mut p = policy();
    p.wan_ifaces = WANS.iter().map(|wan| wan.to_string()).collect();
    p.lan_ifaces = vec![LAN.into()];
    p.wg_peers = Vec::new();
    p.admin_ifaces = vec![OVERLAY.into()];
    p.admin_port = Some(8080);
    p.admin_iface = Some(TUNNEL.into());
    p
}

const EVERY_IFACE: [&str; 6] = [WANS[0], WANS[1], LAN, TUNNEL, OVERLAY, UNDECLARED];

/// Nothing opens port 12345: refused both ways and across, whatever the state,
/// the interface and the family. A LAN is relayed to a WAN while up, so the
/// relay is tried on every other pair.
#[test]
fn a_packet_no_opening_names_is_refused_in_every_state_chain_and_family() {
    let p = gateway();
    for state in every_state() {
        let rs = render(&p, state);
        for addresses in [V4, V6] {
            for payload in [tcp(12_345), udp(12_345)] {
                for iface in EVERY_IFACE {
                    for packet in [
                        arriving(iface, addresses, payload),
                        leaving(iface, addresses, payload),
                    ] {
                        assert!(!passes(&rs, &packet), "{state:?}: {packet:?}");
                    }
                }
                for from in EVERY_IFACE {
                    for to in EVERY_IFACE {
                        let relayed_lan = from == LAN && WANS.contains(&to);
                        if relayed_lan && state == TunnelState::Up {
                            continue;
                        }
                        let packet = relayed(from, to, addresses, payload);
                        assert!(!passes(&rs, &packet), "{state:?}: {packet:?}");
                    }
                }
            }
        }
    }
}

/// Every opening that relays is on, and the tunnel is not up: nothing crosses
/// between the tunnel, the LAN and a WAN, but the captive portal's own ports.
#[test]
fn nothing_is_relayed_for_clients_outside_the_up_state() {
    let mut p = gateway();
    p.allow_client_internet = true;
    p.split_tunnel_cidrs = vec!["203.0.113.0/24".into(), "2001:db8:2::/48".into()];
    let sides = [WANS[0], WANS[1], LAN, TUNNEL];
    for state in every_state() {
        let rs = render(&p, state);
        let mut accepted = 0;
        for from in sides {
            for to in sides {
                for addresses in [V4, V6] {
                    for payload in [tcp(80), tcp(443), tcp(22), udp(443), udp(53)] {
                        let packet = relayed(from, to, addresses, payload);
                        if !passes(&rs, &packet) {
                            continue;
                        }
                        accepted += 1;
                        let portal = state == TunnelState::CaptivePortal
                            && from == LAN
                            && WANS.contains(&to)
                            && matches!(payload, Payload::Tcp { dest: 80 | 443, .. });
                        assert!(
                            state == TunnelState::Up || portal,
                            "{state:?}: {packet:?} crosses the gateway"
                        );
                    }
                }
            }
        }
        // The same sweep does see the relays where they exist.
        let expected = matches!(state, TunnelState::Up | TunnelState::CaptivePortal);
        assert_eq!(accepted > 0, expected, "{state:?}");
    }
}

/// The administration API, from the tunnel and from nowhere else — not even
/// from the interface kept for repairs, which opens SSH alone.
#[test]
fn the_administration_api_answers_the_tunnel_only() {
    let mut p = gateway();
    p.allow_ssh_from = vec!["198.51.100.0/24".into()];
    for state in every_state() {
        let rs = render(&p, state);
        for iface in EVERY_IFACE {
            for addresses in [V4, V6] {
                let packet = arriving(iface, addresses, tcp(8080));
                assert_eq!(
                    passes(&rs, &packet),
                    iface == TUNNEL,
                    "{state:?}: {packet:?}"
                );
            }
        }
    }
}

#[test]
fn out_of_band_ssh_passes_in_every_state_and_only_there() {
    let p = gateway();
    for state in every_state() {
        let rs = render(&p, state);
        for iface in EVERY_IFACE {
            for addresses in [V4, V6] {
                let packet = arriving(iface, addresses, tcp(22));
                assert_eq!(
                    passes(&rs, &packet),
                    iface == OVERLAY,
                    "{state:?}: {packet:?}"
                );
            }
        }
    }
}

/// HTTP and HTTPS over TCP, to the portal alone once its address is known.
#[test]
fn the_captive_portal_opens_http_and_https_and_nothing_else() {
    for known in [true, false] {
        let mut p = gateway();
        p.captive_portal_gateway = known.then(|| V4[1].to_string());
        let rs = render(&p, TunnelState::CaptivePortal);
        for wan in WANS {
            for payload in [
                tcp(80),
                tcp(443),
                tcp(22),
                tcp(53),
                tcp(8080),
                udp(80),
                udp(443),
                udp(53),
            ] {
                let web = matches!(payload, Payload::Tcp { dest: 80 | 443, .. });
                for (addresses, portal) in
                    [(V4, true), ([V4[0], "203.0.113.10"], false), (V6, false)]
                {
                    let expected = web && (portal || !known);
                    for packet in [
                        leaving(wan, addresses, payload),
                        relayed(LAN, wan, addresses, payload),
                    ] {
                        assert_eq!(passes(&rs, &packet), expected, "known {known}: {packet:?}");
                    }
                }
            }
        }
    }
}

/// `to` is an interface no rule names, so that only the bypass can accept.
#[test]
fn a_split_tunnel_bypass_serves_the_lan_while_up_and_nobody_else() {
    let mut p = gateway();
    p.split_tunnel_cidrs = vec!["203.0.113.0/24".into(), "2001:db8:2::/48".into()];
    for state in every_state() {
        let rs = render(&p, state);
        for from in EVERY_IFACE {
            for addresses in [V4, V6] {
                let packet = relayed(from, UNDECLARED, addresses, tcp(445));
                assert_eq!(
                    passes(&rs, &packet),
                    from == LAN && state == TunnelState::Up,
                    "{state:?}: {packet:?}"
                );
            }
        }
        let elsewhere = relayed(LAN, UNDECLARED, [V4[0], "192.0.2.1"], tcp(445));
        assert!(!passes(&rs, &elsewhere), "{state:?}: {elsewhere:?}");
    }
}

/// The WireGuard port on the uplinks; the negotiation port there and, for the
/// renewal, inside the tunnel.
#[test]
fn the_tunnel_ports_are_open_on_their_interfaces_only() {
    let p = gateway();
    for state in every_state() {
        let rs = render(&p, state);
        for iface in EVERY_IFACE {
            let uplink = WANS.contains(&iface);
            for addresses in [V4, V6] {
                for (port, open) in [(51_820, uplink), (51_821, uplink || iface == TUNNEL)] {
                    let request = arriving(iface, addresses, udp(port));
                    assert_eq!(passes(&rs, &request), open, "{state:?}: {request:?}");
                    let reply = leaving(
                        iface,
                        addresses,
                        Payload::Udp {
                            source: port,
                            dest: 40_000,
                        },
                    );
                    assert_eq!(passes(&rs, &reply), open, "{state:?}: {reply:?}");
                    let over_tcp = arriving(iface, addresses, tcp(port));
                    assert!(!passes(&rs, &over_tcp), "{state:?}: {over_tcp:?}");
                }
            }
        }
    }
}

/// Each of the three openings towards or from Astra, then the same packet with
/// one coordinate changed.
#[test]
fn a_packet_one_coordinate_away_from_an_astra_opening_is_refused() {
    let p = gateway();
    let openings = [
        arriving("astra0", ["10.88.7.2", "10.88.7.1"], tcp(8444)),
        leaving("astra0", ["10.88.7.1", "10.88.7.2"], tcp(8445)),
        leaving("astra1", ["10.88.7.9", "10.88.7.10"], tcp(8443)),
    ];
    let other: IpAddr = "10.88.7.5".parse().expect("an address");
    for state in every_state() {
        let rs = render(&p, state);
        for opening in openings {
            assert!(passes(&rs, &opening), "{state:?}: {opening:?}");
            let Payload::Tcp { source, dest } = opening.payload else {
                unreachable!("the Astra openings are TCP");
            };
            let changed = [
                Packet {
                    from: opening.from.map(|_| UNDECLARED),
                    to: opening.to.map(|_| UNDECLARED),
                    ..opening
                },
                Packet {
                    source: other,
                    ..opening
                },
                Packet {
                    dest: other,
                    ..opening
                },
                Packet {
                    payload: tcp(dest + 10),
                    ..opening
                },
                Packet {
                    payload: Payload::Udp { source, dest },
                    ..opening
                },
            ];
            for packet in changed {
                assert!(!passes(&rs, &packet), "{state:?}: {packet:?}");
            }
        }
    }
}

/// Neighbor and router discovery: 255 is the proof that the sender is on the
/// link. A router is only listened to on a WAN.
#[test]
fn discovery_is_accepted_from_the_link_and_a_router_from_a_wan_only() {
    let p = gateway();
    for state in every_state() {
        let rs = render(&p, state);
        for iface in EVERY_IFACE {
            let uplink = WANS.contains(&iface);
            for (icmp, open) in [
                (Icmpv6Type::NeighborSolicit, uplink || iface == LAN),
                (Icmpv6Type::NeighborAdvert, uplink || iface == LAN),
                (Icmpv6Type::RouterAdvert, uplink),
            ] {
                let payload = Payload::Icmpv6 {
                    kind: icmp.number(),
                };
                for hop_limit in [255, 254, 1] {
                    let packet = Packet {
                        hop_limit,
                        ..arriving(iface, V6, payload)
                    };
                    assert_eq!(
                        passes(&rs, &packet),
                        open && hop_limit == 255,
                        "{state:?}: {packet:?}"
                    );
                }
            }
        }
    }
}

/// Whatever is opened and whatever the state, a redirect is accepted nowhere,
/// and a router advertisement by a WAN alone. The tunnel and the Meshnet, which
/// answer `ping`, take the echo request and nothing else.
#[test]
fn redirects_are_refused_everywhere_and_the_overlays_only_take_an_echo_request() {
    const REDIRECT: u8 = 137;
    const ROUTER_ADVERT: u8 = 134;
    const ECHO_REQUEST: u8 = 128;
    const MESHNET: &str = "nordlynx";
    let mut p = gateway();
    p.allow_tunnel_icmp = true;
    p.allow_gateway_egress = true;
    p.allow_client_internet = true;
    p.nordvpn_meshnet = Some(NordvpnMeshnetPolicy {
        iface: MESHNET.into(),
        fwmark: 0xe1f1,
        peer_cidrs: vec![format!("{}/128", V6[0])],
        traffic_routing_peer_cidrs: Vec::new(),
        local_network_peer_cidrs: Vec::new(),
        inbound_tcp_ports: Vec::new(),
        inbound_udp_ports: Vec::new(),
        allow_icmp: true,
    });
    for state in every_state() {
        let rs = render(&p, state);
        for iface in EVERY_IFACE.into_iter().chain([MESHNET]) {
            for hop_limit in [255, 64] {
                let accepted = |kind| {
                    let packet = Packet {
                        hop_limit,
                        ..arriving(iface, V6, Payload::Icmpv6 { kind })
                    };
                    passes(&rs, &packet)
                };
                assert!(!accepted(REDIRECT), "{state:?}: {iface}");
                assert_eq!(
                    accepted(ROUTER_ADVERT),
                    WANS.contains(&iface) && hop_limit == 255,
                    "{state:?}: {iface}"
                );
                if iface == TUNNEL || iface == MESHNET {
                    let open: Vec<u8> = (0..=u8::MAX).filter(|kind| accepted(*kind)).collect();
                    assert_eq!(open, [ECHO_REQUEST], "{state:?}: {iface}");
                }
            }
        }
    }
}

/// The packets that open a connection through each kind of opening, then the
/// same ones judged invalid by conntrack.
#[test]
fn an_invalid_packet_is_refused_where_a_new_one_passes() {
    let mut p = gateway();
    p.allow_client_internet = true;
    let new = [
        arriving(TUNNEL, V4, tcp(8080)),
        arriving(OVERLAY, V6, tcp(22)),
        arriving(WANS[0], V4, udp(51_820)),
        leaving("lo", V4, tcp(8080)),
        relayed(LAN, WANS[1], V4, tcp(443)),
        relayed(TUNNEL, WANS[0], V4, tcp(443)),
    ];
    for state in every_state() {
        let rs = render(&p, state);
        for packet in new {
            if chain_of(&packet) != ChainKind::Forward || state == TunnelState::Up {
                assert!(passes(&rs, &packet), "{state:?}: {packet:?}");
            }
            for [source, dest] in [V4, V6] {
                let invalid = Packet {
                    state: ConnectionState::Invalid,
                    source: source.parse().expect("an address"),
                    dest: dest.parse().expect("an address"),
                    ..packet
                };
                assert!(!passes(&rs, &invalid), "{state:?}: {invalid:?}");
            }
        }
    }
}

/// A Meshnet peer reaches the local networks of its own family only with the
/// permission, whatever the interface that leads there.
#[test]
fn an_overlay_peer_reaches_local_networks_with_its_permission_only() {
    const ROUTED: &str = "100.113.254.10";
    const TRUSTED: &str = "100.70.36.213";
    let mut p = gateway();
    p.allow_gateway_egress = true;
    p.nordvpn_meshnet = Some(NordvpnMeshnetPolicy {
        iface: "nordlynx".into(),
        fwmark: 0xe1f1,
        peer_cidrs: vec![format!("{ROUTED}/32"), format!("{TRUSTED}/32")],
        traffic_routing_peer_cidrs: vec![format!("{ROUTED}/32"), format!("{TRUSTED}/32")],
        local_network_peer_cidrs: vec![format!("{TRUSTED}/32")],
        inbound_tcp_ports: vec![22],
        inbound_udp_ports: Vec::new(),
        allow_icmp: true,
    });
    for state in every_state() {
        let rs = render(&p, state);
        for local in ["192.168.1.20", "10.1.2.3", "172.16.4.5"] {
            for to in [LAN, WANS[0], WANS[1], TUNNEL] {
                let packet = relayed("nordlynx", to, [ROUTED, local], tcp(445));
                assert_eq!(
                    verdict(&rs, &packet),
                    Verdict::Drop,
                    "{state:?}: {packet:?}"
                );
            }
            let trusted = relayed("nordlynx", LAN, [TRUSTED, local], tcp(445));
            assert!(passes(&rs, &trusted), "{state:?}: {trusted:?}");
        }
        // What the drop leaves to the peer without the permission.
        let internet = relayed("nordlynx", WANS[0], [ROUTED, V4[1]], tcp(443));
        assert!(passes(&rs, &internet), "{state:?}: {internet:?}");
    }
}
