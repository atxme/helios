//! What a pose on a mounted adapter reads of the kernel, and the routes that
//! keep the tunnel's prefixes off the physical interface while `defguard`
//! flushes the addresses (the kernel then drops the IPv4 routes through the
//! interface).
//!
//! A guard is an `unreachable` route in the table of the route it stands for,
//! at the lowest priority there is: the tunnel's own route wins as soon as it
//! is back. It names no device, so it outlives the process: it is marked with
//! [`GUARD_PROTOCOL`] and swept by the next backend, pose or removal.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{
    NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST,
};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::{LinkAttribute, LinkMessage};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{constants::NETLINK_ROUTE, Socket, SocketAddr};

/// The `rtm_protocol` of a guard route: none of those `iproute2` names.
const GUARD_PROTOCOL: u8 = 171;

/// The `local` table: the interface's own addresses, never guarded.
const LOCAL_TABLE: u32 = 255;

const ESRCH: i32 = 3;
const EEXIST: i32 = 17;

/// What a pose asks of the kernel's routing: the seam its sequence is tested
/// through.
pub(super) trait Routing: Send + Sync {
    fn link(&self, ifname: &str) -> std::io::Result<Link>;
    fn addresses(&self, index: u32) -> std::io::Result<Vec<(IpAddr, u8)>>;
    fn through(&self, index: u32) -> std::io::Result<Vec<Route>>;
    fn guards(&self) -> std::io::Result<Vec<Route>>;
    fn block(&self, routes: &[Route]) -> std::io::Result<()>;
    fn unblock(&self, routes: &[Route]) -> std::io::Result<()>;
    fn unroute(&self, index: u32, routes: &[Route]) -> std::io::Result<()>;
    fn exit_towards(&self, destination: IpAddr) -> std::io::Result<Option<u32>>;
}

/// The running kernel, over netlink.
pub(super) struct Kernel;

impl Routing for Kernel {
    fn link(&self, ifname: &str) -> std::io::Result<Link> {
        link(ifname)
    }
    fn addresses(&self, index: u32) -> std::io::Result<Vec<(IpAddr, u8)>> {
        addresses(index)
    }
    fn through(&self, index: u32) -> std::io::Result<Vec<Route>> {
        through(index)
    }
    fn guards(&self) -> std::io::Result<Vec<Route>> {
        guards()
    }
    fn block(&self, routes: &[Route]) -> std::io::Result<()> {
        block(routes)
    }
    fn unblock(&self, routes: &[Route]) -> std::io::Result<()> {
        unblock(routes)
    }
    fn unroute(&self, index: u32, routes: &[Route]) -> std::io::Result<()> {
        unroute(index, routes)
    }
    fn exit_towards(&self, destination: IpAddr) -> std::io::Result<Option<u32>> {
        exit_towards(destination)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Route {
    pub(super) destination: IpAddr,
    pub(super) prefix: u8,
    pub(super) table: u32,
}

/// The index and MTU of a link.
#[derive(Clone, Copy)]
pub(super) struct Link {
    pub(super) index: u32,
    pub(super) mtu: Option<u32>,
}

/// Sends one request and returns every message the kernel answers with.
fn request(message: RouteNetlinkMessage, flags: u16) -> std::io::Result<Vec<RouteNetlinkMessage>> {
    let unreadable = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what);
    let mut request = NetlinkMessage::from(message);
    request.header.flags = NLM_F_REQUEST | flags;
    request.finalize();
    let mut buffer = vec![0u8; request.buffer_len()];
    request.serialize(&mut buffer);

    let socket = Socket::new(NETLINK_ROUTE)?;
    socket.connect(&SocketAddr::new(0, 0))?;
    if socket.send(&buffer, 0)? != buffer.len() {
        return Err(unreadable("netlink request sent in part"));
    }
    let mut answers = Vec::new();
    loop {
        let (datagram, _) = socket.recv_from_full()?;
        let mut rest = datagram.as_slice();
        while !rest.is_empty() {
            let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(rest)
                .map_err(|e| unreadable(&format!("netlink answer: {e}")))?;
            let length = usize::try_from(message.header.length)
                .ok()
                .and_then(|length| length.checked_next_multiple_of(4))
                .filter(|length| *length > 0)
                .ok_or_else(|| unreadable("netlink answer of no length"))?;
            match message.payload {
                NetlinkPayload::Done(_) => return Ok(answers),
                NetlinkPayload::Error(error) if error.code.is_none() => return Ok(answers),
                NetlinkPayload::Error(error) => return Err(error.to_io()),
                NetlinkPayload::InnerMessage(inner) => answers.push(inner),
                _ => {}
            }
            rest = rest.get(length..).unwrap_or_default();
        }
    }
}

fn link(ifname: &str) -> std::io::Result<Link> {
    let mut wanted = LinkMessage::default();
    wanted.attributes.push(LinkAttribute::IfName(ifname.into()));
    let answers = request(RouteNetlinkMessage::GetLink(wanted), NLM_F_ACK)?;
    answers
        .into_iter()
        .find_map(|answer| match answer {
            RouteNetlinkMessage::NewLink(link) => Some(Link {
                index: link.header.index,
                mtu: link
                    .attributes
                    .iter()
                    .find_map(|attribute| match attribute {
                        LinkAttribute::Mtu(mtu) => Some(*mtu),
                        _ => None,
                    }),
            }),
            _ => None,
        })
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
}

/// The addresses the link carries, link-local IPv6 ones aside: the kernel
/// adds those on its own.
fn addresses(index: u32) -> std::io::Result<Vec<(IpAddr, u8)>> {
    let answers = request(
        RouteNetlinkMessage::GetAddress(AddressMessage::default()),
        NLM_F_DUMP,
    )?;
    Ok(answers
        .into_iter()
        .filter_map(|answer| match answer {
            RouteNetlinkMessage::NewAddress(address) if address.header.index == index => {
                // `Local` is the interface's own IPv4 address; IPv6 has
                // `Address` alone.
                let local = address.attributes.iter().find_map(|a| match a {
                    AddressAttribute::Local(ip) => Some(*ip),
                    _ => None,
                });
                let plain = address.attributes.iter().find_map(|a| match a {
                    AddressAttribute::Address(ip) => Some(*ip),
                    _ => None,
                });
                let ip = local.or(plain)?;
                let link_local = matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
                (!link_local).then_some((ip, address.header.prefix_len))
            }
            _ => None,
        })
        .collect())
}

/// Every route of every table, with the message it came in.
fn all_routes() -> std::io::Result<Vec<(Route, RouteMessage)>> {
    let answers = request(
        RouteNetlinkMessage::GetRoute(RouteMessage::default()),
        NLM_F_DUMP,
    )?;
    Ok(answers
        .into_iter()
        .filter_map(|answer| match answer {
            RouteNetlinkMessage::NewRoute(message) => {
                let unspecified = match message.header.address_family {
                    AddressFamily::Inet => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    AddressFamily::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    _ => return None,
                };
                let mut route = Route {
                    destination: unspecified,
                    prefix: message.header.destination_prefix_length,
                    table: u32::from(message.header.table),
                };
                for attribute in &message.attributes {
                    match attribute {
                        RouteAttribute::Destination(RouteAddress::Inet(ip)) => {
                            route.destination = IpAddr::V4(*ip);
                        }
                        RouteAttribute::Destination(RouteAddress::Inet6(ip)) => {
                            route.destination = IpAddr::V6(*ip);
                        }
                        RouteAttribute::Table(table) => route.table = *table,
                        _ => {}
                    }
                }
                Some((route, message))
            }
            _ => None,
        })
        .collect())
}

/// The unicast routes through the link, in any table but `local`.
fn through(index: u32) -> std::io::Result<Vec<Route>> {
    Ok(all_routes()?
        .into_iter()
        .filter(|(route, message)| {
            route.table != LOCAL_TABLE
                && message.header.kind == RouteType::Unicast
                && message.attributes.contains(&RouteAttribute::Oif(index))
        })
        .map(|(route, _)| route)
        .collect())
}

/// The link an unmarked packet to `destination` leaves by, as the kernel
/// resolves it now: every table, rule and metric included.
fn exit_towards(destination: IpAddr) -> std::io::Result<Option<u32>> {
    let mut wanted = RouteMessage::default();
    let (family, length, address) = match destination {
        IpAddr::V4(ip) => (AddressFamily::Inet, 32, RouteAddress::Inet(ip)),
        IpAddr::V6(ip) => (AddressFamily::Inet6, 128, RouteAddress::Inet6(ip)),
    };
    wanted.header.address_family = family;
    wanted.header.destination_prefix_length = length;
    wanted.attributes.push(RouteAttribute::Destination(address));
    let answers = request(RouteNetlinkMessage::GetRoute(wanted), NLM_F_ACK)?;
    Ok(answers.into_iter().find_map(|answer| match answer {
        RouteNetlinkMessage::NewRoute(route) => {
            route
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RouteAttribute::Oif(index) => Some(*index),
                    _ => None,
                })
        }
        _ => None,
    }))
}

/// Takes `routes` off the link. The ones the kernel added on its own stay: they
/// follow the addresses. One already gone is not an error.
fn unroute(index: u32, routes: &[Route]) -> std::io::Result<()> {
    for (route, message) in all_routes()? {
        if !routes.contains(&route)
            || message.header.protocol == RouteProtocol::Kernel
            || !message.attributes.contains(&RouteAttribute::Oif(index))
        {
            continue;
        }
        match request(RouteNetlinkMessage::DelRoute(message), NLM_F_ACK) {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(ESRCH) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// The guard routes on the machine, whoever posed them.
fn guards() -> std::io::Result<Vec<Route>> {
    Ok(all_routes()?
        .into_iter()
        .filter(|(_, message)| {
            message.header.kind == RouteType::Unreachable
                && message.header.protocol == RouteProtocol::Other(GUARD_PROTOCOL)
        })
        .map(|(route, _)| route)
        .collect())
}

fn guard_message(route: &Route) -> RouteMessage {
    let mut message = RouteMessage::default();
    let (family, destination) = match route.destination {
        IpAddr::V4(ip) => (AddressFamily::Inet, RouteAddress::Inet(ip)),
        IpAddr::V6(ip) => (AddressFamily::Inet6, RouteAddress::Inet6(ip)),
    };
    message.header.address_family = family;
    message.header.destination_prefix_length = route.prefix;
    message.header.protocol = RouteProtocol::Other(GUARD_PROTOCOL);
    message.header.kind = RouteType::Unreachable;
    if route.prefix > 0 {
        message
            .attributes
            .push(RouteAttribute::Destination(destination));
    }
    message.attributes.push(RouteAttribute::Table(route.table));
    message.attributes.push(RouteAttribute::Priority(u32::MAX));
    message
}

/// Poses a guard beside each of `routes`. One already there stays.
fn block(routes: &[Route]) -> std::io::Result<()> {
    for route in routes {
        let posed = request(
            RouteNetlinkMessage::NewRoute(guard_message(route)),
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        );
        match posed {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(EEXIST) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Takes the guards of `routes` off. One already gone is not an error.
fn unblock(routes: &[Route]) -> std::io::Result<()> {
    for route in routes {
        let removed = request(
            RouteNetlinkMessage::DelRoute(guard_message(route)),
            NLM_F_ACK,
        );
        match removed {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(ESRCH) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
