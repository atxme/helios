//! Keeps the key-negotiation socket off the tunnel it is about to establish.
//!
//! # The failure this exists for
//!
//! The negotiation session is opened **before** the WireGuard interface comes
//! up, and has to survive it: the confirmation is only sent once a fresh
//! handshake has been observed, and the connection then becomes the liveness
//! link held for the tunnel's whole lifetime.
//!
//! In between, the interface captures `AllowedIPs`. On Windows that means a
//! `0.0.0.0/0` route (and `::/0`, for the default full tunnel) on the tunnel
//! with interface metric 0, installed by
//! `wireguard_nt::Adapter::set_default_route` — and **no `/32` exclusion for
//! the gateway endpoint**, because `defguard_wireguard_rs::wgapi_windows`
//! implements `configure_peer_routing` as a no-op. WireGuard-NT avoids the
//! routing loop for its own socket, inside the driver; no other socket in the
//! system benefits from that.
//!
//! A socket bound to `0.0.0.0` therefore changes egress interface underneath
//! the live session: its source address flips from the physical address to the
//! tunnel VIP, and the gateway sees a QUIC **connection migration** in the
//! middle of a transaction. The confirmation is lost, the gateway holds the
//! peer until its 45 s timeout, and every retry inside that window is refused.
//!
//! # Why pinning rather than a route exclusion
//!
//! Adding a `/32` route for the gateway through the physical default gateway —
//! what `wg-quick` does — would work too, but it mutates global routing state
//! that then has to be torn down on every exit path, crash included. Pinning
//! touches nothing outside our own socket.
//!
//! It is also the architecturally correct answer: the liveness link must not
//! ride inside the tunnel it is there to watch, or it stops measuring anything
//! independent of it.
//!
//! # Limite connue
//!
//! Windows pins the socket to an interface. Linux marks it like WireGuard's own
//! packets: `defguard` routes a full tunnel through policy rules that let that
//! mark out by the main table. Elsewhere the socket is returned bound as-is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use anyhow::{Context, Result};

/// Name of the WireGuard interface Orion creates.
///
/// Lives here rather than in the backend because the pinning needs it on
/// builds that carry no WireGuard backend at all: the negotiation is not a
/// compile-time feature, so the socket it opens must be able to name the
/// interface it has to avoid.
pub const TUNNEL_IFNAME: &str = "orion0";

/// Opens the UDP socket carrying a key negotiation towards `remote`.
///
/// The returned socket is bound to the wildcard address of `remote`'s family
/// and, where the platform allows it, forced onto the interface that reaches
/// `remote` **without** crossing `tunnel_ifname`.
pub fn negotiation_socket(remote: SocketAddr, tunnel_ifname: &str) -> Result<UdpSocket> {
    let bind = match remote.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind)
        .with_context(|| format!("binding the key-negotiation socket on {bind}"))?;
    pin_to_off_tunnel_interface(&socket, remote, tunnel_ifname)?;
    Ok(socket)
}

/// Opens the UDP socket of an in-tunnel PSK renewal, bound to the client VIP.
///
/// The opposite of [`negotiation_socket`]: a renewal must ride the tunnel it
/// renews. Binding the source to the VIP selects the tunnel interface on every
/// platform, and keeps that source across the peer re-registration of the
/// renewal — the adapter and its address stay in place, so the gateway sees
/// no QUIC migration.
pub fn tunnel_socket(local_vip: IpAddr) -> Result<UdpSocket> {
    let bind = SocketAddr::new(local_vip, 0);
    UdpSocket::bind(bind).with_context(|| format!("binding the renewal socket on {bind}"))
}

/// Compares the first `prefix_len` bits of two addresses.
///
/// Lives outside the Windows module, and is the only piece of this file the
/// regression can execute: everything else is a Win32 call. A longest-prefix
/// match that quietly mishandles a partial byte would pin the socket to the
/// wrong interface, which is indistinguishable from the bug being fixed.
#[cfg(any(windows, test))]
fn matches_prefix(address: &[u8], prefix: &[u8], prefix_len: u8) -> bool {
    let full = (prefix_len / 8) as usize;
    if address.len() < full || prefix.len() < full {
        return false;
    }
    if address.get(..full) != prefix.get(..full) {
        return false;
    }
    let remainder = prefix_len % 8;
    if remainder == 0 {
        return true;
    }
    let (Some(&address_byte), Some(&prefix_byte)) = (address.get(full), prefix.get(full)) else {
        return false;
    };
    // `remainder` is below 8 here, so the subtraction never saturates.
    let mask = 0xffu8 << 8u8.saturating_sub(remainder);
    address_byte & mask == prefix_byte & mask
}

/// The mark that leaves the tunnel mounted on Linux, `0` when there is none.
#[cfg(target_os = "linux")]
static OFF_TUNNEL_MARK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Records the mark the mounted tunnel lets out, `None` once it is gone or
/// when it routes no default route.
#[cfg(all(target_os = "linux", feature = "wireguard"))]
pub(crate) fn set_off_tunnel_mark(mark: Option<u32>) {
    OFF_TUNNEL_MARK.store(
        mark.unwrap_or_default(),
        std::sync::atomic::Ordering::SeqCst,
    );
}

#[cfg(target_os = "linux")]
fn pin_to_off_tunnel_interface(
    socket: &UdpSocket,
    _remote: SocketAddr,
    _tunnel_ifname: &str,
) -> Result<()> {
    let mark = OFF_TUNNEL_MARK.load(std::sync::atomic::Ordering::SeqCst);
    if mark == 0 {
        return Ok(());
    }
    socket2::SockRef::from(socket)
        .set_mark(mark)
        .context("marking the key-negotiation socket to leave the tunnel")
}

#[cfg(not(any(windows, target_os = "linux")))]
fn pin_to_off_tunnel_interface(
    _socket: &UdpSocket,
    _remote: SocketAddr,
    _tunnel_ifname: &str,
) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn pin_to_off_tunnel_interface(
    socket: &UdpSocket,
    remote: SocketAddr,
    tunnel_ifname: &str,
) -> Result<()> {
    use std::os::windows::io::AsRawSocket as _;

    let tunnel = windows_impl::interface_index(tunnel_ifname);
    let Some(chosen) = windows_impl::best_interface_avoiding(remote.ip(), tunnel)? else {
        // No route to the gateway that avoids the tunnel. Refusing here would
        // turn a reconnection into a hard failure on a machine whose only
        // route genuinely is the tunnel; the negotiation is left to try, and
        // the transport error that follows names the endpoint.
        tracing::warn!(
            %remote,
            tunnel = %tunnel_ifname,
            "key negotiation: no off-tunnel route to the gateway — the socket stays unpinned"
        );
        return Ok(());
    };
    windows_impl::set_unicast_interface(socket.as_raw_socket(), remote.ip(), chosen)
        .with_context(|| format!("pinning the key-negotiation socket to interface {chosen}"))?;
    tracing::info!(
        %remote,
        interface_index = chosen,
        tunnel = %tunnel_ifname,
        tunnel_interface_index = ?tunnel,
        "key negotiation: socket pinned off-tunnel"
    );
    Ok(())
}

/// Other routes that cover a prefix: its two halves, or for a single address the
/// smallest prefix around it.
#[cfg(any(all(windows, feature = "wireguard"), test))]
fn covering((network, length): (IpAddr, u8)) -> Vec<(IpAddr, u8)> {
    let (bits, value) = match network {
        IpAddr::V4(v4) => (32, u128::from(u32::from(v4))),
        IpAddr::V6(v6) => (128, u128::from(v6)),
    };
    let address = |value: u128| match network {
        IpAddr::V4(_) => u32::try_from(value).ok().map(|v| Ipv4Addr::from(v).into()),
        IpAddr::V6(_) => Some(Ipv6Addr::from(value).into()),
    };
    let covers = if length == bits {
        vec![(value & !1, bits.saturating_sub(1))]
    } else {
        let longer = length.saturating_add(1);
        let bit = bits
            .checked_sub(longer)
            .and_then(|shift: u8| 1u128.checked_shl(shift.into()));
        bit.map_or_else(Vec::new, |bit| vec![(value, longer), (value | bit, longer)])
    };
    covers
        .into_iter()
        .filter_map(|(value, length)| Some((address(value)?, length)))
        .collect()
}

/// Windows routing-table access.
///
/// Crate-visible because the WireGuard backend reads back the routes its
/// adapter carries (`backend::wireguard`), through the same alias lookup and
/// the same table walk as the pinning.
#[cfg(windows)]
pub(crate) mod windows_impl {
    use std::net::IpAddr;

    use anyhow::{anyhow, Result};
    #[cfg(feature = "wireguard")]
    use windows_sys::Win32::{
        Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS},
        NetworkManagement::IpHelper::{
            CreateIpForwardEntry2, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry,
            GetUnicastIpAddressTable, InitializeIpForwardEntry, SetUnicastIpAddressEntry,
            MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
        },
        Networking::WinSock::{AF_UNSPEC, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6},
    };
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, FreeMibTable,
            GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
        },
        Networking::WinSock::{setsockopt, AF_INET, AF_INET6, IPPROTO_IP, IPPROTO_IPV6},
    };

    /// The rows of the routing table that name interface `index`, both address
    /// families.
    #[cfg(feature = "wireguard")]
    fn routes_on(index: u32) -> Result<Vec<MIB_IPFORWARD_ROW2>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: `table` is a valid out-pointer; on success the OS allocates
        // the table and the caller frees it with FreeMibTable.
        let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
        if status != 0 || table.is_null() {
            return Err(anyhow!("GetIpForwardTable2 failed with status {status}"));
        }
        // SAFETY: the call succeeded and `table` is non-null, so it points at
        // a table the OS allocated, valid until FreeMibTable below.
        let count = unsafe { (*table).NumEntries } as usize;
        // SAFETY: as above; `Table` is the header's trailing array, so the rows
        // follow it, `NumEntries` of them; the pointer keeps the table's provenance.
        let first = unsafe { std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>() };
        // SAFETY: the table holds `count` initialised rows from `first`, and is
        // not freed or modified while `rows` is used.
        let rows = unsafe { std::slice::from_raw_parts(first, count) };
        // The table is owned by the OS: the rows are copied out, then freed.
        let rows = rows
            .iter()
            .filter(|row| row.InterfaceIndex == index)
            .copied()
            .collect();
        // SAFETY: `table` came from GetIpForwardTable2 and is freed once; what
        // was borrowed from it is not used after this call.
        unsafe { FreeMibTable(table.cast()) };
        Ok(rows)
    }

    /// The same for the unicast addresses interface `index` carries.
    #[cfg(feature = "wireguard")]
    fn addresses_on(index: u32) -> Result<Vec<MIB_UNICASTIPADDRESS_ROW>> {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        // SAFETY: `table` is a valid out-pointer; on success the OS allocates
        // the table and the caller frees it with FreeMibTable.
        let status = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) };
        if status != 0 || table.is_null() {
            return Err(anyhow!(
                "GetUnicastIpAddressTable failed with status {status}"
            ));
        }
        // SAFETY: the call succeeded and `table` is non-null, so it points at
        // a table the OS allocated, valid until FreeMibTable below.
        let count = unsafe { (*table).NumEntries } as usize;
        // SAFETY: as above; `Table` is the header's trailing array, so the rows
        // follow it, `NumEntries` of them; the pointer keeps the table's provenance.
        let first =
            unsafe { std::ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>() };
        // SAFETY: the table holds `count` initialised rows from `first`, and is
        // not freed or modified while `rows` is used.
        let rows = unsafe { std::slice::from_raw_parts(first, count) };
        let rows = rows
            .iter()
            .filter(|row| row.InterfaceIndex == index)
            .copied()
            .collect();
        // SAFETY: `table` came from GetUnicastIpAddressTable and is freed once;
        // what was borrowed from it is not used after this call.
        unsafe { FreeMibTable(table.cast()) };
        Ok(rows)
    }

    /// The prefix a route covers, `None` for another family.
    #[cfg(feature = "wireguard")]
    fn prefix_of(row: &MIB_IPFORWARD_ROW2) -> Option<(IpAddr, u8)> {
        // SAFETY: a socket address the OS filled in.
        let address = unsafe { address_of(&row.DestinationPrefix.Prefix) }?;
        Some((address, row.DestinationPrefix.PrefixLength))
    }

    /// Destination prefixes of every route carried by interface `index`,
    /// both address families, as the routing table holds them.
    ///
    /// This is what decides where a packet leaves, and it can differ from the
    /// `AllowedIPs` the driver holds: `defguard_wireguard_rs` hands the driver
    /// the full list, then creates routes only for the families the adapter
    /// carries. A prefix present in the driver but absent from this list is
    /// not routed to the tunnel at all.
    #[cfg(feature = "wireguard")]
    pub fn prefixes_routed_through(index: u32) -> Result<Vec<(IpAddr, u8)>> {
        Ok(routes_on(index)?.iter().filter_map(prefix_of).collect())
    }

    /// Unicast addresses carried by interface `index`, both address families,
    /// with the on-link prefix length Windows recorded for each.
    ///
    /// `defguard_wireguard_rs` skips, without an error, the addresses of a
    /// family the adapter does not carry; this is where an address the
    /// profile asked for and the adapter does not have becomes visible.
    #[cfg(feature = "wireguard")]
    pub fn unicast_addresses_on(index: u32) -> Result<Vec<(IpAddr, u8)>> {
        Ok(addresses_on(index)?
            .iter()
            .filter_map(|row| {
                // SAFETY: a socket address the OS filled in.
                let address = unsafe { address_of(&row.Address) }?;
                Some((address, row.OnLinkPrefixLength))
            })
            .collect())
    }

    /// Adds a route through interface `index`. One already there stays.
    #[cfg(feature = "wireguard")]
    fn add_route(index: u32, (network, length): (IpAddr, u8)) -> Result<()> {
        /// The metric `wireguard-nt` gives the routes of the tunnel.
        const METRIC: u32 = 5;

        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: `row` is a valid, exclusively borrowed out-parameter.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceIndex = index;
        row.Metric = METRIC;
        row.DestinationPrefix.PrefixLength = length;
        match network {
            IpAddr::V4(v4) => {
                let mut address = SOCKADDR_IN {
                    sin_family: AF_INET,
                    ..Default::default()
                };
                address.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
                row.DestinationPrefix.Prefix.Ipv4 = address;
                row.NextHop.si_family = AF_INET;
            }
            IpAddr::V6(v6) => {
                let mut address = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    ..Default::default()
                };
                address.sin6_addr.u.Byte = v6.octets();
                row.DestinationPrefix.Prefix.Ipv6 = address;
                row.NextHop.si_family = AF_INET6;
            }
        }
        // SAFETY: `row` is initialised, and borrowed for the call.
        match unsafe { CreateIpForwardEntry2(&row) } {
            0 | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
            status => Err(anyhow!("CreateIpForwardEntry2 failed with status {status}")),
        }
    }

    /// Leaves on interface `index` only these addresses, with their lengths, and
    /// takes off the routes `former` names among those a program added.
    /// `defguard_wireguard_rs` only ever adds (ECA-65). What Windows added on its
    /// own stays: it follows the addresses.
    #[cfg(feature = "wireguard")]
    pub fn keep_only(
        index: u32,
        addresses: &[(IpAddr, u8)],
        keeps: impl Fn(IpAddr, u8) -> bool,
        former: impl Fn(&[(IpAddr, u8)]) -> Vec<(IpAddr, u8)>,
    ) -> Result<()> {
        // Every row is tried: one that stays is no reason to keep the others.
        let mut first_failure = None;
        let mut checked = |call: &str, status: u32| {
            if !matches!(status, 0 | ERROR_NOT_FOUND) {
                first_failure.get_or_insert_with(|| anyhow!("{call} failed with status {status}"));
            }
        };

        let mut going = Vec::new();
        for row in addresses_on(index)? {
            // SAFETY: a socket address the OS filled in.
            let Some(address) = (unsafe { address_of(&row.Address) }) else {
                continue;
            };
            if matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
                continue;
            }
            let length = addresses
                .iter()
                .find_map(|(wanted, length)| (*wanted == address).then_some(*length));
            if length != Some(row.OnLinkPrefixLength) {
                going.push((row, length));
            }
        }
        if !going.is_empty() {
            // Windows routes the network of an address itself, and drops that
            // route with it. It may be the one a wanted prefix goes through: the
            // profile's own is refused as a duplicate. Other routes hold every
            // wanted prefix until its own is there again.
            let wanted: Vec<_> = routes_on(index)?
                .iter()
                .filter_map(prefix_of)
                .filter(|(network, length)| keeps(*network, *length))
                .collect();
            for route in wanted.iter().flat_map(|prefix| super::covering(*prefix)) {
                add_route(index, route)?;
            }
            for (mut row, length) in going {
                if let Some(length) = length {
                    row.OnLinkPrefixLength = length;
                    // SAFETY: `row` is a whole row the OS filled in, borrowed for the call.
                    let status = unsafe { SetUnicastIpAddressEntry(&row) };
                    checked("SetUnicastIpAddressEntry", status);
                } else {
                    // SAFETY: as above.
                    let status = unsafe { DeleteUnicastIpAddressEntry(&row) };
                    checked("DeleteUnicastIpAddressEntry", status);
                }
            }
            for route in wanted {
                add_route(index, route)?;
            }
        }

        let routes = routes_on(index)?;
        let former = former(&routes.iter().filter_map(prefix_of).collect::<Vec<_>>());
        for row in routes {
            if row.Protocol == MIB_IPPROTO_NETMGMT
                && prefix_of(&row).is_some_and(|prefix| former.contains(&prefix))
            {
                // SAFETY: `row` is a whole row the OS filled in, borrowed for the call.
                let status = unsafe { DeleteIpForwardEntry2(&row) };
                checked("DeleteIpForwardEntry2", status);
            }
        }
        first_failure.map_or(Ok(()), Err)
    }

    /// The IP address a socket address carries, or `None` for another family.
    ///
    /// # Safety
    ///
    /// `raw` must be a socket address the OS filled in: its family field is
    /// initialised, and so is the variant that family names.
    #[cfg(feature = "wireguard")]
    unsafe fn address_of(
        raw: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
    ) -> Option<IpAddr> {
        // SAFETY: the family field is initialised, by the caller's contract.
        let family = unsafe { raw.si_family };
        if family == AF_INET {
            // SAFETY: the family names the IPv4 variant as the one filled in.
            let octets = unsafe { raw.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
            Some(IpAddr::from(octets))
        } else if family == AF_INET6 {
            // SAFETY: the family names the IPv6 variant as the one filled in.
            let octets = unsafe { raw.Ipv6.sin6_addr.u.Byte };
            Some(IpAddr::from(octets))
        } else {
            None
        }
    }

    /// `IP_UNICAST_IF` / `IPV6_UNICAST_IF`, absent from `windows-sys`.
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    /// Interface index of an adapter designated by its alias, if it exists.
    ///
    /// Absent is a normal answer, not a failure: on the very first connection
    /// the tunnel adapter has never been created, and there is then nothing to
    /// avoid.
    pub fn interface_index(alias: &str) -> Option<u32> {
        let wide: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: NET_LUID_LH is a union of plain integers, for which the
        // all-zero bit pattern is valid.
        let mut luid = unsafe { std::mem::zeroed() };
        // SAFETY: `wide` is NUL-terminated and alive for the call; `luid` is a
        // valid out-parameter.
        if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } != 0 {
            return None;
        }
        let mut index = 0u32;
        // SAFETY: `luid` was filled by the call above; `index` is a valid
        // out-parameter.
        if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != 0 {
            return None;
        }
        Some(index)
    }

    /// Best route to `destination` among those not carried by `avoided`.
    ///
    /// Longest prefix first, then lowest metric — the kernel's own order, minus
    /// the interface we refuse to use. A longest-prefix match rather than
    /// "pick the default route": a gateway reached over the LAN, which is the
    /// ordinary home setup behind a port forward, is on-link and has no
    /// default route to be found under.
    pub fn best_interface_avoiding(
        destination: IpAddr,
        avoided: Option<u32>,
    ) -> Result<Option<u32>> {
        let family = match destination {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: `table` is a valid out-parameter; on success the OS allocates
        // the table and the caller frees it with FreeMibTable.
        let status = unsafe { GetIpForwardTable2(family, &mut table) };
        if status != 0 || table.is_null() {
            return Err(anyhow!("GetIpForwardTable2 failed with status {status}"));
        }
        // The table is owned by the OS from here on: every exit path below has
        // to reach the `FreeMibTable` at the end, so the loop only computes.
        let mut best: Option<(u8, u32, u32)> = None;
        // SAFETY: the call succeeded and `table` is non-null, so it points at
        // a table the OS allocated, valid until FreeMibTable below.
        let count = unsafe { (*table).NumEntries } as usize;
        // SAFETY: as above; `Table` is the header's trailing array, so the rows
        // follow it, `NumEntries` of them; the pointer keeps the table's provenance.
        let first = unsafe {
            std::ptr::addr_of!((*table).Table)
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2>()
        };
        // SAFETY: the table holds `count` initialised rows from `first`, and is
        // not freed or modified while `rows` is used.
        let rows = unsafe { std::slice::from_raw_parts(first, count) };
        for row in rows {
            if Some(row.InterfaceIndex) == avoided {
                continue;
            }
            let prefix_len = row.DestinationPrefix.PrefixLength;
            // SAFETY: the prefix is a socket address the OS filled in.
            let covered = unsafe { covers(destination, &row.DestinationPrefix.Prefix, prefix_len) };
            if !covered {
                continue;
            }
            let candidate = (prefix_len, row.Metric, row.InterfaceIndex);
            let better = match best {
                None => true,
                // Longer prefix wins; at equal length, lower metric wins.
                Some((length, metric, _)) => {
                    prefix_len > length || (prefix_len == length && row.Metric < metric)
                }
            };
            if better {
                best = Some(candidate);
            }
        }
        // SAFETY: `table` came from GetIpForwardTable2 and is freed once;
        // `rows` is not used after this call.
        unsafe { FreeMibTable(table.cast()) };
        Ok(best.map(|(_, _, index)| index))
    }

    /// `true` if `destination` falls inside the prefix carried by `raw`.
    ///
    /// # Safety
    ///
    /// `raw` must be a socket address the OS filled in: its family field is
    /// initialised, and so is the variant that family names.
    unsafe fn covers(
        destination: IpAddr,
        raw: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
        prefix_len: u8,
    ) -> bool {
        match destination {
            IpAddr::V4(address) => {
                // SAFETY: the family field is initialised, by the caller's
                // contract.
                if unsafe { raw.si_family } != AF_INET {
                    return false;
                }
                // SAFETY: the family names the IPv4 variant as the one filled in.
                let prefix = unsafe { raw.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
                super::matches_prefix(&address.octets(), &prefix, prefix_len)
            }
            IpAddr::V6(address) => {
                // SAFETY: the family field is initialised, by the caller's
                // contract.
                if unsafe { raw.si_family } != AF_INET6 {
                    return false;
                }
                // SAFETY: the family names the IPv6 variant as the one filled in.
                let prefix = unsafe { raw.Ipv6.sin6_addr.u.Byte };
                super::matches_prefix(&address.octets(), &prefix, prefix_len)
            }
        }
    }

    /// Forces every packet of this socket out of `index`, routing table aside.
    pub fn set_unicast_interface(socket: u64, destination: IpAddr, index: u32) -> Result<()> {
        let (level, option, value) = match destination {
            // Documented Windows quirk: the IPv4 option takes the index in
            // **network** byte order, the IPv6 one in host order. Getting this
            // wrong silently pins to an interface that does not exist, and the
            // socket then sends nowhere at all.
            IpAddr::V4(_) => (IPPROTO_IP, IP_UNICAST_IF, index.to_be()),
            IpAddr::V6(_) => (IPPROTO_IPV6, IPV6_UNICAST_IF, index),
        };
        let raw = value.to_ne_bytes();
        let socket =
            usize::try_from(socket).map_err(|_| anyhow!("socket handle does not fit a SOCKET"))?;
        let length = i32::try_from(raw.len())
            .map_err(|_| anyhow!("socket option length does not fit an i32"))?;
        // SAFETY: `socket` is the caller's open socket; `raw` is `length`
        // readable bytes alive for the call.
        let status = unsafe { setsockopt(socket, level, option, raw.as_ptr(), length) };
        if status != 0 {
            return Err(anyhow!(
                "setsockopt(UNICAST_IF) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{covering, matches_prefix};

    #[test]
    fn other_routes_cover_a_prefix() {
        let cover = |network: &str, length| {
            covering((network.parse().unwrap(), length))
                .into_iter()
                .map(|(network, length)| format!("{network}/{length}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(cover("0.0.0.0", 0), ["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(cover("10.0.0.0", 24), ["10.0.0.0/25", "10.0.0.128/25"]);
        assert_eq!(cover("10.0.0.2", 31), ["10.0.0.2/32", "10.0.0.3/32"]);
        assert_eq!(cover("10.0.0.3", 32), ["10.0.0.2/31"]);
        assert_eq!(cover("::", 0), ["::/1", "8000::/1"]);
        assert_eq!(cover("fd64::", 64), ["fd64::/65", "fd64::8000:0:0:0/65"]);
        assert_eq!(cover("fd64::3", 128), ["fd64::2/127"]);
        assert!(cover("10.0.0.0", 255).is_empty());
    }
    #[cfg(windows)]
    use super::negotiation_socket;
    #[cfg(windows)]
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn prefix_comparison_accepts_the_default_route() {
        // A `/0` matches everything. It has to stay a candidate: on a gateway
        // reached over the internet, the default route is the only route that
        // covers it, and skipping it would leave the socket unpinned.
        assert!(matches_prefix(&[192, 168, 1, 44], &[0, 0, 0, 0], 0));
        assert!(matches_prefix(&[86, 229, 12, 86], &[0, 0, 0, 0], 0));
    }

    #[test]
    fn prefix_comparison_handles_whole_bytes() {
        // The on-link case: a gateway on the LAN behind a port forward, which
        // has no default route above it to be found under.
        assert!(matches_prefix(&[192, 168, 1, 44], &[192, 168, 1, 0], 24));
        assert!(!matches_prefix(&[192, 168, 2, 44], &[192, 168, 1, 0], 24));
        assert!(matches_prefix(&[10, 4, 0, 1], &[10, 0, 0, 0], 8));
    }

    #[test]
    fn prefix_comparison_handles_partial_bytes() {
        // `/28` keeps the four high bits of the last byte. Comparing whole
        // bytes only would accept the whole `/24` and pin to a route that
        // does not actually cover the gateway.
        assert!(matches_prefix(&[10, 0, 0, 20], &[10, 0, 0, 16], 28));
        assert!(!matches_prefix(&[10, 0, 0, 40], &[10, 0, 0, 16], 28));
        // A host route is the longest possible match and must stay exact.
        assert!(matches_prefix(&[86, 229, 12, 86], &[86, 229, 12, 86], 32));
        assert!(!matches_prefix(&[86, 229, 12, 87], &[86, 229, 12, 86], 32));
    }

    #[test]
    fn prefix_comparison_refuses_a_prefix_longer_than_the_address() {
        // A malformed table row must not index out of bounds: this runs on
        // whatever the OS hands back, and a panic here would take the
        // negotiation down with it.
        assert!(!matches_prefix(&[10, 0, 0, 1], &[10, 0, 0, 1], 64));
        assert!(!matches_prefix(&[10, 0, 0, 1], &[10, 0], 24));
        assert!(!matches_prefix(&[10], &[10], 9));
        assert!(!matches_prefix(&[10, 1], &[11, 1], 9));
    }

    #[cfg(windows)]
    #[test]
    fn negotiation_socket_uses_the_remote_address_family() {
        let socket = negotiation_socket(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
            "orion-adapter-that-does-not-exist",
        )
        .unwrap();

        assert!(socket.local_addr().unwrap().is_ipv4());
    }

    #[cfg(windows)]
    #[test]
    fn windows_route_lookup_handles_absent_and_avoided_interfaces() {
        assert_eq!(
            super::windows_impl::interface_index("orion-adapter-that-does-not-exist"),
            None
        );
        let route =
            super::windows_impl::best_interface_avoiding(IpAddr::V4(Ipv4Addr::LOCALHOST), None)
                .unwrap();
        let avoided = route.expect("Windows must have a route to its loopback");
        let alternative = super::windows_impl::best_interface_avoiding(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(avoided),
        )
        .unwrap();
        assert_ne!(alternative, Some(avoided));
    }
}
