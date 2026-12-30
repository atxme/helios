use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

use crate::error::{entry_label, quotable_name, shown_cidr, shown_iface, value_length};
use crate::secret::SecretString;

use crate::error::{HeliosError, Result};
use crate::file_lock::FileLock;
use crate::key_negotiation::DEFAULT_ENROLMENT_PORT;
use crate::net::{
    format_vip_v6, parse_vip_v4, parse_vip_v6, AddressError, PeerVips, TunnelPrefixV6,
};
use crate::policy::{FirewallPolicy, LocalService, NordvpnMeshnetPolicy, PolicyMode};
use crate::speedtest::SPEEDTEST_PORT;

mod local_services;

const NETWORK_CONFIG_PATH: &str = "/var/lib/helios/network.toml";

/// TCP port of the REST/WS API (hardcoded, architectural invariant).
pub const API_PORT: u16 = 8080;
/// Default address of the gateway inside the WireGuard network.
pub const DEFAULT_WG_ADDRESS: &str = "100.64.0.1/10";
/// Default in-tunnel URL of the gateway API.
pub const DEFAULT_WG_API_URL: &str = "http://100.64.0.1:8080";
/// Local administration socket of the gateway API (ADR-003, amendment of
/// 3 October 2026), inside heliosd's root-owned `RuntimeDirectory`.
pub const LOCAL_ADMIN_SOCKET: &str = "/run/helios/admin.sock";
/// Key heliosd hands to Astra at each start, in memory-backed storage, to
/// encrypt its delegated issuer (ADR-008 §3). Same path in Astra's container.
pub const ASTRA_ISSUER_SEAL_KEY: &str = "/run/helios/astra/issuer-seal.key";
/// Listen address of the HTTP server in degraded mode (no tunnel interface).
///
/// Loopback only: without a tunnel, the API has no reason to be reachable
/// from the outside.
pub const API_BIND_LOOPBACK: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, API_PORT));
/// Listen address of the raw speedtest in degraded mode, on loopback for the
/// same reason as [`API_BIND_LOOPBACK`].
pub const SPEEDTEST_BIND_LOOPBACK: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, SPEEDTEST_PORT));

/// Reads `wan_iface` as a single name or as a list.
///
/// Both spellings, because every `network.toml` in the field holds the
/// singular one and a gateway with two uplinks needs the plural. Writing back
/// always normalises to a list — one shape on disk after the first save, and
/// the reader still accepts both forever.
fn de_wan_ifaces<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        // An absent value and `wan_iface = ""` are the same thing: no uplink
        // declared. Keeping the empty string would put a rule on an interface
        // named nothing.
        OneOrMany::One(name) if name.trim().is_empty() => Vec::new(),
        OneOrMany::One(name) => vec![name],
        OneOrMany::Many(names) => names,
    })
}

/// Reads the optional `wg_address_v6` through [`TunnelPrefixV6`].
///
/// A refused prefix fails the whole read, like any malformed key, and the
/// message names the key: TOML shows the offending line, but a JSON body
/// (`POST /api/network`) reports only a position.
fn de_wg_address_v6<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<TunnelPrefixV6>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(text) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    text.parse().map(Some).map_err(|error: AddressError| {
        serde::de::Error::custom(refused_address("wg_address_v6", &text, &error))
    })
}

/// What a refused IPv6 key says: the reason, and the length of the text when
/// the reason does not print it parsed.
fn refused_address(key: &str, text: &str, error: &AddressError) -> String {
    format!("{key}: {} ({})", error.without_text(), value_length(text))
}

/// The `public_key` a peer table of the document holds, in the form
/// [`WgPeer::public_key`] has once read. Every edit of the document compares
/// keys through this: its spelling is the operator's.
fn written_public_key(peer: &toml::Value) -> Option<String> {
    peer.get("public_key")
        .and_then(toml::Value::as_str)
        .map(crate::wg::canonical_key)
}

/// The form [`NetworkConfig::wg_private_key`] has once read. A text that holds
/// no key is returned as written, for the checks to refuse.
fn canonical_private_key(written: &str) -> SecretString {
    let trimmed = written.trim();
    if crate::wg::read_backend_key(trimmed).is_some() {
        SecretString::new(crate::wg::canonical_key(trimmed))
    } else {
        SecretString::from(written)
    }
}

fn de_private_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<SecretString, D::Error> {
    let written = SecretString::deserialize(deserializer)?;
    Ok(canonical_private_key(written.expose()))
}

fn de_public_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let written = String::deserialize(deserializer)?;
    Ok(crate::wg::canonical_key(&written))
}

/// Reads a peer's optional `address_v6`: one host, written `…/128` (§2.3 of
/// `ADRESSAGE-IPV6.md`), through [`parse_vip_v6`].
///
/// The shape is the only thing a single peer's record can be checked for.
/// Whether the address fits the gateway's prefix, and whether another peer
/// already holds it, is [`NetworkConfig::validate`]'s business.
fn de_address_v6<'de, D>(deserializer: D) -> std::result::Result<Option<Ipv6Addr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(text) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    parse_vip_v6(&text)
        .map(Some)
        .map_err(|error| serde::de::Error::custom(refused_address("address_v6", &text, &error)))
}

/// Validates a NordVPN Meshnet peer CIDR, which must be IPv4.
///
/// # Known limitation: IPv6 Meshnet peers are refused
///
/// NordVPN hands out IPv4 Meshnet addresses (`100.64.0.0/10`), so an IPv6
/// peer CIDR is refused here. The firewall side is already family-correct
/// (`helios-firewall`, `ruleset/meshnet.rs`): an IPv6 peer gets ICMPv6 and
/// drops toward the local IPv6 networks, `fc00::/7` and `fe80::/10`.
/// Accepting IPv6 peers still requires an explicit decision on what counts as
/// local for them — a global unicast prefix on the WAN's link is not covered —
/// and a target test of an IPv6 routing peer.
fn valid_ipv4_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    if address.parse::<Ipv4Addr>().is_err() {
        return false;
    }
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    prefix <= 32
}

/// Whether `value` is a `wg_address` the gateway can run with: empty (not
/// configured), or an IPv4 address with an optional prefix length, as the
/// data plane reads the whole text and the API listens on its host.
fn readable_wg_address(value: &str) -> bool {
    value.trim().is_empty() || value.parse::<Ipv4Addr>().is_ok() || valid_ipv4_cidr(value)
}

/// What a refused key or PSK is said to be.
const NOT_A_KEY: &str = "not a 32-byte key (base64 or 64 hexadecimal characters)";

/// Network configuration loadable by the operator via CLI or graphical interface.
///
/// Persisted in `/var/lib/helios/network.toml`. It is the only configuration
/// file provided by the operator — all other parameters (TPM, API and
/// firewall mode) are architectural constants.
/// Deliberately derives neither `Clone` nor `Serialize`.
///
/// **`Serialize`**: the only shape that reaches `network.toml` is
/// `PersistedNetworkConfig`, an allow-list. The derive was dead code that
/// would have made any `toml::to_string(&config)` write the gateway identity
/// to disk — the one thing ADR-006 §4 exists to prevent.
///
/// **`Clone`**: this structure carries the gateway's private key and every
/// peer PSK. Duplicating it is a decision, not a convenience, so it goes
/// through [`NetworkConfig::duplicate`] — the same reasoning, and the same
/// name, as [`SecretString::duplicate`].
///
/// `Debug` **is** derived, and that is safe by construction rather than by
/// vigilance: the two secret fields are [`SecretString`], whose `Debug`
/// prints nothing. A field added later leaks only if someone declares it with
/// a non-secret type — which is the point of putting the rule on the type
/// (ADR-006 §5).
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct NetworkConfig {
    /// Uplink interfaces, in order of preference, or a single
    /// [`Self::WAN_IFACE_AUTO`] to let the daemon enumerate them.
    ///
    /// Reads both `wan_iface = "eth0"` and `wan_iface = ["enp3s0", "wlo1"]`:
    /// the singular form is what every existing `network.toml` holds, and
    /// breaking it to gain a list would be a migration for nothing.
    ///
    /// **All of them are permitted, none is selected.** The firewall opens
    /// every rule that names the WAN once per interface, so a gateway with a
    /// cable and a radio keeps working when the cable is unplugged — the
    /// kernel moves its default route and the rules are already there. Which
    /// one a packet actually leaves by is the routing table's decision, and a
    /// preference between two live uplinks is a route metric.
    // The TOML key stays `wan_iface`: every `network.toml` in the field holds
    // it, and renaming a key to gain a plural would be a migration for
    // nothing. `wan_ifaces` is accepted too, for whoever writes the obvious
    // thing after seeing a list.
    #[serde(
        rename = "wan_iface",
        alias = "wan_ifaces",
        default,
        deserialize_with = "de_wan_ifaces"
    )]
    pub wan_ifaces: Vec<String>,
    #[serde(default)]
    pub lan_ifaces: Vec<String>,
    /// CIDRs or IPs allowed for administrative SSH, even with the kill-switch engaged.
    ///
    /// Matches the source address only. For an address the gateway reaches
    /// through one of its own overlays, use [`Self::admin_ifaces`] instead:
    /// see [`crate::FirewallPolicy::admin_ifaces`] for why an address list is
    /// the wrong shape for a recovery path.
    #[serde(default)]
    pub allow_ssh_from: Vec<String>,
    /// The sources of `allow_ssh_from` inside the tunnel network that the load
    /// of `network.toml` set aside (ECA-73). Such a source matches only while
    /// the tunnel is up, so it cannot be the way back in. Never read from or
    /// written to the file.
    #[serde(skip)]
    pub ssh_sources_set_aside: Vec<String>,
    /// The sources of `allow_ssh_from` inside the tunnel network that the load
    /// kept, as the only SSH way in (ECA-73). [`Self::validate`] accepts an
    /// in-tunnel source only when it is listed here: one the file held when
    /// the gateway loaded it, never a new one. Never read from or written to
    /// the file.
    #[serde(skip)]
    pub ssh_sources_kept_in_tunnel: Vec<String>,
    /// Out-of-band administration interfaces (`tailscale0`, `nordlynx`, …).
    ///
    /// SSH is accepted on them whatever the tunnel state, so they stay usable
    /// when Helios itself is down. One entry covers every address the
    /// interface carries, v4 and v6 — see
    /// [`crate::FirewallPolicy::admin_ifaces`].
    #[serde(default, alias = "admin_iface_extra")]
    pub admin_ifaces: Vec<String>,
    /// Allows the DHCP client on the WAN interface, kill-switch engaged:
    /// DHCPv4 (UDP 67/68) and DHCPv6 (UDP 546/547).
    ///
    /// Enable when the WAN address comes from a lease, in either family. See
    /// [`crate::FirewallPolicy::allow_dhcp_on_wan`] for the cost of forgetting it.
    #[serde(default)]
    pub allow_dhcp_on_wan: bool,
    /// Routes tunnel clients' traffic to the Internet (forward + NAT).
    ///
    /// Closed by default: a gateway giving access to internal resources has
    /// no reason to route Internet traffic, and opening it would widen its
    /// attack surface for nothing. See [`crate::FirewallPolicy::allow_client_internet`]
    /// for what this covers — and what it does not cover, namely DNS.
    #[serde(default)]
    pub allow_client_internet: bool,
    /// DNS resolvers proposed to Helios clients, reached through the tunnel.
    ///
    /// Absent means [`crate::client_dns::DEFAULT_CLIENT_DNS`]; an empty list
    /// proposes nothing. Applied only when a client's profile captures all of
    /// IPv4, and only with [`Self::allow_client_internet`]. See
    /// [`crate::client_dns::validate_resolvers`] for what is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_dns: Option<Vec<Ipv4Addr>>,
    /// Answers ICMP on the tunnel interface. See
    /// [`crate::FirewallPolicy::allow_tunnel_icmp`] for why this one defaults
    /// to open while everything else here defaults to closed.
    #[serde(default = "default_true")]
    pub allow_tunnel_icmp: bool,
    /// Lets the gateway resolve, synchronize its clock and fetch packages for
    /// itself, on the WAN interface.
    ///
    /// Closed by default. See [`crate::FirewallPolicy::allow_gateway_egress`]
    /// for what a gateway without it cannot do — starting with the OS upgrade
    /// `helios update` is supposed to run on that very machine.
    #[serde(default)]
    pub allow_gateway_egress: bool,
    /// Accepts SSH arriving **through the tunnel**, on the tunnel interface.
    ///
    /// Closed by default. Prefer it to listing the CGNAT range in
    /// [`Self::allow_ssh_from`]: that one matches on the source address with
    /// no interface constraint, so a packet forging a `100.64.x.x` source
    /// from the WAN would satisfy it.
    #[serde(default)]
    pub allow_ssh_over_tunnel: bool,
    /// Port of an `iperf3` measurement on the tunnel interface, both ways.
    ///
    /// Absent — the default — keeps it closed. See
    /// [`crate::FirewallPolicy::iperf_port`] for why this one opens the
    /// `output` chain as well, which no other tunnel rule does.
    #[serde(default)]
    pub iperf_port: Option<u16>,
    /// Exclusive network interface for administration access.
    /// Must be the WireGuard interface (`wg_iface`): the API lives behind the tunnel.
    #[serde(default)]
    pub admin_iface: Option<String>,
    /// Local CIDRs bypassing the tunnel by default (static split-tunneling).
    #[serde(default)]
    pub split_tunnel_cidrs: Vec<String>,

    /// A second, locally terminated WireGuard overlay managed by NordVPN.
    ///
    /// Absent by default. When present, the firewall admits only NordVPN's
    /// marked transport on the WAN and application traffic scoped to this
    /// interface, these peer networks and the declared inbound ports.
    #[serde(default)]
    pub nordvpn_meshnet: Option<NordvpnMeshnetConfig>,

    /// Operator services on local bridges that the gateway itself may reach.
    ///
    /// Empty by default. See [`LocalService`] for the little it can open, and
    /// [`Self::validate`] for what it refuses.
    #[serde(default)]
    pub local_services: Vec<LocalService>,

    // ── WireGuard data plane (server role) ──────────────────────────────
    /// Name of the WireGuard interface created by the gateway.
    #[serde(default = "default_wg_iface")]
    pub wg_iface: String,
    /// Gateway's Curve25519 private key, in base64. **Secret.**
    /// Empty = the gateway cannot bring up its interface.
    ///
    /// Nominally it comes from the TPM vault and this field is filled at
    /// startup; a legacy `network.toml` may still carry it in the clear,
    /// which is why it still deserializes (ADR-006 §4). Read trimmed, in
    /// base64 or hexadecimal, and held in base64: only the kernel reads
    /// hexadecimal, and nothing else here derives a public key from it.
    #[serde(default, deserialize_with = "de_private_key")]
    pub wg_private_key: SecretString,
    /// Gateway's address in the tunnel network (CGNAT, ADR-001 §4).
    #[serde(default = "default_wg_address")]
    pub wg_address: String,
    /// Gateway's IPv6 tunnel prefix, `fdXX:XXXX:XXXX::1/64`
    /// (`ADRESSAGE-IPV6.md` §2.4). Optional.
    ///
    /// Absent, the gateway behaves exactly as without IPv6, and nothing about
    /// it is written back (§2.2, §5.1). Present, it is drawn once and then
    /// kept: it is never regenerated, never derived from the gateway key
    /// (§2.5). Changing it renumbers every peer's IPv6 VIP, so it applies at
    /// startup only — see [`Self::check_hot_reload`].
    #[serde(default, deserialize_with = "de_wg_address_v6")]
    pub wg_address_v6: Option<TunnelPrefixV6>,
    /// UDP listen port.
    #[serde(default = "default_wg_port")]
    pub wg_listen_port: u16,
    /// Public UDP port of the authenticated key-negotiation service.
    ///
    /// `None` keeps the WAN port closed. A binary built with the
    /// `key-negotiation` feature requires this value before it starts the
    /// service, so the firewall never exposes an unserved socket.
    #[serde(default)]
    pub key_negotiation_port: Option<u16>,
    /// UDP port of the enrolment door (ADR-010); `None` is
    /// [`DEFAULT_ENROLMENT_PORT`]. See [`Self::enrolment_door_port`].
    #[serde(default)]
    pub enrolment_port: Option<u16>,
    /// `false` keeps the enrolment door shut, its firewall opening included.
    #[serde(default = "default_true")]
    pub enrolment_door: bool,
    /// The UDP port the daemon has bound for the door, set by it alone. The
    /// firewall opens no other: never a port nothing of ours listens on.
    #[serde(skip)]
    pub enrolment_served: Option<u16>,
    /// Authorized peers. Eventually populated by `helios-provisioning` at
    /// enrollment; declarable by hand in the meantime.
    #[serde(default)]
    pub peers: Vec<WgPeer>,

    /// Static peers reachable outbound (site-to-site). Empty in road-warrior mode.
    #[serde(default)]
    pub static_peer_addrs: Vec<String>,

    /// Operator's **public** X25519 escrow key, in base64.
    ///
    /// When set, the gateway encrypts a copy of its WireGuard private key to
    /// this key on every sealing. Only the operator — who holds the private
    /// half, kept **outside** the gateway — can open it.
    ///
    /// This is what allows recovering the gateway's identity after a PCR
    /// change (new kernel, bootloader, firmware) without going through SSH
    /// access. Absent = no escrow, the key is then permanently lost in that
    /// case.
    #[serde(default)]
    pub escrow_public_key: Option<String>,
}

/// Operator-facing NordVPN Meshnet firewall configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NordvpnMeshnetConfig {
    /// Interface created by NordVPN/libtelio.
    pub iface: String,
    /// Packet mark configured on `nordlynx` (`0xe1f1` by NordVPN by default).
    pub fwmark: u32,
    /// Meshnet addresses allowed to communicate with this gateway.
    pub peer_cidrs: Vec<String>,
    /// Meshnet peers allowed to route traffic through this gateway.
    pub traffic_routing_peer_cidrs: Vec<String>,
    /// Routing peers allowed to reach private networks behind this gateway.
    pub local_network_peer_cidrs: Vec<String>,
    /// TCP services exposed to the selected Meshnet peers.
    pub inbound_tcp_ports: Vec<u16>,
    /// UDP services exposed to the selected Meshnet peers.
    pub inbound_udp_ports: Vec<u16>,
    /// Whether selected Meshnet peers may ping the gateway.
    pub allow_icmp: bool,
}

impl Default for NordvpnMeshnetConfig {
    fn default() -> Self {
        Self {
            iface: "nordlynx".into(),
            fwmark: 0xe1f1,
            peer_cidrs: vec!["100.64.0.0/10".into()],
            traffic_routing_peer_cidrs: Vec::new(),
            local_network_peer_cidrs: Vec::new(),
            inbound_tcp_ports: Vec::new(),
            inbound_udp_ports: Vec::new(),
            allow_icmp: true,
        }
    }
}

impl From<&NordvpnMeshnetConfig> for NordvpnMeshnetPolicy {
    fn from(config: &NordvpnMeshnetConfig) -> Self {
        Self {
            iface: config.iface.clone(),
            fwmark: config.fwmark,
            peer_cidrs: config.peer_cidrs.clone(),
            traffic_routing_peer_cidrs: config.traffic_routing_peer_cidrs.clone(),
            local_network_peer_cidrs: config.local_network_peer_cidrs.clone(),
            inbound_tcp_ports: config.inbound_tcp_ports.clone(),
            inbound_udp_ports: config.inbound_udp_ports.clone(),
            allow_icmp: config.allow_icmp,
        }
    }
}

/// The right to write `network.toml` ([`crate::file_lock`]): every writer of
/// the file holds it from the read its write is built from to the write. The
/// writes are its methods, and those of [`NetworkConfig`] that take it
/// themselves.
///
/// It orders writers, not what they write. A writer whose edit was built before
/// it took the lock checks under it that nothing changed since
/// ([`NetworkConfig::declares_the_same_as`]).
pub struct NetworkConfigLock {
    path: PathBuf,
    /// `None` only for a revocation past the bound of a kept lock.
    _lock: Option<FileLock>,
}

/// What [`NetworkConfig::remove_peer_on_disk`] took out of `network.toml`.
pub struct DiskRemoval {
    /// The names of every entry taken out: the one asked for, then those of
    /// the same key.
    pub removed: Vec<String>,
    /// Another entry of the requested name, with a key of its own, is left.
    pub namesake_remains: bool,
    /// The WireGuard key of the removed peer, if its entry had one.
    pub public_key: Option<String>,
    /// The plaintext gateway identity the file holds, empty without one.
    pub identity: SecretString,
    /// Why [`NetworkConfig::load`] still refuses the edited file, if it does.
    pub still_refused: Option<String>,
    /// Why the file was written without its lock, if it was.
    pub unlocked: Option<String>,
}

/// Which `preshared_key` of the file a write keeps, told by public key and
/// value.
pub type KeepFilePsk<'a> = dyn Fn(&str, &SecretString) -> bool + 'a;

/// What a write of `network.toml` puts in `wg_private_key`.
#[derive(Clone, Copy)]
enum IdentityField {
    /// Nothing: the identity is kept elsewhere.
    Omitted,
    /// The one the configuration holds.
    Held,
    /// The text the file already carries.
    AsFiled { held_if_unreadable: bool },
}

impl NetworkConfigLock {
    /// [`NetworkConfig::save`] under this lock.
    pub fn save(&self, config: &NetworkConfig) -> Result<()> {
        config.refuse_runtime_secrets()?;
        self.write(config, IdentityField::Omitted, None)
    }

    /// [`NetworkConfig::save_redacted`] under this lock.
    pub fn save_redacted(&self, config: &NetworkConfig) -> Result<()> {
        self.write(config, IdentityField::Omitted, Some(&|_, _| true))
    }

    /// [`Self::save_redacted`] for an identity no vault holds: the file is its
    /// only copy, so `wg_private_key` stays as the file writes it. The one
    /// `config` holds is never put where the file carries none.
    ///
    /// `taken_from_file`: the start read that identity from this file. Only
    /// then is it written back over a file that is no longer TOML, whose own
    /// value cannot be told.
    pub fn save_redacted_keeping_identity(
        &self,
        config: &NetworkConfig,
        taken_from_file: bool,
    ) -> Result<()> {
        let identity = IdentityField::AsFiled {
            held_if_unreadable: taken_from_file,
        };
        self.write(config, identity, Some(&|_, _| true))
    }

    /// Takes out of the file every entry of that name or that key, and keeps
    /// every other value as written. Only the TOML syntax is required, as for
    /// [`NetworkConfig::remove_peer_on_disk`]. `false`, with nothing written,
    /// without a file.
    pub fn remove_peer(&self, name: &str, public_key: &str) -> Result<bool> {
        let Some(raw) = NetworkConfig::read_file(&self.path)? else {
            return Ok(false);
        };
        let mut document: toml::Value = toml::from_str(&raw).map_err(|e| {
            let refusal = crate::error::toml_error_without_content(&raw, &e);
            HeliosError::Config(format!("parsing {}: {refusal}", self.path.display()))
        })?;
        if let Some(peers) = document
            .get_mut("peers")
            .and_then(toml::Value::as_array_mut)
        {
            let public_key = crate::wg::canonical_key(public_key.trim());
            let text = |peer: &toml::Value, key: &str| {
                peer.get(key)
                    .and_then(toml::Value::as_str)
                    .map(|value| value.trim().to_string())
            };
            peers.retain(|peer| {
                text(peer, "name").as_deref() != Some(name.trim())
                    && text(peer, "public_key")
                        .map(|written| crate::wg::canonical_key(&written))
                        .as_deref()
                        != Some(public_key.as_str())
            });
        }
        NetworkConfig::write_document(&self.path, &document)?;
        Ok(true)
    }

    /// [`NetworkConfig::save_for_development`] under this lock.
    pub fn save_for_development(&self, config: &NetworkConfig) -> Result<()> {
        self.write(config, IdentityField::Held, Some(&|_, _| true))
    }

    /// [`NetworkConfig::save_preserving_legacy_identity`] under this lock.
    pub fn save_preserving_legacy_identity(&self, config: &NetworkConfig) -> Result<()> {
        self.write(config, IdentityField::Held, None)
    }

    /// The `preshared_key` values the file holds that a write of `config` by
    /// [`Self::save_redacted`] would keep, by public key.
    pub fn file_static_psks(&self, config: &NetworkConfig) -> Result<Vec<(String, SecretString)>> {
        Self::file_psks(&self.path, config)
    }

    /// [`Self::save_preserving_legacy_identity`], except that the file keeps
    /// the `preshared_key` of the peers for which `keep` answers: the one the
    /// adoption of static PSKs did not seal.
    pub fn save_redacting_psks(
        &self,
        config: &NetworkConfig,
        keep: &KeepFilePsk<'_>,
    ) -> Result<()> {
        self.write(config, IdentityField::Held, Some(keep))
    }

    /// `keep_file_psks`: a `preshared_key` the file still holds may be attested
    /// nowhere else (the static-PSK table was not written), so it stays for a
    /// peer kept under the same admission identity, if the predicate answers
    /// for it. Only the file's own value is written back, never one held in
    /// memory.
    fn write(
        &self,
        config: &NetworkConfig,
        identity: IdentityField,
        keep_file_psks: Option<&KeepFilePsk<'_>>,
    ) -> Result<()> {
        config.validate()?;
        let path = &self.path;
        let filed = match identity {
            IdentityField::AsFiled { held_if_unreadable } => {
                Some(Self::filed_identity(path, config, held_if_unreadable)?)
            }
            IdentityField::Omitted | IdentityField::Held => None,
        };
        let mut persisted =
            PersistedNetworkConfig::new(config, matches!(identity, IdentityField::Held));
        if let Some(filed) = &filed {
            persisted.wg_private_key = filed.expose();
        }
        let serialized = |e: toml::ser::Error| HeliosError::Config(e.to_string());
        let kept = match keep_file_psks {
            Some(keep) => {
                let mut held = Self::file_psks(path, config)?;
                held.retain(|(public_key, psk)| keep(public_key, psk));
                held
            }
            None => Vec::new(),
        };
        let raw = zeroize::Zeroizing::new(if kept.is_empty() {
            toml::to_string_pretty(&persisted).map_err(serialized)?
        } else {
            let mut document = toml::Value::try_from(&persisted).map_err(serialized)?;
            let peers = document
                .get_mut("peers")
                .and_then(toml::Value::as_array_mut)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_table_mut);
            for peer in peers {
                let key = peer.get("public_key").and_then(toml::Value::as_str);
                if let Some((_, psk)) = kept.iter().find(|(known, _)| Some(known.as_str()) == key) {
                    let psk = toml::Value::String(psk.expose().to_owned());
                    peer.insert("preshared_key".into(), psk);
                }
            }
            toml::to_string_pretty(&document).map_err(serialized)?
        });
        if let Some(parent) = path.parent() {
            // 0700, so the mode of the file it holds is not the only barrier.
            crate::private_file::create_private_dir(parent)
                .map_err(|e| HeliosError::Config(format!("creating directory: {e}")))?;
        }
        // 0600 from creation, not a `chmod` afterwards: see `private_file`. A
        // plain write here handed the file back to the umask on every save,
        // undoing the install-time hardening (ADR-006).
        crate::private_file::write_private_atomic(path, raw.as_bytes())
            .map_err(|e| HeliosError::Config(format!("private atomic write: {e}")))?;
        Ok(())
    }

    /// The text of `wg_private_key` in the file, empty when it carries none.
    fn filed_identity(
        path: &std::path::Path,
        config: &NetworkConfig,
        held_if_unreadable: bool,
    ) -> Result<SecretString> {
        let Some(raw) = NetworkConfig::read_file(path)? else {
            return Ok(SecretString::default());
        };
        Ok(match toml::from_str::<toml::Value>(&raw) {
            Ok(document) => document
                .get("wg_private_key")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .into(),
            Err(_) if held_if_unreadable => config.wg_private_key.duplicate(),
            Err(_) => SecretString::default(),
        })
    }

    /// The `preshared_key` the file holds for each peer `config` keeps under
    /// the same admission identity, by public key. Read from the document, so
    /// that a value the typed read refuses elsewhere in the file costs no
    /// peer its PSK. A file that is not TOML holds none that can be told.
    fn file_psks(
        path: &std::path::Path,
        config: &NetworkConfig,
    ) -> Result<Vec<(String, SecretString)>> {
        let Some(raw) = NetworkConfig::read_file(path)? else {
            return Ok(Vec::new());
        };
        let Ok(document) = toml::from_str::<toml::Value>(&raw) else {
            return Ok(Vec::new());
        };
        fn text<'a>(held: &'a toml::Value, key: &str) -> Option<&'a str> {
            held.get(key).and_then(toml::Value::as_str)
        }
        Ok(document
            .get("peers")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|held| {
                let public_key = written_public_key(held)?;
                let psk = text(held, "preshared_key").filter(|psk| !psk.is_empty())?;
                config
                    .peers
                    .iter()
                    .any(|peer| {
                        peer.public_key == public_key
                            && peer.key_negotiation_certificate_sha256.as_deref()
                                == text(held, "key_negotiation_certificate_sha256")
                            && peer.key_negotiation_pq_certificate_sha256.as_deref()
                                == text(held, PQ_IDENTITY_KEY)
                    })
                    .then(|| (public_key, SecretString::from(psk)))
            })
            .collect())
    }

    /// Raises the mode floor of one peer in `network.toml`, editing the
    /// document on disk. `false`, with nothing written, when the file holds no
    /// negotiating peer of that key: none, one without a PQ identity, on
    /// which a floor would make the whole file invalid, or one whose pins
    /// `negotiating` does not recognise. It is given the TLS pin, if any, and
    /// the PQ pin of the entry.
    ///
    /// The running configuration is never written here: while a publication is
    /// being applied it is older than the file, and persisting it would bring
    /// back a peer that publication removed. Every other value of the file is
    /// kept, a PSK the daemon has not read included; like the migration above,
    /// the TOML is re-serialized from its parsed form. A floor is never
    /// lowered, and a file already at or above `mode` is not written.
    ///
    /// Only the TOML syntax and the edited peer are checked, not the typed
    /// validation of [`Self::load`]: a file it refuses for another reason is
    /// still edited and stays refused. A file whose only fault was this peer's
    /// missing floor becomes valid again, and the watcher applies it. The edit
    /// adds or removes no peer and only raises a floor, while the daemon runs
    /// on its in-memory configuration; refusing would block every such commit
    /// on an unrelated error.
    ///
    /// Errors never quote the file: it may hold secrets.
    pub fn raise_peer_floor(
        &self,
        public_key: &str,
        mode: crate::key_negotiation::ProtectionMode,
        negotiating: impl FnOnce(Option<&str>, &str) -> bool,
    ) -> Result<bool> {
        let path = &self.path;
        let Some(raw) = NetworkConfig::read_file(path)? else {
            return Ok(false);
        };
        let mut document: toml::Value = toml::from_str(&raw).map_err(|e: toml::de::Error| {
            let refusal = crate::error::toml_error_without_content(&raw, &e);
            HeliosError::Config(format!("parsing {}: {refusal}", path.display()))
        })?;
        let public_key = crate::wg::canonical_key(public_key);
        let Some(peer) = document
            .get_mut("peers")
            .and_then(toml::Value::as_array_mut)
            .and_then(|peers| {
                peers
                    .iter_mut()
                    .find(|peer| written_public_key(peer).as_ref() == Some(&public_key))
            })
            .and_then(toml::Value::as_table_mut)
        else {
            return Ok(false);
        };
        let pin = |key| peer.get(key).and_then(toml::Value::as_str);
        let Some(pq) = pin(PQ_IDENTITY_KEY) else {
            return Ok(false);
        };
        if !negotiating(pin(TLS_IDENTITY_KEY), pq) {
            return Ok(false);
        }
        if let Some(written) = peer.get(MINIMUM_MODE_KEY) {
            let written: crate::key_negotiation::ProtectionMode =
                written.clone().try_into().map_err(|_| {
                    HeliosError::Config(format!("{}: unknown {MINIMUM_MODE_KEY}", path.display()))
                })?;
            if written.satisfies(mode) {
                return Ok(true);
            }
        }
        let floor = toml::Value::try_from(mode).map_err(|e| HeliosError::Config(e.to_string()))?;
        peer.insert(MINIMUM_MODE_KEY.into(), floor);
        NetworkConfig::write_document(path, &document)?;
        Ok(true)
    }
}

/// Serde default for the flags that are open unless the operator closes them.
fn default_true() -> bool {
    true
}

/// Delegated to serde so the two notions of "nothing configured" cannot drift.
///
/// `#[derive(Default)]` would have produced `false` for every `bool`,
/// including [`NetworkConfig::allow_tunnel_icmp`], whose documented default is
/// `true`. A config built in code would then have filtered differently from
/// the identical config read from an empty file — the kind of divergence that
/// only ever shows up on the target, in the one path nobody tested.
impl Default for NetworkConfig {
    #[expect(
        clippy::expect_used,
        reason = "the empty document parses with every field at its serde default, which the config tests pin"
    )]
    fn default() -> Self {
        toml::from_str("").expect("every field of the network configuration has a serde default")
    }
}

fn default_wg_iface() -> String {
    "helios0".to_string()
}

fn default_wg_address() -> String {
    DEFAULT_WG_ADDRESS.to_string()
}

fn default_wg_port() -> u16 {
    51820
}

/// An authorized WireGuard client on the gateway.
///
/// Same derives, and the same reasons, as [`NetworkConfig`]: it may hold a
/// PSK. Duplication goes through [`WgPeer::duplicate`].
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct WgPeer {
    /// Friendly name (logging, UI).
    pub name: String,
    /// Client's Curve25519 public key — its identity. Read in base64 or
    /// hexadecimal, held in base64 ([`crate::wg::canonical_key`]):
    /// the kernel reports keys in that form, and every comparison of the
    /// workspace is a comparison of text.
    #[serde(deserialize_with = "de_public_key")]
    pub public_key: String,
    /// Assigned VIP, in CIDR notation (e.g. `100.64.1.2/32`).
    /// In WireGuard, `AllowedIPs` **is** the cryptographic routing table.
    pub address: String,
    /// Assigned IPv6 VIP, one host inside [`NetworkConfig::wg_address_v6`]
    /// (`ADRESSAGE-IPV6.md` §2.3). Optional.
    ///
    /// Persisted as `address_v6 = "…/128"`. A host rather than text: a
    /// non-`/128` value is refused when the file is read and cannot be built
    /// in code. Public configuration, not a secret: a reload takes it from
    /// the file, like [`Self::address`].
    #[serde(default, deserialize_with = "de_address_v6")]
    pub address_v6: Option<Ipv6Addr>,
    /// Authorizes this peer to mutate the control plane and drive updates.
    /// The peer remains an ordinary WireGuard client.
    #[serde(default)]
    pub admin: bool,
    /// Post-quantum PSK derived from the ML-KEM exchange, in base64. **Secret.**
    ///
    /// Runtime-only for a negotiated PSK; a static one lives in the sealed
    /// table and is refilled here at startup. Never written back to the file.
    #[serde(default)]
    pub preshared_key: Option<SecretString>,
    /// SHA-256 fingerprint of the client leaf certificate authorized for
    /// public key negotiation. Public metadata; the certificate private key
    /// remains on Orion.
    #[serde(default)]
    pub key_negotiation_certificate_sha256: Option<String>,
    /// Fingerprint of the ML-DSA-87 application certificate admitted for
    /// this WireGuard identity.
    #[serde(default)]
    pub key_negotiation_pq_certificate_sha256: Option<String>,
    /// Lowest protection mode accepted for this peer. A network negotiation
    /// can raise the mode but can never lower it below this policy.
    ///
    /// `None` is a plain WireGuard peer: it has no PQ identity and never
    /// negotiates. A negotiating peer must have a floor, and a floor needs a
    /// PQ identity (see [`NetworkConfig::validate_peer_identities`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_key_negotiation_mode: Option<crate::key_negotiation::ProtectionMode>,
    /// Seconds between WireGuard keep-alives sent **by the gateway** to this
    /// peer. `0` disables them.
    ///
    /// Since v5 the whole liveness story reads the data plane: Orion
    /// renegotiates when its last handshake ages past
    /// `HANDSHAKE_STALE_AFTER_SECS`, and the gateway reclaims a PSK slot past
    /// `heliosd`'s `PSK_RECLAIM_AFTER_STALE_SECS`.
    /// Both assume a live tunnel keeps producing handshakes, which an idle one
    /// does not unless something sends.
    ///
    /// The gateway therefore sends its own keep-alives rather than trusting
    /// the client's configuration, which it cannot inspect. That turns the
    /// assumption into a consequence of its own settings: every 25 seconds it
    /// emits, so as long as the peer answers, a rekey lands roughly every two
    /// minutes and the handshake age stays well under either threshold. When
    /// the peer stops answering, those failures **are** the disappearance
    /// signal.
    #[serde(default = "default_persistent_keepalive_secs")]
    pub persistent_keepalive_secs: u16,
    /// Which admission of this key the entry is ([`new_admission_id`]), drawn
    /// when the peer is admitted. Public metadata.
    ///
    /// Removing a peer and admitting it again under the same certificates
    /// changes nothing else in the file. `None`: written by hand, or admitted
    /// before this field existed.
    #[serde(default)]
    pub admission_id: Option<String>,
}

/// Length of [`WgPeer::admission_id`]: 128 random bits, in hexadecimal.
const ADMISSION_ID_CHARS: usize = 32;

/// A fresh [`WgPeer::admission_id`].
pub fn new_admission_id() -> Result<String> {
    let id = crate::random::public_bytes::<16>().map_err(|error| {
        HeliosError::Config(format!("drawing an admission identifier: {error}"))
    })?;
    Ok(hex::encode(id))
}

/// Allow-listed projection of [`NetworkConfig`] for `network.toml`.
///
/// Runtime configuration deliberately contains material that must not reach
/// disk. Keeping persistence as a separate shape makes new fields fail closed:
/// adding one to [`NetworkConfig`] does not serialize it until this projection
/// explicitly classifies it as public configuration.
#[derive(Serialize)]
struct PersistedNetworkConfig<'a> {
    #[serde(rename = "wan_iface")]
    wan_ifaces: &'a [String],
    lan_ifaces: &'a [String],
    allow_ssh_from: &'a [String],
    admin_ifaces: &'a [String],
    allow_dhcp_on_wan: bool,
    allow_client_internet: bool,
    /// Written only when present, so a file that never set it comes back
    /// byte for byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_dns: Option<&'a [Ipv4Addr]>,
    allow_tunnel_icmp: bool,
    allow_gateway_egress: bool,
    allow_ssh_over_tunnel: bool,
    iperf_port: Option<u16>,
    admin_iface: &'a Option<String>,
    split_tunnel_cidrs: &'a [String],
    nordvpn_meshnet: Option<PersistedNordvpnMeshnetConfig<'a>>,
    /// Written only when present, so a file that never set it comes back
    /// byte for byte.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    local_services: &'a [LocalService],
    wg_iface: &'a str,
    wg_private_key: &'a str,
    wg_address: &'a str,
    /// Written only when present: a file without IPv6 must come back
    /// byte for byte (`ADRESSAGE-IPV6.md` §5.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_address_v6: Option<TunnelPrefixV6>,
    wg_listen_port: u16,
    key_negotiation_port: Option<u16>,
    /// Written only when they depart from their defaults, as `wg_address_v6`.
    #[serde(skip_serializing_if = "Option::is_none")]
    enrolment_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrolment_door: Option<bool>,
    peers: Vec<PersistedWgPeer<'a>>,
    static_peer_addrs: &'a [String],
    escrow_public_key: &'a Option<String>,
}

#[derive(Serialize)]
struct PersistedNordvpnMeshnetConfig<'a> {
    iface: &'a str,
    fwmark: u32,
    peer_cidrs: &'a [String],
    traffic_routing_peer_cidrs: &'a [String],
    local_network_peer_cidrs: &'a [String],
    inbound_tcp_ports: &'a [u16],
    inbound_udp_ports: &'a [u16],
    allow_icmp: bool,
}

#[derive(Serialize)]
struct PersistedWgPeer<'a> {
    name: &'a str,
    public_key: &'a str,
    address: &'a str,
    /// Written only when present, for the same reason as `wg_address_v6`.
    #[serde(skip_serializing_if = "Option::is_none")]
    address_v6: Option<String>,
    admin: bool,
    key_negotiation_certificate_sha256: &'a Option<String>,
    key_negotiation_pq_certificate_sha256: &'a Option<String>,
    /// Written only when present: a plain WireGuard peer has no floor.
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum_key_negotiation_mode: Option<crate::key_negotiation::ProtectionMode>,
    persistent_keepalive_secs: u16,
    /// Written only when present: an older file comes back as it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    admission_id: Option<&'a str>,
}

impl<'a> PersistedNetworkConfig<'a> {
    fn new(config: &'a NetworkConfig, include_development_identity: bool) -> Self {
        Self {
            wan_ifaces: &config.wan_ifaces,
            lan_ifaces: &config.lan_ifaces,
            allow_ssh_from: &config.allow_ssh_from,
            admin_ifaces: &config.admin_ifaces,
            allow_dhcp_on_wan: config.allow_dhcp_on_wan,
            allow_client_internet: config.allow_client_internet,
            client_dns: config.client_dns.as_deref(),
            allow_tunnel_icmp: config.allow_tunnel_icmp,
            allow_gateway_egress: config.allow_gateway_egress,
            allow_ssh_over_tunnel: config.allow_ssh_over_tunnel,
            iperf_port: config.iperf_port,
            admin_iface: &config.admin_iface,
            split_tunnel_cidrs: &config.split_tunnel_cidrs,
            nordvpn_meshnet: config.nordvpn_meshnet.as_ref().map(|meshnet| {
                PersistedNordvpnMeshnetConfig {
                    iface: &meshnet.iface,
                    fwmark: meshnet.fwmark,
                    peer_cidrs: &meshnet.peer_cidrs,
                    traffic_routing_peer_cidrs: &meshnet.traffic_routing_peer_cidrs,
                    local_network_peer_cidrs: &meshnet.local_network_peer_cidrs,
                    inbound_tcp_ports: &meshnet.inbound_tcp_ports,
                    inbound_udp_ports: &meshnet.inbound_udp_ports,
                    allow_icmp: meshnet.allow_icmp,
                }
            }),
            local_services: &config.local_services,
            wg_iface: &config.wg_iface,
            // The one place the identity may legitimately reach a
            // serializer, and only under the two named exceptions. Every
            // other field of this projection is public configuration.
            wg_private_key: if include_development_identity {
                config.wg_private_key.expose()
            } else {
                ""
            },
            wg_address: &config.wg_address,
            wg_address_v6: config.wg_address_v6,
            wg_listen_port: config.wg_listen_port,
            key_negotiation_port: config.key_negotiation_port,
            enrolment_port: config.enrolment_port,
            enrolment_door: (!config.enrolment_door).then_some(false),
            peers: config
                .peers
                .iter()
                .map(|peer| PersistedWgPeer {
                    name: &peer.name,
                    public_key: &peer.public_key,
                    address: &peer.address,
                    address_v6: peer.address_v6.map(format_vip_v6),
                    admin: peer.admin,
                    key_negotiation_certificate_sha256: &peer.key_negotiation_certificate_sha256,
                    key_negotiation_pq_certificate_sha256: &peer
                        .key_negotiation_pq_certificate_sha256,
                    minimum_key_negotiation_mode: peer.minimum_key_negotiation_mode,
                    persistent_keepalive_secs: peer.persistent_keepalive_secs,
                    admission_id: peer.admission_id.as_deref(),
                })
                .collect(),
            static_peer_addrs: &config.static_peer_addrs,
            escrow_public_key: &config.escrow_public_key,
        }
    }
}

/// The value `minimum_key_negotiation_mode` had before v5 dropped it.
const LEGACY_CLASSIC_MODE: &str = "classic";
const MINIMUM_MODE_KEY: &str = "minimum_key_negotiation_mode";
const TLS_IDENTITY_KEY: &str = "key_negotiation_certificate_sha256";
const PQ_IDENTITY_KEY: &str = "key_negotiation_pq_certificate_sha256";

/// A `[[peers]]` entry rewritten by [`NetworkConfig::migrate_legacy_classic_floor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyFloorMigration {
    pub peer: String,
    /// The floor the peer has now: `None` for a plain WireGuard peer.
    pub floor: Option<crate::key_negotiation::ProtectionMode>,
}

/// Names of the `[[peers]]` entries still carrying the legacy `classic` floor.
fn legacy_classic_peer_names(document: &toml::Value) -> Vec<String> {
    document
        .get("peers")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(index, peer)| Some((index, peer.as_table()?)))
        .filter(|(_, peer)| {
            peer.get(MINIMUM_MODE_KEY)
                .and_then(toml::Value::as_str)
                .is_some_and(|mode| mode == LEGACY_CLASSIC_MODE)
        })
        .map(|(index, peer)| {
            let name = peer.get("name").and_then(toml::Value::as_str);
            entry_label("peers", index, name.unwrap_or_default())
        })
        .collect()
}

/// Gateway-side keep-alive interval, in seconds.
///
/// Matches the client default. Short enough that a rekey happens well inside
/// the reclamation window, long enough to be one 32-byte packet per peer per
/// 25 seconds.
pub const DEFAULT_PERSISTENT_KEEPALIVE_SECS: u16 = 25;

impl WgPeer {
    /// Whether both carry the admission identity of `known`: the same
    /// admission of the same two pins (V5 spec §11.1).
    pub fn same_admission_identity(&self, known: &Self) -> bool {
        self.admission_id == known.admission_id && self.same_pins(known)
    }

    /// Whether both carry the same two admission pins.
    pub fn same_pins(&self, known: &Self) -> bool {
        self.key_negotiation_certificate_sha256 == known.key_negotiation_certificate_sha256
            && self.key_negotiation_pq_certificate_sha256
                == known.key_negotiation_pq_certificate_sha256
    }

    /// Takes from `known`, the same peer in a running configuration, the
    /// admission identifier and pins this one omits and the mode floor it lacks
    /// or lowers.
    fn adopt_negotiation_trust_from(&mut self, known: &Self) {
        if self.admission_id.is_none() {
            self.admission_id.clone_from(&known.admission_id);
        }
        if self.key_negotiation_certificate_sha256.is_none() {
            self.key_negotiation_certificate_sha256
                .clone_from(&known.key_negotiation_certificate_sha256);
        }
        if self.key_negotiation_pq_certificate_sha256.is_none() {
            self.key_negotiation_pq_certificate_sha256
                .clone_from(&known.key_negotiation_pq_certificate_sha256);
        }
        // `None` ranks below every floor: a file that drops the floor
        // cannot lower a negotiated one.
        if self
            .minimum_key_negotiation_mode
            .map_or(0, crate::key_negotiation::ProtectionMode::security_level)
            < known
                .minimum_key_negotiation_mode
                .map_or(0, crate::key_negotiation::ProtectionMode::security_level)
        {
            self.minimum_key_negotiation_mode = known.minimum_key_negotiation_mode;
        }
    }

    /// The VIPs this peer was admitted with, as `network.toml` declares them.
    ///
    /// The persisted pair is the one truth about a peer's addresses
    /// (`ADRESSAGE-IPV6.md` §3 bis.2, rule 3): provisioning reads it here
    /// rather than deriving anything. An `address` that is not one IPv4 host
    /// in `/32` form is refused, never repaired.
    pub fn vips(&self) -> std::result::Result<PeerVips, AddressError> {
        Ok(PeerVips {
            v4: parse_vip_v4(&self.address)?,
            v6: self.address_v6,
        })
    }

    /// Makes a second, independent copy of the peer, PSK included.
    ///
    /// Replaces the `Clone` derive, for the reason [`NetworkConfig::duplicate`]
    /// gives.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            name: self.name.clone(),
            public_key: self.public_key.clone(),
            address: self.address.clone(),
            address_v6: self.address_v6,
            admin: self.admin,
            preshared_key: self.preshared_key.as_ref().map(SecretString::duplicate),
            key_negotiation_certificate_sha256: self.key_negotiation_certificate_sha256.clone(),
            key_negotiation_pq_certificate_sha256: self
                .key_negotiation_pq_certificate_sha256
                .clone(),
            minimum_key_negotiation_mode: self.minimum_key_negotiation_mode,
            persistent_keepalive_secs: self.persistent_keepalive_secs,
            admission_id: self.admission_id.clone(),
        }
    }
}

const fn default_persistent_keepalive_secs() -> u16 {
    DEFAULT_PERSISTENT_KEEPALIVE_SECS
}

impl NetworkConfig {
    /// Configuration path. `HELIOS_NETWORK_CONFIG` allows isolating manual
    /// tests without writing to `/var/lib/helios`; the production service
    /// keeps the system path when it is absent.
    pub fn path() -> PathBuf {
        std::env::var_os("HELIOS_NETWORK_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(NETWORK_CONFIG_PATH))
    }

    /// Loads the network config from `/var/lib/helios/network.toml`.
    /// Returns an empty config if the file does not exist yet.
    pub fn load() -> Result<Self> {
        Ok(Self::load_existing()?.unwrap_or_default())
    }

    /// [`Self::load`], telling an absent file (`None`) from an empty one.
    pub fn load_existing() -> Result<Option<Self>> {
        Self::read_file(&Self::path())?
            .map(|raw| Self::from_toml(&raw))
            .transpose()
    }

    /// What a failed startup still takes from a `network.toml` it may have
    /// refused: the openings of the gateway's **own** administration.
    ///
    /// One rule: nothing is opened that a valid file could not open. Each
    /// opening passes the check [`Self::validate`] applies to it, and one that
    /// fails it, or whose check depends on a value that cannot be read, is
    /// dropped. One exception, as at load (ECA-73): SSH sources the tunnel
    /// rule refuses, or that it cannot check, are kept when no other SSH way
    /// in survives. Everything else keeps its closed default: no LAN, no tunnel
    /// peer, no client egress, and of the Meshnet only its transport. A file
    /// that is not TOML yields the default.
    ///
    /// `auto_uplinks` is what `wan_iface = "auto"` resolves to on this host.
    /// Unless the file names its uplinks, no interface is opened that is one of
    /// `uplink_like` (physical, or carrying a default route), and none at all
    /// when `uplink_like` is `None`: the host could not be observed.
    pub fn recovery_from_toml(
        raw: &str,
        auto_uplinks: &[String],
        uplink_like: Option<&[String]>,
    ) -> Self {
        let mut recovery = Self::default();
        let Ok(document) = toml::from_str::<toml::Value>(raw) else {
            return recovery;
        };
        // Both spellings of a key at once is a file the load refuses, and
        // nothing says which one was meant.
        let value = |key: &str, alias: &str| match (document.get(key), document.get(alias)) {
            (Some(_), Some(_)) => None,
            (first, second) => first.or(second).cloned(),
        };
        let flag = |key: &str| document.get(key).and_then(toml::Value::as_bool) == Some(true);

        let tunnel_known = match document.get("wg_iface") {
            None => true,
            Some(name) => match name.as_str().filter(|name| !name.trim().is_empty()) {
                Some(name) => {
                    recovery.wg_iface = name.to_string();
                    true
                }
                None => false,
            },
        };
        let mut named = false;
        if let Some(wan) =
            value("wan_iface", "wan_ifaces").and_then(|value| de_wan_ifaces(value).ok())
        {
            recovery.wan_ifaces = wan;
            if recovery.check_wan_ifaces().is_err() {
                recovery.wan_ifaces.clear();
            } else if recovery.wan_iface_is_auto() {
                recovery.wan_ifaces = auto_uplinks.to_vec();
            } else {
                named = !recovery.wan_ifaces.is_empty();
            }
        }
        recovery.allow_dhcp_on_wan = flag("allow_dhcp_on_wan");
        recovery.allow_gateway_egress = flag("allow_gateway_egress");
        let address = match document.get("wg_address") {
            None => Some(recovery.wg_address.clone()),
            Some(address) => address.as_str().map(str::to_string),
        };
        if let Some(address) = &address {
            recovery.wg_address = address.clone();
        }
        let tunnel_network = address
            .as_deref()
            .is_some_and(|address| !address.trim().is_empty());
        // The same rule for the IPv6 prefix: absent, there is nothing to
        // compare with.
        let prefix = document
            .get("wg_address_v6")
            .map(|prefix| prefix.as_str().and_then(|text| text.parse().ok()));
        recovery.wg_address_v6 = prefix.flatten();
        // An address or a prefix that cannot be read leaves the rule without
        // its data: no source passes it.
        let unread = address.is_none() || (tunnel_network && prefix == Some(None));
        let declared: Vec<String> = document
            .get("allow_ssh_from")
            .and_then(|value| value.clone().try_into().ok())
            .unwrap_or_default();
        let (outside, inside): (Vec<String>, Vec<String>) =
            declared.into_iter().partition(|source| {
                !unread && recovery.check_ssh_source(tunnel_network, source).is_ok()
            });
        recovery.allow_ssh_from = outside;
        // What the load keeps too (ECA-73): sources the rule refuses stay when
        // no other SSH way in survives, as the only one there is.
        let finish = |mut recovery: Self| {
            if recovery.allow_ssh_from.is_empty() && recovery.admin_ifaces.is_empty() {
                recovery.allow_ssh_from = inside;
            }
            recovery
        };

        // The interfaces no administration opening may name.
        let uplinks = match uplink_like {
            _ if named => Some(recovery.wan_ifaces.clone()),
            Some(observed) => Some([recovery.wan_ifaces.as_slice(), observed].concat()),
            None => None,
        };
        let Some(uplinks) = uplinks.filter(|_| tunnel_known) else {
            return finish(recovery);
        };
        // The kernel's limit on a name (`IFNAMSIZ`), and no stray spaces: a
        // rule naming anything else matches nothing anyone meant.
        let nameable = |iface: &str| iface.len() <= 15 && iface.trim() == iface;
        let declared: Vec<String> = value("admin_ifaces", "admin_iface_extra")
            .and_then(|value| value.try_into().ok())
            .unwrap_or_default();
        recovery.admin_ifaces = declared
            .iter()
            .map(|iface| iface.trim())
            .filter(|iface| {
                nameable(iface) && recovery.check_admin_iface(0, iface, &uplinks).is_ok()
            })
            .map(str::to_string)
            .collect();
        recovery.nordvpn_meshnet = document
            .get("nordvpn_meshnet")
            .and_then(|value| value.clone().try_into::<NordvpnMeshnetConfig>().ok())
            .filter(|meshnet| {
                !recovery.wan_ifaces.is_empty()
                    && nameable(&meshnet.iface)
                    && recovery.check_meshnet_transport(meshnet, &uplinks).is_ok()
            })
            .map(|meshnet| NordvpnMeshnetConfig {
                iface: meshnet.iface,
                fwmark: meshnet.fwmark,
                peer_cidrs: Vec::new(),
                traffic_routing_peer_cidrs: Vec::new(),
                local_network_peer_cidrs: Vec::new(),
                inbound_tcp_ports: Vec::new(),
                inbound_udp_ports: Vec::new(),
                allow_icmp: false,
            });
        finish(recovery)
    }

    /// The interfaces a `network.toml`, however refused, names as overlays:
    /// a failed startup never removes one of them.
    pub fn overlay_ifaces_in_toml(raw: &str) -> Vec<String> {
        let Ok(document) = toml::from_str::<toml::Value>(raw) else {
            return Vec::new();
        };
        let mut overlays: Vec<String> = ["admin_ifaces", "admin_iface_extra"]
            .iter()
            .filter_map(|key| document.get(*key).and_then(toml::Value::as_array))
            .flatten()
            .filter_map(toml::Value::as_str)
            .map(|iface| iface.trim().to_string())
            .collect();
        if let Some(meshnet) = document.get("nordvpn_meshnet") {
            overlays.push(
                meshnet
                    .get("iface")
                    .and_then(toml::Value::as_str)
                    .map_or_else(
                        || NordvpnMeshnetConfig::default().iface,
                        |iface| iface.trim().to_string(),
                    ),
            );
        }
        overlays
    }

    /// Reads the raw text of `network.toml`, `None` when it does not exist.
    ///
    /// The text is `Zeroizing` because a legacy `network.toml` still carries
    /// the gateway identity in the clear, and a hand-edited one a static PSK:
    /// the parse buffer holds both (ADR-006 §5).
    fn read_file(path: &std::path::Path) -> Result<Option<zeroize::Zeroizing<String>>> {
        match std::fs::read_to_string(path).map(zeroize::Zeroizing::new) {
            Ok(raw) => Ok(Some(raw)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(HeliosError::Config(format!(
                "reading {}: {e}",
                path.display()
            ))),
        }
    }

    /// Reads and validates the text of `network.toml`: what [`Self::load`]
    /// does once the file is read.
    fn from_toml(raw: &str) -> Result<Self> {
        // Looked at before the typed parse, so a legacy file gets a message
        // that names the peers instead of a serde error on an unknown value.
        let refused = |e: toml::de::Error| {
            HeliosError::Config(crate::error::toml_error_without_content(raw, &e))
        };
        let document: toml::Value = toml::from_str(raw).map_err(refused)?;
        let legacy = legacy_classic_peer_names(&document);
        if !legacy.is_empty() {
            return Err(HeliosError::Config(format!(
                "peer(s) {} still set minimum_key_negotiation_mode = \"classic\", which is \
                 no longer a protection mode; heliosd rewrites network.toml at startup \
                 (no floor for a peer without a PQ identity, ml_kem otherwise)",
                legacy.join(", ")
            )));
        }
        let mut config: Self = toml::from_str(raw).map_err(refused)?;
        config.set_aside_ssh_sources_inside_tunnel();
        config.validate()?;
        config.check_static_psk_shape()?;
        Ok(config)
    }

    /// Rewrites the legacy `minimum_key_negotiation_mode = "classic"` of a
    /// `network.toml` written before v5 dropped that value.
    ///
    /// A peer without a PQ identity was a plain WireGuard peer: its floor is
    /// removed. A peer with one is raised to `ml_kem`, the v5 admission
    /// default — including one written with no floor at all, which took
    /// `classic` by default then. Nothing else is changed, and a file with nothing to migrate is
    /// not written at all. Only the file's values are rewritten, not its layout:
    /// the TOML is re-serialized from its parsed form.
    ///
    /// Run by heliosd before its first load, so the typed load never sees the
    /// legacy value. A missing file is an empty migration.
    pub fn migrate_legacy_classic_floor() -> Result<Vec<LegacyFloorMigration>> {
        let path = Self::path();
        // A file with nothing to migrate is not written, and waits for nobody.
        if Self::migrated_floors(&path)?.is_none() {
            return Ok(Vec::new());
        }
        let _lock = Self::lock()?;
        let Some((document, migrated)) = Self::migrated_floors(&path)? else {
            return Ok(Vec::new());
        };
        Self::write_document(&path, &document)?;
        Ok(migrated)
    }

    /// The migrated document of `path` and what changed in it, `None` when
    /// there is nothing to write.
    fn migrated_floors(
        path: &std::path::Path,
    ) -> Result<Option<(toml::Value, Vec<LegacyFloorMigration>)>> {
        let Some(raw) = Self::read_file(path)? else {
            return Ok(None);
        };
        let mut document: toml::Value = toml::from_str(&raw)
            .map_err(|e| HeliosError::Config(crate::error::toml_error_without_content(&raw, &e)))?;
        let mut migrated = Vec::new();
        if let Some(peers) = document
            .get_mut("peers")
            .and_then(toml::Value::as_array_mut)
        {
            for (index, peer) in peers.iter_mut().enumerate() {
                let Some(peer) = peer.as_table_mut() else {
                    continue;
                };
                // A PQ peer written without a floor took `classic` by default
                // before v5: the same legacy value, only implicit.
                let legacy = match peer.get(MINIMUM_MODE_KEY) {
                    Some(mode) => mode.as_str() == Some(LEGACY_CLASSIC_MODE),
                    None => peer.contains_key(PQ_IDENTITY_KEY),
                };
                if !legacy {
                    continue;
                }
                // Logged before the file is validated: a name that cannot be
                // repeated is replaced by the position.
                let name = peer.get("name").and_then(toml::Value::as_str);
                let name = name
                    .and_then(quotable_name)
                    .map_or_else(|| entry_label("peers", index, ""), str::to_string);
                let floor = if peer.contains_key(PQ_IDENTITY_KEY) {
                    let floor = crate::key_negotiation::ProtectionMode::MlKem;
                    peer.insert(
                        MINIMUM_MODE_KEY.into(),
                        toml::Value::String("ml_kem".into()),
                    );
                    Some(floor)
                } else {
                    peer.remove(MINIMUM_MODE_KEY);
                    None
                };
                migrated.push(LegacyFloorMigration { peer: name, floor });
            }
        }
        Ok((!migrated.is_empty()).then_some((document, migrated)))
    }

    /// Takes the peer named `name` out of `network.toml`, editing the document
    /// on disk. `None`, with nothing written, when the file holds no such peer.
    ///
    /// Only the TOML syntax is required: a revocation is not held back by a
    /// file [`Self::load`] refuses for another reason, and the refusal is
    /// reported in [`DiskRemoval::still_refused`]. Every other value is kept,
    /// the other peers' PSKs and a plaintext identity included.
    ///
    /// Waits for the lock of `network.toml` and for nothing else, never for the
    /// static-PSK table, and past the bound writes without it
    /// ([`Self::lock_for_revocation`]). Errors never quote the file.
    pub fn remove_peer_on_disk(name: &str) -> Result<Option<DiskRemoval>> {
        let path = Self::path();
        // No file, no lock to create beside it. A path that cannot be looked at
        // goes on to the read, which says why.
        if matches!(path.try_exists(), Ok(false)) {
            return Ok(None);
        }
        // Held until the return.
        let (_lock, unlocked) = Self::lock_for_revocation();
        let Some(raw) = Self::read_file(&path)? else {
            return Ok(None);
        };
        let mut document: toml::Value = toml::from_str(&raw).map_err(|e| {
            let refusal = crate::error::toml_error_without_content(&raw, &e);
            HeliosError::Config(format!("parsing {}: {refusal}", path.display()))
        })?;
        let identity = canonical_private_key(
            document
                .get("wg_private_key")
                .and_then(toml::Value::as_str)
                .unwrap_or_default(),
        );
        let Some(peers) = document
            .get_mut("peers")
            .and_then(toml::Value::as_array_mut)
        else {
            return Ok(None);
        };
        let named = |peer: &toml::Value| {
            peer.get("name")
                .and_then(toml::Value::as_str)
                .is_some_and(|written| written.trim() == name.trim())
        };
        let Some(index) = peers.iter().position(named) else {
            return Ok(None);
        };
        let written_name = |peer: &toml::Value| {
            peer.get("name")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let first = peers.remove(index);
        let mut removed = vec![written_name(&first)];
        // An empty key is nobody's identity.
        let public_key = written_public_key(&first).filter(|key| !key.is_empty());
        // Every entry of that key goes: one left behind would keep it admitted.
        if let Some(key) = &public_key {
            peers.retain(|peer| {
                let same = written_public_key(peer).as_ref() == Some(key);
                if same {
                    removed.push(written_name(peer));
                }
                !same
            });
        }
        let namesake_remains = peers.iter().any(named);
        Self::write_document(&path, &document)?;
        let still_refused = Self::load().err().map(|error| error.to_string());
        Ok(Some(DiskRemoval {
            removed,
            namesake_remains,
            public_key,
            identity,
            still_refused,
            unlocked,
        }))
    }

    /// Replaces `network.toml` with an edited document, atomically.
    fn write_document(path: &std::path::Path, document: &toml::Value) -> Result<()> {
        // Same reason as the read buffer: the file may carry secrets.
        let rewritten = zeroize::Zeroizing::new(
            toml::to_string_pretty(document).map_err(|e| HeliosError::Config(e.to_string()))?,
        );
        if let Some(parent) = path.parent() {
            crate::private_file::create_private_dir(parent)
                .map_err(|e| HeliosError::Config(format!("creating directory: {e}")))?;
        }
        crate::private_file::write_private_atomic(path, rewritten.as_bytes())
            .map_err(|e| HeliosError::Config(format!("private atomic write: {e}")))
    }

    /// Takes the lock of `network.toml`, blocking for at most
    /// [`crate::file_lock::LOCK_WAIT`]. A writer that builds the file from
    /// what it reads takes it before reading.
    pub fn lock() -> Result<NetworkConfigLock> {
        let path = Self::path();
        let lock = FileLock::acquire(&path)
            .map_err(|e| HeliosError::Config(format!("locking {}: {e}", path.display())))?;
        Ok(NetworkConfigLock {
            path,
            _lock: Some(lock),
        })
    }

    /// [`Self::lock`] without waiting; `None` when another writer holds it.
    pub fn try_lock() -> Result<Option<NetworkConfigLock>> {
        let path = Self::path();
        let lock = FileLock::try_acquire(&path)
            .map_err(|e| HeliosError::Config(format!("locking {}: {e}", path.display())))?;
        Ok(lock.map(|lock| NetworkConfigLock {
            path,
            _lock: Some(lock),
        }))
    }

    /// [`Self::lock`] for a revocation, which no other writer may hold back:
    /// without the lock, the write goes on all the same, and the error says
    /// why it is unordered. The holder may then write the revoked peer back,
    /// so the caller reports it. No other write may use this.
    pub fn lock_for_revocation() -> (NetworkConfigLock, Option<String>) {
        match Self::lock() {
            Ok(lock) => (lock, None),
            Err(error) => (
                NetworkConfigLock {
                    path: Self::path(),
                    _lock: None,
                },
                Some(error.to_string()),
            ),
        }
    }

    /// Persists an already public network config atomically (rename).
    ///
    /// Secret-bearing runtime state is refused rather than silently redacted:
    /// an offline caller cannot know whether a plaintext gateway identity is a
    /// disposable development key or the only copy of a legacy identity.
    ///
    /// Like the three writes below, it takes the lock itself: a caller that
    /// holds it uses the method of [`NetworkConfigLock`].
    pub fn save(&self) -> Result<()> {
        self.refuse_runtime_secrets()?;
        Self::lock()?.save(self)
    }

    /// Persists the allow-listed public projection of runtime configuration.
    ///
    /// This is the daemon path: its gateway identity already lives in the TPM
    /// vault and peer PSKs are runtime-only material.
    pub fn save_redacted(&self) -> Result<()> {
        Self::lock()?.save_redacted(self)
    }

    /// Persists a development configuration, including its simulated gateway
    /// identity but still excluding every peer PSK.
    ///
    /// A dry-run has no TPM vault, so its disposable identity has no other
    /// durable home. The separate name keeps that exception explicit at each
    /// call site; production code must use [`Self::save`].
    pub fn save_for_development(&self) -> Result<()> {
        Self::lock()?.save_for_development(self)
    }

    /// Rewrites a configuration while preserving the plaintext gateway
    /// identity it already contained and excluding every peer PSK.
    ///
    /// This narrow compatibility path, taken by the adoption of static PSKs
    /// and by `heliosd peer add`, prevents an in-place rewrite from deleting
    /// the gateway's only identity before it has been sealed. New production
    /// writes must use [`Self::save`] or [`Self::save_redacted`].
    pub fn save_preserving_legacy_identity(&self) -> Result<()> {
        Self::lock()?.save_preserving_legacy_identity(self)
    }

    fn refuse_runtime_secrets(&self) -> Result<()> {
        if !self.wg_private_key.is_empty()
            || self.peers.iter().any(|peer| peer.preshared_key.is_some())
        {
            return Err(HeliosError::Config(
                "refusing to persist runtime secrets through NetworkConfig::save".into(),
            ));
        }
        Ok(())
    }

    /// Makes a second, independent copy of the whole configuration.
    ///
    /// Replaces the `Clone` derive. The name is the point: this copy carries
    /// the gateway identity and every peer PSK, so each call site is a place
    /// to justify in review — exactly like [`SecretString::duplicate`], whose
    /// reasoning this follows (ADR-006 §5).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            wan_ifaces: self.wan_ifaces.clone(),
            lan_ifaces: self.lan_ifaces.clone(),
            allow_ssh_from: self.allow_ssh_from.clone(),
            ssh_sources_set_aside: self.ssh_sources_set_aside.clone(),
            ssh_sources_kept_in_tunnel: self.ssh_sources_kept_in_tunnel.clone(),
            admin_ifaces: self.admin_ifaces.clone(),
            allow_dhcp_on_wan: self.allow_dhcp_on_wan,
            allow_client_internet: self.allow_client_internet,
            client_dns: self.client_dns.clone(),
            allow_tunnel_icmp: self.allow_tunnel_icmp,
            allow_gateway_egress: self.allow_gateway_egress,
            allow_ssh_over_tunnel: self.allow_ssh_over_tunnel,
            iperf_port: self.iperf_port,
            admin_iface: self.admin_iface.clone(),
            split_tunnel_cidrs: self.split_tunnel_cidrs.clone(),
            nordvpn_meshnet: self.nordvpn_meshnet.clone(),
            local_services: self.local_services.clone(),
            wg_iface: self.wg_iface.clone(),
            wg_private_key: self.wg_private_key.duplicate(),
            wg_address: self.wg_address.clone(),
            wg_address_v6: self.wg_address_v6,
            wg_listen_port: self.wg_listen_port,
            key_negotiation_port: self.key_negotiation_port,
            enrolment_port: self.enrolment_port,
            enrolment_door: self.enrolment_door,
            enrolment_served: self.enrolment_served,
            peers: self.peers.iter().map(WgPeer::duplicate).collect(),
            static_peer_addrs: self.static_peer_addrs.clone(),
            escrow_public_key: self.escrow_public_key.clone(),
        }
    }

    /// Restores what a configuration coming from outside the daemon cannot
    /// carry.
    ///
    /// Two sources feed the running configuration, and **neither** holds the
    /// runtime secrets: `GET /api/network` redacts them by design, and
    /// `network.toml` is written without them for the same reason — the
    /// WireGuard private key lives sealed in the TPM vault and the
    /// post-quantum PSKs are renegotiated on each enrollment. Applying either
    /// as-is would erase both: the gateway would lose the identity it brings
    /// its interface up with, and every peer would keep a PSK slot filled on
    /// one side only — which fails every handshake, with no recovery channel.
    ///
    /// The anti-downgrade floor is treated the same way, for the same reason:
    /// it only ever goes up. Reloading a file must not become the way to
    /// lower it.
    ///
    /// [`Self::WAN_IFACE_AUTO`] is a third case, and the same shape: the file
    /// states an intent, the daemon resolved it against the kernel at startup,
    /// and the resolved name is not written back. Letting the marker through a
    /// reload would rebuild the ruleset around an interface literally named
    /// `auto` — every egress rule and the masquerade bound to a device that
    /// does not exist, which is a gateway that drops its own traffic. Nor is it
    /// re-resolved here: the daemon's uplink watcher owns following the
    /// kernel, through the orchestrator, and the list adopted is the one it
    /// last applied.
    ///
    /// Everything else — the peer list itself, addresses, flags, ports —
    /// comes from the incoming configuration. That is the point: this is how
    /// a peer admitted on the console reaches the running gateway. Peers'
    /// `address_v6` are among them: public, they come from the file, and a
    /// peer whose line was removed loses its IPv6 VIP. `wg_address_v6` is not
    /// adopted either; a change of it is refused by [`Self::check_hot_reload`].
    pub fn adopt_runtime_secrets_from(&mut self, current: &Self) {
        if self.wan_iface_is_auto() && !current.wan_iface_is_auto() {
            self.wan_ifaces.clone_from(&current.wan_ifaces);
        }
        if self.wg_private_key.is_empty() {
            self.wg_private_key = current.wg_private_key.duplicate();
        }
        if self.key_negotiation_port.is_none() {
            self.key_negotiation_port = current.key_negotiation_port;
        }
        // Runtime state: no file and no request body carries it.
        self.enrolment_served = current.enrolment_served;
        for peer in &mut self.peers {
            let Some(known) = current
                .peers
                .iter()
                .find(|known| known.public_key == peer.public_key)
            else {
                continue;
            };
            if peer.preshared_key.is_none() {
                peer.preshared_key = known.preshared_key.as_ref().map(SecretString::duplicate);
            }
            peer.adopt_negotiation_trust_from(known);
        }
    }

    /// Whether applying this configuration to `running` would change nothing,
    /// what only the daemon decides left aside: the secrets, a floor it raised,
    /// and the uplinks it follows, which the file may name as they once were.
    pub fn declares_the_same_as(&self, running: &Self) -> bool {
        let mut declared = self.without_secrets();
        declared.wan_ifaces.clone_from(&running.wan_ifaces);
        declared.adopt_runtime_secrets_from(running);
        declared == *running
    }

    /// A digest of everything this configuration declares, the gateway
    /// identity and the PSKs left out: it is taken over what the file would
    /// hold, so a field added later counts as soon as it is persisted.
    pub fn declared_fingerprint(&self) -> Result<crate::certificates::encoding::Fingerprint> {
        let declared = toml::to_string(&PersistedNetworkConfig::new(self, false))
            .map_err(|e| HeliosError::Config(e.to_string()))?;
        Ok(crate::certificates::encoding::Fingerprint::of(
            declared.as_bytes(),
        ))
    }

    /// A copy without the gateway identity nor any PSK.
    #[must_use]
    pub fn without_secrets(&self) -> Self {
        let mut public = self.duplicate();
        public.wg_private_key = SecretString::default();
        for peer in &mut public.peers {
            peer.preshared_key = None;
        }
        public
    }

    /// The admission pins and mode floor part of
    /// [`Self::adopt_runtime_secrets_from`], PSKs and keys left alone: a
    /// publication built before `current` raised them must not lower them.
    pub fn adopt_negotiation_trust_from(&mut self, current: &Self) {
        for peer in &mut self.peers {
            if let Some(known) = current
                .peers
                .iter()
                .find(|known| known.public_key == peer.public_key)
            {
                peer.adopt_negotiation_trust_from(known);
            }
        }
    }

    /// Validates the identity table used by the API to attach a request's
    /// source address to the WireGuard peer that sent it.
    ///
    /// A broad or duplicated VIP would make administrator authorization
    /// ambiguous. Helios clients therefore exclusively use a `/32` host IPv4,
    /// consistent with their WireGuard `AllowedIPs`.
    pub fn validate_peer_identities(&self) -> Result<()> {
        let mut addresses = HashSet::new();
        let mut public_keys = HashSet::new();
        // §3.3: each client TLS and PQ fingerprint belongs to one peer only,
        // which is what makes the mTLS resolution towards a peer total.
        let mut tls_owners = std::collections::HashMap::new();
        let mut pq_owners = std::collections::HashMap::new();
        for (index, peer) in self.peers.iter().enumerate() {
            let entry = entry_label("peers", index, &peer.name);
            let (host, prefix) = peer.address.split_once('/').ok_or_else(|| {
                HeliosError::Config(format!(
                    "{entry}: VIP without /32 prefix: {}",
                    value_length(&peer.address)
                ))
            })?;
            if prefix != "32" || host.parse::<Ipv4Addr>().is_err() {
                return Err(HeliosError::Config(format!(
                    "{entry}: invalid VIP, a /32 IPv4 is required: {}",
                    shown_cidr(&peer.address)
                )));
            }
            if !addresses.insert(host.to_string()) {
                return Err(HeliosError::Config(format!(
                    "duplicate VIP in the peer table: {host}/32"
                )));
            }
            if !public_keys.insert(peer.public_key.as_str()) {
                return Err(HeliosError::Config(format!(
                    "{entry}: duplicate WireGuard public key"
                )));
            }
            if peer.admission_id.as_deref().is_some_and(|id| {
                id.len() != ADMISSION_ID_CHARS
                    || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            }) {
                return Err(HeliosError::Config(format!(
                    "{entry}: invalid admission_id, {ADMISSION_ID_CHARS} lowercase hexadecimal \
                     characters are required"
                )));
            }
            let tls_identity = peer.key_negotiation_certificate_sha256.as_deref();
            let pq_identity = peer.key_negotiation_pq_certificate_sha256.as_deref();
            if tls_identity.is_some() != pq_identity.is_some() {
                return Err(HeliosError::Config(format!(
                    "{entry}: incomplete TLS/PQ key-negotiation identity"
                )));
            }
            for fingerprint in [tls_identity, pq_identity].into_iter().flatten() {
                crate::key_negotiation::validate_certificate_fingerprint(fingerprint).map_err(
                    |_| {
                        HeliosError::Config(format!(
                            "{entry}: invalid key-negotiation certificate fingerprint"
                        ))
                    },
                )?;
            }
            for (kind, fingerprint, owners) in [
                ("TLS", tls_identity, &mut tls_owners),
                ("PQ", pq_identity, &mut pq_owners),
            ] {
                let Some(fingerprint) = fingerprint else {
                    continue;
                };
                // The keys of a refused table are never repeated: entries are
                // designated by position.
                if let Some((owner, owner_name)) =
                    owners.insert(fingerprint.trim(), (index, peer.name.as_str()))
                {
                    return Err(HeliosError::Config(format!(
                        "duplicate {kind} key-negotiation certificate fingerprint: {} and {entry} \
                         share it",
                        entry_label("peers", owner, owner_name)
                    )));
                }
            }
            // A floor and a PQ identity come together: a floor without the
            // identity cannot be met, and an identity without a floor would
            // negotiate with no minimum.
            match (peer.minimum_key_negotiation_mode, pq_identity) {
                (Some(_), None) => {
                    return Err(HeliosError::Config(format!(
                        "{entry}: requires a PQ key-negotiation identity for its security floor"
                    )));
                }
                (None, Some(_)) => {
                    return Err(HeliosError::Config(format!(
                        "{entry}: has a PQ key-negotiation identity but no security floor"
                    )));
                }
                _ => {}
            }
            // A negotiated peer without keep-alives silently loses both
            // liveness mechanisms of v5: the gateway would never reclaim its
            // slot, and the client would never notice a gateway restart. The
            // failure only shows the day something falls over, so it is
            // refused here — at load and at every hot reload — rather than
            // documented as an operator responsibility.
            if pq_identity.is_some() && peer.persistent_keepalive_secs == 0 {
                return Err(HeliosError::Config(format!(
                    "{entry}: negotiates its PSK but has persistent_keepalive_secs = 0; \
                     liveness is read from the data plane and needs handshakes to read"
                )));
            }
        }
        Ok(())
    }

    /// Validates the peers' IPv6 VIPs against the gateway's tunnel prefix
    /// (`ADRESSAGE-IPV6.md` §5.2).
    ///
    /// The shape — one host, `/128` — is the type's: a broader `address_v6`
    /// is refused when the file is read and never reaches this point. What
    /// is checked here depends on the gateway or on the other peers: a prefix
    /// to belong to, an address inside it that is neither the gateway's
    /// `::1` nor an excluded identifier (§3.2), and no two peers on the same
    /// address. A duplicate is refused, never renumbered (§3 bis.2, rule 5).
    ///
    /// Kept apart from [`Self::validate_peer_identities`]: that table is the
    /// one the API resolves callers from, and the IPv6 VIP is not an identity
    /// source (§2.6).
    fn validate_peer_vips_v6(&self) -> Result<()> {
        let mut owners: HashMap<Ipv6Addr, (usize, &str)> = HashMap::new();
        for (index, peer) in self.peers.iter().enumerate() {
            let entry = entry_label("peers", index, &peer.name);
            let Some(vip) = peer.address_v6 else {
                continue;
            };
            let Some(prefix) = &self.wg_address_v6 else {
                return Err(HeliosError::Config(format!(
                    "{entry}: address_v6 {} is declared but wg_address_v6 is absent: {}",
                    format_vip_v6(vip),
                    AddressError::V6WithoutTunnelPrefix(vip)
                )));
            };
            prefix.check_peer_vip(vip).map_err(|error| {
                HeliosError::Config(format!(
                    "{entry}: address_v6 {} is refused under wg_address_v6 {prefix}: {error}",
                    format_vip_v6(vip)
                ))
            })?;
            if let Some((owner, owner_name)) = owners.insert(vip, (index, &peer.name)) {
                return Err(HeliosError::Config(format!(
                    "duplicate address_v6 in the peer table: {} is declared by {} and by {entry}",
                    format_vip_v6(vip),
                    entry_label("peers", owner, owner_name)
                )));
            }
        }
        Ok(())
    }

    /// Refuses to apply live what only a restart may change
    /// (`ADRESSAGE-IPV6.md` §5.4).
    ///
    /// `self` is the incoming configuration, `running` the one in force. The
    /// tunnel prefix is the one value checked: changing it renumbers every
    /// peer's IPv6 VIP, which the running data plane cannot do under itself.
    /// A refusal concerns the **whole** incoming configuration — keeping the
    /// old prefix while taking the new peers would pair peers renumbered into
    /// the new prefix with a gateway still in the old one, a state
    /// [`Self::validate`] refuses. A `network.toml` that carries the change
    /// stays as written and applies at the next start.
    ///
    /// Peers' `address_v6` are not concerned: they reload live, like the
    /// rest of the peer table.
    pub fn check_hot_reload(&self, running: &Self) -> Result<()> {
        if self.wg_address_v6 == running.wg_address_v6 {
            return Ok(());
        }
        let describe = |prefix: Option<TunnelPrefixV6>| {
            prefix.map_or_else(|| "absent".to_string(), |prefix| prefix.to_string())
        };
        Err(HeliosError::Config(format!(
            "wg_address_v6 changes from {} to {}: the tunnel prefix is applied at startup only, \
             restart heliosd to apply it; the running configuration is kept until then",
            describe(running.wg_address_v6),
            describe(self.wg_address_v6)
        )))
    }

    /// The resolver proposal for this configuration: nothing when clients may
    /// not reach the Internet, otherwise the configured list or the default.
    pub fn client_dns_proposal(&self) -> crate::client_dns::ClientDnsProposal {
        let servers = if !self.allow_client_internet {
            Vec::new()
        } else {
            self.client_dns
                .clone()
                .unwrap_or_else(|| crate::client_dns::DEFAULT_CLIENT_DNS.to_vec())
        };
        crate::client_dns::ClientDnsProposal { servers }
    }

    /// Validates relationships that cannot be expressed by serde defaults.
    pub fn validate(&self) -> Result<()> {
        self.validate_peer_identities()?;
        self.validate_peer_vips_v6()?;
        self.validate_local_services()?;
        if let Some(servers) = &self.client_dns {
            crate::client_dns::validate_resolvers(servers)
                .map_err(|error| HeliosError::Config(format!("client_dns: {error}")))?;
        }
        self.check_wan_ifaces()?;
        for (index, iface) in self.admin_ifaces.iter().enumerate() {
            self.check_admin_iface(index, iface, &self.wan_ifaces)?;
        }
        // A source the load kept is spared only while it is still the only SSH
        // way in: beside another one, the load would set it aside (ECA-73).
        let only_way_in = self.admin_ifaces.is_empty()
            && self
                .allow_ssh_from
                .iter()
                .all(|source| self.ssh_sources_kept_in_tunnel.contains(source));
        for source in &self.allow_ssh_from {
            if !(only_way_in && self.ssh_sources_kept_in_tunnel.contains(source)) {
                self.check_ssh_source(self.tunnel_network_known(), source)?;
            }
        }
        if let Some(port) = self.key_negotiation_port {
            if port == 0 {
                return Err(HeliosError::Config(
                    "key_negotiation_port must not be zero".into(),
                ));
            }
            if port == self.wg_listen_port {
                return Err(HeliosError::Config(
                    "key_negotiation_port and wg_listen_port must be distinct".into(),
                ));
            }
            if port == SPEEDTEST_PORT {
                return Err(HeliosError::Config(format!(
                    "key_negotiation_port and the built-in speedtest port ({SPEEDTEST_PORT}) must be distinct"
                )));
            }
        }
        if let Some(port) = self.enrolment_port {
            if port == 0
                || port == self.wg_listen_port
                || Some(port) == self.key_negotiation_port
                || port == SPEEDTEST_PORT
            {
                return Err(HeliosError::Config(
                    "enrolment_port must be non-zero and distinct from wg_listen_port, \
                     key_negotiation_port and the built-in speedtest port"
                        .into(),
                ));
            }
        }
        if self.wg_listen_port == SPEEDTEST_PORT {
            return Err(HeliosError::Config(format!(
                "wg_listen_port and the built-in speedtest port ({SPEEDTEST_PORT}) must be distinct"
            )));
        }
        if self.iperf_port == Some(SPEEDTEST_PORT) {
            return Err(HeliosError::Config(format!(
                "iperf_port and the built-in speedtest port ({SPEEDTEST_PORT}) must be distinct"
            )));
        }
        if let Some(meshnet) = &self.nordvpn_meshnet {
            self.check_meshnet_transport(meshnet, &self.wan_ifaces)?;
            if meshnet.peer_cidrs.is_empty() {
                return Err(HeliosError::Config(
                    "nordvpn_meshnet.peer_cidrs must name at least one Meshnet peer or network"
                        .into(),
                ));
            }
            for (index, peer) in meshnet.peer_cidrs.iter().enumerate() {
                if !valid_ipv4_cidr(peer) {
                    return Err(HeliosError::Config(format!(
                        "invalid nordvpn_meshnet peer CIDR at nordvpn_meshnet.peer_cidrs[{index}]: \
                         {}",
                        shown_cidr(peer)
                    )));
                }
            }
            for (permission, key, peers) in [
                (
                    "traffic routing",
                    "traffic_routing_peer_cidrs",
                    &meshnet.traffic_routing_peer_cidrs,
                ),
                (
                    "local network access",
                    "local_network_peer_cidrs",
                    &meshnet.local_network_peer_cidrs,
                ),
            ] {
                for (index, peer) in peers.iter().enumerate() {
                    if !valid_ipv4_cidr(peer) {
                        return Err(HeliosError::Config(format!(
                            "invalid nordvpn_meshnet {permission} peer CIDR at \
                             nordvpn_meshnet.{key}[{index}]: {}",
                            shown_cidr(peer)
                        )));
                    }
                    if !meshnet.peer_cidrs.contains(peer) {
                        return Err(HeliosError::Config(format!(
                            "nordvpn_meshnet {permission} peer `{peer}` must also appear in peer_cidrs"
                        )));
                    }
                }
                let unique: HashSet<_> = peers.iter().collect();
                if unique.len() != peers.len() {
                    return Err(HeliosError::Config(format!(
                        "nordvpn_meshnet {permission} peer CIDRs must not contain duplicates"
                    )));
                }
            }
            for peer in &meshnet.local_network_peer_cidrs {
                if !meshnet.traffic_routing_peer_cidrs.contains(peer) {
                    return Err(HeliosError::Config(format!(
                        "nordvpn_meshnet local network peer `{peer}` must also have traffic routing permission"
                    )));
                }
            }
            for (protocol, ports) in [
                ("TCP", &meshnet.inbound_tcp_ports),
                ("UDP", &meshnet.inbound_udp_ports),
            ] {
                if ports.contains(&0) {
                    return Err(HeliosError::Config(format!(
                        "nordvpn_meshnet inbound {protocol} ports must not contain zero"
                    )));
                }
                if protocol == "TCP" && ports.contains(&API_PORT) {
                    return Err(HeliosError::Config(format!(
                        "nordvpn_meshnet must not expose the Helios administration API port {API_PORT}"
                    )));
                }
                let unique: HashSet<_> = ports.iter().collect();
                if unique.len() != ports.len() {
                    return Err(HeliosError::Config(format!(
                        "nordvpn_meshnet inbound {protocol} ports must not contain duplicates"
                    )));
                }
            }
        }
        self.check_wireguard_shape()
    }

    /// Refuses a peer key or a `wg_address` the data plane would refuse.
    /// Past this point such a value fails the installation of **every** peer,
    /// and the gateway with it. No value is quoted: any of them may be a
    /// secret written on the wrong line.
    ///
    /// `wg_private_key` and the static PSKs are not judged here: a running
    /// configuration holds those of the sealed vault and table, and what a
    /// file carries in their place may never be read. See
    /// [`Self::check_private_key_shape`] and
    /// [`Self::check_static_psk_shape`].
    fn check_wireguard_shape(&self) -> Result<()> {
        let address = self.wg_address.as_str();
        if !readable_wg_address(address) {
            return Err(HeliosError::Config(format!(
                "wg_address: not an IPv4 address with an optional prefix length, {}",
                value_length(address)
            )));
        }
        for (index, peer) in self.peers.iter().enumerate() {
            if crate::wg::read_backend_key(&peer.public_key).is_none() {
                return Err(HeliosError::Config(format!(
                    "{}: public_key is {NOT_A_KEY}, {}",
                    entry_label("peers", index, &peer.name),
                    value_length(&peer.public_key)
                )));
            }
        }
        Ok(())
    }

    /// Refuses a `wg_private_key` that is no key. Empty is accepted: the
    /// identity is sealed, or there is none yet. It is trimmed, as the daemon
    /// trims the plaintext one before using it.
    ///
    /// For a key a caller **supplies**, not part of [`Self::validate`]: with a
    /// sealed identity the file's value is never read, and refusing it would
    /// stop a working gateway.
    pub fn check_private_key_shape(&self) -> Result<()> {
        let private = self.wg_private_key.expose().trim();
        if !private.is_empty() && crate::wg::read_backend_key(private).is_none() {
            return Err(HeliosError::Config(format!(
                "wg_private_key: {NOT_A_KEY}, {}",
                value_length(private)
            )));
        }
        Ok(())
    }

    /// Refuses a static PSK the data plane would refuse when it installs the
    /// peers (V5 spec §9.1). A blank one is no PSK.
    ///
    /// For the PSKs a file or a request **supplies**, not part of
    /// [`Self::validate`]: a write judges the running configuration, and no
    /// PSK held in memory may hold back a revocation.
    pub fn check_static_psk_shape(&self) -> Result<()> {
        for (index, peer) in self.peers.iter().enumerate() {
            let Some(psk) = peer.preshared_key.as_ref().map(SecretString::expose) else {
                continue;
            };
            if !psk.trim().is_empty() && crate::wg::read_backend_key(psk).is_none() {
                return Err(HeliosError::Config(format!(
                    "peers[{index}].preshared_key: {NOT_A_KEY}, {}",
                    value_length(psk)
                )));
            }
        }
        Ok(())
    }

    /// The rules of `wan_iface`, shared with [`Self::recovery_from_toml`].
    fn check_wan_ifaces(&self) -> Result<()> {
        // `auto` means « enumerate them all », so it cannot sit beside a name:
        // the two readings — « these, plus whatever you find » and « just
        // these » — differ, and a firewall built on the wrong one is a gateway
        // that drops traffic it was told to pass.
        if self.mentions_auto() && !self.wan_iface_is_auto() {
            return Err(HeliosError::Config(
                "wan_iface: « auto » stands alone, it does not combine with an interface name"
                    .into(),
            ));
        }
        if self.wan_ifaces.iter().any(|iface| iface.trim().is_empty()) {
            return Err(HeliosError::Config(
                "wan_iface: an empty interface name matches nothing and silently drops the \
                 traffic it was meant to pass"
                    .into(),
            ));
        }
        Ok(())
    }

    /// The rules of one `admin_ifaces` entry against the uplinks `wan_ifaces`,
    /// shared with [`Self::recovery_from_toml`].
    fn check_admin_iface(&self, index: usize, iface: &str, wan_ifaces: &[String]) -> Result<()> {
        let iface = iface.trim();
        if iface.is_empty() {
            return Err(HeliosError::Config(
                "admin_ifaces: an empty interface name matches nothing, and an administration \
                 opening that matches nothing is a lockout waiting for the next restart"
                    .into(),
            ));
        }
        if iface == self.wg_iface.trim() {
            return Err(HeliosError::Config(format!(
                "admin_ifaces[{index}]: {} is the Helios tunnel interface — SSH through the \
                 tunnel is allow_ssh_over_tunnel, which is opted into deliberately",
                shown_iface(iface)
            )));
        }
        if wan_ifaces.iter().any(|wan| wan.trim() == iface) {
            return Err(HeliosError::Config(format!(
                "admin_ifaces[{index}]: {} is a WAN interface — that would expose SSH to the \
                 Internet, not to an out-of-band overlay",
                shown_iface(iface)
            )));
        }
        Ok(())
    }

    /// The rule of one `allow_ssh_from` source, shared with
    /// [`Self::recovery_from_toml`]. `tunnel_ready` tells whether the file
    /// being judged names its tunnel network.
    fn check_ssh_source(&self, tunnel_ready: bool, source: &str) -> Result<()> {
        // The lockout this catches: a deployment run *through* the Helios
        // tunnel reads its own source address — a peer VIP — and pins SSH to
        // it. The rule then survives only as long as the tunnel does, so the
        // next restart of `heliosd` takes remote access down with it, and the
        // one interface that could let the operator back in is the one that
        // just went away. `admin_ifaces` is the shape that survives.
        if !tunnel_ready {
            return Ok(());
        }
        let prefix = self.wg_address_v6.map(|prefix| prefix.to_string());
        let networks = [Some(self.wg_address.clone()), prefix];
        let inside = |network: &String| Self::cidr_contains(network, source);
        if let Some(network) = networks.into_iter().flatten().find(inside) {
            return Err(HeliosError::Config(format!(
                "allow_ssh_from: {source} is inside the Helios tunnel network {network} — it \
                 only matches while the tunnel is up, so it cannot be the way back in \
                 when it is down. Use allow_ssh_over_tunnel for access through the \
                 tunnel, or admin_ifaces for an out-of-band overlay."
            )));
        }
        Ok(())
    }

    /// Whether the file names a tunnel network the SSH sources are compared
    /// with. The key is not looked at: sealed, it is absent from the file and
    /// the tunnel still comes up (ECA-73).
    fn tunnel_network_known(&self) -> bool {
        !self.wg_address.trim().is_empty()
    }

    /// What the load does with a source of `allow_ssh_from` inside the tunnel
    /// network, which a file written before the rule held may carry (ECA-73).
    ///
    /// Each one is set aside, into [`Self::ssh_sources_set_aside`], so that
    /// the gateway still starts. They are kept, into
    /// [`Self::ssh_sources_kept_in_tunnel`], only when no other SSH way in is
    /// left, no other source and no `admin_ifaces`: closing them would shut the
    /// only door there is, which is worse than a door that may close with the
    /// tunnel.
    fn set_aside_ssh_sources_inside_tunnel(&mut self) {
        let known = self.tunnel_network_known();
        let (inside, outside): (Vec<String>, Vec<String>) =
            std::mem::take(&mut self.allow_ssh_from)
                .into_iter()
                .partition(|source| self.check_ssh_source(known, source).is_err());
        if outside.is_empty() && self.admin_ifaces.is_empty() {
            self.allow_ssh_from = inside.clone();
            self.ssh_sources_kept_in_tunnel = inside;
        } else {
            self.allow_ssh_from = outside;
            self.ssh_sources_set_aside = inside;
        }
    }

    /// Whether `other` holds an SSH source inside the tunnel network, set
    /// aside or kept by its load, that this configuration's load did not find.
    #[must_use]
    pub fn finds_new_ssh_sources_in_tunnel<'a>(&self, other: &'a Self) -> Vec<&'a str> {
        let known = |source: &String| {
            self.ssh_sources_set_aside.contains(source)
                || self.ssh_sources_kept_in_tunnel.contains(source)
        };
        other
            .ssh_sources_set_aside
            .iter()
            .chain(&other.ssh_sources_kept_in_tunnel)
            .filter(|source| !known(source))
            .map(String::as_str)
            .collect()
    }

    /// The rules of the Meshnet **transport** opening against the uplinks
    /// `wan_ifaces`, shared with [`Self::recovery_from_toml`].
    fn check_meshnet_transport(
        &self,
        meshnet: &NordvpnMeshnetConfig,
        wan_ifaces: &[String],
    ) -> Result<()> {
        if !self.allow_gateway_egress {
            return Err(HeliosError::Config(
                "nordvpn_meshnet requires allow_gateway_egress = true for NordVPN HTTPS control traffic"
                    .into(),
            ));
        }
        if meshnet.iface.trim().is_empty() {
            return Err(HeliosError::Config(
                "nordvpn_meshnet.iface must not be empty".into(),
            ));
        }
        if meshnet.iface == self.wg_iface {
            return Err(HeliosError::Config(format!(
                "nordvpn_meshnet.iface must differ from the Helios WireGuard interface {}",
                shown_iface(&self.wg_iface)
            )));
        }
        if wan_ifaces.iter().any(|wan| wan == &meshnet.iface) {
            return Err(HeliosError::Config(format!(
                "nordvpn_meshnet.iface {} is an overlay and must not also be a WAN interface",
                shown_iface(&meshnet.iface)
            )));
        }
        if meshnet.fwmark == 0 {
            return Err(HeliosError::Config(
                "nordvpn_meshnet.fwmark must not be zero".into(),
            ));
        }
        Ok(())
    }

    /// Static peers reachable outbound (site-to-site). Empty in road-warrior
    /// mode: clients arrive inbound, on `wg_listen_port`.
    pub fn wg_peers(&self) -> Vec<String> {
        self.static_peer_addrs.clone()
    }

    /// Is the gateway configured to bring up its WireGuard interface?
    pub fn wireguard_ready(&self) -> bool {
        !self.wg_private_key.is_empty() && !self.wg_address.trim().is_empty()
    }

    /// Out-of-band administration interfaces, trimmed and deduplicated.
    ///
    /// An entry naming the Helios interface is dropped rather than rendered:
    /// that opening is `allow_ssh_over_tunnel`, and letting it in here would
    /// turn an opt-in flag into something a typo can switch on.
    /// [`Self::validate`] refuses the overlap outright, so this only guards
    /// the paths that build a policy without validating first.
    pub fn admin_ifaces(&self) -> Vec<String> {
        let mut resolved: Vec<String> = Vec::new();
        for iface in &self.admin_ifaces {
            let iface = iface.trim();
            if iface.is_empty() || iface == self.wg_iface.trim() {
                continue;
            }
            if !resolved.iter().any(|kept| kept == iface) {
                resolved.push(iface.to_string());
            }
        }
        resolved
    }

    /// Is `candidate` an address or CIDR contained in `network`?
    ///
    /// Both sides are `addr/len`, a bare address counting as a full-length
    /// prefix. Anything unparseable answers `false`: this backs a refusal,
    /// and refusing a configuration nobody can interpret is not this
    /// function's call to make.
    fn cidr_contains(network: &str, candidate: &str) -> bool {
        fn parse(text: &str) -> Option<(std::net::IpAddr, u8)> {
            let text = text.trim();
            let (addr, len) = match text.split_once('/') {
                Some((addr, len)) => (addr, Some(len)),
                None => (text, None),
            };
            let addr: std::net::IpAddr = addr.trim().parse().ok()?;
            let full = if addr.is_ipv4() { 32 } else { 128 };
            let len = match len {
                Some(len) => len.trim().parse::<u8>().ok()?,
                None => full,
            };
            (len <= full).then_some((addr, len))
        }
        fn octets(addr: std::net::IpAddr) -> Vec<u8> {
            match addr {
                std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
            }
        }

        let (Some((net_addr, net_len)), Some((cand_addr, cand_len))) =
            (parse(network), parse(candidate))
        else {
            return false;
        };
        if net_addr.is_ipv4() != cand_addr.is_ipv4() {
            return false;
        }
        // A candidate wider than the network cannot be inside it, and a
        // *wider* candidate is the dangerous direction: `0.0.0.0/0` must not
        // pass as « not in the tunnel range » on a technicality.
        if cand_len < net_len {
            return false;
        }
        let (net, cand) = (octets(net_addr), octets(cand_addr));
        // `parse` bounds the length by the address width, so every index below
        // is in range; a missing byte refuses rather than panics.
        let (whole, spare) = (net_len as usize / 8, net_len as usize % 8);
        match (net.get(..whole), cand.get(..whole)) {
            (Some(net_prefix), Some(cand_prefix)) if net_prefix == cand_prefix => {}
            _ => return false,
        }
        if spare == 0 {
            return true;
        }
        let mask = !(0xffu8 >> spare);
        match (net.get(whole), cand.get(whole)) {
            (Some(&net_byte), Some(&cand_byte)) => net_byte & mask == cand_byte & mask,
            _ => false,
        }
    }

    /// Listen address of the HTTP server.
    ///
    /// **The API must listen on the tunnel address**, not on loopback: that
    /// is how Orion clients reach provisioning and telemetry. Listening on
    /// `127.0.0.1` would make the firewall rule filtering on `admin_iface`
    /// inoperative — it could never apply, for lack of a socket to reach.
    ///
    /// Filtering is still enforced by the firewall (`admin_iface`), not by
    /// the bind address: it is nftables that refuses connections coming
    /// from anywhere other than the tunnel.
    ///
    /// Without a configured gateway, we fall back to loopback. With one, a
    /// `wg_address` without an IPv4 host is an error rather than a silent
    /// move to loopback (see the private `tunnel_bind`).
    pub fn api_bind(&self) -> Result<SocketAddr> {
        self.tunnel_bind(API_BIND_LOOPBACK)
    }

    /// Address where the raw TCP/UDP speedtest service listens behind the
    /// tunnel. It follows the same gateway VIP as the HTTP API, but has its
    /// own port so no HTTP framing can enter the measurement.
    pub fn speedtest_bind(&self) -> Result<SocketAddr> {
        self.tunnel_bind(SPEEDTEST_BIND_LOOPBACK)
    }

    /// The gateway's IPv4 VIP on `loopback`'s port, or `loopback` itself
    /// while the gateway is not configured.
    ///
    /// IPv4 only: the control plane listens on the IPv4 VIP and nowhere else
    /// (`ADRESSAGE-IPV6.md` §2.6), so an IPv6 `wg_address` is refused rather
    /// than bound.
    ///
    /// A host that does not parse is an error, not a fallback to loopback.
    /// [`Self::validate`] refuses such a `wg_address`, but a configuration
    /// built in memory reaches this point without it. Falling back would
    /// leave a gateway whose tunnel may well come up while its API, release
    /// and provisioning are out of every client's reach, with nothing saying
    /// why. Only the host is read: the prefix belongs to the data plane,
    /// which refuses its own bad cases.
    fn tunnel_bind(&self, loopback: SocketAddr) -> Result<SocketAddr> {
        if !self.wireguard_ready() {
            return Ok(loopback);
        }
        // `wg_address` is in CIDR notation (`100.64.0.1/10`): keep only the host.
        let host = self
            .wg_address
            .split_once('/')
            .map_or(self.wg_address.as_str(), |(host, _prefix)| host)
            .trim();
        let host: Ipv4Addr = host.parse().map_err(|_| {
            HeliosError::Config(format!(
                "wg_address ({}) has no IPv4 host to listen on: the API and the speedtest \
                 listen on the gateway's IPv4 VIP only",
                shown_cidr(&self.wg_address)
            ))
        })?;
        Ok(SocketAddr::new(host.into(), loopback.port()))
    }

    /// Projects the network config onto the declarative firewall policy.
    /// Mode always `fail-closed` — non-configurable security invariant.
    /// Asks the daemon to pick the uplinks from the kernel, preferring a wired
    /// link. Resolved at startup, then kept in step with the kernel; see
    /// `heliosd::uplink`.
    pub const WAN_IFACE_AUTO: &'static str = "auto";

    /// Whether the daemon is asked to enumerate the uplinks itself.
    ///
    /// Only meaningful alone: `["auto", "eth0"]` is a contradiction, and
    /// [`Self::validate`] refuses it rather than picking a reading.
    pub fn wan_iface_is_auto(&self) -> bool {
        matches!(
            self.wan_ifaces.as_slice(),
            [only] if only.trim().eq_ignore_ascii_case(Self::WAN_IFACE_AUTO)
        )
    }

    /// The preferred uplink: the first declared.
    ///
    /// For the things that watch **one** interface — MTU probing, throughput
    /// telemetry — where watching all of them would report a sum that
    /// describes nothing. The firewall never uses it: it permits them all.
    pub fn primary_wan_iface(&self) -> Option<&str> {
        self.wan_ifaces.first().map(String::as_str)
    }

    /// Whether `auto` appears at all — including where it must not.
    fn mentions_auto(&self) -> bool {
        self.wan_ifaces
            .iter()
            .any(|iface| iface.trim().eq_ignore_ascii_case(Self::WAN_IFACE_AUTO))
    }

    /// The port the enrolment door may serve on, `None` when it must not.
    ///
    /// The default port already taken by another service keeps the door shut
    /// rather than refusing a configuration that was valid before the door
    /// existed.
    pub fn enrolment_door_port(&self) -> Option<u16> {
        if !self.enrolment_door || self.key_negotiation_port.is_none() {
            return None;
        }
        let port = self.enrolment_port.unwrap_or(DEFAULT_ENROLMENT_PORT);
        let taken = port == self.wg_listen_port
            || Some(port) == self.key_negotiation_port
            || port == SPEEDTEST_PORT
            || Some(port) == self.iperf_port;
        (!taken).then_some(port)
    }

    pub fn firewall_policy(&self) -> FirewallPolicy {
        let admin_port = self.admin_iface.as_ref().map(|_| API_PORT);
        FirewallPolicy {
            blocked_peers: Vec::new(),
            wan_ifaces: self.wan_ifaces.clone(),
            lan_ifaces: self.lan_ifaces.clone(),
            wg_peers: self.wg_peers(),
            // Server role: we only open the inbound port if the gateway is
            // actually able to bring up its interface. Otherwise we'd leave
            // a port open with nothing behind it.
            wg_listen_port: self.wireguard_ready().then_some(self.wg_listen_port),
            key_negotiation_port: self
                .wireguard_ready()
                .then_some(self.key_negotiation_port)
                .flatten(),
            enrolment_port: self
                .enrolment_served
                .filter(|port| self.wireguard_ready() && self.enrolment_door_port() == Some(*port)),
            mode: PolicyMode::FailClosed,
            allow_ssh_from: self.allow_ssh_from.clone(),
            // Deliberately ungated by `wireguard_ready()`, unlike the tunnel
            // openings below: this is the way back in when the tunnel cannot
            // come up, so gating it on the tunnel would close it exactly when
            // the operator needs it. `admin_ifaces()` drops any entry naming
            // the tunnel interface, which is `allow_ssh_over_tunnel`'s job.
            admin_ifaces: self.admin_ifaces(),
            allow_dhcp_on_wan: self.allow_dhcp_on_wan,
            allow_client_internet: self.allow_client_internet,
            // No `wireguard_ready()` gate: this one is scoped to the WAN, not
            // to the tunnel interface, and it is most needed on a gateway
            // whose tunnel is precisely not up.
            allow_gateway_egress: self.allow_gateway_egress,
            // Both are scoped to the tunnel interface, so they are worth
            // nothing until that interface can exist — the same gate the
            // listener openings above go through.
            allow_tunnel_icmp: self.allow_tunnel_icmp && self.wireguard_ready(),
            allow_ssh_over_tunnel: self.allow_ssh_over_tunnel && self.wireguard_ready(),
            iperf_port: self.wireguard_ready().then_some(self.iperf_port).flatten(),
            wg_iface: self.wg_iface.clone(),
            admin_port,
            admin_iface: self.admin_iface.clone(),
            split_tunnel_cidrs: self.split_tunnel_cidrs.clone(),
            mss_clamp: None,
            captive_portal_gateway: None,
            nordvpn_meshnet: self.nordvpn_meshnet.as_ref().map(Into::into),
            local_services: self.local_services.clone(),
        }
    }
}

#[cfg(test)]
mod tests;
