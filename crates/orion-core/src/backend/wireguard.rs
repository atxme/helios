//! Real WireGuard backend, via `defguard_wireguard_rs`.
//!
//! Compiled behind the `wireguard` feature. It **compiles** everywhere, but can
//! only be *exercised* on a machine with a WireGuard data plane — same status
//! as the `netlink` feature on the heliosd side. On WSL2, it compiles and
//! fails at runtime (no `wireguard` kernel module).
//!
//! # Implementation chosen per platform
//!
//! `defguard_wireguard_rs` exposes two implementations, and **not all
//! platforms get to choose**:
//!
//! | Platform | Implementation | Data plane |
//! |---|---|---|
//! | Linux   | `WGApi<Kernel>`    | `wireguard` kernel module (netlink) |
//! | Windows | `WGApi<Kernel>`    | `wireguard-nt` kernel driver |
//! | macOS   | `WGApi<Userspace>` | embedded BoringTun (`defguard_boringtun`) |
//!
//! ⚠️ **Deliberate deviation from ADR-001 §1**, which planned "BoringTun
//! (userspace) + Wintun" on Windows: defguard's `wgapi_userspace` module is
//! `#[cfg(unix)]`, hence **unavailable on Windows**. This crate only offers
//! the kernel path there. See the ADR's caution note: since Wintun is itself
//! an NDIS kernel driver, the "100% user-space" goal wasn't achievable anyway
//! — we're replacing one kernel component with another.
//!
//! On Windows, `defguard`'s `remove_peer` and `configure_peer` are empty: a
//! PSK renewal replaces the peer through `wireguard-nt` directly
//! (`replace_peer_on_adapter`).
//!
//! # The lifecycle invariant
//!
//! This backend applies the rule from [`super`]: the interface is created
//! **before** any fallible operation, and **never removed on an error path**.
//! Only [`WireGuardBackend::down`] removes it. Removing this property would
//! reopen the clear-text leak described in ADR-001 §3 bis.
//!
//! # What was asked is not what was applied
//!
//! The invariant protects what the adapter captures, and nothing more. On
//! Windows, `defguard_wireguard_rs` 0.12 checks which address families the
//! adapter carries and, for a missing one, **silently** skips its routes and
//! addresses (`wgapi_windows.rs`, after `set_config`). A profile asking for
//! `::/0` on an adapter without IPv6 then mounts without error, and IPv6 keeps
//! leaving through the physical interface while the tunnel looks complete.
//!
//! Hence the read-back after every configuration (`assess_capture`): the
//! driver's peer table, and on Windows the routes the adapter really carries —
//! the stripping happens *after* the driver received the full list, so the
//! driver alone would read back a capture that does not exist. Any gap is
//! reported as a [`CaptureCheck`], never retried or repaired behind the
//! user's back.
//!
//! The same family check skips the **addresses** of a missing family: a
//! profile carrying an IPv6 address (`address_v6`, `ADRESSAGE-IPV6.md` §7.3)
//! on an adapter without IPv6 mounts with its IPv4 address alone. On Windows
//! the read-back therefore also lists the unicast addresses the adapter
//! carries, and an address of the profile that is not among them is part of
//! the same verdict. On Linux and with the userspace backend, `defguard`
//! assigns each address through netlink or `ifconfig` and returns a refusal
//! as an error: `up()` then fails by name, adapter left mounted. Linux reads
//! them back all the same, for the address another program took off since.
//!
//! The **routes** are another matter on Linux: since `defguard` 0.12, a route
//! the kernel refuses for an `AllowedIPs` entry is a log line in
//! `add_peer_routing`, and `configure_peer_routing` still returns `Ok`. The
//! read-back there also lists the kernel routes through the adapter, and
//! `linux_expected_routes` says which of the requested prefixes must be
//! among them.

use crate::profile_import::covers_family;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aether::client_dns::ClientDnsProposal;
use aether::TunnelState;
use async_trait::async_trait;
#[cfg(target_os = "linux")]
use defguard_wireguard_rs::host::Host;
use defguard_wireguard_rs::{
    dns::DnsConfig, key::Key, net::IpAddrMask, peer::Peer, InterfaceConfiguration, WGApi,
    WireguardInterfaceApi,
};

use crate::config::ClientProfile;
use crate::dns::{decide, DnsDecision};
use crate::events::{CaptureCheck, ClientEvent, DnsCheck};

use super::{handshake_age, EventSink, HandshakeReading, VpnBackend};

/// `defguard` implementation chosen for the current platform (see table
/// at the top of the module).
#[cfg(any(target_os = "linux", target_os = "windows"))]
type WgApiImpl = WGApi<defguard_wireguard_rs::Kernel>;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
type WgApiImpl = WGApi<defguard_wireguard_rs::Userspace>;

/// Name of the WireGuard interface created by Orion.
///
/// Defined in `net_pin` because the key-negotiation socket must name the
/// interface it has to avoid even on a build carrying no WireGuard backend —
/// the negotiation is not a compile-time feature.
use crate::net_pin::TUNNEL_IFNAME as DEFAULT_IFNAME;

/// Local listen port. `0` = ephemeral port chosen by the OS, which is the
/// expected behavior of a road-warrior client (it initiates, it doesn't listen).
const CLIENT_LISTEN_PORT: u16 = 0;

/// The driver a backend poses through: `defguard`'s, or the tests' own.
type Driver = Box<dyn WireguardInterfaceApi + Send>;

pub struct WireGuardBackend {
    ifname: String,
    /// The `defguard` API is **synchronous** and `create_interface` requires
    /// `&mut`. Hence the `Mutex`: it provides mutable access behind the
    /// trait's `&self`. No `await` is held while the lock is taken.
    api: Mutex<Driver>,
    /// The kernel's routing, for the guards of a pose.
    #[cfg(target_os = "linux")]
    routing: Box<dyn routes::Routing>,
    /// Reflects whether the interface exists. Used to check the invariant.
    adapter_up: AtomicBool,
    /// The adapter was just found gone: see `take_vanished_adapter`.
    vanished: AtomicBool,
    /// Peer's public key, to find its stats in `read_interface_data`.
    peer_key: Mutex<Option<Key>>,
    /// The resolver proposal the gateway sent, with the name of the profile it
    /// came from, until `down` forgets it.
    gateway_dns: Mutex<Option<(String, ClientDnsProposal)>>,
    /// The decision last applied to the adapter's resolvers, until `down`.
    dns_applied: Mutex<Option<DnsDecision>>,
    /// Resolvers applied earlier may still be on the machine: raised when
    /// `dns_applied` is forgotten without their removal, lowered by a removal
    /// or a pose that succeeds.
    dns_left: AtomicBool,
    /// The MTU of the packets that really pass, `None` when the interface was
    /// configured without knowing the link's. Kept for the renewal path choice.
    tunnel_mtu: Mutex<Option<u32>>,
    /// What the interface was last configured with, forgotten as soon as it is
    /// configured again, removed or found gone.
    mounted: Mutex<Option<Mounted>>,
    /// The handshake reference of the last pose, until it is taken or `down`
    /// forgets it (see `take_pose_reference`).
    pose_reference: Mutex<Option<HandshakeReading>>,
    /// Gives the network back if this process dies with the interface mounted.
    #[cfg(target_os = "linux")]
    guard: Mutex<Option<adapter_guard::AdapterGuard>>,
    /// Runs in the middle of a pose, between the configuration and the routing
    /// (tests only).
    #[cfg(test)]
    mid_pose: Mutex<Option<MidPose>>,
}

/// Everything a configured interface carries besides its peer's secret.
///
/// On Linux, configuring an interface again removes its addresses, and with
/// them its routes: only the guards then keep the traffic in. A pose that
/// changes nothing here replaces the peer only (ADR-001 §3 bis, rule 1).
///
/// Recorded once the capture was read back, with what it lacked then: a gap
/// that appears since is worth a configuration, one that a configuration left
/// (no IPv6 on this machine) is not, it would only come back.
#[derive(Clone, PartialEq)]
struct Mounted {
    interface_key: Key,
    addresses: Vec<IpAddrMask>,
    /// Set on its own when only the link's changes (see [`Mounted::carries`]).
    mtu: Option<u32>,
    /// The last change of the MTU failed, maybe after one IP family took it:
    /// `mtu` is then the lower of the wanted one and the one known before, if
    /// any, and the next pose sets it again.
    mtu_unsure: bool,
    peer_key: Key,
    allowed_ips: Vec<IpAddrMask>,
    /// The gateway's address when it listens on the DNS port: Windows exempts
    /// it from its DNS leak protection when the interface is configured, and
    /// only then. Any other endpoint the peer replacement sets by itself.
    #[cfg(windows)]
    dns_port_endpoint: Option<IpAddr>,
    /// What the last configuration left out, as [`gap_of`] names it.
    lacking: HashSet<String>,
}

impl Mounted {
    fn of(config: &InterfaceConfiguration, peer: &Peer) -> anyhow::Result<Self> {
        Ok(Self {
            interface_key: Key::try_from(config.prvkey.as_str())
                .map_err(|_| private_key_refusal(&config.prvkey))?
                .public_key(),
            addresses: config.addresses.clone(),
            mtu: config.mtu,
            mtu_unsure: false,
            peer_key: peer.public_key.clone(),
            allowed_ips: peer.allowed_ips.clone(),
            #[cfg(windows)]
            dns_port_endpoint: peer
                .endpoint
                .filter(|endpoint| endpoint.port() == 53)
                .map(|endpoint| endpoint.ip()),
            lacking: HashSet::new(),
        })
    }

    /// Whether an interface carrying `self`, and found with the gap `now`,
    /// takes `wanted` without being configured again. The MTU is not compared:
    /// it is set on its own.
    fn carries(&self, wanted: &Self, now: &HashSet<String>) -> bool {
        now.is_subset(&self.lacking)
            && Self {
                mtu: wanted.mtu,
                mtu_unsure: wanted.mtu_unsure,
                lacking: wanted.lacking.clone(),
                ..self.clone()
            } == *wanted
    }

    /// What a change of the MTU to `mtu` left on the interface.
    fn record_mtu(&mut self, mtu: u32, set: bool) {
        self.mtu = Some(if set {
            mtu
        } else {
            self.mtu.map_or(mtu, |before| before.min(mtu))
        });
        self.mtu_unsure = !set;
    }

    /// A gap filled since the last configuration is a gap no more: were it to
    /// open again, a configuration would be due. A read that failed in part
    /// proves nothing filled.
    fn forget_filled(&mut self, observations: &[CaptureObservation], now: &HashSet<String>) {
        if observations.iter().all(|read| read.applied.is_ok()) {
            self.lacking.retain(|gap| now.contains(gap));
        }
    }
}

#[cfg(test)]
type MidPose = Box<dyn FnMut() -> anyhow::Result<()> + Send>;

impl WireGuardBackend {
    /// Builds the backend for the `orion0` interface.
    pub fn new() -> anyhow::Result<Self> {
        Self::with_ifname(DEFAULT_IFNAME)
    }

    pub fn with_ifname(ifname: &str) -> anyhow::Result<Self> {
        let api = WgApiImpl::new(ifname.to_string())
            .map_err(|e| anyhow::anyhow!("WireGuard API initialization: {e}"))?;
        Ok(Self::with_driver(
            ifname,
            Box::new(api),
            #[cfg(target_os = "linux")]
            Box::new(routes::Kernel),
        ))
    }

    fn with_driver(
        ifname: &str,
        api: Driver,
        #[cfg(target_os = "linux")] routing: Box<dyn routes::Routing>,
    ) -> Self {
        // A process that died during a pose left its guards: they end here.
        #[cfg(target_os = "linux")]
        sweep_guards(routing.as_ref(), None);
        Self {
            ifname: ifname.to_string(),
            api: Mutex::new(api),
            #[cfg(target_os = "linux")]
            routing,
            adapter_up: AtomicBool::new(false),
            vanished: AtomicBool::new(false),
            peer_key: Mutex::new(None),
            gateway_dns: Mutex::new(None),
            dns_applied: Mutex::new(None),
            dns_left: AtomicBool::new(false),
            tunnel_mtu: Mutex::new(None),
            mounted: Mutex::new(None),
            pose_reference: Mutex::new(None),
            #[cfg(target_os = "linux")]
            guard: Mutex::new(None),
            #[cfg(test)]
            mid_pose: Mutex::new(None),
        }
    }

    /// The interface went behind our back: nothing it held is known any more,
    /// and the controller has yet to hear of it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn forget_vanished_interface(&self) {
        #[cfg(target_os = "linux")]
        sweep_guards(self.routing.as_ref(), None);
        self.adapter_up.store(false, Ordering::SeqCst);
        self.vanished.store(true, Ordering::SeqCst);
        *self.mounted() = None;
        *self.peer_key() = None;
        *self.pose_reference() = None;
        *self.gateway_dns() = None;
        self.forget_applied_dns();
    }

    /// Were resolvers applied that no removal has taken off since?
    fn dns_may_remain(&self) -> bool {
        matches!(*self.dns_applied(), Some(DnsDecision::Apply { .. }))
            || self.dns_left.load(Ordering::SeqCst)
    }

    /// The next pose applies the resolvers again; what they may have left
    /// behind is remembered.
    fn forget_applied_dns(&self) {
        if self.dns_may_remain() {
            self.dns_left.store(true, Ordering::SeqCst);
        }
        *self.dns_applied() = None;
    }

    /// What a pose left applied: new resolvers replace any left behind.
    fn record_dns(&self, applied: Option<DnsDecision>) {
        if matches!(applied, Some(DnsDecision::Apply { .. })) {
            self.dns_left.store(false, Ordering::SeqCst);
        }
        if applied.is_none() {
            // Refused: it removed nothing of what was applied before.
            self.forget_applied_dns();
        }
        *self.dns_applied() = applied;
    }

    /// The file that exists as long as the interface does.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn presence_path(&self) -> std::path::PathBuf {
        #[cfg(target_os = "linux")]
        let path = format!("/sys/class/net/{}", self.ifname);
        #[cfg(target_os = "macos")]
        let path = format!("/var/run/wireguard/{}.sock", self.ifname);
        path.into()
    }

    /// Access to the `defguard` API, poisoning included.
    ///
    /// A panic inside `wireguard-nt` — the crate asserts on some driver
    /// answers — poisons this mutex. `unwrap()` then turned that single
    /// failure into a client that panics on **every** subsequent call:
    /// impossible to disconnect, impossible to reconnect, and above all
    /// impossible to unmount the adapter. The lock protects a handle, not an
    /// invariant that a panic could have broken halfway; taking it back is
    /// strictly better than dying with it.
    fn api(&self) -> anyhow::Result<std::sync::MutexGuard<'_, Driver>> {
        Ok(self
            .api
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Same reasoning for what the interface carries: forgotten before every
    /// change of it, so a panic leaves `None`.
    fn mounted(&self) -> std::sync::MutexGuard<'_, Option<Mounted>> {
        self.mounted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Same reasoning for the peer key: an `Option<Key>`, nothing to corrupt.
    fn peer_key(&self) -> std::sync::MutexGuard<'_, Option<Key>> {
        self.peer_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Same reasoning for the retained proposal: an `Option`, nothing to corrupt.
    fn gateway_dns(&self) -> std::sync::MutexGuard<'_, Option<(String, ClientDnsProposal)>> {
        self.gateway_dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn pose_reference(&self) -> std::sync::MutexGuard<'_, Option<HandshakeReading>> {
        self.pose_reference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Same reasoning for the applied decision.
    fn dns_applied(&self) -> std::sync::MutexGuard<'_, Option<DnsDecision>> {
        self.dns_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The retained proposal for `profile`. One retained for another profile
    /// describes another gateway: it is dropped, never applied here.
    fn retained_for(&self, profile: &ClientProfile) -> Option<ClientDnsProposal> {
        let mut retained = self.gateway_dns();
        if matches!(retained.as_ref(), Some((name, _)) if *name == profile.name) {
            return retained.as_ref().map(|(_, proposal)| proposal.clone());
        }
        *retained = None;
        None
    }

    /// Translates the profile into a `defguard` WireGuard peer.
    fn build_peer(profile: &ClientProfile) -> anyhow::Result<Peer> {
        let public_key = Key::try_from(profile.peer_public_key.as_str()).map_err(|_| {
            anyhow::anyhow!(
                "clé publique du pair invalide ({})",
                characters(&profile.peer_public_key)
            )
        })?;

        let mut peer = Peer::new(public_key);

        // A literal, set as such: `Peer::set_endpoint` would run its own
        // `getaddrinfo` and keep the first answer, which may be the other
        // family than the address the controller chose (and, for a
        // negotiated profile, than the one that negotiated).
        let endpoint =
            crate::endpoint_resolution::literal_endpoint(&profile.endpoint).map_err(|e| {
                // Quoted only if it is an address: anything else may be a
                // value pasted in the wrong field.
                let shown = if is_endpoint_shaped(&profile.endpoint) {
                    format!("`{}`", profile.endpoint)
                } else {
                    format!("({})", characters(&profile.endpoint))
                };
                anyhow::anyhow!("endpoint {shown} invalide : {e}")
            })?;
        peer.endpoint = Some(endpoint);

        // Several prefixes, because `AllowedIPs` is the cryptographic routing
        // table and a split tunnel rarely reaches everything it needs through
        // one entry. Each is parsed on its own and named on failure: a list
        // refused as a whole says nothing about which entry to fix.
        let entries = crate::profile_import::split_cidr_list(&profile.allowed_ips);
        if entries.is_empty() {
            anyhow::bail!("allowed_ips est vide : aucun trafic ne serait capté par le tunnel");
        }
        let allowed = entries
            .iter()
            .zip(1_usize..)
            .map(|(entry, position)| {
                IpAddrMask::from_str(entry).map_err(|_| {
                    anyhow::anyhow!(
                        "allowed_ips : préfixe n° {} invalide ({})",
                        position,
                        characters(entry)
                    )
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        peer.set_allowed_ips(allowed);

        peer.persistent_keepalive_interval = Some(profile.persistent_keepalive);

        // The `PresharedKey` slot, regardless of the secret's origin: static
        // on first mount, PQC on the remount performed by the ML-KEM upgrade.
        // Empty = Curve25519 only.
        if let Some(psk) = profile
            .preshared_key
            .as_ref()
            .map(aether::SecretString::expose)
            .filter(|k| !k.trim().is_empty())
        {
            let psk = Key::try_from(psk)
                .map_err(|_| anyhow::anyhow!("PSK invalide ({})", characters(psk)))?;
            peer.preshared_key = Some(psk);
        }

        Ok(peer)
    }

    /// Everything `up` does before it configures the interface.
    fn prepare_up(
        &self,
        profile: &ClientProfile,
        sink: &EventSink,
    ) -> anyhow::Result<(
        InterfaceConfiguration,
        Peer,
        Option<u32>,
        std::sync::MutexGuard<'_, Driver>,
    )> {
        // 1. Everything that can fail without a side effect is done BEFORE
        //    creating the interface: profile, keys, endpoint, address.
        //
        //    `validate_for_data_plane` and not `validate`: the second accepts
        //    an ML-KEM profile with an empty PSK slot, because that is its
        //    state at rest. Mounting in that state would establish the tunnel
        //    on the static key pair alone — WireGuard would handshake, the
        //    state would go `Up`, and the post-quantum protection the profile
        //    announces would simply not be there.
        profile.validate_for_data_plane()?;

        let addresses = adapter_addresses(profile)?;

        // Validates the private key format NOW. `defguard` expects it
        // encoded in `InterfaceConfiguration::prvkey` and would only reject
        // it after the interface is created — too late to fail cleanly.
        Key::try_from(profile.private_key.expose())
            .map_err(|_| private_key_refusal(profile.private_key.expose()))?;

        let peer = Self::build_peer(profile)?;

        // WireGuard's default (1420) assumes a 1500 transport. Below
        // that threshold, encrypted packets exceed the link's MTU and
        // are silently dropped: the handshake and short requests get
        // through, only large ones disappear. A client interface only
        // carries one peer, so its MTU can hug the real path.
        let tunnel_mtu = crate::mtu::mtu_transport(peer.endpoint.map(|e| e.ip()), &self.ifname)
            .map(aether::mtu::tunnel_mtu);
        let config = InterfaceConfiguration {
            name: self.ifname.clone(),
            prvkey: profile.private_key.expose().to_owned(),
            addresses: addresses.clone(),
            port: CLIENT_LISTEN_PORT,
            peers: vec![peer.clone()],
            mtu: tunnel_mtu,
            fwmark: None,
        };

        sink(ClientEvent::state(TunnelState::Connecting));

        let mut api = self.api()?;

        // 2. Interface creation — **only if it does not exist yet**. `up()` is
        //    documented as idempotent, and the negotiation calls it again on
        //    each attempt: on Windows, recreating an adapter already opened by
        //    this process leaves `wireguard-nt` with a handle onto a device
        //    that no longer answers ("Failed to connect to adapter
        //    interface"), and its next configuration read panics inside the
        //    crate — taking the Tokio worker and our mutexes with it.
        //
        //    As soon as the interface exists, `AllowedIPs` captures traffic:
        //    WireGuard DROPS it as long as the session isn't established. From
        //    here on, no error path must remove it.
        #[cfg(target_os = "linux")]
        self.post_guard(sink);
        if self.adapter_up.load(Ordering::SeqCst) {
            sink(ClientEvent::log(
                "info",
                format!("interface {} déjà montée — reconfiguration", self.ifname),
            ));
        } else {
            api.create_interface()
                .map_err(|e| anyhow::anyhow!("création de l'interface {} : {e}", self.ifname))?;
            self.adapter_up.store(true, Ordering::SeqCst);
            sink(ClientEvent::log(
                "info",
                format!(
                    "interface {} montée ({}) — les paquets hors tunnel sont bloqués",
                    self.ifname, profile.allowed_ips
                ),
            ));
        }

        Ok((config, peer, tunnel_mtu, api))
    }

    /// Before the interface exists: from then on, the death of this process gives
    /// the network back. Without a guard the connection goes on, and says so.
    /// Called again at each pose, for a guard that died alone.
    #[cfg(target_os = "linux")]
    fn post_guard(&self, sink: &EventSink) {
        let mut guard = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.ifname != DEFAULT_IFNAME
            || guard
                .as_mut()
                .is_some_and(adapter_guard::AdapterGuard::stands)
        {
            return;
        }
        if let Some(dead) = guard.take() {
            dead.dismiss();
            sink(ClientEvent::log(
                "warn",
                "le gardien de l'interface s'est arrêté : un autre le remplace",
            ));
        }
        *guard = adapter_guard::AdapterGuard::post()
            .inspect_err(|error| {
                sink(ClientEvent::log(
                    "warn",
                    format!(
                        "si Orion s'arrête brutalement, l'interface {} restera montée ({error})",
                        self.ifname
                    ),
                ));
            })
            .ok();
    }

    /// Reads back what the adapter captures for `peer_key`, from every place
    /// that can drop a prefix on this platform.
    ///
    /// A peer absent from the driver's table reads as an empty list: then
    /// nothing requested is carried, and every prefix is reported missing.
    fn observe_capture(
        &self,
        api: &dyn WireguardInterfaceApi,
        peer_key: &Key,
    ) -> Vec<CaptureObservation> {
        let driver = api
            .read_interface_data()
            .map(|host| {
                host.peers
                    .get(peer_key)
                    .map(|peer| peer.allowed_ips.clone())
                    .unwrap_or_default()
            })
            .map_err(|e| e.to_string());
        // `mut` is needed on Windows only (`remove_interface` takes `&mut self`).
        #[allow(
            unused_mut,
            reason = "`mut` is required on Windows only; this code is cfg-independent"
        )]
        let mut observations = self.observe_interface();
        observations.insert(
            0,
            CaptureObservation {
                source: "configuration du pilote",
                observed: Observed::AllowedIps,
                applied: driver,
            },
        );
        observations
    }

    /// The part of [`Self::observe_capture`] that a peer replacement leaves
    /// alone: the routes and the addresses.
    #[allow(
        unused_mut,
        clippy::vec_init_then_push,
        reason = "each platform pushes its own reads, and macOS has none"
    )]
    fn observe_interface(&self) -> Vec<CaptureObservation> {
        let mut observations = Vec::new();
        // The routes on Windows, where `defguard` strips them, and on Linux,
        // where it only logs the ones the kernel refused. Linux compares a
        // narrower list ([`linux_expected_routes`]): a full tunnel is routed
        // through a dedicated table and policy rules, so the main table alone
        // would report a gap that is not one.
        #[cfg(target_os = "linux")]
        observations.push(CaptureObservation {
            source: "routes du noyau",
            observed: Observed::KernelRoutes,
            applied: kernel_routed_prefixes(&self.ifname),
        });
        #[cfg(target_os = "linux")]
        observations.push(CaptureObservation {
            source: "adresses de l'interface",
            observed: Observed::Addresses,
            applied: self
                .routing
                .link(&self.ifname)
                .and_then(|link| self.routing.addresses(link.index))
                .map(|carried| {
                    carried
                        .into_iter()
                        .map(|(address, prefix)| IpAddrMask::new(address, prefix))
                        .collect()
                })
                .map_err(|e| e.to_string()),
        });
        #[cfg(windows)]
        observations.push(CaptureObservation {
            source: "routes de l'adaptateur",
            observed: Observed::AllowedIps,
            applied: routed_prefixes(&self.ifname),
        });
        // The addresses for the same reason: Windows skips them without an
        // error (see the module header).
        #[cfg(windows)]
        observations.push(CaptureObservation {
            source: "adresses de l'adaptateur",
            observed: Observed::Addresses,
            applied: carried_addresses(&self.ifname),
        });
        observations
    }
}

/// Replaces the adapter's only peer, through `wireguard-nt` itself.
///
/// `defguard`'s Windows `remove_peer` and `configure_peer` only log (0.12.2
/// and 0.12.3): a renewal went through them, announced the peer
/// re-registered, and left the previous PSK in the driver — the gateway
/// waited 45 s for a handshake that could not come, then rolled back.
/// `configure_interface` is no substitute either: it resets the MTU of the
/// adapter, which a renewal has no reason to do.
///
/// `set_config` always replaces the peers: the peer is recreated, its
/// session dropped, and its keep-alive starts the proving handshake. No
/// private key or listen port is passed, so the driver keeps its own.
#[cfg(windows)]
fn replace_peer_on_adapter(ifname: &str, peer: &Peer) -> anyhow::Result<()> {
    use ipnet::{IpNet, Ipv4Net, Ipv6Net};

    // The DLL `defguard` loads, by the same relative path: the shell makes
    // the current directory the one holding it before any backend exists.
    #[cfg(target_arch = "x86_64")]
    const DLL: &str = "resources-windows/binaries/wireguard-amd64.dll";
    #[cfg(target_arch = "aarch64")]
    const DLL: &str = "resources-windows/binaries/wireguard-arm64.dll";

    let endpoint = peer
        .endpoint
        .ok_or_else(|| anyhow::anyhow!("réinscription du pair : endpoint absent"))?;
    let allowed_ips = peer
        .allowed_ips
        .iter()
        .map(|ip| match ip.address {
            IpAddr::V4(address) => Ipv4Net::new(address, ip.cidr).map(IpNet::V4),
            IpAddr::V6(address) => Ipv6Net::new(address, ip.cidr).map(IpNet::V6),
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("réinscription du pair : AllowedIPs invalides ({e})"))?;
    // SAFETY: the library `defguard` already loaded into this process for
    // the same adapter; loading it again only takes another reference.
    let wireguard = unsafe { wireguard_nt::load_from_path(DLL) }
        .map_err(|e| anyhow::anyhow!("chargement de WireGuardNT ({DLL}) : {e}"))?;
    // Opened, not created: closing this handle leaves the adapter in place.
    let adapter = wireguard_nt::Adapter::open(&wireguard, ifname)
        .map_err(|e| anyhow::anyhow!("ouverture de l'adaptateur {ifname} : {e}"))?;
    // The PSK copy this call makes is erased as soon as the library has
    // read it, whatever the outcome: it is a plain array, not a secret type.
    let mut interface = wireguard_nt::SetInterface {
        listen_port: None,
        public_key: None,
        private_key: None,
        peers: vec![wireguard_nt::SetPeer {
            public_key: Some(peer.public_key.as_array()),
            preshared_key: peer.preshared_key.as_ref().map(Key::as_array),
            keep_alive: peer.persistent_keepalive_interval,
            endpoint,
            allowed_ips,
        }],
    };
    let configured = adapter
        .set_config(&interface)
        .map_err(|e| anyhow::anyhow!("réinscription du pair : {e}"));
    for set_peer in &mut interface.peers {
        zeroize::Zeroize::zeroize(&mut set_peer.preshared_key);
    }
    configured
}

/// The prefixes the routing table sends through the adapter named `ifname`.
#[cfg(windows)]
fn routed_prefixes(ifname: &str) -> Result<Vec<IpAddrMask>, String> {
    use crate::net_pin::windows_impl;

    let index = windows_impl::interface_index(ifname)
        .ok_or_else(|| format!("adaptateur {ifname} introuvable"))?;
    windows_impl::prefixes_routed_through(index)
        .map(|prefixes| {
            prefixes
                .into_iter()
                .map(|(address, cidr)| IpAddrMask::new(address, cidr))
                .collect()
        })
        .map_err(|e| format!("{e:#}"))
}

/// The unicast addresses the adapter named `ifname` carries.
#[cfg(windows)]
fn carried_addresses(ifname: &str) -> Result<Vec<IpAddrMask>, String> {
    use crate::net_pin::windows_impl;

    let index = windows_impl::interface_index(ifname)
        .ok_or_else(|| format!("adaptateur {ifname} introuvable"))?;
    windows_impl::unicast_addresses_on(index)
        .map(|addresses| {
            addresses
                .into_iter()
                .map(|(address, cidr)| IpAddrMask::new(address, cidr))
                .collect()
        })
        .map_err(|e| format!("{e:#}"))
}

/// Whether `defguard` treats `prefix` as a family's default route: an
/// unspecified address with a zero length, checked as it does.
fn is_default_route(prefix: &IpAddrMask) -> bool {
    prefix.address.is_unspecified() && prefix.cidr == 0
}

/// What Linux routes for `requested`: a family captured whole without a `/0`,
/// as two halves for one, is routed as its default route (D-192). Only that
/// path marks the tunnel's own packets; main-table routes over the gateway's
/// address would send them back into the tunnel. The peer keeps the prefixes
/// as written.
fn linux_routed_prefixes(requested: &[IpAddrMask]) -> Vec<IpAddrMask> {
    let mut routed = requested.to_vec();
    for unspecified in [
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    ] {
        let prefixes = requested.iter().map(|p| (p.address, p.cidr));
        if covers_family(prefixes, unspecified.is_ipv6()) {
            routed.retain(|prefix| prefix.address.is_ipv4() != unspecified.is_ipv4());
            routed.push(IpAddrMask::new(unspecified, 0));
        }
    }
    routed
}

/// The requested prefixes a Linux read-back of the kernel routes must find.
///
/// Per family, as `defguard`'s `add_peer_routing` routes it: with a default
/// route requested, the family goes through a dedicated fwmark table and no
/// other prefix of that family gets a route; without one, each prefix is a
/// main-table route on the adapter.
///
/// What the read can see sets the rest. `/proc/net/route` lists the main table
/// only, so an IPv4 default is not observable there — and needs not be: its
/// setup failing is an error `configure_peer_routing` returns. An IPv6 default
/// failing is only a log line in `defguard`, and `/proc/net/ipv6_route` lists
/// every table, so that one is expected. The read proves a route exists, not
/// the policy rules that steer traffic to its table.
fn linux_expected_routes(requested: &[IpAddrMask]) -> Vec<IpAddrMask> {
    let requested = linux_routed_prefixes(requested);
    let default_v4 = requested
        .iter()
        .any(|prefix| prefix.address.is_ipv4() && is_default_route(prefix));
    let default_v6 = requested
        .iter()
        .any(|prefix| prefix.address.is_ipv6() && is_default_route(prefix));
    requested
        .iter()
        .filter(|prefix| match prefix.address {
            IpAddr::V4(_) => !default_v4,
            IpAddr::V6(_) => !default_v6 || is_default_route(prefix),
        })
        .cloned()
        .collect()
}

#[cfg(target_os = "linux")]
pub mod adapter_guard;

#[cfg(target_os = "linux")]
mod routes;

/// Deletes the adapter through netlink when `defguard` stopped before doing it.
///
/// `defguard_wireguard_rs` 0.12 clears the interface's DNS **before** deleting
/// the link, and on Linux that clearing runs an external command
/// (`resolvconf -d`, `resolvectl revert`). A process that holds `CAP_NET_ADMIN`
/// as a file capability — the headless test build — does not pass it to that
/// command, which fails; `remove_interface` returns early and the link stays
/// up with its routes. The tunnel must come down whatever its DNS cleanup
/// did, so the link is deleted here, by the same netlink request `defguard`
/// would have sent.
#[cfg(target_os = "linux")]
mod linux_link {
    use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_REQUEST};
    use netlink_packet_route::link::{LinkAttribute, LinkMessage};
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_sys::{constants::NETLINK_ROUTE, Socket, SocketAddr};

    use super::{ClientEvent, EventSink};

    /// Whether a network link named `ifname` exists.
    pub(super) fn exists(ifname: &str) -> bool {
        std::path::Path::new("/sys/class/net").join(ifname).exists()
    }

    /// Completes a failed `remove_interface`: deletes the link if it is still
    /// there and says what was left behind.
    ///
    /// `Ok` once the link is gone. An error whose link is already gone is not
    /// one for the tunnel, but its DNS may not have been reverted: that is
    /// said on the event stream, not hidden.
    pub(super) fn finish_removal(
        ifname: &str,
        result: Result<(), String>,
        dns_was_set: bool,
        sink: &EventSink,
    ) -> Result<(), String> {
        let Err(error) = result else {
            return Ok(());
        };
        if exists(ifname) {
            delete(ifname).map_err(|fallback| format!("{error} ; puis netlink : {fallback}"))?;
        }
        let dns = if dns_was_set {
            " ; le DNS posé par le tunnel n'a peut-être pas été retiré"
        } else {
            ""
        };
        sink(ClientEvent::log(
            "warn",
            format!("interface {ifname} supprimée par netlink : defguard s'est arrêté avant ({error}){dns}"),
        ));
        Ok(())
    }

    /// Sends `RTM_DELLINK` for `ifname` and waits for the kernel's answer.
    pub(super) fn delete(ifname: &str) -> Result<(), String> {
        let mut link = LinkMessage::default();
        link.attributes.push(LinkAttribute::IfName(ifname.into()));
        ask(RouteNetlinkMessage::DelLink(link))
    }

    /// The same for one interface, whatever took its name since.
    pub(super) fn delete_index(index: u32) -> Result<(), String> {
        let mut link = LinkMessage::default();
        link.header.index = index;
        ask(RouteNetlinkMessage::DelLink(link))
    }

    /// Changes the MTU of `ifname`, and nothing else of it.
    pub(super) fn set_mtu(ifname: &str, mtu: u32) -> Result<(), String> {
        let mut link = LinkMessage::default();
        link.attributes.push(LinkAttribute::IfName(ifname.into()));
        link.attributes.push(LinkAttribute::Mtu(mtu));
        ask(RouteNetlinkMessage::SetLink(link))
    }

    /// Sends one request and waits for the kernel's answer.
    fn ask(message: RouteNetlinkMessage) -> Result<(), String> {
        let mut request = NetlinkMessage::from(message);
        request.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        request.finalize();
        let mut buffer = vec![0u8; request.buffer_len()];
        request.serialize(&mut buffer);

        let socket = Socket::new(NETLINK_ROUTE).map_err(|e| format!("socket netlink : {e}"))?;
        socket
            .connect(&SocketAddr::new(0, 0))
            .map_err(|e| format!("connexion netlink : {e}"))?;
        let sent = socket
            .send(&buffer, 0)
            .map_err(|e| format!("envoi netlink : {e}"))?;
        if sent != buffer.len() {
            return Err("envoi netlink incomplet".to_string());
        }
        let mut answer = vec![0u8; 8192];
        let received = socket
            .recv(&mut &mut answer[..], 0)
            .map_err(|e| format!("réponse netlink : {e}"))?;
        let reply = answer
            .get(..received)
            .ok_or_else(|| "réponse netlink hors du tampon de réception".to_string())?;
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(reply)
            .map_err(|e| format!("réponse netlink illisible : {e}"))?;
        match message.payload {
            NetlinkPayload::Error(error) if error.code.is_none() => Ok(()),
            NetlinkPayload::Error(error) => Err(format!("refus du noyau : {}", error.to_io())),
            _ => Err("réponse netlink inattendue".to_string()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn loopback_exists_and_an_unknown_link_does_not() {
            assert!(exists("lo"));
            assert!(!exists("orion-absent0"));
        }

        #[test]
        fn deleting_an_unknown_link_is_an_error() {
            // Refused either way: `EPERM` without `CAP_NET_ADMIN`, `ENODEV`
            // with it. Never a silent success.
            assert!(delete("orion-absent0").is_err());
        }

        #[test]
        fn a_successful_removal_needs_nothing_more() {
            let events = std::sync::Mutex::new(Vec::new());
            let sink: EventSink =
                std::sync::Arc::new(move |event| events.lock().unwrap().push(event));
            assert_eq!(finish_removal("orion-absent0", Ok(()), true, &sink), Ok(()));
        }

        #[test]
        fn an_error_whose_link_is_gone_is_reported_and_not_returned() {
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let collected = seen.clone();
            let sink: EventSink = std::sync::Arc::new(move |event| {
                collected.lock().unwrap().push(format!("{event:?}"))
            });
            let result =
                finish_removal("orion-absent0", Err("resolvconf".to_string()), true, &sink);
            assert_eq!(result, Ok(()));
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert!(seen[0].contains("resolvconf"));
            assert!(seen[0].contains("DNS"));
        }
    }
}

/// The prefixes the Linux kernel routes through the adapter named `ifname`.
#[cfg(target_os = "linux")]
fn kernel_routed_prefixes(ifname: &str) -> Result<Vec<IpAddrMask>, String> {
    let read = |path: &str| std::fs::read_to_string(path).map_err(|e| format!("{path} : {e}"));
    let mut routed = parse_proc_net_route(&read("/proc/net/route")?, ifname)?;
    routed.extend(parse_proc_net_ipv6_route(
        &read("/proc/net/ipv6_route")?,
        ifname,
    )?);
    Ok(routed)
}

/// The IPv4 main-table routes on `ifname`, from `/proc/net/route`.
///
/// Destination and mask are the kernel's big-endian words printed as native
/// integers, hence `to_ne_bytes`. A line that does not parse makes the whole
/// read fail: a skipped line could be the very route being checked.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the Linux route reader calls it")
)]
fn parse_proc_net_route(text: &str, ifname: &str) -> Result<Vec<IpAddrMask>, String> {
    let word = |field: &str| {
        u32::from_str_radix(field, 16)
            .map(|value| Ipv4Addr::from(value.to_ne_bytes()))
            .map_err(|e| format!("/proc/net/route : `{field}` illisible : {e}"))
    };
    let mut routed = Vec::new();
    for line in text.lines().skip(1).filter(|line| !line.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [iface, destination, _, _, _, _, _, mask_field, ..] = fields.as_slice() else {
            return Err(format!("/proc/net/route : ligne inattendue `{line}`"));
        };
        if *iface != ifname {
            continue;
        }
        let mask = u32::from(word(mask_field)?);
        if mask.leading_ones() != mask.count_ones() {
            return Err(format!("/proc/net/route : masque non contigu `{line}`"));
        }
        let cidr = u8::try_from(mask.count_ones()).unwrap_or(u8::MAX);
        routed.push(IpAddrMask::new(IpAddr::V4(word(destination)?), cidr));
    }
    Ok(routed)
}

/// The IPv6 routes on `ifname`, every table, from `/proc/net/ipv6_route`.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the Linux route reader calls it")
)]
fn parse_proc_net_ipv6_route(text: &str, ifname: &str) -> Result<Vec<IpAddrMask>, String> {
    let mut routed = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [destination_field, length_field, _, _, _, _, _, _, _, iface, ..] = fields.as_slice()
        else {
            return Err(format!("/proc/net/ipv6_route : ligne inattendue `{line}`"));
        };
        if *iface != ifname {
            continue;
        }
        let destination = u128::from_str_radix(destination_field, 16)
            .map_err(|e| format!("/proc/net/ipv6_route : `{destination_field}` illisible : {e}"))?;
        let cidr = u8::from_str_radix(length_field, 16)
            .ok()
            .filter(|cidr| *cidr <= 128)
            .ok_or_else(|| format!("/proc/net/ipv6_route : longueur `{length_field}` illisible"))?;
        routed.push(IpAddrMask::new(
            IpAddr::V6(Ipv6Addr::from(destination)),
            cidr,
        ));
    }
    Ok(routed)
}

/// The peers handed to `configure_peer_routing`.
///
/// On Linux, `defguard` 0.12 also routes each peer's endpoint through the
/// physical default gateway — or blackholes it when there is none — in the
/// main table, and nothing ever removes that route: it outlives `down()`, and
/// blackholed it keeps the gateway unreachable on the next network. Linux does
/// not need it: the full tunnel's own packets carry the fwmark that keeps them
/// on the main table, as with `wg-quick`. Without an endpoint, a peer gets
/// exactly the routing it had before 0.12. Elsewhere that route is what keeps
/// a userspace full tunnel from routing its own packets into itself.
fn routing_peers(peers: &[Peer]) -> Vec<Peer> {
    peers
        .iter()
        .cloned()
        .map(|mut peer| {
            if cfg!(target_os = "linux") {
                peer.allowed_ips = linux_routed_prefixes(&peer.allowed_ips);
                peer.endpoint = None;
            }
            peer
        })
        .collect()
}

/// What a read-back is compared with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Observed {
    /// The prefixes the adapter captures: compared with `AllowedIPs`.
    AllowedIps,
    /// The addresses the adapter carries: compared with the profile's
    /// addresses, host for host.
    ///
    /// macOS does not read it back, so there the variant is built by the tests
    /// alone.
    #[cfg_attr(
        target_os = "macos",
        allow(dead_code, reason = "macOS does not read the addresses back")
    )]
    Addresses,
    /// The Linux kernel routes through the adapter: compared with the part of
    /// `AllowedIPs` that [`linux_expected_routes`] says must be routed there.
    ///
    /// Only Linux reads it back, so elsewhere the variant is built by the
    /// tests alone.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only the Linux kernel route check reads it")
    )]
    KernelRoutes,
}

/// One read-back of the capture, and where it was read.
struct CaptureObservation {
    /// Named in the message when the read fails.
    source: &'static str,
    /// Which requested list this read-back answers.
    observed: Observed,
    /// The prefixes found there, or why they could not be read.
    applied: Result<Vec<IpAddrMask>, String>,
}

/// What `up()` asked the driver for: the peer's `AllowedIPs` and the
/// adapter's addresses.
struct RequestedCapture<'a> {
    allowed_ips: &'a [IpAddrMask],
    addresses: &'a [IpAddrMask],
}

/// Whether a route is for one of `prefixes`, however either is written.
#[cfg(any(target_os = "linux", windows))]
fn keeping(prefixes: &[IpAddrMask]) -> impl Fn(IpAddr, u8) -> bool {
    let kept: HashSet<IpAddrMask> = prefixes.iter().map(canonical_prefix).collect();
    move |network, length| kept.contains(&canonical_prefix(&IpAddrMask::new(network, length)))
}

/// The routes of `routed` that no prefix of `wanted` asks for. A family of which
/// a wanted prefix has no route keeps them all: blocked rather than in clear.
#[cfg(any(target_os = "linux", windows))]
fn former_routes(routed: &[(IpAddr, u8)], wanted: &[IpAddrMask]) -> Vec<(IpAddr, u8)> {
    let carried: Vec<_> = routed
        .iter()
        .map(|(network, length)| IpAddrMask::new(*network, *length))
        .collect();
    let lacking = missing_allowed_ips(wanted, &carried);
    let keeps = keeping(wanted);
    routed
        .iter()
        .filter(|(network, length)| {
            !keeps(*network, *length)
                && !lacking
                    .iter()
                    .any(|gap| gap.address.is_ipv4() == network.is_ipv4())
        })
        .copied()
        .collect()
}

/// A prefix with its host bits cleared.
///
/// `10.1.2.3/8` and `10.0.0.0/8` capture the same traffic, and a driver may
/// hand back either form: comparing them as written would report a gap that
/// does not exist, or hide one behind a spelling.
fn canonical_prefix(prefix: &IpAddrMask) -> IpAddrMask {
    let network = match prefix.address {
        IpAddr::V4(address) => {
            // `min(32)` bounds the count, so the subtraction stays non-negative.
            let host_bits = 32u32.saturating_sub(u32::from(prefix.cidr.min(32)));
            let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
        }
        IpAddr::V6(address) => {
            // `min(128)` bounds the count, so the subtraction stays non-negative.
            let host_bits = 128u32.saturating_sub(u32::from(prefix.cidr.min(128)));
            let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
        }
    };
    IpAddrMask::new(network, prefix.cidr)
}

/// Requested prefixes absent from `applied`, canonical, in the requested
/// order and without repetition.
///
/// Exact membership, not coverage: a broader applied prefix does not stand
/// for a narrower requested one. The driver strips whole entries, never
/// rewrites them, so an entry that is not there verbatim is an entry it
/// dropped. Extra applied prefixes are not a gap and are ignored.
fn missing_allowed_ips(requested: &[IpAddrMask], applied: &[IpAddrMask]) -> Vec<IpAddrMask> {
    let applied: HashSet<IpAddrMask> = applied.iter().map(canonical_prefix).collect();
    let mut missing: Vec<IpAddrMask> = Vec::new();
    for prefix in requested.iter().map(canonical_prefix) {
        if !applied.contains(&prefix) && !missing.contains(&prefix) {
            missing.push(prefix);
        }
    }
    missing
}

/// Requested addresses the adapter does not carry, in the requested order.
///
/// Compared host for host: Windows reports an address with the on-link
/// prefix length it chose, which says nothing about whether the address is
/// there. An address read back in another spelling is the same address.
fn missing_addresses(requested: &[IpAddrMask], carried: &[IpAddrMask]) -> Vec<IpAddrMask> {
    let carried: HashSet<IpAddr> = carried.iter().map(|address| address.address).collect();
    let mut missing: Vec<IpAddrMask> = Vec::new();
    for address in requested {
        if !carried.contains(&address.address) && !missing.contains(address) {
            missing.push(address.clone());
        }
    }
    missing
}

/// `address:port` or `host.name:port`: a shape a key does not take.
fn is_endpoint_shaped(value: &str) -> bool {
    value.parse::<std::net::SocketAddr>().is_ok()
        || value.rsplit_once(':').is_some_and(|(host, port)| {
            port.parse::<u16>().is_ok()
                && host.len() <= 253
                // A long run without a dot reads as key material, not a name.
                && (host.contains('.') || host.len() < 32)
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        })
}

fn private_key_refusal(key: &str) -> anyhow::Error {
    anyhow::anyhow!("clé privée du client invalide ({})", characters(key))
}

/// What an error says of a refused value: its length, never its content.
fn characters(value: &str) -> String {
    format!("{} caractères", value.chars().count())
}

/// The profile's addresses, as the adapter is given them: the virtual address,
/// then the IPv6 address when the profile has one (`ADRESSAGE-IPV6.md` §7.3).
///
/// Validated here, before the interface exists, like everything else that can
/// fail without a side effect. A profile without `address_v6` yields exactly
/// the one address it always did.
fn adapter_addresses(profile: &ClientProfile) -> anyhow::Result<Vec<IpAddrMask>> {
    let address = profile
        .address
        .as_deref()
        .filter(|a| !a.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("adresse virtuelle absente du profil (enrôlement non effectué ?)")
        })?;
    let address = IpAddrMask::from_str(address)
        .map_err(|_| anyhow::anyhow!("adresse invalide ({})", characters(address)))?;
    let mut addresses = vec![address];
    if let Some(address_v6) = profile
        .address_v6
        .as_deref()
        .filter(|a| !a.trim().is_empty())
    {
        // The import rule, not a looser parse: a profile reaching the data
        // plane carries the `/128` host the gateway assigned, or nothing.
        crate::profile_import::validate_address_v6(address_v6)?;
        let host = aether::net::parse_vip_v6(address_v6.trim())
            .map_err(|e| anyhow::anyhow!("adresse IPv6 `{address_v6}` invalide : {e}"))?;
        addresses.push(IpAddrMask::new(IpAddr::V6(host), 128));
    }
    Ok(addresses)
}

/// Verdict on the capture, from every read-back available.
///
/// A prefix missing from **any** source is missing: a driver that holds
/// `::/0` with no route to it captures nothing. A known gap outranks an
/// unreadable source, because it is the worse fact and it is certain; only
/// when nothing is known to be missing does a failed read make the verdict
/// `Unverified` — never `Complete`.
///
/// An address the adapter does not carry is part of the same verdict: it is
/// as much a fact about what was applied as a stripped prefix, and as silent
/// on Windows.
fn assess_capture(
    requested: &RequestedCapture<'_>,
    observations: &[CaptureObservation],
) -> CaptureCheck {
    let mut missing: HashSet<IpAddrMask> = HashSet::new();
    let mut absent: HashSet<IpAddrMask> = HashSet::new();
    let mut unread: Vec<String> = Vec::new();
    for observation in observations {
        match (&observation.applied, observation.observed) {
            (Ok(applied), Observed::AllowedIps) => {
                missing.extend(missing_allowed_ips(requested.allowed_ips, applied));
            }
            (Ok(carried), Observed::Addresses) => {
                absent.extend(missing_addresses(requested.addresses, carried));
            }
            (Ok(routed), Observed::KernelRoutes) => {
                let expected = linux_expected_routes(requested.allowed_ips);
                for gap in missing_allowed_ips(&expected, routed) {
                    if missing_allowed_ips(std::slice::from_ref(&gap), requested.allowed_ips)
                        .is_empty()
                    {
                        missing.insert(gap);
                    } else {
                        // A default route no profile wrote stands for the
                        // whole family: what was written is what is lost.
                        missing.extend(
                            missing_allowed_ips(requested.allowed_ips, &[])
                                .into_iter()
                                .filter(|written| {
                                    written.address.is_ipv4() == gap.address.is_ipv4()
                                }),
                        );
                    }
                }
            }
            (Err(reason), _) => unread.push(format!("{} : {reason}", observation.source)),
        }
    }
    if !missing.is_empty() || !absent.is_empty() {
        // Back in the profile's order: the sets only served the union.
        let missing = missing_allowed_ips(requested.allowed_ips, &[])
            .into_iter()
            .filter(|prefix| missing.contains(prefix))
            .map(|prefix| prefix.to_string())
            .collect();
        let missing_addresses = missing_addresses(requested.addresses, &[])
            .into_iter()
            .filter(|address| absent.contains(address))
            .map(|address| address.to_string())
            .collect();
        return CaptureCheck::Incomplete {
            missing,
            missing_addresses,
        };
    }
    if !unread.is_empty() {
        return CaptureCheck::Unverified {
            reason: unread.join(" ; "),
        };
    }
    CaptureCheck::Complete
}

/// What a capture verdict says is not carried.
fn gap_of(check: &CaptureCheck) -> HashSet<String> {
    match check {
        CaptureCheck::Incomplete {
            missing,
            missing_addresses,
        } => missing
            .iter()
            .cloned()
            .chain(missing_addresses.iter().map(|a| format!("address {a}")))
            .collect(),
        CaptureCheck::Complete | CaptureCheck::Unverified { .. } => HashSet::new(),
    }
}

/// `mtu`, or the smallest that IPv6 accepts when the interface captures any:
/// below it the system drops IPv6 from the interface, routes included, and that
/// traffic would leave in clear.
fn mtu_keeping_ipv6(mtu: u32, requested: &RequestedCapture<'_>) -> u32 {
    let captures_ipv6 = requested
        .allowed_ips
        .iter()
        .chain(requested.addresses)
        .any(|prefix| prefix.address.is_ipv6());
    if captures_ipv6 {
        mtu.max(aether::mtu::MTU_MIN_IPV6)
    } else {
        mtu
    }
}

/// The MTU of the packets that really pass a mounted interface: the link's or
/// the interface's, the lower one. A link that cannot be read tells nothing
/// new.
fn passing_mtu(link: Option<u32>, interface: Option<u32>, before: Option<u32>) -> Option<u32> {
    match link {
        Some(link) => Some(interface.map_or(link, |interface| interface.min(link))),
        None => before,
    }
}

/// Changes the MTU of a mounted interface, its addresses and routes untouched.
#[cfg(target_os = "linux")]
fn set_interface_mtu(ifname: &str, mtu: u32) -> Result<(), String> {
    linux_link::set_mtu(ifname, mtu)
}

#[cfg(windows)]
fn set_interface_mtu(ifname: &str, mtu: u32) -> Result<(), String> {
    crate::mtu::set_interface_mtu(ifname, mtu)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn set_interface_mtu(_ifname: &str, _mtu: u32) -> Result<(), String> {
    Err("non pris en charge sur ce système".into())
}

/// Does a `Leave` keep the resolvers applied earlier on this adapter? On Linux
/// defguard skips an empty list, so they stay until `down`. Elsewhere the same
/// empty configuration clears them.
fn leave_keeps_earlier_dns(
    linux: bool,
    decision: &DnsDecision,
    previous: Option<&DnsDecision>,
) -> bool {
    linux
        && matches!(decision, DnsDecision::Leave { .. })
        && matches!(previous, Some(DnsDecision::Apply { .. }))
}

/// Reason of a Linux `Leave` that keeps the earlier resolvers (R9).
const LINUX_EMPTY_LIST_REASON: &str = "liste vide non appliquée sous Linux : le DNS précédent \
     reste jusqu'à la déconnexion";

/// Applies a DNS decision to the adapter and reports the verdict. Returns the
/// decision now on the adapter, or `None` when the driver refused it.
///
/// A refusal is an event, never an error: the adapter stays mounted whatever
/// the resolvers do, and the user is told which ones were not set.
fn apply_dns(
    api: &dyn WireguardInterfaceApi,
    decision: &DnsDecision,
    previous: Option<&DnsDecision>,
    sink: &EventSink,
) -> Option<DnsDecision> {
    let servers: Vec<IpAddr> = match decision {
        DnsDecision::Apply { servers, .. } => servers.iter().copied().map(IpAddr::V4).collect(),
        // On Windows the same empty configuration clears the NRPT rule and the
        // adapter's DNS; on Linux `leave_keeps_earlier_dns` decides below.
        DnsDecision::Leave { .. } => Vec::new(),
    };
    let config = match decision {
        DnsDecision::Apply { .. } => DnsConfig::full_tunnel(&servers),
        DnsDecision::Leave { .. } => DnsConfig::default(),
    };
    let keeps_earlier = leave_keeps_earlier_dns(cfg!(target_os = "linux"), decision, previous);
    match api.set_dns(&config) {
        Ok(()) if keeps_earlier => {
            sink(ClientEvent::log(
                "warn",
                format!("DNS du tunnel non modifié : {LINUX_EMPTY_LIST_REASON}"),
            ));
            sink(ClientEvent::dns(DnsCheck::Failed {
                reason: LINUX_EMPTY_LIST_REASON.to_string(),
            }));
            previous.cloned()
        }
        Ok(()) => {
            sink(ClientEvent::dns(decision.check()));
            Some(decision.clone())
        }
        Err(e) => {
            sink(ClientEvent::dns(DnsCheck::Failed {
                reason: format!("résolveurs DNS refusés par le pilote : {e}"),
            }));
            None
        }
    }
}

/// What the user is told about a capture verdict.
///
/// The verdict itself goes first, for the posture panel. A gap is then an
/// `Error`: it is the one fact the screen cannot be allowed to bury in the
/// log, since everything else about the tunnel looks healthy. An unreadable
/// capture is a warning: nothing is known to leak, but nothing is proven.
///
/// A missing address is a warning, not an error: on its own it leaks nothing —
/// the adapter simply does not speak that family. When its family's prefixes
/// are missing too, which is the Windows case, the error already says what
/// leaks.
fn capture_events(check: &CaptureCheck) -> Vec<ClientEvent> {
    let mut events = vec![ClientEvent::capture(check.clone())];
    match check {
        CaptureCheck::Complete => events.push(ClientEvent::log(
            "info",
            "AllowedIPs et adresses appliqués vérifiés sur l'adaptateur",
        )),
        CaptureCheck::Incomplete {
            missing,
            missing_addresses,
        } => {
            if !missing.is_empty() {
                events.push(ClientEvent::Error {
                    message: format!(
                        "AllowedIPs non appliqués par le pilote : {} — ce trafic n'est pas \
                         capté par le tunnel et peut sortir en clair par l'interface physique",
                        missing.join(", ")
                    ),
                });
            }
            if !missing_addresses.is_empty() {
                events.push(ClientEvent::log(
                    "warn",
                    format!(
                        "adresse non posée par le pilote sur l'adaptateur : {} — le tunnel ne \
                         porte pas cette famille d'adresses",
                        missing_addresses.join(", ")
                    ),
                ));
            }
        }
        CaptureCheck::Unverified { reason } => events.push(ClientEvent::log(
            "warn",
            format!(
                "capture du tunnel non vérifiée ({reason}) — les AllowedIPs et adresses \
                 réellement appliqués sont inconnus"
            ),
        )),
    }
    events
}

/// Only "not found" establishes absence: an unreadable path says nothing.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn path_is_gone(path: &std::path::Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Completes a failed removal of a userspace (macOS) interface, which drops the
/// control socket before it restores DNS: once the socket is gone, so is the
/// interface.
#[cfg(any(target_os = "macos", test))]
fn finish_userspace_removal(
    socket: &std::path::Path,
    result: Result<(), String>,
    sink: &EventSink,
) -> Result<(), String> {
    let Err(error) = result else {
        return Ok(());
    };
    if !path_is_gone(socket) {
        return Err(error);
    }
    sink(ClientEvent::log(
        "warn",
        format!("interface supprimée, DNS peut-être non rétabli ({error})"),
    ));
    Ok(())
}

/// A private key as the kernel reads it back: Curve25519 clamping applied.
#[cfg(target_os = "linux")]
fn clamped(key: &Key) -> Key {
    let mut bytes = key.as_array();
    let [first, .., last] = &mut bytes;
    *first &= 248;
    *last = (*last & 127) | 64;
    Key::new(bytes)
}

/// Whether a mounted adapter already carries everything `config` sets on the
/// interface, and captures the prefixes of `peer`: then only the peer changes.
#[cfg(target_os = "linux")]
fn already_carries(
    config: &InterfaceConfiguration,
    peer: &Peer,
    host: &Host,
    addresses: &[(IpAddr, u8)],
    mtu: Option<u32>,
) -> bool {
    let prefixes = |list: &mut dyn Iterator<Item = &IpAddrMask>| {
        list.map(canonical_prefix)
            .collect::<std::collections::HashSet<_>>()
    };
    let wanted: std::collections::HashSet<_> = config
        .addresses
        .iter()
        .map(|a| (a.address, a.cidr))
        .collect();
    let port = config.port == 0 || host.listen_port == config.port;
    let same_key = Key::try_from(config.prvkey.as_str()).is_ok_and(|key| {
        host.private_key
            .as_ref()
            .is_some_and(|held| clamped(held) == clamped(&key))
    });
    same_key
        && port
        && config.mtu.is_none_or(|wanted| mtu == Some(wanted))
        && wanted == addresses.iter().copied().collect()
        // A prefix the new peer no longer lists would stay routed.
        && prefixes(&mut host.peers.values().flat_map(|p| &p.allowed_ips))
            == prefixes(&mut peer.allowed_ips.iter())
}

/// Poses a guard beside every route through the adapter.
#[cfg(target_os = "linux")]
fn guard_tunnel_routes(routing: &dyn routes::Routing, ifname: &str) -> anyhow::Result<()> {
    routing
        .link(ifname)
        .and_then(|link| routing.through(link.index))
        .and_then(|through| routing.block(&through))
        .map_err(|e| anyhow::anyhow!("garde des routes du tunnel : {e}"))
}

/// Takes off the guards the pose no longer needs: those whose route is back,
/// and those of prefixes `allowed_ips` does not list. A prefix asked for and
/// not routed again stays unreachable until a pose or a removal.
#[cfg(target_os = "linux")]
fn lift_guard(
    routing: &dyn routes::Routing,
    ifname: &str,
    allowed_ips: &[IpAddrMask],
    sink: &EventSink,
) {
    let asked: std::collections::HashSet<_> = linux_routed_prefixes(allowed_ips)
        .iter()
        .map(canonical_prefix)
        .map(|p| (p.address, p.cidr))
        .collect();
    let lifted = routing
        .link(ifname)
        .and_then(|link| routing.through(link.index))
        .and_then(|routed| {
            let mut guards = routing.guards()?;
            guards.retain(|guard| {
                routed.contains(guard) || !asked.contains(&(guard.destination, guard.prefix))
            });
            routing.unblock(&guards)
        });
    // The routes are posed and win over any guard: the tunnel carries.
    if let Err(e) = lifted {
        sink(ClientEvent::log(
            "warn",
            format!("routes de garde non retirées : {e}"),
        ));
    }
}

/// The network of `allowed_ips` that sends the tunnel's own packets back into
/// it, `None` when they leave (D-197).
///
/// Only a family routed as a default route has its encrypted packets marked:
/// under any other prefix that covers the gateway, they follow the main table.
/// A local route may still let them out, so the kernel is asked. It having no
/// answer proves nothing, and refuses nothing. A link-local gateway names its
/// interface, and no route sends it elsewhere.
#[cfg(target_os = "linux")]
fn prefix_swallowing_the_gateway(
    routing: &dyn routes::Routing,
    ifname: &str,
    allowed_ips: &[IpAddrMask],
    gateway: IpAddr,
) -> Option<IpAddrMask> {
    if matches!(gateway, IpAddr::V6(ip) if ip.is_unicast_link_local()) {
        return None;
    }
    let covering = linux_routed_prefixes(allowed_ips)
        .iter()
        .map(canonical_prefix)
        .filter(|prefix| {
            prefix.address.is_ipv4() == gateway.is_ipv4()
                && canonical_prefix(&IpAddrMask::new(gateway, prefix.cidr)) == *prefix
        })
        .max_by_key(|prefix| prefix.cidr)
        .filter(|prefix| !is_default_route(prefix))?;
    let exit = routing
        .link(ifname)
        .and_then(|link| Ok(routing.exit_towards(gateway)? == Some(link.index)));
    match exit {
        Ok(swallowed) => swallowed.then_some(covering),
        Err(error) => {
            tracing::warn!(%error, "the route to the gateway could not be read");
            None
        }
    }
}

/// Takes every guard off: the traffic is given back.
#[cfg(target_os = "linux")]
fn sweep_guards(routing: &dyn routes::Routing, sink: Option<&EventSink>) {
    let swept = routing.guards().and_then(|guards| routing.unblock(&guards));
    if let Err(e) = swept {
        tracing::warn!(error = %e, "guard routes left on the machine");
        if let Some(sink) = sink {
            sink(ClientEvent::log(
                "warn",
                format!("routes de garde non retirées : {e}"),
            ));
        }
    }
}

/// What the pose of a peer is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PoseKind {
    /// Its key is the tunnel's.
    Tunnel,
    /// Its key is held by nobody else: the adapter only captures.
    Hold,
}

impl WireGuardBackend {
    /// Removes the peer and adds it again, the interface untouched.
    ///
    /// Updating the PSK in place would keep the current session, and no
    /// handshake would come to prove the new PSK (spec §12.3). Removing the peer
    /// drops its session keys; re-adding it makes the keep-alive start a
    /// handshake at once. The adapter stays mounted throughout, its routes too:
    /// what they capture meanwhile is dropped.
    ///
    /// `api`: held across the Windows call too, the driver configuration is
    /// written by one caller at a time.
    fn replace_peer(&self, api: &dyn WireguardInterfaceApi, peer: &Peer) -> anyhow::Result<()> {
        #[cfg(windows)]
        {
            let _ = api;
            replace_peer_on_adapter(&self.ifname, peer)
        }
        #[cfg(not(windows))]
        {
            api.remove_peer(&peer.public_key)
                .map_err(|e| anyhow::anyhow!("retrait du pair : {e}"))?;
            api.configure_peer(peer)
                .map_err(|e| anyhow::anyhow!("réinscription du pair : {e}"))
        }
    }

    /// Gives a mounted adapter its new peer without configuring the interface,
    /// when it already carries the rest. `false`: nothing was touched.
    #[cfg(target_os = "linux")]
    fn replace_peer_only(
        &self,
        api: &dyn WireguardInterfaceApi,
        config: &InterfaceConfiguration,
        peer: &Peer,
    ) -> anyhow::Result<bool> {
        let read = api
            .read_interface_data()
            .map_err(|e| e.to_string())
            .and_then(|host| {
                let link = self.routing.link(&self.ifname).map_err(|e| e.to_string())?;
                let addresses = self
                    .routing
                    .addresses(link.index)
                    .map_err(|e| e.to_string())?;
                Ok((host, link, addresses))
            });
        // An adapter that cannot be read is configured again, under guard.
        let Ok((host, link, addresses)) = read else {
            return Ok(false);
        };
        if !already_carries(config, peer, &host, &addresses, link.mtu) {
            return Ok(false);
        }
        // Removed first, the same key included: the pose re-creates the peer.
        for key in host.peers.keys() {
            api.remove_peer(key)
                .map_err(|e| anyhow::anyhow!("retrait du pair : {e}"))?;
        }
        api.configure_peer(peer)
            .map_err(|e| anyhow::anyhow!("inscription du pair : {e}"))?;
        Ok(true)
    }

    /// Takes off the adapter what only the former profile put there (ECA-65).
    /// Windows keeps its addresses and its routes, and Linux its IPv6 routes:
    /// `defguard` only adds, and the kernel drops the rest with the addresses.
    #[cfg(target_os = "linux")]
    fn remove_former_profile(&self, requested: &RequestedCapture<'_>) -> Result<(), String> {
        let wanted = linux_routed_prefixes(requested.allowed_ips);
        self.routing
            .link(&self.ifname)
            .and_then(|link| {
                let mut routes = self.routing.through(link.index)?;
                let routed: Vec<_> = routes.iter().map(|r| (r.destination, r.prefix)).collect();
                let former = former_routes(&routed, &wanted);
                routes.retain(|route| former.contains(&(route.destination, route.prefix)));
                self.routing.unroute(link.index, &routes)
            })
            .map_err(|e| e.to_string())
    }

    #[cfg(windows)]
    fn remove_former_profile(&self, requested: &RequestedCapture<'_>) -> Result<(), String> {
        use crate::net_pin::windows_impl;

        let index = windows_impl::interface_index(&self.ifname)
            .ok_or_else(|| format!("adaptateur {} introuvable", self.ifname))?;
        let addresses: Vec<_> = requested
            .addresses
            .iter()
            .map(|a| (a.address, a.cidr))
            .collect();
        windows_impl::keep_only(
            index,
            &addresses,
            keeping(requested.allowed_ips),
            |routed| former_routes(routed, requested.allowed_ips),
        )
        .map_err(|e| format!("{e:#}"))
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[expect(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "the other platforms can fail"
    )]
    fn remove_former_profile(&self, _requested: &RequestedCapture<'_>) -> Result<(), String> {
        Ok(())
    }

    /// [`VpnBackend::up`] and [`VpnBackend::hold_traffic`]: the same mount.
    fn mount(
        &self,
        profile: &ClientProfile,
        kind: PoseKind,
        sink: &EventSink,
    ) -> anyhow::Result<()> {
        // Up to the creation of the interface included, a failure has posed
        // nothing and says so (§12.2): the peer the driver carried, it still
        // carries. From the configuration on, it may have gone through in part.
        let (mut config, peer, link_mtu, api) = self
            .prepare_up(profile, sink)
            .map_err(super::NothingPosed::wrap)?;
        // The peer now about to be posed, not before: the reads of the previous
        // one stand until then.
        *self.peer_key() = Some(peer.public_key.clone());

        // 3. Configuration. On failure we propagate the error WITHOUT
        //    unmounting (ADR-001 §3 bis): on Linux the guards then hold the
        //    prefixes; on Windows the adapter keeps the addresses and routes
        //    it had; elsewhere what a half-configured one keeps in is not
        //    verified.
        //
        //    On Linux that configuration takes the addresses off, and the
        //    routes with them: only the peer changes when the interface
        //    already carries the rest, as [`Mounted`] remembers it, or as the
        //    kernel says it on Linux. A route or an address that another
        //    program took off since is put back by a configuration. The peer
        //    table is not asked, a replacement rewrites it.
        let addresses = config.addresses.clone();
        let requested = RequestedCapture {
            allowed_ips: &peer.allowed_ips,
            addresses: &addresses,
        };
        let fitting = link_mtu.map(|mtu| mtu_keeping_ipv6(mtu, &requested));
        // On Windows the library takes the adapter down and up again when it is
        // given an MTU, and a mounted one then lets the traffic out (ECA-61):
        // the MTU is set on its own, below.
        config.mtu = fitting.filter(|_| !cfg!(windows));
        let mut wanted = Mounted::of(&config, &peer)?;
        let carried = self.mounted().take();
        let now = gap_of(&assess_capture(&requested, &self.observe_interface()));
        let carried = carried.filter(|carried| carried.carries(&wanted, &now));
        let configured = carried.is_none();
        let mut before = None;
        if let Some(carried) = carried {
            if let Err(error) = self.replace_peer(api.as_ref(), &peer) {
                // The addresses and routes are untouched: the next pose may
                // still replace the peer alone.
                *self.mounted() = Some(carried);
                return Err(error);
            }
            before = self.tunnel_mtu();
            wanted = carried;
        } else {
            #[cfg(target_os = "linux")]
            let kept = self.replace_peer_only(api.as_ref(), &config, &peer)?;
            #[cfg(not(target_os = "linux"))]
            let kept = false;
            if !kept {
                // Guarded first: nothing leaves while the routes are off (D-190).
                #[cfg(target_os = "linux")]
                guard_tunnel_routes(self.routing.as_ref(), &self.ifname)?;
                api.configure_interface(&config)
                    .map_err(|e| anyhow::anyhow!("configuration de l'interface : {e}"))?;
            }
        }
        if let Some(mtu) = fitting.filter(|_| wanted.mtu_unsure || wanted.mtu != fitting) {
            let outcome = set_interface_mtu(&self.ifname, mtu);
            if let Err(error) = &outcome {
                sink(ClientEvent::log(
                    "warn",
                    format!(
                        "MTU du tunnel non adaptée au lien, en partie ou pas du tout : des \
                         paquets peuvent se perdre ({error})"
                    ),
                ));
            }
            wanted.record_mtu(mtu, outcome.is_ok());
        }
        let tunnel_mtu = passing_mtu(link_mtu, wanted.mtu, before);
        if !configured {
            // The routing below may fail: the interface is as it was, and the
            // next pose reads its routes again.
            *self.mounted() = Some(wanted.clone());
        }
        // Kept once the interface really carries it: a failed configuration
        // must not leave a renewal path chosen from an MTU never applied.
        *self
            .tunnel_mtu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tunnel_mtu;
        // The pose re-creates the peer on every platform: `set_host` carries
        // `ReplacePeers` (defguard 0.12.6 `host.rs` l. 239-241), and the
        // userspace and wireguard-nt writers replace the peer list too. The new
        // peer has no handshake, so the reference is `Never` by construction,
        // and nothing is read here (see `take_pose_reference`).
        *self.pose_reference() = Some(HandshakeReading::Never);
        #[cfg(test)]
        if let Some(mid_pose) = self
            .mid_pose
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
        {
            mid_pose()?;
        }
        api.configure_peer_routing(&routing_peers(&config.peers))
            .map_err(|e| anyhow::anyhow!("routage du pair : {e}"))?;
        #[cfg(target_os = "linux")]
        lift_guard(self.routing.as_ref(), &self.ifname, &peer.allowed_ips, sink);
        // Last: the new profile is in place, nothing it captures is given back.
        let former = if configured {
            self.remove_former_profile(&requested)
        } else {
            Ok(())
        };
        if let Err(error) = &former {
            sink(ClientEvent::log(
                "warn",
                format!(
                    "adresses ou routes du profil précédent non retirées : une partie du réseau \
                     peut rester bloquée jusqu'à la déconnexion ({error})"
                ),
            ));
        }
        // `defguard` chose the mark while it routed a default route: the
        // negotiation socket needs the same one to leave the tunnel.
        #[cfg(target_os = "linux")]
        crate::net_pin::set_off_tunnel_mark(
            api.read_interface_data()
                .map_err(|e| anyhow::anyhow!("relecture de l'interface : {e}"))?
                .fwmark,
        );

        // The backend sees a filled or empty slot, never where the secret
        // came from. It's `upgrade_to_post_quantum` that later names it
        // static PSK or PQC PSK; here, announcing "post-quantum" would be a
        // claim we have no way to back up.
        let pq = if profile.has_preshared_key() {
            "slot PresharedKey renseigné"
        } else {
            "slot PresharedKey vide (Curve25519 seul)"
        };
        sink(ClientEvent::log(
            "info",
            match kind {
                PoseKind::Tunnel => format!("pair configuré vers {} — {pq}", profile.endpoint),
                PoseKind::Hold => format!(
                    "trafic du profil retenu ({}) jusqu'à la fin de la connexion",
                    profile.allowed_ips
                ),
            },
        ));

        // 4. Read back what was really applied (see the module header).
        //
        //    A gap returns `Ok`, with the verdict on the event stream, and
        //    that is a choice, not leniency:
        //    - an `Err` would not remove the leak — it would fail the
        //      connection, abort the confirmation of a negotiated profile and
        //      lose the IPv4 capture that *is* in place;
        //    - reconfiguring again would hit the same missing family, and a
        //      silent retry is precisely what must not hide the gap.
        //    So the tunnel keeps what it carries, and the gap is stated where
        //    the user looks: an error on screen and an amber posture row.
        let observed = self.observe_capture(api.as_ref(), &peer.public_key);
        let capture = assess_capture(&requested, &observed);
        if configured {
            wanted.lacking = gap_of(&capture);
        } else {
            wanted.forget_filled(&observed, &gap_of(&capture));
        }
        // With something left of another profile, the next pose tries again.
        *self.mounted() = former.is_ok().then_some(wanted);
        let decision = decide(profile, self.retained_for(profile).as_ref());
        let previous = self.dns_applied().clone();
        let applied = apply_dns(api.as_ref(), &decision, previous.as_ref(), sink);
        self.record_dns(applied);
        drop(api);
        for event in capture_events(&capture) {
            sink(event);
        }
        // Said again now that the interface exists and blocks: the screen reads
        // the adapter on a state event only.
        sink(ClientEvent::state(TunnelState::Connecting));

        // Last, on an adapter fully posed: it keeps what it captures, but no
        // encrypted packet can leave, and nothing else would say why. Not when
        // it only holds the traffic: another address of the gateway may answer
        // (`addresses_off_tunnel`).
        #[cfg(target_os = "linux")]
        if let (PoseKind::Tunnel, Some(endpoint)) = (&kind, peer.endpoint) {
            let gateway = endpoint.ip();
            if let Some(network) = prefix_swallowing_the_gateway(
                self.routing.as_ref(),
                &self.ifname,
                &peer.allowed_ips,
                gateway,
            ) {
                return Err(super::swallowed_gateway(&network.to_string(), gateway));
            }
        }

        // We do NOT signal `Up` here: WireGuard is connectionless, state is
        // inferred from a recent handshake. It's `VpnController::poll_handshake`
        // that promotes `Connecting` → `Up` (ADR-001 §3).
        Ok(())
    }
}

#[async_trait]
impl VpnBackend for WireGuardBackend {
    async fn up(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()> {
        self.mount(profile, PoseKind::Tunnel, sink)
    }

    async fn hold_traffic(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()> {
        self.mount(profile, PoseKind::Hold, sink)
    }

    async fn down(&self, sink: &EventSink) -> anyhow::Result<()> {
        // Only path allowed to remove the interface.
        //
        // `mut` is required on Windows — `WireguardInterfaceApi::remove_interface`
        // takes `&mut self` there, versus `&self` elsewhere. Keeping it
        // unconditional avoids a per-platform `cfg`; hence the `allow` for
        // targets where it's superfluous.
        #[allow(
            unused_mut,
            reason = "`mut` is required on Windows only (`remove_interface` takes `&mut self` there)"
        )]
        let mut api = self.api()?;
        let dns_was_set = self.dns_may_remain();
        let result = api.remove_interface().map_err(|e| e.to_string());
        #[cfg(target_os = "linux")]
        let result = linux_link::finish_removal(&self.ifname, result, dns_was_set, sink);
        #[cfg(target_os = "linux")]
        if result.is_ok() {
            sweep_guards(self.routing.as_ref(), Some(sink));
        }
        #[cfg(target_os = "macos")]
        let result = finish_userspace_removal(&self.presence_path(), result, sink);
        // The interface counts as gone only once its removal succeeded; on Linux
        // and macOS, that includes a failure which left it known absent.
        // Otherwise it stays known, with its peer, so that the PSK it carries
        // can still be taken off. DNS and protection may be partly withdrawn:
        // the next connection poses them again, and the error says so.
        // Even when the removal fails: it may have taken off part of what the
        // interface carried, its DNS leak protection on Windows.
        *self.mounted() = None;
        if result.is_ok() {
            self.adapter_up.store(false, Ordering::SeqCst);
            *self.peer_key() = None;
            #[cfg(target_os = "linux")]
            {
                crate::net_pin::set_off_tunnel_mark(None);
                let guard = self
                    .guard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(guard) = guard {
                    guard.dismiss();
                }
            }
            self.dns_left.store(false, Ordering::SeqCst);
            *self.dns_applied() = None;
        } else {
            self.forget_applied_dns();
        }
        *self.pose_reference() = None;
        *self.gateway_dns() = None;
        drop(api);
        let doubt = if dns_was_set {
            " ; la protection DNS du tunnel peut avoir été retirée, et un réglage DNS peut être \
             resté"
        } else {
            ""
        };
        result.map_err(|e| anyhow::anyhow!("suppression de l'interface : {e}{doubt}"))?;

        sink(ClientEvent::log(
            "info",
            format!("interface {} démontée", self.ifname),
        ));
        sink(ClientEvent::state(TunnelState::Down));
        Ok(())
    }

    async fn rekey_peer(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()> {
        profile.validate_for_data_plane()?;
        let addresses = adapter_addresses(profile)?;
        let peer = Self::build_peer(profile)?;
        if !self.adapter_up.load(Ordering::SeqCst) {
            anyhow::bail!(
                "interface {} absente : aucun pair à réinscrire",
                self.ifname
            );
        }
        // Gone behind our back, typically after a removal that failed: said
        // once, and nothing is retried on it. On Windows no read establishes
        // absence safely.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if path_is_gone(&self.presence_path()) {
            self.forget_vanished_interface();
            sink(ClientEvent::log(
                "warn",
                format!(
                    "l'interface {} a disparu : elle n'est plus tenue pour montée",
                    self.ifname
                ),
            ));
            anyhow::bail!("interface {} disparue", self.ifname);
        }
        #[allow(
            unused_mut,
            reason = "`mut` is required on Windows only (`remove_interface` takes `&mut self` there)"
        )]
        let mut api = self.api()?;
        self.mounted().take_if(|carried| {
            carried.peer_key != peer.public_key || carried.allowed_ips != peer.allowed_ips
        });
        self.replace_peer(api.as_ref(), &peer)?;
        // The peer is new on every platform: removed and added on Linux and
        // userspace, replaced on Windows (`REPLACE_PEERS`, wireguard-nt
        // `adapter.rs` l. 231). A new peer has no handshake, so `Never` holds.
        *self.pose_reference() = Some(HandshakeReading::Never);
        api.configure_peer_routing(&routing_peers(std::slice::from_ref(&peer)))
            .map_err(|e| anyhow::anyhow!("routage du pair : {e}"))?;
        let observed = self.observe_capture(api.as_ref(), &peer.public_key);
        drop(api);
        *self.peer_key() = Some(peer.public_key.clone());
        let capture = assess_capture(
            &RequestedCapture {
                allowed_ips: &peer.allowed_ips,
                addresses: &addresses,
            },
            &observed,
        );
        if let Some(carried) = self.mounted().as_mut() {
            carried.forget_filled(&observed, &gap_of(&capture));
        }
        for event in capture_events(&capture) {
            sink(event);
        }
        sink(ClientEvent::log(
            "info",
            "pair réinscrit — session WireGuard réinitialisée".to_string(),
        ));
        Ok(())
    }

    async fn apply_gateway_dns(
        &self,
        profile: &ClientProfile,
        proposal: ClientDnsProposal,
        sink: &EventSink,
    ) -> anyhow::Result<()> {
        // The API lock comes first, as in `down`: the check that the adapter
        // is up and the store of the proposal cannot interleave with a `down`.
        let api = self.api()?;
        // A proposal that lands once the adapter is down is stale: the next
        // `up` asks the gateway again.
        if !self.adapter_up.load(Ordering::SeqCst) {
            return Ok(());
        }
        let mut retained = self.gateway_dns();
        *retained = Some((profile.name.clone(), proposal));
        let decision = decide(profile, retained.as_ref().map(|(_, proposal)| proposal));
        drop(retained);
        // The servers already on the adapter are not written again: on Windows
        // that clears and rewrites the NRPT rule, with a window that has none.
        let previous = self.dns_applied().clone();
        if matches!(
            (&decision, previous.as_ref()),
            (
                DnsDecision::Apply { servers: wanted, .. },
                Some(DnsDecision::Apply { servers: current, .. }),
            ) if wanted == current
        ) {
            sink(ClientEvent::dns(decision.check()));
            return Ok(());
        }
        let applied = apply_dns(api.as_ref(), &decision, previous.as_ref(), sink);
        self.record_dns(applied);
        Ok(())
    }

    async fn transfer_bytes(&self) -> Option<u64> {
        let peer_key = self.peer_key().clone()?;
        let host = self.api().ok()?.read_interface_data().ok()?;
        let peer = host.peers.get(&peer_key)?;
        Some(peer.rx_bytes.saturating_add(peer.tx_bytes))
    }

    async fn last_handshake_age(&self) -> Option<Duration> {
        let peer_key = self.peer_key().clone()?;
        let host = self.api().ok()?.read_interface_data().ok()?;
        let last = host.peers.get(&peer_key)?.last_handshake?;

        // WireGuard reports the epoch as long as no handshake has happened:
        // treat it as "never" rather than "55 years ago".
        if last == UNIX_EPOCH {
            return None;
        }
        handshake_age(last, SystemTime::now())
    }

    async fn last_handshake(&self) -> anyhow::Result<Option<SystemTime>> {
        let Some(peer_key) = self.peer_key().clone() else {
            return Ok(None);
        };
        // Held over the check: a removal holds it until the adapter is no
        // longer taken for mounted, so this read cannot mistake one for a
        // disappearance.
        let api = self.api()?;
        let host = match api.read_interface_data() {
            Ok(host) => host,
            // Gone, routes and all: the answer is "no handshake", so that the
            // poll says so and remounts. Any other failure says nothing about
            // the tunnel and stays an error.
            #[cfg(target_os = "linux")]
            Err(_)
                if self.adapter_up.load(Ordering::SeqCst)
                    && path_is_gone(&self.presence_path()) =>
            {
                self.forget_vanished_interface();
                return Ok(None);
            }
            Err(error) => anyhow::bail!("reading the WireGuard interface: {error}"),
        };
        // A peer absent from the interface has no handshake; WireGuard
        // reports the epoch as long as none has happened.
        Ok(host
            .peers
            .get(&peer_key)
            .and_then(|peer| peer.last_handshake)
            .filter(|last| *last != UNIX_EPOCH))
    }

    fn take_pose_reference(&self) -> HandshakeReading {
        self.pose_reference()
            .take()
            .unwrap_or(HandshakeReading::Unknown)
    }

    fn take_vanished_adapter(&self) -> bool {
        self.vanished.swap(false, Ordering::SeqCst)
    }

    #[cfg(target_os = "linux")]
    fn swallowing_network(&self, profile: &ClientProfile, gateway: IpAddr) -> Option<String> {
        if !self.adapter_is_up() {
            return None;
        }
        let allowed_ips: Vec<_> = crate::profile_import::split_cidr_list(&profile.allowed_ips)
            .iter()
            .filter_map(|entry| IpAddrMask::from_str(entry).ok())
            .collect();
        prefix_swallowing_the_gateway(self.routing.as_ref(), &self.ifname, &allowed_ips, gateway)
            .map(|network| network.to_string())
    }

    fn adapter_is_up(&self) -> bool {
        self.adapter_up.load(Ordering::SeqCst)
    }

    fn tunnel_mtu(&self) -> Option<u32> {
        *self
            .tunnel_mtu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn kind(&self) -> &'static str {
        if cfg!(target_os = "windows") {
            "wireguard-nt"
        } else if cfg!(target_os = "linux") {
            "wireguard-kernel"
        } else {
            "wireguard-userspace"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal before the interface is touched says that nothing was posed
    /// (§12.2). What fails from the configuration on needs a real interface
    /// and is not reachable here.
    #[tokio::test]
    async fn a_refusal_before_the_interface_says_nothing_was_posed() {
        let backend = WireGuardBackend::with_ifname("orion-test0").expect("backend");
        let sink: EventSink = std::sync::Arc::new(|_| {});
        let no_address = ClientProfile {
            address: None,
            ..profile()
        };
        let bad_peer = ClientProfile {
            peer_public_key: "short".into(),
            ..profile()
        };
        for refused in [no_address, bad_peer] {
            let error = backend.up(&refused, &sink).await.expect_err("refused");
            assert!(crate::backend::NothingPosed::marks(&error), "{error:#}");
        }
        assert!(!backend.adapter_is_up());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn former_routes_go_unless_their_family_lacks_one() {
        let prefix = |text: &str| text.parse::<IpAddrMask>().expect("a prefix");
        let route = |text: &str| (prefix(text).address, prefix(text).cidr);
        let routed = ["0.0.0.0/0", "10.0.0.0/24", "::/0", "fd64::/64"].map(route);

        // Written with host bits, a prefix is still the one routed.
        let wanted = [prefix("10.0.0.7/24"), prefix("fd64::/64")];
        assert_eq!(
            former_routes(&routed, &wanted),
            ["0.0.0.0/0", "::/0"].map(route)
        );
        // `fd65::/64` was refused: IPv6 stays blocked, IPv4 is given back.
        let wanted = [prefix("10.0.0.0/24"), prefix("fd65::/64")];
        assert_eq!(former_routes(&routed, &wanted), [route("0.0.0.0/0")]);
        assert_eq!(former_routes(&routed, &[]), routed);
    }

    #[test]
    fn a_userspace_removal_that_lost_its_socket_is_done() {
        let lines: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let recorder = std::sync::Arc::clone(&lines);
        let sink: EventSink = std::sync::Arc::new(move |event| {
            if let ClientEvent::Log { level, message } = event {
                recorder.lock().unwrap().push(format!("{level}: {message}"));
            }
        });
        let failed = || Err("dns refused".to_string());
        let present = std::env::current_exe().expect("test binary");
        let gone = present.with_extension("no-such-socket");

        assert!(finish_userspace_removal(&present, failed(), &sink).is_err());
        // A path that cannot be read is not a path that is gone.
        #[cfg(unix)]
        assert!(finish_userspace_removal(&present.join("x"), failed(), &sink).is_err());
        assert!(finish_userspace_removal(&gone, Ok(()), &sink).is_ok());
        assert!(lines.lock().unwrap().is_empty());
        assert!(finish_userspace_removal(&gone, failed(), &sink).is_ok());
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("warn: ") && lines[0].contains("DNS"));
    }

    /// The interface went after a removal that failed: the next
    /// re-registration establishes it, and nothing is left to retry.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_vanished_interface_ends_the_retries() {
        let backend =
            std::sync::Arc::new(WireGuardBackend::with_ifname("orion-absent0").expect("backend"));
        backend.adapter_up.store(true, Ordering::SeqCst);
        let lines: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let recorder = std::sync::Arc::clone(&lines);
        let sink: EventSink = std::sync::Arc::new(move |event| {
            if let ClientEvent::Log { message, .. } = event {
                recorder.lock().unwrap().push(message);
            }
        });
        let ctrl = crate::backend::VpnController::new(backend.clone());
        let mut orphan = crate::backend::OrphanedPsk::candidate(profile());
        orphan.due = true;
        *ctrl.orphaned.lock().await = Some(orphan);
        *ctrl.state.write().unwrap() = TunnelState::Up;

        for _ in 0..3 {
            ctrl.poll_renewal(sink.clone()).await;
        }

        assert!(!backend.adapter_is_up());
        assert!(ctrl.orphaned.lock().await.is_none());
        assert_eq!(ctrl.state(), TunnelState::Connecting, "announced");
        let lines = lines.lock().unwrap();
        let said = lines.iter().filter(|line| line.contains("a disparu"));
        assert_eq!(said.count(), 1, "{lines:?}");
    }

    /// What a failed removal leaves of the resolvers is still said by the next
    /// one, until a removal succeeds.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_failed_removal_remembers_that_dns_may_remain() {
        let mut backend = WireGuardBackend::with_ifname("lo").expect("backend");
        let lines: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let recorder = std::sync::Arc::clone(&lines);
        let sink: EventSink = std::sync::Arc::new(move |event| {
            if let ClientEvent::Log { message, .. } = event {
                recorder.lock().unwrap().push(message);
            }
        });
        backend.adapter_up.store(true, Ordering::SeqCst);
        *backend.dns_applied() = Some(DnsDecision::Apply {
            servers: vec![Ipv4Addr::new(86, 54, 11, 100)],
            origin: crate::dns::DnsOrigin::Default,
        });

        for _ in 0..2 {
            let error = backend.down(&sink).await.expect_err("refused");
            assert!(
                error.to_string().contains("peut avoir été retirée"),
                "{error}"
            );
            assert!(backend.dns_applied().is_none(), "the next pose applies it");
        }

        // The link is now absent: the removal goes through by netlink.
        backend.ifname = "orion-absent0".into();
        let doubts = || {
            let lines = lines.lock().unwrap();
            lines
                .iter()
                .filter(|line| line.contains("n'a peut-être pas été retiré"))
                .count()
        };
        backend.down(&sink).await.expect("gone");
        assert_eq!(doubts(), 1);
        backend.down(&sink).await.expect("gone");
        assert_eq!(doubts(), 1, "dropped by the successful removal");
    }

    #[test]
    fn a_successful_pose_replaces_what_was_left_behind() {
        let backend = WireGuardBackend::with_ifname("orion-absent0").expect("backend");
        let applied = DnsDecision::Apply {
            servers: vec![Ipv4Addr::new(86, 54, 11, 100)],
            origin: crate::dns::DnsOrigin::Default,
        };
        backend.record_dns(Some(applied.clone()));
        backend.forget_applied_dns();
        assert!(backend.dns_may_remain());

        backend.record_dns(None);
        assert!(backend.dns_may_remain(), "a refused pose removes nothing");

        backend.record_dns(Some(applied.clone()));
        assert!(!backend.dns_left.load(Ordering::SeqCst));

        backend.record_dns(None);
        assert!(
            backend.dns_may_remain(),
            "nor the resolvers applied just before"
        );
    }

    /// A real backend holding a peer on `ifname`, under a tunnel said `Up`.
    #[cfg(target_os = "linux")]
    async fn up_on(
        ifname: &str,
    ) -> (
        std::sync::Arc<WireGuardBackend>,
        crate::backend::VpnController,
    ) {
        let backend = std::sync::Arc::new(WireGuardBackend::with_ifname(ifname).expect("backend"));
        backend.adapter_up.store(true, Ordering::SeqCst);
        *backend.peer_key() =
            Some(Key::try_from(profile().peer_public_key.as_str()).expect("a test key"));
        let ctrl = crate::backend::VpnController::new(backend.clone());
        *ctrl.state.write().unwrap() = TunnelState::Up;
        (backend, ctrl)
    }

    /// An interface gone with no re-registration to find it out: the poll does.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_poll_finds_the_interface_gone() {
        let (backend, ctrl) = up_on("orion-absent0").await;
        let states: std::sync::Arc<std::sync::Mutex<Vec<TunnelState>>> = Default::default();
        let lines: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let (recorded, said) = (states.clone(), lines.clone());
        let sink: EventSink = std::sync::Arc::new(move |event| match event {
            ClientEvent::StateChanged { state } => recorded.lock().unwrap().push(state),
            ClientEvent::Log { message, .. } => said.lock().unwrap().push(message),
            _ => {}
        });

        for _ in 0..3 {
            ctrl.poll_handshake(sink.clone()).await;
        }

        assert_eq!(ctrl.state(), TunnelState::Connecting);
        assert!(!backend.adapter_is_up());
        let states = states.lock().unwrap();
        assert!(
            !states.is_empty() && !states.contains(&TunnelState::Up),
            "{states:?}"
        );
        let lines = lines.lock().unwrap();
        let exposed = lines
            .iter()
            .filter(|line| line.contains("n'est plus bloqué"));
        assert_eq!(exposed.count(), 1, "{lines:?}");
    }

    /// A removal that completed meanwhile is not a disappearance.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_read_after_a_removal_finds_nothing_gone() {
        let (backend, _ctrl) = up_on("orion-absent0").await;
        backend.adapter_up.store(false, Ordering::SeqCst);

        let _ = backend.last_handshake().await;

        assert!(!backend.take_vanished_adapter());
    }

    /// A read that fails on an interface still there says nothing (D-53).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unreadable_interface_still_there_changes_nothing() {
        let (backend, ctrl) = up_on("lo").await;

        ctrl.poll_handshake(std::sync::Arc::new(|_| {})).await;

        assert_eq!(ctrl.state(), TunnelState::Up);
        assert!(backend.adapter_is_up());
    }

    /// The kernel refuses to delete the loopback link: a removal that fails
    /// with the link still there, on the real backend and harmless.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_removal_keeps_the_adapter_known() {
        let backend = WireGuardBackend::with_ifname("lo").expect("backend");
        let sink: EventSink = std::sync::Arc::new(|_| {});
        backend.adapter_up.store(true, Ordering::SeqCst);
        *backend.pose_reference() = Some(HandshakeReading::Never);

        backend.down(&sink).await.expect_err("refused");

        assert!(backend.adapter_is_up());
        assert!(backend.pose_reference().is_none());
        assert!(backend.dns_applied().is_none());
    }

    /// An adapter believed mounted and already gone must not stay believed.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn removing_an_absent_adapter_succeeds() {
        let backend = WireGuardBackend::with_ifname("orion-absent0").expect("backend");
        let sink: EventSink = std::sync::Arc::new(|_| {});
        backend.adapter_up.store(true, Ordering::SeqCst);

        backend.down(&sink).await.expect("gone");

        assert!(!backend.adapter_is_up());
    }

    /// On Linux an empty list is skipped by defguard, so a `Leave` keeps the
    /// resolvers applied earlier on the adapter. Anywhere else it clears them.
    #[test]
    fn a_leave_keeps_the_earlier_resolvers_only_on_linux_after_an_apply() {
        use crate::dns::{DnsLeaveReason, DnsOrigin};
        let leave = DnsDecision::Leave {
            reason: DnsLeaveReason::GatewayDeclines,
        };
        let applied = DnsDecision::Apply {
            servers: vec![Ipv4Addr::new(86, 54, 11, 100)],
            origin: DnsOrigin::Default,
        };
        assert!(leave_keeps_earlier_dns(true, &leave, Some(&applied)));
        assert!(!leave_keeps_earlier_dns(false, &leave, Some(&applied)));
        assert!(!leave_keeps_earlier_dns(true, &leave, None));
        assert!(!leave_keeps_earlier_dns(true, &leave, Some(&leave)));
        assert!(!leave_keeps_earlier_dns(true, &applied, Some(&applied)));
    }

    fn profile() -> ClientProfile {
        ClientProfile {
            name: "test".into(),
            endpoint: "203.0.113.10:51820".into(),
            // Valid Curve25519 keys in base64 (32 bytes).
            private_key: "aAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAA=".into(),
            peer_public_key: "bBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBA=".into(),
            address: Some("100.64.1.2/32".into()),
            ..ClientProfile::default()
        }
    }

    #[test]
    fn a_refused_profile_field_is_never_quoted() {
        const WITNESS: &str = "D101+Witness/SecretKeyMaterialDoNotPrint01!=";
        let edits: [fn(&mut ClientProfile); 6] = [
            |p| p.peer_public_key = WITNESS.into(),
            |p| p.endpoint = WITNESS.into(),
            |p| p.allowed_ips = format!("10.0.0.0/{WITNESS}"),
            |p| p.preshared_key = Some(WITNESS.into()),
            |p| p.address = Some(format!("100.64.1.2/{WITNESS}")),
            |p| p.private_key = WITNESS.into(),
        ];
        for (index, edit) in edits.iter().enumerate() {
            let mut p = profile();
            edit(&mut p);
            let error = match index {
                0..=3 => WireGuardBackend::build_peer(&p).map(drop),
                4 => adapter_addresses(&p).map(drop),
                _ => Key::try_from(p.private_key.expose())
                    .map(drop)
                    .map_err(|_| private_key_refusal(p.private_key.expose())),
            }
            .expect_err("must be refused");
            for text in [format!("{error:#}"), format!("{error:?}")] {
                assert!(!text.contains("Witness"), "{index}: {text}");
                assert!(!text.contains("symbol"), "{index}: {text}");
            }
        }
    }

    /// The profile → `defguard` peer translation must be faithful. Testable
    /// without any data plane: it's pure conversion.
    #[test]
    fn peer_construction_from_the_profile() {
        let p = profile();
        let peer = WireGuardBackend::build_peer(&p).unwrap();

        // Both families: `::/0` is what makes WireGuard drop IPv6 instead of
        // letting it leave through the physical interface.
        assert_eq!(peer.allowed_ips.len(), 2);
        assert_eq!(peer.allowed_ips[0].to_string(), "0.0.0.0/0");
        assert_eq!(peer.allowed_ips[1].to_string(), "::/0");
        assert_eq!(peer.persistent_keepalive_interval, Some(25));
        assert!(peer.endpoint.is_some());
        assert!(peer.preshared_key.is_none(), "no PSK in this profile");
    }

    #[test]
    fn the_post_quantum_psk_is_passed_to_the_peer() {
        let mut p = profile();
        p.preshared_key = Some("cCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCA=".into());
        let peer = WireGuardBackend::build_peer(&p).unwrap();
        assert!(
            peer.preshared_key.is_some(),
            "the ML-KEM PSK must reach WireGuard"
        );
    }

    #[test]
    fn invalid_peer_key_rejected() {
        let mut p = profile();
        p.peer_public_key = "not-valid-base64".into();
        assert!(WireGuardBackend::build_peer(&p).is_err());
    }

    #[test]
    fn invalid_endpoint_rejected() {
        let mut p = profile();
        p.endpoint = "not-an-endpoint".into();
        assert!(WireGuardBackend::build_peer(&p).is_err());
    }

    /// The peer receives the literal as is, in either family: no resolver
    /// is involved, so nothing can swap the address for another one.
    #[test]
    fn a_literal_endpoint_reaches_the_peer_unchanged() {
        for literal in ["[2001:db8::1]:51820", "203.0.113.10:51820"] {
            let mut p = profile();
            p.endpoint = literal.into();
            let peer = WireGuardBackend::build_peer(&p).unwrap();
            assert_eq!(
                peer.endpoint,
                Some(literal.parse::<std::net::SocketAddr>().unwrap())
            );
        }
    }

    /// A name reaching the backend is a resolution the controller skipped.
    /// It is refused rather than resolved: a second `getaddrinfo` here is
    /// exactly what let the tunnel pick another family than the negotiation.
    #[test]
    fn a_hostname_endpoint_is_refused_not_resolved() {
        let mut p = profile();
        p.endpoint = "localhost:51820".into();
        let error = WireGuardBackend::build_peer(&p).unwrap_err().to_string();
        assert!(
            error.starts_with("endpoint `localhost:51820` invalide"),
            "{error}"
        );
    }

    fn prefixes(list: &str) -> Vec<IpAddrMask> {
        crate::profile_import::split_cidr_list(list)
            .into_iter()
            .map(|entry| IpAddrMask::from_str(entry).unwrap())
            .collect()
    }

    fn named(missing: Vec<IpAddrMask>) -> Vec<String> {
        missing.iter().map(ToString::to_string).collect()
    }

    fn read(source: &'static str, list: &str) -> CaptureObservation {
        CaptureObservation {
            source,
            observed: Observed::AllowedIps,
            applied: Ok(prefixes(list)),
        }
    }

    fn read_addresses(list: &str) -> CaptureObservation {
        CaptureObservation {
            source: "adresses de l'adaptateur",
            observed: Observed::Addresses,
            applied: Ok(prefixes(list)),
        }
    }

    /// The verdict on `AllowedIPs` alone, the profile asking for no address
    /// the observations read back.
    fn assess(allowed_ips: &[IpAddrMask], observations: &[CaptureObservation]) -> CaptureCheck {
        assess_capture(
            &RequestedCapture {
                allowed_ips,
                addresses: &[],
            },
            observations,
        )
    }

    fn gap(missing: &[&str]) -> CaptureCheck {
        CaptureCheck::Incomplete {
            missing: missing.iter().map(ToString::to_string).collect(),
            missing_addresses: Vec::new(),
        }
    }

    #[test]
    fn identical_sets_miss_nothing() {
        let requested = prefixes("0.0.0.0/0, ::/0");
        assert!(missing_allowed_ips(&requested, &prefixes("0.0.0.0/0, ::/0")).is_empty());
    }

    #[test]
    fn a_stripped_ipv6_default_is_named() {
        // The `defguard` Windows case: the adapter carries no IPv6, and the
        // whole family disappears from what was applied.
        let missing = missing_allowed_ips(&prefixes("0.0.0.0/0, ::/0"), &prefixes("0.0.0.0/0"));
        assert_eq!(named(missing), ["::/0"]);
    }

    #[test]
    fn a_stripped_ipv4_family_is_named() {
        let missing =
            missing_allowed_ips(&prefixes("0.0.0.0/0, 10.8.0.0/16, ::/0"), &prefixes("::/0"));
        assert_eq!(named(missing), ["0.0.0.0/0", "10.8.0.0/16"]);
    }

    #[test]
    fn an_extra_applied_prefix_is_not_a_gap() {
        // Windows adds on-link and multicast routes on the adapter on its own;
        // they capture more, never less.
        let missing = missing_allowed_ips(
            &prefixes("0.0.0.0/0, ::/0"),
            &prefixes("ff00::/8, 0.0.0.0/0, 100.64.1.2/32, ::/0"),
        );
        assert!(missing.is_empty());
    }

    #[test]
    fn order_and_spelling_do_not_count() {
        // Reversed order, an expanded IPv6 zero, host bits on both families,
        // a repeated entry: the same capture written differently.
        let missing = missing_allowed_ips(
            &prefixes("10.1.2.3/8, 0:0:0:0::/0, fd00::1/64, 10.0.0.0/8"),
            &prefixes("fd00::/64, ::/0, 10.0.0.0/8"),
        );
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn a_missing_prefix_is_reported_canonical_and_once() {
        let missing = missing_allowed_ips(&prefixes("10.1.2.3/8, 10.0.0.0/8"), &[]);
        assert_eq!(named(missing), ["10.0.0.0/8"]);
    }

    #[test]
    fn a_broader_applied_prefix_does_not_stand_for_a_requested_one() {
        // Exact membership: the driver drops entries, it never merges them.
        let missing = missing_allowed_ips(&prefixes("10.8.0.0/16"), &prefixes("10.0.0.0/8"));
        assert_eq!(named(missing), ["10.8.0.0/16"]);
    }

    #[test]
    fn the_profile_capture_checked_against_a_stripped_adapter() {
        // From the profile to the verdict, as `up()` chains them: the default
        // full tunnel, the driver holding both families, and Windows routing
        // only IPv4 — what `defguard` 0.12 leaves after its family check.
        let peer = WireGuardBackend::build_peer(&profile()).unwrap();
        let check = assess(
            &peer.allowed_ips,
            &[
                read("configuration du pilote", "0.0.0.0/0, ::/0"),
                read("routes de l'adaptateur", "0.0.0.0/0, 100.64.1.2/32"),
            ],
        );
        assert_eq!(check, gap(&["::/0"]));
    }

    #[test]
    fn a_complete_read_back_is_complete() {
        let check = assess(
            &prefixes("0.0.0.0/0, ::/0"),
            &[
                read("configuration du pilote", "::/0, 0.0.0.0/0"),
                read("routes de l'adaptateur", "0.0.0.0/0, ::/0, ff00::/8"),
            ],
        );
        assert_eq!(check, CaptureCheck::Complete);
    }

    #[test]
    fn missing_prefixes_from_several_sources_are_merged_in_profile_order() {
        let check = assess(
            &prefixes("0.0.0.0/0, 10.8.0.0/16, ::/0"),
            &[
                read("configuration du pilote", "0.0.0.0/0, 10.8.0.0/16"),
                read("routes de l'adaptateur", "0.0.0.0/0, ::/0"),
            ],
        );
        assert_eq!(check, gap(&["10.8.0.0/16", "::/0"]));
    }

    #[test]
    fn an_absent_peer_misses_everything() {
        // `observe_capture` reads an absent peer as an empty list.
        let check = assess(
            &prefixes("0.0.0.0/0, ::/0"),
            &[read("configuration du pilote", "")],
        );
        assert_eq!(check, gap(&["0.0.0.0/0", "::/0"]));
    }

    #[test]
    fn an_unreadable_configuration_is_unverified_not_complete() {
        let check = assess(
            &prefixes("0.0.0.0/0, ::/0"),
            &[CaptureObservation {
                source: "configuration du pilote",
                observed: Observed::AllowedIps,
                applied: Err("adaptateur introuvable".into()),
            }],
        );
        assert_eq!(
            check,
            CaptureCheck::Unverified {
                reason: "configuration du pilote : adaptateur introuvable".into()
            }
        );
    }

    #[test]
    fn a_known_gap_outranks_an_unreadable_source() {
        let check = assess(
            &prefixes("0.0.0.0/0, ::/0"),
            &[
                CaptureObservation {
                    source: "configuration du pilote",
                    observed: Observed::AllowedIps,
                    applied: Err("lecture impossible".into()),
                },
                read("routes de l'adaptateur", "0.0.0.0/0"),
            ],
        );
        assert_eq!(check, gap(&["::/0"]));
    }

    fn mounted_with(lacking: &[&str]) -> Mounted {
        Mounted {
            interface_key: Key::new([1; 32]),
            addresses: vec!["100.64.0.2/32".parse().unwrap()],
            mtu: Some(1420),
            mtu_unsure: false,
            peer_key: Key::new([2; 32]),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            #[cfg(windows)]
            dns_port_endpoint: None,
            lacking: lacking.iter().map(|gap| (*gap).to_string()).collect(),
        }
    }

    #[test]
    fn a_gap_a_configuration_left_does_not_ask_for_another_one() {
        let without_ipv6 = CaptureCheck::Incomplete {
            missing: vec!["::/0".into()],
            missing_addresses: vec!["fd3c::2/128".into()],
        };
        let wanted = mounted_with(&[]);

        assert!(
            mounted_with(&["::/0", "address fd3c::2/128"]).carries(&wanted, &gap_of(&without_ipv6))
        );
        assert!(!mounted_with(&["::/0"]).carries(&wanted, &gap_of(&without_ipv6)));
        assert!(mounted_with(&["::/0"]).carries(&wanted, &gap_of(&CaptureCheck::Complete)));
    }

    #[test]
    fn only_the_mtu_changes_without_a_configuration() {
        let carried = mounted_with(&[]);
        let now = HashSet::new();
        let mut wanted = mounted_with(&[]);
        wanted.mtu = Some(1200);
        assert!(carried.carries(&wanted, &now));
        wanted.addresses = vec!["100.64.0.3/32".parse().unwrap()];
        assert!(!carried.carries(&wanted, &now));
        let mut wanted = mounted_with(&[]);
        wanted.allowed_ips.pop();
        assert!(!carried.carries(&wanted, &now));
        let mut wanted = mounted_with(&[]);
        wanted.peer_key = Key::new([3; 32]);
        assert!(!carried.carries(&wanted, &now));
    }

    #[test]
    fn a_gap_filled_since_then_open_again_asks_for_a_configuration() {
        let wanted = mounted_with(&[]);
        let lacking: HashSet<String> = ["::/0".to_string()].into();
        let read = |applied| CaptureObservation {
            source: "routes",
            observed: Observed::AllowedIps,
            applied,
        };

        // Nothing is known to be filled while a source cannot be read.
        let mut carried = mounted_with(&["::/0"]);
        carried.forget_filled(
            &[read(Ok(Vec::new())), read(Err("illisible".into()))],
            &HashSet::new(),
        );
        assert!(carried.carries(&wanted, &lacking));

        carried.forget_filled(&[read(Ok(Vec::new()))], &lacking);
        assert!(carried.carries(&wanted, &lacking));

        carried.forget_filled(&[read(Ok(Vec::new()))], &HashSet::new());
        assert!(!carried.carries(&wanted, &lacking));
    }

    #[test]
    fn a_failed_mtu_change_keeps_the_lower_one_and_is_tried_again() {
        let mut carried = mounted_with(&[]);

        carried.record_mtu(1220, false);
        assert_eq!((carried.mtu, carried.mtu_unsure), (Some(1220), true));
        // The link is back: not known to pass until the change succeeds.
        carried.record_mtu(1420, false);
        assert_eq!((carried.mtu, carried.mtu_unsure), (Some(1220), true));
        carried.record_mtu(1420, true);
        assert_eq!((carried.mtu, carried.mtu_unsure), (Some(1420), false));
    }

    #[test]
    fn the_passing_mtu_is_the_lower_one_and_survives_an_unreadable_link() {
        assert_eq!(passing_mtu(Some(1220), Some(1280), Some(1420)), Some(1220));
        assert_eq!(passing_mtu(Some(1420), Some(1220), Some(1220)), Some(1220));
        assert_eq!(passing_mtu(Some(1420), None, None), Some(1420));
        assert_eq!(passing_mtu(None, Some(1280), Some(1220)), Some(1220));
    }

    #[test]
    fn the_mtu_never_drops_a_captured_ipv6() {
        let v4 = ["0.0.0.0/0".parse().unwrap()];
        let v6 = ["::/0".parse().unwrap()];
        let captures = |allowed_ips: &[IpAddrMask], mtu| {
            mtu_keeping_ipv6(
                mtu,
                &RequestedCapture {
                    allowed_ips,
                    addresses: &[],
                },
            )
        };
        assert_eq!(captures(&v4, 1200), 1200);
        assert_eq!(captures(&v6, 1200), 1280);
        assert_eq!(captures(&v6, 1420), 1420);
    }

    #[test]
    fn a_gap_reaches_the_screen_as_an_error_naming_the_prefix() {
        let events = capture_events(&gap(&["::/0"]));
        assert!(matches!(
            &events[0],
            ClientEvent::Capture { capture: CaptureCheck::Incomplete { missing, .. } }
                if missing == &["::/0".to_string()]
        ));
        match &events[1] {
            ClientEvent::Error { message } => {
                assert!(
                    message.starts_with("AllowedIPs non appliqués par le pilote : ::/0 —"),
                    "{message}"
                );
            }
            other => panic!("a gap must be an error, got {other:?}"),
        }
    }

    #[test]
    fn an_unverified_capture_is_a_warning() {
        let events = capture_events(&CaptureCheck::Unverified {
            reason: "configuration du pilote : lecture impossible".into(),
        });
        assert!(matches!(
            &events[0],
            ClientEvent::Capture {
                capture: CaptureCheck::Unverified { .. }
            }
        ));
        match &events[1] {
            ClientEvent::Log { level, message } => {
                assert_eq!(level, "warn");
                assert!(message.contains("non vérifiée"), "{message}");
                assert!(message.contains("lecture impossible"), "{message}");
            }
            other => panic!("an unverified capture must be a warning, got {other:?}"),
        }
    }

    #[test]
    fn a_complete_capture_raises_no_error() {
        let events = capture_events(&CaptureCheck::Complete);
        assert!(matches!(
            &events[0],
            ClientEvent::Capture {
                capture: CaptureCheck::Complete
            }
        ));
        assert!(events
            .iter()
            .all(|event| !matches!(event, ClientEvent::Error { .. })));
    }

    fn dual_stack() -> ClientProfile {
        ClientProfile {
            address_v6: Some("fd3c:91a2:7e04::2/128".into()),
            ..profile()
        }
    }

    /// A profile without `address_v6` gives the adapter the one address it
    /// always had (`ADRESSAGE-IPV6.md` §8).
    #[test]
    fn an_ipv4_profile_gives_the_adapter_one_address() {
        assert_eq!(
            named(adapter_addresses(&profile()).unwrap()),
            ["100.64.1.2/32"]
        );
    }

    /// Both addresses, IPv4 first, the IPv6 one as the `/128` host it is.
    /// `AllowedIPs` are not touched: the peer is the same with or without it.
    #[test]
    fn a_dual_stack_profile_gives_the_adapter_both_addresses() {
        assert_eq!(
            named(adapter_addresses(&dual_stack()).unwrap()),
            ["100.64.1.2/32", "fd3c:91a2:7e04::2/128"]
        );
        let ipv4 = WireGuardBackend::build_peer(&profile()).unwrap();
        let dual = WireGuardBackend::build_peer(&dual_stack()).unwrap();
        assert_eq!(ipv4.allowed_ips, dual.allowed_ips);
    }

    /// Refused before the interface exists, like everything that can fail
    /// without a side effect.
    #[test]
    fn a_malformed_ipv6_address_is_refused_before_mounting() {
        for value in ["fd3c:91a2:7e04::/64", "100.64.1.3/32", "fe80::2%eth0/128"] {
            let profile = ClientProfile {
                address_v6: Some(value.into()),
                ..profile()
            };
            let error = adapter_addresses(&profile).unwrap_err().to_string();
            assert!(
                error.starts_with("adresse IPv6 invalide"),
                "{value}: {error}"
            );
        }
        // A blank value is no value.
        let blank = ClientProfile {
            address_v6: Some("  ".into()),
            ..profile()
        };
        assert_eq!(named(adapter_addresses(&blank).unwrap()), ["100.64.1.2/32"]);
    }

    #[test]
    fn missing_addresses_are_compared_host_for_host() {
        // Windows reports the on-link length it chose: the host is what
        // counts, and an extra link-local address is not a gap.
        let requested = prefixes("100.64.1.2/32, fd3c:91a2:7e04::2/128");
        assert!(missing_addresses(
            &requested,
            &prefixes("fe80::5/64, 100.64.1.2/32, fd3c:91a2:7e04:0:0:0:0:2/64"),
        )
        .is_empty());
        assert_eq!(
            named(missing_addresses(&requested, &prefixes("100.64.1.2/32"))),
            ["fd3c:91a2:7e04::2/128"]
        );
    }

    /// The `defguard` Windows case on a dual-stack profile: no IPv6 on the
    /// adapter, so both `::/0` and the IPv6 address are skipped without an
    /// error. Both are part of the verdict.
    #[test]
    fn a_skipped_ipv6_address_is_part_of_the_verdict() {
        let profile = dual_stack();
        let peer = WireGuardBackend::build_peer(&profile).unwrap();
        let addresses = adapter_addresses(&profile).unwrap();
        let check = assess_capture(
            &RequestedCapture {
                allowed_ips: &peer.allowed_ips,
                addresses: &addresses,
            },
            &[
                read("configuration du pilote", "0.0.0.0/0, ::/0"),
                read("routes de l'adaptateur", "0.0.0.0/0, 100.64.1.2/32"),
                read_addresses("100.64.1.2/32"),
            ],
        );
        assert_eq!(
            check,
            CaptureCheck::Incomplete {
                missing: vec!["::/0".into()],
                missing_addresses: vec!["fd3c:91a2:7e04::2/128".into()],
            }
        );
    }

    /// An address missing on its own still makes the verdict incomplete: it
    /// is a fact about the adapter, not something to infer from the routes.
    #[test]
    fn a_missing_address_alone_is_incomplete() {
        let addresses = adapter_addresses(&dual_stack()).unwrap();
        let check = assess_capture(
            &RequestedCapture {
                allowed_ips: &prefixes("0.0.0.0/0, ::/0"),
                addresses: &addresses,
            },
            &[
                read("configuration du pilote", "0.0.0.0/0, ::/0"),
                read_addresses("fd3c:91a2:7e04::2/128"),
            ],
        );
        assert_eq!(
            check,
            CaptureCheck::Incomplete {
                missing: Vec::new(),
                missing_addresses: vec!["100.64.1.2/32".into()],
            }
        );
    }

    #[test]
    fn both_addresses_read_back_are_complete() {
        let addresses = adapter_addresses(&dual_stack()).unwrap();
        let check = assess_capture(
            &RequestedCapture {
                allowed_ips: &prefixes("0.0.0.0/0, ::/0"),
                addresses: &addresses,
            },
            &[
                read("configuration du pilote", "0.0.0.0/0, ::/0"),
                read_addresses("100.64.1.2/32, fe80::1/64, fd3c:91a2:7e04::2/128"),
            ],
        );
        assert_eq!(check, CaptureCheck::Complete);
    }

    #[test]
    fn an_unreadable_address_table_is_unverified() {
        let addresses = adapter_addresses(&dual_stack()).unwrap();
        let check = assess_capture(
            &RequestedCapture {
                allowed_ips: &prefixes("0.0.0.0/0, ::/0"),
                addresses: &addresses,
            },
            &[
                read("configuration du pilote", "0.0.0.0/0, ::/0"),
                CaptureObservation {
                    source: "adresses de l'adaptateur",
                    observed: Observed::Addresses,
                    applied: Err("adaptateur introuvable".into()),
                },
            ],
        );
        assert_eq!(
            check,
            CaptureCheck::Unverified {
                reason: "adresses de l'adaptateur : adaptateur introuvable".into()
            }
        );
    }

    /// A missing address is stated, as a warning naming it: on its own it
    /// leaks nothing, so it is not the error a stripped prefix is.
    #[test]
    fn a_missing_address_reaches_the_screen_as_a_warning_naming_it() {
        let events = capture_events(&CaptureCheck::Incomplete {
            missing: Vec::new(),
            missing_addresses: vec!["fd3c:91a2:7e04::2/128".into()],
        });
        assert!(matches!(
            &events[0],
            ClientEvent::Capture { capture: CaptureCheck::Incomplete { missing_addresses, .. } }
                if missing_addresses == &["fd3c:91a2:7e04::2/128".to_string()]
        ));
        assert!(events
            .iter()
            .all(|event| !matches!(event, ClientEvent::Error { .. })));
        match &events[1] {
            ClientEvent::Log { level, message } => {
                assert_eq!(level, "warn");
                assert!(
                    message.starts_with(
                        "adresse non posée par le pilote sur l'adaptateur : fd3c:91a2:7e04::2/128"
                    ),
                    "{message}"
                );
            }
            other => panic!("a missing address must be a warning, got {other:?}"),
        }
    }

    fn read_routes(list: &str) -> CaptureObservation {
        CaptureObservation {
            source: "routes du noyau",
            observed: Observed::KernelRoutes,
            applied: Ok(prefixes(list)),
        }
    }

    #[test]
    fn a_family_with_a_default_route_expects_no_other_route() {
        // `defguard` routes the family through its fwmark table and skips
        // the other prefixes; the IPv4 default lives outside the main table.
        let expected = linux_expected_routes(&prefixes("0.0.0.0/0, 10.8.0.0/16, ::/0, fd00::/8"));
        assert_eq!(named(expected), ["::/0"]);
    }

    #[test]
    fn a_split_tunnel_expects_every_prefix() {
        let expected = linux_expected_routes(&prefixes("10.8.0.0/16, 192.168.50.0/24, fd00::/8"));
        assert_eq!(
            named(expected),
            ["10.8.0.0/16", "192.168.50.0/24", "fd00::/8"]
        );
    }

    /// The default route Linux poses for two halves is in no profile: its
    /// absence names the prefixes that were written.
    #[test]
    fn two_halves_without_their_default_route_are_the_gap() {
        let written = "10.8.0.0/16, ::/1, 8000::/1";
        let check = assess(
            &prefixes(written),
            &[
                read("configuration du pilote", written),
                read_routes("10.8.0.0/16"),
            ],
        );
        assert!(
            matches!(&check, CaptureCheck::Incomplete { missing, .. }
                if missing == &["::/1".to_string(), "8000::/1".to_string()]),
            "{check:?}"
        );
    }

    #[test]
    fn a_route_the_kernel_refused_is_a_gap() {
        // What `defguard` 0.12 only logs: the driver holds the prefix, the
        // kernel never routed it.
        let check = assess(
            &prefixes("10.8.0.0/16, 192.168.50.0/24"),
            &[
                read("configuration du pilote", "10.8.0.0/16, 192.168.50.0/24"),
                read_routes("10.8.0.0/16, 100.64.0.0/10"),
            ],
        );
        assert_eq!(check, gap(&["192.168.50.0/24"]));
    }

    #[test]
    fn the_default_full_tunnel_is_complete_with_the_ipv6_default_routed() {
        let peer = WireGuardBackend::build_peer(&profile()).unwrap();
        let check = assess(
            &peer.allowed_ips,
            &[
                read("configuration du pilote", "0.0.0.0/0, ::/0"),
                read_routes("::/0, fe80::/64"),
            ],
        );
        assert_eq!(check, CaptureCheck::Complete);
    }

    #[test]
    fn a_missing_ipv6_default_route_is_a_gap() {
        // `defguard` logs a failed IPv6 default and returns `Ok`.
        let peer = WireGuardBackend::build_peer(&profile()).unwrap();
        let check = assess(
            &peer.allowed_ips,
            &[
                read("configuration du pilote", "0.0.0.0/0, ::/0"),
                read_routes("fe80::/64"),
            ],
        );
        assert_eq!(check, gap(&["::/0"]));
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn proc_net_route_lists_the_adapter_routes_only() {
        let text =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            orion0\t0000080A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
            orion0\t00004064\t00000000\t0001\t0\t0\t0\t0000C0FF\t0\t0\t0\n";
        let routed = parse_proc_net_route(text, "orion0").unwrap();
        assert_eq!(named(routed), ["10.8.0.0/16", "100.64.0.0/10"]);
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn a_malformed_proc_net_route_line_fails_the_read() {
        let text = "Iface\tDestination\n orion0\tzzzz\n";
        assert!(parse_proc_net_route(text, "orion0").is_err());
        let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            orion0\t0000080A\t00000000\t0001\t0\t0\t0\t00FF00FF\n";
        let error = parse_proc_net_route(text, "orion0").unwrap_err();
        assert!(error.contains("masque non contigu"), "{error}");
    }

    #[test]
    fn proc_net_ipv6_route_lists_the_adapter_routes_from_every_table() {
        let zero = "00000000000000000000000000000000";
        let text = format!(
            "{zero} 00 {zero} 00 {zero} 00000400 00000001 00000000 00000001   orion0\n\
             fd3c91a27e0400000000000000000000 40 {zero} 00 {zero} 00000100 00000001 00000000 00000001   orion0\n\
             fe800000000000000000000000000000 40 {zero} 00 {zero} 00000100 00000001 00000000 00000001     eth0\n"
        );
        let routed = parse_proc_net_ipv6_route(&text, "orion0").unwrap();
        assert_eq!(named(routed), ["::/0", "fd3c:91a2:7e04::/64"]);
    }

    #[test]
    fn a_malformed_proc_net_ipv6_route_line_fails_the_read() {
        assert!(parse_proc_net_ipv6_route("short line   orion0\n", "orion0").is_err());
        let zero = "00000000000000000000000000000000";
        let text = format!("{zero} 99 {zero} 00 {zero} 0 0 0 0 orion0\n");
        assert!(parse_proc_net_ipv6_route(&text, "orion0").is_err());
    }

    #[test]
    fn the_endpoint_is_withheld_from_routing_on_linux_only() {
        let peer = WireGuardBackend::build_peer(&profile()).unwrap();
        let routed = routing_peers(std::slice::from_ref(&peer));
        assert_eq!(routed[0].allowed_ips, peer.allowed_ips);
        assert_eq!(routed[0].public_key, peer.public_key);
        if cfg!(target_os = "linux") {
            assert_eq!(routed[0].endpoint, None);
        } else {
            assert_eq!(routed[0].endpoint, peer.endpoint);
        }
        assert!(peer.endpoint.is_some(), "the interface keeps its endpoint");
    }

    /// The address this machine would send from towards `remote`.
    #[cfg(target_os = "linux")]
    fn source_towards(socket: &std::net::UdpSocket, remote: std::net::SocketAddr) -> IpAddr {
        socket.connect(remote).expect("a route");
        socket.local_addr().expect("a bound socket").ip()
    }

    /// The real driver, in a network namespace of its own:
    ///
    /// ```text
    /// unshare -rn sh -c 'ip link add phy type dummy && ip link set phy up &&
    ///     ip addr add 192.0.2.2/24 dev phy && ip route add default via 192.0.2.1 &&
    ///     exec "$0" --ignored --exact \
    ///         backend::wireguard::tests::the_driver_holds_a_full_tunnel_and_gives_it_back' <test binary>
    /// ```
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "mounts a WireGuard interface: needs a network namespace of its own"]
    async fn the_driver_holds_a_full_tunnel_and_gives_it_back() {
        // Written with `/0`, or as two halves of each family (D-192).
        holds_a_full_tunnel("0.0.0.0/0, ::/0").await;
        holds_a_full_tunnel("0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1").await;
    }

    #[cfg(target_os = "linux")]
    async fn holds_a_full_tunnel(allowed_ips: &str) {
        let backend = WireGuardBackend::new().expect("the WireGuard API");
        let sink: EventSink = std::sync::Arc::new(|_| {});
        let elsewhere = "198.51.100.7:443".parse().expect("an address");
        let gateway = "203.0.113.10:51821".parse().expect("an address");
        let physical: IpAddr = "192.0.2.2".parse().expect("an address");
        let vip: IpAddr = "100.64.7.9".parse().expect("an address");
        let ordinary = || std::net::UdpSocket::bind("0.0.0.0:0").expect("a socket");
        let negotiating =
            || crate::net_pin::negotiation_socket(gateway, DEFAULT_IFNAME).expect("a socket");
        let profile = ClientProfile {
            name: "bench".into(),
            endpoint: "203.0.113.10:51820".into(),
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            address: Some("100.64.7.9/32".into()),
            allowed_ips: allowed_ips.into(),
            ..ClientProfile::default()
        };
        assert_eq!(source_towards(&ordinary(), elsewhere), physical, "before");

        let held = super::super::slot_renewal::under_unshared_key(&profile).expect("a key");
        backend.hold_traffic(&held, &sink).await.expect("held");

        assert!(backend.adapter_is_up());
        assert_eq!(source_towards(&ordinary(), elsewhere), vip, "captured");
        assert_eq!(
            source_towards(&negotiating(), gateway),
            physical,
            "the negotiation leaves outside the tunnel"
        );
        assert_eq!(backend.last_handshake().await.expect("readable"), None);

        backend
            .up(&held, &sink)
            .await
            .expect("the same adapter takes its peer");
        assert_eq!(source_towards(&ordinary(), elsewhere), vip, "still");

        backend.down(&sink).await.expect("removed");
        assert!(!backend.adapter_is_up());
        assert_eq!(
            source_towards(&ordinary(), elsewhere),
            physical,
            "given back"
        );
        assert_eq!(source_towards(&negotiating(), gateway), physical);
    }

    /// D-197, on the kernel's own answer: refused where the gateway is reached
    /// through the tunnel, mounted where a local route reaches it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "mounts a WireGuard interface: needs a network namespace of its own"]
    async fn the_driver_refuses_a_split_tunnel_that_swallows_its_gateway() {
        let backend = WireGuardBackend::new().expect("the WireGuard API");
        let sink: EventSink = std::sync::Arc::new(|_| {});
        let profile = |endpoint: &str, allowed_ips: &str| ClientProfile {
            name: "bench".into(),
            endpoint: endpoint.into(),
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            address: Some("100.64.7.9/32".into()),
            allowed_ips: allowed_ips.into(),
            ..ClientProfile::default()
        };
        for (endpoint, allowed_ips) in [
            ("203.0.113.10:51820", "203.0.113.0/24"),
            ("[2001:db8::1]:51820", "2001:db8::/32"),
        ] {
            let error = backend
                .up(&profile(endpoint, allowed_ips), &sink)
                .await
                .expect_err(allowed_ips);
            assert!(error.to_string().contains(allowed_ips), "{error:#}");
            assert!(backend.adapter_is_up(), "what is captured stays captured");
            let gateway: std::net::SocketAddr = endpoint.parse().expect("a literal");
            let mounted = profile(endpoint, allowed_ips);
            assert!(backend.swallowing_network(&mounted, gateway.ip()).is_some());
            let elsewhere = "198.51.100.7".parse().expect("an address");
            assert_eq!(backend.swallowing_network(&mounted, elsewhere), None);
        }
        // The local network of the trial, 192.0.2.0/24, is more precise.
        backend
            .up(&profile("192.0.2.7:51820", "192.0.0.0/16"), &sink)
            .await
            .expect("reached by the local route");
        backend
            .up(&profile("203.0.113.10:51820", "0.0.0.0/0"), &sink)
            .await
            .expect("a full tunnel marks its own packets");
        backend.down(&sink).await.expect("removed");
    }

    #[test]
    fn a_family_captured_without_a_default_route_is_routed_as_one() {
        for (written, routed) in [
            ("0.0.0.0/1, 128.0.0.0/1", "0.0.0.0/0"),
            (
                "128.0.0.0/1, 10.0.0.0/8, 0.0.0.0/2, 64.0.0.0/2",
                "0.0.0.0/0",
            ),
            ("::/1, 8000::/1, 10.0.0.0/8", "10.0.0.0/8, ::/0"),
            ("0.0.0.0/0, fd00::/8", "fd00::/8, 0.0.0.0/0"),
            // One address short: left as written.
            (
                "0.0.0.0/1, 128.0.0.0/2, 192.0.0.0/3",
                "0.0.0.0/1, 128.0.0.0/2, 192.0.0.0/3",
            ),
            ("0.0.0.0/1, ::/1", "0.0.0.0/1, ::/1"),
            // A hole below the highest address: left as written too.
            ("128.0.0.0/1", "128.0.0.0/1"),
            ("0.0.0.0/2, 128.0.0.0/1", "0.0.0.0/2, 128.0.0.0/1"),
        ] {
            assert_eq!(
                linux_routed_prefixes(&prefixes(written)),
                prefixes(routed),
                "{written}"
            );
        }
    }

    /// Where a datagram towards `remote` goes.
    #[cfg(target_os = "linux")]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Way {
        Physical,
        Tunnel,
        Refused,
    }

    #[cfg(target_os = "linux")]
    fn way(remote: std::net::SocketAddr) -> Way {
        let physical = IpAddr::from([192, 0, 2, 2]);
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("a socket");
        match socket.connect(remote) {
            Err(_) => Way::Refused,
            Ok(()) if socket.local_addr().expect("a bound socket").ip() == physical => {
                Way::Physical
            }
            Ok(()) => Way::Tunnel,
        }
    }

    #[cfg(target_os = "linux")]
    fn guard_routes() -> String {
        let shown = std::process::Command::new("ip")
            // Filtered by protocol: IPv6 guards are shown on `lo`.
            .args(["route", "show", "table", "all", "proto", "171"])
            .output()
            .expect("ip");
        String::from_utf8(shown.stdout).expect("text")
    }

    #[cfg(target_os = "linux")]
    const ROLE: &str = "ORION_TRIAL_ROLE";

    /// This test's own process again, in another role.
    #[cfg(target_os = "linux")]
    fn in_role(role: &str) -> std::process::Command {
        let mut command = std::process::Command::new("/proc/self/exe");
        command.env(ROLE, role).args([
            "backend::wireguard::tests::the_driver_gives_the_access_back_when_the_engine_dies",
            "--exact",
            "--ignored",
            "--nocapture",
        ]);
        command
    }

    /// A guard only for the trial that stands in for the engine.
    #[cfg(target_os = "linux")]
    pub(super) fn guard_command() -> Option<std::process::Command> {
        std::env::var_os(ROLE).map(|_| {
            let mut guard = in_role("guard");
            guard.env_clear().env(ROLE, "guard");
            guard
        })
    }

    /// ECA-60, ADR-001 §3 bis, rule 4: the engine is killed with a full tunnel
    /// mounted, then in the middle of a pose, its guard routes in place. The
    /// machine reaches the outside again by itself, and nothing of Orion stays.
    /// The guard was told to stop just before, as by a session that ends. After
    /// an orderly removal, no guard stays either.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "mounts a WireGuard interface: needs a network namespace of its own"]
    async fn the_driver_gives_the_access_back_when_the_engine_dies() {
        use std::io::{BufRead as _, BufReader};
        use std::process::Stdio;

        let elsewhere: std::net::SocketAddr = "198.51.100.7:443".parse().expect("an address");
        let physical: IpAddr = "192.0.2.2".parse().expect("an address");
        let vip: IpAddr = "100.64.7.9".parse().expect("an address");
        let source = || {
            let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("a socket");
            socket.connect(elsewhere).ok()?;
            Some(socket.local_addr().expect("a bound socket").ip())
        };
        let role = std::env::var(ROLE).unwrap_or_default();
        if role == "guard" {
            assert_eq!(adapter_guard::stand(), 0);
            return;
        }
        if !role.is_empty() {
            let backend = WireGuardBackend::new().expect("the WireGuard API");
            let sink: EventSink = std::sync::Arc::new(|event| println!("{event:?}"));
            let profile = |address: &str| ClientProfile {
                name: "bench".into(),
                endpoint: "203.0.113.10:51820".into(),
                private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
                peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
                address: Some(address.into()),
                allowed_ips: "0.0.0.0/0, ::/0".into(),
                ..ClientProfile::default()
            };
            let mounted = profile("100.64.7.9/32");
            backend.up(&mounted, &sink).await.expect("mounted");
            let guard = backend
                .guard
                .lock()
                .expect("the guard")
                .as_ref()
                .map(adapter_guard::AdapterGuard::id);
            let guard = guard.expect("a guard was posted");
            println!("\nguard {guard}");
            if role == "leaving" {
                backend.down(&sink).await.expect("removed");
                assert!(!std::path::Path::new(&format!("/proc/{guard}")).exists());
                assert!(!linux_link::exists(DEFAULT_IFNAME));
                return;
            }
            if role == "posing" {
                // The addresses are off and the guards on, for ever.
                *backend.mid_pose.lock().expect("the hook") = Some(Box::new(|| {
                    println!("\nin place");
                    loop {
                        std::thread::park();
                    }
                }));
                let another = profile("100.64.7.10/32");
                backend.up(&another, &sink).await.expect("never reached");
            }
            println!("\nin place");
            loop {
                std::thread::park();
            }
        }

        let left = in_role("leaving").status().expect("an engine");
        assert!(left.success(), "an orderly removal");
        for role in ["connected", "posing"] {
            assert_eq!(source(), Some(physical), "before");
            let mut engine = in_role(role)
                .stdout(Stdio::piped())
                .spawn()
                .expect("an engine");
            let said = BufReader::new(engine.stdout.take().expect("its output"));
            let mut guard = 0;
            let ready = said
                .lines()
                .map_while(Result::ok)
                .inspect(|line| println!("{role}: {line}"))
                .any(|line| {
                    if let Some(id) = line.strip_prefix("guard ") {
                        guard = id.parse().expect("a process");
                    }
                    line == "in place"
                });
            assert!(ready, "the engine mounted its tunnel");
            assert_ne!(source(), Some(physical), "captured");
            if role == "connected" {
                assert_eq!(source(), Some(vip));
            }

            // Watching once it ignores the signal it then receives.
            let status = format!("/proc/{guard}/status");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !std::fs::read_to_string(&status)
                .expect("the guard runs")
                .lines()
                .filter_map(|line| line.strip_prefix("SigIgn:"))
                .filter_map(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                .any(|mask| mask & (1 << (libc::SIGINT - 1)) != 0)
            {
                assert!(std::time::Instant::now() < deadline, "no guard watches");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            // SAFETY: a signal to the guard this trial started.
            assert_eq!(unsafe { libc::kill(guard, libc::SIGTERM) }, 0);
            engine.kill().expect("killed");
            engine.wait().expect("dead");

            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while source() != Some(physical) || linux_link::exists(DEFAULT_IFNAME) {
                assert!(std::time::Instant::now() < deadline, "{role}: still cut");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            use routes::Routing as _;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !routes::Kernel.guards().expect("readable").is_empty() {
                assert!(std::time::Instant::now() < deadline, "{role}: guards left");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }

    /// The real driver, in a network namespace of its own (same command as
    /// [`the_driver_holds_a_full_tunnel_and_gives_it_back`]). What the routing
    /// table answers is read **during** each pose, not between two of them.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "mounts a WireGuard interface: needs a network namespace of its own"]
    async fn the_driver_never_leaves_a_captured_prefix_uncovered() {
        use std::sync::{Arc, Mutex};

        let elsewhere: std::net::SocketAddr = "198.51.100.7:443".parse().expect("an address");
        let tunnels = [("orion0", "0.0.0.0/0, ::/0"), ("orion1", "198.51.100.0/24")];
        for (ifname, allowed_ips) in tunnels {
            let backend = WireGuardBackend::with_ifname(ifname).expect("the WireGuard API");
            let sink: EventSink = Arc::new(|_| {});
            let held = |address: &str| {
                let profile = ClientProfile {
                    name: "bench".into(),
                    endpoint: "203.0.113.10:51820".into(),
                    private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
                    peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
                    address: Some(address.into()),
                    allowed_ips: allowed_ips.into(),
                    ..ClientProfile::default()
                };
                super::super::slot_renewal::under_unshared_key(&profile).expect("a key")
            };
            assert_eq!(way(elsewhere), Way::Physical, "nothing captures yet");
            backend
                .up(&held("100.64.7.9/32"), &sink)
                .await
                .expect("mounted");

            let seen = Arc::new(Mutex::new(Vec::new()));
            let watch = |fail: bool| -> MidPose {
                let seen = Arc::clone(&seen);
                Box::new(move || {
                    seen.lock().expect("readings").push(way(elsewhere));
                    anyhow::ensure!(!fail, "injected after the configuration");
                    Ok(())
                })
            };
            let during = |hook: MidPose| *backend.mid_pose.lock().expect("hook") = Some(hook);
            let readings = || std::mem::take(&mut *seen.lock().expect("readings"));

            // The same configuration again: the routes are not touched.
            during(watch(false));
            backend
                .up(&held("100.64.7.9/32"), &sink)
                .await
                .expect("same");
            assert_eq!(readings(), [Way::Tunnel], "{ifname}: same configuration");
            // Another address: the addresses are flushed, under guard.
            during(watch(false));
            backend
                .up(&held("100.64.7.10/32"), &sink)
                .await
                .expect("moved");
            assert_eq!(readings(), [Way::Refused], "{ifname}: another address");
            assert_eq!(way(elsewhere), Way::Tunnel, "{ifname}: after");
            assert_eq!(guard_routes(), "", "{ifname}: no guard left");
            // A pose that fails once the addresses were flushed.
            during(watch(true));
            backend
                .up(&held("100.64.7.11/32"), &sink)
                .await
                .expect_err("injected");
            assert_eq!(way(elsewhere), Way::Refused, "{ifname}: failed pose");
            // The next pose restores the routes and takes the guard off.
            during(watch(false));
            backend
                .up(&held("100.64.7.11/32"), &sink)
                .await
                .expect("posed again");
            assert_eq!(way(elsewhere), Way::Tunnel, "{ifname}: restored");
            assert_eq!(guard_routes(), "", "{ifname}: restored");
            // A failed pose again, then the traffic is given back.
            during(watch(true));
            backend
                .up(&held("100.64.7.12/32"), &sink)
                .await
                .expect_err("injected");
            backend.down(&sink).await.expect("removed");
            assert_eq!(guard_routes(), "", "{ifname}: nothing stays blocked");
            assert_eq!(way(elsewhere), Way::Physical, "{ifname}: given back");

            // A process that dies during a pose leaves its guard: the next
            // backend takes it off.
            *backend.mid_pose.lock().expect("hook") = None;
            backend
                .up(&held("100.64.7.9/32"), &sink)
                .await
                .expect("mounted again");
            during(watch(true));
            backend
                .up(&held("100.64.7.13/32"), &sink)
                .await
                .expect_err("injected");
            assert_ne!(guard_routes(), "", "{ifname}: guarded");
            drop(backend);
            let next = WireGuardBackend::with_ifname(ifname).expect("the WireGuard API");
            assert_eq!(guard_routes(), "", "{ifname}: swept at start");
            next.down(&sink).await.expect("removed");
        }
    }

    /// Only the peer changes when the adapter carries everything else; any
    /// difference, or a doubt, configures it again under guard.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mounted_adapter_is_kept_only_when_it_carries_the_whole_configuration() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let prefix = |text: &str| IpAddrMask::from_str(text).expect("a prefix");
        let mut peer = Peer::new(Key::new([2; 32]));
        peer.allowed_ips = vec![prefix("198.51.100.9/24")];
        let config = InterfaceConfiguration {
            name: "orion0".into(),
            prvkey: key.into(),
            addresses: vec![prefix("100.64.7.9/32")],
            port: 0,
            peers: vec![peer.clone()],
            mtu: Some(1380),
            fwmark: None,
        };
        let mut posed = Peer::new(Key::new([3; 32]));
        posed.allowed_ips = vec![prefix("198.51.100.0/24")];
        // As the kernel gives the key back: clamped.
        let held = clamped(&Key::try_from(key).expect("a key"));
        assert_ne!(
            Key::try_from(key).ok(),
            Some(held.clone()),
            "clamping shows"
        );
        let host = Host {
            private_key: Some(held),
            listen_port: 40_000,
            peers: [(posed.public_key.clone(), posed)].into_iter().collect(),
            ..Host::default()
        };
        let carried = (IpAddr::from([100, 64, 7, 9]), 32);
        let other = (IpAddr::from([100, 64, 7, 8]), 32);
        let kept = |config: &InterfaceConfiguration, addresses: &[(IpAddr, u8)], mtu| {
            already_carries(config, &peer, &host, addresses, mtu)
        };

        assert!(kept(&config, &[carried], Some(1380)));
        assert!(!kept(&config, &[carried], Some(1420)), "MTU");
        assert!(!kept(&config, &[carried], None), "unread MTU");
        assert!(!kept(&config, &[], Some(1380)), "no address");
        assert!(
            !kept(&config, &[carried, other], Some(1380)),
            "one too many"
        );
        let mut changed = config.clone();
        changed.mtu = None;
        assert!(kept(&changed, &[carried], Some(1420)), "no MTU asked");
        changed.port = 51820;
        assert!(!kept(&changed, &[carried], Some(1380)), "port");
        changed.port = 0;
        changed.prvkey = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=".into();
        assert!(!kept(&changed, &[carried], Some(1380)), "private key");
        let mut narrower = peer.clone();
        narrower.allowed_ips = vec![prefix("198.51.100.0/25")];
        assert!(
            !already_carries(&config, &narrower, &host, &[carried], Some(1380)),
            "prefixes"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "wireguard/sequence_tests.rs"]
mod sequence_tests;
