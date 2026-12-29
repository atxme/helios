//! WireGuard backend abstraction and connection controller.
//!
//! # The adapter lifecycle invariant — read before modifying
//!
//! Orion is deliberately **fail-open** (CWE-636): no firewall, no WFP
//! (ADR-001 §3 bis). Its only protection against leaking in clear is a
//! lifecycle discipline:
//!
//! > The adapter is mounted as soon as a connection is asked for, before
//! > anything is negotiated. When **that connection fails**, it is removed and
//! > the machine gets its access back. When an **established tunnel is lost**,
//! > it stays, even once the automatic repairs have failed, until another
//! > connection or a disconnection is asked for.
//!
//! As long as the adapter holds, packets go out toward WireGuard, which
//! **drops** them if the session is dead: an attacker who blocks UDP 51820
//! under an established tunnel only gets a denial of service. Once it is gone,
//! the default route falls back to the physical interface and traffic exits
//! **in clear**: after the displayed failure of a connection, that is an
//! accepted risk (SEC-RIS-10).
//!
//! The drop covers what the adapter captures and nothing more. A profile
//! stored with `0.0.0.0/0` alone — the default before `::/0` joined it — sends
//! its IPv6 out of the physical interface even with the tunnel up; it is
//! flagged by [`ClientProfile::ipv6_uncaptured_full_tunnel`], never widened
//! behind the user's back.
//!
//! This is why the trait separates [`VpnBackend::up`] from
//! [`VpnBackend::down`]: no backend ever unmounts on its own error path, and
//! `down` is only called through the controller's `Teardown`. The tests
//! `a_failed_connection_gives_the_access_back` and
//! `a_lost_tunnel_keeps_the_adapter_after_its_repairs_failed` lock in both
//! halves of the rule.
//!
//! Only [`dryrun::DryRunBackend`] is compiled by default (testable on WSL2). The
//! real WireGuard backend (BoringTun + Wintun via `defguard_wireguard_rs`) is
//! target-only, just like the `netlink` feature on the heliosd side.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aether::client_dns::ClientDnsProposal;
use aether::TunnelState;
use anyhow::Context as _;
use async_trait::async_trait;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::config::ClientProfile;
use crate::events::{ClientEvent, PskKind};

pub mod dryrun;
pub mod renewal;
#[cfg(feature = "wireguard")]
pub mod wireguard;

/// Beyond this age, the last handshake is considered stale and the state
/// falls back from `Up` to `Connecting`.
///
/// 150 s leaves margin under `REJECT_AFTER_TIME` (180 s): at 179 s we would
/// flap at the slightest jitter (ADR-001 §3).
pub const HANDSHAKE_STALE_AFTER: Duration = Duration::from_secs(150);

/// Age of a handshake stamped `last`, read on the wall clock at `now`.
///
/// A stamp ahead of `now` means the clock stepped back since. Up to
/// [`HANDSHAKE_STALE_AFTER`] ahead it is tolerated and reads as just made;
/// further ahead it proves no presence, and there is no age to give.
fn handshake_age(last: std::time::SystemTime, now: std::time::SystemTime) -> Option<Duration> {
    match now.duration_since(last) {
        Ok(age) => Some(age),
        Err(ahead) => (ahead.duration() <= HANDSHAKE_STALE_AFTER).then_some(Duration::ZERO),
    }
}

/// Event sink: the backend pushes its state transitions and logs here.
/// The Tauri shell provides an implementation that relays to the frontend.
pub type EventSink = Arc<dyn Fn(ClientEvent) + Send + Sync>;

/// What the data plane says about the handshake a proof is measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeReading {
    /// The data plane does not know the peer yet (its key is not pinned), so
    /// it cannot say whether a handshake it may hold predates the pose.
    Unknown,
    /// The peer is known and has completed no handshake.
    Never,
    /// The last handshake, as the data plane reports it.
    At(std::time::SystemTime),
}

/// The error of a [`VpnBackend::up`] that failed before anything reached the
/// driver: what it carried before, it still carries (§12.2). Any other error
/// may follow a pose made in part. It reads as the failure it wraps.
#[derive(Debug)]
pub(crate) struct NothingPosed(anyhow::Error);

impl NothingPosed {
    #[cfg_attr(
        not(any(test, feature = "wireguard")),
        allow(
            dead_code,
            reason = "only the real backend and the tests fail an `up` this way"
        )
    )]
    pub(crate) fn wrap(cause: anyhow::Error) -> anyhow::Error {
        anyhow::Error::new(Self(cause))
    }

    pub(crate) fn marks(error: &anyhow::Error) -> bool {
        error.downcast_ref::<Self>().is_some()
    }
}

impl std::fmt::Display for NothingPosed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for NothingPosed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// The failure of a split tunnel that takes in its own gateway (D-197).
fn swallowed_gateway(network: &str, gateway: IpAddr) -> anyhow::Error {
    anyhow::anyhow!(
        "le profil envoie dans le tunnel le réseau {network}, qui contient la gateway \
         ({gateway}) : le tunnel ne peut pas la joindre depuis ce réseau local. Demander un \
         profil sans cette adresse"
    )
}

/// A WireGuard stack capable of mounting/unmounting a tunnel to a gateway.
#[async_trait]
pub trait VpnBackend: Send + Sync {
    /// Mounts the adapter (the profile's `AllowedIPs`, by default
    /// `0.0.0.0/0, ::/0`) and configures the peer.
    ///
    /// **Contract**: on failure, the implementation must **not** unmount
    /// the adapter if it succeeded in creating it — letting WireGuard drop
    /// packets is better than giving back the physical route to clear traffic.
    /// Must be idempotent: calling `up` again on an already-mounted adapter
    /// reconfigures the peer without recreating it.
    ///
    /// A backend able to read back what the driver applied reports it as
    /// [`ClientEvent::Capture`] on every call. A capture narrower than the
    /// profile is reported, not returned as an error: the adapter stays
    /// mounted either way, so failing would not stop the leak, only drop
    /// what *is* captured (see `wireguard`'s module documentation).
    ///
    /// `profile.endpoint` is a **literal** `IP:port` here, chosen by
    /// [`VpnController`] from a single resolution; a backend refuses a name
    /// instead of resolving it a second time (`endpoint_resolution`).
    async fn up(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()>;

    /// Mounts the adapter and its routes for a connection that has no session
    /// yet: what `profile` sends into the tunnel is captured, and dropped
    /// (ADR-001 §3 bis, rule 1).
    ///
    /// `profile` carries a key nobody else holds
    /// ([`slot_renewal::under_unshared_key`]), so no handshake completes until
    /// [`VpnBackend::up`] gives the same adapter its real peer. It names the
    /// gateway's address because `wireguard-nt` takes no peer without one.
    /// Same contract as `up` otherwise.
    async fn hold_traffic(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()>;

    /// Applies the resolvers `proposal` names, as the tunnel's DNS, and keeps
    /// the proposal: [`VpnBackend::up`] applies it again on every later
    /// mount, until [`VpnBackend::down`] forgets it.
    ///
    /// The choice itself is made by [`crate::dns::decide`]. A driver refusing
    /// the servers is reported as [`crate::events::DnsCheck::Failed`], not
    /// returned: the adapter stays mounted either way. The default does
    /// nothing, for a backend without a resolver to set.
    async fn apply_gateway_dns(
        &self,
        _profile: &ClientProfile,
        _proposal: ClientDnsProposal,
        _sink: &EventSink,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    /// Unmounts the adapter: on a disconnection, or once a connection the user
    /// asked for has failed. **Never called because a tunnel was lost.**
    async fn down(&self, sink: &EventSink) -> anyhow::Result<()>;

    /// Re-registers the peer from `profile`, which resets its WireGuard session.
    ///
    /// The in-tunnel PSK renewal needs a handshake **after** the new PSK is in
    /// place, and changing a peer's configuration does not reset its session:
    /// WireGuard would only rekey after 120 s of use (spec §12.3). Removing
    /// then re-adding the peer does. Costs one handshake of interruption.
    ///
    /// **Contract**: never unmounts the adapter, whatever fails.
    async fn rekey_peer(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()>;

    /// Bytes sent plus received with the peer since it was last registered,
    /// or `None` when the data plane cannot say.
    async fn transfer_bytes(&self) -> Option<u64>;

    /// Age of the last successful handshake, or `None` if none.
    /// Source of state inference (WireGuard is connectionless).
    async fn last_handshake_age(&self) -> Option<Duration>;

    /// The last successful handshake exactly as the data plane reports it.
    ///
    /// Proof of a new handshake compares two of these values, never one of
    /// them against the system clock (spec §11.2, §13): a clock step can
    /// then delay a confirmation, not fabricate one. `Ok(None)` means no
    /// handshake; `Err` means the data plane could not be read, which is
    /// not the same answer.
    async fn last_handshake(&self) -> anyhow::Result<Option<std::time::SystemTime>>;

    /// The reference a proof of a new handshake is measured against, as the
    /// pose established it (spec §11.2, §13 étape 8).
    ///
    /// `up` and `rekey_peer` record it while they (re)create the peer with the
    /// candidate PSK; the caller takes it once, right after the pose, and then
    /// waits on live reads. A backend that updates the peer in place records a
    /// live reading inside the pose call instead. No pose recorded means
    /// `Unknown`, which fails the proof: an earlier handshake may be hidden
    /// behind it. The default is therefore fail-closed.
    fn take_pose_reference(&self) -> HandshakeReading {
        HandshakeReading::Unknown
    }

    /// The network of `profile` that sends a packet for `gateway` back into the
    /// mounted tunnel, `None` when it leaves or when nothing says otherwise.
    fn swallowing_network(&self, _profile: &ClientProfile, _gateway: IpAddr) -> Option<String> {
        None
    }

    /// Is the adapter currently mounted? Used to check the invariant.
    fn adapter_is_up(&self) -> bool;

    /// Did a re-registration just find the adapter gone, routes and all?
    /// Answered once per discovery, before the event that reports it.
    fn take_vanished_adapter(&self) -> bool {
        false
    }

    /// The MTU the tunnel was last configured with, or `None` when it is
    /// unknown. The renewal path depends on it: a tunnel too narrow for a
    /// QUIC datagram cannot carry the renewal (see `renewal::renewal_path`).
    fn tunnel_mtu(&self) -> Option<u32> {
        None
    }

    /// Human-readable backend identifier (diagnostics / UI).
    fn kind(&self) -> &'static str;
}

/// Selects the backend according to compiled features. Without a real backend
/// compiled in, falls back to dry-run simulation (WSL2/dev case).
///
/// With the `wireguard` feature, attempts the real backend; if it can't even
/// initialize (data plane absent, insufficient privileges), it **fails while
/// logging** rather than silently falling back to simulation: a user who
/// believes their traffic is encrypted when it isn't would be far worse than
/// a visible error.
pub fn default_backend() -> anyhow::Result<Arc<dyn VpnBackend>> {
    #[cfg(feature = "wireguard")]
    {
        let backend = wireguard::WireGuardBackend::new()
            .map_err(|e| anyhow::anyhow!("real WireGuard backend unavailable: {e}"))?;
        Ok(Arc::new(backend))
    }
    #[cfg(not(feature = "wireguard"))]
    Ok(Arc::new(dryrun::DryRunBackend::default()))
}

mod controller;
mod negotiation;
mod slot_renewal;
mod suspend_clock;

pub use controller::VpnController;
use controller::*;
use negotiation::*;
use slot_renewal::*;

#[cfg(test)]
mod tests;
