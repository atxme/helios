//! Control-plane HTTP server: REST + WebSocket + static web interface.
//!
//! ## Architecture
//!
//! ```text
//! browser ──GET /──────────────────► static React files (embedded or 503)
//! browser ──GET /api/status────────► JSON current state
//! browser ──GET /api/supervision───► trust refusals, rotations, Astra channel
//! browser ──GET /api/throughput────► bytes per minute, last 24 h
//! browser ──GET /api/trust─────────► publisher trust anchor (ADR-002)
//! browser ──GET /api/network───────► JSON current network config
//! browser ──POST /api/network──────► hot-reloads the network config (JSON)
//! browser ──POST /api/peers────────► admits a peer, derived VIP (ADR-004)
//! browser ──POST /api/tunnel/start► command to the orchestrator (mpsc)
//! browser ──WS /ws─────────────────► real-time event stream (broadcast)
//! ```
//!
//! Everything above is an administrator's: reads included, since the state
//! names every peer. An admitted peer that is not one reaches only its own
//! routes — provisioning, its key negotiation, its DNS and the speedtest.
//!
//! [`AppState`] is the shared pivot: it carries the event channel
//! (broadcast), the command channel (mpsc), and the current tunnel state
//! (RwLock shared with the orchestrator).
#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unwrap_in_result,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "test code: a panic or an overflow fails the test and never reaches a shipped binary"
    )
)]

pub mod auth;
pub mod body;
pub mod certificates;
pub mod embed;
pub mod health;
pub mod key_negotiation;
#[cfg(target_os = "linux")]
pub mod local;
pub mod provision;
mod routes;
pub mod speedtest;
pub mod supervision;
pub mod throughput;
pub mod update;
pub mod ws;

use std::collections::{BTreeSet, HashMap};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use aether::{
    net::Ipv6TunnelStatus, FirewallPolicy, HeliosEvent, InstallPskRequest, NetworkConfig,
    OrchestratorCmd, PublicationBasis, SecretString, TunnelState,
};
use axum::{
    body::Body,
    extract::DefaultBodyLimit,
    http::{header::CONTENT_TYPE, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use helios_wireguard::PeerStatus;
use tokio::sync::{broadcast, mpsc, RwLock};

/// Last tunnel MTU the orchestrator measured, as `/api/status` reports it.
#[derive(serde::Serialize, Clone, Debug, PartialEq, Eq)]
pub struct MtuObservation {
    /// Uplink the transport MTU was read from.
    pub wan_iface: String,
    /// MTU of the link the tunnel travels over.
    pub transport_mtu: u16,
    /// MTU of the tunnel interface, derived from the transport.
    pub tunnel_mtu: u16,
    /// TCP MSS over IPv4 inside the tunnel.
    pub mss: u16,
}

/// Where the gateway identity in use is held, which decides whether a write of
/// `network.toml` may drop the `wg_private_key` the file carries (D-140).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IdentityCustody {
    /// The sealed vault holds it, and was read back: the file needs no copy.
    Vault,
    /// No vault holds it, and the start took it from `network.toml`.
    File,
    /// No vault is known to hold it. The file is left as it is.
    #[default]
    Unknown,
}

/// The peers the start posed under a key nobody holds because their sealed
/// static PSK is no PSK, with that key. A peer is blocked for as long as it
/// runs under it: whatever PSK is posed for it next retires the entry. The keys
/// stay in this process and are never served.
#[derive(Clone, Default)]
pub struct BlockedPsks(Arc<std::sync::Mutex<HashMap<String, aether::SecretString>>>);

impl BlockedPsks {
    pub fn record(&self, public_key: &str, blocking: &aether::SecretString) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(public_key.to_string(), blocking.duplicate());
    }

    /// Whether `running`, the PSK of `public_key`, is its blocking key.
    pub fn blocks(&self, public_key: &str, running: Option<&aether::SecretString>) -> bool {
        let blocked = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        running.is_some_and(|running| blocked.get(public_key) == Some(running))
    }
}

/// The peers whose PSK is past its ceiling and not withdrawn.
///
/// The reclaimer writes the ones to block, the orchestrator the ones whose
/// block the firewall accepted: only the latter are announced.
#[derive(Clone, Default)]
pub struct CeilingBlocks(Arc<CeilingState>);

#[derive(Default)]
struct CeilingState {
    wanted: std::sync::Mutex<BTreeSet<String>>,
    applied: std::sync::Mutex<BTreeSet<String>>,
    changed: tokio::sync::Notify,
}

impl CeilingBlocks {
    /// Replaces the peers to block and wakes the orchestrator while there is
    /// anything to apply, so that a refused application is retried.
    pub fn want(&self, peers: BTreeSet<String>) {
        let pending = !peers.is_empty() || !self.applied().is_empty();
        *self
            .0
            .wanted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = peers;
        if pending {
            self.0.changed.notify_one();
        }
    }

    pub fn wanted(&self) -> BTreeSet<String> {
        self.0
            .wanted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn set_applied(&self, peers: BTreeSet<String>) {
        *self
            .0
            .applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = peers;
    }

    pub fn applied(&self) -> BTreeSet<String> {
        self.0
            .applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn is_blocked(&self, public_key: &str) -> bool {
        self.0
            .applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(public_key)
    }

    pub async fn changed(&self) {
        self.0.changed.notified().await;
    }
}

/// Console-facing measurements, written by the orchestrator and read by the
/// API. Kept apart from [`AppState`] so each feed is one snapshot a daemon
/// task publishes; the API never computes them.
#[derive(Clone, Default)]
pub struct ConsoleFeeds {
    /// `None` until the first bring-up has probed the MTU. The last
    /// measurement stays until another one replaces it.
    pub mtu: Arc<RwLock<Option<MtuObservation>>>,
    /// Per-minute byte counts of the primary uplink, written by the telemetry
    /// loop and read by `/api/throughput`. Written once a second, so it is
    /// only locked for the duration of one `record` call.
    pub throughput: Arc<RwLock<throughput::ThroughputHistory>>,
    /// When the tunnel entered its current state, on the monotonic clock.
    /// `None` until the orchestrator's first transition was seen.
    ///
    /// Stamped by the gateway so that an uptime survives a console reload:
    /// a browser stamping its own first `state_changed` would restart it.
    /// std Mutex: never held across an await, only copied in and out.
    pub tunnel_since: Arc<std::sync::Mutex<Option<(TunnelState, std::time::Instant)>>>,
    /// Set by the orchestrator when a sealed static-PSK table exists and was
    /// not read at the start: peers without a PSK are then posed under a key
    /// nobody holds. Never cleared: a restart is what reads a repaired table.
    pub static_psk_table_unread: Arc<std::sync::atomic::AtomicBool>,
    /// Set by the daemon at the start and by a rotation, from what the vault
    /// gives back. std Mutex: never held across an await, only copied.
    pub identity_custody: Arc<std::sync::Mutex<IdentityCustody>>,
    /// Filled by the daemon as it adopts the static PSKs.
    pub blocked_psks: BlockedPsks,
    /// Written by the reclaimer and the orchestrator.
    pub ceiling: CeilingBlocks,
}

impl ConsoleFeeds {
    pub fn identity_custody(&self) -> IdentityCustody {
        *self
            .identity_custody
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn set_identity_custody(&self, custody: IdentityCustody) {
        *self
            .identity_custody
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = custody;
    }
}

/// Admission epoch of each peer key: how many published configurations have
/// removed it since this process started (V5 spec §11.1).
///
/// A PSK request carries the epoch it was decided under, and the orchestrator
/// refuses one that is no longer current. A key never removed is at 0, an
/// epoch never goes down, and no entry is purged: the table holds one entry
/// per key removed at least once. A restart empties it together with the
/// in-memory channel, so no request outlives its table.
///
/// The handle also counts the PSK writes of each peer (§11.3), in a table of
/// its own: a write advances no epoch and refuses no PSK request.
///
/// Lock order: both are leaves, taken under the transaction and network locks
/// or alone, and never held across an await.
#[derive(Clone, Debug, Default)]
pub struct AdmissionEpochs {
    epochs: Arc<std::sync::Mutex<HashMap<String, u64>>>,
    psks: Arc<std::sync::Mutex<PskWrites>>,
}

#[derive(Debug, Default)]
struct PskWrites {
    /// Writes of each peer's PSK in the running configuration.
    counts: HashMap<String, u64>,
    /// Peers whose PSK a publication changed on the operator's word, with no
    /// candidate posed since.
    from_operator: std::collections::HashSet<String>,
    /// Digests of the PSKs each peer held, in memory only. Kept when the peer
    /// is removed: a readmission does not bring one back.
    held: HashMap<String, HeldPsks>,
    /// Digests of the static PSKs supplied for each peer under its current
    /// admission identity, by the gateway's start or by a publication, the
    /// last one last. Only the operator's actions add to it.
    bases: HashMap<String, Vec<[u8; 32]>>,
}

impl PskWrites {
    fn supply(&mut self, public_key: &str, digest: [u8; 32]) {
        let bases = self.bases.entry(public_key.to_owned()).or_default();
        bases.retain(|known| *known != digest);
        bases.push(digest);
    }
}

/// Negotiated PSKs remembered per peer. None can come back from a source, as
/// none is ever persisted: an older one forgotten changes nothing.
const RECENT_PSKS: usize = 64;

/// The SHA-256 digests of the PSKs a peer no longer holds.
#[derive(Debug, Default)]
struct HeldPsks {
    /// Never forgotten: the first one replaced, which is the static PSK the
    /// gateway started with, and those a publication supplied or replaced.
    /// Only the operator's actions add to it.
    lasting: std::collections::HashSet<[u8; 32]>,
    /// The last [`RECENT_PSKS`] others.
    recent: std::collections::VecDeque<[u8; 32]>,
}

impl AdmissionEpochs {
    pub fn current(&self, public_key: &str) -> u64 {
        self.lock().get(public_key).copied().unwrap_or(0)
    }

    /// A copy of the epoch table.
    pub fn snapshot(&self) -> HashMap<String, u64> {
        self.lock().clone()
    }

    /// What a publication built from `running` carries. `source` is the file
    /// or request it comes from, before the runtime secrets are adopted over
    /// it, and `None` for a copy of the running configuration.
    ///
    /// The caller holds the read of the configuration `running` is, so that
    /// no write falls between the two.
    pub fn publication_basis(
        &self,
        running: &NetworkConfig,
        source: Option<&NetworkConfig>,
    ) -> PublicationBasis {
        let supplied_psks = source
            .into_iter()
            .flat_map(|source| &source.peers)
            .filter(|peer| {
                peer.preshared_key.is_some()
                    && running
                        .peers
                        .iter()
                        .find(|known| known.public_key == peer.public_key)
                        .is_none_or(|known| known.preshared_key != peer.preshared_key)
            })
            .map(|peer| peer.public_key.clone())
            .collect();
        PublicationBasis {
            admission_epochs: self.snapshot(),
            psk_writes: self.psks().counts.clone(),
            supplied_psks,
        }
    }

    /// How many times this peer's PSK was written in memory.
    pub fn psk_writes(&self, public_key: &str) -> u64 {
        self.psks().counts.get(public_key).copied().unwrap_or(0)
    }

    /// Records a write of this peer's PSK in the running configuration.
    pub fn record_psk_write(&self, public_key: &str) {
        let mut psks = self.psks();
        let count = psks.counts.entry(public_key.to_owned()).or_default();
        // One step per write: u64 cannot be exhausted.
        *count = count.saturating_add(1);
    }

    /// Records the static PSKs the gateway starts with.
    pub fn record_static_bases(&self, network: &NetworkConfig) {
        let mut psks = self.psks();
        for peer in &network.peers {
            if let Some(psk) = &peer.preshared_key {
                psks.supply(&peer.public_key, psk.sha256());
            }
        }
    }

    /// Whether `psk` is the static PSK last supplied for this peer: a source
    /// repeating it asks for no change.
    pub fn is_static_base(&self, public_key: &str, psk: &SecretString) -> bool {
        self.psks()
            .bases
            .get(public_key)
            .is_some_and(|bases| bases.last() == Some(&psk.sha256()))
    }

    /// Whether `psk` is a static PSK the last supplied one has replaced.
    pub fn is_former_static_base(&self, public_key: &str, psk: &SecretString) -> bool {
        !self.is_static_base(public_key, psk)
            && self
                .psks()
                .bases
                .get(public_key)
                .is_some_and(|bases| bases.contains(&psk.sha256()))
    }

    /// Records that this peer's admission identity ended.
    pub fn forget_static_base(&self, public_key: &str) {
        self.psks().bases.remove(public_key);
    }

    /// Records that a publication applied a PSK the operator supplied.
    pub fn record_operator_psk(&self, public_key: &str, psk: &SecretString) {
        let mut psks = self.psks();
        psks.supply(public_key, psk.sha256());
        psks.from_operator.insert(public_key.to_owned());
        let held = psks.held.entry(public_key.to_owned()).or_default();
        held.lasting.insert(psk.sha256());
    }

    /// Records that the running configuration no longer holds `psk` for this
    /// peer. `by_publication` says the operator's change displaced it.
    pub fn record_replaced_psk(&self, public_key: &str, psk: &SecretString, by_publication: bool) {
        let digest = psk.sha256();
        let mut psks = self.psks();
        let held = psks.held.entry(public_key.to_owned()).or_default();
        if by_publication || (held.lasting.is_empty() && held.recent.is_empty()) {
            held.lasting.insert(digest);
        } else if !held.lasting.contains(&digest) && !held.recent.contains(&digest) {
            held.recent.push_back(digest);
            if held.recent.len() > RECENT_PSKS {
                held.recent.pop_front();
            }
        }
    }

    /// Whether this peer held `psk` since this process started. The running
    /// PSK is not told apart: compare with it first.
    pub fn has_held_psk(&self, public_key: &str, psk: &SecretString) -> bool {
        let digest = psk.sha256();
        self.psks()
            .held
            .get(public_key)
            .is_some_and(|held| held.lasting.contains(&digest) || held.recent.contains(&digest))
    }

    /// Whether the operator's PSK came after the last candidate posed, so
    /// that a restore must not put an older one over it.
    pub fn holds_operator_psk(&self, public_key: &str) -> bool {
        self.psks().from_operator.contains(public_key)
    }

    /// Records that a candidate or a release was posed since.
    pub fn forget_operator_psk(&self, public_key: &str) {
        self.psks().from_operator.remove(public_key);
    }

    /// Records that a published configuration removed these keys.
    pub fn advance(&self, removed: &[String]) {
        let mut epochs = self.lock();
        for public_key in removed {
            let epoch = epochs.entry(public_key.clone()).or_default();
            // One step per publication: u64 cannot be exhausted.
            *epoch = epoch.saturating_add(1);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        self.epochs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn psks(&self) -> std::sync::MutexGuard<'_, PskWrites> {
        self.psks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The peers revoked through the API that the running configuration may still
/// hold: their public key, and its admission epoch at the revocation, which the
/// orchestrator advances when it takes the peer out.
pub(crate) type UnappliedRevocations = std::collections::HashMap<String, u64>;

/// State shared across all Axum handlers.
#[derive(Clone)]
pub struct AppState {
    /// Current tunnel state, updated by the orchestrator.
    pub tunnel_state: Arc<RwLock<TunnelState>>,
    /// Event emitter towards WebSocket clients.
    pub event_tx: broadcast::Sender<HeliosEvent>,
    /// Command channel towards the orchestrator (Start/Stop from the UI).
    pub cmd_tx: mpsc::Sender<OrchestratorCmd>,
    /// Provisioning channel: installs the post-quantum PSK on the data
    /// plane. Kept separate from `cmd_tx` because it carries a secret and
    /// waits for an acknowledgement (see [`aether::InstallPskRequest`]).
    pub psk_tx: mpsc::Sender<InstallPskRequest>,
    /// Read at admission for every PSK request; advanced by the orchestrator
    /// when a published configuration removes a peer.
    pub admission_epochs: AdmissionEpochs,
    /// Current network configuration (hot-reloadable).
    pub network: Arc<RwLock<NetworkConfig>>,
    /// `true` = daemon running in simulation mode (`--dev`).
    pub dry_run: bool,
    /// `false` when the kernel holds no Helios rule: simulation, or the
    /// operator's `--unsafe-disable-firewall`. The same value as
    /// `firewall_enforced` in the readiness marker. Without it, the policy and
    /// the kill-switch read here would pass for applied.
    pub firewall_enforced: bool,
    /// Current firewall policy (updated by the orchestrator).
    pub policy: Arc<RwLock<FirewallPolicy>>,
    /// Signed application update staging. Privileged installation stays
    /// outside the API process.
    pub updates: helios_update::UpdateStore,
    /// Makes the revocations exclude each other (spec §11.2). A lock of
    /// their own: the write of `network` would also wait for its readers, the
    /// orchestrator among them while it brings the tunnel up.
    revocations: Arc<tokio::sync::Mutex<UnappliedRevocations>>,
    /// True as soon as the API socket is actually bound. The update health
    /// check must not confirm a daemon whose UI would still be absent.
    pub api_ready: Arc<AtomicBool>,
    /// Public material of the key-negotiation service, `None` when the
    /// gateway does not run it. Published so the operator tooling can build
    /// a complete Orion profile from the gateway itself, instead of copying
    /// certificate files off `/var/lib/helios` by hand.
    pub key_negotiation: Option<Arc<KeyNegotiationMaterial>>,
    /// Gateway side of the in-tunnel PSK release, `None` when the gateway
    /// runs no key-negotiation service.
    ///
    /// A trait object, and deliberately so: the API must not own a WireGuard
    /// backend — it would then be able to change the data plane from an HTTP
    /// handler. It hands an authenticated command to the state machine that
    /// owns the per-peer serializer, and learns nothing back beyond a refusal
    /// class.
    pub psk_release: Option<Arc<dyn key_negotiation::PskReleaseHandler>>,
    /// Read side of the PSK slots, `None` when the gateway runs no
    /// key-negotiation service. Feeds the peer rows of `/api/status` and the
    /// rotation tally of `/api/supervision`; the API reads snapshots only.
    pub psk_telemetry: Option<Arc<dyn key_negotiation::PskTelemetry>>,
    /// Reachability of the private channel to Astra, `None` when the gateway
    /// has no channel. Read by `/api/supervision`; the API cannot dial it.
    pub astra_channel: Option<Arc<dyn supervision::AstraChannelStatus>>,
    /// The gateway's own certificate identity, driven from the console
    /// (spec §12.2). `None` on a daemon that holds no TPM unlock material:
    /// the screen then reads the domain and offers no gesture, rather than
    /// offering one that fails at its last step.
    pub gateway_identity: Option<Arc<dyn certificates::GatewayIdentityHandler>>,
    /// Gateway side of the certificate lifecycle, `None` when the trust
    /// domain is not bootstrapped. Absent, the in-tunnel trust-update route
    /// answers `404` — the same answer an older gateway gives, so Orion has a
    /// single behaviour to implement.
    pub trust_update: Option<Arc<dyn certificates::TrustUpdateHandler>>,
    /// Gateway side of the relayed client renewal (spec §8.1.2), `None` when
    /// this gateway has no private channel to the authority. Absent, the four
    /// renewal routes answer `503` — the route exists and the client is right
    /// to use it; what is missing is the authority behind it.
    pub client_renewal: Option<Arc<dyn certificates::ClientRenewalRelay>>,
    /// The relay for operator campaigns inside the tunnel (spec §8.5).
    ///
    /// Separate from `client_renewal` because the two surfaces are separate:
    /// one is a peer's own renewal, the other an authority ceremony an
    /// administrator makes circulate. `None` is a gateway with no private
    /// channel, and its routes answer `503`.
    pub operator_campaign: Option<Arc<dyn certificates::OperatorCampaignRelay>>,
    /// Non-secret summary of the boot-time sealing decision, `None` when the
    /// daemon runs without TPM validation. A projection: `BootDecision` itself
    /// carries the unlock secret and must not reach this crate.
    pub tpm: Option<health::TpmSummary>,
    /// Last observation of the data plane, written by the orchestrator's
    /// handshake poller.
    ///
    /// The API holds no WireGuard backend — it must not, it would then be able
    /// to change the data plane from an HTTP handler. So the runtime arrives
    /// the same way the tunnel state and the firewall policy do: a snapshot
    /// the orchestrator publishes. It is emptied when the interface goes down,
    /// because a stale list of "connected" peers is worse than no list.
    pub peer_runtime: Arc<RwLock<Vec<PeerStatus>>>,
    /// The poller's freshness verdict for each peer of [`Self::peer_runtime`],
    /// by raw public key. Written while the snapshot's write lock is held, and
    /// read under its read lock, so that both describe the same reading.
    pub peer_freshness: PeerFreshness,
    /// Release of the daemon serving this API, reported by `/api/status`.
    pub daemon_version: &'static str,
    /// What the orchestrator's last bring-up did with the IPv6 tunnel prefix,
    /// published the same way as [`Self::peer_runtime`]: the API reports it
    /// and cannot change it (`ADRESSAGE-IPV6.md` §6.2).
    pub ipv6: Arc<RwLock<Ipv6TunnelStatus>>,
    /// Refusals of in-tunnel trust updates, bounded and in memory. Written by
    /// the trust-update route, read by `/api/supervision`.
    pub trust_refusals: Arc<supervision::TrustRefusalLog>,
    /// When this process started, on the monotonic clock. The supervision
    /// window is measured from it, never from the wall clock: a step of the
    /// system time must not stretch a ten-minute uptime into a day.
    pub started: std::time::Instant,
    /// Measurements the console displays, published by the orchestrator.
    pub feeds: ConsoleFeeds,
}

/// Freshness verdicts of the handshake poller, by raw public key.
pub type PeerFreshness = Arc<RwLock<std::collections::HashMap<Vec<u8>, bool>>>;

/// Public key-negotiation material, exactly as an Orion profile pins it.
///
/// Everything here is a **certificate**: public by construction. The TLS and
/// ML-DSA private keys stay sealed to the TPM and never reach this process's
/// serialization path — which is why this type holds bytes it read from the
/// public files, not the identity the service runs on.
pub struct KeyNegotiationMaterial {
    /// DER gateway certificate, used by Orion as its trust anchor.
    pub certificate_der: Vec<u8>,
    /// JSON ML-DSA-65 gateway certificate, as written on disk.
    pub pq_certificate_json: Vec<u8>,
}

impl AppState {
    pub fn new(
        network: Arc<RwLock<NetworkConfig>>,
        dry_run: bool,
        tunnel_state: Arc<RwLock<TunnelState>>,
        event_tx: broadcast::Sender<HeliosEvent>,
        cmd_tx: mpsc::Sender<OrchestratorCmd>,
        psk_tx: mpsc::Sender<InstallPskRequest>,
        policy: Arc<RwLock<FirewallPolicy>>,
    ) -> Self {
        Self {
            tunnel_state,
            event_tx,
            cmd_tx,
            psk_tx,
            network,
            dry_run,
            firewall_enforced: !dry_run,
            policy,
            updates: helios_update::UpdateStore::new(helios_update::UpdateLayout::for_daemon(
                dry_run,
            )),
            revocations: Arc::default(),
            api_ready: Arc::new(AtomicBool::new(false)),
            key_negotiation: None,
            psk_release: None,
            psk_telemetry: None,
            astra_channel: None,
            gateway_identity: None,
            trust_update: None,
            client_renewal: None,
            operator_campaign: None,
            tpm: None,
            peer_runtime: Arc::new(RwLock::new(Vec::new())),
            peer_freshness: PeerFreshness::default(),
            // Visible rather than wrong when a binary forgets to name itself:
            // this crate's own version is not the gateway's release.
            daemon_version: "unknown",
            ipv6: Arc::new(RwLock::new(Ipv6TunnelStatus::default())),
            trust_refusals: Arc::new(supervision::TrustRefusalLog::default()),
            started: std::time::Instant::now(),
            feeds: ConsoleFeeds::default(),
            admission_epochs: AdmissionEpochs::default(),
        }
    }

    /// Names the daemon release that `/api/status` reports.
    pub fn with_daemon_version(mut self, version: &'static str) -> Self {
        self.daemon_version = version;
        self
    }

    /// Publishes that the operator runs this gateway without its firewall.
    pub fn with_firewall_disabled(mut self) -> Self {
        self.firewall_enforced = false;
        self
    }

    /// Publishes the gateway's sealing posture, without its secret.
    ///
    /// A builder rather than a `new` parameter: a daemon built without the
    /// `tpm` feature, or started with validation disabled, is the ordinary
    /// case in development and must not have to name an absent value.
    pub fn with_tpm(mut self, kind: &'static str, preserved_vaults: bool) -> Self {
        self.tpm = Some(health::TpmSummary {
            kind,
            preserved_vaults,
        });
        self
    }

    /// Publishes the key-negotiation certificates read from disk at startup.
    ///
    /// A builder rather than a `new` parameter: a gateway built without the
    /// feature, or not yet initialized, is the ordinary case and must not
    /// have to name an absent value.
    pub fn with_key_negotiation(mut self, material: KeyNegotiationMaterial) -> Self {
        self.key_negotiation = Some(Arc::new(material));
        self
    }

    /// Wires the in-tunnel PSK release to the running key-negotiation service.
    ///
    /// A builder, like the two above: a gateway with no `key_negotiation_port`
    /// runs no such service, and must not have to name an absent value.
    pub fn with_psk_release(
        mut self,
        handler: Arc<dyn key_negotiation::PskReleaseHandler>,
    ) -> Self {
        self.psk_release = Some(handler);
        self
    }

    /// Wires the PSK telemetry of the running key-negotiation service.
    ///
    /// A builder, like [`Self::with_psk_release`]: a gateway without the
    /// service has no slots to report, and must not have to name one.
    pub fn with_psk_telemetry(mut self, telemetry: Arc<dyn key_negotiation::PskTelemetry>) -> Self {
        self.psk_telemetry = Some(telemetry);
        self
    }

    /// Wires the private channel's status, when the gateway can dial Astra.
    ///
    /// A builder, like [`Self::with_psk_telemetry`]: a gateway without an
    /// authority has nothing to report beyond "not configured", and must not
    /// have to name a status to say so.
    pub fn with_astra_channel(mut self, status: Arc<dyn supervision::AstraChannelStatus>) -> Self {
        self.astra_channel = Some(status);
        self
    }

    /// Wires the certificate lifecycle, once the trust domain exists.
    pub fn with_trust_update(mut self, handler: Arc<dyn certificates::TrustUpdateHandler>) -> Self {
        self.trust_update = Some(handler);
        self
    }

    /// Wires the gateway's own identity, once the daemon can open its vault.
    pub fn with_gateway_identity(
        mut self,
        handler: Arc<dyn certificates::GatewayIdentityHandler>,
    ) -> Self {
        self.gateway_identity = Some(handler);
        self
    }

    /// Wires the relayed client renewal, once the gateway can reach Astra.
    ///
    /// Separate from [`Self::with_trust_update`] on purpose: a gateway may hold
    /// a registry and yet have no private channel, and in that state the
    /// trust-update route must keep working while the renewal routes report
    /// that the authority is unreachable.
    pub fn with_operator_campaign(
        mut self,
        relay: Arc<dyn certificates::OperatorCampaignRelay>,
    ) -> Self {
        self.operator_campaign = Some(relay);
        self
    }

    pub fn with_client_renewal(mut self, relay: Arc<dyn certificates::ClientRenewalRelay>) -> Self {
        self.client_renewal = Some(relay);
        self
    }
}

/// Builds the complete HTTP router.
///
/// Exposed separately from [`serve`] so that integration tests exercise the
/// same routes and middlewares as the real binary.
pub fn router(state: AppState) -> Router {
    // Every read of the gateway's state is here too, not only its commands.
    // The API listens on the tunnel, where every admitted peer reaches it:
    // `/api/status`, `/api/network` and `/api/certificates` list every peer
    // with its endpoint — the public address it roams from — and traffic,
    // which no client may learn about its neighbours. The others name no peer
    // but have no reader other than the operator's tools (console, `helios`,
    // Orion's administration, Astra), so nothing is left open by default.
    let admin = Router::new()
        .route("/api/status", get(routes::status))
        // Publisher trust anchor compiled into the binary (ADR-002).
        .route("/api/trust", get(routes::trust))
        .route("/api/health", get(health::health))
        .route(
            "/api/network",
            get(routes::network_get).post(routes::network_set),
        )
        .route("/api/key-negotiation", get(routes::key_negotiation_get))
        // What a profile must carry for its holder to renew (spec §19). Read
        // by the operator while the client is being enrolled, hence before
        // the client has any tunnel.
        .route(
            "/api/key-negotiation/trust-enrolment/{public_key}",
            get(certificates::trust_enrolment),
        )
        // The domain as the operator console reads it.
        .route("/api/certificates", get(certificates::domain))
        .route("/api/supervision", get(supervision::supervision))
        .route("/api/throughput", get(throughput::throughput))
        // The event stream carries the daemon's journal, which names each peer
        // and the address it connects from as it does.
        .route("/ws", get(ws::handler))
        .route("/api/peers", post(routes::peer_admit))
        .route("/api/peers/revoke", post(routes::peer_revoke))
        .route("/api/gateway/wireguard-key", post(routes::gateway_key_set))
        .route("/api/tunnel/start", post(routes::tunnel_start))
        .route("/api/tunnel/stop", post(routes::tunnel_stop))
        .route("/api/firewall/rules", get(routes::firewall_rules_get))
        .route(
            "/api/captive-portal/release",
            post(routes::captive_portal_release),
        )
        .route("/api/split-tunnel", post(routes::split_tunnel_set))
        .route("/api/update", get(update::status))
        .route("/api/update/stage", post(update::stage))
        .route("/api/update/chunk", post(update::chunk))
        .route("/api/update/finalize", post(update::finalize))
        .route("/api/update/activate", post(update::activate))
        .route(
            "/api/certificates/gateway-renewal",
            get(certificates::gateway_renewal_request).post(certificates::gateway_renewal),
        )
        .route(
            "/api/certificates/gateway-renewal/tls",
            get(certificates::gateway_candidate_tls),
        )
        .route(
            "/api/certificates/gateway-transition",
            get(certificates::gateway_transition_staged)
                .post(certificates::gateway_transition_install),
        )
        .route(
            "/api/certificates/gateway-transition/abort",
            post(certificates::gateway_transition_abort),
        )
        .route(
            "/api/certificates/gateway-negotiations/cut",
            post(certificates::gateway_negotiations_cut),
        )
        .route(
            "/api/certificates/gateway-transition/rollback",
            post(certificates::gateway_transition_rollback),
        )
        .route(
            "/api/certificates/ca-transition",
            post(certificates::ca_transition_install),
        )
        .route(
            "/api/certificates/client-tls-ca-transition",
            post(certificates::client_tls_ca_transition_install),
        )
        // The operator campaign, relayed from inside the tunnel (spec §8.5).
        // The surfaces Astra's public origin exposes, plus the opening, which
        // that origin refuses and Astra's door serves privately (lot 5a). On
        // the **admin** surface rather than the peer one: a campaign belongs
        // to no peer, and letting any admitted peer make one circulate is the
        // distinction this placement exists to draw. None of them is a proxy —
        // each accepts one type, one size, and relays an object this gateway
        // built itself.
        .route(
            "/api/certificates/operator/pending",
            get(certificates::operator_pending),
        )
        .route(
            "/api/certificates/operator/status",
            get(certificates::operator_status),
        )
        .route(
            "/api/certificates/operator/operations/{operation}",
            get(certificates::operator_operation),
        )
        .route(
            "/api/certificates/operator/signer-requests/{operation}",
            get(certificates::operator_signer_request),
        )
        .route(
            "/api/certificates/operator/vaults/{fingerprint}",
            get(certificates::operator_vault),
        )
        .route(
            "/api/certificates/operator/signer-results/{operation}",
            post(certificates::operator_signer_result).layer(DefaultBodyLimit::max(
                astra_channel::MAX_OPERATOR_REQUEST_BYTES,
            )),
        )
        // Its own body bound: the vault travels in base64 beside the
        // credential document, and 64 KiB would refuse every real one.
        .route(
            "/api/certificates/operator/vault-copy",
            post(certificates::operator_vault_copy).layer(DefaultBodyLimit::max(
                astra_channel::MAX_OPERATOR_VAULT_COPY_BODY_BYTES,
            )),
        )
        .route(
            "/api/certificates/operator/gateway-identity/publish",
            post(certificates::operator_gateway_publish).layer(DefaultBodyLimit::max(
                astra_channel::MAX_OPERATOR_REQUEST_BYTES,
            )),
        )
        .route(
            "/api/certificates/operator/campaigns",
            post(certificates::operator_open).layer(DefaultBodyLimit::max(
                astra_channel::MAX_OPERATOR_REQUEST_BYTES,
            )),
        )
        .route(
            "/api/certificates/operator/chain/next",
            post(certificates::operator_chain_next).layer(DefaultBodyLimit::max(
                astra_channel::MAX_OPERATOR_REQUEST_BYTES,
            )),
        )
        .route(
            "/api/certificates/operator/chain/reopen",
            post(certificates::operator_chain_reopen).layer(DefaultBodyLimit::max(
                astra_channel::MAX_OPERATOR_REQUEST_BYTES,
            )),
        )
        .route(
            "/api/certificates/operator/chain/abandon",
            post(certificates::operator_chain_abandon),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_admin,
        ));

    let authenticated_peer = Router::new()
        .route("/api/provision", post(provision::provision))
        // The resolvers this peer should use through the tunnel (D5 of F7).
        // The path is shared with Orion through `aether::client_dns`.
        .route(aether::client_dns::CLIENT_DNS_PATH, get(routes::client_dns))
        // Also Orion's API reachability probe (`orion_core::telemetry`): an
        // empty answer instead of the whole `/api/status` view every 3 s.
        .route("/api/speedtest/ping", get(speedtest::ping))
        .route("/api/speedtest/download", get(speedtest::download))
        .route(
            "/api/speedtest/upload",
            post(speedtest::upload).layer(DefaultBodyLimit::max(speedtest::MAX_TRANSFER_BYTES)),
        )
        // Explicit teardown of a negotiated PSK, sent through the tunnel
        // before the client unmounts its adapter (spec §7.5). Behind
        // `require_peer` like provisioning: the source VIP is what ties the
        // command to a peer, and the body's key is only ever compared to it.
        .route(
            "/api/key-negotiation/release",
            // The 32 KiB bound is applied by the transport, so an oversized
            // body is refused before it is buffered — the handler's own check
            // is what keeps that guarantee true when it is called directly.
            post(key_negotiation::release).layer(DefaultBodyLimit::max(
                key_negotiation::MAX_RELEASE_BODY_BYTES,
            )),
        )
        // Certificate lifecycle inside the tunnel (spec §7 and §8.1). Same
        // `require_peer` resolution as the release: the source VIP names the
        // peer, the body only ever confirms it.
        .route(
            "/api/key-negotiation/trust-update",
            post(certificates::trust_update).layer(DefaultBodyLimit::max(
                aether::certificates::transport::MAX_TRUST_UPDATE_REQUEST_BYTES,
            )),
        )
        // Tombstone of the pre-15-August flow. Astra, not Orion, stages the
        // candidate through the private veth API; an explicit 404 also keeps
        // the SPA fallback from returning HTML with status 200.
        .route(
            "/api/key-negotiation/stage",
            post(certificates::retired_in_tunnel_stage),
        )
        .route(
            "/api/key-negotiation/stage-commit",
            post(certificates::stage_commit).layer(DefaultBodyLimit::max(
                aether::certificates::transport::MAX_STAGE_COMMIT_REQUEST_BYTES,
            )),
        )
        // The relayed ordinary renewal (spec §8.1.2). A peer opens an
        // operation, polls it, then commits the resulting grant. The 80 %
        // path has no operator-companion exchange.
        .route(
            "/api/key-negotiation/certificate-renewal/request",
            post(certificates::renewal_request).layer(DefaultBodyLimit::max(
                aether::certificates::transport::MAX_TRUST_UPDATE_REQUEST_BYTES,
            )),
        )
        .route(
            "/api/key-negotiation/certificate-renewal/operations/{operation}",
            get(certificates::renewal_operation),
        )
        // The commit of §8.1.2 is the route above under its historical path.
        // Both are mounted on the same handler: the spec's list names the
        // renewal prefix, and a client already built against the shorter path
        // must not stop committing because a path moved.
        .route(
            "/api/key-negotiation/certificate-renewal/stage-commit",
            post(certificates::stage_commit).layer(DefaultBodyLimit::max(
                aether::certificates::transport::MAX_STAGE_COMMIT_REQUEST_BYTES,
            )),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_peer,
        ));

    Router::new()
        .merge(admin)
        .merge(authenticated_peer)
        .fallback(embed::static_handler)
        .layer(middleware::from_fn(require_json_for_mutations))
        .with_state(state)
}

/// CSRF barrier: a third-party HTML form can issue a simple POST, but not a
/// `application/json` POST without a CORS preflight. Since the server
/// publishes no CORS header, this combination blocks cross-origin web
/// commands while still allowing native clients and the same-origin frontend.
async fn require_json_for_mutations(request: Request<Body>, next: Next) -> Response {
    if matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH
    ) && request.uri().path() != "/api/speedtest/upload"
        && !request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
            })
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    next.run(request).await
}

/// Launches the HTTP server and blocks until it stops.
pub async fn serve(state: AppState, bind: std::net::SocketAddr) -> anyhow::Result<()> {
    let app = router(state.clone());

    let listener = tokio::net::TcpListener::bind(bind).await?;
    state.api_ready.store(true, Ordering::Release);
    tracing::info!("web interface available at http://{}", bind);
    let result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await;
    state.api_ready.store(false, Ordering::Release);
    result.map_err(Into::into)
}

#[cfg(test)]
mod security_tests;
