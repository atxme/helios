//! Orchestration: wiring WireGuard <-> state machine <-> firewall.
//!
//! The gateway is a **server**: it brings up its WireGuard interface, listens
//! on UDP 51820 and waits for clients. It never dials anyone. The state
//! therefore moves to `Connecting` as soon as the interface is up, and it is
//! the handshake poller that promotes it to `Up` when a peer is actually
//! connected — WireGuard being connectionless, `Up` is inferred and never
//! received (ADR-001 §3).
//!
//! The real data plane lives behind the `wireguard` (`helios-wireguard`) and
//! `netlink` (`helios-firewall`) features: they **compile** everywhere but
//! can only **run** on the target. Simulation backends are only selected by
//! an explicit `--dev`.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use aether::{
    net::{Ipv6TunnelStatus, Ipv6Unavailable, TunnelPrefixV6},
    FirewallPolicy, HeliosEvent, InstallPskRequest, NetworkConfig, ObserveHandshakeRequest,
    OrchestratorCmd, PublicationBasis, TunnelEvent, TunnelState,
};
use anyhow::Context;
use helios_api::{ConsoleFeeds, MtuObservation};
use helios_firewall::{DryRunBackend, FirewallBackend};
use helios_wireguard::{
    InterfaceConfig, PeerConfig, PeerStatus, WgError, WireguardBackend, WG_LISTEN_PORT,
};
use tokio::{
    sync::{broadcast, mpsc, RwLock},
    time,
};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::clock::Clocks;

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// WireGuard UDP listening port (architectural invariant).
const WG_PORT: u16 = WG_LISTEN_PORT;

/// Beyond this age, a peer's handshake is considered stale (ADR-001 §3).
///
/// Derived from the shared constant rather than restated: the console reports
/// who is connected using the same threshold, and the two drifting apart would
/// show a client as online after the kill-switch had already cut it.
const HANDSHAKE_STALE_AFTER: Duration =
    Duration::from_secs(helios_wireguard::HANDSHAKE_STALE_AFTER_SECS);

/// Firewall posture selected explicitly for this daemon process.
///
/// Maintenance mode still uses the real TPM and WireGuard backends. It only
/// replaces firewall enforcement, and never results from a backend failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirewallMode {
    Enforced,
    DisabledForMaintenance,
}

impl FirewallMode {
    pub(crate) fn enforced(self) -> bool {
        self == Self::Enforced
    }
}

mod ceiling;
mod commands;
mod data_plane;
mod observation;
mod probes;
mod reload;
mod startup;
mod telemetry;
mod uplinks;

// What `run`, the sibling modules and the tests name of each other, through
// `use super::*`.
use self::{
    ceiling::{apply_ceiling_blocks, carried_blocks},
    commands::*,
    data_plane::*,
    observation::*,
    probes::*,
    reload::*,
    telemetry::*,
    uplinks::*,
};

pub(crate) use self::reload::{behind_stamp, journal_tunnel_ssh_sources, ConfigStamp};
pub(crate) use self::startup::{guard_startup, recovery_config, DataPlane, KillSwitch};

/// Context of an error the daemon stopped on while running, after its own
/// shutdown: not a failed startup.
#[derive(Debug, thiserror::Error)]
#[error("heliosd failed while running")]
pub(crate) struct RuntimeFailure;

/// Logs **and** broadcasts: the event channel feeds the UI and
/// `helios watch`, `tracing` feeds the console and journald.
///
/// Writing only to the channel left a console operator blind to state
/// changes: a peer could connect without a single line appearing in the
/// daemon's terminal. Observed on the first real deployment.
fn emit_log(tx: &broadcast::Sender<HeliosEvent>, level: &str, message: &str) {
    match level {
        "error" => tracing::error!("{message}"),
        "warn" => warn!("{message}"),
        _ => info!("{message}"),
    }
    let _ = tx.send(HeliosEvent::Log {
        level: level.into(),
        message: message.into(),
    });
}

async fn transition(
    shared: &Arc<RwLock<TunnelState>>,
    event_tx: &broadcast::Sender<HeliosEvent>,
    new_state: TunnelState,
    fw: &dyn FirewallBackend,
    policy: &FirewallPolicy,
) -> anyhow::Result<()> {
    *shared.write().await = new_state;
    let _ = event_tx.send(HeliosEvent::StateChanged { state: new_state });
    fw.apply(policy, new_state)
        .await
        .context("applying the firewall")?;
    Ok(())
}

/// Keeps `clock` on the state the orchestrator last announced, and when it
/// entered it. Subscribes before returning, so no announcement made after the
/// call is missed.
fn spawn_state_clock(
    event_tx: &broadcast::Sender<HeliosEvent>,
    shared_state: Arc<RwLock<TunnelState>>,
    clock: Arc<std::sync::Mutex<Option<(TunnelState, Instant)>>>,
) {
    let mut events = event_tx.subscribe();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(HeliosEvent::StateChanged { state }) => record_state(&clock, state),
                Ok(_) => {}
                // Announcements were dropped: the shared state is the truth.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let state = *shared_state.read().await;
                    record_state(&clock, state);
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

/// Stamps `state` with the current instant unless the clock already holds it:
/// a repeated announcement must not restart the count.
fn record_state(clock: &std::sync::Mutex<Option<(TunnelState, Instant)>>, state: TunnelState) {
    // A poisoned lock still holds a valid value: recover it rather than panic.
    let mut slot = clock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let changed = match *slot {
        Some((held, _)) => held != state,
        None => true,
    };
    if changed {
        *slot = Some((state, Instant::now()));
    }
}

/// The backend [`run`] writes peers through. Every write of a peer goes
/// through it, so the guard of an unread static-PSK table sits there.
pub(crate) fn guarded_wireguard(
    backend: Arc<dyn WireguardBackend>,
    network: &NetworkConfig,
    table: &std::path::Path,
    unread: &AtomicBool,
) -> Arc<dyn WireguardBackend> {
    crate::static_psk::withhold_unkeyed(
        backend,
        table,
        network.wg_private_key.expose(),
        network,
        unread,
    )
}

/// Daemon's main loop.
///
/// Many parameters, but each is a distinct dependency injected once from
/// `main`: grouping them into a struct would move the wiring around without
/// simplifying it.
#[expect(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct dependency injected once from `main`: grouping them into a struct would move the wiring around without simplifying it"
)]
pub async fn run(
    shared_network: Arc<RwLock<NetworkConfig>>,
    dry_run: bool,
    firewall_mode: FirewallMode,
    shared_state: Arc<RwLock<TunnelState>>,
    event_tx: broadcast::Sender<HeliosEvent>,
    mut cmd_rx: mpsc::Receiver<OrchestratorCmd>,
    // PSK installation requests from provisioning (dedicated channel: they
    // carry a secret and await an acknowledgment).
    mut psk_rx: mpsc::Receiver<InstallPskRequest>,
    // Advanced here at each removal, and checked before each PSK write.
    admission_epochs: helios_api::AdmissionEpochs,
    // Fresh reads of one peer's last handshake. Separate from `shared_peers`
    // below, which is a ten-second-old republication: the key-negotiation
    // commit needs the value *now* — see `ObserveHandshakeRequest`.
    mut handshake_rx: mpsc::Receiver<ObserveHandshakeRequest>,
    shared_policy: Arc<RwLock<FirewallPolicy>>,
    // Snapshot of the data plane, published for the API: it holds no
    // WireGuard backend and must not, so the runtime reaches it the same way
    // the tunnel state does.
    shared_peers: Arc<RwLock<Vec<PeerStatus>>>,
    // The poller's verdict on each peer of that snapshot.
    shared_freshness: helios_api::PeerFreshness,
    // What the last bring-up did with IPv6, published for the API like the
    // snapshot above. Every later projection of the peers also reads it, so a
    // PSK installation or a reload never puts back an IPv6 `/128` the
    // interface does not carry.
    shared_ipv6: Arc<RwLock<Ipv6TunnelStatus>>,
    // Console measurements (MTU), written by the probes and read by the API.
    feeds: ConsoleFeeds,
    // The key-negotiation service, when this gateway runs one: told when a
    // published configuration drops a peer.
    negotiation: Option<Arc<crate::key_negotiation::GatewayHandler>>,
    // Held here and nowhere else: the TPM sealing secret must not transit
    // through the API crate. Only the orchestrator can seal.
    boot: helios_tpm::BootDecision,
    tpm: helios_tpm::TpmSettings,
    api_ready: Arc<AtomicBool>,
    // `wan_iface = "auto"` in the file: the list in `shared_network` is then
    // the kernel's, and keeps following it (`uplinks`).
    wan_auto: bool,
    // The stamp of `network.toml` before it was loaded.
    loaded: ConfigStamp,
) -> anyhow::Result<()> {
    // Before the first `transition`, so the clock sees the initial Down.
    spawn_state_clock(
        &event_tx,
        Arc::clone(&shared_state),
        Arc::clone(&feeds.tunnel_since),
    );
    // Before any publication: the PSKs running here are the static ones.
    admission_epochs.record_static_bases(&*shared_network.read().await);
    let mut policy = shared_network.read().await.firewall_policy();
    sync_policy(&shared_policy, &policy).await;

    let fw = firewall_backend(dry_run, firewall_mode)?;
    let wg: Arc<dyn WireguardBackend> = {
        let network = shared_network.read().await;
        guarded_wireguard(
            Arc::from(wireguard_backend(dry_run, &network.wg_iface)?),
            &network,
            &crate::static_psk::default_path(),
            &feeds.static_psk_table_unread,
        )
    };
    let (internal_tx, mut internal_rx) = mpsc::channel::<OrchestratorCmd>(8);

    // 1. Establish the explicitly selected firewall posture before bringing
    // up WireGuard. Maintenance removes an old table; normal mode engages the
    // kill-switch.
    transition(
        &shared_state,
        &event_tx,
        TunnelState::Down,
        fw.as_ref(),
        &policy,
    )
    .await?;
    if firewall_mode.enforced() {
        info!("kill-switch engaged, starting fail-closed");
    } else {
        warn!("UNSAFE MAINTENANCE MODE: Helios firewall disabled by explicit operator request");
    }

    // 2. Initial tunnel bring-up.
    {
        let network = shared_network.read().await;
        do_connect(
            &network,
            wg.as_ref(),
            &shared_state,
            &event_tx,
            fw.as_ref(),
            &policy,
            dry_run,
            &shared_ipv6,
        )
        .await?;
        let wan = network.primary_wan_iface().unwrap_or_default().to_string();
        drop(network);
        spawn_mtu_probe_if_up(
            &wan,
            dry_run,
            &shared_state,
            &feeds,
            &event_tx,
            &internal_tx,
        )
        .await;
    }
    sync_policy(&shared_policy, &policy).await;

    // 3. State inference: WireGuard notifies nothing, handshakes are polled.
    spawn_handshake_poller(
        Arc::clone(&wg),
        Arc::clone(&shared_state),
        Arc::clone(&shared_network),
        Arc::clone(&shared_peers),
        shared_freshness,
        event_tx.clone(),
        internal_tx.clone(),
        feeds.static_psk_table_unread.load(Ordering::Acquire),
    );

    // 4. Network telemetry (/proc/net/dev).
    {
        let wan = shared_network
            .read()
            .await
            .primary_wan_iface()
            .unwrap_or_default()
            .to_string();
        spawn_telemetry_loop(wan, event_tx.clone(), Arc::clone(&feeds.throughput));
    }

    // 5. Admissions made on the console: `heliosd peer add` runs in another
    // process and can only rewrite the file. Watching it is what spares a
    // restart — and therefore spares cutting every connected client to admit
    // one more.
    spawn_network_config_watcher(
        Arc::clone(&shared_network),
        admission_epochs.clone(),
        internal_tx.clone(),
        loaded,
    );

    // 6. Uplinks plugged in or lost after startup, under `wan_iface = "auto"`.
    if wan_auto {
        spawn_uplink_watcher(Arc::clone(&shared_network), internal_tx.clone());
    }

    // 4. Main loop: UI commands, internal results, or shutdown signal.
    let state_str = shared_state.read().await.as_str();
    info!("heliosd operational (state {state_str}). Ctrl-C to quit.");
    wait_api_ready(&api_ready).await?;
    publish_readiness(dry_run, firewall_mode)?;
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut unsupported_mss_clamp_reported = false;
    let mut sealed_psks = SealedPskDebts::default();

    // Errors inside the command loop must still pass through shutdown cleanup.
    let loop_result: anyhow::Result<()> = async {
    loop {
        tokio::select! {
            shutdown_result = &mut shutdown => {
                match shutdown_result {
                    Ok(()) if firewall_mode.enforced() => {
                        info!("shutdown requested: kill-switch maintained (fail-closed)");
                    }
                    Ok(()) => {
                        warn!("shutdown requested: Helios firewall remains disabled");
                    }
                    Err(error) => {
                        warn!(
                            "shutdown signal setup failed; stopping and keeping the firewall fail-closed: {error:#}"
                        );
                    }
                }
                break;
            }

            cmd = cmd_rx.recv() => {
                match cmd {
                    None => break,
                    Some(c) => {
                        handle_external_cmd(
                            c, &shared_network, dry_run, wg.as_ref(), &shared_state, &event_tx,
                            fw.as_ref(), &mut policy, &internal_tx, &shared_policy, &boot, &tpm,
                            &shared_ipv6, &feeds, &admission_epochs, negotiation.as_deref(),
                            &mut sealed_psks,
                        ).await?;
                    }
                }
            }

            // Provisioning: applying the post-quantum PSK on a peer. The
            // caller (the HTTP endpoint) awaits the acknowledgment before
            // announcing the PSK to the client — see `InstallPskRequest`.
            psk_request = psk_rx.recv() => {
                if let Some(request) = psk_request {
                    install_peer_psk(
                        request, &shared_network, &admission_epochs, wg.as_ref(), &shared_ipv6,
                        &event_tx,
                    ).await;
                }
            }

            // Key negotiation, at the commit: has this peer handshaken since
            // its candidate PSK was posed? Only the backend knows, and only
            // this task holds it.
            handshake_request = handshake_rx.recv() => {
                if let Some(request) = handshake_request {
                    observe_peer_handshake(request, wg.as_ref()).await;
                }
            }

            () = feeds.ceiling.changed() => {
                let state = *shared_state.read().await;
                apply_ceiling_blocks(
                    &feeds.ceiling, &shared_network, state, fw.as_ref(), &mut policy,
                    &shared_policy, &event_tx, firewall_mode.enforced(),
                )
                .await;
            }

            internal = internal_rx.recv() => {
                match internal {
                    Some(OrchestratorCmd::SetMssClamp(mss)) => {
                        let state = *shared_state.read().await;
                        if apply_mss_clamp(fw.as_ref(), &mut policy, state, mss)
                            .await
                            .context("firewall MSS clamping")?
                        {
                            sync_policy(&shared_policy, &policy).await;
                            if firewall_mode.enforced() {
                                info!("PMTUD: MSS clamping applied at {mss} bytes");
                            } else {
                                warn!(
                                    "PMTUD: optimal MSS is {mss} bytes but firewall enforcement is disabled"
                                );
                            }
                            emit_log(&event_tx, "info",
                                &format!("PMTUD: optimal MSS detected = {mss} bytes"));
                        } else if !unsupported_mss_clamp_reported {
                            warn!(
                                "PMTUD: optimal MSS is {mss} bytes but the firewall backend does not support MSS clamping; policy unchanged"
                            );
                            emit_log(
                                &event_tx,
                                "warn",
                                &format!(
                                    "PMTUD: optimal MSS detected = {mss} bytes; firewall backend does not support clamping"
                                ),
                            );
                            unsupported_mss_clamp_reported = true;
                        }
                    }
                    // Promotion or demotion inferred from handshakes. It goes
                    // through `transition`, hence through a firewall
                    // reapplication: this is what was missing, and forward
                    // was never applied.
                    Some(OrchestratorCmd::TunnelStateInferred(state)) => {
                        if !apply_inferred_state(
                            state, wg.as_ref(), &shared_state, &event_tx, fw.as_ref(), &policy,
                        ).await? {
                            continue;
                        }
                        let msg = if !firewall_mode.enforced() {
                            "Tunnel state changed — Helios firewall remains disabled for maintenance"
                        } else if state == TunnelState::Up {
                            "Peer connected — recent WireGuard handshake, firewall reapplied"
                        } else {
                            "Every peer handshake has gone stale — kill-switch re-engaged"
                        };
                        emit_log(&event_tx, "info", msg);
                    }
                    // `network.toml` changed under the running daemon — a
                    // console admission, typically. Deliberately handed to
                    // the **same** handler as the API path: two ways to
                    // apply a configuration would drift, and the one used
                    // only for bootstrap would be the one nobody exercises.
                    // The sender is in-process; nothing on the network can
                    // reach this channel.
                    Some(cmd @ OrchestratorCmd::LoadNetworkConfig(..)) => {
                        handle_external_cmd(
                            cmd, &shared_network, dry_run, wg.as_ref(), &shared_state, &event_tx,
                            fw.as_ref(), &mut policy, &internal_tx, &shared_policy, &boot, &tpm,
                            &shared_ipv6, &feeds, &admission_epochs, negotiation.as_deref(),
                            &mut sealed_psks,
                        ).await?;
                    }
                    // The kernel's uplinks moved under `wan_iface = "auto"`.
                    // Here, in the loop, so the check against the running list
                    // and the firewall transaction cannot interleave with a
                    // reload.
                    Some(OrchestratorCmd::RefreshWanIfaces { previous, next }) => {
                        refresh_wan_ifaces(
                            previous, next, &shared_network, &shared_state, &event_tx,
                            fw.as_ref(), &mut policy, &shared_policy,
                        ).await;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
    }.await;
    stop_data_plane(
        &shared_state,
        &event_tx,
        fw.as_ref(),
        &policy,
        firewall_mode,
        wg.as_ref(),
    )
    .await;
    // The interface is gone; routes naming it would linger in our table and
    // the rule would keep sending the range at an empty lookup. Harmless, but
    // it is state the daemon put there and must take back.
    let ipv6 = shared_ipv6.read().await.clone();
    unpin_peer_vips(dry_run, &ipv6).await;
    loop_result.map_err(|error| error.context(RuntimeFailure))
}

/// Keep or restore the selected firewall posture before removing WireGuard.
async fn stop_data_plane(
    shared_state: &Arc<RwLock<TunnelState>>,
    event_tx: &broadcast::Sender<HeliosEvent>,
    fw: &dyn FirewallBackend,
    policy: &FirewallPolicy,
    firewall_mode: FirewallMode,
    wg: &dyn WireguardBackend,
) {
    if let Err(error) = transition(shared_state, event_tx, TunnelState::Down, fw, policy).await {
        if firewall_mode.enforced() {
            warn!("engaging the kill-switch at shutdown: {error:#}");
        } else {
            warn!("keeping the Helios firewall disabled at shutdown: {error:#}");
        }
    }
    if let Err(error) = wg.down().await {
        warn!("tearing down WireGuard at shutdown: {error}");
    }
}

async fn wait_api_ready(api_ready: &AtomicBool) -> anyhow::Result<()> {
    for _ in 0..40 {
        if api_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("the API did not reach its ready state within the allotted time")
}

async fn shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .context("installing the SIGTERM handler")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result.context("waiting for Ctrl-C")?;
            }
            signal = terminate.recv() => {
                anyhow::ensure!(signal.is_some(), "SIGTERM handler closed unexpectedly");
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .context("waiting for Ctrl-C")?;
    }
    Ok(())
}

fn publish_readiness(dry_run: bool, firewall_mode: FirewallMode) -> anyhow::Result<()> {
    let path = std::env::var_os("HELIOS_READY_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            if dry_run {
                std::env::temp_dir().join(format!("helios-ready-{}", std::process::id()))
            } else {
                std::path::PathBuf::from("/run/helios/ready")
            }
        });
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("tmp");
    std::fs::write(
        &temporary,
        format!(
            "version={VERSION}\npid={}\nmode_reel={}\nfirewall_enforced={}\n",
            std::process::id(),
            !dry_run,
            !dry_run && firewall_mode.enforced()
        ),
    )?;
    std::fs::rename(temporary, path)?;
    Ok(())
}

/// Refuses to start on a configuration whose firewall policy does not compile.
///
/// The startup ruleset is the `Down` one, which does not read every field —
/// the split-tunnel CIDRs, for instance, only enter `Up`. Without this check a
/// typo in `network.toml` would start cleanly and stop the gateway at the
/// first promotion, long after the operator stopped watching the logs. Same
/// check as a policy change at runtime ([`data_plane::commit_policy`]), but
/// fatal here: there is no running configuration to keep.
pub(crate) fn check_startup_policy(network: &NetworkConfig) -> anyhow::Result<()> {
    helios_firewall::ruleset::check_policy(&network.firewall_policy())
        .context("network.toml: the firewall policy does not compile — stopping")
}

pub fn status(network: &NetworkConfig, dry_run: bool) -> anyhow::Result<()> {
    println!("heliosd v{VERSION}");
    println!(
        "  mode         : {}",
        if dry_run { "dry-run" } else { "real" }
    );
    println!("  transport    : WireGuard UDP {WG_PORT}");
    // Printed rather than propagated: a diagnostic command must still print
    // the rest, and the reason is what `run` would stop on.
    match network.api_bind() {
        Ok(bind) => println!("  web interface: http://{bind}"),
        Err(error) => println!("  web interface: none ({error})"),
    }
    println!("  WAN          : {}", network.wan_ifaces.join(", "));
    println!("  LAN          : {:?}", network.lan_ifaces);
    println!(
        "  WG interface : {} (UDP {})",
        network.wg_iface, network.wg_listen_port
    );
    println!("  WG address   : {}", network.wg_address);
    println!(
        "  IPv6 tunnel  : {}",
        describe_ipv6(
            network,
            ipv6_installability(network, tunnel_mtu(network), &ipv6_conf_dir())
        )
    );
    println!(
        "  ready        : {}",
        if network.wireguard_ready() {
            "yes"
        } else {
            "no (private key missing)"
        }
    );
    println!("  peers        : {}", network.peers.len());
    for p in &network.peers {
        let pq = if p.preshared_key.is_some() {
            "  [PQ]"
        } else {
            ""
        };
        println!("    - {} -> {}{}", p.name, p.address, pq);
    }
    Ok(())
}

/// The IPv6 line of `heliosd status`.
///
/// This command runs beside the daemon, not in it: it applies the same
/// pre-checks the bring-up applies (`ipv6_installability`), on this host, now.
/// A refusal only the kernel could voice at bring-up is the running daemon's
/// to report — `GET /api/status` and `helios status` carry it.
fn describe_ipv6(network: &NetworkConfig, decided: Ipv6TunnelStatus) -> String {
    let Some(prefix) = network.wg_address_v6 else {
        return "not configured".into();
    };
    match decided {
        Ipv6TunnelStatus::Unavailable(reason) => {
            format!("{prefix} — unavailable, the gateway starts IPv4-only (degraded): {reason}")
        }
        Ipv6TunnelStatus::Installed | Ipv6TunnelStatus::NotConfigured => {
            format!("{prefix} (installable on this host)")
        }
    }
}

pub async fn check_update(dry_run: bool) -> anyhow::Result<()> {
    let store = helios_update::UpdateStore::new(helios_update::UpdateLayout::for_daemon(dry_run));
    let status = store.status()?;
    println!("compiled version : {VERSION}");
    println!("channel          : {}", status.channel);
    println!("target           : {}", status.target);
    println!("active sequence  : {}", status.highest_confirmed_sequence);
    if let Some(version) = status.active_version {
        println!("confirmed version: {version}");
    }
    println!("staged releases  : {}", status.staged.len());
    if let Some(sequence) = status.activation_pending {
        println!("activation       : sequence {sequence} pending");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
