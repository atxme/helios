//! The daemon itself: everything `heliosd run` brings up, in order.
//!
//! One entry point, `run`, which is the gateway's whole lifecycle — process
//! protection, uplink, TPM unseal, sealed identity, channels, API, speedtest,
//! then the orchestrator it hands control to.

use std::sync::Arc;

use aether::{
    HeliosEvent, InstallPskRequest, NetworkConfig, ObserveHandshakeRequest, OrchestratorCmd,
    TunnelState, API_BIND_LOOPBACK, SPEEDTEST_BIND_LOOPBACK,
};
use anyhow::Context;
use helios_api::AppState;
use helios_tpm::{BootDecision, TpmSettings};
use tokio::sync::{broadcast, mpsc, watch, RwLock};
use tracing::{error, info, warn};

use crate::commands::wan::resolve_uplink;
use crate::process_guards::forbid_core_dumps;
use crate::{
    astra_channel, astra_seal, certificates, gateway_key, gateway_rotation, key_negotiation,
};
use crate::{orchestrator, static_psk};

/// Number of API listen attempts before giving up.
///
/// The listening address belongs to the WireGuard interface, created by the
/// orchestrator after the server starts: the first attempts necessarily
/// fail. The bound avoids an infinite loop if the address never comes —
/// a misconfiguration must stay visible, not be masked by silent retries.
const API_BIND_ATTEMPTS: u32 = 20;

/// Wait between two API listen attempts.
const API_BIND_DELAY: std::time::Duration = std::time::Duration::from_millis(500);
/// Cadence at which the raw speedtest keeps trying to bind, past the burst.
///
/// Thirty seconds: slow enough that a lasting conflict costs nothing, quick
/// enough that freeing the port brings the service back before an operator has
/// finished reading why it was gone.
const RAW_SPEEDTEST_RETRY: std::time::Duration = std::time::Duration::from_secs(30);

/// Resolves operator-selected startup inputs before the daemon touches TPM or
/// networking. An explicit uplink keeps this preflight independent of the host.
fn prepare_startup_network(network: &mut NetworkConfig) -> anyhow::Result<bool> {
    let wan_auto = network.wan_iface_is_auto();
    resolve_uplink(network)?;
    orchestrator::check_startup_policy(network)?;
    Ok(wan_auto)
}

/// Chooses listener addresses after preflight. Simulation has no tunnel
/// address, so its services remain bound to loopback.
fn service_binds(
    network: &NetworkConfig,
    dry_run: bool,
) -> anyhow::Result<(std::net::SocketAddr, std::net::SocketAddr)> {
    if dry_run {
        Ok((API_BIND_LOOPBACK, SPEEDTEST_BIND_LOOPBACK))
    } else {
        Ok((
            network.api_bind().context("API listen address")?,
            network
                .speedtest_bind()
                .context("raw speedtest listen address")?,
        ))
    }
}

/// Keeps API startup bounded while allowing the WireGuard address to appear.
/// The final failure is returned to the caller so it can be logged once.
async fn serve_api_with_retry<F, Fut>(
    attempts: u32,
    delay: std::time::Duration,
    mut serve: F,
) -> anyhow::Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    anyhow::ensure!(attempts > 0, "API startup requires at least one attempt");
    for attempt in 1..=attempts {
        match serve().await {
            Ok(()) => return Ok(()),
            Err(error) if attempt < attempts => {
                warn!("API server unavailable (attempt {attempt}/{attempts}), retrying: {error:#}");
                tokio::time::sleep(delay).await;
            }
            Err(error) => return Err(error),
        }
    }
    anyhow::bail!("API startup retry loop ended unexpectedly")
}

/// It never gives up, and that is the point. The tunnel address appears
/// when WireGuard comes up, so the first binds legitimately fail — that
/// is what the fast burst is for. But the port can also be held by
/// **another program**, and that is not transient: `iperf3` listening on
/// a wildcard listener wins the port and keeps it, and a gateway that
/// stopped trying after ten seconds served no speedtest until someone
/// restarted the daemon. Worse, it said so once, in a line long gone by
/// the time a client reports « connexion fermée par l'hôte ».
///
/// So after the burst it keeps retrying slowly, and logs only when the
/// situation *changes* — a conflict that persists for a day is one line,
/// not a hundred and seventy thousand.
async fn serve_raw_speedtest_with_retry<F, Fut>(
    bind: std::net::SocketAddr,
    mut shutdown: watch::Receiver<bool>,
    mut serve: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    let mut attempt: u32 = 0;
    let mut reported: Option<String> = None;
    while !*shutdown.borrow() {
        attempt = attempt.saturating_add(1);
        match serve().await {
            Ok(()) => return,
            Err(error) => {
                let reason = format!("{error:#}");
                let delay = if attempt < API_BIND_ATTEMPTS {
                    warn!(
                        "raw speedtest unavailable (attempt {attempt}/{API_BIND_ATTEMPTS}), \
                         retrying: {reason}"
                    );
                    API_BIND_DELAY
                } else {
                    if reported.as_deref() != Some(reason.as_str()) {
                        tracing::error!(
                            bind = %bind,
                            "raw speedtest still unavailable after {attempt} attempts: {reason}. \
                             A client asking for a speedtest will be told the service is absent. \
                             If the address is in use, another program holds this port — \
                             `ss -lntup | grep {port}` names it, iperf3 on 0.0.0.0 being the \
                             usual one. Retrying every {retry}s.",
                            port = aether::speedtest::SPEEDTEST_PORT,
                            retry = RAW_SPEEDTEST_RETRY.as_secs(),
                        );
                        reported = Some(reason);
                    }
                    RAW_SPEEDTEST_RETRY
                };
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {},
                    _ = shutdown.wait_for(|stopping| *stopping) => return,
                }
            }
        }
    }
}

/// Opens the certificate registry, or stops the start.
///
/// A registry that is there but cannot be loaded, or that was there and is
/// gone, may hold revocations: going on without it would leave every peer of
/// `network.toml` admitted (spec §10.2).
pub(crate) fn open_startup_registry(
    path: &std::path::Path,
) -> anyhow::Result<Option<certificates::SharedRegistry>> {
    certificates::open_registry(path).context("refusing to start: certificate registry unusable")
}

/// The certificate lifecycle of a gateway with a trust domain, able to stop
/// the negotiations of `handler` once its identity is revoked or withdrawn.
pub(crate) fn certificate_service(
    registry: certificates::SharedRegistry,
    handler: &Arc<key_negotiation::GatewayHandler>,
) -> certificates::CertificateService {
    certificates::CertificateService::new(
        registry,
        Arc::clone(handler) as Arc<dyn certificates::StageReceiptSigner>,
    )
    .with_negotiation_cut(handler.negotiation_cut())
}

pub(crate) async fn run(
    mut network: NetworkConfig,
    // Taken before `network` was loaded, for the watcher of the file.
    loaded: orchestrator::ConfigStamp,
    dry_run: bool,
    firewall_mode: orchestrator::FirewallMode,
    kill_switch: &orchestrator::KillSwitch<'_>,
    unlock: impl FnOnce(&TpmSettings) -> helios_tpm::Result<BootDecision>,
) -> anyhow::Result<()> {
    // Before the TPM unseal below, which is where the first key appears.
    forbid_core_dumps(dry_run)?;

    // ECA-73: a source written before the rule, inside the tunnel network,
    // matches only while the tunnel is up. Said once, at the start.
    for source in &network.ssh_sources_set_aside {
        warn!(
            source,
            "allow_ssh_from: a source inside the Helios tunnel network is set aside; it only \
             matches while the tunnel is up. admin_ifaces is the way back in"
        );
    }
    for source in &network.ssh_sources_kept_in_tunnel {
        warn!(
            source,
            "allow_ssh_from: a source inside the Helios tunnel network is kept, as the only SSH \
             way in; it only matches while the tunnel is up. Declare admin_ifaces"
        );
    }

    // The uplink, before any ruleset is built: every egress rule and the
    // masquerade are bound to this name, and resolving it later would mean
    // building the kill-switch around an interface we had not chosen yet.
    // Once the uplink names are known, since the policy is built from them,
    // and still before the TPM unseal and any networking.
    let wan_auto = prepare_startup_network(&mut network)?;

    // Closed before anything else can fail: every step from here on may stop
    // the start, and the orchestrator, which owns the data plane, comes last.
    // Without the sealed key yet, the listeners stay shut; the orchestrator
    // reapplies the full policy.
    kill_switch.engage(&network.firewall_policy()).await?;

    // The guard that used to stand here — refusing to start when
    // `key_negotiation_port` was set on a binary built without the feature —
    // no longer has a case to catch: every heliosd serves that port. The
    // setting alone decides whether it opens.

    // TPM integrity validation — BEFORE any network access.
    let tpm = TpmSettings::default();
    let boot = unlock(&tpm).map_err(|e| anyhow::anyhow!("TPM unsealing failed — stopping: {e}"))?;
    match &boot {
        BootDecision::Disabled => {}
        BootDecision::Bypassed => warn!("TPM integrity not verified (enforce=false)"),
        BootDecision::Unsealed(_) => info!("boot integrity confirmed (TPM)"),
        BootDecision::Provisioned(_) => warn!("first boot: TOFU provisioning performed"),
        BootDecision::Resealed(_) => warn!("post-OTA resealing performed (valid ticket)"),
        // Not a warning, unlike the line above it: the window preserved the
        // secret, so the vaults open and nothing has to be re-supplied. The
        // two decisions look alike and mean opposite things.
        BootDecision::WindowResealed(_) => info!(
            "update window consumed: the PCRs moved (OS upgrade) and the same secret \
             was resealed on the new state — vaults intact"
        ),
    }
    // Astra is not critical to the data plane (ADR-008): without this key it
    // refuses to issue, and the gateway goes on.
    if !dry_run {
        if let Err(error) = astra_seal::hand_over(
            boot.secret().map(|secret| secret.as_bytes()),
            std::path::Path::new(aether::config::ASTRA_ISSUER_SEAL_KEY),
        ) {
            error!(
                error = %format!("{error:#}"),
                "the key Astra encrypts its issuer under was not handed over"
            );
        }
    }
    // The WireGuard private key comes from the sealed TPM vault, not from
    // network.toml. See `gateway_key`: in the clear on disk, it would be
    // enough to impersonate the gateway. The config now only carries a
    // possible legacy fallback.
    let mut network = network;
    let resolved = gateway_key::resolve(&network, &boot, &tpm);
    match resolved.origin {
        gateway_key::KeyOrigin::Sealed => {}
        gateway_key::KeyOrigin::Recovered => warn!(
            "identity restored from escrow after a PCR change — \
             check that the recovery file was indeed erased"
        ),
        gateway_key::KeyOrigin::PlaintextConfig => warn!(
            "gateway identity in the clear on disk — seal the key then remove \
             `wg_private_key` from network.toml"
        ),
        gateway_key::KeyOrigin::Missing => warn!(
            "no usable WireGuard private key (cause above): the startup stops. \
             If no sealed identity exists, run `heliosd provision-tpm` then \
             `heliosd init-identity`, then start heliosd again."
        ),
    }
    // A move, not a copy: both sides are a `SecretString`, so the buffer the
    // vault produced *becomes* the runtime one. `NetworkConfig` is the shared
    // state the data plane and the negotiation read from, and keeping the
    // gateway identity there is the limitation ADR-006 §5 declares.
    // Asked of the vault once it may have sealed: the API keeps the copy in
    // `network.toml` of an identity it does not hold (D-140).
    let identity_custody = gateway_key::custody(
        &boot,
        resolved.private_key.expose(),
        resolved.origin == gateway_key::KeyOrigin::PlaintextConfig,
    );
    network.wg_private_key = resolved.private_key;

    // Static PSKs move out of `network.toml` and into the sealed table
    // (ADR-006 §4). The value is moved, not dropped: the running config is
    // refilled from the table, because the data plane reads it and a peer
    // without its PSK fails every handshake with no recovery channel.
    //
    // Not fatal when it cannot be read: the gateway starts, and the data plane
    // poses every peer left without a PSK under a key nobody holds
    // (`static_psk::withhold_unkeyed`), since the ADR forbids both posing such
    // a peer without its PSK and falling back to classic mode.
    // Filled by the adoption, served by the API.
    let blocked_psks = helios_api::BlockedPsks::default();
    if !network.wg_private_key.is_empty() {
        let table = static_psk::default_path();
        let blocked = blocked_psks.clone();
        // A copy, because `adopt_from_config` needs `&mut network` and the
        // identity at the same time. Named, and wiped when this block ends.
        let identity = network.wg_private_key.duplicate();
        // Off the runtime: it may wait for the table's lock.
        let (adopted_into, adoption) = tokio::task::spawn_blocking(move || {
            let adoption =
                static_psk::adopt_from_config(&mut network, &table, identity.expose(), &blocked);
            (network, adoption)
        })
        .await
        .context("adopting the static PSKs")?;
        network = adopted_into;
        match adoption {
            Ok(0) => {}
            Ok(adopted) => warn!(
                adopted,
                "PSK statiques repris de network.toml vers la table scellée — \
                 `preshared_key` retiré du fichier"
            ),
            // Going on would pose a peer without any PSK.
            Err(error @ static_psk::StaticPskError::BlockingKey(_)) => {
                return Err(error).context("adopting the static PSKs");
            }
            Err(error) => error!(
                %error,
                "reprise des PSK statiques incomplète"
            ),
        }
    }

    // Opened once, and shared. The negotiation *reads* it — a caller resolved
    // by the fingerprint mTLS proved has to be looked up in the thing that
    // recorded the last rotation, not in a file written at admission — while
    // the lifecycle service below is its single writer. Two `CertificateRegistry`
    // values over one path would be two writers of one slot.
    let registry =
        open_startup_registry(&helios_provisioning::certificates::CertificateRegistry::path())?;
    // Unreadable counts as there: only a missing file declares nothing.
    let declared = NetworkConfig::path().try_exists().unwrap_or(true);
    if let Some(registry) = &registry {
        key_negotiation::leave_out_refused_peers(registry, &mut network, declared).await;
    }

    let (event_tx, _) = broadcast::channel::<HeliosEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<OrchestratorCmd>(32);
    // Dedicated provisioning channel: it carries a secret and awaits an
    // acknowledgment, unlike the UI order flow.
    let (psk_tx, psk_rx) = mpsc::channel::<InstallPskRequest>(8);
    // Read-only counterpart, for the one decision that cannot use the
    // ten-second peer snapshot: proving a WireGuard handshake at the commit.
    let (handshake_tx, handshake_rx) = mpsc::channel::<ObserveHandshakeRequest>(8);
    let tunnel_state = Arc::new(RwLock::new(TunnelState::Down));
    let shared_network = Arc::new(RwLock::new(network));
    let shared_policy = Arc::new(RwLock::new(shared_network.read().await.firewall_policy()));

    // The API listens on the tunnel's address: this is how Orion clients
    // reach provisioning and telemetry. Filtering is still enforced by the
    // firewall (`admin_iface`), not by the bind address.
    // A simulation does not actually create the WireGuard address. It
    // therefore only listens locally, which makes manual testing possible
    // without exposing the development API on the machine's network.
    // A configured gateway whose `wg_address` names no IPv4 host stops the
    // start here, before any networking: its tunnel could come up with the
    // API out of every client's reach.
    let (api_bind, raw_speedtest_bind) = {
        let network = shared_network.read().await;
        service_binds(&network, dry_run)?
    };
    // A test that reads the API must not reach the daemon of another run.
    #[cfg(test)]
    let api_bind = tests::api_bind_of_the_run(api_bind);
    info!("web interface on http://{api_bind}");
    info!("raw speedtest on {raw_speedtest_bind} (WireGuard TCP/UDP)");

    let mut state = AppState::new(
        Arc::clone(&shared_network),
        dry_run,
        Arc::clone(&tunnel_state),
        event_tx.clone(),
        cmd_tx,
        psk_tx.clone(),
        Arc::clone(&shared_policy),
    );
    state = publish_firewall_mode(state, firewall_mode);
    // The sealing posture, as two non-secret facts. `boot` itself is moved
    // into the orchestrator below — it holds the unlock secret, and only the
    // orchestrator may seal.
    state = state
        .with_tpm(boot.kind(), boot.preserved_vaults())
        .with_daemon_version(env!("CARGO_PKG_VERSION"));
    publish_start_findings(&mut state.feeds, identity_custody, blocked_psks);
    // Started here rather than earlier because the reclamation loop reads the
    // same data-plane snapshot the console does, and that snapshot is owned
    // by `AppState`. Polling the backend a second time would risk the two
    // readers disagreeing on whether a peer is still there — and the whole
    // point of v5's liveness is that there is one answer, read where the
    // traffic is.
    if let Some(registry) = &registry {
        let mut registry = registry.lock().await;
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system clock predates the Unix epoch")?
            .as_secs();
        if gateway_rotation::maintain_gateway_identity(&mut registry, boot.secret(), now_unix)
            .context("reconciling the scheduled gateway identity before startup")?
        {
            info!("gateway identity promoted and sealed slots synchronized");
        }
    }
    // The console reads the channel whether or not key negotiation runs: the
    // authority is configured by its own document, not by a service.
    if let Some(status) = astra_channel::console_status() {
        state = state.with_astra_channel(Arc::new(status));
    }
    // The orchestrator tells the negotiation service which peers a published
    // configuration drops, so their slots are revoked before a readmission.
    let mut negotiation: Option<Arc<key_negotiation::GatewayHandler>> = None;
    if let Some(handler) = key_negotiation::start(
        Arc::clone(&shared_network),
        psk_tx.clone(),
        state.admission_epochs.clone(),
        handshake_tx,
        Arc::clone(&state.peer_runtime),
        registry.clone(),
        &boot,
        dry_run,
        key_negotiation::CeilingFeed::of(&state.feeds),
    )
    .await?
    {
        negotiation = Some(Arc::clone(&handler));
        // The certificate lifecycle, when this gateway has a trust domain. It
        // signs its receipts through the negotiation handler — the same leaf
        // the client already pins, unsealed once — and it is the single owner
        // of the registry: a second one would give one slot two writers.
        // Built before the service, and shared with it: the same veth client
        // serves the four renewal routes and the trust-update producer, and a
        // second one would open a second connection to say the same thing.
        let authority = astra_channel::relay().map(Arc::new);
        let gateway_identity_secret = boot.secret().cloned();
        match registry.map(|registry| {
            let service = certificate_service(registry, &handler)
                .with_gateway_identity_secret(gateway_identity_secret);
            Arc::new(match &authority {
                Some(relay) => service.with_authority(
                    Arc::clone(relay) as Arc<dyn ::astra_channel::TrustUpdatePreparer>
                ),
                None => service,
            })
        }) {
            Some(service) => {
                info!("certificate lifecycle ready");
                certificates::spawn_maintenance(Arc::clone(&service));
                // Admissions made on the console, in another process: it may
                // only leave the two public leaves in an inbox, because this
                // task is the single owner of the registry. Drained here, and
                // at every start — an admission made while the daemon was down
                // is recorded when it comes back.
                certificates::spawn_admission_drain(
                    Arc::clone(&service),
                    helios_provisioning::certificates::CertificateRegistry::path(),
                );
                // The private veth listener, on its own socket. Never a path
                // on the administration API: two listeners make "Astra may
                // not admit a peer" a fact about which socket the packet
                // arrived on, rather than about middleware ordering.
                astra_channel::spawn(
                    Arc::clone(&service) as Arc<dyn ::astra_channel::AstraChannelHandler>
                );
                // And the other direction: the four in-tunnel renewal routes
                // relay into Astra's own listener. Separate from the trust
                // update on purpose — a gateway may hold a registry and have
                // no way to dial the authority, and in that state the
                // trust-update route must keep working while the renewal
                // routes report the authority unreachable.
                if let Some(relay) = authority {
                    // The same relay on both surfaces: one veth client, two
                    // stores at the far end. The operator routes sit behind
                    // `require_admin` rather than `require_peer` (spec §8.5),
                    // which is what keeps a campaign out of reach of an
                    // ordinary admitted peer.
                    state = state.with_operator_campaign(Arc::clone(&relay)
                        as Arc<dyn helios_api::certificates::OperatorCampaignRelay>);
                    state = state.with_client_renewal(relay);
                }
                // The same service, on two surfaces: the lifecycle screen
                // reads through `trust_update`, and its four gestures go
                // through `gateway_identity`. One instance, because both
                // mutate the registry this task owns.
                state = state.with_gateway_identity(Arc::clone(&service)
                    as Arc<dyn helios_api::certificates::GatewayIdentityHandler>);
                state = state.with_trust_update(service);
            }
            None => info!(
                "no certificate registry: the trust domain is not bootstrapped, and the \
                 in-tunnel lifecycle routes stay closed"
            ),
        }
        // The in-tunnel `release` (spec §7.5) reaches the same state machine
        // as the public negotiation, through the same per-peer serializer.
        // A second instance here would give one slot two writers.
        state = state.with_psk_release(handler.clone());
        state = state.with_psk_telemetry(handler);
    }
    // Published for the operator tooling: `helios` builds a complete
    // Orion profile from the gateway rather than making the operator copy
    // certificates out of /var/lib/helios by hand.
    if let Some(material) = key_negotiation::public_material()? {
        state = state.with_key_negotiation(material);
    }
    let api_ready = Arc::clone(&state.api_ready);
    // The console reads the data plane through this snapshot; only the
    // orchestrator's poller writes it.
    let peer_runtime = Arc::clone(&state.peer_runtime);
    let peer_freshness = Arc::clone(&state.peer_freshness);
    // Same arrangement for the IPv6 outcome of the bring-up: the orchestrator
    // writes it, the status route reads it.
    let ipv6 = Arc::clone(&state.ipv6);
    // Created with the API state, which provisioning reads it from.
    let admission_epochs = state.admission_epochs.clone();
    let api_state = state.clone();
    tokio::spawn(async move {
        // Outside simulation, the API listens on the WireGuard address —
        // which the orchestrator, started right after, has not yet assigned
        // to the interface. The first `bind` therefore fails with "Cannot
        // assign requested address", and without a retry the gateway would
        // run for good without an API: no provisioning, no telemetry, for a
        // race lost by a few dozen milliseconds.
        if let Err(error) = serve_api_with_retry(API_BIND_ATTEMPTS, API_BIND_DELAY, || {
            helios_api::serve(api_state.clone(), api_bind)
        })
        .await
        {
            tracing::error!("API server given up after {API_BIND_ATTEMPTS} attempts: {error:#}");
        }
    });

    // Local administration for the operator terminal on the gateway itself
    // (ADR-003, amendment of 3 October 2026). Real mode only: a simulation
    // keeps its loopback administrator and has no root-owned /run/helios.
    #[cfg(target_os = "linux")]
    if !dry_run {
        let local_state = state.clone();
        let socket = std::env::var_os("HELIOS_ADMIN_SOCKET")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| aether::LOCAL_ADMIN_SOCKET.into());
        tokio::spawn(async move {
            let result = match helios_api::local::AdminPolicy::system() {
                Ok(policy) => helios_api::local::serve_local(local_state, &socket, policy).await,
                Err(e) => Err(anyhow::Error::from(e).context("resolving the local admin group")),
            };
            if let Err(e) = result {
                error!("local administration socket unavailable: {e:#}");
            }
        });
    }

    let raw_speedtest_state = state.clone();
    let (raw_speedtest_shutdown, shutdown) = watch::channel(false);
    let speedtest = tokio::spawn(async move {
        serve_raw_speedtest_with_retry(raw_speedtest_bind, shutdown.clone(), || {
            helios_api::speedtest::serve_raw(
                raw_speedtest_state.clone(),
                raw_speedtest_bind,
                shutdown.clone(),
            )
        })
        .await;
    });

    let result = orchestrator::run(
        shared_network,
        dry_run,
        firewall_mode,
        tunnel_state,
        event_tx,
        cmd_rx,
        psk_rx,
        admission_epochs,
        handshake_rx,
        shared_policy,
        peer_runtime,
        peer_freshness,
        ipv6,
        state.feeds.clone(),
        negotiation,
        boot,
        tpm,
        api_ready,
        wan_auto,
        loaded,
    )
    .await;
    raw_speedtest_shutdown.send_replace(true);
    if let Err(error) = speedtest.await {
        warn!(%error, "raw speedtest task stopped");
    }
    result
}

/// Tells the API when the operator runs the gateway without its firewall.
fn publish_firewall_mode(state: AppState, mode: orchestrator::FirewallMode) -> AppState {
    if mode.enforced() {
        state
    } else {
        state.with_firewall_disabled()
    }
}

/// Hands the API what only the start learned: where the identity is held
/// (D-140) and which peers it posed under a blocking key (D-141).
fn publish_start_findings(
    feeds: &mut helios_api::ConsoleFeeds,
    identity_custody: helios_api::IdentityCustody,
    blocked_psks: helios_api::BlockedPsks,
) {
    feeds.set_identity_custody(identity_custody);
    feeds.blocked_psks = blocked_psks;
}

#[cfg(test)]
mod tests {
    use super::{
        open_startup_registry, prepare_startup_network, serve_api_with_retry,
        serve_raw_speedtest_with_retry, service_binds, API_BIND_ATTEMPTS, API_BIND_DELAY,
        RAW_SPEEDTEST_RETRY,
    };
    use crate::orchestrator::{guard_startup, DataPlane, FirewallMode};
    use aether::{NetworkConfig, API_BIND_LOOPBACK, SPEEDTEST_BIND_LOOPBACK};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::time::Duration;
    use tokio::sync::{broadcast, mpsc, watch, RwLock};

    #[test]
    fn startup_preflight_refuses_invalid_policy_without_resolving_named_uplink() {
        let mut network = NetworkConfig {
            wan_ifaces: vec!["eth9".into()],
            split_tunnel_cidrs: vec!["10.0.0.0/33".into()],
            ..NetworkConfig::default()
        };

        let error = prepare_startup_network(&mut network)
            .expect_err("invalid policy must stop daemon startup");

        assert!(format!("{error:#}").contains("split_tunnel_cidrs[0]"));
        assert_eq!(network.wan_ifaces, ["eth9"]);
    }

    #[test]
    fn startup_preflight_preserves_explicit_multi_uplink_configuration() {
        let mut network = NetworkConfig {
            wan_ifaces: vec!["eth0".into(), "wlan0".into()],
            ..NetworkConfig::default()
        };

        assert!(!prepare_startup_network(&mut network).unwrap());
        assert_eq!(network.wan_ifaces, ["eth0", "wlan0"]);
    }

    #[test]
    fn dry_run_services_bind_only_to_loopback() {
        let network = NetworkConfig {
            wg_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            wg_address: "not an address".into(),
            ..NetworkConfig::default()
        };

        assert_eq!(
            service_binds(&network, true).unwrap(),
            (API_BIND_LOOPBACK, SPEEDTEST_BIND_LOOPBACK)
        );
    }

    #[test]
    fn real_service_bind_refuses_a_missing_tunnel_address() {
        let network = NetworkConfig {
            wg_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            wg_address: "not an address".into(),
            ..NetworkConfig::default()
        };

        let error = service_binds(&network, false)
            .expect_err("real mode must not start an unreachable API");

        assert!(format!("{error:#}").contains("API listen address"));
    }

    #[test]
    fn real_service_bind_rejects_an_ipv6_tunnel_address() {
        let network = NetworkConfig {
            wg_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            wg_address: "fd00::1/64".into(),
            ..NetworkConfig::default()
        };

        let error = service_binds(&network, false)
            .expect_err("the control plane requires an IPv4 tunnel address");

        assert!(format!("{error:#}").contains("API listen address"));
    }

    #[test]
    fn real_service_bind_does_not_hide_a_malformed_tunnel_host_with_loopback() {
        let network = NetworkConfig {
            wg_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            wg_address: "gateway-vip/10".into(),
            ..NetworkConfig::default()
        };

        let error = service_binds(&network, false)
            .expect_err("a configured but malformed VIP must stop startup");

        assert!(format!("{error:#}").contains("API listen address"));
    }

    #[test]
    fn real_service_binds_share_the_configured_ipv4_host_and_keep_distinct_ports() {
        let network = NetworkConfig {
            wg_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            wg_address: "100.64.0.1/10".into(),
            ..NetworkConfig::default()
        };

        let (api, speedtest) = service_binds(&network, false).unwrap();

        assert_eq!(api.ip(), "100.64.0.1".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(speedtest.ip(), api.ip());
        assert_eq!(api.port(), API_BIND_LOOPBACK.port());
        assert_eq!(speedtest.port(), SPEEDTEST_BIND_LOOPBACK.port());
        assert_ne!(api.port(), speedtest.port());
    }

    #[test]
    fn an_unconfigured_gateway_keeps_real_service_addresses_on_loopback() {
        assert_eq!(
            service_binds(&NetworkConfig::default(), false).unwrap(),
            (API_BIND_LOOPBACK, SPEEDTEST_BIND_LOOPBACK)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn api_retries_transient_bind_failure_and_returns_after_success() {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);

        let result = serve_api_with_retry(3, Duration::from_millis(250), move || {
            let attempt = observed.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    anyhow::bail!("address is not assigned yet");
                }
                Ok(())
            }
        })
        .await;

        assert!(result.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn api_retry_exhaustion_returns_last_error_without_an_extra_delay() {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let started = tokio::time::Instant::now();

        let error = serve_api_with_retry(3, Duration::from_millis(250), move || {
            observed.fetch_add(1, Ordering::SeqCst);
            async { anyhow::bail!("address remains unavailable") }
        })
        .await
        .expect_err("a persistent bind failure must remain visible");

        assert!(format!("{error:#}").contains("address remains unavailable"));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            tokio::time::Instant::now() - started,
            Duration::from_millis(500)
        );
    }

    #[tokio::test]
    async fn api_retry_rejects_a_zero_attempt_budget_without_calling_server() {
        let calls = AtomicUsize::new(0);

        let error = serve_api_with_retry(0, Duration::ZERO, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        })
        .await
        .expect_err("zero attempts cannot represent a successful startup");

        assert!(format!("{error:#}").contains("at least one attempt"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn api_retry_returns_immediately_when_the_first_bind_succeeds() {
        let calls = AtomicUsize::new(0);
        let started = tokio::time::Instant::now();

        serve_api_with_retry(3, Duration::from_secs(10), || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        })
        .await
        .expect("the first successful bind completes startup");

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(tokio::time::Instant::now() - started, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn api_retry_can_recover_on_the_final_allowed_attempt() {
        let calls = AtomicUsize::new(0);
        let started = tokio::time::Instant::now();

        serve_api_with_retry(3, Duration::from_millis(200), || {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt < 2 {
                    anyhow::bail!("address is not assigned yet");
                }
                Ok(())
            }
        })
        .await
        .expect("a successful final attempt must be accepted");

        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            tokio::time::Instant::now() - started,
            Duration::from_millis(400)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn raw_speedtest_keeps_retrying_after_the_fast_burst_and_recovers() {
        let mut attempts = Vec::new();
        let start = tokio::time::Instant::now();
        let (_stop, shutdown) = watch::channel(false);
        serve_raw_speedtest_with_retry(SPEEDTEST_BIND_LOOPBACK, shutdown, || {
            attempts.push(start.elapsed());
            let attempt = attempts.len() as u32;
            std::future::ready(match attempt {
                n if n <= API_BIND_ATTEMPTS + 1 => Err(anyhow::anyhow!("port in use")),
                n if n == API_BIND_ATTEMPTS + 2 => Err(anyhow::anyhow!("interface unavailable")),
                n if n == API_BIND_ATTEMPTS + 3 => Ok(()),
                _ => panic!("the service must stop after a successful exit"),
            })
        })
        .await;

        let mut expected: Vec<_> = (0..API_BIND_ATTEMPTS).map(|n| API_BIND_DELAY * n).collect();
        let end_of_burst = *expected.last().expect("at least one startup attempt");
        expected.extend((1..=3).map(|n| end_of_burst + RAW_SPEEDTEST_RETRY * n));
        assert_eq!(attempts, expected);
        assert_eq!(
            start.elapsed(),
            *expected.last().expect("successful attempt")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn raw_speedtest_service_exit_does_not_restart_it() {
        let mut attempts = 0;
        let start = tokio::time::Instant::now();
        let (_stop, shutdown) = watch::channel(false);
        serve_raw_speedtest_with_retry(SPEEDTEST_BIND_LOOPBACK, shutdown, || {
            attempts += 1;
            assert_eq!(
                attempts, 1,
                "a successfully exited service must not restart"
            );
            std::future::ready(Ok(()))
        })
        .await;

        assert_eq!(attempts, 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// Records the order of the kill-switch and of the first fallible step.
    #[tokio::test]
    async fn a_real_start_engages_the_kill_switch_before_the_tpm_unseal() {
        let journal = Arc::new(Mutex::new(Vec::new()));
        let plane = DataPlane::recording(Arc::clone(&journal));
        let network = NetworkConfig {
            wan_ifaces: vec!["wan-test".into()],
            ..NetworkConfig::default()
        };
        let steps = Arc::clone(&journal);

        let error = tokio::time::timeout(
            Duration::from_secs(10),
            guard_startup(&plane, Default::default, async |kill_switch| {
                super::run(
                    network,
                    None,
                    false,
                    FirewallMode::Enforced,
                    kill_switch,
                    move |_| {
                        steps.lock().expect("journal").push("tpm".to_string());
                        Err(helios_tpm::TpmError::Connection(
                            "unreadable identity".into(),
                        ))
                    },
                )
                .await
            }),
        )
        .await
        .expect("startup ends")
        .expect_err("the unseal failure stops the start");

        assert!(format!("{error:#}").contains("unreadable identity"));
        assert_eq!(*journal.lock().expect("journal"), ["Down wan-test", "tpm"]);
    }

    #[test]
    fn an_unusable_certificate_registry_stops_the_start() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("certificates.json");
        assert!(matches!(open_startup_registry(&path), Ok(None)));

        std::fs::write(&path, b"\0not a registry").expect("corrupted registry");
        let Err(error) = open_startup_registry(&path) else {
            panic!("a corrupted registry must never read as an absent one");
        };
        let report = format!("{error:#}");
        assert!(report.contains(&path.display().to_string()), "{report}");
        assert!(report.contains("registry is unreadable"), "{report}");
    }

    /// V5 spec §11.1: a readmission refused while the daemon ran stays refused
    /// after a restart. Through [`super::run`] itself, in a child process: it
    /// reads its paths from the environment and serves until killed.
    #[test]
    fn a_start_leaves_out_only_the_marked_peers_the_registry_still_contradicts() {
        const CHILD: &str = "HELIOS_TEST_STARTUP_MARK_CHILD";
        if std::env::var_os(CHILD).is_some() {
            tokio::runtime::Runtime::new()
                .expect("runtime")
                .block_on(async {
                    let plane = DataPlane::for_mode(true, FirewallMode::Enforced);
                    let (loaded, network) = crate::orchestrator::behind_stamp(NetworkConfig::load);
                    guard_startup(&plane, Default::default, async |kill_switch| {
                        super::run(
                            network.expect("network.toml"),
                            loaded,
                            true,
                            FirewallMode::Enforced,
                            kill_switch,
                            |_| Ok(helios_tpm::BootDecision::Disabled),
                        )
                        .await
                    })
                    .await
                    .expect("daemon");
                });
            return;
        }
        let directory = tempfile::tempdir().expect("temp dir");
        let registry_path = directory.path().join("certificates.json");
        let network_path = directory.path().join("network.toml");
        let mut state = crate::certificates::tests::state();
        let mut network = NetworkConfig {
            wan_ifaces: vec!["wan-test".into()],
            wg_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            wg_address: "100.64.1.1/24".into(),
            ..NetworkConfig::default()
        };
        // (name, marked, the file's pins are those of the record)
        let cases = [
            ("refused", true, false),
            ("renewed", false, false),
            ("restored", true, true),
        ];
        let mut keys = Vec::new();
        for (seed, (name, marked, matching)) in (10u8..).zip(cases) {
            let key =
                aether::certificates::encoding::WireGuardKey::from_bytes([seed; 32]).to_base64();
            let fingerprint = |label: &str| {
                aether::certificates::encoding::Fingerprint::of(
                    format!("{name} {label}").as_bytes(),
                )
            };
            let mut record = crate::certificates::tests::peer();
            record.state.active.tls_certificate_fingerprint = fingerprint("tls");
            record.state.active.pq_certificate_fingerprint = fingerprint("pq");
            record.pins_refused = marked;
            let pin = |label: &str| {
                let of = if matching { "" } else { "other " };
                Some(fingerprint(&format!("{of}{label}")).to_hex())
            };
            network.peers.push(aether::WgPeer {
                name: name.into(),
                public_key: key.clone(),
                address: format!("100.64.1.{seed}/32"),
                address_v6: None,
                admin: false,
                preshared_key: None,
                key_negotiation_certificate_sha256: pin("tls"),
                key_negotiation_pq_certificate_sha256: pin("pq"),
                minimum_key_negotiation_mode: Some(aether::key_negotiation::ProtectionMode::MlKem),
                admission_id: None,
                persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            });
            state.peers.insert(key.clone(), record);
            keys.push(key);
        }
        helios_provisioning::certificates::CertificateRegistry::bootstrap(
            registry_path.clone(),
            state,
        )
        .expect("registry");
        crate::with_network_config_test(&network_path, || network.save_for_development())
            .expect("network.toml");

        // A port free now, so that two suites at once do not read each other.
        let api = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .expect("a free port");
        let mut daemon = std::process::Command::new(std::env::current_exe().expect("tests"))
            .args([
                "daemon::tests::a_start_leaves_out_only_the_marked_peers_the_registry_still_contradicts",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("HELIOS_NETWORK_CONFIG", &network_path)
            .env("HELIOS_CERTIFICATE_REGISTRY", &registry_path)
            .env("HELIOS_IDENTITY_DIR", directory.path())
            .env(API_BIND_OF_THE_RUN, api.to_string())
            .spawn()
            .expect("daemon process");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let started = loop {
            if let Some((_, body)) = served(api) {
                break peer_names(&body);
            }
            if std::time::Instant::now() > deadline || daemon.try_wait().expect("poll").is_some() {
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // While the file declares the peer left out, the API changes nothing.
        let held = post_back(api);
        // Its line taken out, the same request is taken: that peer was why.
        network.peers.retain(|peer| peer.name != "refused");
        crate::with_network_config_test(&network_path, || network.save_for_development())
            .expect("network.toml");
        let released = loop {
            let answer = post_back(api);
            if answer
                .as_deref()
                .is_some_and(|a| a.starts_with("HTTP/1.1 200"))
                || std::time::Instant::now() > deadline
            {
                break answer;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        daemon.kill().expect("stop the daemon");
        daemon.wait().expect("reap the daemon");

        assert_eq!(started.expect("the API answers"), ["renewed", "restored"]);
        let held = held.expect("an answer");
        assert!(held.starts_with("HTTP/1.1 409"), "{held}");
        assert!(
            held.contains("a change the gateway has not applied"),
            "{held}"
        );
        let released = released.expect("an answer");
        assert!(released.starts_with("HTTP/1.1 200"), "{released}");
        let registry = helios_provisioning::certificates::CertificateRegistry::read(&registry_path)
            .expect("readable registry")
            .expect("a registry");
        let marks: Vec<bool> = keys
            .iter()
            .map(|key| registry.state().peers[key].pins_refused)
            .collect();
        assert_eq!(marks, [true, false, false]);
    }

    /// V5 spec §11.1: a peer removed while the daemon runs, then written back
    /// while it is stopped, is refused when its record contradicts the line
    /// removed. A healthy peer is marked too, for what its record may become;
    /// written back under pins the record accepts, it meets no refusal.
    #[test]
    fn a_peer_removed_while_running_stays_refused_when_written_back() {
        const CHILD: &str = "HELIOS_TEST_REMOVAL_MARK_CHILD";
        const NAME: &str =
            "daemon::tests::a_peer_removed_while_running_stays_refused_when_written_back";
        if let Some(directory) = std::env::var_os(CHILD) {
            let directory = std::path::PathBuf::from(directory);
            let registry_path = directory.join("certificates.json");
            if let Some(mut gateway) =
                crate::key_negotiation::tests::wiring::dev_gateway(&directory)
            {
                let mut state = crate::certificates::tests::state();
                gateway.trust_domain_id = state.trust_domain_id;
                state.gateway = gateway;
                for (seed, name) in (10u8..).zip(["kept", "renewed", "healthy"]) {
                    let mut record = crate::certificates::tests::peer();
                    record.state.active.tls_certificate_fingerprint = pin(name, "tls");
                    record.state.active.pq_certificate_fingerprint = pin(name, "pq");
                    // The record renewed since the line was written.
                    if name == "renewed" {
                        record.state.active.tls_certificate_fingerprint = pin(name, "next tls");
                        record.state.active.pq_certificate_fingerprint = pin(name, "next pq");
                    }
                    state.peers.insert(peer_key(seed), record);
                }
                helios_provisioning::certificates::CertificateRegistry::bootstrap(
                    registry_path,
                    state,
                )
                .expect("registry");
            }
            tokio::runtime::Runtime::new()
                .expect("runtime")
                .block_on(async {
                    let plane = DataPlane::for_mode(true, FirewallMode::Enforced);
                    let (loaded, network) = crate::orchestrator::behind_stamp(NetworkConfig::load);
                    guard_startup(&plane, Default::default, async |kill_switch| {
                        super::run(
                            network.expect("network.toml"),
                            loaded,
                            true,
                            FirewallMode::Enforced,
                            kill_switch,
                            |_| Ok(helios_tpm::BootDecision::Disabled),
                        )
                        .await
                    })
                    .await
                    .expect("daemon");
                });
            return;
        }
        let directory = tempfile::tempdir().expect("temp dir");
        let registry_path = directory.path().join("certificates.json");
        let network_path = directory.path().join("network.toml");
        let port = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.local_addr())
            .expect("a free port")
            .port();
        let network = NetworkConfig {
            wan_ifaces: vec!["wan-test".into()],
            wg_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            wg_address: "100.64.1.1/24".into(),
            key_negotiation_port: Some(port),
            peers: (10u8..)
                .zip(["kept", "renewed", "healthy"])
                .map(|(seed, name)| aether::WgPeer {
                    name: name.into(),
                    public_key: peer_key(seed),
                    address: format!("100.64.1.{seed}/32"),
                    address_v6: None,
                    admin: false,
                    preshared_key: None,
                    key_negotiation_certificate_sha256: Some(pin(name, "tls").to_hex()),
                    key_negotiation_pq_certificate_sha256: Some(pin(name, "pq").to_hex()),
                    minimum_key_negotiation_mode: Some(
                        aether::key_negotiation::ProtectionMode::MlKem,
                    ),
                    admission_id: None,
                    persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
                })
                .collect(),
            ..NetworkConfig::default()
        };
        let write = || {
            crate::with_network_config_test(&network_path, || network.save_for_development())
                .expect("network.toml");
        };
        let start = || {
            let api = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .and_then(|listener| listener.local_addr())
                .expect("a free port");
            let daemon = std::process::Command::new(std::env::current_exe().expect("tests"))
                .args([NAME, "--exact", "--nocapture"])
                .env(CHILD, directory.path())
                .env("HELIOS_NETWORK_CONFIG", &network_path)
                .env("HELIOS_CERTIFICATE_REGISTRY", &registry_path)
                .env("HELIOS_IDENTITY_DIR", directory.path())
                .env(API_BIND_OF_THE_RUN, api.to_string())
                .spawn()
                .expect("daemon process");
            (Running(daemon), api)
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let wait = |running: &mut Running| {
            assert!(
                std::time::Instant::now() < deadline
                    && running.0.try_wait().expect("poll").is_none(),
                "the daemon stopped or did not answer"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        let marks = || {
            let registry =
                helios_provisioning::certificates::CertificateRegistry::read(&registry_path)
                    .expect("readable registry")
                    .expect("a registry");
            [10u8, 11, 12].map(|seed| registry.state().peers[&peer_key(seed)].pins_refused)
        };

        write();
        let (mut daemon, api) = start();
        let (version, body) = loop {
            if let Some(served) = served(api) {
                break served;
            }
            wait(&mut daemon);
        };
        assert_eq!(
            peer_names(&body).expect("peers"),
            ["kept", "renewed", "healthy"]
        );
        let mut removal: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        removal["peers"]
            .as_array_mut()
            .expect("peers")
            .retain(|peer| peer["name"] == "kept");
        let answer = post(api, &version, &removal.to_string()).expect("an answer");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        loop {
            let applied = served(api).and_then(|(_, body)| peer_names(&body));
            if applied.is_some_and(|names| names == ["kept"]) {
                break;
            }
            wait(&mut daemon);
        }
        // The marks follow the publication the API already shows.
        while marks() != [false, true, true] {
            wait(&mut daemon);
        }
        drop(daemon);

        write();
        let (mut daemon, api) = start();
        let names = loop {
            if let Some((_, body)) = served(api) {
                break peer_names(&body).expect("peers");
            }
            wait(&mut daemon);
        };
        assert_eq!(names, ["kept", "healthy"]);
        assert_eq!(marks(), [false, true, false]);
    }

    /// A test daemon, stopped even when an assertion fails.
    struct Running(std::process::Child);

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn peer_key(seed: u8) -> String {
        aether::certificates::encoding::WireGuardKey::from_bytes([seed; 32]).to_base64()
    }

    fn pin(name: &str, label: &str) -> aether::certificates::encoding::Fingerprint {
        aether::certificates::encoding::Fingerprint::of(format!("{name} {label}").as_bytes())
    }

    /// Where the API of a test daemon listens, in place of the fixed port.
    const API_BIND_OF_THE_RUN: &str = "HELIOS_TEST_API_BIND";

    pub(super) fn api_bind_of_the_run(default: std::net::SocketAddr) -> std::net::SocketAddr {
        std::env::var(API_BIND_OF_THE_RUN)
            .ok()
            .and_then(|address| address.parse().ok())
            .unwrap_or(default)
    }

    /// One request to the API of a test daemon: the whole answer.
    fn exchange(api: std::net::SocketAddr, request: &str) -> Option<String> {
        use std::io::{Read as _, Write as _};

        let mut stream = std::net::TcpStream::connect(api).ok()?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .ok()?;
        stream.write_all(request.as_bytes()).ok()?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).ok()?;
        Some(answer)
    }

    /// The configuration the daemon says it runs, and its `ETag`.
    fn served(api: std::net::SocketAddr) -> Option<(String, String)> {
        let answer = exchange(
            api,
            &format!("GET /api/network HTTP/1.1\r\nHost: {api}\r\nConnection: close\r\n\r\n"),
        )?;
        let (head, body) = answer.split_once("\r\n\r\n")?;
        let version = head.lines().find_map(|line| line.strip_prefix("etag: "))?;
        Some((version.to_string(), body.to_string()))
    }

    fn peer_names(body: &str) -> Option<Vec<String>> {
        let value: serde_json::Value = serde_json::from_str(body).ok()?;
        value
            .get("peers")?
            .as_array()?
            .iter()
            .map(|peer| Some(peer.get("name")?.as_str()?.to_string()))
            .collect()
    }

    /// Posts back, unchanged, what the daemon serves.
    fn post_back(api: std::net::SocketAddr) -> Option<String> {
        let (version, body) = served(api)?;
        post(api, &version, &body)
    }

    fn post(api: std::net::SocketAddr, version: &str, body: &str) -> Option<String> {
        exchange(
            api,
            &format!(
                "POST /api/network HTTP/1.1\r\nHost: {api}\r\nConnection: close\r\n\
                 Content-Type: application/json\r\nIf-Match: {version}\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    /// The maintenance mode the operator asked for is what the API publishes.
    #[test]
    fn the_api_is_told_when_the_firewall_is_disabled_for_maintenance() {
        for (mode, enforced) in [
            (FirewallMode::Enforced, true),
            (FirewallMode::DisabledForMaintenance, false),
        ] {
            let state = helios_api::AppState::new(
                Arc::new(RwLock::new(NetworkConfig::default())),
                false,
                Arc::new(RwLock::new(aether::TunnelState::Down)),
                broadcast::channel(1).0,
                mpsc::channel(1).0,
                mpsc::channel(1).0,
                Arc::new(RwLock::new(NetworkConfig::default().firewall_policy())),
            );
            let published = super::publish_firewall_mode(state, mode);
            assert_eq!(published.firewall_enforced, enforced, "{mode:?}");
        }
    }

    /// Each finding left out changes what the API does: a sealed identity
    /// stays in the file, a blocked peer looks keyed.
    #[test]
    fn the_api_is_handed_everything_the_start_found() {
        let mut feeds = helios_api::ConsoleFeeds::default();
        let blocked = helios_api::BlockedPsks::default();
        let blocking = aether::SecretString::new("blocking-key");
        blocked.record("peer", &blocking);

        super::publish_start_findings(&mut feeds, helios_api::IdentityCustody::Vault, blocked);

        assert_eq!(feeds.identity_custody(), helios_api::IdentityCustody::Vault);
        assert!(feeds.blocked_psks.blocks("peer", Some(&blocking)));
    }
}
