//! The orchestrator's commands: what the API and the daemon ask of it.

use super::*;
use std::collections::HashSet;

/// The public keys admitted by `running` and not by `published`: the peers a
/// publication takes off the data plane.
pub(super) fn dropped_peers(running: &NetworkConfig, published: &NetworkConfig) -> Vec<String> {
    running
        .peers
        .iter()
        .map(|peer| peer.public_key.clone())
        .filter(|key| !published.peers.iter().any(|peer| peer.public_key == *key))
        .collect()
}

/// The peers `published` keeps under another admission identity: the admission
/// identifier or a pin differs, added pins included. Such a publication is a removal and a
/// readmission of the peer in one (spec §11.1).
///
/// Compared on what would be published, after the runtime adoption: a file
/// that omits a pin keeps it, and changes nothing.
fn reidentified_peers(running: &NetworkConfig, published: &NetworkConfig) -> Vec<String> {
    published
        .peers
        .iter()
        .filter(|peer| {
            running.peers.iter().any(|known| {
                known.public_key == peer.public_key && !peer.same_admission_identity(known)
            })
        })
        .map(|peer| peer.public_key.clone())
        .collect()
}

/// The peers `published` keeps under other pins, added ones included.
fn other_pins(running: &NetworkConfig, published: &NetworkConfig) -> Vec<String> {
    published
        .peers
        .iter()
        .filter(|peer| {
            running
                .peers
                .iter()
                .any(|known| known.public_key == peer.public_key && !peer.same_pins(known))
        })
        .map(|peer| peer.public_key.clone())
        .collect()
}

/// Gives the peers of `kept` their running pins back, the new ones being
/// contradicted by the certificate registry, and says so.
///
/// The rest of the publication is applied: refusing it whole would also hold
/// back the removal of another peer.
fn keep_running_pins(
    running: &NetworkConfig,
    published: &mut NetworkConfig,
    kept: &[String],
    event_tx: &broadcast::Sender<HeliosEvent>,
) {
    for peer in &mut published.peers {
        let known = running
            .peers
            .iter()
            .find(|known| known.public_key == peer.public_key && kept.contains(&known.public_key));
        if let Some(known) = known {
            peer.key_negotiation_certificate_sha256
                .clone_from(&known.key_negotiation_certificate_sha256);
            peer.key_negotiation_pq_certificate_sha256
                .clone_from(&known.key_negotiation_pq_certificate_sha256);
            emit_log(
                event_tx,
                "error",
                &format!(
                    "New certificate pins of peer {} refused, the running ones are kept: {}. \
                     Restore them in network.toml: until then the API refuses every change but a \
                     revocation",
                    peer.public_key,
                    helios_api::certificates::PINS_HELD_BY_REGISTRY
                ),
            );
        }
    }
}

/// `running` less the peers `published` drops or admits again (`reidentified`),
/// or `None` when it does neither.
fn without_retired(
    running: &NetworkConfig,
    published: &NetworkConfig,
    reidentified: &[String],
) -> Option<NetworkConfig> {
    let mut retired = dropped_peers(running, published);
    retired.extend(reidentified.iter().cloned());
    if retired.is_empty() {
        return None;
    }
    let mut kept = running.duplicate();
    kept.peers
        .retain(|peer| !retired.contains(&peer.public_key));
    Some(kept)
}

/// The peers `published` admits that `running` does not hold.
fn added_peers(running: &NetworkConfig, published: &NetworkConfig) -> Vec<String> {
    published
        .peers
        .iter()
        .filter(|peer| {
            !running
                .peers
                .iter()
                .any(|known| known.public_key == peer.public_key)
        })
        .map(|peer| peer.public_key.clone())
        .collect()
}

/// Takes out of `published` the added peers that are not to be admitted: those
/// whose pins the registry contradicts (`refused`), whose former certificate it
/// would go on accepting, and those that carry a pin another peer keeps because
/// its new ones were refused.
fn leave_out_refused_additions(
    running: &NetworkConfig,
    published: &mut NetworkConfig,
    added: &[String],
    refused: &[String],
    event_tx: &broadcast::Sender<HeliosEvent>,
) {
    let kept: Vec<String> = published
        .peers
        .iter()
        .filter(|peer| refused.contains(&peer.public_key) && !added.contains(&peer.public_key))
        .flat_map(|peer| {
            [
                peer.key_negotiation_certificate_sha256.clone(),
                peer.key_negotiation_pq_certificate_sha256.clone(),
            ]
        })
        .flatten()
        .collect();
    let taken = |pin: &Option<String>| pin.as_ref().is_some_and(|pin| kept.contains(pin));
    published.peers.retain(|peer| {
        if !added.contains(&peer.public_key)
            || running
                .peers
                .iter()
                .any(|known| known.public_key == peer.public_key)
        {
            return true;
        }
        let why = if refused.contains(&peer.public_key) {
            helios_api::certificates::PINS_HELD_BY_REGISTRY
        } else if taken(&peer.key_negotiation_certificate_sha256)
            || taken(&peer.key_negotiation_pq_certificate_sha256)
        {
            "another peer keeps one of its pins"
        } else {
            return true;
        };
        emit_log(
            event_tx,
            "error",
            &format!(
                "Peer {} not admitted: {why}. Put in network.toml the pins of its current \
                 certificates, or remove it and admit it again with \
                 `heliosd peer add --allow-readmission` (the only way if they are revoked); until then the API refuses every change but a \
                 revocation",
                peer.public_key
            ),
        );
        false
    });
}

/// Keeps the identity in use over a different one published, as the
/// `network.toml` watcher does, and says so. A gateway without an identity
/// takes the published one. Rotation has its own command, which seals the key.
fn keep_running_identity(
    running: &NetworkConfig,
    published: &mut NetworkConfig,
    event_tx: &broadcast::Sender<HeliosEvent>,
) {
    if running.wg_private_key.is_empty() || published.wg_private_key == running.wg_private_key {
        return;
    }
    published.wg_private_key = running.wg_private_key.duplicate();
    emit_log(
        event_tx,
        "warn",
        "The published configuration holds a wg_private_key that differs from the identity in \
         use; it is not applied. Rotate the identity with POST /api/gateway/wireguard-key",
    );
}

/// The peers `published` keeps with a modified admission pin, or admitted again.
/// A pin added where there was none is not a modification.
fn repinned_peers(running: &NetworkConfig, published: &NetworkConfig) -> Vec<String> {
    published
        .peers
        .iter()
        .filter(|peer| {
            running
                .peers
                .iter()
                .any(|known| known.public_key == peer.public_key && is_repinned(known, peer))
        })
        .map(|peer| peer.public_key.clone())
        .collect()
}

fn is_repinned(known: &aether::WgPeer, peer: &aether::WgPeer) -> bool {
    let modified = |known: &Option<String>, new: &Option<String>| known.is_some() && known != new;
    known.admission_id != peer.admission_id
        || modified(
            &known.key_negotiation_certificate_sha256,
            &peer.key_negotiation_certificate_sha256,
        )
        || modified(
            &known.key_negotiation_pq_certificate_sha256,
            &peer.key_negotiation_pq_certificate_sha256,
        )
}

/// What the sealed static-PSK table still owes to the publications, in memory
/// only.
#[derive(Default)]
pub(super) struct SealedPskDebts {
    /// The entries a purge could not remove.
    pub(super) unpurged: HashSet<String>,
    /// The peers a refused firewall took off for added pins, without secrets:
    /// their entry is kept, but no publication compares them any more.
    set_aside: SetAside,
}

#[derive(Default)]
struct SetAside {
    /// As they last ran. What a file omits is taken from here, never from
    /// pins that were refused and may since belong to another peer.
    in_force: NetworkConfig,
    /// As they were asked for: what a later publication is compared with.
    asked: NetworkConfig,
}

impl SetAside {
    /// The peers `keys` of `running`, as `asked` wanted them.
    fn of(running: &NetworkConfig, asked: &NetworkConfig, keys: &[String]) -> Self {
        let only = |network: &NetworkConfig| {
            let mut network = network.without_secrets();
            network.peers.retain(|peer| keys.contains(&peer.public_key));
            network
        };
        Self {
            in_force: only(running),
            asked: only(asked),
        }
    }

    fn forget(&mut self, gone: impl Fn(&str) -> bool) {
        for network in [&mut self.in_force, &mut self.asked] {
            network.peers.retain(|peer| !gone(&peer.public_key));
        }
    }

    fn append(&mut self, mut more: Self) {
        self.in_force.peers.append(&mut more.in_force.peers);
        self.asked.peers.append(&mut more.asked.peers);
    }
}

impl SealedPskDebts {
    /// The peers set aside that `asked` removes, repins or admits again. What
    /// it omits is not a change.
    fn settled_by(&self, asked: &NetworkConfig) -> Vec<String> {
        let mut asked = asked.without_secrets();
        asked.adopt_negotiation_trust_from(&self.set_aside.asked);
        self.set_aside
            .asked
            .peers
            .iter()
            .filter(|aside| {
                asked
                    .peers
                    .iter()
                    .find(|peer| peer.public_key == aside.public_key)
                    .is_none_or(|peer| is_repinned(aside, peer))
            })
            .map(|aside| aside.public_key.clone())
            .collect()
    }
}

/// Drops from the sealed static-PSK table the entries of `retired`, the peers
/// this publication removes or repins, and those an earlier purge left in
/// `unpurged` (spec §11.1). No other entry goes: the daemon purges only what
/// it saw being removed. With nothing to purge, the table is not opened.
///
/// Added pins keep the entry: it is the operator's configuration, and nothing
/// could give it back.
///
/// A failure does not undo the removal: it is reported, and the keys stay in
/// `unpurged`, in memory only, until a later publication writes the table,
/// whether or not their peers have been admitted again.
async fn purge_retired_static_psks(
    retired: Vec<String>,
    gateway_private_key: &str,
    debts: &mut SealedPskDebts,
    event_tx: &broadcast::Sender<HeliosEvent>,
) {
    debts
        .set_aside
        .forget(|public_key| retired.iter().any(|key| key == public_key));
    let unpurged = &mut debts.unpurged;
    unpurged.extend(retired);
    if unpurged.is_empty() {
        return;
    }
    let table = crate::static_psk::default_path();
    // Without a table there is nothing to purge, and nothing to wait for.
    if !crate::static_psk::exists(&table) {
        unpurged.clear();
        return;
    }
    let purged = crate::static_psk::lock_off_the_runtime(table.clone())
        .await
        .and_then(|held| {
            crate::static_psk::purge(&held, &table, gateway_private_key, |public_key| {
                !unpurged.contains(public_key)
            })
        });
    match purged {
        Ok(dropped) => {
            unpurged.clear();
            for public_key in dropped {
                emit_log(
                    event_tx,
                    "warn",
                    &format!("static PSK of peer {public_key} removed from the sealed table"),
                );
            }
        }
        Err(error) => emit_log(
            event_tx,
            "error",
            &format!(
                "static PSK table not purged, a removed peer may keep its entry there: {error}"
            ),
        ),
    }
}

/// Decides which PSK each peer of `published` gets, and returns the peers
/// whose PSK is a new one the operator supplied.
///
/// A supplied PSK is new when it is not the running one and the peer never
/// held it: a new one stands, an old one is set aside. Under an unchanged
/// identity, the static PSK last supplied asks for nothing: it keeps a
/// negotiated PSK silently, and is posed again when none is running. A peer under
/// a new admission identity gets none (spec §11.1), and one whose PSK was
/// written since the publication was built keeps the running one (§11.3).
fn settle_psks(
    running: &NetworkConfig,
    published: &mut NetworkConfig,
    basis: &PublicationBasis,
    reidentified: &[String],
    admission_epochs: &helios_api::AdmissionEpochs,
    event_tx: &broadcast::Sender<HeliosEvent>,
) -> HashSet<String> {
    let mut accepted = HashSet::new();
    for peer in &mut published.peers {
        let known = running
            .peers
            .iter()
            .find(|known| known.public_key == peer.public_key);
        let current = known.and_then(|known| known.preshared_key.as_ref());
        let differs = peer.preshared_key.as_ref() != current;
        let supplied = peer
            .preshared_key
            .as_ref()
            .filter(|_| differs && basis.supplied_psks.contains(&peer.public_key));
        let keep_current = if let Some(psk) = supplied {
            if !admission_epochs.has_held_psk(&peer.public_key, psk) {
                accepted.insert(peer.public_key.clone());
                continue;
            }
            // Forgotten at a removal; a new identity is not given it either.
            let base = known.is_some()
                && !reidentified.contains(&peer.public_key)
                && admission_epochs.is_static_base(&peer.public_key, psk);
            // Posed again when no negotiated PSK is running: none at all, or
            // a former static one a restore put back.
            let negotiated_running = current.is_some_and(|current| {
                !admission_epochs.is_former_static_base(&peer.public_key, current)
            });
            if base && !negotiated_running {
                continue;
            }
            if base {
                debug!(peer = %peer.public_key, "static PSK repeated: the running PSK is kept");
            } else {
                emit_log(
                    event_tx,
                    "warn",
                    &format!(
                        "PSK supplied for peer {} not applied: it is one the peer held before, \
                         other than the static PSK last supplied for it under this identity; \
                         supply a new one; a restart only takes a PSK still written in \
                         network.toml",
                        peer.public_key
                    ),
                );
            }
            true
        } else {
            let seen = basis.psk_writes.get(&peer.public_key).copied();
            let written = known.is_some()
                && differs
                && admission_epochs.psk_writes(&peer.public_key) != seen.unwrap_or(0);
            if written && !reidentified.contains(&peer.public_key) {
                emit_log(
                    event_tx,
                    "warn",
                    &format!(
                        "PSK of peer {} written since this configuration was read: \
                         the running one is kept",
                        peer.public_key
                    ),
                );
            }
            written
        };
        if reidentified.contains(&peer.public_key) {
            // A supplied one set aside has been reported already.
            if supplied.is_none() && current.is_some() {
                let key = &peer.public_key;
                let message = format!("PSK of peer {key} dropped: new admission identity");
                emit_log(event_tx, "warn", &message);
            }
            peer.preshared_key = None;
        } else if keep_current {
            peer.preshared_key = current.map(aether::SecretString::duplicate);
        }
    }
    accepted
}

/// Records what `published` is about to change in the PSKs of the running
/// configuration, `accepted` being those the operator supplied.
fn record_published_psks(
    running: &NetworkConfig,
    published: &NetworkConfig,
    accepted: &HashSet<String>,
    reidentified: &[String],
    admission_epochs: &helios_api::AdmissionEpochs,
) {
    fn psk_of<'a>(network: &'a NetworkConfig, key: &str) -> Option<&'a aether::SecretString> {
        network
            .peers
            .iter()
            .find(|peer| peer.public_key == key)
            .and_then(|peer| peer.preshared_key.as_ref())
    }
    // Removed peers included.
    for known in &running.peers {
        // Its static PSK ends with its admission identity.
        if reidentified.contains(&known.public_key)
            || !published
                .peers
                .iter()
                .any(|peer| peer.public_key == known.public_key)
        {
            admission_epochs.forget_static_base(&known.public_key);
        }
        if let Some(psk) = &known.preshared_key {
            if psk_of(published, &known.public_key) != Some(psk) {
                admission_epochs.record_replaced_psk(&known.public_key, psk, true);
            }
        }
    }
    for peer in &published.peers {
        if psk_of(running, &peer.public_key) != peer.preshared_key.as_ref() {
            admission_epochs.record_psk_write(&peer.public_key);
            if let Some(psk) = &peer.preshared_key {
                if accepted.contains(&peer.public_key) {
                    admission_epochs.record_operator_psk(&peer.public_key, psk);
                }
            }
        }
    }
}

/// Discards from `published` the PSKs its sender read before a removal.
///
/// `basis` holds the epoch table as it stood when the sender read the running
/// configuration. For a peer whose epoch advanced since, only `running` holds
/// the PSK of the current admission, or none (spec §11.1).
fn discard_retired_secrets(
    running: &NetworkConfig,
    published: &mut NetworkConfig,
    basis: &PublicationBasis,
    admission_epochs: &helios_api::AdmissionEpochs,
    event_tx: &broadcast::Sender<HeliosEvent>,
) {
    for peer in &mut published.peers {
        let seen = basis.admission_epochs.get(&peer.public_key).copied();
        if admission_epochs.current(&peer.public_key) != seen.unwrap_or(0) {
            let current = running
                .peers
                .iter()
                .find(|known| known.public_key == peer.public_key)
                .and_then(|known| known.preshared_key.as_ref());
            if basis.supplied_psks.contains(&peer.public_key)
                && peer.preshared_key.as_ref() != current
            {
                emit_log(
                    event_tx,
                    "warn",
                    &format!(
                        "PSK supplied for peer {} discarded: its admission was retired \
                         since this configuration was read; supply it again",
                        peer.public_key
                    ),
                );
            }
            peer.preshared_key = current.map(aether::SecretString::duplicate);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the arguments are distinct handles injected once each by the caller; a struct would only repackage the wiring"
)]
pub(super) async fn handle_external_cmd(
    cmd: OrchestratorCmd,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    dry_run: bool,
    wg: &dyn WireguardBackend,
    shared_state: &Arc<RwLock<TunnelState>>,
    event_tx: &broadcast::Sender<HeliosEvent>,
    fw: &dyn FirewallBackend,
    policy: &mut FirewallPolicy,
    internal_tx: &mpsc::Sender<OrchestratorCmd>,
    shared_policy: &Arc<RwLock<FirewallPolicy>>,
    boot: &helios_tpm::BootDecision,
    tpm: &helios_tpm::TpmSettings,
    shared_ipv6: &Arc<RwLock<Ipv6TunnelStatus>>,
    feeds: &ConsoleFeeds,
    admission_epochs: &helios_api::AdmissionEpochs,
    // The key-negotiation service, when this gateway runs one. Told which
    // peers a published configuration drops, so their slots are revoked
    // before any readmission (spec §11.1, priority 1).
    negotiation: Option<&crate::key_negotiation::GatewayHandler>,
    // Removed peers whose sealed static PSK could not be purged yet.
    sealed_psks: &mut SealedPskDebts,
) -> anyhow::Result<()> {
    match cmd {
        OrchestratorCmd::Connect => {
            info!("connection requested via the web interface");
            emit_log(
                event_tx,
                "info",
                "Connection requested via the web interface",
            );
            let network = shared_network.read().await;
            do_connect(
                &network,
                wg,
                shared_state,
                event_tx,
                fw,
                policy,
                dry_run,
                shared_ipv6,
            )
            .await?;
            let wan = network.primary_wan_iface().unwrap_or_default().to_string();
            drop(network);
            spawn_mtu_probe_if_up(&wan, dry_run, shared_state, feeds, event_tx, internal_tx).await;
            sync_policy(shared_policy, policy).await;
        }

        OrchestratorCmd::UpdateGatewayKey(new_key) => {
            // Identity rotation: seal first, apply only afterwards. Sealing
            // after bringing up the interface would leave a window where the
            // key in effect would not be the one that survives a restart.
            // The table's lock first, waited for off the runtime and before
            // the configuration is held.
            let table_lock =
                crate::static_psk::lock_off_the_runtime(crate::static_psk::default_path()).await;
            let rotation = crate::gateway_key::update_sealed(
                &*shared_network.read().await,
                boot,
                new_key.expose(),
                tpm,
                &table_lock,
            );
            if rotation.is_ok() {
                feeds.set_identity_custody(crate::gateway_key::custody(
                    boot,
                    new_key.expose(),
                    false,
                ));
            }
            drop(table_lock);
            match rotation {
                Err(e) => {
                    warn!("WireGuard key rotation refused: {e}");
                    emit_log(event_tx, "error", &format!("Rotation refused: {e}"));
                }
                Ok(()) => {
                    {
                        let mut network = shared_network.write().await;
                        network.wg_private_key = new_key;
                    }
                    emit_log(
                        event_tx,
                        "warn",
                        "WireGuard key replaced and resealed — all clients \
                         must update the gateway's `peer_public_key`",
                    );

                    // The interface still carries the old identity: bring it back up.
                    if let Err(e) = wg.down().await {
                        warn!("tearing down before rotation: {e}");
                    }
                    let network = shared_network.read().await;
                    do_connect(
                        &network,
                        wg,
                        shared_state,
                        event_tx,
                        fw,
                        policy,
                        dry_run,
                        shared_ipv6,
                    )
                    .await?;
                    drop(network);
                    sync_policy(shared_policy, policy).await;
                }
            }
        }

        OrchestratorCmd::Disconnect => {
            info!("disconnection requested via the web interface");
            emit_log(
                event_tx,
                "info",
                "Disconnection requested via the web interface",
            );
            policy.captive_portal_gateway = None;
            policy.mss_clamp = None;
            // Engage the fail-closed verdict before modifying the interface:
            // same order as a systemd stop for an update.
            // Disconnect is explicit: even if the firewall cannot apply the
            // fail-closed ruleset, remove the WireGuard interface and its VIP
            // routes before returning the firewall error. Otherwise `?` here
            // leaves the data plane running and the daemon exits its main loop
            // without reaching the shutdown cleanup below.
            let firewall_result =
                transition(shared_state, event_tx, TunnelState::Down, fw, policy).await;
            let mut failures = Vec::new();
            if let Err(error) = firewall_result {
                failures.push(format!(
                    "applying the fail-closed firewall state: {error:#}"
                ));
                emit_log(
                    event_tx,
                    "error",
                    &format!("Could not apply the firewall state for disconnect: {error:#}"),
                );
            }
            let interface_removed = match wg.down().await {
                Ok(()) => true,
                Err(error) => {
                    failures.push(format!("tearing down WireGuard: {error}"));
                    warn!("tearing down the WireGuard interface: {error}");
                    emit_log(
                        event_tx,
                        "error",
                        &format!("Could not tear down the WireGuard interface: {error}"),
                    );
                    false
                }
            };
            let ipv6 = shared_ipv6.read().await.clone();
            if interface_removed {
                unpin_peer_vips(dry_run, &ipv6).await;
            }
            sync_policy(shared_policy, policy).await;
            if !failures.is_empty() {
                return Err(anyhow::anyhow!(failures.join("; ")));
            }
        }

        OrchestratorCmd::AcknowledgeCaptivePortal => {
            let current = *shared_state.read().await;
            if current == TunnelState::CaptivePortal {
                info!("captive portal acknowledged by the user — reconnecting");
                emit_log(
                    event_tx,
                    "info",
                    "Captive portal acknowledged — attempting to reconnect…",
                );
                policy.captive_portal_gateway = None;
                let next = current.on(TunnelEvent::CaptivePortalResolved)?;
                transition(shared_state, event_tx, next, fw, policy).await?;
                sync_policy(shared_policy, policy).await;
                let network = shared_network.read().await;
                do_connect(
                    &network,
                    wg,
                    shared_state,
                    event_tx,
                    fw,
                    policy,
                    dry_run,
                    shared_ipv6,
                )
                .await?;
                let wan = network.primary_wan_iface().unwrap_or_default().to_string();
                drop(network);
                spawn_mtu_probe_if_up(&wan, dry_run, shared_state, feeds, event_tx, internal_tx)
                    .await;
                sync_policy(shared_policy, policy).await;
            }
        }

        OrchestratorCmd::SetSplitTunnel(cidrs) => {
            // Refused, not fatal: the list comes from an operator, and a
            // typo in it must not stop the gateway. The API already refuses
            // an entry the ruleset compiler would; this checks the whole
            // policy again, whoever sent the command.
            let mut candidate = policy.clone();
            candidate.split_tunnel_cidrs = cidrs.clone();
            let state = *shared_state.read().await;
            match commit_policy(fw, policy, candidate, state).await {
                Ok(()) => {
                    info!("split-tunneling updated: {} CIDR(s)", cidrs.len());
                    let _ = event_tx.send(HeliosEvent::SplitTunnelChanged { cidrs });
                    sync_policy(shared_policy, policy).await;
                }
                Err(error) => emit_log(
                    event_tx,
                    "error",
                    &format!(
                        "Split-tunneling not applied, the previous list stays in force: {error:#}"
                    ),
                ),
            }
        }

        OrchestratorCmd::SetMssClamp(mss) => {
            let state = *shared_state.read().await;
            if apply_mss_clamp(fw, policy, state, mss)
                .await
                .context("firewall MSS clamping (manual)")?
            {
                sync_policy(shared_policy, policy).await;
            } else {
                warn!(
                    "manual MSS clamp {mss} ignored: the firewall backend does not support clamping"
                );
                emit_log(
                    event_tx,
                    "warn",
                    &format!(
                        "MSS clamp {mss} not accepted: firewall backend does not support clamping"
                    ),
                );
            }
        }

        OrchestratorCmd::LoadNetworkConfig(mut new_cfg, basis) => {
            // Both reload paths — the API and the `network.toml` watcher —
            // converge here, so this is where a value the running data plane
            // cannot take is refused. The whole configuration is kept, not
            // only that value: see `NetworkConfig::check_hot_reload`.
            let reloadable = new_cfg.check_hot_reload(&*shared_network.read().await);
            if let Err(refusal) = reloadable {
                // `emit_log` writes the journal line as well as the event.
                emit_log(
                    event_tx,
                    "warn",
                    &format!("Network configuration not applied: {refusal}"),
                );
                return Ok(());
            }
            // `POST /api/network` may carry an identity; the watcher already
            // keeps the one in use.
            keep_running_identity(&*shared_network.read().await, &mut new_cfg, event_tx);
            // Before anything reads the candidate's secrets: the data plane
            // and the published configuration must get the same ones.
            discard_retired_secrets(
                &*shared_network.read().await,
                &mut new_cfg,
                &basis,
                admission_epochs,
                event_tx,
            );
            // The sender adopted the pins and floor of the configuration it
            // read; the running one may have raised them since (§14).
            new_cfg.adopt_negotiation_trust_from(&*shared_network.read().await);
            // A peer set aside is no longer in the running one.
            new_cfg.adopt_negotiation_trust_from(&sealed_psks.set_aside.in_force);
            let settled = sealed_psks.settled_by(&new_cfg);
            let mut reidentified = reidentified_peers(&*shared_network.read().await, &new_cfg);
            if let Some(negotiation) = negotiation {
                // Peers added too: the record of a key outlives its removal.
                let added = added_peers(&*shared_network.read().await, &new_cfg);
                let mut checked = other_pins(&*shared_network.read().await, &new_cfg);
                checked.extend(added.iter().cloned());
                let refused = negotiation
                    .contradicted_pins(&new_cfg, &checked, &added)
                    .await;
                let running = shared_network.read().await;
                keep_running_pins(&running, &mut new_cfg, &refused, event_tx);
                leave_out_refused_additions(&running, &mut new_cfg, &added, &refused, event_tx);
                // A peer that kept its pins may still have been admitted again.
                reidentified = reidentified_peers(&running, &new_cfg);
            }
            let accepted_psks = settle_psks(
                &*shared_network.read().await,
                &mut new_cfg,
                &basis,
                &reidentified,
                admission_epochs,
                event_tx,
            );
            // Same refusal for what only the firewall can judge — an address
            // in `split_tunnel_cidrs` or `allow_ssh_from`, say. Apply the
            // candidate against a private copy: neither the running policy nor
            // the configuration is published until the data plane agrees.
            let state = *shared_state.read().await;
            let mut candidate_policy = policy.clone();
            let mut next_policy = new_cfg.firewall_policy();
            next_policy.blocked_peers = carried_blocks(policy, &feeds.ceiling, &new_cfg);
            let mut removals_only = false;
            // Peers taken off for added pins alone: their sealed PSK is the
            // operator's configuration and stays (see `purge_retired_static_psks`).
            let mut pins_added_only = Vec::new();
            let mut set_aside = SetAside::default();
            if let Err(error) = commit_policy(fw, &mut candidate_policy, next_policy, state).await {
                emit_log(
                    event_tx,
                    "error",
                    &format!(
                        "Network configuration not applied, the running one stays in force: \
                         {error:#}"
                    ),
                );
                // A removal does not wait for the firewall: without its
                // WireGuard peer, the rules naming its address match nothing.
                let Some(kept) =
                    without_retired(&*shared_network.read().await, &new_cfg, &reidentified)
                else {
                    // Nothing to take off the data plane, but a peer set aside
                    // earlier may be removed: that does not wait either.
                    let identity = shared_network.read().await.wg_private_key.duplicate();
                    purge_retired_static_psks(settled, identity.expose(), sealed_psks, event_tx)
                        .await;
                    return Ok(());
                };
                let repinned = repinned_peers(&*shared_network.read().await, &new_cfg);
                pins_added_only = reidentified
                    .iter()
                    .filter(|key| !repinned.contains(key))
                    .cloned()
                    .collect();
                set_aside = SetAside::of(&*shared_network.read().await, &new_cfg, &pins_added_only);
                *new_cfg = kept;
                reidentified.clear();
                removals_only = true;
            }

            // Aligns the data plane with the new peer list (client
            // enrollment, or revocation). `sync_peers` may partially apply
            // before it fails, so fail closed before returning and do not
            // forget the old configuration or its runtime secrets.
            if wg.is_up() {
                let ipv6 = shared_ipv6.read().await.clone();
                let projection = wg_config(&new_cfg, &ipv6);
                let prefix = installed_prefix(&new_cfg, &ipv6);
                let synchronized = async {
                    let (_, peers) = projection
                        .as_ref()
                        .map_err(|error| WgError::Unavailable(error.to_string()))?;
                    // An identity change is a removal: the peer leaves the
                    // interface, and its WireGuard session with it, before
                    // it comes back.
                    if !reidentified.is_empty() {
                        let (_, mut kept) = wg_config(&new_cfg, &ipv6)?;
                        kept.retain(|peer| !reidentified.contains(&peer.public_key));
                        wg.sync_peers(&kept).await?;
                    }
                    wg.sync_peers(peers).await
                }
                .await;
                if let Err(sync_error) = synchronized {
                    let mut failures = vec![format!(
                        "WireGuard peer synchronization failed: {sync_error}"
                    )];
                    emit_log(
                        event_tx,
                        "warn",
                        &format!("Peer synchronization failed; keeping the running configuration: {sync_error}"),
                    );

                    if let Err(error) =
                        transition(shared_state, event_tx, TunnelState::Down, fw, policy).await
                    {
                        failures.push(format!(
                            "applying the fail-closed firewall state: {error:#}"
                        ));
                        emit_log(
                            event_tx,
                            "error",
                            &format!("Could not engage the firewall after peer synchronization failed: {error:#}"),
                        );
                    }
                    let interface_removed = match wg.down().await {
                        Ok(()) => true,
                        Err(error) => {
                            failures.push(format!("tearing down WireGuard: {error}"));
                            emit_log(
                                event_tx,
                                "error",
                                &format!("Could not tear down WireGuard after peer synchronization failed: {error}"),
                            );
                            false
                        }
                    };
                    if interface_removed {
                        unpin_peer_vips(dry_run, &ipv6).await;
                    }
                    return Err(anyhow::anyhow!(failures.join("; ")));
                }
                let (iface, peers) = projection?;
                // An admission adds a VIP and a revocation removes one; the
                // pinned table has to follow both, or a freshly admitted
                // client is the only one still leaving through the wrong
                // tunnel — the hardest case to diagnose, since every other
                // client works.
                pin_peer_vips(dry_run, &iface, &peers, prefix, event_tx).await;
            }

            info!("network config reloaded: {} peer(s)", new_cfg.peers.len());
            // Copied out, so that no guard is held while the table is written.
            let (mut retired, repinned, identity) = {
                let running = shared_network.read().await;
                (
                    dropped_peers(&running, &new_cfg),
                    repinned_peers(&running, &new_cfg),
                    running.wg_private_key.duplicate(),
                )
            };
            // After the data plane, which no longer carries the removed peers.
            purge_retired_static_psks(
                retired
                    .iter()
                    .chain(&repinned)
                    .filter(|key| !pins_added_only.contains(key))
                    .chain(&settled)
                    .cloned()
                    .collect(),
                identity.expose(),
                sealed_psks,
                event_tx,
            )
            .await;
            // In service again, a peer is compared with the running
            // configuration, as any other.
            sealed_psks.set_aside.forget(|public_key| {
                new_cfg
                    .peers
                    .iter()
                    .any(|peer| peer.public_key == public_key)
            });
            sealed_psks.set_aside.append(set_aside);
            retired.extend(reidentified.iter().cloned());
            {
                // Lock order: network, then the epoch table and the retirement
                // marks, two leaves. Both written under the write guard so
                // that no reader sees the new configuration without them.
                let mut running = shared_network.write().await;
                admission_epochs.advance(&retired);
                if let Some(negotiation) = negotiation {
                    negotiation.retire_removed(retired);
                }
                // A commit may have raised a floor since the adoption above,
                // while the data plane was being synchronized.
                new_cfg.adopt_negotiation_trust_from(&running);
                record_published_psks(
                    &running,
                    &new_cfg,
                    &accepted_psks,
                    &reidentified,
                    admission_epochs,
                );
                *running = *new_cfg;
            }
            if let Some(negotiation) = negotiation {
                // Copied out: the registry is never locked under this guard.
                let running = shared_network.read().await.duplicate();
                negotiation.follow_admissions(&running).await;
            }
            *policy = candidate_policy;
            sync_policy(shared_policy, policy).await;
            // Now that the driver holds the new addresses, the former ones of a
            // cut peer are freed. Only an enforced firewall ever cuts one. A
            // refusal is journalled there, and asked again by the reclaimer.
            if !policy.blocked_peers.is_empty() {
                apply_ceiling_blocks(
                    &feeds.ceiling,
                    shared_network,
                    state,
                    fw,
                    policy,
                    shared_policy,
                    event_tx,
                    true,
                )
                .await;
            }
            if removals_only {
                emit_log(
                    event_tx,
                    "warn",
                    "Peers removed or admitted again were taken off the data plane; nothing \
                     else of that configuration is applied",
                );
            } else {
                emit_log(event_tx, "info", "Network configuration applied");
            }
        }
        // Emitted by the handshake poller on the **internal** channel, never
        // by the API: no route builds it. If it arrived through the
        // external channel anyway, ignoring it is better than letting a
        // caller drive the tunnel's state machine.
        OrchestratorCmd::TunnelStateInferred(state) => {
            warn!("inferred state received on the external channel, ignored: {state:?}");
        }
        OrchestratorCmd::RefreshWanIfaces { next, .. } => {
            warn!("uplink refresh received on the external channel, ignored: {next:?}");
        }
    }
    Ok(())
}
