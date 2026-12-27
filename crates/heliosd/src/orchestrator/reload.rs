//! Hot reload of `network.toml`.

use super::*;

/// Interval between two looks at `network.toml`.
///
/// A few seconds: the operator admits a peer and expects the client to be
/// able to connect right away, not to wonder whether they should restart
/// something. Nothing is read unless the file's timestamp or size moved, so
/// the cost between two admissions is one `stat` every two seconds.
const NETWORK_CONFIG_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// What the watcher compares to notice a rewrite without reading the file:
/// its modification time and its size.
pub(crate) type ConfigStamp = Option<(std::time::SystemTime, u64)>;

/// The stamp of `network.toml` as it stands.
pub(crate) fn config_stamp() -> ConfigStamp {
    let metadata = std::fs::metadata(NetworkConfig::path()).ok()?;
    Some((metadata.modified().ok()?, metadata.len()))
}

/// Runs `load` behind the stamp of the file it reads: a change made while it
/// loads leaves the stamp behind, and the watcher reads the file again.
pub(crate) fn behind_stamp<T>(load: impl FnOnce() -> T) -> (ConfigStamp, T) {
    let stamp = config_stamp();
    (stamp, load())
}

/// Names the SSH sources inside the tunnel network that the load of `network`
/// set aside or kept (ECA-73), those whose fate changed since `running` only.
///
/// Such a source matches on its address alone: through the tunnel, only while
/// the tunnel is up; through an overlay, as long as the overlay holds that
/// address. `admin_ifaces` is the shape that survives both.
pub(crate) fn journal_tunnel_ssh_sources(network: &NetworkConfig, running: Option<&NetworkConfig>) {
    let new = |source: &&String, before: fn(&NetworkConfig) -> &Vec<String>| {
        running.is_none_or(|running| !before(running).contains(source))
    };
    for source in network
        .ssh_sources_set_aside
        .iter()
        .filter(|source| new(source, |config| &config.ssh_sources_set_aside))
    {
        warn!(
            source = source.as_str(),
            "allow_ssh_from: a source inside the Helios tunnel network is set aside, and leaves \
             network.toml at its next write. admin_ifaces is the way back in"
        );
    }
    for source in network
        .ssh_sources_kept_in_tunnel
        .iter()
        .filter(|source| new(source, |config| &config.ssh_sources_kept_in_tunnel))
    {
        warn!(
            source = source.as_str(),
            "allow_ssh_from: a source inside the Helios tunnel network is kept, as the only SSH \
             way in; declare admin_ifaces, which is the way back in"
        );
    }
}

/// Applies `network.toml` to the running gateway when it changes on disk.
///
/// # Why watch a file rather than take an order
///
/// Admission has two paths, deliberately (ADR-004 §4): the API, for a peer
/// already connected, and the console — `heliosd peer add` — which exists
/// precisely to bootstrap a gateway *without* a tunnel. The console path runs
/// in another process: all it can do is rewrite the file. Until now the
/// change waited for the next restart, which meant cutting every connected
/// client to admit one more.
///
/// # What is reloaded, and what is not
///
/// The whole configuration is re-applied — peer table, firewall policy — by
/// the same command the API already uses ([`OrchestratorCmd::LoadNetworkConfig`]),
/// so both paths converge on one code path. **Limite connue** : what the
/// running data plane cannot change under itself is not re-applied — the
/// interface name, its listen port and the API's bind address are fixed when
/// the interface comes up. Changing those in the file still requires a
/// restart, and the daemon says so rather than pretending otherwise.
///
/// The IPv6 tunnel prefix (`wg_address_v6`) is in the same position, and
/// enforced: a file that changes it is not applied at all, with a warning,
/// until the next start ([`NetworkConfig::check_hot_reload`],
/// `ADRESSAGE-IPV6.md` §5.4). The peers' `address_v6` are part of the peer
/// table and reload live.
///
/// The secrets never live in the file: they are restored from the running
/// configuration by [`NetworkConfig::adopt_runtime_secrets_from`]. Skipping
/// that step would erase the sealed private key and every negotiated PSK on
/// the first admission — the exact accident this reload exists to avoid.
///
/// `loaded` is the stamp taken **before** the daemon loaded the file: a change
/// made while the start was under way, a removal above all, is read at the
/// first look (D-107).
pub(super) fn spawn_network_config_watcher(
    shared_network: Arc<RwLock<NetworkConfig>>,
    admission_epochs: helios_api::AdmissionEpochs,
    cmd_tx: mpsc::Sender<OrchestratorCmd>,
    loaded: ConfigStamp,
) {
    /// Removes the keys a file may still carry, and tells whether it did.
    fn without_secrets(config: NetworkConfig) -> (NetworkConfig, bool) {
        let held = !config.wg_private_key.is_empty()
            || config.peers.iter().any(|peer| peer.preshared_key.is_some());
        (config.without_secrets(), held)
    }

    tokio::spawn(async move {
        let mut seen = loaded;
        let mut ticker = time::interval(NETWORK_CONFIG_POLL_INTERVAL);
        // The last publication sent, as read from the file, secrets removed,
        // until it is seen applied; and whether the file held any. Without
        // them it cannot be told apart from the running configuration, so
        // one that held some is never seen applied.
        //
        // **Limite connue** : one the orchestrator refused is never seen
        // applied either: the next rewrite by the API is then published a
        // second time. While the file keeps secrets, every rewrite is. The
        // result is the same each time. Lifting it needs the orchestrator to
        // acknowledge each publication.
        let mut unapplied: Option<(NetworkConfig, bool)> = None;
        // Whether the last look left a change for this one, another writer
        // holding the file.
        let mut waited = false;
        loop {
            ticker.tick().await;
            // An empty queue and a running configuration that matches: nothing
            // sent is still waiting to change the running one.
            if let Some((sent, false)) = &unapplied {
                if cmd_tx.capacity() == cmd_tx.max_capacity() {
                    let running = shared_network.read().await;
                    let mut applied = sent.duplicate();
                    applied.adopt_runtime_secrets_from(&running);
                    if applied == *running {
                        unapplied = None;
                    }
                }
            }
            let current = config_stamp();
            if current == seen {
                continue;
            }
            // What is read here is sent before another writer can replace it: a
            // removal would otherwise be overtaken by the file it edited, still
            // holding the peer (D-81). The room in the queue comes first, no
            // wait for the orchestrator running under the lock. A holder is
            // waited for once: a lock that is kept must not hold back a
            // revocation written without it.
            let room = match cmd_tx.try_reserve() {
                Ok(room) => room,
                Err(mpsc::error::TrySendError::Full(())) => continue,
                // The orchestrator is gone: the daemon is shutting down.
                Err(mpsc::error::TrySendError::Closed(())) => return,
            };
            let _file = match NetworkConfig::try_lock() {
                Ok(None) if !waited => {
                    waited = true;
                    continue;
                }
                Ok(file) => file,
                Err(error) => {
                    warn!(%error, "network.toml is read without its lock");
                    None
                }
            };
            waited = false;
            // Again under the lock: the file may have been replaced since.
            seen = config_stamp();

            // `save()` writes to a temporary file then renames: a partial
            // file is never observed. A parse error therefore reports a
            // genuinely invalid file, and keeping the running configuration
            // is the only safe answer.
            let from_disk = match NetworkConfig::load() {
                Ok(config) => config,
                Err(error) => {
                    warn!(%error, "network.toml changed but is unusable; keeping the running configuration");
                    continue;
                }
            };

            // ECA-73: the start set aside, or kept, the SSH sources inside the
            // tunnel network the file held. A new one is refused.
            let added: Vec<String> = shared_network
                .read()
                .await
                .finds_new_ssh_sources_in_tunnel(&from_disk)
                .into_iter()
                .map(str::to_owned)
                .collect();
            if !added.is_empty() {
                warn!(
                    sources = ?added,
                    "network.toml changed but adds an allow_ssh_from source inside the Helios \
                     tunnel network, which only matches while the tunnel is up; keeping the \
                     running configuration. Use admin_ifaces for the way back in"
                );
                continue;
            }
            journal_tunnel_ssh_sources(&from_disk, Some(&*shared_network.read().await));

            let mut merged = from_disk.duplicate();
            let basis = {
                let running = shared_network.read().await;
                merged.adopt_runtime_secrets_from(&running);
                // The identity in use comes from the sealed vault, or from the
                // file as the start read it. A different key found in the file
                // now would be announced, and would purge the static-PSK
                // table, as an identity nothing runs under.
                if !running.wg_private_key.is_empty() {
                    if merged.wg_private_key != running.wg_private_key {
                        warn!(
                            "network.toml holds a wg_private_key that differs from the \
                             identity in use; it is not applied while heliosd runs. At the \
                             next start a sealed identity takes precedence; without one, \
                             the file's key is used, and a static PSK table sealed under \
                             the identity in use will not open"
                        );
                    }
                    merged.wg_private_key = running.wg_private_key.duplicate();
                }
                // The API also rewrites the file: without this comparison,
                // every mutation through the API would be applied twice —
                // once by the route, once by this watcher.
                //
                // Not enough while a publication of ours is unapplied: a file
                // back to the running configuration must be sent behind it, or
                // the queued one wins over the file.
                if merged == *running
                    && unapplied
                        .as_ref()
                        .is_none_or(|(sent, _)| *sent == from_disk)
                {
                    continue;
                }
                // Refused here rather than sent: the orchestrator would refuse
                // it too, after this loop had announced it as applied.
                if let Err(refusal) = merged.check_hot_reload(&running) {
                    warn!(%refusal, "network.toml changed on disk but cannot be applied live; keeping the running configuration");
                    continue;
                }
                admission_epochs.publication_basis(&running, Some(&from_disk))
            };

            // Replaced since it was read, by a writer the lock did not keep
            // out: what it now holds is read at the next look. Sent, the
            // former one could follow a revocation and bring its peer back.
            if config_stamp() != seen {
                continue;
            }

            info!(
                "network.toml changed on disk: {} peer(s) applied without restart",
                merged.peers.len()
            );
            room.send(OrchestratorCmd::LoadNetworkConfig(Box::new(merged), basis));
            unapplied = Some(without_secrets(from_disk));
        }
    });
}
