//! The firewall block of the peers past their PSK ceiling (§12.3).
//!
//! The blocked addresses are part of the running policy, so every later
//! application of the ruleset carries them; a reload, which builds the policy
//! from the file, takes them over with [`carried_blocks`].

use std::{collections::BTreeSet, net::IpAddr};

use super::*;

/// The peers of `keys` the configuration declares, and their tunnel addresses.
fn blocked_addresses(
    keys: &BTreeSet<String>,
    network: &NetworkConfig,
) -> (BTreeSet<String>, BTreeSet<IpAddr>) {
    let mut peers = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for peer in &network.peers {
        if !keys.contains(&peer.public_key) {
            continue;
        }
        // The `/128` whether or not the interface carries it: dropping an
        // address nobody uses cuts nothing else.
        for allowed in data_plane::peer_allowed_ips(peer, true) {
            let host = allowed
                .split_once('/')
                .map_or(allowed.as_str(), |(host, _)| host);
            if let Ok(address) = host.parse() {
                addresses.insert(address);
                peers.insert(peer.public_key.clone());
            }
        }
    }
    (peers, addresses)
}

/// The blocks a policy rebuilt from `incoming` must keep: those in force, and
/// the same peers at the addresses the reload is about to give them. An
/// address the reload gives to a peer not blocked is freed.
pub(super) fn carried_blocks(
    running: &FirewallPolicy,
    blocks: &helios_api::CeilingBlocks,
    incoming: &NetworkConfig,
) -> Vec<IpAddr> {
    let applied = blocks.applied();
    let (_, mut addresses) = blocked_addresses(&applied, incoming);
    let others = incoming
        .peers
        .iter()
        .map(|peer| peer.public_key.clone())
        .filter(|key| !applied.contains(key))
        .collect();
    let (_, given_away) = blocked_addresses(&others, incoming);
    addresses.extend(
        running
            .blocked_peers
            .iter()
            .filter(|address| !given_away.contains(address)),
    );
    addresses.into_iter().collect()
}

/// Brings the ruleset to the peers the reclaimer asks to block.
///
/// A refusal changes nothing, stops nothing and announces nothing new: the
/// reclaimer asks again one observation period later.
#[expect(clippy::too_many_arguments, reason = "the orchestrator's live state")]
pub(super) async fn apply_ceiling_blocks(
    blocks: &helios_api::CeilingBlocks,
    network: &Arc<RwLock<NetworkConfig>>,
    state: TunnelState,
    fw: &dyn FirewallBackend,
    policy: &mut FirewallPolicy,
    shared_policy: &Arc<RwLock<FirewallPolicy>>,
    event_tx: &broadcast::Sender<HeliosEvent>,
    enforced: bool,
) {
    let wanted = blocks.wanted();
    if !enforced {
        for peer in &wanted {
            let message = format!(
                "Peer {peer} is past its PSK ceiling and cannot be cut: the Helios \
                 firewall is disabled for maintenance"
            );
            tracing::error!(%peer, "{message}");
            emit_log(event_tx, "error", &message);
        }
        blocks.set_applied(BTreeSet::new());
        return;
    }
    let (peers, addresses) = blocked_addresses(&wanted, &*network.read().await);
    let addresses: Vec<IpAddr> = addresses.into_iter().collect();
    let applied = blocks.applied();
    if peers == applied && addresses == policy.blocked_peers {
        return;
    }
    let mut candidate = policy.clone();
    candidate.blocked_peers = addresses;
    if let Err(error) = fw.apply(&candidate, state).await {
        let named: Vec<&str> = peers.union(&applied).map(String::as_str).collect();
        let message = format!(
            "Could not change the peers cut at their PSK ceiling ({}): {error}",
            named.join(", ")
        );
        tracing::error!("{message}");
        emit_log(event_tx, "error", &message);
        return;
    }
    for peer in peers.difference(&applied) {
        tracing::warn!(%peer, "peer traffic blocked: PSK past its ceiling and not withdrawn");
        let message = format!("Peer {peer} is cut: its PSK is past its ceiling");
        emit_log(event_tx, "warn", &message);
    }
    for peer in applied.difference(&peers) {
        tracing::info!(%peer, "peer traffic unblocked");
        let message = format!("Peer {peer}, cut at its PSK ceiling, is restored");
        emit_log(event_tx, "info", &message);
    }
    *policy = candidate;
    sync_policy(shared_policy, policy).await;
    blocks.set_applied(peers);
}
