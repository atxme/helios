//! Observing peers: WireGuard handshakes and the transitions they drive.

use super::*;

/// Brings up the gateway's WireGuard interface and applies its peers.
///
/// The gateway is a **server**: it creates its interface, listens on UDP and
/// waits for clients. It never "dials" anyone. The state therefore moves to
/// `Connecting` as soon as the interface is up; it is handshake polling
/// ([`spawn_handshake_poller`]) that promotes it to `Up` when a peer is
/// actually connected (ADR-001 §3).
/// Applies a peer's post-quantum PSK onto the data plane.
///
/// # Order of operations
///
/// The in-memory configuration is updated **first**, then written to that
/// one peer of the data plane (`configure_peer`, never a full `sync_peers`).
/// On failure, the modification is rolled back:
/// the in-memory config must never announce a PSK the interface does not
/// carry, otherwise a later reconnection would apply a PSK the client has
/// already forgotten.
///
/// # The declared address is the one installed
///
/// The IPAM chooses a VIP at admission only, and `network.toml` keeps it;
/// provisioning returns that persisted address rather than deriving one
/// (`ADRESSAGE-IPV6.md` §3 bis.2). This function still **keeps the declared
/// address** when a request names another — possible only if the file was
/// reloaded in between — and logs the discrepancy: a silent switch of
/// `AllowedIPs` would cut off a live session.
///
/// # What is deliberately not done: persistence
///
/// The PSK is **not** written to `network.toml`. It is derived per session,
/// its lifetime is bounded ([`helios_provisioning::DEFAULT_PSK_LIFETIME_SECS`]),
/// and a client that reconnects requests a fresh one. Writing it to disk
/// would add a persistent secret for no benefit — and would contradict the
/// ephemerality that bounds the exploitation window in case of a leak.
///
/// # On the absence of disruption
///
/// Changing a live peer's PSK does not break the current session: the
/// session keys are already derived, the new PSK will only be used on the
/// next handshake (≤ 2 min). This is what makes hot application safe — see
/// `helios_provisioning::rotation`.
/// Answers one [`ObserveHandshakeRequest`] from the live data plane.
///
/// A peer absent from the backend answers `Ok(None)`, not an error: it has
/// simply never handshaken, which is a fact the caller can act on. Only a
/// backend that cannot be read at all is an `Err`, and the caller must treat
/// that as "cannot tell" rather than as "no handshake" — a commit that
/// accepted a failed read as proof would prove nothing.
pub(super) async fn observe_peer_handshake(
    request: ObserveHandshakeRequest,
    wg: &dyn WireguardBackend,
) {
    let ObserveHandshakeRequest { public_key, reply } = request;
    let answer = match wg.peers().await {
        Ok(peers) => Ok(peers
            .iter()
            .find(|peer| peer.public_key_b64() == public_key)
            .map(|peer| aether::PeerObservation {
                last_handshake: peer.last_handshake,
                transfer_bytes: Some(peer.rx_bytes.saturating_add(peer.tx_bytes)),
            })
            .unwrap_or_default()),
        Err(error) => Err(error.to_string()),
    };
    let _ = reply.send(answer);
}

/// What the handshake poller remembers of each peer's handshake, by public key.
///
/// The handshake value is a wall clock stamp, so its distance to the present
/// grows with every step of that clock. A peer whose value has been seen to
/// change is therefore aged on the suspend-inclusive clock from that change:
/// a forward step does not make it stale, a suspend does, and a step backward
/// prolongs nothing. A value merely found, at the first sighting or unchanged
/// since, proves no recent exchange, so the wall clock still counts for it. A
/// handshake dated after the wall clock is stale in every case.
///
/// # Known limitation
///
/// A pause that the suspend-inclusive clock does not count, as some hypervisor
/// pauses, cannot be told from a forward step: after it, a peer that was seen
/// to speak stays fresh until [`HANDSHAKE_STALE_AFTER`] of counted time has
/// passed. A clock that counts such pauses would lift this. Outside Linux,
/// where no suspend-inclusive clock is read (see [`Clocks`]), a suspend is
/// such a pause: a peer seen to speak would stay fresh after it.
#[derive(Default)]
pub(super) struct HandshakeWatch {
    sightings: std::collections::HashMap<Vec<u8>, Sighting>,
    /// When the data plane was last asked, on the suspend-inclusive clock.
    asked: Option<Option<Duration>>,
}

/// One peer's handshake value and what is known of its age.
struct Sighting {
    value: Option<std::time::SystemTime>,
    /// Age of the handshake when the value was first read.
    age: Duration,
    /// When it was first read, on the suspend-inclusive clock.
    since: Option<Duration>,
    /// Whether the value was seen to change, rather than merely found.
    changed: bool,
    /// When the previous reading of this peer was asked for, on the same clock.
    polled: Option<Duration>,
}

impl HandshakeWatch {
    /// Records that the data plane is about to be asked for its peers. A
    /// handshake that reading does not show can have happened at any time since,
    /// however long the answer took.
    pub(super) fn reading_starts(&mut self, boot: Option<Duration>) {
        self.asked = Some(boot);
    }

    /// Takes one reading of a peer and says whether its handshake is fresh.
    pub(super) fn is_fresh(&mut self, peer: &helios_wireguard::PeerStatus, now: Clocks) -> bool {
        let walled = peer
            .last_handshake
            .and_then(|t| now.wall.duration_since(t).ok());
        // Without a recorded start, the reading is taken to be instant.
        let asked = self.asked.unwrap_or(now.boot);
        let sighting = self
            .sightings
            .entry(peer.public_key.clone())
            .or_insert_with(|| Sighting {
                value: peer.last_handshake,
                age: walled.unwrap_or_default(),
                since: now.boot,
                changed: false,
                polled: asked,
            });
        if sighting.value != peer.last_handshake {
            let since_poll = now
                .boot
                .zip(sighting.polled)
                .map_or(Duration::MAX, |(now, then)| now.saturating_sub(then));
            // A later value was stamped after the previous reading, which
            // bounds its age however far the wall clock was stepped. An
            // earlier one proves nothing of the kind: only the wall clock
            // dates it.
            sighting.age = if peer.last_handshake > sighting.value {
                walled.map_or(since_poll, |age| age.min(since_poll))
            } else {
                walled.unwrap_or(since_poll)
            };
            sighting.value = peer.last_handshake;
            sighting.since = now.boot;
            sighting.changed = true;
        }
        sighting.polled = asked;

        // No handshake, or one dated after the wall clock.
        let Some(walled) = walled else {
            return false;
        };
        let Some((now, since)) = now.boot.zip(sighting.since) else {
            return false;
        };
        let elapsed = sighting.age.saturating_add(now.saturating_sub(since));
        let age = if sighting.changed {
            elapsed
        } else {
            elapsed.max(walled)
        };
        age < HANDSHAKE_STALE_AFTER
    }
}

/// What the poller carries from one round to the next.
#[derive(Default)]
pub(super) struct PeerMemory {
    handshakes: HandshakeWatch,
    /// Freshness and endpoint last reported: without them, "this peer just
    /// connected" cannot be distinguished from "this peer has been connected
    /// for an hour", and it would be logged every ten seconds.
    reported: std::collections::HashMap<Vec<u8>, (bool, Option<String>)>,
    /// A peer without a PSK is then kept out, not connected in classic mode.
    psk_table_unread: bool,
}

impl PeerMemory {
    /// `psk_table_unread` is decided once, at the start.
    pub(super) fn new(psk_table_unread: bool) -> Self {
        Self {
            psk_table_unread,
            ..Self::default()
        }
    }
}

/// Logs peer connections and disconnections, once each, and says whether any
/// peer's handshake is fresh.
///
/// `asked` is the suspend-inclusive clock read before the data plane was asked
/// for `peers` (see [`HandshakeWatch::reading_starts`]).
///
/// This is the trace that lets us assert that **it really is `heliosd`
/// holding the tunnel**: the peer's name comes from its admission table, the
/// endpoint and handshake from its own data plane.
///
/// # What a client's disconnection is not
///
/// WireGuard is **connectionless**: the protocol has no disconnect message.
/// A client that shuts down destroys its interface without announcing
/// anything, and the gateway can only infer it from the absence of a new
/// handshake — hence a delay of up to [`HANDSHAKE_STALE_AFTER`]. Shortening
/// this threshold would declare dead peers that are alive but quiet,
/// rehandshaking only roughly every two minutes.
///
/// This is why a reconnection is reported by its **endpoint**, and not only
/// by the transition from stale to fresh: a client that reattaches within
/// the staleness window stays "fresh" from one round to the next, and its
/// return would otherwise go unnoticed. The source port changes on every
/// session, the line shows it.
///
/// # Known limitation
///
/// A **rejected** handshake — unknown public key — does not appear here and
/// cannot appear here: the WireGuard kernel module silently rejects it,
/// reporting nothing to userspace. `wg` only lists configured peers. What
/// would unblock this: an nftables `log` rule on the listening port, at the
/// cost of a noisy log on an exposed gateway.
pub(super) async fn log_peer_transitions(
    peers: &[helios_wireguard::PeerStatus],
    asked: Option<Duration>,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    memory: &mut PeerMemory,
    event_tx: &broadcast::Sender<HeliosEvent>,
) -> bool {
    let network = shared_network.read().await;
    let now = Clocks::read();
    let mut any_fresh = false;
    memory.handshakes.reading_starts(asked);
    for peer in peers {
        let fresh = memory.handshakes.is_fresh(peer, now);
        any_fresh |= fresh;
        let observed = (fresh, peer.endpoint.clone());
        let previous = memory
            .reported
            .insert(peer.public_key.clone(), observed.clone());
        if previous.as_ref() == Some(&observed) {
            continue;
        }

        let key = peer.public_key_b64();
        let declared = network.peers.iter().find(|p| p.public_key == key);
        let name = declared.map_or("undeclared peer", |p| p.name.as_str());
        let endpoint = peer.endpoint.as_deref().unwrap_or("unknown endpoint");

        match (previous, fresh) {
            (Some((true, _)), false) => {
                emit_log(
                    event_tx,
                    "info",
                    &format!("peer \"{name}\" inactive — its handshake has gone stale"),
                );
            }
            // A peer never seen fresh that stays stale has nothing to
            // report: that would report the disconnection of a client that
            // was never connected.
            (_, false) => {}
            (Some((true, _)), true) => {
                emit_log(
                    event_tx,
                    "info",
                    &format!(
                        "peer \"{name}\" reconnected from {endpoint} — new session, \
                         the old one is not resumed"
                    ),
                );
            }
            (_, true) => {
                let protection = match declared.map(|p| p.preshared_key.is_some()) {
                    Some(true) => "post-quantum (ML-KEM PSK applied)",
                    // Kept out, whatever an older handshake shows.
                    _ if memory.psk_table_unread => "blocked (static PSK table not read, no PSK)",
                    // Without a PSK, the tunnel is up on Curve25519 alone:
                    // this is step 1 of the ADR-001 sequence, not a flaw.
                    // Saying so avoids believing the session is
                    // post-quantum protected when it is not.
                    _ => "classic (Curve25519, PSK not yet negotiated)",
                };
                emit_log(
                    event_tx,
                    "info",
                    &format!(
                        "peer \"{name}\" connected from {endpoint} — VIP {} — protection {protection}",
                        peer.allowed_ips.join(", ")
                    ),
                );
            }
        }
    }
    // A peer that left the data plane comes back as a first sighting.
    let present: std::collections::HashSet<&[u8]> = peers
        .iter()
        .map(|peer| peer.public_key.as_slice())
        .collect();
    memory
        .handshakes
        .sightings
        .retain(|key, _| present.contains(key.as_slice()));
    memory
        .reported
        .retain(|key, _| present.contains(key.as_slice()));
    any_fresh
}

/// Publishes a reading of the data plane with the verdict on each of its peers,
/// the one the tunnel state is inferred from. An empty reading publishes none,
/// whatever `memory` still holds.
async fn publish_reading(
    shared_peers: &RwLock<Vec<PeerStatus>>,
    shared_freshness: &RwLock<std::collections::HashMap<Vec<u8>, bool>>,
    peers: Vec<PeerStatus>,
    memory: &PeerMemory,
) {
    let mut snapshot = shared_peers.write().await;
    *shared_freshness.write().await = peers
        .iter()
        .filter_map(|peer| {
            let (fresh, _) = memory.reported.get(&peer.public_key)?;
            Some((peer.public_key.clone(), *fresh))
        })
        .collect();
    *snapshot = peers;
}

/// Periodically polls peer handshakes to infer the state.
///
/// WireGuard is connectionless: `Up` is never received, it is inferred. The
/// gateway is `Up` as soon as **at least one** peer has handshaked less than
/// [`HANDSHAKE_STALE_AFTER`] ago.
#[expect(
    clippy::too_many_arguments,
    reason = "distinct handles of one task, each injected once by `run`"
)]
pub(super) fn spawn_handshake_poller(
    wg: Arc<dyn WireguardBackend>,
    shared: Arc<RwLock<TunnelState>>,
    shared_network: Arc<RwLock<NetworkConfig>>,
    shared_peers: Arc<RwLock<Vec<PeerStatus>>>,
    shared_freshness: helios_api::PeerFreshness,
    event_tx: broadcast::Sender<HeliosEvent>,
    internal_tx: mpsc::Sender<OrchestratorCmd>,
    psk_table_unread: bool,
) {
    tokio::spawn(async move {
        let mut ticker = time::interval(Duration::from_secs(10));
        let mut memory = PeerMemory::new(psk_table_unread);
        loop {
            ticker.tick().await;
            if !wg.is_up() {
                // Emptied rather than left as it was: a console still listing
                // yesterday's peers as connected, while the interface is down,
                // is worse than one listing none.
                publish_reading(&shared_peers, &shared_freshness, Vec::new(), &memory).await;
                continue;
            }
            // Read before the peers are, while the wall clock is read after:
            // neither order can make a handshake look younger than it is.
            let asked = Clocks::read().boot;
            let peers = match wg.peers().await {
                Ok(peers) => peers,
                Err(e) => {
                    warn!("could not read WireGuard peers: {e}");
                    // The snapshot stays for its other readers; the verdicts go,
                    // so that clients judge the age as it grows.
                    shared_freshness.write().await.clear();
                    continue;
                }
            };

            let fresh =
                log_peer_transitions(&peers, asked, &shared_network, &mut memory, &event_tx).await;
            // Published before the state is inferred: the snapshot is what the
            // console reads, and it must never lag behind the state it explains.
            publish_reading(&shared_peers, &shared_freshness, peers, &memory).await;
            let current = *shared.read().await;
            let next = match (current, fresh) {
                (TunnelState::Connecting, true) => TunnelState::Up,
                (TunnelState::Up, false) => TunnelState::Connecting,
                _ => continue,
            };

            // Go through the main loop, the sole holder of the firewall
            // backend and policy. Writing the state here would leave the
            // ruleset frozen on the previous state — forward only exists in
            // states where traffic is allowed, it would never be applied.
            if internal_tx
                .send(OrchestratorCmd::TunnelStateInferred(next))
                .await
                .is_err()
            {
                return;
            }
        }
    });
}

/// Applies a state [`spawn_handshake_poller`] inferred: the main loop's half.
/// `false` when the inference is set aside and nothing changed.
///
/// The poller reads the state, then its command waits behind whatever the main
/// loop is handling. A disconnection handled in between leaves an inference
/// about a tunnel that is gone: applied as it stands, it would open the relay
/// with no interface left for the poller to observe, hence nothing to close it
/// again. So the state machine judges it from the state of now, and a promotion
/// also needs a handshake on the interface of now: after a disconnection and a
/// new connection, the state is `Connecting` again but nobody has spoken.
///
/// An inference set aside is not lost, the poller makes it again if it still
/// holds.
pub(super) async fn apply_inferred_state(
    inferred: TunnelState,
    wg: &dyn WireguardBackend,
    shared: &Arc<RwLock<TunnelState>>,
    event_tx: &broadcast::Sender<HeliosEvent>,
    fw: &dyn FirewallBackend,
    policy: &FirewallPolicy,
) -> anyhow::Result<bool> {
    let event = match inferred {
        TunnelState::Up => TunnelEvent::HandshakeEstablished,
        TunnelState::Connecting => TunnelEvent::HandshakeExpired,
        TunnelState::Down | TunnelState::Failed | TunnelState::CaptivePortal => return Ok(false),
    };
    let current = *shared.read().await;
    let Ok(next) = current.on(event) else {
        info!(
            "inferred state {} set aside: the tunnel is {} by now",
            inferred.as_str(),
            current.as_str()
        );
        return Ok(false);
    };
    if next.traffic_allowed() && !has_a_handshake(wg).await {
        info!("inferred state up set aside: no handshake on the current interface");
        return Ok(false);
    }
    transition(shared, event_tx, next, fw, policy).await?;
    Ok(true)
}

/// Whether a peer has spoken since the interface was brought up. What cannot be
/// read counts as silence.
async fn has_a_handshake(wg: &dyn WireguardBackend) -> bool {
    wg.is_up()
        && wg
            .peers()
            .await
            .is_ok_and(|peers| peers.iter().any(|peer| peer.last_handshake.is_some()))
}
