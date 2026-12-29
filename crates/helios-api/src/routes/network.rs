//! The network configuration view, its replacement and the gateway WireGuard key.

use std::{net::Ipv4Addr, time::Duration};

use axum::http::{header, HeaderMap, HeaderName};

use super::*;
use crate::{IdentityCustody, UnappliedRevocations};

/// Public view of the network configuration.
///
/// It is deliberately distinct from [`NetworkConfig`]: a serialization
/// regression therefore cannot reintroduce the WireGuard private key or the
/// PSKs into `GET /api/network`.
#[derive(Serialize)]
pub struct NetworkConfigView {
    pub wan_ifaces: Vec<String>,
    pub lan_ifaces: Vec<String>,
    pub allow_ssh_from: Vec<String>,
    /// Exposed for the same reason as [`Self::allow_dhcp_on_wan`], and the
    /// cost of omitting it is higher: a view that dropped it would erase the
    /// out-of-band administration path on the first config reload from the
    /// UI, and the gateway would become unreachable at the next restart of
    /// `heliosd` — precisely the failure this field exists to prevent.
    pub admin_ifaces: Vec<String>,
    /// Deliberately exposed: it isn't a secret, and a view that omitted it
    /// would drop the field back to `false` on the first config reload from
    /// the UI — the gateway would lose its lease hours later, with nothing
    /// tying the failure to the setting.
    pub allow_dhcp_on_wan: bool,
    /// Exposed for the same reason as `allow_dhcp_on_wan`: a view that
    /// omitted it would reset it to `false` on the first reload from the UI.
    pub allow_client_internet: bool,
    /// Resolvers configured for clients. `null` means the default applies
    /// (see `aether::client_dns`), not that no resolver is proposed.
    pub client_dns: Option<Vec<Ipv4Addr>>,
    pub admin_iface: Option<String>,
    pub split_tunnel_cidrs: Vec<String>,
    pub wg_iface: String,
    pub wg_private_key_configured: bool,
    /// Gateway's WireGuard public key — public by nature, it's the
    /// `peer_public_key` value of client profiles. `None` as long as no
    /// identity is resolved. Deriving it here spares the operator from
    /// having to copy it out of the terminal where they ran
    /// `heliosd init-identity`.
    pub wg_public_key: Option<String>,
    pub wg_address: String,
    /// IPv6 tunnel prefix, `fdXX:XXXX:XXXX::1/64`, when the gateway has one.
    /// Public configuration (`ADRESSAGE-IPV6.md` §5.1); `null` otherwise.
    pub wg_address_v6: Option<String>,
    pub wg_listen_port: u16,
    pub key_negotiation_port: Option<u16>,
    pub peers: Vec<NetworkPeerView>,
    pub static_peer_addrs: Vec<String>,
    pub escrow_public_key: Option<String>,
}

#[derive(Serialize)]
pub struct NetworkPeerView {
    pub name: String,
    pub public_key: String,
    pub address: String,
    /// IPv6 VIP, `…/128`, when the peer has one; `null` otherwise.
    pub address_v6: Option<String>,
    pub preshared_key_configured: bool,
    pub key_negotiation_certificate_sha256: Option<String>,
    pub key_negotiation_pq_certificate_sha256: Option<String>,
    /// `null` for a plain WireGuard peer, which has no negotiation floor.
    pub minimum_key_negotiation_mode: Option<ProtectionMode>,
    pub admin: bool,
}

impl From<&NetworkConfig> for NetworkConfigView {
    fn from(config: &NetworkConfig) -> Self {
        Self {
            wan_ifaces: config.wan_ifaces.clone(),
            lan_ifaces: config.lan_ifaces.clone(),
            allow_ssh_from: config.allow_ssh_from.clone(),
            admin_ifaces: config.admin_ifaces.clone(),
            allow_dhcp_on_wan: config.allow_dhcp_on_wan,
            allow_client_internet: config.allow_client_internet,
            client_dns: config.client_dns.clone(),
            admin_iface: config.admin_iface.clone(),
            split_tunnel_cidrs: config.split_tunnel_cidrs.clone(),
            wg_iface: config.wg_iface.clone(),
            wg_private_key_configured: !config.wg_private_key.is_empty(),
            // The **public** half is what this view publishes; the private
            // one is exposed only to derive it and never reaches the JSON.
            wg_public_key: aether::wg::public_from_private(config.wg_private_key.expose()).ok(),
            wg_address: config.wg_address.clone(),
            wg_address_v6: config.wg_address_v6.map(|prefix| prefix.to_string()),
            wg_listen_port: config.wg_listen_port,
            key_negotiation_port: config.key_negotiation_port,
            peers: config
                .peers
                .iter()
                .map(|peer| NetworkPeerView {
                    name: peer.name.clone(),
                    public_key: peer.public_key.clone(),
                    address: peer.address.clone(),
                    address_v6: peer.address_v6.map(aether::net::format_vip_v6),
                    preshared_key_configured: peer.preshared_key.is_some(),
                    key_negotiation_certificate_sha256: peer
                        .key_negotiation_certificate_sha256
                        .clone(),
                    key_negotiation_pq_certificate_sha256: peer
                        .key_negotiation_pq_certificate_sha256
                        .clone(),
                    minimum_key_negotiation_mode: peer.minimum_key_negotiation_mode,
                    admin: peer.admin,
                })
                .collect(),
            static_peer_addrs: config.static_peer_addrs.clone(),
            escrow_public_key: config.escrow_public_key.clone(),
        }
    }
}

#[derive(Deserialize)]
pub struct GatewayKeyRequest {
    /// New Curve25519 private key for the gateway, in base64.
    ///
    /// A [`SecretString`] rather than a `String`: the key arrives here from
    /// the wire, and this is the first type that holds it. Deserializing
    /// straight into the secret is what ADR-006 §5 asks for — parsing into a
    /// bare `String` first would leave a copy no `Drop` ever clears.
    pub private_key: SecretString,
}

/// Replaces the gateway's WireGuard private key and reseals it.
///
/// **Reachable only through the tunnel**: like this entire API, the firewall
/// restricts it to `admin_iface`. An identity rotation must never be
/// attempted from the Internet.
///
/// The TPM sealing secret never transits through this crate: this only
/// validates the shape and forwards it to the orchestrator, sole holder of
/// the secret. Here we reject early what is manifestly invalid, so an absurd
/// key never travels all the way to the TPM.
pub async fn gateway_key_set(
    State(s): State<AppState>,
    SafeJson(body): SafeJson<GatewayKeyRequest>,
) -> Result<Json<CmdResponse>, (StatusCode, String)> {
    replace_gateway_key(s, body)
        .await
        .map_err(journalled("gateway WireGuard key"))
}

async fn replace_gateway_key(
    s: AppState,
    body: GatewayKeyRequest,
) -> Result<Json<CmdResponse>, (StatusCode, String)> {
    use base64::Engine as _;

    let key = body.private_key.expose().trim();
    // The two spellings the rest of the gateway reads; what follows only says
    // why a value is neither.
    if aether::wg::read_backend_key(key).is_none() {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(key)
            // The decoder's error names a byte of the private key.
            .map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "undecodable key: neither standard base64 nor hexadecimal".to_string(),
                )
            })?;
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "key of {} bytes instead of 32 — this is not a Curve25519 key",
                raw.len()
            ),
        ));
    }

    let ok = s
        .cmd_tx
        .send(OrchestratorCmd::UpdateGatewayKey(
            aether::wg::canonical_key(key).into(),
        ))
        .await
        .is_ok();
    Ok(Json(if ok {
        CmdResponse::ok()
    } else {
        CmdResponse::err("orchestrator unreachable")
    }))
}

/// Returns the current network configuration without any secret, and its
/// version in `ETag`, which [`network_set`] requires back.
pub async fn network_get(
    State(s): State<AppState>,
) -> Result<([(HeaderName, String); 1], Json<NetworkConfigView>), (StatusCode, String)> {
    let network = s.network.read().await;
    Ok((
        [(header::ETAG, version_of(&network)?)],
        Json(NetworkConfigView::from(&*network)),
    ))
}

/// The version of a configuration, as an `ETag`: a digest of all it declares,
/// uplinks, floors and admission identifiers included, secrets left out. A
/// negotiated PSK changes every few minutes and is not the operator's.
pub(crate) fn version_of(network: &aether::NetworkConfig) -> Result<String, (StatusCode, String)> {
    let declared = network.declared_fingerprint().map_err(|error| {
        tracing::error!(%error, "the network configuration has no version");
        internal("the network configuration has no version".to_string())
    })?;
    Ok(format!("\"{}\"", declared.to_hex()))
}

/// Hot-reloads the network configuration (JSON).
/// Persists to disk and sends `LoadNetworkConfig` to the orchestrator.
///
/// A body whose `wg_address_v6` differs from the running one is refused with
/// `409 Conflict` and nothing is written: the tunnel prefix is applied at
/// startup only, so it is changed in `network.toml` followed by a restart. A
/// body whose firewall policy does not compile — an invalid split-tunnel CIDR
/// or SSH source — or which [`NetworkConfig::validate`] refuses — a malformed
/// peer key or `wg_address`, a duplicate VIP — or which supplies a private key
/// or a static PSK that is not a 32-byte key, is refused with
/// `400 Bad Request`, also before any write.
/// A body that changes the certificate pins of a peer the certificate registry
/// has another record of is refused with `409 Conflict` (V5 spec §11.1).
/// A body supplying a PSK its peer held before is refused with `409 Conflict`
/// too: the orchestrator would set it aside. The static PSK last supplied,
/// repeated under the same identity, is accepted and changes nothing.
///
/// So is a request overtaken by another change of the configuration, or made
/// while `network.toml` holds one the gateway does not apply.
///
/// `If-Match` carries the version the body was prepared from, as `GET` gave it
/// in `ETag`. Without it the answer is `428 Precondition Required`; with that
/// of an older configuration, `409 Conflict`: a body prepared before a peer
/// was removed would admit that peer again (V5 spec §11.2).
pub async fn network_set(
    State(s): State<AppState>,
    headers: HeaderMap,
    SafeJson(new_config): SafeJson<NetworkConfig>,
) -> Result<Json<CmdResponse>, (StatusCode, String)> {
    replace_network(s, headers, new_config)
        .await
        .map_err(journalled("network configuration"))
}

async fn replace_network(
    s: AppState,
    headers: HeaderMap,
    mut new_config: NetworkConfig,
) -> Result<Json<CmdResponse>, (StatusCode, String)> {
    let Some(prepared_from) = headers.get(header::IF_MATCH) else {
        return Err((
            StatusCode::PRECONDITION_REQUIRED,
            "If-Match is missing; nothing was written. Read GET /api/network, prepare the change \
             from it, then send its ETag back in If-Match"
                .to_string(),
        ));
    };
    // `GET /api/network` exposes neither the private key nor the PSKs: a
    // configuration read back and reposted by the UI therefore necessarily
    // comes back without them. Reusing them from the current configuration
    // avoids a plain LAN interface change erasing the identity resolved from
    // the sealed vault and every negotiated PSK — the gateway would stay up,
    // then every handshake would fail with nothing tying the failure to the
    // setting that caused it.
    // Judged on the body alone, before the adoption fills it with the running
    // secrets, which come from the vault and the table.
    let supplied_shape = new_config
        .check_private_key_shape()
        .and_then(|()| new_config.check_static_psk_shape());
    settle(&s).await?;
    let (basis, checked) = {
        let running = s.network.read().await;
        // Under the read the edit is based on: a change that lands later is
        // caught by `apply_network`.
        if prepared_from.as_bytes() != version_of(&running)?.as_bytes() {
            return Err((
                StatusCode::CONFLICT,
                "the configuration has changed since it was read; nothing was written. Read GET \
                 /api/network again and redo the change from it"
                    .to_string(),
            ));
        }
        // Before the adoption, after which the body always names one.
        if names_another_identity(&new_config, &running) {
            return Err((
                StatusCode::CONFLICT,
                "wg_private_key differs from the identity in use; nothing was written. Leave \
                 it out, or change the identity with POST /api/gateway/wireguard-key; \
                 without a TPM, edit wg_private_key in network.toml and restart heliosd"
                    .to_string(),
            ));
        }
        // Read before the adoption, which makes the body's PSKs and the
        // running ones indistinguishable.
        let basis = s
            .admission_epochs
            .publication_basis(&running, Some(&new_config));
        // Whether a peer was admitted again is the gateway's to say, not the
        // body's: `GET /api/network` does not even show the identifier.
        for peer in &mut new_config.peers {
            peer.admission_id = match running
                .peers
                .iter()
                .find(|known| known.public_key == peer.public_key)
            {
                Some(known) => known.admission_id.clone(),
                None => {
                    Some(aether::config::new_admission_id().map_err(|e| internal(e.to_string()))?)
                }
            };
        }
        new_config.adopt_runtime_secrets_from(&running);
        // The enrolment door is set in `network.toml` alone: a body that does
        // not name it must not reopen a shut one.
        new_config.enrolment_door = running.enrolment_door;
        new_config.enrolment_port = running.enrolment_port;
        // ECA-73: an SSH source inside the tunnel network that the start kept,
        // as the only SSH way in, may be posted back. One it set aside, or a
        // new one, is refused by the validation below.
        new_config
            .ssh_sources_kept_in_tunnel
            .clone_from(&running.ssh_sources_kept_in_tunnel);
        // Under the same read, before anything is written. The orchestrator
        // checks again, for a write that lands in between.
        if let Some((index, peer)) = new_config.peers.iter().enumerate().find(|(_, peer)| {
            basis.supplied_psks.contains(&peer.public_key)
                && refused_psk(&s.admission_epochs, &running, peer)
        }) {
            // The body is not validated: neither its key nor a name that
            // could be a secret is repeated.
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "PSK of {} refused: the peer held it before and it is not the static PSK \
                     last supplied for it under this identity; supply a new one",
                    aether::error::entry_label("peers", index, &peer.name)
                ),
            ));
        }
        // Refused before anything is written. The orchestrator would not
        // apply such a change anyway, and persisting it here would answer
        // "ok" for a change that is not in force — or, from a body that
        // simply lacks the key, silently drop the tunnel prefix from
        // `network.toml` for the next start (`ADRESSAGE-IPV6.md` §2.5, §5.4).
        new_config
            .check_hot_reload(&running)
            .map_err(|refusal| (StatusCode::CONFLICT, refusal.to_string()))?;
        (
            EditBasis::new(&running, basis),
            pins_to_check(&running, &new_config),
        )
    };
    if let Some(registry) = &s.trust_update {
        for (index, peer) in new_config.peers.iter().enumerate() {
            if !checked.contains(&peer.public_key) {
                continue;
            }
            if let Some(contradiction) = registry.pins_contradiction(peer).await {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "new certificate pins of {} refused: {}",
                        aether::error::entry_label("peers", index, &peer.name),
                        contradiction.remedy()
                    ),
                ));
            }
        }
    }
    // Same reasoning for an address the ruleset compiler refuses — a
    // split-tunnel CIDR, an SSH source: the orchestrator keeps the running
    // configuration, so writing this one would answer "ok" for a change that
    // is not in force, and leave it in the file for the next start.
    ruleset::check_policy(&new_config.firewall_policy()).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            format!("network configuration refused: {error}"),
        )
    })?;
    // The rules the write would refuse it on: a refusal of the body, not a
    // failure of the gateway.
    new_config.validate().and(supplied_shape).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            format!("network configuration refused: {error}"),
        )
    })?;
    apply_network(&s, new_config, basis).await?;
    Ok(Json(CmdResponse::ok()))
}

/// Whether `body` holds a key, and `running` another identity. The bytes are
/// compared, so that the spelling counts for nothing. A gateway without an
/// identity takes the body's; a value that is no key is refused on its shape.
fn names_another_identity(body: &aether::NetworkConfig, running: &aether::NetworkConfig) -> bool {
    let bytes = |config: &aether::NetworkConfig| {
        aether::wg::read_backend_key(config.wg_private_key.expose().trim())
    };
    !running.wg_private_key.is_empty()
        && bytes(body).is_some_and(|supplied| bytes(running) != Some(supplied))
}

/// The peers whose pins `updated` is to be compared with the registry on: those
/// it keeps under other admission pins, and those it adds, since the record of
/// a key outlives its removal.
fn pins_to_check(running: &aether::NetworkConfig, updated: &aether::NetworkConfig) -> Vec<String> {
    updated
        .peers
        .iter()
        .filter(|peer| {
            !running.peers.iter().any(|known| {
                known.public_key == peer.public_key && peer.same_admission_identity(known)
            })
        })
        .map(|peer| peer.public_key.clone())
        .collect()
}

/// Whether the PSK `peer` supplies was held before and is not merely the
/// static one repeated under the same admission identity, which asks for no
/// change.
fn refused_psk(
    epochs: &crate::AdmissionEpochs,
    running: &aether::NetworkConfig,
    peer: &aether::WgPeer,
) -> bool {
    let Some(psk) = &peer.preshared_key else {
        return false;
    };
    let repeated = epochs.is_static_base(&peer.public_key, psk)
        && running.peers.iter().any(|known| {
            known.public_key == peer.public_key && peer.same_admission_identity(known)
        });
    !repeated && epochs.has_held_psk(&peer.public_key, psk)
}

/// Records as held the `preshared_key` the file keeps for a peer the request
/// supplies another PSK for. One written by hand and never applied would
/// otherwise replace the supplied one at the watcher's next reading. Recorded
/// before the write, which is what makes the watcher read the file again.
fn hold_file_psks(
    epochs: &crate::AdmissionEpochs,
    file: &aether::config::NetworkConfigLock,
    updated: &aether::NetworkConfig,
    basis: &aether::PublicationBasis,
) -> aether::Result<()> {
    if basis.supplied_psks.is_empty() {
        return Ok(());
    }
    for (public_key, in_file) in file.file_static_psks(updated)? {
        let replaced = basis.supplied_psks.contains(&public_key)
            && updated.peers.iter().any(|peer| {
                peer.public_key == public_key && peer.preshared_key.as_ref() != Some(&in_file)
            });
        if replaced {
            epochs.record_replaced_psk(&public_key, &in_file, true);
        }
    }
    Ok(())
}

/// Writes `updated` to `network.toml`, under its lock, never below the floors and pins of
/// `running`.
fn persist_over(
    file: &aether::config::NetworkConfigLock,
    running: &aether::NetworkConfig,
    updated: &mut aether::NetworkConfig,
    s: &AppState,
) -> aether::Result<()> {
    updated.adopt_negotiation_trust_from(running);
    if s.dry_run {
        return file.save_for_development(updated);
    }
    match s.feeds.identity_custody() {
        IdentityCustody::Vault => file.save_redacted(updated),
        IdentityCustody::File => file.save_redacted_keeping_identity(updated, true),
        IdentityCustody::Unknown => file.save_redacted_keeping_identity(updated, false),
    }
}

/// Longest wait for the running configuration to match `network.toml`: an API
/// publication is applied at once, an edit by the CLI within the two seconds
/// of the daemon's watcher.
const SETTLE_WAIT: Duration = Duration::from_secs(3);

const SETTLE_POLL: Duration = Duration::from_millis(50);

/// What an edit was built from, read at one instant.
pub(super) struct EditBasis {
    /// The running configuration, without its secrets.
    seen: aether::NetworkConfig,
    publication: aether::PublicationBasis,
}

impl EditBasis {
    pub(super) fn new(
        running: &aether::NetworkConfig,
        publication: aether::PublicationBasis,
    ) -> Self {
        Self {
            seen: running.without_secrets(),
            publication,
        }
    }
}

/// Refuses when `network.toml` holds a change `running` does not: writing over
/// it would undo it, and could readmit a peer just removed (D-81).
fn refuse_unapplied_file(running: &aether::NetworkConfig) -> Result<(), (StatusCode, String)> {
    match aether::NetworkConfig::load_existing() {
        Ok(None) => Ok(()),
        Ok(Some(file)) if file.declares_the_same_as(running) => Ok(()),
        Ok(Some(_)) => Err((
            StatusCode::CONFLICT,
            "network.toml holds a change the gateway has not applied; nothing was written. Try \
             again; if this persists, the journal of heliosd says why the file is not applied"
                .to_string(),
        )),
        Err(_) => Err((
            StatusCode::CONFLICT,
            "network.toml is not usable; nothing was written. The journal of heliosd says why; \
             correct the file, then try again"
                .to_string(),
        )),
    }
}

/// Waits, for at most [`SETTLE_WAIT`], until the running configuration is the
/// one `network.toml` declares. An edit built earlier would be refused by
/// [`apply_network`], although nobody is competing with it.
pub(super) async fn settle(s: &AppState) -> Result<(), (StatusCode, String)> {
    let started = tokio::time::Instant::now();
    loop {
        // Bound first, so that the guard is not held through the pause.
        let settled = refuse_unapplied_file(&*s.network.read().await);
        if settled.is_ok() || started.elapsed() >= SETTLE_WAIT {
            return settled;
        }
        tokio::time::sleep(SETTLE_POLL).await;
    }
}

/// Persists a mutated configuration then forwards it to the orchestrator.
///
/// [`aether::NetworkConfig::save_redacted`] owns the production projection and
/// excludes every runtime secret. An identity no vault holds keeps the text the
/// file carries for it ([`IdentityCustody`]). Dry-run uses the one explicit exception: its
/// disposable WireGuard identity has no TPM vault, so it stays in
/// `network.toml`; peer PSKs remain excluded in both modes.
///
/// The dry-run exception is explicit and cannot otherwise be worked around:
/// without a TPM, the vault doesn't exist and `network.toml` is the **only**
/// place where the gateway's identity can live. Erasing it would make a
/// `--dev` daemon lose its identity on the first peer addition, with no
/// message tying the failure to the admission that caused it.
///
/// The orchestrator, meanwhile, receives the complete configuration: it is
/// the one that brings up the interface and installs the peers.
///
/// The floors and pins of the running configuration are adopted again, and
/// the file written, under one read guard: a commit holds the write guard
/// while it raises a floor in the file, so neither overwrites the other, and
/// `updated`, built before that commit, cannot lower the floor on disk (V5
/// spec §14). The write is synchronous, so no `await` runs under the guard.
///
/// The lock of the file is taken before the guard and off the runtime, as every
/// writer of `network.toml` takes it. Under both, an edit built from a
/// configuration that changed since, running or on disk, is refused with `409`
/// and nothing is written: it would undo a change it did not see.
///
/// The room in the queue is reserved before the lock, so that the publication
/// is sent under it: publications reach the orchestrator in the order the file
/// was written, and no wait for the orchestrator, which takes this lock too,
/// runs under it.
pub(super) async fn apply_network(
    s: &AppState,
    mut updated: aether::NetworkConfig,
    basis: EditBasis,
) -> Result<(), (StatusCode, String)> {
    let room = s.cmd_tx.reserve().await.map_err(|_| unreachable_error())?;
    let file = tokio::task::spawn_blocking(aether::NetworkConfig::lock)
        .await
        .map_err(|e| internal(e.to_string()))?
        .map_err(|e| internal(e.to_string()))?;
    {
        let running = s.network.read().await;
        // The uplinks are compared apart: `declares_the_same_as` leaves them
        // out, for a file that names them as they once were. Here both sides
        // were read from the running configuration.
        if !basis.seen.declares_the_same_as(&running) || basis.seen.wan_ifaces != running.wan_ifaces
        {
            return Err((
                StatusCode::CONFLICT,
                "the network configuration changed while this request was handled; nothing was \
                 written. Try again"
                    .to_string(),
            ));
        }
        refuse_unapplied_file(&running)?;
        // After the refusals: a request that writes nothing records nothing.
        hold_file_psks(&s.admission_epochs, &file, &updated, &basis.publication)
            .map_err(|e| internal(e.to_string()))?;
        persist_over(&file, &running, &mut updated, s).map_err(|e| internal(e.to_string()))?;
    }
    room.send(OrchestratorCmd::LoadNetworkConfig(
        Box::new(updated),
        basis.publication,
    ));
    drop(file);
    Ok(())
}

/// Forgets the revocations `running` no longer waits for. What is left names
/// peers of `running`, so it cannot outgrow it.
fn forget_applied(
    s: &AppState,
    running: &aether::NetworkConfig,
    unapplied: &mut UnappliedRevocations,
) {
    unapplied.retain(|key, epoch| {
        s.admission_epochs.current(key) == *epoch
            && running.peers.iter().any(|peer| peer.public_key == *key)
    });
}

/// Takes the peer named `name` out of `network.toml` and of the running
/// configuration. Returns it, and why the file may get it back if it was
/// written without its lock.
///
/// A revocation is never refused because something changed: it edits the file
/// as it stands, so it undoes no change of another writer, and publishes that
/// file when the gateway can apply it, the running configuration otherwise. No
/// other writer holds it back: past the bound of a kept lock it is written
/// without it. Revocations still exclude each other, and each publication is
/// built and sent in one turn: one sent later never brings back the peer of an
/// earlier one.
pub(super) async fn apply_revocation(
    s: &AppState,
    name: &str,
) -> Result<(aether::WgPeer, Option<String>), (StatusCode, String)> {
    // Bounded: the file is written even when the orchestrator does not answer.
    let room = match tokio::time::timeout(aether::file_lock::LOCK_WAIT, s.cmd_tx.reserve()).await {
        Ok(Ok(room)) => Some(room),
        _ => None,
    };
    let (file, unlocked) = tokio::task::spawn_blocking(aether::NetworkConfig::lock_for_revocation)
        .await
        .map_err(|e| internal(e.to_string()))?;
    let mut turn = s.revocations.lock().await;
    let running = s.network.read().await;
    let mut remaining = running.duplicate();
    let peer = match helios_provisioning::revoke(&mut remaining, name) {
        Ok(peer) => peer,
        // Admitted by the file and not run: not read yet, or refused.
        Err(unknown) => {
            let peer = aether::NetworkConfig::load_existing()
                .ok()
                .flatten()
                .and_then(|mut declared| helios_provisioning::revoke(&mut declared, name).ok())
                .ok_or_else(|| peers::admission_status(unknown))?;
            // Run under another name, if at all.
            remaining
                .peers
                .retain(|known| known.public_key != peer.public_key);
            peer
        }
    };
    forget_applied(s, &running, &mut turn);
    // Those of earlier revocations too: the file may be written from this.
    remaining
        .peers
        .retain(|peer| !turn.contains_key(&peer.public_key));
    let edited = file.remove_peer(name, &peer.public_key);
    if !matches!(edited, Ok(true)) {
        // No file, or one that is not TOML: it is written from the running
        // configuration.
        persist_over(&file, &running, &mut remaining, s).map_err(|e| internal(e.to_string()))?;
    }
    // Recorded once the file is written: a failed revocation takes nothing out.
    turn.insert(
        peer.public_key.clone(),
        s.admission_epochs.current(&peer.public_key),
    );
    match room {
        Some(room) => {
            room.send(revocation_publication(s, &running, &turn));
        }
        None => {
            // Neither the file nor the configuration is held while the
            // orchestrator is waited for.
            drop(running);
            drop(turn);
            drop(file);
            let room = s.cmd_tx.reserve().await.map_err(|_| unreachable_error())?;
            let mut turn = s.revocations.lock().await;
            let running = s.network.read().await;
            forget_applied(s, &running, &mut turn);
            room.send(revocation_publication(s, &running, &turn));
        }
    }
    Ok((peer, unlocked))
}

/// What a revocation publishes: the file if the gateway can apply it,
/// otherwise `running` without the peers the file, if it loads, no longer
/// declares. Without the peers of `unapplied` in both cases.
fn revocation_publication(
    s: &AppState,
    running: &aether::NetworkConfig,
    unapplied: &UnappliedRevocations,
) -> OrchestratorCmd {
    let publication = s.admission_epochs.publication_basis(running, None);
    let declared = aether::NetworkConfig::load_existing().ok().flatten();
    let mut updated = declared
        .as_ref()
        .and_then(|declared| applicable_file(declared, running))
        .unwrap_or_else(|| {
            let mut remaining = running.duplicate();
            if let Some(declared) = &declared {
                remaining.peers.retain(|peer| {
                    declared
                        .peers
                        .iter()
                        .any(|written| written.public_key == peer.public_key)
                });
            }
            remaining
        });
    updated
        .peers
        .retain(|peer| !unapplied.contains_key(&peer.public_key));
    OrchestratorCmd::LoadNetworkConfig(Box::new(updated), publication)
}

/// The configuration `network.toml` declares, with the secrets and uplinks of
/// `running`, if the orchestrator can apply it live.
fn applicable_file(
    declared: &aether::NetworkConfig,
    running: &aether::NetworkConfig,
) -> Option<aether::NetworkConfig> {
    let mut declared = declared.without_secrets();
    declared.wan_ifaces.clone_from(&running.wan_ifaces);
    declared.adopt_runtime_secrets_from(running);
    declared.check_hot_reload(running).ok()?;
    ruleset::check_policy(&declared.firewall_policy()).ok()?;
    Some(declared)
}

fn internal(message: String) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, message)
}

fn unreachable_error() -> (StatusCode, String) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "orchestrator unreachable".to_string(),
    )
}
