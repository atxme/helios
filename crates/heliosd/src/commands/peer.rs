//! Local admission, with console access.
//!
//! Reads, modifies and rewrites `network.toml`, and leaves the console's half
//! of an admission in the certificate registry's inbox for the running daemon
//! to drain.

use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

use aether::{config::NetworkConfigLock, NetworkConfig};
use anyhow::Context;
use tracing::{info, warn};

use crate::process_guards::instance_lock_path;
use crate::{certificates, static_psk};
use crate::{NegotiationMode, PeerCommand};

/// Local admission: reads, modifies and rewrites `network.toml`.
///
/// This command runs in its own process and only knows the file. A running
/// daemon picks the change up on its own — it watches `network.toml`
/// (`orchestrator::spawn_network_config_watcher`) and re-applies it without a
/// restart. Admitting a peer therefore no longer costs the connection of
/// every peer already admitted.
///
/// The secrets are not in the file, and must not be: the daemon restores its
/// sealed private key and its negotiated PSKs from memory when it reloads.
pub(crate) fn peer_command(command: PeerCommand) -> anyhow::Result<()> {
    match command {
        PeerCommand::List => {
            list_peers(&load_network()?);
            Ok(())
        }
        PeerCommand::Add {
            name,
            public_key,
            admin,
            key_negotiation_certificate_sha256,
            key_negotiation_pq_certificate_sha256,
            certificate,
            pq_certificate,
            minimum_mode,
            allow_readmission,
        } => {
            // Read and checked before `network.toml` moves: an admission whose
            // certificates cannot be queued must not leave a peer admitted
            // with no certificate generation.
            let queued = queue_console_admission(
                &helios_provisioning::certificates::CertificateRegistry::path(),
                &name,
                &public_key,
                certificate.as_deref(),
                pq_certificate.as_deref(),
            )?;
            let admission = admit_queued(
                PeerDeclaration {
                    name: &name,
                    public_key: &public_key,
                    admin,
                    tls_pin: key_negotiation_certificate_sha256,
                    pq_pin: key_negotiation_pq_certificate_sha256,
                    minimum_mode,
                },
                queued,
                |network| {
                    // Read under the lock of the file, with the table.
                    let recorded = holds_record(
                        &helios_provisioning::certificates::CertificateRegistry::path(),
                        &public_key,
                    )?;
                    if !allow_readmission
                        && helios_provisioning::returns_removed_key(network, &public_key, recorded)
                    {
                        anyhow::bail!(
                            "this key was removed, or its admission did not finish: pass \
                             --allow-readmission to admit it again"
                        );
                    }
                    Ok(())
                },
            )?;
            let peer = &admission.peer;
            match peer.address_v6 {
                Some(v6) => println!("{}\t{}\t{v6}", peer.name, peer.address),
                None => println!("{}\t{}", peer.name, peer.address),
            }
            match admission.outcome {
                helios_provisioning::AdmissionOutcome::Admitted => info!(
                    "peer admitted — a running heliosd applies it within seconds, without restart"
                ),
                helios_provisioning::AdmissionOutcome::Ipv6Added => info!(
                    "peer already admitted — IPv6 VIP added, IPv4 VIP unchanged; a running \
                     heliosd applies it within seconds"
                ),
                helios_provisioning::AdmissionOutcome::Unchanged => {
                    info!("peer already admitted with this identity — nothing changed")
                }
            }
            Ok(())
        }
        PeerCommand::Remove { name } => peer_remove(&name),
    }
}

/// The fields of one declaration, as a caller states them.
pub(crate) struct PeerDeclaration<'a> {
    pub name: &'a str,
    pub public_key: &'a str,
    pub admin: bool,
    pub tls_pin: Option<String>,
    pub pq_pin: Option<String>,
    pub minimum_mode: Option<NegotiationMode>,
}

/// Admits a peer and queues its leaves for the daemon: the one writer behind
/// `peer add` and the enrolment door (ADR-010).
///
/// `permit` judges the file as loaded under the lock, before anything changes.
pub(crate) fn admit_queued(
    declared: PeerDeclaration<'_>,
    queued: Option<certificates::QueuedAdmission>,
    permit: impl FnOnce(&NetworkConfig) -> anyhow::Result<()>,
) -> anyhow::Result<helios_provisioning::Admission> {
    let PeerDeclaration {
        name, public_key, ..
    } = declared;
    // The leaves say which fingerprints are pinned. A stated one is
    // kept, and refused below when it names another leaf.
    let [tls_pin, pq_pin] = match &queued {
        Some(queued) => {
            certificates::queued_fingerprints(queued)?.map(|fingerprint| Some(fingerprint.to_hex()))
        }
        None => [None, None],
    };
    let key_negotiation_certificate_sha256 = declared.tls_pin.or(tls_pin);
    let key_negotiation_pq_certificate_sha256 = declared.pq_pin.or(pq_pin);
    // `None` only without a PQ identity, which admission refuses before
    // it reads the floor: the fallback names the floor that refusal
    // would have carried, and changes nothing else.
    let minimum_mode = admission_floor(
        declared.minimum_mode,
        key_negotiation_pq_certificate_sha256.is_some(),
    )
    .unwrap_or(aether::key_negotiation::ProtectionMode::MlKem);
    // Held from the load to the write: `peer add` rewrites the whole
    // peer table from what it read.
    let file = NetworkConfig::lock()?;
    let mut network = load_network()?;
    permit(&network)?;
    // No live table here: this process only knows the file, and the
    // data plane belongs to the daemon. The collision view still
    // holds every declared peer, which is what the live table mirrors;
    // what it can miss is a peer just removed from the file that the
    // daemon has not dropped yet, and the daemon's reload of this
    // very file drops it before installing the new one.
    let admission = helios_provisioning::admit_with_key_negotiation(
        &mut network,
        &[],
        name,
        public_key,
        declared.admin,
        key_negotiation_certificate_sha256.as_deref(),
        key_negotiation_pq_certificate_sha256.as_deref(),
        minimum_mode,
    )
    .map_err(|e| anyhow::anyhow!("admission refused: {e}"))?;
    let peer = &admission.peer;
    // Under the spelling the peer table holds, which the daemon looks
    // the queue up by. Checked as the daemon will, before anything is
    // announced or written.
    let queued = queued.map(|mut queued| {
        queued.client_wg_public_key.clone_from(&peer.public_key);
        queued
    });
    if let Some(queued) = &queued {
        check_admissible(queued, peer).context("nothing was changed")?;
    }
    if admission.changed_config() {
        refuse_file_psks(&network)?;
    }
    // Only a first admission queues a certificate generation: a
    // readmitted peer already has one, and queueing it again would
    // replace the registry's renewal state for that peer.
    //
    // Queued before `network.toml` is written: the daemon compares a
    // peer it is about to admit with the record of its key, and the
    // queued admission is what says the record is being replaced.
    let mut new_entry = None;
    if admission.outcome == helios_provisioning::AdmissionOutcome::Admitted {
        if let Some(queued) = queued {
            let registry = helios_provisioning::certificates::CertificateRegistry::path();
            let already = certificates::has_queued_entry(&registry, &queued.client_wg_public_key);
            let path = certificates::queue_admission(&registry, &queued)
                .context("queueing the peer's first certificate generation")?;
            new_entry = (!already).then_some(path);
        }
    }
    if admission.changed_config() {
        if let Err(error) = persist_peer_table(&file, &network) {
            // Recorded later, the queued leaves of a peer not admitted would
            // read as those of a removed key. A write can report a failure
            // once the file is replaced: the file says which happened.
            let unwritten = NetworkConfig::load().is_ok_and(|written| {
                !written
                    .peers
                    .iter()
                    .any(|peer| peer.public_key == admission.peer.public_key)
            });
            if let Some(path) = new_entry.filter(|_| unwritten) {
                let _ = std::fs::remove_file(path);
            }
            return Err(error);
        }
    }
    drop(file);
    Ok(admission)
}

fn list_peers(network: &NetworkConfig) {
    if network.peers.is_empty() {
        println!("no admitted peers");
        return;
    }
    for peer in &network.peers {
        let role = if peer.admin { " [admin]" } else { "" };
        let pq = if peer.preshared_key.is_some() {
            " [PQ]"
        } else {
            ""
        };
        println!(
            "{}\t{}\t{}{role}{pq}",
            peer.name, peer.address, peer.public_key
        );
    }
}

fn load_network() -> anyhow::Result<NetworkConfig> {
    NetworkConfig::load().context("loading the network config")
}

/// Revokes a peer: the file first, the sealed table after.
///
/// Takes no loaded configuration, so that a file refused for an unrelated
/// reason, or a PSK it holds for another peer, never keeps a peer admitted.
pub(crate) fn peer_remove(name: &str) -> anyhow::Result<()> {
    remove_against(name, &LiveHost::system())
}

/// Where the console command looks for the running daemon. It only reads.
struct LiveHost {
    /// Locked by heliosd for as long as it drives the data plane.
    instance_lock: PathBuf,
    /// `/sys/class/net`.
    interfaces: PathBuf,
    /// `/proc/net/if_inet6`.
    if_inet6: PathBuf,
}

impl LiveHost {
    fn system() -> Self {
        Self {
            instance_lock: instance_lock_path(),
            interfaces: "/sys/class/net".into(),
            if_inet6: "/proc/net/if_inet6".into(),
        }
    }
}

/// Whether a heliosd drives the data plane, as its instance lock tells.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Daemon {
    Running,
    Stopped,
    Unknown,
}

impl LiveHost {
    fn daemon(&self) -> Daemon {
        match std::fs::File::open(&self.instance_lock) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Daemon::Stopped,
            Err(_) => Daemon::Unknown,
            // Shared, and released at once: it only asks whether the daemon
            // holds its exclusive one.
            Ok(file) => match file.try_lock_shared() {
                Ok(()) => Daemon::Stopped,
                Err(std::fs::TryLockError::WouldBlock) => Daemon::Running,
                Err(std::fs::TryLockError::Error(_)) => Daemon::Unknown,
            },
        }
    }

    /// The ULA addresses `iface` carries, `None` when it cannot be read.
    fn tunnel_addresses(&self, iface: &str) -> Option<Vec<Ipv6Addr>> {
        // The name comes from the file: never a path.
        if iface.is_empty() || iface.contains('/') || !self.interfaces.join(iface).exists() {
            return None;
        }
        let table = std::fs::read_to_string(&self.if_inet6).ok()?;
        Some(
            table
                .lines()
                .filter_map(|line| {
                    let mut fields = line.split_whitespace();
                    let address = fields.next()?;
                    // Index, prefix length, scope and flags precede the name.
                    (fields.nth(4)? == iface).then_some(())?;
                    u128::from_str_radix(address, 16).ok().map(Ipv6Addr::from)
                })
                .filter(|address| address.octets()[0] == 0xfd)
                .collect(),
        )
    }
}

/// Why a running heliosd keeps `name` admitted although the file, valid at
/// load, no longer declares it: it rejects the whole file, on a value it cannot
/// apply live or on a firewall policy that does not compile.
///
/// This process does not know the running configuration. It replays the policy
/// check and compares the tunnel prefix with what the interface carries; a
/// stopped daemon reads the file at its next start, and nothing is reported.
///
/// **Known limitation**: a success does not prove the daemon applied the file.
/// A prefix that differs on a host without an installed IPv6 address, and a
/// data plane that refuses the new peer table, are not visible from here.
/// Lifting it needs the daemon to acknowledge what it applies.
fn live_refusal(name: &str, host: &LiveHost) -> Option<String> {
    let daemon = host.daemon();
    if daemon == Daemon::Stopped {
        return None;
    }
    let removed = format!("{name} is removed from network.toml");
    let network = match NetworkConfig::load() {
        Ok(network) => network,
        Err(error) => {
            return Some(format!(
                "{removed}, effect not confirmed: the file cannot be read back ({error})"
            ))
        }
    };
    if let Err(error) = helios_firewall::ruleset::check_policy(&network.firewall_policy()) {
        let effect = match daemon {
            Daemon::Running => "the revocation is NOT in effect",
            _ => "effect not confirmed",
        };
        return Some(format!(
            "{removed}, but the firewall policy of the file does not compile ({error}): a \
             running heliosd refuses the whole file, {effect}. Fix that entry, then check for \
             \"applied without restart\" in its log."
        ));
    }
    let Some(addresses) = host.tunnel_addresses(&network.wg_iface) else {
        warn!(
            "effect not confirmed: the tunnel interface cannot be read; check for \
             \"applied without restart\" in the heliosd log"
        );
        return None;
    };
    let declared = network.wg_address_v6.map(|prefix| prefix.gateway());
    let restart = "Restart heliosd to apply the file (systemctl restart heliosd).";
    match declared {
        Some(gateway) if addresses.contains(&gateway) => None,
        Some(_) if !addresses.is_empty() => {
            let effect = match daemon {
                Daemon::Running => "the revocation is NOT in effect",
                _ => "effect not confirmed",
            };
            Some(format!(
                "{removed}, but wg_address_v6 differs from the prefix the tunnel interface \
                 carries: a running heliosd refuses the whole file, {effect}. {restart}"
            ))
        }
        // A prefix still to be applied, or a host on which IPv6 could not be
        // installed: the interface does not tell them apart.
        Some(_) => Some(format!(
            "{removed}, effect not confirmed: the file declares wg_address_v6 and the tunnel \
             interface carries no such address. A running heliosd refuses the whole file if the \
             prefix is new to it. {restart}"
        )),
        None if addresses.is_empty() => None,
        None => Some(format!(
            "{removed}, effect not confirmed: the tunnel interface carries an IPv6 prefix and \
             the file declares no wg_address_v6, which a running heliosd refuses. {restart}"
        )),
    }
}

fn remove_against(name: &str, host: &LiveHost) -> anyhow::Result<()> {
    // Persisted before the table is touched: a file that cannot be written
    // leaves the peer admitted, and its static PSK with it.
    let removal = NetworkConfig::remove_peer_on_disk(name)
        .with_context(|| {
            format!(
                "revocation not applied: network.toml cannot be edited, {} is still admitted",
                name.trim()
            )
        })?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "revocation refused: {}",
                helios_provisioning::AdmissionError::Unknown(name.trim().to_string())
            )
        })?;
    let name = name.trim();
    println!("{} removed", removal.removed.join(", "));
    let identity = &removal.identity;
    let mut failures = Vec::new();
    if let Some(error) = &removal.unlocked {
        failures.push(format!(
            "{name} is removed from network.toml, but it was written without its lock \
             ({error}): the holder may write the peer back. Terminate it, check `peer list`, \
             and remove {name} again if listed."
        ));
    }
    if let Some(refusal) = &removal.still_refused {
        failures.push(format!(
            "{name} is removed from network.toml, but the file is still refused: {refusal}. \
             So the revocation is NOT in effect on a running heliosd: fix the error \
             above, then check for \"applied without restart\" in its log."
        ));
    }
    let refused_live = match &removal.still_refused {
        None => live_refusal(name, host),
        Some(_) => None,
    };
    let in_doubt = refused_live.is_some() || removal.still_refused.is_some();
    failures.extend(refused_live);
    if removal.namesake_remains {
        failures.push(format!(
            "another peer named {name} is still admitted: run `peer remove` again to revoke it"
        ));
    }
    // The peer leaves the table too. Leaving its PSK behind would keep a shared
    // secret alive for an identity nobody admits any more, and would make it
    // slide back onto that public key if it were ever re-admitted. A failure
    // here never undoes the revocation.
    if let Some(public_key) = &removal.public_key {
        let table = static_psk::default_path();
        if !identity.is_empty() {
            // Looked for under the lock: a daemon that holds it may be
            // creating the table from a file that still declared the peer.
            let purged = static_psk::lock(&table).and_then(|held| {
                if static_psk::exists(&table) {
                    static_psk::purge(&held, &table, identity.expose(), |key| key != public_key)
                } else {
                    Ok(Vec::new())
                }
            });
            if matches!(&purged, Ok(dropped) if !dropped.is_empty()) {
                info!("static PSK removed with the peer");
            }
            if let Err(error) = purged {
                failures.push(format!(
                    "{name} is removed from network.toml, but the static PSK table was not \
                     updated ({error}): if it holds an entry for this key, the entry stays. A \
                     running heliosd purges it when it applies the removal, if it can open the \
                     table, and logs \"static PSK of peer {public_key} removed from the sealed \
                     table\". Without that line, no start gives the old PSK to this key once it is \
                     admitted again with `peer add`; a peer written back by hand exactly as it was \
                     cannot be told from the removed one, and gets it. `peer remove` cannot be \
                     run again for a peer that is gone from the file. Helios has no procedure to repair a table that cannot be decrypted or decoded: it can only be \
                     given up, with every static PSK it holds (OPERATOR-TOOLING.md)."
                ));
            }
        } else if table.exists() {
            println!(
                "static PSK table not purged by this command: the gateway identity is \
                 sealed. A running heliosd purges it when it applies the removal, and logs \
                 \"static PSK of peer {public_key} removed from the sealed table\". If heliosd \
                 was stopped, the entry stays, but no start gives it to this key once it is \
                 admitted again with `peer add`: without a new preshared_key in network.toml \
                 before that start, the peer cannot connect until it negotiates a PSK. A peer \
                 written back by hand exactly as it was cannot be told from the removed one, and \
                 gets its old PSK back."
            );
        }
    }
    if !identity.is_empty() {
        warn_plaintext_identity();
    }
    if !in_doubt {
        warn!(
            "the peer will drop at its next handshake; no cryptographic \
             revocation exists (ADR-004)"
        );
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("{}", failures.join("\n")))
    }
}

/// A console write carried the plaintext identity over: say so, and how to end
/// it. Never the key itself.
fn warn_plaintext_identity() {
    warn!(
        "the gateway identity is in the clear in network.toml and this command kept it there. \
         To seal it: run `heliosd provision-tpm` if the TPM vault does not exist yet, start \
         heliosd, which seals the key, then remove the `wg_private_key` line (development mode \
         keeps it by design)"
    );
}

/// Writes the peer table `peer add` edited.
///
/// A plaintext gateway identity (development mode, or a legacy file not yet
/// cleaned) stays in the file as it was read. The projection drops every
/// `preshared_key`, so a file still holding one is refused before any effect:
/// heliosd is what moves it into the sealed table.
fn persist_peer_table(file: &NetworkConfigLock, network: &NetworkConfig) -> anyhow::Result<()> {
    refuse_file_psks(network)?;
    file.save_preserving_legacy_identity(network)
        .context("writing the network configuration")?;
    if !network.wg_private_key.is_empty() {
        warn_plaintext_identity();
    }
    Ok(())
}

/// Refuses a rewrite that would erase a `preshared_key` of the file.
fn refuse_file_psks(network: &NetworkConfig) -> anyhow::Result<()> {
    let holders: Vec<&str> = network
        .peers
        .iter()
        .filter(|peer| {
            peer.preshared_key
                .as_ref()
                .is_some_and(|psk| !psk.is_empty())
        })
        .map(|peer| peer.name.as_str())
        .collect();
    if !holders.is_empty() {
        anyhow::bail!(
            "network.toml still holds a preshared_key for peer(s) {}, and rewriting the file \
             would erase it. Nothing was changed. heliosd moves static PSKs into the sealed \
             table and out of the file when it starts, given its identity and a usable table: \
             restart it, then run this command again. If it reports the static PSK table as \
             unusable, the keys stay in the file and `peer add` stays refused; `peer remove` \
             still works.",
            holders.join(", ")
        );
    }
    Ok(())
}

/// Refuses, as the daemon will, a queued admission it could not record for
/// `peer`. The registry is read as it stands, never written: the daemon owns it.
fn check_admissible(
    queued: &certificates::QueuedAdmission,
    peer: &aether::WgPeer,
) -> anyhow::Result<()> {
    let (key, fingerprints) = certificates::check_queued_leaves(queued, peer)?;
    let path = helios_provisioning::certificates::CertificateRegistry::path();
    if let Some(registry) = helios_provisioning::certificates::CertificateRegistry::read(&path)
        .context("reading the certificate registry")?
    {
        registry.fingerprints_free(&key, &fingerprints)?;
    }
    Ok(())
}

/// Prepares the console's half of an admission into the certificate registry.
///
/// Returns `None` when this gateway has no trust domain: there is nothing to
/// record, and admission keeps working exactly as it did before ADR-008.
///
/// When it does have one, both certificates are required. The registry needs
/// the objects — it verifies signatures made by them — and a peer admitted
/// without them holds no generation, therefore no trust block, therefore a
/// profile that connects and can never renew. That is refused here rather than
/// discovered months later.
fn queue_console_admission(
    registry_path: &Path,
    name: &str,
    public_key: &str,
    certificate: Option<&Path>,
    pq_certificate: Option<&Path>,
) -> anyhow::Result<Option<certificates::QueuedAdmission>> {
    use base64::Engine as _;

    if helios_provisioning::certificates::CertificateRegistry::is_absent(registry_path)
        .with_context(|| format!("inspecting {}", registry_path.display()))?
    {
        return Ok(None);
    }
    let (Some(certificate), Some(pq_certificate)) = (certificate, pq_certificate) else {
        anyhow::bail!(
            "this gateway holds a trust domain, so `peer add` also takes the client's two \
             certificates: --certificate <orion-client-cert.der> --pq-certificate \
             <orion-client-pq-cert.json>. Without them the peer connects but can never renew."
        );
    };
    let encoder = base64::engine::general_purpose::STANDARD;
    let tls =
        std::fs::read(certificate).with_context(|| format!("reading {}", certificate.display()))?;
    let pq = std::fs::read(pq_certificate)
        .with_context(|| format!("reading {}", pq_certificate.display()))?;
    Ok(Some(certificates::QueuedAdmission {
        name: name.to_string(),
        client_wg_public_key: public_key.trim().to_string(),
        tls_certificate: encoder.encode(tls),
        pq_certificate: encoder.encode(pq),
    }))
}

/// Whether this key was admitted: a row in the certificate registry, or an
/// admission the daemon has not recorded yet. A gateway without a trust domain
/// has neither.
fn holds_record(registry_path: &Path, public_key: &str) -> anyhow::Result<bool> {
    let public_key = public_key.trim();
    if certificates::has_queued_entry(registry_path, public_key) {
        return Ok(true);
    }
    let Ok(key) = aether::certificates::encoding::WireGuardKey::parse(public_key) else {
        // Not a key: admission refuses it on its own.
        return Ok(false);
    };
    Ok(
        helios_provisioning::certificates::CertificateRegistry::read(registry_path)
            .with_context(|| format!("reading {}", registry_path.display()))?
            .is_some_and(|registry| registry.peer(&key).is_some()),
    )
}

/// Derives the floor without hiding an explicit operator one.
///
/// `None` is a plain WireGuard peer: no explicit floor and no PQ identity to
/// negotiate with.
fn admission_floor(
    explicit: Option<NegotiationMode>,
    has_pq_certificate: bool,
) -> Option<aether::key_negotiation::ProtectionMode> {
    explicit
        .map(Into::into)
        .or(has_pq_certificate.then_some(aether::key_negotiation::ProtectionMode::MlKem))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether::net::TunnelPrefixV6;
    use base64::Engine as _;

    #[test]
    fn admission_floor_defaults_to_the_strongest_available_identity() {
        use aether::key_negotiation::ProtectionMode;

        assert_eq!(admission_floor(None, false), None);
        assert_eq!(admission_floor(None, true), Some(ProtectionMode::MlKem));
        assert_eq!(
            admission_floor(Some(NegotiationMode::StaticPsk), true),
            Some(ProtectionMode::StaticPsk),
            "an explicit floor must not be replaced by inference"
        );
    }

    #[test]
    fn listing_peers_is_safe_for_empty_and_populated_configuration() {
        list_peers(&NetworkConfig::default());
        let network = NetworkConfig {
            peers: vec![aether::WgPeer {
                name: "portable".into(),
                public_key: "public".into(),
                address: "100.64.1.2/32".into(),
                address_v6: None,
                admin: true,
                preshared_key: Some("secret".into()),
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                minimum_key_negotiation_mode: None,
                admission_id: None,
                persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            }],
            ..NetworkConfig::default()
        };
        list_peers(&network);
    }

    #[test]
    fn admission_without_a_trust_domain_does_not_require_certificates() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let registry = directory.path().join("missing-registry.json");

        let queued = queue_console_admission(&registry, "alice", " public ", None, None)
            .expect("admission without a trust domain");

        assert!(queued.is_none());
    }

    #[test]
    fn trust_domain_refuses_missing_client_certificates_before_admission() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let registry = directory.path().join("registry.json");
        std::fs::write(&registry, b"registry present").expect("create registry marker");

        let error = queue_console_admission(&registry, "alice", "public", None, None)
            .expect_err("both certificate objects are required");

        assert!(error.to_string().contains("trust domain"));
        assert!(error.to_string().contains("--certificate"));
    }

    #[test]
    fn trust_domain_reads_and_encodes_both_client_certificates() {
        use base64::Engine as _;

        let directory = tempfile::tempdir().expect("temporary directory");
        let registry = directory.path().join("registry.json");
        std::fs::write(&registry, b"registry present").expect("create registry marker");
        let tls_path = directory.path().join("client.der");
        let pq_path = directory.path().join("client-pq.json");
        std::fs::write(&tls_path, [0x30, 0x01, 0xff]).expect("write TLS certificate");
        std::fs::write(&pq_path, br#"{"leaf":"pq"}"#).expect("write PQ certificate");

        let queued = queue_console_admission(
            &registry,
            "alice",
            "  public-key  ",
            Some(&tls_path),
            Some(&pq_path),
        )
        .expect("queue certificate material")
        .expect("trust domain creates a queue entry");

        assert_eq!(queued.name, "alice");
        assert_eq!(queued.client_wg_public_key, "public-key");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(queued.tls_certificate)
                .expect("decode TLS bytes"),
            [0x30, 0x01, 0xff]
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(queued.pq_certificate)
                .expect("decode PQ bytes"),
            br#"{"leaf":"pq"}"#
        );
    }

    #[test]
    fn unreadable_tls_certificate_is_reported_with_its_path() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let registry = directory.path().join("registry.json");
        std::fs::write(&registry, b"registry present").expect("create registry marker");
        let missing_tls = directory.path().join("missing-client.der");
        let pq_path = directory.path().join("client-pq.json");
        std::fs::write(&pq_path, b"pq").expect("write PQ certificate");

        let error = queue_console_admission(
            &registry,
            "alice",
            "public",
            Some(&missing_tls),
            Some(&pq_path),
        )
        .expect_err("missing TLS certificate is an admission error");

        assert!(error.to_string().contains("missing-client.der"));
    }

    const ISOLATED_PEER_SCENARIO: &str = "HELIOSD_PEER_COMMAND_SCENARIO";

    /// Runs command scenarios in a child process because all three production
    /// paths are process-wide environment overrides.
    fn run_isolated_scenario(name: &str) -> bool {
        if std::env::var(ISOLATED_PEER_SCENARIO).as_deref() == Ok(name) {
            return false;
        }
        let directory = tempfile::tempdir().expect("temporary directory");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                &format!("commands::peer::tests::{name}"),
                "--nocapture",
            ])
            .env(ISOLATED_PEER_SCENARIO, name)
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .env("HELIOS_IDENTITY_DIR", directory.path().join("identity"))
            .env(
                "HELIOS_CERTIFICATE_REGISTRY",
                directory.path().join("certificates.json"),
            )
            .output()
            .expect("isolated command scenario starts");
        assert!(
            output.status.success(),
            "isolated {name} failed:
{}
{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
            "isolated {name} must execute exactly one test:
{}",
            String::from_utf8_lossy(&output.stdout)
        );
        true
    }

    fn test_fingerprint(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn add_command(
        name: &str,
        public_key: &str,
        certificate: Option<std::path::PathBuf>,
        pq_certificate: Option<std::path::PathBuf>,
    ) -> PeerCommand {
        PeerCommand::Add {
            name: name.into(),
            public_key: public_key.into(),
            admin: false,
            key_negotiation_certificate_sha256: Some(test_fingerprint(0x11)),
            key_negotiation_pq_certificate_sha256: Some(test_fingerprint(0x22)),
            certificate,
            pq_certificate,
            minimum_mode: None,
            allow_readmission: false,
        }
    }

    /// An empty trust domain at `registry_path`.
    fn trust_domain(registry_path: &Path) {
        helios_provisioning::certificates::CertificateRegistry::bootstrap(
            registry_path.to_path_buf(),
            crate::certificates::tests::state(),
        )
        .expect("registry");
    }

    /// A client's two leaves on disk, and their pins.
    struct Leaves {
        tls: std::path::PathBuf,
        pq: std::path::PathBuf,
        tls_pin: String,
        pq_pin: String,
    }

    /// Leaves of the client holding `public_key`, the PQ one changed by `alter`.
    fn client_leaves(
        directory: &Path,
        public_key: &str,
        alter: impl FnOnce(&mut aether::key_negotiation::PqCertificate),
    ) -> Leaves {
        let tls = aether::certificates::test_x509::client_material("orion").leaf;
        let mut pq = crate::key_negotiation::tests::client_pq_certificate();
        pq.wireguard_public_key = public_key.into();
        alter(&mut pq);
        let leaves = Leaves {
            tls: directory.join("client.der"),
            pq: directory.join("client-pq.json"),
            tls_pin: tls.fingerprint().to_hex(),
            pq_pin: pq.fingerprint().expect("pin"),
        };
        std::fs::write(&leaves.tls, tls.as_bytes()).expect("TLS leaf");
        std::fs::write(&leaves.pq, serde_json::to_vec(&pq).expect("json")).expect("PQ leaf");
        leaves
    }

    fn add_with(name: &str, public_key: &str, leaves: &Leaves) -> PeerCommand {
        PeerCommand::Add {
            name: name.into(),
            public_key: public_key.into(),
            admin: false,
            key_negotiation_certificate_sha256: Some(leaves.tls_pin.clone()),
            key_negotiation_pq_certificate_sha256: Some(leaves.pq_pin.clone()),
            certificate: Some(leaves.tls.clone()),
            pq_certificate: Some(leaves.pq.clone()),
            minimum_mode: None,
            allow_readmission: false,
        }
    }

    fn admitted_peer(name: &str, public_key: &str) -> aether::WgPeer {
        aether::WgPeer {
            name: name.into(),
            public_key: public_key.into(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: false,
            preshared_key: None,
            key_negotiation_certificate_sha256: Some(test_fingerprint(0x11)),
            key_negotiation_pq_certificate_sha256: Some(test_fingerprint(0x22)),
            minimum_key_negotiation_mode: Some(aether::key_negotiation::ProtectionMode::MlKem),
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }
    }

    /// The daemon refuses a certificate another record holds: the console
    /// refuses it before it announces the peer.
    #[test]
    fn peer_add_refuses_a_leaf_another_record_holds() {
        if run_isolated_scenario("peer_add_refuses_a_leaf_another_record_holds") {
            return;
        }
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        let directory = registry_path.parent().expect("test registry directory");
        let leaves = client_leaves(directory, &peer_key(34), |_| {});
        let mut state = crate::certificates::tests::state();
        let mut holder = crate::certificates::tests::peer();
        holder.name = "holder".into();
        holder.state.active.tls_certificate_fingerprint =
            aether::certificates::encoding::Fingerprint::parse_hex(&leaves.tls_pin).expect("pin");
        state.peers.insert(peer_key(35), holder);
        helios_provisioning::certificates::CertificateRegistry::bootstrap(
            registry_path.clone(),
            state,
        )
        .expect("registry");

        let error =
            peer_command(add_with("alice", &peer_key(34), &leaves)).expect_err("the leaf is taken");

        assert!(format!("{error:#}").contains("holder"), "{error:#}");
        assert!(!NetworkConfig::path().exists());
        assert!(!directory.join("admissions").exists());
    }

    #[test]
    fn peer_add_refuses_a_registry_it_cannot_read() {
        if run_isolated_scenario("peer_add_refuses_a_registry_it_cannot_read") {
            return;
        }
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        std::fs::write(&registry_path, b"not a registry").expect("damaged registry");
        let directory = registry_path.parent().expect("test registry directory");
        let leaves = client_leaves(directory, &peer_key(36), |_| {});

        let error = peer_command(add_with("alice", &peer_key(36), &leaves))
            .expect_err("the registry cannot be read");

        assert!(
            format!("{error:#}").contains("certificate registry"),
            "{error:#}"
        );
        assert!(!NetworkConfig::path().exists());
        assert!(!directory.join("admissions").exists());
    }

    /// The daemon owns the registry: the console writes nothing in it, not even
    /// the migration of an older document.
    #[test]
    fn peer_add_leaves_a_registry_to_migrate_as_it_was() {
        if run_isolated_scenario("peer_add_leaves_a_registry_to_migrate_as_it_was") {
            return;
        }
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        trust_domain(&registry_path);
        let mut document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&registry_path).expect("registry"))
                .expect("JSON");
        document["astra"]
            .as_object_mut()
            .expect("astra object")
            .remove("astra_policy_fingerprint")
            .expect("a field the migration fills");
        let older = serde_json::to_vec_pretty(&document).expect("JSON");
        std::fs::write(&registry_path, &older).expect("older registry");
        let directory = registry_path.parent().expect("test registry directory");
        let leaves = client_leaves(directory, &peer_key(37), |_| {});

        peer_command(add_with("alice", &peer_key(37), &leaves)).expect("admitted");

        assert_eq!(std::fs::read(&registry_path).expect("registry"), older);
    }

    #[test]
    fn peer_add_persists_ipam_admission_and_the_certificate_inbox_entry() {
        use aether::certificates::encoding::Fingerprint;
        use base64::Engine as _;

        if run_isolated_scenario("peer_add_persists_ipam_admission_and_the_certificate_inbox_entry")
        {
            return;
        }
        let config_path = NetworkConfig::path();
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        trust_domain(&registry_path);
        let directory = registry_path.parent().expect("test registry directory");
        let public_key = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let leaves = client_leaves(directory, &public_key, |_| {});

        peer_command(add_with("alice", &public_key, &leaves)).expect("new peer is admitted");

        let initial_config = std::fs::read(&config_path).expect("first admission persists");
        peer_command(add_with("alice", &public_key, &leaves))
            .expect("unchanged readmission succeeds");
        assert_eq!(
            std::fs::read(&config_path).expect("config after readmission"),
            initial_config,
            "unchanged readmission must not rewrite the persisted peer table"
        );

        let persisted = NetworkConfig::load().expect("persisted configuration loads");
        assert_eq!(persisted.peers.len(), 1);
        let peer = &persisted.peers[0];
        assert_eq!(peer.name, "alice");
        assert_eq!(peer.public_key, public_key);
        assert_eq!(
            peer.address,
            format!(
                "{}/32",
                helios_provisioning::ipam::derive_cgnat_ip(&[9u8; 32], 0)
            )
        );
        assert_eq!(peer.preshared_key, None, "admission never invents a PSK");
        assert_eq!(
            peer.minimum_key_negotiation_mode,
            Some(aether::key_negotiation::ProtectionMode::MlKem)
        );
        let serialized = std::fs::read_to_string(&config_path).expect("public config file");
        assert!(!serialized.contains("preshared_key"));
        assert!(serialized.contains("wg_private_key = \"\""));

        let admission_path = heliosd_admission_path(&registry_path, &public_key);
        let queued: certificates::QueuedAdmission =
            serde_json::from_slice(&std::fs::read(&admission_path).expect("queued admission"))
                .expect("queued admission is valid JSON");
        assert_eq!(queued.name, "alice");
        assert_eq!(queued.client_wg_public_key, public_key);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(queued.tls_certificate)
                .unwrap(),
            std::fs::read(&leaves.tls).expect("TLS leaf")
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(queued.pq_certificate)
                .unwrap(),
            std::fs::read(&leaves.pq).expect("PQ leaf")
        );
        assert_eq!(
            Fingerprint::of(public_key.as_bytes()).to_hex(),
            admission_path.file_stem().unwrap().to_string_lossy()
        );
    }

    /// D-210: a key removed before the daemon recorded it has no row yet.
    #[test]
    fn peer_add_remembers_a_key_whose_admission_is_still_queued() {
        if run_isolated_scenario("peer_add_remembers_a_key_whose_admission_is_still_queued") {
            return;
        }
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        trust_domain(&registry_path);
        let directory = registry_path.parent().expect("test registry directory");
        let public_key = peer_key(39);
        let leaves = client_leaves(directory, &public_key, |_| {});
        peer_command(add_with("alice", &public_key, &leaves)).expect("admitted");
        peer_remove("alice").expect("removed");

        let refusal =
            peer_command(add_with("alice", &public_key, &leaves)).expect_err("removed since");
        assert!(
            refusal.to_string().contains("--allow-readmission"),
            "{refusal}"
        );
    }

    /// The line Orion gives for the first workstation of a domain names the
    /// two leaves and no fingerprint (`admission_command_line`).
    #[test]
    fn peer_add_takes_its_pins_from_the_two_leaves() {
        if run_isolated_scenario("peer_add_takes_its_pins_from_the_two_leaves") {
            return;
        }
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        trust_domain(&registry_path);
        let directory = registry_path.parent().expect("test registry directory");
        let public_key = peer_key(38);
        let leaves = client_leaves(directory, &public_key, |_| {});

        peer_command(PeerCommand::Add {
            name: "alice".into(),
            public_key: public_key.clone(),
            admin: false,
            key_negotiation_certificate_sha256: None,
            key_negotiation_pq_certificate_sha256: None,
            certificate: Some(leaves.tls.clone()),
            pq_certificate: Some(leaves.pq.clone()),
            minimum_mode: Some(NegotiationMode::MlKem),
            allow_readmission: false,
        })
        .expect("the leaves are enough");

        let peer = &NetworkConfig::load().expect("configuration").peers[0];
        assert_eq!(
            peer.key_negotiation_certificate_sha256,
            Some(leaves.tls_pin)
        );
        assert_eq!(
            peer.key_negotiation_pq_certificate_sha256,
            Some(leaves.pq_pin)
        );
        assert!(heliosd_admission_path(&registry_path, &public_key).exists());
    }

    /// The daemon applies `network.toml` as soon as it sees it: the admission
    /// is queued first, or a peer admitted again would be refused under the
    /// record it is about to replace (V5 spec §11.1).
    #[test]
    fn an_admission_that_cannot_be_queued_leaves_the_peer_table_unwritten() {
        if run_isolated_scenario(
            "an_admission_that_cannot_be_queued_leaves_the_peer_table_unwritten",
        ) {
            return;
        }
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        trust_domain(&registry_path);
        let directory = registry_path.parent().expect("test registry directory");
        // Where the inbox would be: nothing can be queued.
        std::fs::write(directory.join("admissions"), b"not a directory").expect("blocker");
        let leaves = client_leaves(directory, &peer_key(31), |_| {});

        let error = peer_command(add_with("alice", &peer_key(31), &leaves))
            .expect_err("the admission cannot be queued");
        assert!(format!("{error:#}").contains("queueing"), "{error:#}");

        assert!(!NetworkConfig::path().exists());
    }

    /// The pins of the arguments are what the gateway accepts and the leaves are
    /// what its registry records: an admission where they differ is refused
    /// before anything is announced, written or queued.
    #[test]
    fn peer_add_refuses_leaves_that_do_not_match_the_admission() {
        if run_isolated_scenario("peer_add_refuses_leaves_that_do_not_match_the_admission") {
            return;
        }
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        trust_domain(&registry_path);
        let directory = registry_path.parent().expect("test registry directory");
        for case in ["TLS pin", "PQ pin", "another key", "empty window"] {
            let public_key = peer_key(32);
            let mut leaves = client_leaves(directory, &public_key, |pq| match case {
                "another key" => pq.wireguard_public_key = peer_key(33),
                "empty window" => pq.not_after_unix = pq.not_before_unix,
                _ => {}
            });
            match case {
                "TLS pin" => leaves.tls_pin = test_fingerprint(0x11),
                "PQ pin" => leaves.pq_pin = test_fingerprint(0x22),
                _ => {}
            }

            peer_command(add_with("alice", &public_key, &leaves)).expect_err(case);

            assert!(!NetworkConfig::path().exists(), "{case}");
            assert!(!directory.join("admissions").exists(), "{case}");
        }
    }

    fn heliosd_admission_path(registry_path: &Path, public_key: &str) -> std::path::PathBuf {
        use aether::certificates::encoding::Fingerprint;
        registry_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("admissions")
            .join(format!(
                "{}.json",
                Fingerprint::of(public_key.as_bytes()).to_hex()
            ))
    }

    #[test]
    fn trust_domain_certificate_read_failure_precedes_admission_persistence() {
        if run_isolated_scenario(
            "trust_domain_certificate_read_failure_precedes_admission_persistence",
        ) {
            return;
        }
        let registry_path = helios_provisioning::certificates::CertificateRegistry::path();
        std::fs::write(&registry_path, b"registry marker").expect("trust domain marker");
        let directory = registry_path.parent().expect("test registry directory");
        let pq_path = directory.join("client-pq.json");
        std::fs::write(&pq_path, b"pq").expect("PQ certificate fixture");
        let public_key = base64::engine::general_purpose::STANDARD.encode([10u8; 32]);

        let error = peer_command(add_command(
            "alice",
            &public_key,
            Some(directory.join("missing-client.der")),
            Some(pq_path),
        ))
        .expect_err("missing trust certificate blocks admission");

        assert!(error.to_string().contains("missing-client.der"));
        assert!(
            !NetworkConfig::path().exists(),
            "a failed certificate read must not persist the peer"
        );
        assert!(
            !registry_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("admissions")
                .exists(),
            "no admission is queued when certificate reads fail"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_registry_link_still_requires_the_client_certificates() {
        let directory = tempfile::tempdir().expect("temp dir");
        let registry_path = directory.path().join("certificates.json");
        std::os::unix::fs::symlink(directory.path().join("missing.json"), &registry_path)
            .expect("link");

        let refused = queue_console_admission(&registry_path, "alice", "key", None, None);

        assert!(
            refused.is_err(),
            "a dangling link is not an absent registry"
        );
    }

    /// Without its registry the gateway would admit a peer that can never
    /// renew, as if it had no trust domain (ECA-54).
    #[test]
    fn a_deleted_registry_refuses_an_admission_and_says_which_file_is_gone() {
        let directory = tempfile::tempdir().expect("temp dir");
        let registry_path = directory.path().join("certificates.json");
        std::fs::write(directory.path().join("certificates.json.witness"), b"").expect("witness");

        let Err(refused) = queue_console_admission(&registry_path, "alice", "key", None, None)
        else {
            panic!("a deleted registry is not an absent one");
        };

        let message = format!("{refused:#}");
        assert!(message.contains("it is gone"), "{message}");
    }

    #[test]
    fn duplicate_name_refusal_leaves_the_persisted_peer_table_unchanged() {
        if run_isolated_scenario("duplicate_name_refusal_leaves_the_persisted_peer_table_unchanged")
        {
            return;
        }
        let first_key = base64::engine::general_purpose::STANDARD.encode([11u8; 32]);
        let second_key = base64::engine::general_purpose::STANDARD.encode([12u8; 32]);
        let network = NetworkConfig {
            peers: vec![admitted_peer("alice", &first_key)],
            ..NetworkConfig::default()
        };
        network.save().expect("initial peer table");
        let before = std::fs::read(NetworkConfig::path()).expect("saved table");

        let error = peer_command(add_command("alice", &second_key, None, None))
            .expect_err("a name cannot be rebound to another WireGuard key");

        assert!(error.to_string().contains("already admitted"), "{error:#}");
        assert_eq!(std::fs::read(NetworkConfig::path()).unwrap(), before);
        let persisted = NetworkConfig::load().expect("original table remains valid");
        assert_eq!(persisted.peers.len(), 1);
        assert_eq!(persisted.peers[0].public_key, first_key);
    }

    #[test]
    fn peer_remove_persists_revocation_and_unknown_names_are_noops() {
        if run_isolated_scenario("peer_remove_persists_revocation_and_unknown_names_are_noops") {
            return;
        }
        let public_key = base64::engine::general_purpose::STANDARD.encode([13u8; 32]);
        let network = NetworkConfig {
            peers: vec![admitted_peer("alice", &public_key)],
            ..NetworkConfig::default()
        };
        network.save().expect("initial peer table");

        peer_command(PeerCommand::Remove {
            name: "alice".into(),
        })
        .expect("known peer is revoked");
        assert!(NetworkConfig::load().unwrap().peers.is_empty());
        let after_remove = std::fs::read(NetworkConfig::path()).unwrap();

        let error = peer_command(PeerCommand::Remove {
            name: "unknown".into(),
        })
        .expect_err("unknown peer removal must be refused");
        assert!(error.to_string().contains("unknown"));
        assert_eq!(std::fs::read(NetworkConfig::path()).unwrap(), after_remove);
    }

    const LEGACY_PSK: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    fn legacy_identity() -> String {
        base64::engine::general_purpose::STANDARD.encode([3u8; 32])
    }

    fn peer_key(byte: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    }

    /// `alice` and `bob` behind a plaintext gateway identity, each with an
    /// entry in the sealed table.
    fn seed_legacy_gateway() {
        // Fingerprints of their own, so that `add_command` can admit a third.
        let mut alice = admitted_peer("alice", &peer_key(21));
        alice.key_negotiation_certificate_sha256 = Some(test_fingerprint(0x55));
        alice.key_negotiation_pq_certificate_sha256 = Some(test_fingerprint(0x66));
        let mut bob = admitted_peer("bob", &peer_key(22));
        bob.address = "100.64.1.3/32".into();
        bob.key_negotiation_certificate_sha256 = Some(test_fingerprint(0x33));
        bob.key_negotiation_pq_certificate_sha256 = Some(test_fingerprint(0x44));
        let network = NetworkConfig {
            wg_private_key: legacy_identity().into(),
            peers: vec![alice, bob],
            ..NetworkConfig::default()
        };
        network.save_for_development().expect("seed network.toml");
        let mut table = static_psk::StaticPskMap::default();
        table.insert(peer_key(21), LEGACY_PSK.into());
        table.insert(peer_key(22), LEGACY_PSK.into());
        static_psk::store(&static_psk::default_path(), &legacy_identity(), &table)
            .expect("seed the sealed table");
    }

    fn table_peers() -> Vec<String> {
        static_psk::load(&static_psk::default_path(), &legacy_identity())
            .expect("sealed table opens")
            .peers()
            .map(str::to_string)
            .collect()
    }

    fn remove(name: &str) -> PeerCommand {
        PeerCommand::Remove { name: name.into() }
    }

    fn edit_file(edit: impl FnOnce(String) -> String) -> String {
        let path = NetworkConfig::path();
        let file = edit(std::fs::read_to_string(&path).expect("seeded file"));
        std::fs::write(&path, &file).expect("operator edit");
        file
    }

    fn psk_of<'a>(network: &'a NetworkConfig, name: &str) -> Option<&'a str> {
        network
            .peers
            .iter()
            .find(|peer| peer.name == name)
            .and_then(|peer| peer.preshared_key.as_ref())
            .map(aether::SecretString::expose)
    }

    /// A malformed public key, in the removed entry or in another one, never
    /// holds a revocation back (D-92), while an admission refuses to write a
    /// file that would still not load (D-108).
    #[test]
    fn peer_remove_succeeds_beside_a_malformed_public_key() {
        if run_isolated_scenario("peer_remove_succeeds_beside_a_malformed_public_key") {
            return;
        }
        seed_legacy_gateway();
        let edited = edit_file(|file| {
            file.replace(&peer_key(21), "malformed-alice")
                .replace(&peer_key(22), "malformed-bob")
        });

        let refused = peer_command(add_command("carol", &peer_key(23), None, None))
            .expect_err("the file does not load");
        assert!(format!("{refused:#}").contains("public_key"), "{refused:#}");
        assert_eq!(
            std::fs::read_to_string(NetworkConfig::path()).expect("file"),
            edited
        );

        // Written, and said not to be live: the file still does not load.
        let reported = peer_command(remove("alice")).expect_err("bob is still malformed");
        assert!(
            format!("{reported:#}").contains("alice is removed from network.toml"),
            "{reported:#}"
        );
        let file = std::fs::read_to_string(NetworkConfig::path()).expect("file");
        assert!(!file.contains("malformed-alice"), "{file}");
        assert!(file.contains("malformed-bob"), "{file}");

        peer_command(remove("bob")).expect("revocation succeeds");
        let persisted = NetworkConfig::load().expect("the repaired file loads");
        assert!(persisted.peers.is_empty());
    }

    #[test]
    fn peer_remove_with_a_plaintext_identity_keeps_it_and_purges_the_table() {
        if run_isolated_scenario(
            "peer_remove_with_a_plaintext_identity_keeps_it_and_purges_the_table",
        ) {
            return;
        }
        seed_legacy_gateway();
        // A PSK the file still holds for the removed peer goes with it, and
        // the one it holds for another stays.
        edit_file(|file| {
            let file = file.replacen(
                "name = \"alice\"\n",
                &format!("name = \"alice\"\npreshared_key = \"{LEGACY_PSK}\"\n"),
                1,
            );
            format!("{file}preshared_key = \"{LEGACY_PSK}\"\n")
        });

        peer_command(remove("alice")).expect("revocation succeeds");

        let persisted = NetworkConfig::load().expect("rewritten file loads");
        assert_eq!(persisted.peers.len(), 1);
        assert_eq!(persisted.peers[0].name, "bob");
        assert_eq!(psk_of(&persisted, "bob"), Some(LEGACY_PSK));
        assert_eq!(persisted.wg_private_key.expose(), legacy_identity());
        assert_eq!(table_peers(), [peer_key(22)]);
    }

    #[test]
    fn peer_add_with_a_plaintext_identity_keeps_it() {
        if run_isolated_scenario("peer_add_with_a_plaintext_identity_keeps_it") {
            return;
        }
        seed_legacy_gateway();

        peer_command(add_command("carol", &peer_key(23), None, None)).expect("admission succeeds");

        let persisted = NetworkConfig::load().expect("rewritten file loads");
        assert_eq!(persisted.peers.len(), 3);
        assert_eq!(persisted.wg_private_key.expose(), legacy_identity());
    }

    #[test]
    fn peer_remove_purges_nothing_when_the_file_cannot_be_written() {
        if run_isolated_scenario("peer_remove_purges_nothing_when_the_file_cannot_be_written") {
            return;
        }
        seed_legacy_gateway();
        // A non-empty directory in place of the file: the rename fails.
        let path = NetworkConfig::path();
        std::fs::remove_file(&path).expect("drop the seeded file");
        std::fs::create_dir_all(path.join("occupied")).expect("block the path");

        let error = peer_command(remove("alice")).expect_err("nothing can be written");

        assert!(
            format!("{error:#}").contains("revocation not applied"),
            "{error:#}"
        );
        assert_eq!(table_peers(), [peer_key(21), peer_key(22)]);
    }

    #[test]
    fn peer_remove_stands_and_fails_when_the_table_cannot_be_purged() {
        if run_isolated_scenario("peer_remove_stands_and_fails_when_the_table_cannot_be_purged") {
            return;
        }
        seed_legacy_gateway();
        std::fs::write(static_psk::default_path(), b"damaged").expect("damage the table");

        let error = peer_command(remove("alice")).expect_err("the purge failed");

        let message = format!("{error:#}");
        for expected in [
            "alice is removed from network.toml",
            "static PSK table",
            "`peer remove` cannot be run again",
            "no start gives the old PSK to this key once it is admitted again",
            "no procedure to repair a table that cannot be decrypted or decoded",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert!(!message.contains(&legacy_identity()), "{message}");
        let persisted = NetworkConfig::load().expect("rewritten file loads");
        assert_eq!(persisted.peers.len(), 1);
        assert_eq!(persisted.peers[0].name, "bob");
    }

    #[test]
    fn a_preshared_key_left_in_the_file_refuses_an_admission_without_effect() {
        if run_isolated_scenario(
            "a_preshared_key_left_in_the_file_refuses_an_admission_without_effect",
        ) {
            return;
        }
        seed_legacy_gateway();
        let file = edit_file(|file| format!("{file}preshared_key = \"{LEGACY_PSK}\"\n"));

        let error = peer_command(add_command("carol", &peer_key(23), None, None))
            .expect_err("rewriting would erase the PSK of bob");

        let message = format!("{error:#}");
        for expected in ["preshared_key", "bob", "Nothing was changed", "unusable"] {
            assert!(message.contains(expected), "{message}");
        }
        assert!(!message.contains(LEGACY_PSK), "{message}");
        assert_eq!(
            std::fs::read_to_string(NetworkConfig::path()).expect("file"),
            file
        );
        assert_eq!(table_peers(), [peer_key(21), peer_key(22)]);
    }

    /// A table that cannot be read keeps the PSKs of the file there for good:
    /// they must not hold back a revocation.
    #[test]
    fn peer_remove_is_not_blocked_by_the_psk_of_another_peer() {
        if run_isolated_scenario("peer_remove_is_not_blocked_by_the_psk_of_another_peer") {
            return;
        }
        seed_legacy_gateway();
        edit_file(|file| format!("{file}preshared_key = \"{LEGACY_PSK}\"\n"));
        std::fs::write(static_psk::default_path(), b"damaged").expect("damage the table");

        let error = peer_command(remove("alice")).expect_err("the purge failed");

        assert!(
            format!("{error:#}").contains("static PSK table"),
            "{error:#}"
        );
        let persisted = NetworkConfig::load().expect("rewritten file loads");
        assert_eq!(persisted.peers.len(), 1);
        assert_eq!(psk_of(&persisted, "bob"), Some(LEGACY_PSK));
        assert_eq!(persisted.wg_private_key.expose(), legacy_identity());
    }

    #[test]
    fn peer_remove_takes_the_peer_out_of_a_file_refused_for_another_reason() {
        if run_isolated_scenario(
            "peer_remove_takes_the_peer_out_of_a_file_refused_for_another_reason",
        ) {
            return;
        }
        seed_legacy_gateway();
        edit_file(|file| format!("key_negotiation_port = 0\n{file}"));

        let error = peer_command(remove("alice")).expect_err("the file is still refused");

        let message = format!("{error:#}");
        for expected in [
            "alice is removed from network.toml",
            "still refused",
            "key_negotiation_port",
            "the revocation is NOT in effect on a running heliosd",
            "applied without restart",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        let file = std::fs::read_to_string(NetworkConfig::path()).expect("file");
        assert!(!file.contains(&peer_key(21)), "{file}");
        assert!(file.contains(&peer_key(22)), "{file}");
        assert_eq!(table_peers(), [peer_key(22)]);
    }

    /// The revocation never waits for the table: a writer that keeps the table
    /// only keeps the purge from happening, and the command says so (D-98).
    #[test]
    fn peer_remove_leaves_a_locked_table_alone() {
        if run_isolated_scenario("peer_remove_leaves_a_locked_table_alone") {
            return;
        }
        seed_legacy_gateway();
        let mut name = static_psk::default_path().into_os_string();
        name.push(".lock");
        let held = std::fs::File::create(name).expect("lock file");
        held.try_lock().expect("free");
        let before = std::fs::read(static_psk::default_path()).expect("table");

        let error = peer_command(remove("alice")).expect_err("the table cannot be purged");

        let message = format!("{error:#}");
        assert!(
            message.contains("static PSK table was not updated"),
            "{message}"
        );
        assert_eq!(peers_on_disk().len(), 1, "revoked all the same");
        assert_eq!(
            std::fs::read(static_psk::default_path()).expect("table"),
            before
        );
    }

    /// A daemon adopting the static PSKs holds the table's lock before the
    /// table exists: a removal made then must still purge it (D-107).
    #[test]
    fn peer_remove_purges_a_table_being_created() {
        if run_isolated_scenario("peer_remove_purges_a_table_being_created") {
            return;
        }
        seed_legacy_gateway();
        let table = static_psk::default_path();
        let sealed = static_psk::load(&table, &legacy_identity()).expect("table");
        std::fs::remove_file(&table).expect("not created yet");
        let adoption = static_psk::lock(&table).expect("the adoption holds the lock");

        let removal = std::thread::spawn(|| peer_command(remove("alice")));
        std::thread::sleep(std::time::Duration::from_millis(500));
        static_psk::store(&table, &legacy_identity(), &sealed).expect("the adoption writes");
        drop(adoption);
        removal
            .join()
            .expect("removal thread")
            .expect("revocation succeeds");

        assert_eq!(table_peers(), [peer_key(22)]);
    }

    /// `peer add` rewrites the whole peer table: what it writes is built from
    /// the file as it stands once no other writer holds it (D-96).
    #[test]
    fn peer_add_waits_for_the_writer_that_holds_the_file() {
        if run_isolated_scenario("peer_add_waits_for_the_writer_that_holds_the_file") {
            return;
        }
        let mut network = NetworkConfig::default();
        let mut alice = admitted_peer("alice", &peer_key(21));
        alice.key_negotiation_certificate_sha256 = Some(test_fingerprint(0x33));
        alice.key_negotiation_pq_certificate_sha256 = Some(test_fingerprint(0x44));
        network.peers.push(alice);
        network.save().expect("initial peer table");
        let mut name = NetworkConfig::path().into_os_string();
        name.push(".lock");
        let held = std::fs::File::create(name).expect("lock file");
        held.try_lock().expect("free");

        let add =
            std::thread::spawn(|| peer_command(add_command("carol", &peer_key(23), None, None)));
        std::thread::sleep(std::time::Duration::from_millis(200));
        // The holder revokes alice.
        std::fs::write(NetworkConfig::path(), "").expect("the holder's write");
        drop(held);
        add.join().expect("thread").expect("admission");

        assert_eq!(peers_on_disk(), [("carol".to_string(), peer_key(23))]);
    }

    /// The revocation is applied, and the command fails to say the holder of
    /// the lock may undo it.
    #[test]
    fn peer_remove_revokes_past_a_kept_file_lock_and_says_so() {
        if run_isolated_scenario("peer_remove_revokes_past_a_kept_file_lock_and_says_so") {
            return;
        }
        seed_legacy_gateway();
        let mut name = NetworkConfig::path().into_os_string();
        name.push(".lock");
        let held = std::fs::File::create(name).expect("lock file");
        held.try_lock().expect("free");

        let error = peer_command(remove("alice")).expect_err("the lock was not taken");

        let message = format!("{error:#}");
        for expected in [
            "alice is removed from network.toml, but it was written without its lock",
            "the holder may write the peer back",
            "remove alice again if listed",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert_eq!(peers_on_disk(), [("bob".to_string(), peer_key(22))]);
        assert_eq!(table_peers(), [peer_key(22)]);
    }

    #[test]
    fn peer_remove_leaves_a_file_that_is_not_toml_as_it_was() {
        if run_isolated_scenario("peer_remove_leaves_a_file_that_is_not_toml_as_it_was") {
            return;
        }
        seed_legacy_gateway();
        let file = edit_file(|file| format!("{file}preshared_key = \"SECRET-SENTINEL\n"));

        let error = peer_command(remove("alice")).expect_err("nothing can be edited");

        let message = format!("{error:#}");
        for expected in [
            "revocation not applied: network.toml cannot be edited",
            "alice is still admitted",
            "TOML parse error at line",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert!(!message.contains("SENTINEL"), "{message}");
        assert_eq!(
            std::fs::read_to_string(NetworkConfig::path()).expect("file"),
            file
        );
        assert_eq!(table_peers(), [peer_key(21), peer_key(22)]);
    }

    /// A host under a temporary directory, and the lock a daemon would hold.
    struct Bench {
        directory: tempfile::TempDir,
        held: Option<std::fs::File>,
    }

    impl Bench {
        fn new() -> Self {
            Self {
                directory: tempfile::tempdir().expect("temporary directory"),
                held: None,
            }
        }

        fn host(&self) -> LiveHost {
            LiveHost {
                instance_lock: self.directory.path().join("heliosd.lock"),
                interfaces: self.directory.path().join("net"),
                if_inet6: self.directory.path().join("if_inet6"),
            }
        }

        fn running(mut self) -> Self {
            let file = std::fs::File::create(self.host().instance_lock).expect("lock file");
            file.try_lock().expect("free");
            self.held = Some(file);
            self
        }

        /// The tunnel interface, carrying `addresses`.
        fn interface(self, addresses: &[Ipv6Addr]) -> Self {
            std::fs::create_dir_all(self.host().interfaces.join("helios0")).expect("interface");
            let table: String = addresses
                .iter()
                .map(|address| {
                    format!(
                        "{:032x} 07 40 00 80   helios0\n",
                        u128::from_be_bytes(address.octets())
                    )
                })
                .collect();
            std::fs::write(self.host().if_inet6, table).expect("address table");
            self
        }
    }

    fn prefix(last: u8) -> TunnelPrefixV6 {
        TunnelPrefixV6::from_global_id([0x12, 0x34, 0x56, 0x78, last])
    }

    /// The gateway with `file`'s prefix written in `network.toml`.
    fn seed_with_prefix(file: Option<TunnelPrefixV6>) {
        seed_legacy_gateway();
        if let Some(prefix) = file {
            edit_file(|text| format!("wg_address_v6 = \"{prefix}\"\n{text}"));
        }
    }

    fn alice_is_gone() {
        assert_eq!(peers_on_disk(), [("bob".to_string(), peer_key(22))]);
        assert_eq!(table_peers(), [peer_key(22)]);
    }

    fn refusal_of(bench: &Bench) -> String {
        let error = remove_against("alice", &bench.host()).expect_err("not in effect");
        alice_is_gone();
        format!("{error:#}")
    }

    /// D-100: the file is valid, but the running daemon rejects the whole of
    /// it, and keeps the peer admitted.
    #[test]
    fn peer_remove_reports_a_prefix_change_the_running_daemon_refuses() {
        if run_isolated_scenario("peer_remove_reports_a_prefix_change_the_running_daemon_refuses") {
            return;
        }
        seed_with_prefix(Some(prefix(2)));
        let bench = Bench::new().running().interface(&[prefix(1).gateway()]);
        let message = refusal_of(&bench);
        for expected in ["NOT in effect", "wg_address_v6", "restart"] {
            assert!(message.contains(expected), "{message}");
        }
    }

    #[test]
    fn peer_remove_reports_a_policy_the_running_daemon_refuses() {
        if run_isolated_scenario("peer_remove_reports_a_policy_the_running_daemon_refuses") {
            return;
        }
        seed_legacy_gateway();
        edit_file(|text| {
            assert!(text.contains("split_tunnel_cidrs = []"), "{text}");
            text.replace(
                "split_tunnel_cidrs = []",
                "split_tunnel_cidrs = [\"nope/99\"]",
            )
        });
        let bench = Bench::new().running().interface(&[]);
        let message = refusal_of(&bench);
        for expected in ["NOT in effect", "split_tunnel_cidrs[0]"] {
            assert!(message.contains(expected), "{message}");
        }
    }

    #[test]
    fn peer_remove_reports_a_prefix_removed_from_the_file() {
        if run_isolated_scenario("peer_remove_reports_a_prefix_removed_from_the_file") {
            return;
        }
        seed_with_prefix(None);
        let bench = Bench::new().running().interface(&[prefix(1).gateway()]);
        let message = refusal_of(&bench);
        assert!(message.contains("effect not confirmed"), "{message}");
    }

    #[test]
    fn peer_remove_does_not_confirm_a_prefix_the_interface_lacks() {
        if run_isolated_scenario("peer_remove_does_not_confirm_a_prefix_the_interface_lacks") {
            return;
        }
        seed_with_prefix(Some(prefix(1)));
        let bench = Bench::new().running().interface(&[]);
        let message = refusal_of(&bench);
        assert!(message.contains("effect not confirmed"), "{message}");
    }

    /// The daemon cannot be told from stopped: a mismatch is not dismissed.
    #[test]
    fn peer_remove_does_not_dismiss_a_mismatch_when_the_lock_cannot_be_read() {
        if run_isolated_scenario(
            "peer_remove_does_not_dismiss_a_mismatch_when_the_lock_cannot_be_read",
        ) {
            return;
        }
        seed_with_prefix(Some(prefix(2)));
        let bench = Bench::new().interface(&[prefix(1).gateway()]);
        let mut host = bench.host();
        // Below a file: neither present nor absent can be established.
        host.instance_lock = bench.host().if_inet6.join("heliosd.lock");
        let error = remove_against("alice", &host).expect_err("not in effect");
        alice_is_gone();
        let message = format!("{error:#}");
        assert!(message.contains("effect not confirmed"), "{message}");
    }

    #[test]
    fn peer_remove_succeeds_when_the_interface_agrees_with_the_file() {
        if run_isolated_scenario("peer_remove_succeeds_when_the_interface_agrees_with_the_file") {
            return;
        }
        seed_with_prefix(Some(prefix(1)));
        let bench = Bench::new().running().interface(&[prefix(1).gateway()]);
        remove_against("alice", &bench.host()).expect("nothing is refused");
        alice_is_gone();
    }

    #[test]
    fn peer_remove_succeeds_on_a_stopped_daemon_whatever_the_interface() {
        if run_isolated_scenario("peer_remove_succeeds_on_a_stopped_daemon_whatever_the_interface")
        {
            return;
        }
        seed_with_prefix(Some(prefix(2)));
        let bench = Bench::new().interface(&[prefix(1).gateway()]);
        // A lock file left by a daemon that stopped is free.
        std::fs::write(bench.host().instance_lock, "").expect("stale lock file");
        remove_against("alice", &bench.host()).expect("applies at the next start");
        alice_is_gone();
    }

    /// Nothing to compare with: nothing is claimed either way.
    #[test]
    fn peer_remove_claims_no_refusal_without_an_interface_to_read() {
        if run_isolated_scenario("peer_remove_claims_no_refusal_without_an_interface_to_read") {
            return;
        }
        seed_with_prefix(Some(prefix(1)));
        let bench = Bench::new().running();
        remove_against("alice", &bench.host()).expect("no refusal is established");
        alice_is_gone();
    }

    fn peers_on_disk() -> Vec<(String, String)> {
        NetworkConfig::load()
            .expect("rewritten file loads")
            .peers
            .into_iter()
            .map(|peer| (peer.name, peer.public_key))
            .collect()
    }

    #[test]
    fn peer_remove_matches_the_whole_name_only() {
        if run_isolated_scenario("peer_remove_matches_the_whole_name_only") {
            return;
        }
        seed_legacy_gateway();
        edit_file(|file| file.replace("name = \"bob\"", "name = \"al\""));

        peer_command(remove("al")).expect("revocation succeeds");

        assert_eq!(peers_on_disk(), [("alice".to_string(), peer_key(21))]);
    }

    #[test]
    fn peer_remove_takes_every_entry_of_the_key_it_revokes() {
        if run_isolated_scenario("peer_remove_takes_every_entry_of_the_key_it_revokes") {
            return;
        }
        seed_legacy_gateway();
        edit_file(|file| file.replace(&peer_key(22), &peer_key(21)));

        peer_command(remove("alice")).expect("revocation succeeds");

        assert_eq!(peers_on_disk(), []);
    }

    #[test]
    fn peer_remove_does_not_take_an_empty_key_for_an_identity() {
        if run_isolated_scenario("peer_remove_does_not_take_an_empty_key_for_an_identity") {
            return;
        }
        seed_legacy_gateway();
        edit_file(|file| file.replace(&peer_key(21), "").replace(&peer_key(22), ""));

        // Whether the file is accepted afterwards is not the point here.
        let _ = peer_command(remove("alice"));

        let file = std::fs::read_to_string(NetworkConfig::path()).expect("file");
        assert!(!file.contains("name = \"alice\""), "{file}");
        assert!(file.contains("name = \"bob\""), "{file}");
    }

    #[test]
    fn peer_remove_fails_while_a_namesake_stays_admitted() {
        if run_isolated_scenario("peer_remove_fails_while_a_namesake_stays_admitted") {
            return;
        }
        seed_legacy_gateway();
        edit_file(|file| file.replace("name = \"bob\"", "name = \"alice\""));

        let error = peer_command(remove("alice")).expect_err("a namesake is left");

        let message = format!("{error:#}");
        assert!(
            message.contains("another peer named alice is still admitted"),
            "{message}"
        );
        assert_eq!(peers_on_disk(), [("alice".to_string(), peer_key(22))]);
        peer_command(remove("alice")).expect("the namesake goes too");
        assert_eq!(peers_on_disk(), []);
    }

    #[test]
    fn unreadable_pq_certificate_is_reported_with_its_path() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let registry = directory.path().join("registry.json");
        std::fs::write(&registry, b"registry present").expect("create registry marker");
        let tls_path = directory.path().join("client.der");
        let missing_pq = directory.path().join("missing-client-pq.json");
        std::fs::write(&tls_path, b"tls").expect("write TLS certificate");

        let error = queue_console_admission(
            &registry,
            "alice",
            "public",
            Some(&tls_path),
            Some(&missing_pq),
        )
        .expect_err("missing PQ certificate is an admission error");

        assert!(error.to_string().contains("missing-client-pq.json"));
    }
}
