//! The admission inbox, and the first generation of an admitted peer.

use super::*;
use std::path::Path;

/// One admission, as the console leaves it for the daemon.
///
/// # Why an inbox and not a direct write
///
/// `heliosd peer add` runs in another process, and the daemon holds the
/// registry **in memory**: a second writer would either be overwritten at the
/// daemon's next persist, or would overwrite a staging in flight. So the
/// console writes what it knows — the two public leaves — and the daemon, which
/// is the single owner, performs the admission. It is the same shape as
/// `network.toml` being watched rather than pushed, and for the same reason.
///
/// Everything here is public. A file left behind by a daemon that was not
/// running is drained at its next start, which is what makes an offline
/// `peer add` followed by a boot equivalent to an online one.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueuedAdmission {
    pub name: String,
    pub client_wg_public_key: String,
    /// The TLS leaf, DER in base64.
    pub tls_certificate: String,
    /// The PQ leaf, its JSON document in base64.
    pub pq_certificate: String,
}

impl QueuedAdmission {
    /// The two leaves, decoded here rather than by the console: the daemon is
    /// the end that will have to authenticate them, so it is the end that
    /// decides whether they are readable at all.
    pub(super) fn certificates(
        &self,
    ) -> Result<(
        aether::certificates::encoding::DerCertificate,
        aether::key_negotiation::PqCertificate,
    )> {
        use base64::Engine as _;

        let decoder = base64::engine::general_purpose::STANDARD;
        let tls = aether::certificates::encoding::DerCertificate::new(
            decoder
                .decode(self.tls_certificate.trim())
                .context("the TLS certificate is not base64")?,
        )
        .map_err(|error| anyhow::anyhow!("the TLS certificate is refused: {error}"))?;
        let pq = serde_json::from_slice(
            &decoder
                .decode(self.pq_certificate.trim())
                .context("the PQ certificate is not base64")?,
        )
        .context("the PQ certificate is not a JSON document")?;
        Ok((tls, pq))
    }
}

/// Where the console leaves admissions for the daemon.
///
/// Beside the registry rather than at a fixed path, so a test — and a
/// `--dev` daemon — keeps both in the same disposable directory.
pub fn admission_inbox(registry_path: &std::path::Path) -> PathBuf {
    registry_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("admissions")
}

/// Leaves one admission for the daemon to record.
///
/// Named by the peer's WireGuard key, so a re-run of the same admission
/// replaces its own file instead of queueing a second one.
pub fn queue_admission(
    registry_path: &std::path::Path,
    admission: &QueuedAdmission,
) -> Result<PathBuf> {
    let directory = admission_inbox(registry_path);
    aether::private_file::create_private_dir(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    let path = admission_file(registry_path, &admission.client_wg_public_key);
    let encoded = serde_json::to_vec_pretty(admission).context("encoding the admission")?;
    aether::private_file::write_private_atomic(&path, &encoded)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Whether an admission of this key waits to be recorded.
pub fn has_queued_entry(registry_path: &Path, wg_public_key: &str) -> bool {
    admission_file(registry_path, wg_public_key).is_file()
}

fn admission_file(registry_path: &Path, wg_public_key: &str) -> PathBuf {
    let key = aether::certificates::encoding::Fingerprint::of(wg_public_key.as_bytes()).to_hex();
    admission_inbox(registry_path).join(format!("{key}.json"))
}

/// The window in which the two leaves can be presented together, refused
/// unless they can be recorded for `peer_key`. The daemon records, the console
/// announces and the watcher exempts an admission on this one answer.
pub(super) fn leaves_window(
    peer_key: &WireGuardKey,
    tls_certificate: &aether::certificates::encoding::DerCertificate,
    pq_certificate: &aether::key_negotiation::PqCertificate,
) -> Result<(u64, u64), TrustUpdateRefusal> {
    // The leaf must name the key it is being recorded against. Two halves of
    // two identities, assembled here, would be a pair the domain never issued
    // — §3.3 refuses exactly that at the other end.
    if pq_certificate.wireguard_public_key.trim() != peer_key.to_base64() {
        return Err(TrustUpdateRefusal::Rejected);
    }
    let facts = aether::certificates::x509::inspect(tls_certificate)
        .map_err(|_| TrustUpdateRefusal::Protocol)?;
    // The narrower of the two windows, because the generation is only
    // presentable while **both** halves are. Taking the PQ window alone would
    // date a generation by a certificate the TLS layer has already stopped
    // accepting.
    let not_before = facts.not_before.max(pq_certificate.not_before_unix);
    let not_after = facts.not_after.min(pq_certificate.not_after_unix);
    // Every negotiation would refuse a longer leaf (spec §3.4): it is not
    // recorded, and `peer add` does not announce an admission it is not.
    if not_after <= not_before || pq_certificate.exceeds_maximum_lifetime() {
        return Err(TrustUpdateRefusal::Rejected);
    }
    Ok((not_before, not_after))
}

/// The fingerprints of the two leaves of a queued admission, TLS then PQ.
pub fn queued_fingerprints(
    queued: &QueuedAdmission,
) -> Result<[aether::certificates::encoding::Fingerprint; 2]> {
    let (tls, pq) = queued.certificates()?;
    Ok([
        tls.fingerprint(),
        aether::certificates::gateway::pq_certificate_fingerprint(&pq)
            .map_err(|_| anyhow::anyhow!("the PQ certificate has no fingerprint"))?,
    ])
}

/// Refuses a queued admission the daemon could not record for `peer`, or whose
/// leaves are not the ones its pins name. Returns its key and the two
/// fingerprints.
pub fn check_queued_leaves(
    queued: &QueuedAdmission,
    peer: &aether::WgPeer,
) -> Result<(
    WireGuardKey,
    [aether::certificates::encoding::Fingerprint; 2],
)> {
    let (tls, pq) = queued.certificates()?;
    let key = WireGuardKey::parse(&queued.client_wg_public_key)
        .map_err(|_| anyhow::anyhow!("the peer's WireGuard key is not a key"))?;
    if key.to_base64() != peer.public_key.trim() {
        anyhow::bail!("the queued admission is for another peer");
    }
    leaves_window(&key, &tls, &pq).map_err(|_| {
        anyhow::anyhow!(
            "the registry cannot record these certificates for this peer: the PQ certificate \
             names another WireGuard key, the TLS certificate cannot be read, the two are \
             never valid at the same time, or the PQ certificate lasts more than 825 days"
        )
    })?;
    let fingerprints = queued_fingerprints(queued)?;
    let named = [
        &peer.key_negotiation_certificate_sha256,
        &peer.key_negotiation_pq_certificate_sha256,
    ];
    for ((pin, fingerprint), which) in named.into_iter().zip(&fingerprints).zip(["TLS", "PQ"]) {
        if pin.as_deref() != Some(fingerprint.to_hex().as_str()) {
            anyhow::bail!(
                "the {which} certificate is not the one the admission pins: give the fingerprint \
                 of the certificate supplied"
            );
        }
    }
    Ok((key, fingerprints))
}

/// Whether the console queued an admission of `peer` under its present pins
/// that the daemon will record: `peer add` queues it before it writes
/// `network.toml`, and the two are read by different loops.
pub fn admission_is_queued(registry: &CertificateRegistry, peer: &aether::WgPeer) -> bool {
    let read = || -> Result<()> {
        let path = admission_file(registry.file(), peer.public_key.trim());
        let queued = serde_json::from_slice::<QueuedAdmission>(&std::fs::read(path)?)?;
        let (key, fingerprints) = check_queued_leaves(&queued, peer)?;
        registry.fingerprints_free(&key, &fingerprints)?;
        Ok(())
    };
    read().is_ok()
}

/// How often the daemon looks for admissions left by the console.
///
/// The same cadence as `network.toml` is watched at, and for the same reason:
/// an operator admits a peer and then immediately asks for its trust block.
/// Nothing is read unless a file is there, so the cost between two admissions
/// is one `read_dir` on an empty directory.
pub const ADMISSION_POLL_INTERVAL_SECS: u64 = 2;

/// Records the admissions the console left, and forgets the ones it recorded.
///
/// A refusal deletes the file too, and says so loudly: a queued admission that
/// this gateway will never accept — a leaf naming another peer, a window
/// already closed — would otherwise be retried every two seconds for as long
/// as the daemon runs, and the operator would read the same line for ever
/// instead of re-admitting.
pub fn spawn_admission_drain(service: Arc<CertificateService>, registry_path: PathBuf) {
    tokio::spawn(async move {
        let directory = admission_inbox(&registry_path);
        let mut ticker =
            tokio::time::interval(std::time::Duration::from_secs(ADMISSION_POLL_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            drain_admission_inbox(&service, &directory).await;
        }
    });
}

/// Processes one inbox snapshot so its file-handling behavior can be tested
/// without waiting on the daemon's polling loop.
pub(super) async fn drain_admission_inbox(service: &CertificateService, directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        match service.record_queued_admission(&path).await {
            Ok(name) => {
                tracing::info!(peer = %name, "console admission recorded");
            }
            Err(error) => {
                tracing::error!(
                    file = %path.display(),
                    %error,
                    "console admission refused: this peer has no certificate generation, \
                     so it will connect but never renew. Re-admit it."
                );
            }
        }
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
pub(super) fn drain_for_test(registry_path: &Path) {
    use aether::certificates::client::ClientCertificateGeneration;

    let Ok(entries) = std::fs::read_dir(admission_inbox(registry_path)) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let queued: QueuedAdmission = serde_json::from_slice(&bytes).expect("queued");
        let (tls, pq) = queued.certificates().expect("leaves");
        let key = WireGuardKey::parse(&queued.client_wg_public_key).expect("key");
        let (not_before, not_after) = leaves_window(&key, &tls, &pq).expect("window");
        let mut registry =
            helios_provisioning::certificates::CertificateRegistry::load(registry_path)
                .expect("registry")
                .expect("trust domain");
        let state = registry.state();
        let generation = ClientCertificateGeneration {
            generation: 1,
            ca_tls_epoch: state.client_tls_ca.ca_tls_epoch,
            tls_ca_certificate_fingerprint: state
                .client_tls_ca
                .active_client_tls_ca_certificate
                .fingerprint(),
            tls_certificate_fingerprint: tls.fingerprint(),
            pq_certificate_fingerprint: aether::certificates::gateway::pq_certificate_fingerprint(
                &pq,
            )
            .expect("fingerprint"),
            not_before,
            not_after,
        };
        registry
            .admit(&queued.name, &key, generation, pq)
            .expect("recorded");
        let _ = std::fs::remove_file(&path);
    }
}
