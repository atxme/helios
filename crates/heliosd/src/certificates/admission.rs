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

fn admission_file(registry_path: &Path, wg_public_key: &str) -> PathBuf {
    let key = aether::certificates::encoding::Fingerprint::of(wg_public_key.as_bytes()).to_hex();
    admission_inbox(registry_path).join(format!("{key}.json"))
}

/// Whether the console queued an admission of `peer` under its present pins,
/// still to be recorded: `peer add` queues it before it writes
/// `network.toml`, and the two are read by different loops.
pub fn admission_is_queued(registry_path: &Path, peer: &aether::WgPeer) -> bool {
    let read = || -> Result<bool> {
        let encoded = std::fs::read(admission_file(registry_path, peer.public_key.trim()))?;
        let (tls, pq) = serde_json::from_slice::<QueuedAdmission>(&encoded)?.certificates()?;
        let tls = tls.fingerprint().to_hex();
        let pq = pq.fingerprint()?;
        Ok(
            peer.key_negotiation_certificate_sha256.as_deref() == Some(tls.as_str())
                && peer.key_negotiation_pq_certificate_sha256.as_deref() == Some(pq.as_str()),
        )
    };
    read().unwrap_or(false)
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
