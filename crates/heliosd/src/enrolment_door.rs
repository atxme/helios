//! What this gateway does at its enrolment door (ADR-010).
//!
//! A signed admission is verified, admitted by the same writer as
//! `heliosd peer add` ([`admit_queued`]), and answered with the peer's
//! enrolment export, signed by the gateway's negotiation key.
//!
//! The door adds no rule weaker than the console's, and two stricter ones: it
//! never grants `admin`, and it brings a removed key back only when the
//! admission says so. A removed key is one the certificate registry still
//! records and `network.toml` no longer names: the registry drops no peer.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use aether::{
    certificates::encoding::WireGuardKey,
    key_negotiation::{
        encode_enrolment_export_file, AdmittingGateway, CodeBoard, CodeRequest, CodeResponse,
        DoorIdentity, EnrolmentAnswer, PqCertificate, PqCertificateRole, SignedAdmission,
    },
    NetworkConfig,
};
use aether_key_negotiation::DoorHandler;
use anyhow::{anyhow, bail, Context as _, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use helios_provisioning::certificates::CertificateRegistry;
use serde::{Deserialize, Serialize};

use crate::{
    certificates::QueuedAdmission,
    commands::{
        peer::{admit_queued, PeerDeclaration},
        trust::enrolment_export,
    },
};

/// Admissions seen, beside the registry: what makes each one single-use.
const LEDGER_FILE: &str = "enrolment-door.json";
/// How long the daemon is given to record the queued leaves before the export
/// is refused. The inbox is drained every two seconds, and the connection
/// itself lives thirty.
const RECORD_WAIT: Duration = Duration::from_secs(10);
const RECORD_POLL: Duration = Duration::from_millis(200);

/// The gateway identity the door speaks with.
pub(crate) trait DoorGateway: Send + Sync + 'static {
    fn identity(&self) -> Option<DoorIdentity>;
    /// TLS CA in DER and the served PQ leaf in JSON, as the export carries them.
    fn export_material(&self) -> Result<(Vec<u8>, Vec<u8>)>;
    fn sign(&self, export: String, admission: &SignedAdmission) -> Result<EnrolmentAnswer>;
}

pub(crate) struct EnrolmentDoor<G> {
    gateway: Arc<G>,
    registry_path: PathBuf,
    /// Device codes in progress, forgotten at restart.
    codes: std::sync::Mutex<CodeBoard>,
    /// One admission at a time: the ledger is read, then written.
    one: tokio::sync::Mutex<()>,
    record_wait: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seen {
    admission: String,
    not_after_unix: u64,
}

type Ledger = BTreeMap<String, Seen>;

impl<G: DoorGateway> EnrolmentDoor<G> {
    pub(crate) fn new(gateway: Arc<G>, registry_path: PathBuf) -> Self {
        Self {
            gateway,
            registry_path,
            codes: std::sync::Mutex::default(),
            one: tokio::sync::Mutex::new(()),
            record_wait: RECORD_WAIT,
        }
    }

    async fn admit_signed(&self, signed: &SignedAdmission) -> Result<EnrolmentAnswer> {
        let _one = self.one.lock().await;
        let now = now_unix()?;
        let pq = self.verify(signed, now)?;
        let key = signed.peer_wg_public_key;
        let admission = signed.fingerprint().to_hex();
        let request = signed.request_id.to_hex();

        let path = self.registry_path.with_file_name(LEDGER_FILE);
        let mut ledger = read_ledger(&path)?;
        ledger.retain(|_, seen| seen.not_after_unix >= now);
        match ledger.get(&request) {
            Some(seen) if seen.admission != admission => {
                bail!("this request_id already carried another admission")
            }
            // The answer was lost: the same export again, and nothing changes.
            // A peer removed since is not brought back by it.
            Some(_) => still_admitted(&key, &pq)?,
            None => {
                ledger.insert(
                    request,
                    Seen {
                        admission,
                        not_after_unix: signed.not_after_unix,
                    },
                );
                // Durable before the admission: a crash in between costs a new
                // admission, never a second use of this one.
                write_ledger(&path, &ledger)?;
                self.admit_once(signed)?;
            }
        }
        self.wait_for_record(&key, &pq).await?;
        let export = self.export(&key)?;
        self.gateway.sign(export, signed)
    }

    /// Everything the admission claims, held to this gateway and its domain.
    fn verify(&self, signed: &SignedAdmission, now: u64) -> Result<PqCertificate> {
        let registry = self.registry()?;
        let state = registry.state();
        signed
            .verify(
                &AdmittingGateway {
                    trust_domain_id: state.trust_domain_id,
                    ca_epoch: state.gateway.ca_epoch,
                    ca_pq_public_key: &state.gateway.current_ca_public_key,
                    gateway_wg_public_key: &state.gateway.gateway_wg_public_key,
                },
                now,
            )
            .map_err(|error| anyhow!("{error}"))?;
        let pq: PqCertificate = STANDARD
            .decode(&signed.pq_certificate)
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .ok_or_else(|| anyhow!("the client PQ leaf is unreadable"))?;
        pq.verify(
            state.gateway.current_ca_public_key.as_bytes(),
            PqCertificateRole::Client,
            Some(&signed.peer_name),
            &signed.peer_wg_public_key.to_base64(),
            now,
        )
        .map_err(|error| anyhow!("the client PQ leaf is refused: {error}"))?;
        Ok(pq)
    }

    fn admit_once(&self, signed: &SignedAdmission) -> Result<()> {
        let public_key = signed.peer_wg_public_key.to_base64();
        let recorded = self.registry()?.peer(&signed.peer_wg_public_key).is_some();
        let allow_readmission = signed.allow_readmission;
        let queued = QueuedAdmission {
            name: signed.peer_name.clone(),
            client_wg_public_key: public_key.clone(),
            tls_certificate: signed.tls_certificate.to_base64(),
            pq_certificate: signed.pq_certificate.clone(),
        };
        admit_queued(
            PeerDeclaration {
                name: &signed.peer_name,
                public_key: &public_key,
                admin: false,
                tls_pin: None,
                pq_pin: None,
                minimum_mode: None,
            },
            Some(queued),
            |network| {
                let declared = network
                    .peers
                    .iter()
                    .any(|peer| peer.public_key.trim() == public_key);
                if recorded && !declared && !allow_readmission {
                    bail!("this key was removed and the admission does not allow its return");
                }
                Ok(())
            },
        )?;
        Ok(())
    }

    fn registry(&self) -> Result<CertificateRegistry> {
        CertificateRegistry::read(&self.registry_path)
            .context("reading the certificate registry")?
            .ok_or_else(|| anyhow!("this gateway has no trust domain"))
    }

    /// The export needs the generation the daemon records from the inbox.
    async fn wait_for_record(&self, key: &WireGuardKey, pq: &PqCertificate) -> Result<()> {
        let started = Instant::now();
        loop {
            if self
                .registry()?
                .peer(key)
                .is_some_and(|record| record.active_pq_certificate == *pq)
            {
                return Ok(());
            }
            if started.elapsed() >= self.record_wait {
                bail!("the daemon did not record the peer's certificates in time");
            }
            tokio::time::sleep(RECORD_POLL).await;
        }
    }

    fn export(&self, key: &WireGuardKey) -> Result<String> {
        let network = NetworkConfig::load().context("loading the network config")?;
        let (certificate_der, pq_json) = self.gateway.export_material()?;
        let export = enrolment_export(
            &network,
            &certificate_der,
            &pq_json,
            &self.registry()?,
            &key.to_base64(),
        )?;
        Ok(encode_enrolment_export_file(&export))
    }
}

#[async_trait]
impl<G: DoorGateway> DoorHandler for EnrolmentDoor<G> {
    async fn identity(&self) -> Option<DoorIdentity> {
        self.gateway.identity()
    }

    async fn code(&self, request: CodeRequest) -> Option<CodeResponse> {
        let registry = self.registry().ok()?;
        let anchors = &registry.state().gateway;
        let now = now_unix().ok()?;
        // A poisoned lock refuses.
        self.codes.lock().ok()?.answer(
            request,
            &anchors.current_ca_public_key,
            &anchors.gateway_wg_public_key,
            now,
        )
    }

    async fn admit(&self, admission: SignedAdmission) -> Option<EnrolmentAnswer> {
        match self.admit_signed(&admission).await {
            Ok(answer) => {
                tracing::info!(
                    request = %admission.request_id.to_hex(),
                    "enrolment door: peer admitted and answered"
                );
                Some(answer)
            }
            // Never sent: the peer learns only that it was refused.
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "enrolment door: admission refused");
                None
            }
        }
    }
}

/// Whether the peer of an admission already used is still declared under it.
fn still_admitted(key: &WireGuardKey, pq: &PqCertificate) -> Result<()> {
    let network = NetworkConfig::load().context("loading the network config")?;
    let pin = pq
        .fingerprint()
        .map_err(|_| anyhow!("the client PQ leaf has no fingerprint"))?;
    let held = network.peers.iter().any(|peer| {
        peer.public_key.trim() == key.to_base64()
            && peer
                .key_negotiation_pq_certificate_sha256
                .as_deref()
                .is_some_and(|held| held.trim() == pin)
    });
    if !held {
        bail!("this admission was used, and its peer is no longer admitted under it");
    }
    Ok(())
}

/// An absent ledger is empty; an unreadable one refuses every admission.
fn read_ledger(path: &Path) -> Result<Ledger> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).context("reading the admission ledger"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Ledger::new()),
        Err(error) => Err(error).context("reading the admission ledger"),
    }
}

fn write_ledger(path: &Path, ledger: &Ledger) -> Result<()> {
    let bytes = serde_json::to_vec(ledger).context("encoding the admission ledger")?;
    aether::private_file::write_private_atomic(path, &bytes).context("writing the admission ledger")
}

fn now_unix() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock predates the Unix epoch")?
        .as_secs())
}

#[cfg(test)]
mod tests;
