//! Gateway integration of the public key-negotiation service.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::Path,
    sync::Arc,
};

use crate::clock::Clocks;
use aether::{
    config::NetworkConfigLock,
    key_negotiation::{
        authenticate_commit, authenticate_response, generate_ml_dsa_87_keypair,
        verify_client_certificate_trust, AuthenticatedKeyNegotiationCommit,
        AuthenticatedKeyNegotiationConfirmation, AuthenticatedKeyNegotiationRequest,
        AuthenticatedPskRelease, PqCertificate, PqCertificateRole, ProtectionMode,
        KEY_NEGOTIATION_VERSION, SERVER_CHALLENGE_LEN,
    },
    InstallPskRequest, NetworkConfig, SecretString,
};
use aether_key_negotiation::{
    dual_stack_server_endpoint, prepare_key_material, Departure, GatewayIdentity, ListenFamilies,
    NegotiationHandler, PreparedNegotiation, PublicError, TlsIdentity,
    DEFAULT_CONFIRMATION_TIMEOUT,
};
use anyhow::{Context, Result};
use base64::Engine as _;
use helios_api::key_negotiation::PskReleaseRefusal;
use helios_tpm::{BootDecision, SealedKeystore, SecretKey};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use zeroize::Zeroizing;

/// Longest a negotiated PSK may stay posed without being renewed.
///
/// WireGuard rekeys its session keys on its own, but the PSK entering every
/// one of those derivations does not change while it is installed. A tunnel
/// left up for months would protect all of it with a single ML-KEM secret.
///
/// Orion renegotiates well before this — the deadline is the backstop, not
/// the mechanism — so a slot actually reaching it means the renewal failed,
/// which is why the reclamation names it in the journal instead of quietly
/// extending.
const MAX_PSK_LIFETIME: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// The age a negotiated PSK never serves past: its peer is cut if the
/// withdrawal requested at [`MAX_PSK_LIFETIME`] has not succeeded (§12.3).
const PSK_CEILING_AGE: std::time::Duration = std::time::Duration::from_secs(25 * 3600);

/// The same ceiling in bytes, above the withdrawal at
/// [`NEGOTIATED_PSK_BYTE_LIMIT`](aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT).
const PSK_CEILING_BYTES: u64 = 120 * 1024 * 1024 * 1024;

/// How many reads of a peer's counters fail in a row, after a refused
/// withdrawal, before its volume is taken as unbounded.
const BLIND_AFTER_FAILED_READS: u8 = 2;

/// First pause between two reads of the data plane while a confirmation
/// waits for the gateway to record the handshake the client already saw.
///
/// The gateway, as responder, records the handshake when the client's first
/// packet of the new session arrives: about one path round trip after the
/// client saw it, the confirmation travelling meanwhile. A fixed 200 ms tick
/// added up to 200 ms to every connection that lost that race. The pause now
/// starts short and doubles up to [`HANDSHAKE_PROOF_POLL_MAX`], which still
/// bounds the reads of a proof that never comes.
const HANDSHAKE_PROOF_POLL_FIRST: std::time::Duration = std::time::Duration::from_millis(10);
/// Longest pause between two reads, reached after a few hundred milliseconds.
const HANDSHAKE_PROOF_POLL_MAX: std::time::Duration = std::time::Duration::from_millis(200);

const CERTIFICATE_PATH: &str = "/var/lib/helios/key-negotiation-cert.der";
const CLIENT_CA_PATH: &str = "/var/lib/helios/key-negotiation-client-ca.der";
const PQ_CERTIFICATE_PATH: &str = "/var/lib/helios/key-negotiation-pq-cert.json";
const GATEWAY_BOOTSTRAP_REQUEST_PATH: &str =
    "/var/lib/helios/gateway-bootstrap-certificate-request.json";
/// The one ML-DSA-87 authority a client leaf is authenticated under, on the
/// public port.
///
/// `pub(crate)` because the certificate lifecycle has to ask the same question
/// before it stages a candidate: see
/// `crate::certificates::astra::assert_candidate_is_presentable`.
pub(crate) const CLIENT_PQ_CA_PATH: &str =
    "/var/lib/helios/key-negotiation-client-pq-ca-public.bin";
const PRIVATE_KEYSTORE_PATH: &str = "/var/lib/helios/key-negotiation-key.sealed";
/// The candidate identity of a renewal in flight (spec §6.3, `staged`).
///
/// Sealed **beside** the active one and never over it. The operator ceremony
/// that turns a request into a signed transition happens off this machine and
/// may take days; the active leaf keeps mounting tunnels for the whole of it,
/// and again through the overlap of §4.1. A candidate written over the active
/// slot would take the gateway identity out of service at the moment the
/// ceremony has not even started.
const NEXT_PRIVATE_KEYSTORE_PATH: &str = "/var/lib/helios/key-negotiation-key-next.sealed";
/// Self-signed TLS leaf of the candidate, present only when the renewal
/// replaces the TLS half too (spec §6.1: each leaf is optional).
const NEXT_CERTIFICATE_PATH: &str = "/var/lib/helios/key-negotiation-cert-next.der";

/// The candidate's sealed private material. `HELIOS_KEY_NEGO_NEXT_KEY`
/// isolates a test run exactly as `HELIOS_GATEWAY_TRANSITION` does for the
/// transition document.
fn next_private_keystore_path() -> std::path::PathBuf {
    std::env::var_os("HELIOS_KEY_NEGO_NEXT_KEY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(NEXT_PRIVATE_KEYSTORE_PATH))
}

fn next_certificate_path() -> std::path::PathBuf {
    std::env::var_os("HELIOS_KEY_NEGO_NEXT_CERT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(NEXT_CERTIFICATE_PATH))
}
const MAX_REPLAY_IDENTIFIERS: usize = 4096;

mod candidate;
mod identity;
mod origin;
mod protocol;
mod server;
mod telemetry;
mod transaction;

// The paths the rest of the daemon already names, unchanged by the split.
pub(crate) use candidate::{
    assert_candidate_identity_promotable, candidate_tls_certificate, discard_candidate_identity,
    promote_candidate_identity, seal_candidate_identity, sign_certificate_request,
    ActiveIdentitySlot, RequestContinuity, SealedCandidate,
};
#[cfg(test)]
pub(crate) use candidate::{read_candidate_tls_certificate, validate_promoted_gateway_identity};
pub use identity::{
    gateway_bootstrap_request, initialize, install_gateway_bootstrap_certificate,
    note_gateway_revoked, public_material, restart_due, served_identity, served_identity_withdrawn,
    NegotiationCut,
};
#[cfg(test)]
pub(crate) use identity::{seal_active_identity_for_test, served_identity_for_test};
pub use server::{bind_door, start, CeilingFeed};
pub(crate) use transaction::leave_out_refused_peers;
pub use transaction::{GatewayHandler, InstalledPsk};

// What the sibling modules name of each other, through `use super::*`.
use self::{candidate::*, identity::*, telemetry::*, transaction::*};

/// First bytes of a transaction identifier.
///
/// The client prints the same prefix: it is what lets an operator put the two
/// halves of one negotiation side by side, on two machines whose clocks are
/// never quite aligned.
fn hex_prefix(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
thread_local! {
    /// Makes [`unix_time_now`] fail on this thread: a test cannot set the
    /// system clock before the epoch.
    static UNREADABLE_CLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn unix_time_now() -> Result<u64> {
    #[cfg(test)]
    anyhow::ensure!(
        !UNREADABLE_CLOCK.with(std::cell::Cell::get),
        "system clock made unreadable by a test"
    );
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock predates the Unix epoch")?
        .as_secs())
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn write_public_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, contents)
        .with_context(|| format!("writing {}", temporary.display()))?;
    std::fs::rename(&temporary, path)
        .with_context(|| format!("atomically replacing {}", path.display()))
}

#[cfg(test)]
pub(crate) mod tests;
