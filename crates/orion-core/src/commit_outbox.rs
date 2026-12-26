//! The signed validation of a candidate generation, kept on disk from before
//! it leaves until it is answered (spec §7.3).
//!
//! A commit signed again is a conflict at the other end, so a client that
//! restarted after a lost answer can only send the very same bytes. The file
//! sits beside the trust store it belongs to and holds what went on the wire:
//! the signed commit, for a renewal its grant, and for a recovery the names of
//! the authority's operation. All of it is signed public material; no private
//! key and no token. An Orion that does not know the file ignores it.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use aether::certificates::client::ClientCertificateStageCommit;
use aether::certificates::encoding::{Fingerprint, Id16};
use aether::certificates::state::PendingStageState;
use serde::{Deserialize, Serialize};

use crate::certificates::TrustStore;

const FORMAT_VERSION: u16 = 1;

/// A commit and its grant are two certificates and a few signatures.
const MAX_BYTES: u64 = 1024 * 1024;

/// The authority's operation a recovery commit is posted to.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryOperation {
    pub operation_id: Id16,
    pub request_fingerprint: Fingerprint,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format_version: u16,
    /// Past this instant nothing can come of sending the commit again.
    expires_at: u64,
    /// The request body, byte for byte as it was first sent.
    body: String,
    recovery: Option<RecoveryOperation>,
}

/// Read before the rest: a later format may hold anything else.
#[derive(Deserialize)]
struct Version {
    format_version: u16,
}

/// What both request bodies have in common.
#[derive(Deserialize)]
struct Body {
    commit: ClientCertificateStageCommit,
}

/// A kept commit that still answers the store's candidate.
pub(crate) struct KeptCommit {
    pub body: Vec<u8>,
    pub commit: ClientCertificateStageCommit,
    pub recovery: Option<RecoveryOperation>,
}

pub(crate) fn path(store: &TrustStore) -> PathBuf {
    beside(store.path())
}

/// Where the commit of the store at `store_path` is kept, known without
/// opening it.
pub(crate) fn beside(store_path: &Path) -> PathBuf {
    store_path.with_extension("commit.json")
}

/// Whether any store of `directory` has a commit kept beside it. Asked before
/// an identity is unsealed for the sake of a replay.
pub(crate) fn any_kept(directory: &Path) -> bool {
    std::fs::read_dir(directory).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .ends_with(".commit.json")
        })
    })
}

/// Writes `body` before it is sent. A failure here must stop the send.
pub(crate) fn keep(
    store: &TrustStore,
    expires_at: u64,
    body: &[u8],
    recovery: Option<RecoveryOperation>,
) -> std::io::Result<()> {
    let invalid = |error: String| std::io::Error::new(std::io::ErrorKind::InvalidData, error);
    let file = File {
        format_version: FORMAT_VERSION,
        expires_at,
        body: String::from_utf8(body.to_vec()).map_err(|error| invalid(error.to_string()))?,
        recovery,
    };
    let encoded = serde_json::to_vec(&file).map_err(|error| invalid(error.to_string()))?;
    aether::private_file::write_private_atomic(&path(store), &encoded)
}

/// Removes the file once its commit is answered or useless. A file left
/// behind is judged again by [`load`], so a failure is only reported.
pub(crate) fn forget(store: &TrustStore) {
    match std::fs::remove_file(path(store)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => tracing::warn!(%error, "the kept commit could not be removed"),
    }
}

/// The kept commit, if it can still be sent for the candidate the store holds.
/// Anything else (unreadable, expired, about another candidate) is removed,
/// except a file of a version this Orion does not know: it is left for the one
/// that wrote it.
///
/// `store` is read again after the file: a sender saves its candidate before
/// writing the commit, so a state read earlier would condemn a good file.
pub(crate) fn load(store: &mut TrustStore, now_unix: u64) -> Option<KeptCommit> {
    let mut raw = Vec::new();
    let read = std::fs::File::open(path(store))
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut raw));
    match read {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(%error, "the kept commit could not be read");
            return None;
        }
    }
    if let Err(error) = store.reload() {
        tracing::warn!(%error, "the kept commit could not be judged");
        return None;
    }
    let unknown_version = serde_json::from_slice::<Version>(&raw)
        .is_ok_and(|version| version.format_version != FORMAT_VERSION);
    if unknown_version {
        tracing::warn!("the kept commit is of another format version and is left");
        return None;
    }
    let kept = judge(store, &raw, now_unix);
    if kept.is_none() {
        tracing::warn!("the kept commit is unusable and is removed");
        forget(store);
    }
    kept
}

fn judge(store: &TrustStore, raw: &[u8], now_unix: u64) -> Option<KeptCommit> {
    if raw.len() as u64 > MAX_BYTES {
        return None;
    }
    let file: File = serde_json::from_slice(raw).ok()?;
    if now_unix >= file.expires_at {
        return None;
    }
    let commit = serde_json::from_str::<Body>(&file.body).ok()?.commit;
    let state = store.state();
    let pending = state.certificates.pending.as_ref()?;
    let answers_the_candidate = pending.state == PendingStageState::PendingCommit
        && pending.stage_id == commit.stage_id
        && pending.candidate.generation == commit.staged_generation
        && pending
            .candidate
            .tls_certificate_fingerprint
            .matches(&commit.staged_tls_certificate_fingerprint)
        && pending
            .candidate
            .pq_certificate_fingerprint
            .matches(&commit.staged_pq_certificate_fingerprint)
        && state.client_wg_public_key == commit.client_wg_public_key;
    answers_the_candidate.then(|| KeptCommit {
        body: file.body.into_bytes(),
        commit,
        recovery: file.recovery,
    })
}
