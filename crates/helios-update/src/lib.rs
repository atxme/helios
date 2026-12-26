//! Reception, verification and atomic installation of a `heliosd` binary.
//!
//! The daemon only deposits the artifact under `/var/lib/helios/updates`.
//! The privileged installation is replayed and re-verified by
//! `helios-installer`, with no network access.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unwrap_in_result,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "test code: a panic or an overflow fails the test and never reaches a shipped binary"
    )
)]

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use aether::{
    sig::{PublisherPublicKeys, SignedBinaryRelease, PUBLISHER_KEYS},
    HeliosError, Result,
};
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use serde::{Deserialize, Serialize};

pub mod bundle;

pub const INSTALLER_VERSION: u32 = 1;
pub const BUILD_TARGET: &str = env!("HELIOS_BUILD_TARGET");
pub const MAX_BINARY_SIZE: u64 = 128 * 1024 * 1024;
pub const MAX_CHUNK_SIZE: usize = 512 * 1024;

const MANIFEST_FILE: &str = "manifest.json";
const PART_FILE: &str = "heliosd.part";
const BINARY_FILE: &str = "heliosd";
const FINALIZED_FILE: &str = "finalized.json";

/// Local parameters for the update channel and paths.
#[derive(Debug, Clone)]
pub struct UpdateLayout {
    pub staging_root: PathBuf,
    pub install_root: PathBuf,
    pub current_link: PathBuf,
    pub state_path: PathBuf,
    pub activation_path: PathBuf,
    pub ready_path: PathBuf,
    pub channel: String,
    pub target: String,
}

impl UpdateLayout {
    pub fn system(channel: impl Into<String>) -> Self {
        let staging_root = std::env::var_os("HELIOS_UPDATE_STAGING")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/lib/helios/updates"));
        let install_root = std::env::var_os("HELIOS_INSTALL_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/opt/helios/releases"));
        let current_link = std::env::var_os("HELIOS_CURRENT_LINK")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/opt/helios/current"));
        let ready_path = std::env::var_os("HELIOS_READY_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/helios/ready"));
        Self {
            state_path: staging_root.join("state.json"),
            activation_path: staging_root.join("activate.json"),
            staging_root,
            install_root,
            current_link,
            ready_path,
            channel: channel.into(),
            target: BUILD_TARGET.to_string(),
        }
    }

    pub fn for_daemon(dry_run: bool) -> Self {
        let channel = std::env::var("HELIOS_UPDATE_CHANNEL")
            .unwrap_or_else(|_| if dry_run { "testing" } else { "production" }.into());
        let mut layout = Self::system(channel);
        if dry_run && std::env::var_os("HELIOS_UPDATE_STAGING").is_none() {
            let root = std::env::temp_dir().join(format!("helios-updates-{}", std::process::id()));
            layout.staging_root = root.join("staging");
            layout.install_root = root.join("releases");
            layout.current_link = root.join("current");
            layout.state_path = layout.staging_root.join("state.json");
            layout.activation_path = layout.staging_root.join("activate.json");
            layout.ready_path = root.join("ready");
        }
        layout
    }

    pub fn staged_dir(&self, sequence: u64) -> PathBuf {
        self.staging_root.join(sequence.to_string())
    }
}

/// Minimal persistent state required for anti-rollback.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpdateState {
    pub highest_confirmed_sequence: u64,
    pub active_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FinalizedRelease {
    pub release_sequence: u64,
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationRequest {
    pub release_sequence: u64,
    pub requested_at_unix: u64,
    pub delay_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub highest_confirmed_sequence: u64,
    pub active_version: Option<String>,
    pub staged: Vec<FinalizedRelease>,
    pub activation_pending: Option<u64>,
    pub channel: String,
    pub target: String,
}

/// Clonable store shared by the HTTP handlers.
#[derive(Clone)]
pub struct UpdateStore {
    layout: UpdateLayout,
    lock: Arc<Mutex<()>>,
    keyring: Arc<Vec<PublisherPublicKeys>>,
}

impl UpdateStore {
    pub fn new(layout: UpdateLayout) -> Self {
        Self {
            layout,
            lock: Arc::new(Mutex::new(())),
            keyring: Arc::new(PUBLISHER_KEYS.to_vec()),
        }
    }

    #[cfg(test)]
    fn with_keyring(layout: UpdateLayout, keyring: Vec<PublisherPublicKeys>) -> Self {
        Self {
            layout,
            lock: Arc::new(Mutex::new(())),
            keyring: Arc::new(keyring),
        }
    }

    pub fn layout(&self) -> &UpdateLayout {
        &self.layout
    }

    pub fn stage_manifest(&self, manifest: &SignedBinaryRelease) -> Result<FinalizedRelease> {
        let _guard = self.lock.lock().map_err(lock_error)?;
        verify_manifest_with_keyring(manifest, &self.layout, &self.keyring)?;
        let state = read_state(&self.layout.state_path)?;
        reject_rollback(manifest.payload.release_sequence, &state)?;

        let directory = self.layout.staged_dir(manifest.payload.release_sequence);
        if directory.exists() {
            let existing = read_manifest(&directory)?;
            if &existing != manifest {
                return Err(update_error(format!(
                    "release sequence {} is already staged with different signed metadata",
                    manifest.payload.release_sequence
                )));
            }
            if directory.join(FINALIZED_FILE).is_file() {
                verify_binary(&directory.join(BINARY_FILE), manifest)?;
                return Ok(summary(manifest));
            }

            // Replaying the exact signed manifest restarts an interrupted
            // transfer at offset zero. Without this idempotence, losing one
            // HTTP response would permanently consume the release sequence.
            let part = directory.join(PART_FILE);
            match fs::remove_file(&part) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            write_new_synced(&part, &[], 0o600)?;
            sync_directory(&directory)?;
            return Ok(summary(manifest));
        }
        fs::create_dir_all(&directory)?;
        let manifest_path = directory.join(MANIFEST_FILE);
        let bytes = serde_json::to_vec_pretty(manifest)
            .map_err(|e| update_error(format!("manifest serialization: {e}")))?;
        write_new_synced(&manifest_path, &bytes, 0o600)?;
        write_new_synced(&directory.join(PART_FILE), &[], 0o600)?;
        sync_directory(&directory)?;
        Ok(summary(manifest))
    }

    pub fn append_chunk(&self, sequence: u64, offset: u64, data: &[u8]) -> Result<u64> {
        if data.is_empty() || data.len() > MAX_CHUNK_SIZE {
            return Err(update_error(format!(
                "chunk of {} bytes out of bounds 1..={MAX_CHUNK_SIZE}",
                data.len()
            )));
        }
        let _guard = self.lock.lock().map_err(lock_error)?;
        let directory = self.layout.staged_dir(sequence);
        let manifest = read_manifest(&directory)?;
        verify_manifest_with_keyring(&manifest, &self.layout, &self.keyring)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(directory.join(PART_FILE))?;
        let current = file.metadata()?.len();
        if current != offset {
            return Err(update_error(format!(
                "unexpected offset: received {offset}, expected {current}"
            )));
        }
        let next = current.saturating_add(data.len() as u64);
        if next > manifest.payload.binary_size || next > MAX_BINARY_SIZE {
            return Err(update_error("the chunk would exceed the signed size"));
        }
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        file.sync_data()?;
        Ok(next)
    }

    pub fn finalize(&self, sequence: u64) -> Result<FinalizedRelease> {
        let _guard = self.lock.lock().map_err(lock_error)?;
        let directory = self.layout.staged_dir(sequence);
        let manifest = read_manifest(&directory)?;
        verify_manifest_with_keyring(&manifest, &self.layout, &self.keyring)?;
        verify_binary(&directory.join(PART_FILE), &manifest)?;
        fs::rename(directory.join(PART_FILE), directory.join(BINARY_FILE))?;
        let finalized = summary(&manifest);
        let bytes = serde_json::to_vec_pretty(&finalized)
            .map_err(|e| update_error(format!("finalization serialization: {e}")))?;
        write_new_synced(&directory.join(FINALIZED_FILE), &bytes, 0o600)?;
        sync_directory(&directory)?;
        Ok(finalized)
    }

    pub fn request_activation(&self, sequence: u64, confirmation: &str) -> Result<()> {
        let _guard = self.lock.lock().map_err(lock_error)?;
        if confirmation != format!("INSTALLER {sequence}") {
            return Err(update_error("incorrect activation confirmation"));
        }
        let directory = self.layout.staged_dir(sequence);
        let _: FinalizedRelease = read_json(&directory.join(FINALIZED_FILE))?;
        let manifest = read_manifest(&directory)?;
        verify_manifest_with_keyring(&manifest, &self.layout, &self.keyring)?;
        verify_binary(&directory.join(BINARY_FILE), &manifest)?;
        reject_rollback(sequence, &read_state(&self.layout.state_path)?)?;
        let request = ActivationRequest {
            release_sequence: sequence,
            requested_at_unix: unix_now()?,
            // Leaves the HTTP server time to send its 202 before the helper
            // restarts the daemon and its WireGuard interface.
            delay_seconds: 2,
        };
        let bytes = serde_json::to_vec_pretty(&request)
            .map_err(|e| update_error(format!("activation serialization: {e}")))?;
        if self.layout.activation_path.exists() {
            return Err(update_error("an activation is already pending"));
        }
        write_new_synced(&self.layout.activation_path, &bytes, 0o600)
    }

    pub fn status(&self) -> Result<UpdateStatus> {
        let _guard = self.lock.lock().map_err(lock_error)?;
        let state = read_state(&self.layout.state_path)?;
        let mut staged: Vec<FinalizedRelease> = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.layout.staging_root) {
            for entry in entries.flatten() {
                let path = entry.path().join(FINALIZED_FILE);
                if let Ok(release) = read_json(&path) {
                    staged.push(release);
                }
            }
        }
        staged.sort_by_key(|release| release.release_sequence);
        let activation_pending = read_json::<ActivationRequest>(&self.layout.activation_path)
            .ok()
            .map(|request| request.release_sequence);
        Ok(UpdateStatus {
            highest_confirmed_sequence: state.highest_confirmed_sequence,
            active_version: state.active_version,
            staged,
            activation_pending,
            channel: self.layout.channel.clone(),
            target: self.layout.target.clone(),
        })
    }
}

pub fn verify_manifest(manifest: &SignedBinaryRelease, layout: &UpdateLayout) -> Result<()> {
    verify_manifest_with_keyring(manifest, layout, PUBLISHER_KEYS)
}

fn verify_manifest_with_keyring(
    manifest: &SignedBinaryRelease,
    layout: &UpdateLayout,
    keyring: &[PublisherPublicKeys],
) -> Result<()> {
    manifest
        .verify(keyring)
        .map_err(|e| update_error(format!("manifest signature rejected: {e}")))?;
    let payload = &manifest.payload;
    if payload.product != "heliosd" {
        return Err(update_error("manifest does not target heliosd"));
    }
    if payload.channel != layout.channel {
        return Err(update_error(format!(
            "channel {} refused, {} expected",
            payload.channel, layout.channel
        )));
    }
    if payload.target != layout.target {
        return Err(update_error(format!(
            "target {} refused, {} expected",
            payload.target, layout.target
        )));
    }
    if payload.release_sequence == 0
        || payload.version.trim().is_empty()
        || payload.git_commit.trim().is_empty()
    {
        return Err(update_error("incomplete release metadata"));
    }
    if payload.binary_size == 0 || payload.binary_size > MAX_BINARY_SIZE {
        return Err(update_error("binary size out of bounds"));
    }
    if payload.minimum_installer_version > INSTALLER_VERSION {
        return Err(update_error(format!(
            "installer v{} required, v{INSTALLER_VERSION} present",
            payload.minimum_installer_version
        )));
    }
    if payload
        .features
        .windows(2)
        .any(|pair| matches!(pair, [previous, next] if previous >= next))
    {
        return Err(update_error(
            "features must be sorted, unique and non-empty",
        ));
    }
    if payload
        .features
        .iter()
        .any(|feature| feature.trim().is_empty())
    {
        return Err(update_error("empty feature in the manifest"));
    }
    Ok(())
}

pub fn verify_binary(path: &Path, manifest: &SignedBinaryRelease) -> Result<()> {
    let metadata = fs::metadata(path)?;
    if metadata.len() != manifest.payload.binary_size {
        return Err(update_error(format!(
            "binary size: {} instead of {}",
            metadata.len(),
            manifest.payload.binary_size
        )));
    }
    let digest = sha256_file(path)?;
    if digest != manifest.payload.sha256 {
        return Err(update_error("incorrect binary SHA-256"));
    }
    verify_elf(path, &manifest.payload.target)?;
    Ok(())
}

/// Rejects an artifact signed by mistake that would not be an ELF of the
/// announced architecture. The signature remains the authenticity check;
/// this precheck avoids downtime caused by a bad file.
pub fn verify_elf(path: &Path, target: &str) -> Result<()> {
    let mut header = [0u8; 20];
    File::open(path)?.read_exact(&mut header).map_err(|error| {
        update_error(format!(
            "incomplete ELF header in {}: {error}",
            path.display()
        ))
    })?;
    if &header[..4] != b"\x7fELF" || header[4] != 2 {
        return Err(update_error("file is not a 64-bit ELF"));
    }
    let machine = match header[5] {
        1 => u16::from_le_bytes([header[18], header[19]]),
        2 => u16::from_be_bytes([header[18], header[19]]),
        _ => return Err(update_error("unknown ELF endianness")),
    };
    let expected = if target.starts_with("x86_64-") {
        62
    } else if target.starts_with("aarch64-") {
        183
    } else if target.starts_with("riscv64-") {
        243
    } else {
        return Err(update_error(format!(
            "target architecture not supported by the installer: {target}"
        )));
    };
    if machine != expected {
        return Err(update_error(format!(
            "ELF architecture {machine} inconsistent with {target}"
        )));
    }
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut context = DigestContext::new(&SHA256);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let chunk = buffer
            .get(..count)
            .ok_or_else(|| update_error("read count exceeds the buffer"))?;
        context.update(chunk);
    }
    context
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| update_error("SHA-256 of unexpected length"))
}

/// Installs the verified bytes and atomically switches the `current` link.
/// The restart and the decision to confirm or restore belong to the
/// privileged binary.
pub fn prepare_switch(layout: &UpdateLayout, sequence: u64) -> Result<SwitchGuard> {
    prepare_switch_with_keyring(layout, sequence, PUBLISHER_KEYS)
}

fn prepare_switch_with_keyring(
    layout: &UpdateLayout,
    sequence: u64,
    keyring: &[PublisherPublicKeys],
) -> Result<SwitchGuard> {
    let state = read_state(&layout.state_path)?;
    reject_rollback(sequence, &state)?;
    let staged = layout.staged_dir(sequence);
    let manifest = read_manifest(&staged)?;
    verify_manifest_with_keyring(&manifest, layout, keyring)?;
    verify_binary(&staged.join(BINARY_FILE), &manifest)?;

    let release_dir = layout.install_root.join(sequence.to_string());
    fs::create_dir_all(&release_dir)?;
    let binary_destination = release_dir.join(BINARY_FILE);
    if !binary_destination.exists() {
        let temporary = release_dir.join("heliosd.installing");
        copy_executable(&staged.join(BINARY_FILE), &temporary)?;
        // The source belongs to the daemon's staging area and can change
        // during the copy. Only the root copy under /opt is immutable for
        // the daemon: it must therefore match the manifest before becoming
        // active.
        verify_binary(&temporary, &manifest)?;
        fs::rename(&temporary, &binary_destination)?;
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| update_error(format!("installed manifest serialization: {e}")))?;
        write_new_synced(&release_dir.join(MANIFEST_FILE), &manifest_bytes, 0o600)?;
        sync_directory(&release_dir)?;
    } else {
        verify_binary(&binary_destination, &manifest)?;
    }

    let previous = fs::read_link(&layout.current_link).ok();
    switch_link(&layout.current_link, &release_dir)?;
    Ok(SwitchGuard {
        sequence,
        version: manifest.payload.version,
        previous,
        current_link: layout.current_link.clone(),
    })
}

#[derive(Debug)]
pub struct SwitchGuard {
    pub sequence: u64,
    pub version: String,
    previous: Option<PathBuf>,
    current_link: PathBuf,
}

impl SwitchGuard {
    pub fn confirm(&self, state_path: &Path) -> Result<()> {
        let state = UpdateState {
            highest_confirmed_sequence: self.sequence,
            active_version: Some(self.version.clone()),
        };
        write_json_atomic(state_path, &state)
    }

    pub fn rollback(&self) -> Result<()> {
        let previous = self
            .previous
            .as_ref()
            .ok_or_else(|| update_error("no previous version for rollback"))?;
        switch_link(&self.current_link, previous)
    }
}

pub fn read_activation(path: &Path) -> Result<ActivationRequest> {
    read_json(path)
}

pub fn clear_activation(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                sync_directory(parent)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn read_manifest(directory: &Path) -> Result<SignedBinaryRelease> {
    read_json(&directory.join(MANIFEST_FILE))
}

fn read_state(path: &Path) -> Result<UpdateState> {
    match read_json(path) {
        Ok(state) => Ok(state),
        Err(HeliosError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(UpdateState::default())
        }
        Err(error) => Err(error),
    }
}

fn reject_rollback(sequence: u64, state: &UpdateState) -> Result<()> {
    if sequence <= state.highest_confirmed_sequence {
        return Err(update_error(format!(
            "sequence {sequence} refused, sequence {} is already confirmed",
            state.highest_confirmed_sequence
        )));
    }
    Ok(())
}

fn summary(manifest: &SignedBinaryRelease) -> FinalizedRelease {
    FinalizedRelease {
        release_sequence: manifest.payload.release_sequence,
        version: manifest.payload.version.clone(),
        sha256: hex::encode(manifest.payload.sha256),
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| update_error(format!("invalid JSON {}: {e}", path.display())))
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| update_error(format!("JSON serialization: {e}")))?;
    let parent = path
        .parent()
        .ok_or_else(|| update_error("state path without a parent directory"))?;
    fs::create_dir_all(parent)?;
    let temporary = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    sync_directory(parent)
}

fn write_new_synced(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    // `mode` is a Unix permission bitmask with no equivalent elsewhere: on
    // Windows the new file inherits the parent directory's ACL.
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn copy_executable(source: &Path, destination: &Path) -> Result<()> {
    let mut source = File::open(source)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o755);
    }
    let mut destination = options.open(destination)?;
    std::io::copy(&mut source, &mut destination)?;
    destination.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn switch_link(link: &Path, target: &Path) -> Result<()> {
    use std::os::unix::fs::symlink;
    let parent = link
        .parent()
        .ok_or_else(|| update_error("current link without a parent directory"))?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join("current.switching");
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    symlink(target, &temporary)?;
    fs::rename(&temporary, link)?;
    sync_directory(parent)
}

#[cfg(not(unix))]
fn switch_link(_link: &Path, _target: &Path) -> Result<()> {
    Err(update_error(
        "atomic installation is only available on Unix",
    ))
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|e| update_error(format!("system clock predates Unix epoch: {e}")))
}

fn update_error(message: impl Into<String>) -> HeliosError {
    HeliosError::Update(message.into())
}

fn lock_error<T>(error: std::sync::PoisonError<T>) -> HeliosError {
    update_error(format!("poisoned update lock: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether::sig::{BinaryReleasePayload, PublisherSigner};

    fn layout(root: &Path) -> UpdateLayout {
        UpdateLayout {
            staging_root: root.join("staging"),
            install_root: root.join("releases"),
            current_link: root.join("current"),
            state_path: root.join("staging/state.json"),
            activation_path: root.join("staging/activate.json"),
            ready_path: root.join("ready"),
            channel: "testing".into(),
            target: env!("HELIOS_BUILD_TARGET").into(),
        }
    }

    fn test_elf() -> Vec<u8> {
        let machine = if BUILD_TARGET.starts_with("x86_64-") {
            62
        } else if BUILD_TARGET.starts_with("aarch64-") {
            183
        } else {
            243
        };
        let mut binary = vec![0u8; 64];
        binary[..6].copy_from_slice(b"\x7fELF\x02\x01");
        binary[18..20].copy_from_slice(&u16::to_le_bytes(machine));
        binary
    }

    fn signed(binary: &[u8], sequence: u64) -> (SignedBinaryRelease, PublisherPublicKeys) {
        let signer = PublisherSigner::from_seed_material(1, &[1; 32], &[2; 32]).unwrap();
        let digest = aws_lc_rs::digest::digest(&SHA256, binary);
        let keys = signer.public_keys();
        let manifest = signer
            .sign(BinaryReleasePayload {
                product: "heliosd".into(),
                channel: "testing".into(),
                release_sequence: sequence,
                version: format!("1.0.{sequence}"),
                git_commit: "0123456789abcdef".into(),
                target: env!("HELIOS_BUILD_TARGET").into(),
                features: vec!["embed-ui".into(), "netlink".into()],
                binary_size: binary.len() as u64,
                sha256: digest.as_ref().try_into().unwrap(),
                minimum_installer_version: 1,
            })
            .unwrap();
        (manifest, keys)
    }

    fn store_with_test_keys(root: &Path) -> (UpdateStore, SignedBinaryRelease, Vec<u8>) {
        let binary = test_elf();
        let (manifest, keys) = signed(&binary, 7);
        (
            UpdateStore::with_keyring(layout(root), vec![keys]),
            manifest,
            binary,
        )
    }

    #[test]
    fn staging_bounds_and_verifies_every_byte() {
        let dir = tempfile::tempdir().unwrap();
        let (store, manifest, binary) = store_with_test_keys(dir.path());

        store.stage_manifest(&manifest).unwrap();
        let split = binary.len() / 2;
        let next = store.append_chunk(7, 0, &binary[..split]).unwrap();
        assert_eq!(next, split as u64);
        assert!(store.append_chunk(7, 0, &binary[split..]).is_err());
        store
            .append_chunk(7, split as u64, &binary[split..])
            .unwrap();
        let finalized = store.finalize(7).unwrap();
        assert_eq!(finalized.sha256, hex::encode(manifest.payload.sha256));
        assert!(store.request_activation(7, "INSTALLER 6").is_err());
        store.request_activation(7, "INSTALLER 7").unwrap();
        assert_eq!(store.status().unwrap().activation_pending, Some(7));
    }

    /// A release signed for `payload`, in a store that trusts its publisher.
    fn staged_as(
        root: &Path,
        change: impl FnOnce(&mut BinaryReleasePayload),
    ) -> (UpdateStore, SignedBinaryRelease) {
        let signer = PublisherSigner::from_seed_material(1, &[1; 32], &[2; 32]).unwrap();
        let mut payload = signed(&test_elf(), 7).0.payload;
        change(&mut payload);
        (
            UpdateStore::with_keyring(layout(root), vec![signer.public_keys()]),
            signer.sign(payload).unwrap(),
        )
    }

    fn received(store: &UpdateStore) -> u64 {
        fs::metadata(store.layout().staged_dir(7).join(PART_FILE))
            .unwrap()
            .len()
    }

    #[test]
    fn a_signed_release_announcing_an_oversized_binary_is_refused() {
        for (size, accepted) in [(MAX_BINARY_SIZE, true), (MAX_BINARY_SIZE + 1, false)] {
            let dir = tempfile::tempdir().unwrap();
            let (store, manifest) = staged_as(dir.path(), |payload| payload.binary_size = size);
            assert_eq!(store.stage_manifest(&manifest).is_ok(), accepted, "{size}");
            assert_eq!(
                store.layout().staged_dir(7).exists(),
                accepted,
                "a refused release leaves nothing"
            );
        }
    }

    #[test]
    fn bytes_past_the_announced_or_the_maximum_size_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (store, manifest, binary) = store_with_test_keys(dir.path());
        store.stage_manifest(&manifest).unwrap();
        let size = binary.len() as u64;
        store.append_chunk(7, 0, &binary).unwrap();
        assert!(store.append_chunk(7, size, &[0]).is_err(), "one byte more");
        assert_eq!(received(&store), size);

        let dir = tempfile::tempdir().unwrap();
        let (store, manifest) =
            staged_as(dir.path(), |payload| payload.binary_size = MAX_BINARY_SIZE);
        store.stage_manifest(&manifest).unwrap();
        // Sparse: the transfer is one byte short of the maximum.
        OpenOptions::new()
            .write(true)
            .open(store.layout().staged_dir(7).join(PART_FILE))
            .unwrap()
            .set_len(MAX_BINARY_SIZE - 1)
            .unwrap();
        assert!(store.append_chunk(7, MAX_BINARY_SIZE - 1, &[0; 2]).is_err());
        assert_eq!(received(&store), MAX_BINARY_SIZE - 1);
        store.append_chunk(7, MAX_BINARY_SIZE - 1, &[0]).unwrap();
    }

    #[test]
    fn an_oversized_chunk_is_refused_and_keeps_what_was_received() {
        let dir = tempfile::tempdir().unwrap();
        let (store, manifest) = staged_as(dir.path(), |payload| {
            payload.binary_size = MAX_BINARY_SIZE;
        });
        store.stage_manifest(&manifest).unwrap();
        let start = store.append_chunk(7, 0, b"already received").unwrap();

        let oversized = vec![0; MAX_CHUNK_SIZE + 1];
        assert!(store.append_chunk(7, start, &oversized).is_err());
        assert_eq!(received(&store), start);

        let next = store
            .append_chunk(7, start, &oversized[..MAX_CHUNK_SIZE])
            .unwrap();
        assert_eq!(next, start + MAX_CHUNK_SIZE as u64);
    }

    #[test]
    fn a_signed_binary_of_another_architecture_is_refused() {
        // s390x: none of the architectures this gateway is built for.
        let mut foreign = test_elf();
        foreign[18..20].copy_from_slice(&u16::to_le_bytes(22));
        for (binary, accepted) in [(test_elf(), true), (foreign, false)] {
            let dir = tempfile::tempdir().unwrap();
            let (manifest, keys) = signed(&binary, 7);
            let store = UpdateStore::with_keyring(layout(dir.path()), vec![keys]);
            store.stage_manifest(&manifest).unwrap();
            store.append_chunk(7, 0, &binary).unwrap();
            assert_eq!(store.finalize(7).is_ok(), accepted);
        }

        let dir = tempfile::tempdir().unwrap();
        let (store, manifest) = staged_as(dir.path(), |payload| {
            payload.target = "s390x-unknown-linux-gnu".into();
        });
        assert!(store.stage_manifest(&manifest).is_err(), "another target");
    }

    #[test]
    fn restaging_is_idempotent_only_for_the_exact_signed_release() {
        let dir = tempfile::tempdir().unwrap();
        let (store, manifest, binary) = store_with_test_keys(dir.path());

        store.stage_manifest(&manifest).unwrap();
        store.append_chunk(7, 0, &binary[..16]).unwrap();
        store.stage_manifest(&manifest).unwrap();
        assert_eq!(
            store.append_chunk(7, 0, &binary).unwrap(),
            binary.len() as u64
        );
        let finalized = store.finalize(7).unwrap();
        assert_eq!(store.stage_manifest(&manifest).unwrap(), finalized);

        let mut different_binary = binary;
        different_binary[30] = 1;
        let (different_manifest, _) = signed(&different_binary, 7);
        let error = store
            .stage_manifest(&different_manifest)
            .expect_err("one sequence cannot name different signed metadata");
        assert!(error.to_string().contains("different signed metadata"));
    }

    #[test]
    fn altered_hash_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("heliosd");
        let expected = test_elf();
        let mut altered = expected.clone();
        altered[30] = 1;
        fs::write(&path, altered).unwrap();
        let (manifest, _) = signed(&expected, 1);
        assert!(verify_binary(&path, &manifest).is_err());
    }

    #[test]
    fn strict_anti_rollback() {
        let state = UpdateState {
            highest_confirmed_sequence: 4,
            active_version: Some("1.0.4".into()),
        };
        assert!(reject_rollback(4, &state).is_err());
        assert!(reject_rollback(3, &state).is_err());
        assert!(reject_rollback(5, &state).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn current_link_switches_and_reverts_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old");
        let new = dir.path().join("new");
        fs::create_dir_all(&old).unwrap();
        fs::create_dir_all(&new).unwrap();
        let link = dir.path().join("current");
        switch_link(&link, &old).unwrap();
        let previous = fs::read_link(&link).unwrap();
        switch_link(&link, &new).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), new);
        switch_link(&link, &previous).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), old);
    }

    #[cfg(unix)]
    #[test]
    fn confirmed_installation_persists_anti_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let binary = test_elf();
        let (manifest, keys) = signed(&binary, 8);
        let store = UpdateStore::with_keyring(layout.clone(), vec![keys]);
        store.stage_manifest(&manifest).unwrap();
        store.append_chunk(8, 0, &binary).unwrap();
        store.finalize(8).unwrap();

        let bootstrap = dir.path().join("bootstrap");
        fs::create_dir_all(&bootstrap).unwrap();
        switch_link(&layout.current_link, &bootstrap).unwrap();
        let guard = prepare_switch_with_keyring(&layout, 8, &[keys]).unwrap();
        assert_eq!(
            fs::read_link(&layout.current_link).unwrap(),
            layout.install_root.join("8")
        );
        guard.confirm(&layout.state_path).unwrap();
        assert_eq!(
            read_state(&layout.state_path)
                .unwrap()
                .highest_confirmed_sequence,
            8
        );
        assert!(reject_rollback(8, &read_state(&layout.state_path).unwrap()).is_err());
    }
}
