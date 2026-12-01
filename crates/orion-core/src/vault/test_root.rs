//! Racine de test du coffre headless ([design §5.3](../../../../docs/superpowers/specs/2026-12-01-orion-headless-design.md)).
//!
//! # Not a protection
//!
//! This root protects nothing: a persistent one sits on the same disk as the
//! vault it opens, and an ephemeral one is drawn in memory and forgotten at
//! exit. It exists so that `orion --headless` can run a real engine on a
//! machine of test, and it is compiled only with the `headless` feature, on
//! Linux, never in a shipped build.
//!
//! # Two shapes
//!
//! * [`TestRoot::ephemeral`]: 32 bytes drawn by `aether::random`, kept in
//!   memory, never written. The directory is removed when the value drops.
//! * [`TestRoot::persistent`]: 32 raw bytes read from a key file that Orion
//!   never creates, and a vault directory that must already exist.

use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{DeviceRootKey, RootKeyProvider, VaultError, KEY_LEN};

/// Prefix of the directory an ephemeral test vault is created in.
const EPHEMERAL_PREFIX: &str = "orion-test-vault-";

/// The root of a headless test vault and the directory it lives in.
pub struct TestRoot {
    dir: PathBuf,
    ephemeral: bool,
    root: Zeroizing<[u8; KEY_LEN]>,
    identity: Zeroizing<[u8; KEY_LEN]>,
}

impl TestRoot {
    /// A fresh root in a new private directory, erased when the value drops.
    ///
    /// The directory goes under `$XDG_RUNTIME_DIR` when that names a directory,
    /// and under the system temporary directory otherwise.
    pub fn ephemeral() -> Result<Self, String> {
        let root = draw_root()?;
        let identity = identity_of(&root)?;

        let mut suffix = [0u8; 8];
        aether::random::fill_public(&mut suffix)
            .map_err(|error| format!("tirage du nom du coffre de test impossible : {error}"))?;
        let dir = ephemeral_base().join(format!("{EPHEMERAL_PREFIX}{}", hex(&suffix)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|error| refuse(&dir, &format!("création impossible ({error})")))?;

        Ok(Self {
            dir,
            ephemeral: true,
            root,
            identity,
        })
    }

    /// The root stored in `key_file`, inside the existing directory `dir`.
    ///
    /// Refuses, naming the path and the reason, every file or directory whose
    /// owner, mode or kind is not the one a private vault needs. Nothing is
    /// created: a missing key file stays missing.
    pub fn persistent(dir: &Path, key_file: &Path) -> Result<Self, String> {
        let uid = effective_uid()?;
        check_private_dir(dir, uid)?;
        let root = read_key_file(key_file, uid)?;
        let identity = identity_of(&root)?;

        Ok(Self {
            dir: dir.to_path_buf(),
            ephemeral: false,
            root,
            identity,
        })
    }

    /// The directory holding the vault.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// `true` when the directory is erased with this value.
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// The root provider the engine opens its vault with.
    pub fn provider(&self) -> Box<dyn RootKeyProvider> {
        Box::new(TestRootKeyProvider {
            root: self.root.clone(),
        })
    }

    /// The key sealing the identities of this vault, derived from the root.
    pub fn identity_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.identity.clone()
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        if self.ephemeral {
            if let Err(error) = std::fs::remove_dir_all(&self.dir) {
                tracing::warn!(
                    path = %self.dir.display(),
                    %error,
                    "effacement du coffre de test éphémère impossible"
                );
            }
        }
    }
}

/// Root provider of a headless test vault. Never hardware-backed.
pub struct TestRootKeyProvider {
    root: Zeroizing<[u8; KEY_LEN]>,
}

impl RootKeyProvider for TestRootKeyProvider {
    fn root_key(&self) -> Result<DeviceRootKey, VaultError> {
        Ok(DeviceRootKey::from_unwrapped(self.root.clone()))
    }

    fn hardware_backed(&self) -> bool {
        false
    }
}

fn draw_root() -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    aether::random::secret_bytes::<KEY_LEN>()
        .map_err(|error| format!("tirage de la racine de test impossible : {error}"))
}

fn identity_of(root: &Zeroizing<[u8; KEY_LEN]>) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    DeviceRootKey::from_unwrapped(root.clone())
        .headless_identity_key()
        .map_err(|error| format!("dérivation de la clé d'identité de test impossible : {error}"))
}

fn ephemeral_base() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_dir())
        .unwrap_or_else(std::env::temp_dir)
}

/// Effective user of this process.
///
/// `orion-core` carries no `libc`, so the owner of `/proc/self/`, the process
/// directory, stands in: it is the effective user while the process is
/// dumpable. A process that is not dumpable reads as root, which makes the
/// checks refuse the user's own files: a refusal, never an acceptance.
fn effective_uid() -> Result<u32, String> {
    std::fs::metadata("/proc/self/")
        .map(|metadata| metadata.uid())
        .map_err(|error| format!("utilisateur courant illisible ({error})"))
}

fn check_private_dir(dir: &Path, uid: u32) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(dir)
        .map_err(|error| refuse(dir, &format!("dossier du coffre introuvable ({error})")))?;
    if !metadata.is_dir() {
        return Err(refuse(
            dir,
            "doit être un dossier réel, pas un lien symbolique",
        ));
    }
    if metadata.uid() != uid {
        return Err(refuse(dir, "n'appartient pas à l'utilisateur courant"));
    }
    let mode = metadata.mode() & 0o777;
    if mode != 0o700 {
        return Err(refuse(dir, &format!("mode {mode:o} au lieu de 700")));
    }
    Ok(())
}

fn read_key_file(path: &Path, uid: u32) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        refuse(
            path,
            &format!("fichier de clé absent ou illisible ({error}) ; Orion ne le crée pas"),
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(refuse(path, "lien symbolique refusé"));
    }
    if !metadata.is_file() {
        return Err(refuse(path, "doit être un fichier régulier"));
    }
    if metadata.uid() != uid {
        return Err(refuse(path, "n'appartient pas à l'utilisateur courant"));
    }
    let mode = metadata.mode() & 0o777;
    if mode != 0o600 {
        return Err(refuse(path, &format!("mode {mode:o} au lieu de 600")));
    }

    // Bounded read: one byte past the length, so a file that grew is caught.
    let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_LEN + 1));
    File::open(path)
        .and_then(|file| file.take(KEY_LEN as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| refuse(path, &format!("lecture impossible ({error})")))?;
    if bytes.len() != KEY_LEN {
        return Err(refuse(
            path,
            &format!("{} octets au lieu de {KEY_LEN}", bytes.len()),
        ));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn refuse(path: &Path, reason: &str) -> String {
    format!("{} : {reason}", path.display())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests;
