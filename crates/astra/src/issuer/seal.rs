//! The delegated issuer's private halves at rest.
//!
//! They are encrypted under a key `heliosd` derives from the gateway's TPM
//! secret and hands over in memory-backed storage
//! ([`aether::config::ASTRA_ISSUER_SEAL_KEY`]). Astra never reaches the TPM
//! (ADR-008 §1), and never writes that key to its volume: a copy of the volume,
//! backup included, opens nothing on another machine.
//!
//! # Limite connue
//!
//! `root` on the running gateway reads the key. A gateway whose TPM secret was
//! replaced can no longer open these files: the delegation is drawn again.

use std::path::{Path, PathBuf};

use aether_vault::{Context, Unlock, VaultError, KEY_LEN};
use zeroize::Zeroizing;

const DOMAIN: &str = "helios.astra.issuer-key";
/// First bytes of every sealed file. Without them, a file predates the sealing.
const SEALED_MAGIC: &[u8] = b"HVLT";

/// Which private half a file holds. Authenticated, with its epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerKeyKind {
    MlDsa87,
    Tls,
}

impl IssuerKeyKind {
    fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa87 => b"ml-dsa-87",
            Self::Tls => b"tls",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error(
        "the key heliosd hands to Astra cannot be read at {path}: start heliosd on a gateway \
         whose TPM vault is provisioned: {source}"
    )]
    KeyUnavailable {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("the key heliosd hands to Astra at {0} is not {KEY_LEN} bytes long")]
    KeyFormat(PathBuf),
    #[error(
        "{0} does not open under this gateway's key: it was sealed by another gateway, or before \
         its TPM secret was replaced; draw a new delegation"
    )]
    Undecipherable(PathBuf),
    #[error("sealed issuer key {path}: {source}")]
    Vault { path: PathBuf, source: VaultError },
    #[error("issuer key file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Seals and opens the issuer's key files.
///
/// Holds the path of the key and not the key: it is read at each use, so a
/// `heliosd` started after Astra is enough.
#[derive(Debug, Clone)]
pub struct IssuerSeal {
    key_file: PathBuf,
}

impl IssuerSeal {
    pub fn new(key_file: impl Into<PathBuf>) -> Self {
        Self {
            key_file: key_file.into(),
        }
    }

    fn key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, SealError> {
        use std::io::Read as _;
        let unavailable = |source| SealError::KeyUnavailable {
            path: self.key_file.clone(),
            source,
        };
        let mut file = std::fs::File::open(&self.key_file).map_err(unavailable)?;
        let length = file.metadata().map_err(unavailable)?.len();
        if usize::try_from(length) != Ok(KEY_LEN) {
            return Err(SealError::KeyFormat(self.key_file.clone()));
        }
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        file.read_exact(key.as_mut_slice()).map_err(unavailable)?;
        Ok(key)
    }

    /// Whether the key is there. Asked before drawing keys nobody could store.
    pub fn check_available(&self) -> Result<(), SealError> {
        self.key().map(drop)
    }

    /// Writes one private half, encrypted, at `path`.
    pub fn store(
        &self,
        path: &Path,
        kind: IssuerKeyKind,
        issuer_epoch: u64,
        private_key: &[u8],
    ) -> Result<(), SealError> {
        let key = self.key()?;
        let sealed = aether_vault::seal(
            DOMAIN,
            &context(kind, issuer_epoch),
            &Unlock::Key(&key),
            private_key,
        )
        .map_err(|source| SealError::Vault {
            path: path.to_path_buf(),
            source,
        })?;
        aether::private_file::write_private_atomic(path, &sealed).map_err(|source| SealError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Opens one private half.
    ///
    /// A file in clear, from a version that did not encrypt it, is encrypted in
    /// place before its content is used.
    pub fn load(
        &self,
        path: &Path,
        kind: IssuerKeyKind,
        issuer_epoch: u64,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let bytes = Zeroizing::new(aether_vault::read_file_bounded(path).map_err(|source| {
            SealError::Vault {
                path: path.to_path_buf(),
                source,
            }
        })?);
        if !bytes.starts_with(SEALED_MAGIC) {
            self.store(path, kind, issuer_epoch, &bytes)?;
            tracing::warn!(
                path = %path.display(),
                "issuer key found in clear and encrypted in place: copies of this volume made \
                 before now still hold it in clear, so draw a new delegation"
            );
            return Ok(bytes);
        }
        let key = self.key()?;
        aether_vault::open(
            DOMAIN,
            &context(kind, issuer_epoch),
            &Unlock::Key(&key),
            &bytes,
        )
        .map_err(|source| match source {
            VaultError::Undecipherable => SealError::Undecipherable(path.to_path_buf()),
            source => SealError::Vault {
                path: path.to_path_buf(),
                source,
            },
        })
    }

    /// Encrypts every issuer key an earlier version left in clear in the
    /// volume, those of past and abandoned delegations included.
    pub fn encrypt_remaining(&self, state_dir: &Path) -> Result<(), SealError> {
        let failed = |source| SealError::Io {
            path: state_dir.to_path_buf(),
            source,
        };
        for entry in std::fs::read_dir(state_dir).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let Some((kind, issuer_epoch)) = entry.file_name().to_str().and_then(parse_name) else {
                continue;
            };
            match self.load(&entry.path(), kind, issuer_epoch) {
                Ok(_) => {}
                // Already encrypted, for a key this gateway no longer has.
                Err(SealError::Undecipherable(path)) => tracing::warn!(
                    path = %path.display(),
                    "this issuer key no longer opens on this gateway"
                ),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// A seal whose key lives beside the state directory of a test.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn for_tests(directory: &Path) -> Self {
        let key_file = directory.join("test-issuer-seal.key");
        std::fs::write(&key_file, [7_u8; KEY_LEN]).expect("issuer seal key");
        Self::new(key_file)
    }
}

fn context(kind: IssuerKeyKind, issuer_epoch: u64) -> Context {
    Context::new()
        .field("kind", kind.label())
        .field("issuer-epoch", &issuer_epoch.to_be_bytes())
}

/// The inverse of [`super::pq_key_path`] and [`super::tls_key_path`].
fn parse_name(name: &str) -> Option<(IssuerKeyKind, u64)> {
    let (kind, epoch) = if let Some(rest) = name.strip_prefix("issuer-pq-key-") {
        (IssuerKeyKind::MlDsa87, rest.strip_suffix(".bin")?)
    } else {
        let rest = name.strip_prefix("issuer-tls-key-")?;
        (IssuerKeyKind::Tls, rest.strip_suffix(".der")?)
    };
    Some((kind, epoch.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE: &[u8] = b"a private half no copy of the volume may give";

    #[test]
    fn a_copy_of_the_volume_opens_nothing_without_the_key_of_its_gateway() {
        let volume = tempfile::tempdir().expect("volume");
        let runtime = tempfile::tempdir().expect("runtime");
        let seal = IssuerSeal::for_tests(runtime.path());
        let path = super::super::pq_key_path(volume.path(), 3);
        seal.store(&path, IssuerKeyKind::MlDsa87, 3, PRIVATE)
            .expect("sealed");

        let stored = std::fs::read(&path).expect("file");
        assert!(!stored.windows(PRIVATE.len()).any(|bytes| bytes == PRIVATE));
        assert_eq!(
            seal.load(&path, IssuerKeyKind::MlDsa87, 3)
                .expect("opened")
                .as_slice(),
            PRIVATE
        );

        let elsewhere = runtime.path().join("elsewhere.key");
        assert!(matches!(
            IssuerSeal::new(&elsewhere).load(&path, IssuerKeyKind::MlDsa87, 3),
            Err(SealError::KeyUnavailable { .. })
        ));
        std::fs::write(&elsewhere, [8_u8; KEY_LEN]).expect("another gateway's key");
        assert!(matches!(
            IssuerSeal::new(&elsewhere).load(&path, IssuerKeyKind::MlDsa87, 3),
            Err(SealError::Undecipherable(_))
        ));
    }

    #[test]
    fn a_sealed_key_is_bound_to_its_kind_and_its_epoch() {
        let volume = tempfile::tempdir().expect("volume");
        let seal = IssuerSeal::for_tests(volume.path());
        let path = super::super::pq_key_path(volume.path(), 3);
        seal.store(&path, IssuerKeyKind::MlDsa87, 3, PRIVATE)
            .expect("sealed");

        for (kind, epoch) in [(IssuerKeyKind::MlDsa87, 4), (IssuerKeyKind::Tls, 3)] {
            assert!(seal.load(&path, kind, epoch).is_err(), "{kind:?} {epoch}");
        }
    }

    #[test]
    fn every_key_left_in_clear_is_encrypted_past_delegations_included() {
        let volume = tempfile::tempdir().expect("volume");
        let seal = IssuerSeal::for_tests(volume.path());
        let files = [
            (
                super::super::pq_key_path(volume.path(), 1),
                IssuerKeyKind::MlDsa87,
                1,
            ),
            (
                super::super::tls_key_path(volume.path(), 1),
                IssuerKeyKind::Tls,
                1,
            ),
            (
                super::super::pq_key_path(volume.path(), 2),
                IssuerKeyKind::MlDsa87,
                2,
            ),
        ];
        for (path, _, _) in &files {
            std::fs::write(path, PRIVATE).expect("clear key");
        }
        let other = volume.path().join("registry.json");
        std::fs::write(&other, b"{}").expect("another file");

        seal.encrypt_remaining(volume.path()).expect("encrypted");
        seal.encrypt_remaining(volume.path())
            .expect("once is enough");

        for (path, kind, epoch) in &files {
            assert!(std::fs::read(path).expect("file").starts_with(SEALED_MAGIC));
            let opened = seal.load(path, *kind, *epoch).expect("opened");
            assert_eq!(opened.as_slice(), PRIVATE);
        }
        assert_eq!(std::fs::read(&other).expect("untouched"), b"{}");
    }

    #[test]
    fn without_the_key_a_clear_file_is_refused_and_left_as_it_was() {
        let volume = tempfile::tempdir().expect("volume");
        let path = super::super::tls_key_path(volume.path(), 1);
        std::fs::write(&path, PRIVATE).expect("clear key");

        let refused =
            IssuerSeal::new(volume.path().join("absent.key")).encrypt_remaining(volume.path());

        assert!(matches!(refused, Err(SealError::KeyUnavailable { .. })));
        assert_eq!(std::fs::read(&path).expect("file"), PRIVATE);
    }
}
