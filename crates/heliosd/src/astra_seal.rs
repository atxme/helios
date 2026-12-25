//! The key Astra encrypts its delegated issuer under (ADR-008 §3).
//!
//! Derived from the TPM secret at each start and left in `/run`, which is
//! memory: never on disk, and never Astra's to compute. Astra cannot reach the
//! TPM, whose owner hierarchy would let it destroy the anti-rollback counter.
//!
//! The daemon has no right to give a file away. The directory is created at
//! boot by the tmpfiles entry `scripts/deploy.sh` installs, setgid and owned by
//! Astra's group, so the file below is born readable by that group alone.

use std::path::Path;

use anyhow::Context as _;
use aws_lc_rs::hkdf;
use zeroize::Zeroizing;

const INFO: &[u8] = b"helios/astra-issuer-seal/v1";

/// Leaves the key of this boot at `path`, or removes the one a previous start
/// left when this one has no TPM secret.
pub fn hand_over(tpm_secret: Option<&[u8; 32]>, path: &Path) -> anyhow::Result<()> {
    let Some(secret) = tpm_secret else {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(error).with_context(|| format!("removing {}", path.display()))
            }
            _ => Ok(()),
        };
    };
    let key = derive(secret)?;
    if let Some(directory) = path.parent() {
        aether::private_file::create_private_dir(directory)
            .with_context(|| format!("creating {}", directory.display()))?;
    }
    aether::private_file::write_private_atomic(path, key.as_slice())
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640))
            .with_context(|| format!("opening {} to Astra's group", path.display()))?;
    }
    Ok(())
}

fn derive(secret: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0_u8; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(secret)
        .expand(&[INFO], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(key.as_mut_slice()))
        .map_err(|_| anyhow::anyhow!("deriving the key handed to Astra"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [3; 32];

    #[test]
    fn the_key_handed_to_astra_is_stable_and_never_the_tpm_secret() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("astra/issuer-seal.key");

        hand_over(Some(&SECRET), &path).expect("first start");
        let first = std::fs::read(&path).expect("key");
        hand_over(Some(&SECRET), &path).expect("second start");

        assert_eq!(std::fs::read(&path).expect("key"), first);
        assert_eq!(first.len(), 32);
        assert_ne!(first, SECRET);
        hand_over(Some(&[4; 32]), &path).expect("another gateway");
        assert_ne!(std::fs::read(&path).expect("key"), first);
    }

    #[cfg(unix)]
    #[test]
    fn the_key_is_readable_by_its_group_and_by_nobody_else() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("astra/issuer-seal.key");

        hand_over(Some(&SECRET), &path).expect("handed over");

        let mode = |path: &Path| std::fs::metadata(path).expect("mode").permissions().mode();
        assert_eq!(mode(&path) & 0o777, 0o640);
        assert_eq!(mode(path.parent().expect("directory")) & 0o777, 0o700);
    }

    #[test]
    fn a_start_without_a_tpm_secret_leaves_no_key_behind() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("issuer-seal.key");
        hand_over(Some(&SECRET), &path).expect("handed over");

        hand_over(None, &path).expect("removed");
        hand_over(None, &path).expect("nothing to remove");

        assert!(!path.exists());
    }
}
