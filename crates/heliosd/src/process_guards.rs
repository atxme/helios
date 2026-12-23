//! Host and process preconditions, settled before the first secret exists.
//!
//! Two guards, consulted by `main` and by the daemon before any key is loaded
//! or any backend is built: what this kernel actually offers (which decides
//! simulation), and whether this process can refuse to be dumped.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use tracing::{info, warn};

/// Determines whether we are under WSL2 (Microsoft kernel).
fn is_wsl2() -> bool {
    std::fs::read_to_string("/proc/version")
        .map(|v| v.to_ascii_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

/// Checks whether the kernel WireGuard module is loaded.
fn wireguard_module_present() -> bool {
    std::path::Path::new("/sys/module/wireguard").exists()
}

/// Resolves dry-run mode: explicit (`--dev`) or auto-detected (WSL2 without WireGuard).
pub(crate) fn resolve_dry_run(explicit_dev: bool) -> bool {
    if explicit_dev {
        info!("--dev mode enabled: simulating WireGuard, nftables and TPM");
        return true;
    }
    if is_wsl2() && !wireguard_module_present() {
        warn!(
            "WSL2 detected without the WireGuard module — automatically switching \
             to dev mode (simulation without crypto)"
        );
        return true;
    }
    false
}

/// The file whose lock is the right to drive the data plane of this host.
pub(crate) fn instance_lock_path() -> PathBuf {
    std::env::var_os("HELIOS_LOCK_PATH")
        .map_or_else(|| "/run/helios/heliosd.lock".into(), PathBuf::from)
}

/// Takes the instance lock. `Ok(None)`: another process holds it. Never waits.
///
/// An advisory `flock(2)` through [`File::try_lock`], like Astra's volume lock:
/// the kernel releases it when the holding process ends, however it ends. The
/// returned file holds the lock until it is dropped.
pub(crate) fn try_lock_instance(path: &Path) -> std::io::Result<Option<File>> {
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Makes the process non-dumpable, **before** the first key is loaded.
///
/// `LimitCORE=0` in the unit covers the service started by systemd; this covers
/// every other way `heliosd` is launched, and it also removes the ptrace
/// attachability that `PR_SET_DUMPABLE=1` grants to same-uid processes.
///
/// Fatal outside `--dev`: a daemon that cannot make itself non-dumpable would
/// hold the gateway identity in a process anyone of the same user can dump, and
/// that is not a warning-level fact (ADR-006 §6).
#[cfg(unix)]
pub(crate) fn forbid_core_dumps(dry_run: bool) -> anyhow::Result<()> {
    // SAFETY: `prctl` with PR_SET_DUMPABLE takes an int and touches only this
    // process's own attributes.
    let applied = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) };
    if applied != 0 {
        let cause = std::io::Error::last_os_error();
        if dry_run {
            warn!("PR_SET_DUMPABLE refused ({cause}) — tolerated in --dev only");
            return Ok(());
        }
        anyhow::bail!("PR_SET_DUMPABLE refused: {cause}");
    }
    // Reading it back rather than trusting the return code: the value is what
    // the kernel will actually honour on a crash.
    // SAFETY: `prctl` with PR_GET_DUMPABLE takes no further argument and only
    // reads this process's own attribute; it touches no memory of ours.
    let effective = unsafe { libc::prctl(libc::PR_GET_DUMPABLE) };
    anyhow::ensure!(
        effective == 0,
        "PR_SET_DUMPABLE accepted but PR_GET_DUMPABLE reports {effective}"
    );
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn forbid_core_dumps(_dry_run: bool) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_development_mode_always_wins_auto_detection() {
        assert!(resolve_dry_run(true));
    }

    #[test]
    fn automatic_development_mode_matches_the_detected_kernel() {
        assert_eq!(
            resolve_dry_run(false),
            is_wsl2() && !wireguard_module_present()
        );
    }

    #[cfg(unix)]
    #[test]
    fn process_is_made_non_dumpable_before_loading_secrets() {
        forbid_core_dumps(false).expect("this process must control its dumpability");
        // SAFETY: PR_GET_DUMPABLE has no pointer argument and only reads the
        // current test process attribute.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
    }

    const LOCK_CHILD: &str = "HELIOS_TEST_LOCK_CHILD";

    /// The child half: holds the lock until it is killed.
    #[test]
    fn hold_the_instance_lock_for_a_parent_test() {
        let Some(path) = std::env::var_os(LOCK_CHILD).map(PathBuf::from) else {
            return;
        };
        let _lock = try_lock_instance(&path).expect("lock").expect("free");
        std::fs::write(path.with_extension("held"), b"").expect("signal");
        std::thread::sleep(std::time::Duration::from_secs(30));
    }

    #[test]
    fn the_instance_lock_refuses_a_second_process_and_dies_with_the_first() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("run/heliosd.lock");
        let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "process_guards::tests::hold_the_instance_lock_for_a_parent_test",
            ])
            .env(LOCK_CHILD, &path)
            .spawn()
            .expect("child");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !path.with_extension("held").exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let held = path.with_extension("held").exists();
        let second = try_lock_instance(&path);
        // SIGKILL: nothing in the holder gets to release anything.
        child.kill().expect("kill the holder");
        child.wait().expect("reap the holder");

        assert!(held, "the holder never took the lock");
        assert!(second.expect("lock file").is_none(), "two instances");
        assert!(try_lock_instance(&path).expect("lock file").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn the_instance_lock_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("run/heliosd.lock");
        let _lock = try_lock_instance(&path).expect("lock").expect("free");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
