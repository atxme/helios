//! Host and process preconditions, settled before the first secret exists.
//!
//! Two guards, consulted by `main` and by the daemon before any key is loaded
//! or any backend is built: what this kernel actually offers (which decides
//! simulation), and whether this process can refuse to be dumped.

use std::ffi::OsString;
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
///
/// One per network namespace, the scope of an nftables table and of an
/// interface name. `HELIOS_LOCK_PATH` moves it for an unprivileged run only, a
/// bench that cannot write `/run/helios`: root's path cannot be moved.
pub(crate) fn instance_lock_path() -> PathBuf {
    let (euid, netns_inode) = lock_scope();
    lock_path_for(euid, std::env::var_os("HELIOS_LOCK_PATH"), netns_inode)
}

/// The effective user, and the inode of this process's network namespace.
#[cfg(unix)]
fn lock_scope() -> (u32, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `geteuid` takes no argument, touches no memory and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let netns = std::fs::metadata("/proc/self/ns/net").ok();
    (euid, netns.map(|netns| netns.ino()))
}

#[cfg(not(unix))]
fn lock_scope() -> (u32, Option<u64>) {
    (0, None)
}

fn lock_path_for(euid: u32, moved: Option<OsString>, netns_inode: Option<u64>) -> PathBuf {
    if let Some(moved) = moved.filter(|_| euid != 0) {
        return moved.into();
    }
    let name = netns_inode.map_or_else(
        || "heliosd.lock".to_string(),
        |inode| format!("heliosd.{inode}.lock"),
    );
    Path::new("/run/helios").join(name)
}

/// Why the instance lock was not taken.
#[derive(Debug)]
pub(crate) enum LockFailure {
    /// Another instance may own the data plane: stop without touching it.
    Refused(anyhow::Error),
    /// Nothing suggests one: a startup error, handled fail-closed.
    Unavailable(anyhow::Error),
}

const LOCK_RETRIES: u32 = 5;
const LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(20);

/// Takes the instance lock, held until the returned file is dropped.
pub(crate) fn take_instance_lock(path: &Path) -> Result<File, LockFailure> {
    let open = || -> std::io::Result<File> {
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path)
    };
    let file = open().map_err(|error| {
        if may_be_held_elsewhere(error.kind(), path) {
            LockFailure::Refused(anyhow::Error::from(error).context(format!(
                "cannot open the instance lock {}, another heliosd may hold it: nothing was \
                 changed",
                path.display()
            )))
        } else {
            LockFailure::Unavailable(
                anyhow::Error::from(error)
                    .context(format!("opening the instance lock {}", path.display())),
            )
        }
    })?;
    let mut locked = file.try_lock();
    // `heliosd peer` takes the lock shared for an instant to ask whether a
    // daemon runs. Only this exclusive lock proves there is no other one.
    for _ in 0..LOCK_RETRIES {
        if !matches!(locked, Err(TryLockError::WouldBlock)) {
            break;
        }
        std::thread::sleep(LOCK_RETRY_DELAY);
        locked = file.try_lock();
    }
    match locked {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(LockFailure::Refused(anyhow::anyhow!(
            "another heliosd is running ({} is locked): nothing was changed",
            path.display()
        ))),
        Err(TryLockError::Error(error)) => Err(LockFailure::Unavailable(
            anyhow::Error::from(error).context(format!("locking {}", path.display())),
        )),
    }
}

/// Whether a lock file that failed to open with `kind` may be held by another
/// instance.
fn may_be_held_elsewhere(kind: std::io::ErrorKind, path: &Path) -> bool {
    use std::io::ErrorKind::{NotFound, PermissionDenied, ReadOnlyFilesystem};
    // A file that cannot even be looked up is not proven absent.
    matches!(kind, PermissionDenied | ReadOnlyFilesystem)
        && !matches!(path.symlink_metadata(), Err(error) if error.kind() == NotFound)
}

/// Runs `run` while holding the instance lock of `path` (`None`: a simulation,
/// which takes none). `run` receives the failure it has to report when the
/// lock could not be taken for a reason that names no other instance.
pub(crate) async fn holding_instance_lock(
    path: Option<&Path>,
    run: impl AsyncFnOnce(Option<anyhow::Error>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let (held, failure) = match path.map(take_instance_lock) {
        None => (None, None),
        Some(Ok(lock)) => (Some(lock), None),
        Some(Err(LockFailure::Refused(error))) => return Err(error),
        Some(Err(LockFailure::Unavailable(error))) => (None, Some(error)),
    };
    let result = run(failure).await;
    drop(held);
    result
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
        let _lock = take_instance_lock(&path).expect("free");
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
        let second = take_instance_lock(&path);
        // SIGKILL: nothing in the holder gets to release anything.
        child.kill().expect("kill the holder");
        child.wait().expect("reap the holder");

        assert!(held, "the holder never took the lock");
        assert!(
            matches!(second, Err(LockFailure::Refused(_))),
            "two instances"
        );
        assert!(take_instance_lock(&path).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn the_instance_lock_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("run/heliosd.lock");
        let _lock = take_instance_lock(&path).expect("free");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn the_instance_lock_is_held_for_as_long_as_the_returned_file_lives() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("heliosd.lock");

        let first = take_instance_lock(&path).expect("free");
        assert!(matches!(
            take_instance_lock(&path),
            Err(LockFailure::Refused(_))
        ));
        drop(first);
        assert!(take_instance_lock(&path).is_ok());
    }

    #[tokio::test]
    async fn the_instance_lock_is_held_for_the_whole_run() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("heliosd.lock");

        holding_instance_lock(Some(&path), async |failure| {
            assert!(failure.is_none());
            tokio::task::yield_now().await;
            assert!(matches!(
                take_instance_lock(&path),
                Err(LockFailure::Refused(_))
            ));
            Ok(())
        })
        .await
        .expect("run");

        assert!(take_instance_lock(&path).is_ok());
    }

    #[tokio::test]
    async fn a_held_lock_stops_before_the_run() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("heliosd.lock");
        let _first = take_instance_lock(&path).expect("free");

        let error = holding_instance_lock(Some(&path), async |_| panic!("must not run"))
            .await
            .expect_err("held");

        assert!(error.to_string().contains("another heliosd is running"));
    }

    #[test]
    fn a_lock_file_that_exists_and_cannot_be_opened_may_be_held_elsewhere() {
        use std::io::ErrorKind::{NotADirectory, PermissionDenied, ReadOnlyFilesystem};
        let directory = tempfile::tempdir().expect("temp dir");
        let present = directory.path().join("heliosd.lock");
        std::fs::write(&present, b"").expect("lock file");
        let absent = directory.path().join("absent.lock");

        for kind in [PermissionDenied, ReadOnlyFilesystem] {
            assert!(may_be_held_elsewhere(kind, &present), "{kind:?}");
            assert!(!may_be_held_elsewhere(kind, &absent), "{kind:?}");
        }
        assert!(!may_be_held_elsewhere(NotADirectory, &present));
    }

    #[cfg(unix)]
    #[test]
    fn an_unopenable_existing_lock_file_refuses_and_a_missing_one_does_not() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let directory = tempfile::tempdir().expect("temp dir");

        // A file that cannot even be created: nobody can be holding it.
        let blocker = directory.path().join("blocker");
        std::fs::write(&blocker, b"").expect("blocker");
        assert!(matches!(
            take_instance_lock(&blocker.join("heliosd.lock")),
            Err(LockFailure::Unavailable(_))
        ));

        // Root opens a file whatever its mode: nothing to assert there.
        if std::fs::metadata(directory.path()).expect("owner").uid() == 0 {
            return;
        }
        let path = directory.path().join("heliosd.lock");
        std::fs::write(&path, b"").expect("lock file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        let Err(LockFailure::Refused(error)) = take_instance_lock(&path) else {
            panic!("an unopenable lock file must refuse the start");
        };
        assert!(
            error.to_string().contains("nothing was changed"),
            "{error:#}"
        );
    }

    #[test]
    fn root_cannot_move_the_instance_lock() {
        let moved = Some(OsString::from("/tmp/elsewhere.lock"));
        assert_eq!(
            lock_path_for(0, moved.clone(), Some(4_026_531_840)),
            Path::new("/run/helios/heliosd.4026531840.lock")
        );
        assert_eq!(
            lock_path_for(0, moved.clone(), None),
            Path::new("/run/helios/heliosd.lock")
        );
        assert_eq!(
            lock_path_for(1000, moved, Some(1)),
            Path::new("/tmp/elsewhere.lock")
        );
        assert_eq!(
            lock_path_for(1000, None, Some(1)),
            Path::new("/run/helios/heliosd.1.lock")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_lock_is_named_after_the_network_namespace() {
        use std::os::unix::fs::MetadataExt;
        let inode = std::fs::metadata("/proc/self/ns/net")
            .expect("network namespace")
            .ino();
        if std::env::var_os("HELIOS_LOCK_PATH").is_none() {
            assert_eq!(
                instance_lock_path(),
                PathBuf::from(format!("/run/helios/heliosd.{inode}.lock"))
            );
        }
    }

    /// The CLI asks whether a daemon runs by taking the lock shared for an
    /// instant: a start that meets it must not mistake it for a daemon.
    #[test]
    fn a_passing_probe_does_not_refuse_the_start() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("heliosd.lock");
        std::fs::write(&path, b"").expect("lock file");
        let probe = File::open(&path).expect("open");
        probe.try_lock_shared().expect("probe");
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            drop(probe);
        });

        let taken = take_instance_lock(&path);
        release.join().expect("probe thread");

        assert!(taken.is_ok(), "{:?}", taken.err());
        assert!(
            matches!(take_instance_lock(&path), Err(LockFailure::Refused(_))),
            "a held exclusive lock still refuses a second instance"
        );
    }
}
