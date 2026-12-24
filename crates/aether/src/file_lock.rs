//! Advisory lock shared by every writer of one file.
//!
//! [`crate::private_file::write_private_atomic`] keeps a reader from seeing
//! half a file; it does not keep two writers, in two processes or in one, from
//! each rewriting the file the other has just replaced. A writer takes this
//! lock before the read its write is built from, and holds it until the write.
//!
//! The lock is `flock(2)` through [`std::fs::File::try_lock`], on a **sibling**
//! `<file>.lock`: the guarded file is replaced by a rename, which would leave a
//! lock taken on it behind. The sibling is created 0600, opened without
//! following a symbolic link, and never written, removed nor renamed. The lock
//! goes with its holder, however it ends.
//!
//! The wait is bounded by [`LOCK_WAIT`]: a suspended holder makes the others
//! fail, never hang. The lock is not reentrant: a second acquisition by the
//! holder fails like any other.
//!
//! # Order
//!
//! Two files are guarded this way, `network.toml` and the sealed static-PSK
//! table. No path holds both locks. One that had to would take
//! `network.toml`'s first.
//!
//! It only orders the writers that take it: an editor does not. The deployment
//! scripts that rewrite `network.toml` take it with `flock(1)`, the same
//! `flock(2)`.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Error, ErrorKind, Result};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Longest wait for a lock. A holder reads, edits and renames one small file.
/// Kept below the five seconds a client waits for its commit (V5 spec §4.5).
pub const LOCK_WAIT: Duration = Duration::from_secs(2);

const RETRY_EVERY: Duration = Duration::from_millis(20);

/// The lock of one guarded file, released when dropped.
#[derive(Debug)]
pub struct FileLock {
    _file: File,
}

impl FileLock {
    /// Takes the lock of `guarded` if it is free, without waiting; `None` when
    /// another writer holds it.
    pub fn try_acquire(guarded: &Path) -> Result<Option<Self>> {
        let file = open(&lock_path(guarded))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    /// Takes the lock of `guarded`, blocking for at most [`LOCK_WAIT`].
    ///
    /// An async caller runs this on a blocking thread.
    pub fn acquire(guarded: &Path) -> Result<Self> {
        let path = lock_path(guarded);
        let file = open(&path)?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::Error(error)) => return Err(error),
                Err(TryLockError::WouldBlock) if started.elapsed() < LOCK_WAIT => {
                    std::thread::sleep(RETRY_EVERY);
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(Error::new(
                        ErrorKind::TimedOut,
                        format!(
                            "{} is still locked by another writer after {} s",
                            path.display(),
                            LOCK_WAIT.as_secs()
                        ),
                    ))
                }
            }
        }
    }
}

/// The sibling of `guarded` that carries its lock.
fn lock_path(guarded: &Path) -> PathBuf {
    let mut name = guarded.as_os_str().to_owned();
    name.push(".lock");
    name.into()
}

fn open(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        crate::private_file::create_private_dir(parent)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    #[cfg(target_os = "linux")]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW);
    #[cfg(not(target_os = "linux"))]
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("{} is a symbolic link", path.display()),
        ));
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_lock_is_refused_after_the_bound_and_free_once_released() {
        let directory = tempfile_dir("held");
        let guarded = directory.join("guarded");
        let first = FileLock::acquire(&guarded).expect("free");

        let started = Instant::now();
        let error = FileLock::acquire(&guarded).expect_err("held");

        assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
        assert!(started.elapsed() >= LOCK_WAIT);
        drop(first);
        FileLock::acquire(&guarded).expect("released");
        assert!(directory.join("guarded.lock").exists(), "never removed");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_private_and_a_symbolic_link_is_not_followed() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile_dir("private");
        let guarded = directory.join("guarded");
        drop(FileLock::acquire(&guarded).expect("free"));
        let mode = std::fs::metadata(directory.join("guarded.lock"))
            .expect("lock file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let target = directory.join("target");
        std::os::unix::fs::symlink(&target, directory.join("linked.lock")).expect("link");
        FileLock::acquire(&directory.join("linked")).expect_err("a link is not followed");
        assert!(!target.exists(), "nothing was created through the link");
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// What lets the deployment scripts take this lock: `flock(1)` uses the
    /// same primitive, so each excludes the other.
    #[cfg(target_os = "linux")]
    #[test]
    fn flock_1_and_this_lock_exclude_each_other() {
        let directory = tempfile_dir("flock");
        let guarded = directory.join("guarded");
        let shell_takes_it = || {
            std::process::Command::new("flock")
                .args(["-x", "-n"])
                .arg(directory.join("guarded.lock"))
                .arg("true")
                .status()
                .expect("flock(1)")
                .success()
        };

        let held = FileLock::acquire(&guarded).expect("free");
        assert!(!shell_takes_it());
        drop(held);
        assert!(shell_takes_it());
        let _ = std::fs::remove_dir_all(&directory);
    }

    fn tempfile_dir(tag: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "aether-file-lock-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("test directory");
        directory
    }
}
