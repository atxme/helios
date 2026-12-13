//! Privileged, local, network-free helper for application updates.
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
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use helios_update::{
    bundle::{self, BootstrapLayout},
    clear_activation, prepare_switch, read_activation, SwitchGuard, UpdateLayout,
};

const HEALTH_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(
    name = "helios-installer",
    about = "Locally installs an already signed and staged heliosd release"
)]
struct Cli {
    #[command(subcommand)]
    command: CommandKind,
}

#[derive(Subcommand)]
enum CommandKind {
    /// Consumes `/var/lib/helios/updates/activate.json`.
    InstallPending,
    /// Installs a signed bundle on a gateway (ADR-004).
    ///
    /// First deployment and reinstallation alike: the content is fully
    /// verified — hybrid signature, each file's fingerprint, absence of any
    /// extra file — before the slightest write.
    Bootstrap {
        /// Archive produced by `cargo xtask pack`.
        #[arg(long, conflicts_with = "dir")]
        archive: Option<PathBuf>,
        /// Already-extracted bundle directory.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        CommandKind::InstallPending => install_pending(),
        CommandKind::Bootstrap { archive, dir } => bootstrap(archive, dir),
    }
}

/// Installs a signed bundle, then hands control back to the operator.
///
/// The command activates no service and starts nothing: on a fresh gateway,
/// the WireGuard identity does not exist yet and the kill switch would cut
/// off access. The next sequence belongs to the operator, with console
/// access.
fn bootstrap(archive: Option<PathBuf>, dir: Option<PathBuf>) -> Result<()> {
    let update = UpdateLayout::for_daemon(false);
    let layout = BootstrapLayout::system(update);

    let (root, extracted) = match (archive, dir) {
        (Some(archive), _) => {
            let root = extract(&archive)?;
            (root, true)
        }
        (None, Some(dir)) => (dir, false),
        (None, None) => bail!("provide --archive <file.tar.gz> or --dir <directory>"),
    };

    let report = bundle::install(&root, &layout)
        .with_context(|| format!("installing bundle {}", root.display()))?;

    if extracted {
        if let Some(parent) = root.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    let units_reloaded = reload_units();

    println!(
        "helios {} sequence {} installed (channel {})",
        report.version, report.release_sequence, report.channel
    );
    for path in &report.installed {
        println!("  {}", path.display());
    }
    if report.config_preserved {
        println!("  {} kept as is", layout.config_path.display());
    }
    for path in &report.removed {
        println!("  {} removed (replaced by helios)", path.display());
    }
    if let Err(error) = units_reloaded {
        // The files are laid down and verified: failing here would announce
        // a failed installation when it succeeded. We say so loudly, without
        // hiding it, because the units still need reloading.
        eprintln!(
            "\nWARNING: systemd units were not reloaded ({error:#}). \
             Run `systemctl daemon-reload` before activating the services."
        );
    }
    println!("\nNext, with console access:");
    println!("  sudo heliosd provision-tpm     # first deployment only");
    println!("  sudo heliosd init-identity     # shows the gateway's public key");
    println!("  sudo heliosd peer add --name <name> --public-key <key> --admin");
    println!("  sudo systemctl enable --now heliosd helios-update.path helios-update-window.timer");
    Ok(())
}

/// Extracts an archive into a disposable directory and returns the bundle root.
fn extract(archive: &Path) -> Result<PathBuf> {
    if !archive.is_file() {
        bail!("{} not found", archive.display());
    }
    let workspace = std::env::temp_dir().join(format!("helios-bootstrap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).with_context(|| format!("creating {}", workspace.display()))?;

    let status = Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(&workspace)
        .status()
        .context("running tar")?;
    if !status.success() {
        bail!("extraction of {} failed ({status})", archive.display());
    }

    // The archive contains a single root directory. Any other content is an
    // archive that was not produced by `cargo xtask pack`, and whose layout
    // will not be guessed.
    let mut entries: Vec<PathBuf> = fs::read_dir(&workspace)
        .with_context(|| format!("reading {}", workspace.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    match entries.as_slice() {
        [only] if only.is_dir() => Ok(only.clone()),
        _ => bail!(
            "unexpected archive: a single root directory is expected, {} entry(ies) found",
            entries.len()
        ),
    }
}

fn reload_units() -> Result<()> {
    let status = Command::new("systemctl")
        .arg("daemon-reload")
        .status()
        .context("running systemctl daemon-reload")?;
    if !status.success() {
        bail!("systemctl daemon-reload failed ({status})");
    }
    Ok(())
}

/// Consumes one activation request, whatever the outcome.
///
/// The activation is cleared *before* the rollback is attempted, and that
/// order is the point. `helios-update.path` re-triggers this service on the
/// mere existence of the request file, so an activation left behind by a
/// rollback that could not run turns a single failed update into a gateway
/// that restarts every thirty seconds until someone notices. A request that
/// has already restarted the daemon has been consumed; retrying it on its own
/// is never the right answer.
fn install_pending() -> Result<()> {
    let layout = UpdateLayout::for_daemon(false);
    let request = read_activation(&layout.activation_path).context("reading activation")?;
    wait_activation_delay(request.requested_at_unix, request.delay_seconds);

    let guard =
        prepare_switch(&layout, request.release_sequence).context("preparing the atomic switch")?;
    finish_activation(
        activate_and_check(&layout, &guard),
        || guard.confirm(&layout.state_path).map_err(Into::into),
        || restore(&layout, &guard),
        &layout.activation_path,
    )?;
    println!(
        "heliosd {} sequence {} confirmed",
        guard.version, guard.sequence
    );
    Ok(())
}

fn finish_activation(
    outcome: Result<()>,
    confirm: impl FnOnce() -> Result<()>,
    restore: impl FnOnce() -> Result<()>,
    activation_path: &Path,
) -> Result<()> {
    match outcome {
        Ok(()) => {
            if let Err(error) = confirm() {
                clear_activation(activation_path)?;
                restore().context("rollback after confirmation failure")?;
                return Err(error).context("persisting the confirmed sequence");
            }
            clear_activation(activation_path)?;
            Ok(())
        }
        Err(error) => {
            clear_activation(activation_path)?;
            restore()
                .with_context(|| format!("rollback of the previous binary after: {error:#}"))?;
            Err(error)
        }
    }
}

fn activate_and_check(layout: &UpdateLayout, guard: &SwitchGuard) -> Result<()> {
    match fs::remove_file(&layout.ready_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("removing the old readiness marker"),
    }
    restart_service()?;
    wait_ready(
        &layout.ready_path,
        HEALTH_TIMEOUT,
        Some(&guard.version),
        true,
    )
}

fn restore(layout: &UpdateLayout, guard: &SwitchGuard) -> Result<()> {
    guard.rollback()?;
    match fs::remove_file(&layout.ready_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    restart_service()?;
    wait_ready(&layout.ready_path, HEALTH_TIMEOUT, None, true)
        .context("the previous version did not return to a ready state")
}

fn restart_service() -> Result<()> {
    let service = std::env::var("HELIOS_SERVICE_NAME").unwrap_or_else(|_| "heliosd.service".into());
    let status = Command::new("systemctl")
        .args(["restart", &service])
        .status()
        .with_context(|| format!("running systemctl restart {service}"))?;
    if !status.success() {
        bail!("systemctl restart {service} failed with {status}");
    }
    Ok(())
}

fn wait_ready(
    path: &Path,
    timeout: Duration,
    expected_version: Option<&str>,
    require_real: bool,
) -> Result<()> {
    let started = std::time::Instant::now();
    while started.elapsed() < timeout {
        if let Ok(content) = fs::read_to_string(path) {
            if readiness_matches(&content, expected_version, require_real) {
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    bail!(
        "heliosd did not publish the expected version and mode in {} within {} seconds",
        path.display(),
        timeout.as_secs()
    )
}

/// Reads the readiness marker written by `heliosd`.
///
/// `mode_reel` (real mode) is the wire literal `heliosd` writes to that
/// marker file; it is kept as-is here because it is a cross-component
/// protocol string, not a message — renaming it would require a matching
/// change in `heliosd`, which is out of scope for this file.
fn readiness_matches(content: &str, expected_version: Option<&str>, require_real: bool) -> bool {
    let version_ok = expected_version.is_none_or(|version| {
        content
            .lines()
            .any(|line| line == format!("version={version}"))
    });
    let mode_ok = !require_real || content.lines().any(|line| line == "mode_reel=true");
    version_ok && mode_ok
}

fn wait_activation_delay(requested_at: u64, delay: u64) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let activate_at = requested_at.saturating_add(delay);
    if activate_at > now {
        thread::sleep(Duration::from_secs(activate_at.saturating_sub(now)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_directory(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "helios-installer-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ))
    }

    #[test]
    fn readiness_requires_version_and_real_mode() {
        assert!(readiness_matches(
            "version=1.2.0\nmode_reel=true\n",
            Some("1.2.0"),
            true
        ));
        assert!(!readiness_matches(
            "version=1.1.0\nmode_reel=true\n",
            Some("1.2.0"),
            true
        ));
        assert!(!readiness_matches(
            "version=1.2.0\nmode_reel=false\n",
            Some("1.2.0"),
            true
        ));
        assert!(readiness_matches("anything", None, false));
        assert!(readiness_matches(
            "version=1.2.0\nmode_reel=false\n",
            Some("1.2.0"),
            false
        ));
        assert!(readiness_matches("mode_reel=true\n", None, true));
        assert!(!readiness_matches(
            "version=1.2.0-extra\nmode_reel=true",
            Some("1.2.0"),
            true
        ));
        assert!(!readiness_matches("version=1.2.0\n", Some("1.2.0"), true));
        assert!(!readiness_matches(
            "version=1.2.0\nmode_reel=true-extra\n",
            Some("1.2.0"),
            true
        ));
        assert!(!readiness_matches(
            "version=1.2.0 \nmode_reel=true\n",
            Some("1.2.0"),
            true
        ));
        assert!(readiness_matches(
            "version=1.2.0\nmode_reel=true\nfirewall_enforced=false\n",
            Some("1.2.0"),
            true
        ));
    }

    #[test]
    fn command_line_requires_one_bootstrap_source() {
        assert!(matches!(
            Cli::try_parse_from(["helios-installer", "install-pending"])
                .unwrap()
                .command,
            CommandKind::InstallPending
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "helios-installer",
                "bootstrap",
                "--archive",
                "release.tar.gz"
            ])
            .unwrap()
            .command,
            CommandKind::Bootstrap {
                archive: Some(_),
                dir: None
            }
        ));
        assert!(Cli::try_parse_from([
            "helios-installer",
            "bootstrap",
            "--archive",
            "release.tar.gz",
            "--dir",
            "release"
        ])
        .is_err());
        assert!(Cli::try_parse_from(["helios-installer", "bootstrap", "--archive"]).is_err());
        assert!(Cli::try_parse_from(["helios-installer", "bootstrap", "--unknown"]).is_err());
        assert!(Cli::try_parse_from(["helios-installer", "unknown-command"]).is_err());
        assert!(bootstrap(None, None)
            .unwrap_err()
            .to_string()
            .contains("provide"));
    }

    #[test]
    fn readiness_wait_returns_immediately_or_times_out() {
        let directory = test_directory("readiness");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let marker = directory.join("ready");
        fs::write(&marker, "version=2.0.0\nmode_reel=true\n").unwrap();

        wait_ready(&marker, Duration::from_millis(50), Some("2.0.0"), true).unwrap();
        assert!(wait_ready(&marker, Duration::ZERO, Some("different"), true)
            .unwrap_err()
            .to_string()
            .contains("did not publish"));

        fs::remove_dir_all(directory).unwrap();
    }

    /// `extract` names its workspace after the process: two extractions at
    /// once in the test binary would clear each other's directory.
    static EXTRACTION: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn readiness_poll_times_out_on_a_matching_version_in_simulated_mode() {
        let directory = test_directory("simulated-readiness");
        fs::create_dir(&directory).unwrap();
        let marker = directory.join("ready");
        fs::write(&marker, "version=2.0.0\nmode_reel=false\n").unwrap();

        let error =
            wait_ready(&marker, Duration::from_millis(50), Some("2.0.0"), true).unwrap_err();
        assert!(error.to_string().contains("did not publish"));
        assert!(error.to_string().contains(marker.to_str().unwrap()));
        assert!(marker.is_file());

        fs::remove_dir_all(directory).unwrap();
    }

    fn activation_request(name: &str) -> (PathBuf, PathBuf) {
        let root = test_directory(name);
        fs::create_dir(&root).unwrap();
        let request = root.join("activate.json");
        fs::write(&request, b"fixture pending activation").unwrap();
        (root, request)
    }

    #[test]
    fn pending_activation_confirms_and_consumes_request() {
        let (root, request) = activation_request("confirm");
        let confirmed = std::cell::Cell::new(false);
        finish_activation(
            Ok(()),
            || {
                assert!(request.is_file(), "confirmation precedes consumption");
                confirmed.set(true);
                Ok(())
            },
            || panic!("a ready confirmed release must not be rolled back"),
            &request,
        )
        .unwrap();
        assert!(confirmed.get());
        assert!(!request.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn readiness_failure_consumes_request_before_restoring_previous_release() {
        let (root, request) = activation_request("readiness-rollback");
        let restored = std::cell::Cell::new(false);
        let error = finish_activation(
            Err(anyhow::anyhow!("simulated readiness failure")),
            || panic!("an unready release must not be confirmed"),
            || {
                assert!(!request.exists(), "consume before rollback");
                restored.set(true);
                Ok(())
            },
            &request,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "simulated readiness failure");
        assert!(restored.get());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn confirmation_failure_consumes_request_and_restores_previous_release() {
        let (root, request) = activation_request("confirm-rollback");
        let restored = std::cell::Cell::new(false);
        let error = finish_activation(
            Ok(()),
            || bail!("simulated state write failure"),
            || {
                assert!(!request.exists(), "consume before rollback");
                restored.set(true);
                Ok(())
            },
            &request,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "persisting the confirmed sequence");
        assert_eq!(
            error.root_cause().to_string(),
            "simulated state write failure"
        );
        assert!(restored.get());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rollback_failure_is_reported_after_request_is_consumed() {
        let (root, request) = activation_request("rollback-failure");
        let error = finish_activation(
            Err(anyhow::anyhow!("simulated readiness failure")),
            || panic!("an unready release must not be confirmed"),
            || {
                assert!(
                    !request.exists(),
                    "the failed rollback must not cause retry"
                );
                bail!("simulated rollback failure")
            },
            &request,
        )
        .unwrap_err();
        assert!(error.to_string().contains("simulated readiness failure"));
        assert_eq!(error.root_cause().to_string(), "simulated rollback failure");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn extraction_requires_an_archive_with_one_directory_root() {
        let _serial = EXTRACTION
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let directory = test_directory("archive");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("payload/bundle")).unwrap();
        fs::write(directory.join("payload/bundle/manifest.json"), b"{}").unwrap();
        let valid = directory.join("valid.tar.gz");
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&valid)
            .arg("-C")
            .arg(directory.join("payload"))
            .arg("bundle")
            .status()
            .unwrap();
        assert!(status.success());

        let root = extract(&valid).unwrap();
        assert!(root.join("manifest.json").is_file());
        fs::remove_dir_all(root.parent().unwrap()).unwrap();
        assert!(extract(&directory.join("absent.tar.gz")).is_err());

        fs::remove_dir_all(directory).unwrap();
    }

    /// The archive is built with the options of `xtask::archive::tar_args`,
    /// reproduced here so the installer does not depend on the build tool.
    /// Its files then belong to UID 0, not to the operator who packed them.
    #[cfg(unix)]
    #[test]
    fn extraction_accepts_a_deterministic_archive_owned_by_root() {
        let _serial = EXTRACTION
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let directory = test_directory("deterministic-archive");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("payload/bundle")).unwrap();
        fs::write(directory.join("payload/bundle/manifest.json"), b"{}").unwrap();
        fs::write(directory.join("payload/bundle/heliosd"), b"binary").unwrap();
        let archive = directory.join("deterministic.tar.gz");
        let status = Command::new("tar")
            .args([
                "--use-compress-program=gzip -n",
                "--sort=name",
                "--owner=0",
                "--group=0",
                "--numeric-owner",
                "--mtime=@0",
                "--format=gnu",
                "-cf",
            ])
            .arg(&archive)
            .arg("-C")
            .arg(directory.join("payload"))
            .args(["--", "bundle"])
            .status()
            .unwrap();
        assert!(status.success());

        let root = extract(&archive).unwrap();
        assert!(root.join("manifest.json").is_file());
        assert_eq!(fs::read(root.join("heliosd")).unwrap(), b"binary");
        fs::remove_dir_all(root.parent().unwrap()).unwrap();

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn past_activation_times_never_sleep() {
        let started = std::time::Instant::now();
        wait_activation_delay(0, 0);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
