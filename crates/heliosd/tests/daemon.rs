//! Process-level startup refusals that must happen before daemon services start.
#![allow(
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
)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn run_dev(directory: &Path, config: &str) -> Output {
    run_daemon(directory, config, &["run", "--dev"])
}

fn failed_start_diagnostics(directory: &Path, arguments: &[&str]) -> String {
    let output = run_daemon(directory, "wan_iface = [\"wan-test\"\n", arguments);
    assert!(!output.status.success());
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn run_daemon(directory: &Path, config: &str, arguments: &[&str]) -> Output {
    let network_config = directory.join("network.toml");
    fs::write(&network_config, config).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_heliosd"))
        .args(arguments)
        .env("HELIOS_NETWORK_CONFIG", &network_config)
        .env("HELIOS_LOCK_PATH", directory.join("heliosd.lock"))
        .env("HELIOS_UPDATE_STAGING", directory.join("updates"))
        .env("HELIOS_UPDATE_CHANNEL", "daemon-lifecycle-test")
        .env(
            "HELIOS_CERTIFICATE_REGISTRY",
            directory.join("certificate-registry.json"),
        )
        .env("HELIOS_ADMIN_SOCKET", directory.join("admin.sock"))
        .env("RUST_LOG", "info,tss_esapi=warn")
        .env("HELIOS_READY_PATH", directory.join("ready"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run isolated heliosd process");
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().expect("poll heliosd").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().expect("reap heliosd");
            panic!(
                "invalid configuration did not stop startup: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().expect("collect heliosd output")
}

fn assert_startup_refused(directory: &Path, config: &str, expected: &[&str]) {
    let output = run_dev(directory, config);
    assert!(
        !output.status.success(),
        "invalid configuration must stop startup"
    );
    assert!(output.stdout.is_empty());
    for name in ["ready", "admin.sock", "certificate-registry.json"] {
        assert!(!directory.join(name).exists(), "startup created {name}");
    }
    assert_eq!(
        fs::read_to_string(directory.join("network.toml")).unwrap(),
        config
    );
    let diagnostics = String::from_utf8_lossy(&output.stderr);
    for message in expected {
        assert!(
            diagnostics.contains(message),
            "missing {message:?} in {diagnostics}"
        );
    }
}

#[test]
fn dev_start_refuses_an_uncompilable_policy_before_opening_services() {
    let directory = tempfile::tempdir().unwrap();
    assert_startup_refused(
        directory.path(),
        "wan_iface = \"wan-test\"\nsplit_tunnel_cidrs = [\"10.0.0.0/33\"]\n",
        &["split_tunnel_cidrs[0]", "firewall policy does not compile"],
    );
}

#[test]
fn dev_start_refuses_invalid_toml_during_migration_and_invalid_types_during_load() {
    let syntax = tempfile::tempdir().unwrap();
    assert_startup_refused(
        syntax.path(),
        "wan_iface = [\"wan-test\"\n",
        &[
            "migrating the legacy classic key-negotiation floors",
            "TOML parse error",
        ],
    );

    let typed = tempfile::tempdir().unwrap();
    assert_startup_refused(
        typed.path(),
        "wan_iface = 12\n",
        &["loading the network config", "wan_iface"],
    );
}

/// Real-mode starts keep their lock in the test directory through
/// `HELIOS_LOCK_PATH`, which root's runs do not honour: they would take the
/// host's lock under `/run/helios`.
#[cfg(not(any(feature = "netlink", feature = "wireguard")))]
fn skipped_under_root(directory: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let root = fs::metadata(directory).unwrap().uid() == 0;
    if root {
        eprintln!("skipped under root: HELIOS_LOCK_PATH is not honoured");
    }
    root
}

/// A real start, on a build that has no kernel backend: the only build on which
/// this can run without touching the host.
#[cfg(not(any(feature = "netlink", feature = "wireguard")))]
#[test]
fn a_real_start_with_an_unreadable_config_still_reaches_for_the_kill_switch() {
    let directory = tempfile::tempdir().unwrap();
    if skipped_under_root(directory.path()) {
        return;
    }
    let diagnostics = failed_start_diagnostics(directory.path(), &["run"]);
    assert!(diagnostics.contains("TOML parse error"), "{diagnostics}");
    assert!(
        diagnostics.contains("kill-switch NOT engaged"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("inherited WireGuard interface not removed"),
        "{diagnostics}"
    );
}

#[test]
fn a_dev_start_with_an_unreadable_config_touches_no_data_plane() {
    let directory = tempfile::tempdir().unwrap();
    let diagnostics = failed_start_diagnostics(directory.path(), &["run", "--dev"]);
    assert!(diagnostics.contains("TOML parse error"), "{diagnostics}");
    for message in ["kill-switch", "WireGuard interface"] {
        assert!(!diagnostics.contains(message), "{diagnostics}");
    }
}

#[cfg(not(any(feature = "netlink", feature = "wireguard")))]
#[test]
fn a_second_real_instance_is_refused_without_touching_the_data_plane() {
    let directory = tempfile::tempdir().unwrap();
    if skipped_under_root(directory.path()) {
        return;
    }
    let held = fs::File::create(directory.path().join("heliosd.lock")).unwrap();
    held.try_lock().unwrap();

    let diagnostics = failed_start_diagnostics(directory.path(), &["run"]);

    assert!(
        diagnostics.contains("another heliosd is running"),
        "{diagnostics}"
    );
    for message in ["kill-switch", "WireGuard interface", "TOML parse error"] {
        assert!(!diagnostics.contains(message), "{diagnostics}");
    }
}

#[cfg(all(unix, not(any(feature = "netlink", feature = "wireguard"))))]
#[test]
fn a_real_start_that_cannot_open_the_lock_file_touches_no_data_plane() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    if skipped_under_root(directory.path()) {
        return;
    }
    let lock = directory.path().join("heliosd.lock");
    fs::write(&lock, "").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o000)).unwrap();

    let diagnostics = failed_start_diagnostics(directory.path(), &["run"]);

    assert!(diagnostics.contains("nothing was changed"), "{diagnostics}");
    for message in ["kill-switch", "WireGuard interface", "TOML parse error"] {
        assert!(!diagnostics.contains(message), "{diagnostics}");
    }
}
