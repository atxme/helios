use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::*;

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

fn root_bytes(root: &TestRoot) -> [u8; 32] {
    let provider = root.provider();
    let key = provider.root_key().expect("root key");
    *key.expose_for_wrapping()
}

fn refusal(result: Result<TestRoot, String>) -> String {
    match result {
        Ok(_) => panic!("the persistent test vault must be refused"),
        Err(message) => message,
    }
}

/// A vault directory and a key file under a private temporary directory.
struct Fixture {
    _guard: tempfile::TempDir,
    vault: PathBuf,
    key: PathBuf,
}

fn fixture(vault_mode: u32, key_bytes: &[u8], key_mode: u32) -> Fixture {
    let guard = tempfile::tempdir().expect("tempdir");
    let vault = guard.path().join("vault");
    std::fs::create_dir(&vault).expect("vault dir");
    std::fs::set_permissions(&vault, std::fs::Permissions::from_mode(vault_mode))
        .expect("vault mode");
    let key = guard.path().join("vault.key");
    std::fs::write(&key, key_bytes).expect("key file");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(key_mode)).expect("key mode");
    Fixture {
        _guard: guard,
        vault,
        key,
    }
}

#[test]
fn ephemeral_roots_differ_and_dir_is_private() {
    let first = TestRoot::ephemeral().expect("first");
    let second = TestRoot::ephemeral().expect("second");

    assert!(first.is_ephemeral());
    assert_ne!(root_bytes(&first), root_bytes(&second));
    assert!(first.dir().is_dir());
    assert_eq!(mode_of(first.dir()), 0o700);
}

#[test]
fn ephemeral_dir_is_removed_on_drop() {
    let root = TestRoot::ephemeral().expect("ephemeral");
    let dir = root.dir().to_path_buf();
    assert!(dir.is_dir());

    drop(root);

    assert!(!dir.exists(), "the ephemeral vault survived its owner");
}

#[test]
fn persistent_reads_the_key_and_is_stable() {
    let fixture = fixture(0o700, &[7u8; 32], 0o600);

    let first = TestRoot::persistent(&fixture.vault, &fixture.key).expect("first");
    let second = TestRoot::persistent(&fixture.vault, &fixture.key).expect("second");

    assert!(!first.is_ephemeral());
    assert_eq!(first.dir(), fixture.vault.as_path());
    assert_eq!(root_bytes(&first), [7u8; 32], "the root is the key file");
    assert_eq!(root_bytes(&first), root_bytes(&second));
    assert_eq!(*first.identity_key(), *second.identity_key());
}

#[test]
fn persistent_refuses_bad_key_files() {
    let cases: [(&str, Vec<u8>, u32); 2] = [
        ("31 bytes", vec![1u8; 31], 0o600),
        ("33 bytes", vec![1u8; 33], 0o600),
    ];
    for (case, bytes, mode) in cases {
        let fixture = fixture(0o700, &bytes, mode);
        let message = refusal(TestRoot::persistent(&fixture.vault, &fixture.key));
        assert!(
            message.contains(&fixture.key.display().to_string()),
            "{case}: the message must name the key file: {message}"
        );
    }
}

#[test]
fn persistent_refuses_a_key_file_readable_by_others() {
    let fixture = fixture(0o700, &[1u8; 32], 0o640);
    let message = refusal(TestRoot::persistent(&fixture.vault, &fixture.key));
    assert!(
        message.contains(&fixture.key.display().to_string()),
        "the message must name the key file: {message}"
    );
}

#[test]
fn persistent_refuses_a_symbolic_link_as_key_file() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    let target = fixture.vault.parent().expect("parent").join("target.key");
    std::fs::rename(&fixture.key, &target).expect("move key");
    std::os::unix::fs::symlink(&target, &fixture.key).expect("symlink");

    let message = refusal(TestRoot::persistent(&fixture.vault, &fixture.key));
    assert!(
        message.contains(&fixture.key.display().to_string()),
        "the message must name the key file: {message}"
    );
}

#[test]
fn persistent_refuses_a_missing_key_file_and_does_not_create_it() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    std::fs::remove_file(&fixture.key).expect("remove key");

    let message = refusal(TestRoot::persistent(&fixture.vault, &fixture.key));

    assert!(
        message.contains(&fixture.key.display().to_string()),
        "the message must name the key file: {message}"
    );
    assert!(
        !fixture.key.exists(),
        "Orion must never create the key file"
    );
}

#[test]
fn persistent_refuses_a_shared_dir() {
    let fixture = fixture(0o755, &[1u8; 32], 0o600);
    let message = refusal(TestRoot::persistent(&fixture.vault, &fixture.key));
    assert!(
        message.contains(&fixture.vault.display().to_string()),
        "the message must name the vault directory: {message}"
    );
}

#[test]
fn persistent_refuses_a_missing_dir() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    let missing = fixture.vault.join("absent");

    let message = refusal(TestRoot::persistent(&missing, &fixture.key));

    assert!(
        message.contains(&missing.display().to_string()),
        "{message}"
    );
    assert!(!missing.exists(), "the vault directory must not be created");
}

#[test]
fn provider_is_not_hardware_backed() {
    let root = TestRoot::ephemeral().expect("ephemeral");
    assert!(!root.provider().hardware_backed());
}
