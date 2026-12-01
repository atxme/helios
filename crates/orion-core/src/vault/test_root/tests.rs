use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

/// Asserts a refusal names the path and gives the expected reason.
fn assert_refused(result: Result<TestRoot, String>, path: &Path, reason: &str) {
    let message = refusal(result);
    assert!(
        message.contains(&path.display().to_string()),
        "the message must name the path: {message}"
    );
    assert!(
        message.contains(reason),
        "the message must give the reason {reason:?}: {message}"
    );
}

#[test]
fn persistent_refuses_a_key_file_of_31_bytes() {
    let fixture = fixture(0o700, &[1u8; 31], 0o600);
    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.key,
        "moins de 32 octets",
    );
}

#[test]
fn persistent_refuses_a_key_file_of_33_bytes() {
    let fixture = fixture(0o700, &[1u8; 33], 0o600);
    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.key,
        "plus de 32 octets",
    );
}

#[test]
fn persistent_refuses_a_key_file_readable_by_others() {
    let fixture = fixture(0o700, &[1u8; 32], 0o640);
    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.key,
        "mode 640 au lieu de 600",
    );
}

#[test]
fn persistent_refuses_a_setuid_key_file() {
    let fixture = fixture(0o700, &[1u8; 32], 0o4600);
    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.key,
        "mode 4600 au lieu de 600",
    );
}

#[test]
fn persistent_refuses_a_symbolic_link_as_key_file() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    let target = fixture.vault.parent().expect("parent").join("target.key");
    std::fs::rename(&fixture.key, &target).expect("move key");
    std::os::unix::fs::symlink(&target, &fixture.key).expect("symlink");

    // The open itself refuses the link: no by-path check runs before it.
    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.key,
        "lien symbolique refusé",
    );
}

#[test]
fn persistent_refuses_a_fifo_as_key_file_without_blocking() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    std::fs::remove_file(&fixture.key).expect("remove key");
    let path = std::ffi::CString::new(fixture.key.as_os_str().as_bytes()).expect("path");
    // SAFETY: `path` is a valid NUL-terminated string that outlives the call.
    let made = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
    assert_eq!(made, 0, "mkfifo");

    // Without O_NONBLOCK this open would wait for a writer forever.
    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.key,
        "doit être un fichier régulier",
    );
}

#[test]
fn persistent_refuses_a_missing_key_file_and_does_not_create_it() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    std::fs::remove_file(&fixture.key).expect("remove key");

    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.key,
        "fichier de clé absent",
    );
    assert!(
        !fixture.key.exists(),
        "Orion must never create the key file"
    );
}

#[test]
fn persistent_refuses_a_shared_dir() {
    let fixture = fixture(0o755, &[1u8; 32], 0o600);
    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.vault,
        "mode 755 au lieu de 700",
    );
}

#[test]
fn persistent_refuses_a_setgid_dir() {
    let fixture = fixture(0o2700, &[1u8; 32], 0o600);
    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.vault,
        "mode 2700 au lieu de 700",
    );
}

#[test]
fn persistent_refuses_a_symbolic_link_as_vault_dir() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    let real = fixture.vault.parent().expect("parent").join("real-vault");
    std::fs::rename(&fixture.vault, &real).expect("move vault");
    std::os::unix::fs::symlink(&real, &fixture.vault).expect("symlink");

    assert_refused(
        TestRoot::persistent(&fixture.vault, &fixture.key),
        &fixture.vault,
        "dossier réel",
    );
}

#[test]
fn persistent_refuses_a_missing_dir() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    let missing = fixture.vault.join("absent");

    assert_refused(
        TestRoot::persistent(&missing, &fixture.key),
        &missing,
        "introuvable",
    );
    assert!(!missing.exists(), "the vault directory must not be created");
}

#[test]
fn a_file_created_here_is_owned_by_the_effective_user() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    let uid = effective_uid();

    assert_eq!(
        std::fs::symlink_metadata(&fixture.key)
            .expect("metadata")
            .uid(),
        uid,
        "a file this process creates must carry the effective uid"
    );
    read_key_file(&fixture.key, uid).expect("the key file passes the owner check");
    check_private_dir(&fixture.vault, uid).expect("the vault dir passes the owner check");
}

#[test]
fn a_file_of_another_owner_is_refused() {
    let fixture = fixture(0o700, &[1u8; 32], 0o600);
    let other = effective_uid().wrapping_add(1);

    let message = read_key_file(&fixture.key, other).expect_err("another owner");
    assert!(
        message.contains("n'appartient pas à l'utilisateur courant"),
        "{message}"
    );
}

#[test]
fn provider_is_not_hardware_backed() {
    let root = TestRoot::ephemeral().expect("ephemeral");
    assert!(!root.provider().hardware_backed());
}
