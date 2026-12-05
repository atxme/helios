//! Tests of [`EngineService::open_headless`], on the headless test vault.
//!
//! Each test opens its own vault directory. The process-wide test sealing and
//! protected root are installed by the binary, never here, so several vaults
//! can be opened in one test binary.

use super::*;
use crate::client::in_process;
use crate::command::{EngineCommand, EngineReply, ProfileDraft};
use orion_core::backend::dryrun::DryRunBackend;
use orion_core::vault::test_root::TestRoot;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// A scratch directory holding a private vault directory and key files.
///
/// Key files sit beside the vault, not inside it: a key is not vault data.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("orion-headless-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch directory");
        Self(path)
    }

    fn vault(&self) -> PathBuf {
        let vault = self.0.join("vault");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&vault)
            .expect("private vault directory");
        vault
    }

    /// A 32-byte key file, mode 0600, written once under `name`.
    fn key(&self, name: &str, fill: u8) -> PathBuf {
        let path = self.0.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("key file");
        std::io::Write::write_all(&mut file, &[fill; 32]).expect("key bytes");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dry_run() -> Arc<dyn VpnBackend> {
    Arc::new(DryRunBackend::default())
}

fn config_of(reply: Result<EngineReply, String>) -> crate::view::ConfigView {
    match reply {
        Ok(EngineReply::Config(view)) => view,
        other => panic!("unexpected reply: {other:?}"),
    }
}

/// Saves a profile named `poste` through the client, with a staged key.
async fn save_poste(client: &crate::client::EngineClient) {
    let public_key = match client.call(EngineCommand::GeneratePrivateKey).await {
        Ok(EngineReply::PublicKey(public_key)) => public_key,
        other => panic!("unexpected reply: {other:?}"),
    };
    assert!(!public_key.is_empty());
    let draft: ProfileDraft = serde_json::from_value(serde_json::json!({
        "name": "poste",
        "endpoint": "203.0.113.10:51820",
        "peer_public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "allowed_ips": "0.0.0.0/0",
        "persistent_keepalive": 25,
        "useStagedKey": true,
    }))
    .expect("a draft deserialises");
    client
        .call(EngineCommand::SaveProfile { draft })
        .await
        .expect("the profile is saved");
}

fn listed(view: &crate::view::ConfigView, name: &str) -> bool {
    view.profiles.iter().any(|profile| profile.name == name)
}

/// Every regular file under `dir`, recursively.
fn files_under(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("readable directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            files_under(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn headless_posture_states_no_hardware() {
    let root = TestRoot::ephemeral().expect("an ephemeral test vault");
    let service =
        EngineService::open_headless(&root, dry_run(), None, "0.0.0-test").expect("the engine");

    let posture = service.vault_posture().expect("the posture is readable");
    assert!(!posture.hardware_backed);
    assert!(posture.software_keystore, "the software waiver is not set");
    assert!(
        posture.unencrypted_volume_waived,
        "the volume waiver is not set"
    );
}

#[tokio::test]
async fn headless_profile_survives_a_reopen_with_the_same_key() {
    let scratch = Scratch::new("reopen");
    let vault = scratch.vault();
    let key = scratch.key("key", 0x5a);
    {
        let root = TestRoot::persistent(&vault, &key).expect("the persistent test vault");
        let service =
            EngineService::open_headless(&root, dry_run(), None, "0.0.0-test").expect("engine");
        let (client, _events) = in_process(service).await.expect("the session opens");
        save_poste(&client).await;
    }

    let root = TestRoot::persistent(&vault, &key).expect("the same test vault");
    let service =
        EngineService::open_headless(&root, dry_run(), None, "0.0.0-test").expect("engine");
    let (client, _events) = in_process(service).await.expect("the session opens");
    let view = config_of(client.call(EngineCommand::GetConfig).await);
    assert!(listed(&view, "poste"), "profiles: {:?}", view.profiles);
}

#[tokio::test]
async fn headless_profile_is_unreadable_under_another_key() {
    let scratch = Scratch::new("other-key");
    let vault = scratch.vault();
    let key = scratch.key("key", 0x5a);
    let other = scratch.key("other-key", 0xa5);
    {
        let root = TestRoot::persistent(&vault, &key).expect("the persistent test vault");
        let service =
            EngineService::open_headless(&root, dry_run(), None, "0.0.0-test").expect("engine");
        let (client, _events) = in_process(service).await.expect("the session opens");
        save_poste(&client).await;
    }

    let root = TestRoot::persistent(&vault, &other).expect("the vault under another key");
    let service =
        EngineService::open_headless(&root, dry_run(), None, "0.0.0-test").expect("engine");
    let (client, _events) = in_process(service).await.expect("the session opens");
    let view = config_of(client.call(EngineCommand::GetConfig).await);
    assert!(!listed(&view, "poste"), "profiles: {:?}", view.profiles);
    assert!(
        view.vault_error.is_some(),
        "the unreadable vault is not reported"
    );
}

#[tokio::test]
async fn headless_paths_stay_in_the_test_vault() {
    let root = TestRoot::ephemeral().expect("an ephemeral test vault");
    let service =
        EngineService::open_headless(&root, dry_run(), None, "0.0.0-test").expect("engine");
    let dir = root.dir().to_path_buf();

    assert!(service.identities.starts_with(&dir));
    assert!(service.store.device_root_path().starts_with(&dir));

    let (client, _events) = in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    save_poste(&client).await;

    let mut written = Vec::new();
    files_under(&dir, &mut written);
    assert!(!written.is_empty(), "the profile was written nowhere");
    for file in &written {
        assert!(
            file.starts_with(&dir),
            "written outside the vault: {file:?}"
        );
    }
}

#[tokio::test]
async fn headless_nomad_is_refused() {
    let root = TestRoot::ephemeral().expect("an ephemeral test vault");
    let service =
        EngineService::open_headless(&root, dry_run(), None, "0.0.0-test").expect("engine");
    let (client, _events) = in_process(service).await.expect("the session opens");
    save_poste(&client).await;

    let reply = client
        .call(EngineCommand::MakeNomad {
            name: "poste".into(),
        })
        .await;
    assert!(reply.is_err(), "a nomad profile was accepted: {reply:?}");

    let view = config_of(client.call(EngineCommand::GetConfig).await);
    let mode = view
        .profiles
        .iter()
        .find(|profile| profile.name == "poste")
        .map(|profile| profile.mode.clone());
    assert_eq!(
        mode.as_deref(),
        Some("service"),
        "profiles: {:?}",
        view.profiles
    );
}
