// Off Windows only: there the real root provider would create a key in the
// platform keystore for every scratch directory.
#![cfg(not(target_os = "windows"))]

use super::*;
use crate::command::{EngineCommand, EngineReply, ProfileDraft, SecretInput};
use crate::serve::Engine;
use aether::TunnelState;
use orion_core::backend::dryrun::DryRunBackend;
use orion_core::{ClientEvent, ClientProfile};
use std::path::{Path, PathBuf};

/// A scratch directory removed when the test ends, whatever its outcome.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("orion-engine-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn paths_under(root: &Path) -> EnginePaths {
    EnginePaths {
        root: root.to_path_buf(),
        vault: root.join("vault"),
        config: root.join("config.toml"),
        identities: root.join("identities"),
        log: root.join("orion.log"),
        user_sid: None,
        user_process: None,
    }
}

#[test]
fn open_builds_the_service_on_the_given_paths() {
    let scratch = Scratch::new("open-builds");
    let paths = paths_under(&scratch.0);

    let service = EngineService::open(
        paths.clone(),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");

    assert!(service.log_path.is_none());
    assert!(service.store.device_root_path().starts_with(&paths.vault));
}

#[test]
fn open_keeps_running_on_a_vault_it_cannot_read() {
    let scratch = Scratch::new("open-vault");
    let paths = paths_under(&scratch.0);

    let service = EngineService::open(
        paths,
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("an unreadable vault does not stop the service");

    // Outside Windows the root provider refuses, so the vault cannot load: the
    // service keeps an empty configuration and records why.
    assert!(service.vault_error.is_some());
    let config = service
        .config
        .try_lock()
        .expect("nothing holds the configuration yet");
    assert!(config.profiles.is_empty());
}

#[tokio::test]
async fn a_failed_relocation_is_visible_in_the_first_view() {
    let scratch = Scratch::new("failed-relocation-view");
    let failure = orion_core::vault::relocation::failure_message(
        &orion_core::vault::VaultError::Relocation("dossier neuf non écrivable".into()),
    );
    let service = EngineService::assemble(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Some(failure.clone()),
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("a failed migration does not stop the service");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    match client.call(EngineCommand::GetConfig).await {
        Ok(EngineReply::Config(view)) => {
            assert!(view.profiles.is_empty());
            assert_eq!(view.vault_error, Some(failure));
        }
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn the_engine_answers_get_state_through_the_client() {
    let scratch = Scratch::new("answers-state");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    match client.call(EngineCommand::GetState).await {
        Ok(EngineReply::State(state)) => {
            assert_eq!(state, TunnelState::Down.as_str());
        }
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn a_certificate_action_on_an_unknown_profile_is_refused_and_recorded() {
    let scratch = Scratch::new("certificate-action-unknown");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    let refusal = match client
        .call(EngineCommand::RunCertificateAction {
            name: "absent".into(),
            action: orion_core::CertificateAction::RenewNow,
        })
        .await
    {
        Err(message) => message,
        other => panic!("unexpected reply: {other:?}"),
    };
    assert_eq!(
        refusal,
        "Ce profil ne négocie pas de clé : il ne porte aucun certificat client à renouveler."
    );

    match client
        .call(EngineCommand::LastCertificateError {
            name: "absent".into(),
        })
        .await
    {
        Ok(EngineReply::LastError(recorded)) => assert_eq!(recorded, Some(refusal)),
        other => panic!("unexpected reply: {other:?}"),
    }
}

/// Opens a service on a scratch directory and returns its client.
async fn client_on(scratch: &Scratch) -> crate::client::EngineClient {
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");
    client
}

#[tokio::test]
async fn the_approval_manifest_without_a_renewal_is_refused() {
    let scratch = Scratch::new("approval-manifest-absent");
    let client = client_on(&scratch).await;

    match client
        .call(EngineCommand::CertificateApprovalManifest {
            name: "absent".into(),
        })
        .await
    {
        Err(message) => assert_eq!(message, "aucun renouvellement ouvert pour ce profil"),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn the_material_without_a_renewal_is_refused() {
    let scratch = Scratch::new("material-absent");
    let client = client_on(&scratch).await;

    match client
        .call(EngineCommand::CertificateApprovalMaterial {
            name: "absent".into(),
        })
        .await
    {
        Err(message) => assert_eq!(message, "aucun renouvellement ouvert pour ce profil"),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn renewing_every_profile_without_a_helios_profile_is_refused() {
    let scratch = Scratch::new("certificate-renew-every");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    match client
        .call(EngineCommand::RunCertificateAction {
            name: String::new(),
            action: orion_core::CertificateAction::RenewEveryProfile,
        })
        .await
    {
        Err(message) => assert_eq!(message, "aucun profil Helios sur cet appareil"),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn an_unreadable_recovery_id_is_refused() {
    let scratch = Scratch::new("certificate-recovery-id");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    match client
        .call(EngineCommand::ResumeCertificateRecovery {
            operation_id: "xyz".into(),
        })
        .await
    {
        Err(message) => assert_eq!(message, "identifiant de récupération illisible"),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn the_overview_of_an_empty_configuration_is_empty() {
    let scratch = Scratch::new("certificate-overview-empty");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    match client.call(EngineCommand::CertificateOverview).await {
        Ok(EngineReply::CertificateOverview(overview)) => assert!(overview.is_empty()),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn last_certificate_error_of_an_unknown_profile_is_none() {
    let scratch = Scratch::new("certificate-last-error-unknown");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    match client
        .call(EngineCommand::LastCertificateError {
            name: "absent".into(),
        })
        .await
    {
        Ok(EngineReply::LastError(recorded)) => assert_eq!(recorded, None),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn a_malformed_invitation_is_refused() {
    let scratch = Scratch::new("malformed-invitation");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    let reply = client
        .call(EngineCommand::PreviewEnrollmentInvitation {
            contents: "pas une invitation".into(),
        })
        .await;
    let Err(message) = reply else {
        panic!("a malformed invitation is refused");
    };
    assert_eq!(
        message,
        "invitation d'enrôlement illisible : malformed enrollment object: not an enrollment invitation"
    );
}

#[tokio::test]
async fn a_malformed_request_id_is_refused() {
    let scratch = Scratch::new("malformed-request-id");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    let reply = client
        .call(EngineCommand::ExportPendingRequest {
            request_id: "xyz".into(),
        })
        .await;
    assert_eq!(
        reply.err().as_deref(),
        Some("identifiant de demande : 32 caractères hexadécimaux attendus")
    );
}

#[tokio::test]
async fn an_unconfirmed_or_invalidly_signed_invitation_creates_no_pending_enrollment() {
    use aether::key_negotiation::encode_invitation_file;

    let scratch = Scratch::new("unconfirmed-enrollment");
    let client = client_on(&scratch).await;
    let expires_at = certificates::now_unix() + 3_600;
    let invitation = enrollment::tests::signed_invitation(expires_at);
    let reply = client
        .call(EngineCommand::BeginEnrollment {
            invitation: encode_invitation_file(&invitation),
            confirmed_ca_fingerprint: "00".repeat(32),
            requested_name: "laptop-alice".into(),
        })
        .await;
    let error = reply.expect_err("the fingerprint must be confirmed");
    assert!(
        error.starts_with("l'empreinte saisie ne correspond pas à celle de l'invitation"),
        "{error}"
    );

    let mut altered = invitation;
    altered.server_name = "other.example.net".into();
    let reply = client
        .call(EngineCommand::BeginEnrollment {
            invitation: encode_invitation_file(&altered),
            confirmed_ca_fingerprint: altered
                .operator_ca_public_key
                .authority_fingerprint()
                .to_hex(),
            requested_name: "laptop-alice".into(),
        })
        .await;
    assert_eq!(
        reply.expect_err("the confirmed CA must have signed the invitation"),
        "invitation refusée : the enrollment signature does not verify"
    );
    assert!(!paths_under(&scratch.0).identities.exists());
}

#[tokio::test]
async fn an_absent_pending_request_cannot_be_exported_and_can_be_discarded_again() {
    let scratch = Scratch::new("absent-pending-request");
    let client = client_on(&scratch).await;
    let id = "ab".repeat(16);
    let reply = client
        .call(EngineCommand::ExportPendingRequest {
            request_id: format!(" {id} "),
        })
        .await;
    let error = reply.expect_err("there is no request file to export");
    assert!(
        error.contains(&format!("« pending-enrollment-{id} »")),
        "{error}"
    );

    for _ in 0..2 {
        let reply = client
            .call(EngineCommand::DiscardPendingEnrollment {
                request_id: id.clone(),
            })
            .await;
        assert!(matches!(reply, Ok(EngineReply::Unit)), "reply: {reply:?}");
    }
}

#[tokio::test]
async fn pending_enrollments_answer_through_the_client() {
    let scratch = Scratch::new("pending-enrollments");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    let reply = client.call(EngineCommand::ListPendingEnrollments).await;
    // The identities live under the paths the service was opened on: the
    // store is empty, whatever this host's protected store holds.
    assert!(
        matches!(reply, Ok(EngineReply::PendingEnrollments(ref list)) if list.is_empty()),
        "reply: {reply:?}"
    );
}

#[tokio::test]
async fn pending_enrollments_are_read_from_the_given_identities() {
    let scratch = Scratch::new("pending-identities");
    // A plain file where the identities directory should be: a service that
    // reads the paths it was opened on cannot list them and must say so. A
    // service that reads another store would answer an empty list instead.
    let blocked = scratch.0.join("identities-file");
    std::fs::write(&blocked, b"not a directory").expect("the blocking file is written");
    let mut paths = paths_under(&scratch.0);
    paths.identities = blocked;
    let service = EngineService::open(
        paths,
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on the given paths");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    let reply = client.call(EngineCommand::ListPendingEnrollments).await;
    assert!(reply.is_err(), "reply: {reply:?}");
}

#[tokio::test]
async fn about_reports_the_injected_log_path() {
    let scratch = Scratch::new("about-log-path");
    let log = scratch.0.join("orion.log");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        Some(log.clone()),
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    match client.call(EngineCommand::AboutOrion).await {
        Ok(EngineReply::About(about)) => {
            assert_eq!(about.log_path, Some(log.display().to_string()));
            assert_eq!(about.version, "0.0.0-test");
            assert_eq!(about.backend, "dry-run");
            assert_eq!(about.profile_extension, "orion");
        }
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn about_without_a_log_and_key_negotiation_reports_the_configured_provider() {
    let scratch = Scratch::new("about-capabilities");
    let client = client_on(&scratch).await;

    match client.call(EngineCommand::AboutOrion).await {
        Ok(EngineReply::About(about)) => {
            assert_eq!(about.log_path, None);
            assert_eq!(about.backend, "dry-run");
            assert_eq!(about.profile_extension, "orion");
        }
        other => panic!("unexpected reply: {other:?}"),
    }

    match client.call(EngineCommand::KeyNegotiationSupport).await {
        // The capability reports that the shell supplied an identity provider;
        // it does not claim that a key was unsealed or hardware was exercised.
        Ok(EngineReply::KeyNegotiation(support)) => assert!(support.identity_store),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn teardown_is_idempotent_on_a_disconnected_engine() {
    let scratch = Scratch::new("teardown-twice");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");

    service.teardown().await;
    service.teardown().await;

    assert_eq!(service.controller.state(), TunnelState::Down);
}

/// A profile that mounts without key negotiation, so the controller needs
/// nothing beyond the backend.
fn plain_profile(name: &str) -> ClientProfile {
    ClientProfile {
        name: name.into(),
        endpoint: "203.0.113.10:51820".into(),
        private_key: "cHJpdmF0ZQ==".into(),
        peer_public_key: "cHVibGlj".into(),
        ..ClientProfile::default()
    }
}

/// A service on a fresh directory, holding one selected plain profile.
fn service_with_selected_profile(scratch: &Scratch) -> Arc<EngineService> {
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    {
        let mut config = service.config.try_lock().expect("nothing holds it yet");
        config.profiles.push(plain_profile("bureau"));
        config.selected = Some("bureau".into());
    }
    service
}

/// Collects the state changes the session pushes until the tunnel is `Up`.
///
/// The dry-run backend takes its negotiation delay before it reports `Up`, so
/// a connection is only complete once that state arrives.
async fn states_until_up(
    events: &mut tokio::sync::mpsc::Receiver<ClientEvent>,
) -> Vec<TunnelState> {
    let mut states = Vec::new();
    let collected = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(event) = events.recv().await {
            if let ClientEvent::StateChanged { state } = event {
                states.push(state);
                if state == TunnelState::Up {
                    break;
                }
            }
        }
    })
    .await;
    assert!(
        collected.is_ok(),
        "the tunnel never reported Up: {states:?}"
    );
    states
}

#[tokio::test]
async fn a_connection_through_the_client_reports_its_states() {
    let scratch = Scratch::new("connect-states");
    let service = service_with_selected_profile(&scratch);
    let (client, mut events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");

    let reply = client.call(EngineCommand::Connect { name: None }).await;
    assert!(matches!(reply, Ok(EngineReply::Unit)), "reply: {reply:?}");

    let states = states_until_up(&mut events).await;
    assert_eq!(
        states,
        vec![
            TunnelState::Connecting,
            TunnelState::Connecting,
            TunnelState::Up
        ]
    );
}

#[tokio::test]
async fn disconnect_brings_the_tunnel_down() {
    let scratch = Scratch::new("disconnect-down");
    let service = service_with_selected_profile(&scratch);
    let (client, mut events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    client
        .call(EngineCommand::Connect { name: None })
        .await
        .expect("the connection starts");
    states_until_up(&mut events).await;

    let reply = client.call(EngineCommand::Disconnect).await;
    assert!(matches!(reply, Ok(EngineReply::Unit)), "reply: {reply:?}");

    assert_eq!(service.controller.state(), TunnelState::Down);
    assert!(!service.controller.adapter_is_up());
}

#[tokio::test]
async fn shutdown_tears_the_tunnel_down() {
    let scratch = Scratch::new("shutdown-down");
    let service = service_with_selected_profile(&scratch);
    let (client, mut events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    client
        .call(EngineCommand::Connect { name: None })
        .await
        .expect("the connection starts");
    states_until_up(&mut events).await;

    let reply = client.call(EngineCommand::Shutdown).await;
    assert!(matches!(reply, Ok(EngineReply::Unit)), "reply: {reply:?}");
    tokio::time::timeout(std::time::Duration::from_secs(10), client.closed())
        .await
        .expect("the session ends after the shutdown");

    assert!(!service.controller.adapter_is_up());
}

#[tokio::test]
async fn renew_psk_without_a_tunnel_is_refused() {
    let scratch = Scratch::new("renew-refused");
    let service = service_with_selected_profile(&scratch);
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    assert_eq!(
        client.call(EngineCommand::RenewPsk).await.err().as_deref(),
        Some("aucun tunnel ML-KEM monté : rien à renouveler")
    );
}

#[tokio::test]
async fn teardown_survives_a_poisoned_handshake_slot() {
    let scratch = Scratch::new("poisoned-slot");
    let service = service_with_selected_profile(&scratch);
    let (client, mut events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    client
        .call(EngineCommand::Connect { name: None })
        .await
        .expect("the connection starts");
    states_until_up(&mut events).await;

    // A thread that dies holding the slot leaves it poisoned.
    let holder = Arc::clone(&service);
    let died = std::thread::spawn(move || {
        let _slot = holder.handshake_poll.lock().unwrap();
        panic!("poisoning the handshake slot on purpose");
    })
    .join();
    assert!(died.is_err());
    assert!(service.handshake_poll.is_poisoned());

    service.teardown().await;

    assert!(!service.controller.adapter_is_up());
}

#[tokio::test]
async fn get_config_through_the_client_redacts_the_private_key() {
    let scratch = Scratch::new("get-config");
    let service = service_with_selected_profile(&scratch);
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    let reply = client
        .call(EngineCommand::GetConfig)
        .await
        .expect("the configuration is read");
    let EngineReply::Config(view) = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    let json = serde_json::to_string(&view).expect("the view serialises");
    assert!(
        !json.contains("cHJpdmF0ZQ=="),
        "the private key crossed: {json}"
    );
    assert!(json.contains("\"has_private_key\":true"), "{json}");
}

#[tokio::test]
async fn an_imported_profile_keeps_its_key_in_the_engine() {
    let scratch = Scratch::new("import-waits");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    let key = aether::wg::generate_keypair().expect("a key pair");
    let gateway = aether::wg::generate_keypair().expect("a key pair");
    let document = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 100.64.1.2/32\n\n\
         [Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\n\
         Endpoint = 203.0.113.10:51820\nPersistentKeepalive = 25\n",
        key.private_key.expose(),
        gateway.public_key
    );

    let reply = client
        .call(EngineCommand::ImportProfile {
            contents: SecretInput::from(document),
            file_name: "poste.conf".into(),
        })
        .await
        .expect("the document imports");
    let EngineReply::Imported(outcome) = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    assert_eq!(outcome.profile.name, "poste");
    assert!(outcome.profile.has_private_key);
    let json = serde_json::to_string(&outcome).expect("the outcome serialises");
    assert!(
        !json.contains(key.private_key.expose()),
        "the private key crossed: {json}"
    );

    let pending = service.pending_imports.lock().await;
    let held = pending
        .get("poste")
        .expect("the import waits under its name");
    assert_eq!(held.private_key.expose(), key.private_key.expose());
    // Nothing is recorded before the user saves it: neither in memory nor on
    // the disk.
    assert!(service.config.lock().await.profiles.is_empty());
    let reopened = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens again");
    assert!(reopened.config.lock().await.profiles.is_empty());
}

#[tokio::test]
async fn vault_posture_answers_through_the_client() {
    let scratch = Scratch::new("vault-posture");
    let service = service_with_selected_profile(&scratch);
    let expected = serde_json::to_value(service.store.posture()).expect("the posture serialises");
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");

    let reply = client
        .call(EngineCommand::VaultPosture)
        .await
        .expect("the posture is read");
    let EngineReply::VaultPosture(posture) = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    assert_eq!(
        serde_json::to_value(posture).expect("the posture serialises"),
        expected
    );
}

#[tokio::test]
async fn validate_profile_reports_issues() {
    let scratch = Scratch::new("validate-issues");
    let service = service_with_selected_profile(&scratch);
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");
    let draft: ProfileDraft = serde_json::from_value(serde_json::json!({
        "name": "brouillon",
        "endpoint": "adresse invalide",
        "peer_public_key": "cHVibGlj",
        "allowed_ips": "0.0.0.0/0",
        "persistent_keepalive": 25,
    }))
    .expect("a minimal draft deserialises");

    let reply = client
        .call(EngineCommand::ValidateProfile { draft })
        .await
        .expect("the draft is judged");
    let EngineReply::Issues(issues) = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    assert!(issues.endpoint.is_some(), "{issues:?}");
}

#[tokio::test]
async fn ssh_command_without_a_target_is_refused() {
    let scratch = Scratch::new("ssh-refused");
    let service = service_with_selected_profile(&scratch);
    let (client, _events) = crate::client::in_process(service)
        .await
        .expect("the session opens");

    assert_eq!(
        client
            .call(EngineCommand::SshCommand { name: None })
            .await
            .err()
            .as_deref(),
        Some(
            "ce profil ne déclare aucune destination SSH — la renseigner dans « Profils → \
             Avancé → Destination SSH »"
        )
    );
}

#[tokio::test]
async fn a_generated_key_stays_in_the_engine() {
    let scratch = Scratch::new("generated-key");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");

    let reply = client
        .call(EngineCommand::GeneratePrivateKey)
        .await
        .expect("a key pair is drawn");
    let rendered = format!("{reply:?}");
    let EngineReply::PublicKey(public_key) = reply else {
        panic!("unexpected reply: {reply:?}");
    };

    let staged = service.staged_key.lock().await;
    let staged = staged
        .as_ref()
        .expect("the private half waits in the engine");
    assert_eq!(staged.public_key, public_key);
    assert_eq!(
        aether::wg::public_from_private(staged.private_key.expose())
            .expect("the staged key derives"),
        public_key
    );
    assert!(
        !rendered.contains(staged.private_key.expose()),
        "the private key crossed: {rendered}"
    );
}

#[tokio::test]
async fn an_adopted_key_answers_with_its_public_half() {
    let scratch = Scratch::new("adopted-key");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    let pair = aether::wg::generate_keypair().expect("a key pair");

    let reply = client
        .call(EngineCommand::AdoptPrivateKey {
            private_key: SecretInput::from(pair.private_key.expose().to_string()),
        })
        .await
        .expect("the key is adopted");
    let rendered = format!("{reply:?}");
    let EngineReply::PublicKey(public_key) = reply else {
        panic!("unexpected reply: {rendered}");
    };
    assert_eq!(public_key, pair.public_key);
    assert!(
        !rendered.contains(pair.private_key.expose()),
        "the private key crossed: {rendered}"
    );
}

#[tokio::test]
async fn an_adopted_psk_is_never_answered() {
    let scratch = Scratch::new("adopted-psk");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    let psk = aether::wg::generate_keypair().expect("a key of the PSK's shape");

    let reply = client
        .call(EngineCommand::AdoptPresharedKey {
            preshared_key: SecretInput::from(psk.private_key.expose().to_string()),
        })
        .await
        .expect("the PSK is held");
    assert!(
        matches!(reply, EngineReply::Unit),
        "unexpected reply: {reply:?}"
    );
    assert!(service.staged_psk.lock().await.is_some());

    let reply = client
        .call(EngineCommand::DiscardStagedPsk)
        .await
        .expect("the PSK is discarded");
    assert!(
        matches!(reply, EngineReply::Unit),
        "unexpected reply: {reply:?}"
    );
    assert!(service.staged_psk.lock().await.is_none());
}

#[tokio::test]
async fn saving_is_refused_on_a_vault_that_cannot_write() {
    let scratch = Scratch::new("save-refused");
    let service = service_with_selected_profile(&scratch);
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    let draft: ProfileDraft = serde_json::from_value(serde_json::json!({
        "name": "nouveau",
        "endpoint": "203.0.113.10:51820",
        "peer_public_key": "cHVibGlj",
        "allowed_ips": "0.0.0.0/0",
        "persistent_keepalive": 25,
    }))
    .expect("a minimal draft deserialises");

    let Err(error) = client.call(EngineCommand::SaveProfile { draft }).await else {
        panic!("the save was accepted on a vault that cannot write");
    };
    assert!(
        error.contains("danger_allow_unencrypted_volume"),
        "unexpected refusal: {error}"
    );
    let config = service.config.lock().await;
    assert_eq!(config.profiles.len(), 1);
    assert_eq!(config.selected.as_deref(), Some("bureau"));
}

#[tokio::test]
async fn select_profile_of_an_unknown_name_is_refused() {
    let scratch = Scratch::new("select-unknown");
    let service = service_with_selected_profile(&scratch);
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");

    assert_eq!(
        client
            .call(EngineCommand::SelectProfile {
                name: "absent".into(),
            })
            .await
            .err()
            .as_deref(),
        Some("profil « absent » introuvable")
    );
    assert_eq!(
        service.config.lock().await.selected.as_deref(),
        Some("bureau")
    );
}

#[tokio::test]
async fn delete_profile_of_an_unknown_name() {
    let scratch = Scratch::new("delete-unknown");
    let service = service_with_selected_profile(&scratch);
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");

    let outcome = client
        .call(EngineCommand::DeleteProfile {
            name: "absent".into(),
        })
        .await;
    // Off Windows the vault has no root: the store refuses before it looks the
    // name up, so the refusal does not name the profile.
    assert_eq!(
        outcome.err().as_deref(),
        Some(
            "aucune racine matérielle sur ce poste : Orion refuse de conserver ses secrets sans stockage protégé. Le contournement explicite est `danger_allow_software_keystore`"
        )
    );
    assert_eq!(service.config.lock().await.profiles.len(), 1);
}

#[tokio::test]
async fn ssh_command_rejects_shell_metacharacters_before_checking_tunnel_state() {
    let scratch = Scratch::new("ssh-rejects-shell-input");
    let service = service_with_selected_profile(&scratch);
    service.config.lock().await.profiles[0].ssh_target = Some("host;touch /tmp/marker".into());
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");

    let error = client
        .call(EngineCommand::SshCommand { name: None })
        .await
        .expect_err("shell metacharacters are not valid SSH targets");

    assert!(error.contains("destination SSH"), "{error}");
    assert!(
        !error.contains("/tmp/marker"),
        "untrusted target echoed: {error}"
    );
    assert_eq!(service.controller.state(), TunnelState::Down);
}

#[tokio::test]
async fn ssh_command_requires_the_tunnel_then_uses_the_selected_profile_target() {
    let scratch = Scratch::new("ssh-target-requires-tunnel");
    let service = service_with_selected_profile(&scratch);
    service.config.lock().await.profiles[0].ssh_target = Some("admin@vpn.example:2222".into());
    let (client, mut events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");

    let error = client
        .call(EngineCommand::SshCommand { name: None })
        .await
        .expect_err("SSH is reachable only through the tunnel");
    assert!(error.contains("le tunnel n'est pas monté"), "{error}");

    client
        .call(EngineCommand::Connect { name: None })
        .await
        .expect("the connection starts");
    states_until_up(&mut events).await;

    assert!(matches!(
        client.call(EngineCommand::SshCommand { name: None }).await,
        Ok(EngineReply::SshCommand(command)) if command == "ssh admin@vpn.example:2222"
    ));
}

#[tokio::test]
async fn invalid_staged_secrets_are_not_echoed_or_retained() {
    let scratch = Scratch::new("invalid-staged-secrets");
    let service = EngineService::open(
        paths_under(&scratch.0),
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service opens on a fresh directory");
    let (client, _events) = crate::client::in_process(Arc::clone(&service))
        .await
        .expect("the session opens");
    let private_marker = "ORION_INVALID_PRIVATE_SENTINEL";
    let psk_marker = "ORION_INVALID_PSK_SENTINEL";

    let private_error = client
        .call(EngineCommand::AdoptPrivateKey {
            private_key: SecretInput::from(private_marker.to_owned()),
        })
        .await
        .expect_err("invalid WireGuard private key is refused");
    let psk_error = client
        .call(EngineCommand::AdoptPresharedKey {
            preshared_key: SecretInput::from(psk_marker.to_owned()),
        })
        .await
        .expect_err("invalid WireGuard PSK is refused");

    assert!(!private_error.contains(private_marker));
    assert!(!psk_error.contains(psk_marker));
    assert!(service.staged_key.lock().await.is_none());
    assert!(service.staged_psk.lock().await.is_none());
}

#[tokio::test]
async fn explicit_unencrypted_volume_consent_is_persisted_and_idempotent() {
    let scratch = Scratch::new("unencrypted-volume-consent");
    let paths = paths_under(&scratch.0);
    {
        let service = EngineService::open(
            paths.clone(),
            Arc::new(DryRunBackend::default()),
            None,
            "0.0.0-test",
            Arc::new(orion_core::vault::UnavailablePassphraseSource),
        )
        .expect("the service opens on a fresh directory");
        let (client, _events) = crate::client::in_process(Arc::clone(&service))
            .await
            .expect("the session opens");

        for attempt in 0..2 {
            let reply = client
                .call(EngineCommand::AllowUnencryptedVolume)
                .await
                .expect("the explicit user choice is recorded");
            let EngineReply::VaultPosture(posture) = reply else {
                panic!("unexpected reply: {reply:?}");
            };
            assert!(posture.unencrypted_volume_waived, "attempt {attempt}");
        }

        client
            .call(EngineCommand::Shutdown)
            .await
            .expect("the engine shuts down cleanly");
        tokio::time::timeout(std::time::Duration::from_secs(10), client.closed())
            .await
            .expect("the in-process session ends before reopening the service");
    }

    let reopened = EngineService::open(
        paths,
        Arc::new(DryRunBackend::default()),
        None,
        "0.0.0-test",
        Arc::new(orion_core::vault::UnavailablePassphraseSource),
    )
    .expect("the service reopens the same scratch paths");
    assert!(
        reopened
            .vault_posture()
            .expect("the reopened posture is readable")
            .unencrypted_volume_waived,
        "the explicit consent must survive service reconstruction"
    );
}
