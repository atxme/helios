//! The operator ceremonies, driven and signed from this window.

use super::*;

use orion_engine::{client::EngineClient, ConfigView, EngineCommand, EngineReply};

/// Opens an operator ceremony for the operation the WebView names.
///
/// The locator is all it may name — a kind, and at most an identifier this
/// process itself opened. Everything else is resolved from the hand-off pinned
/// beside the vault the ceremony holds.
#[tauri::command]
pub(crate) async fn begin_operator_ceremony(
    state: State<'_, AppState>,
    locator: aether::certificates::operator_session::OperationLocator,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    state.operator.begin(locator, vault_path).await
}

/// The handle of the window the press came from, or `0` where there is none.
///
/// It is the owner of the WebAuthn dialog a key opens, so that dialog appears
/// over the window the operator is looking at. Read on every advance: a press
/// that opens no dialog carries it unused.
pub(crate) fn owner_window(window: &tauri::Window) -> isize {
    #[cfg(target_os = "windows")]
    {
        window.hwnd().map(|handle| handle.0 as isize).unwrap_or(0)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = window;
        0
    }
}

/// Takes the next step, or abandons, against the status the operator saw.
///
/// The revision is not decoration: a press on a screen the ceremony has already
/// left is refused here and again there, rather than applied to whatever
/// replaced it.
#[tauri::command]
pub(crate) async fn advance_operator_ceremony(
    state: State<'_, AppState>,
    window: tauri::Window,
    action: aether::certificates::operator_session::OperatorAction,
    revision: u64,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    state
        .operator
        .advance(action, revision, owner_window(&window))
        .await
}

/// Removes the final status once the operator has acknowledged it.
#[tauri::command]
pub(crate) async fn dismiss_operator_ceremony(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    // The operator's own screen may have cost a tunnel-up its look. A resumption's
    // dead end does not: dismissing it must not bring it back.
    if state.operator.dismiss().await? {
        look_for_a_rotation_again(app);
    }
    Ok(())
}

/// Everything waiting for an operator, through the gateway of one profile.
///
/// The gateway rather than Astra's public origin, and the difference is the
/// access control: the origin serves a §7.5 recovery without a tunnel, so a
/// list there would be readable by anyone who can reach it. Recoveries are
/// absent from what comes back — Orion already holds the identifier of the
/// ones it opened, and nothing else may enumerate them.
///
/// An unreachable gateway returns an empty list rather than an error: this
/// runs on a timer behind a navigation rail, and a tunnel that is down is
/// «rien en attente», not a red banner.
#[tauri::command]
pub(crate) async fn operator_pending_operations(
    state: State<'_, AppState>,
) -> Result<Vec<orion_core::operator_pending::OperatorPendingOperation>, String> {
    operator_pending_operations_from(&state.client).await
}

async fn operator_pending_operations_from(
    client: &EngineClient,
) -> Result<Vec<orion_core::operator_pending::OperatorPendingOperation>, String> {
    let gateways: Vec<String> = {
        let view = match client.call(EngineCommand::GetConfig).await? {
            EngineReply::Config(view) => view,
            _ => return Err(unexpected_engine_reply()),
        };
        let mut seen: Vec<String> = Vec::new();
        for profile in &view.profiles {
            if let Some(url) = profile.heliosd_url.as_ref() {
                if !seen.iter().any(|held| held == url) {
                    seen.push(url.clone());
                }
            }
        }
        seen
    };
    let mut pending = Vec::new();
    for gateway in gateways {
        match orion_core::operator_pending::pending(&gateway).await {
            Ok(list) => pending.extend(list.operations),
            Err(error) => {
                tracing::debug!(%gateway, %error, "aucune opération lisible sur cette gateway")
            }
        }
    }
    Ok(pending)
}

/// Opens an enrollment gesture: inviting a device, accepting its request, or
/// resuming an acceptance.
///
/// The gateway is the connected profile's, read here from the engine. Without
/// one the gesture goes on with what the operator supplied — an invitation can
/// be pinned from a leaf file — rather than failing for a tunnel it may not
/// need.
#[tauri::command]
pub(crate) async fn begin_enrollment_ceremony(
    state: State<'_, AppState>,
    gesture: crate::operator::EnrollmentGesture,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    let gateway = connected_gateway(&state).await.ok();
    state
        .operator
        .begin_enrollment(gesture, gateway, vault_path)
        .await
}

/// How this device makes its enrolment request: through the engine, which
/// generates and seals its keys.
pub(super) fn device_request(app: tauri::AppHandle) -> crate::operator::DeviceRequest {
    Box::new(move |invitation, fingerprint, name| {
        tauri::async_runtime::block_on(async {
            let client = &app.state::<AppState>().client;
            crate::commands::enrollment::begin_enrollment_for_vault(
                client,
                invitation,
                fingerprint,
                name,
            )
            .await
        })
    })
}

/// Opens « Ajouter ce PC »: the gateway is reached at its enrolment door, and
/// this device generates its own keys through the engine.
#[tauri::command]
pub(crate) async fn begin_add_device_ceremony(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
    name: String,
    endpoint: String,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    let request = device_request(app);
    state
        .operator
        .begin_add_device(name, endpoint, request, vault_path)
        .await
}

/// Opens a vault or domain gesture: creating the domain, adding, removing or
/// marking a key, finalizing the domain.
#[tauri::command]
pub(crate) async fn begin_vault_ceremony(
    state: State<'_, AppState>,
    gesture: crate::operator::VaultGesture,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    state.operator.begin_vault(gesture, vault_path).await
}

/// Opens the delegation of Astra's issuer, in a campaign or offline. Only the
/// request's text crosses: the file was read by the window.
#[tauri::command]
pub(crate) async fn begin_issuer_ceremony(
    state: State<'_, AppState>,
    gesture: crate::operator::IssuerGesture,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    state.operator.begin_issuer(gesture, vault_path).await
}

/// Opens a CA rotation gesture: replacing a CA, ending a client TLS rotation, or
/// resuming one. The gateway is the connected profile's, read here from the engine;
/// without one the gesture stops before any key.
#[tauri::command]
pub(crate) async fn begin_rotation_ceremony(
    state: State<'_, AppState>,
    gesture: crate::operator::RotationGesture,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    let gateway = connected_target(&state).await.ok();
    state
        .operator
        .begin_rotation(gesture, gateway, vault_path, state.chain_opened.clone())
        .await
}

/// Opens a revocation gesture: cutting a workstation at the gateway, then its campaign,
/// or resuming one already cut. The gateway is the connected profile's, read here from
/// the engine; without one the gesture stops before any cut.
#[tauri::command]
pub(crate) async fn begin_revocation_ceremony(
    state: State<'_, AppState>,
    gesture: crate::operator::RevocationGesture,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    let gateway = connected_target(&state).await.ok();
    state
        .operator
        .begin_revocation(gesture, gateway, vault_path)
        .await
}

/// Opens a gateway identity gesture: renewing, cancelling, rolling back or revoking the
/// gateway's identity, or carrying what one left waiting. A discard takes no key and opens no
/// ceremony; a forced discard goes through the tunnel to the gateway's view, and takes no key
/// either. The gateway is the connected profile's; without one the gesture stops before any
/// call. A refusal before a key is an error carrying its sentence.
#[tauri::command]
pub(crate) async fn begin_gateway_ceremony(
    state: State<'_, AppState>,
    gesture: crate::operator::GatewayGesture,
) -> Result<(), String> {
    let vault_path = state.vault_location.path()?;
    if matches!(gesture, crate::operator::GatewayGesture::Discard) {
        ensure_no_open_ceremony(&state).await?;
        return tokio::task::spawn_blocking(move || {
            crate::operator::discard_gateway_record(&vault_path)
        })
        .await
        .map_err(|error| format!("suppression de la décision en attente : {error}"))?;
    }
    if matches!(gesture, crate::operator::GatewayGesture::ForceDiscard) {
        ensure_no_open_ceremony(&state).await?;
        let target = connected_target(&state).await.ok();
        return tokio::task::spawn_blocking(move || {
            let target = target.ok_or_else(|| crate::operator::NO_TUNNEL.to_string())?;
            let tunnel = astra_operator::tunnel::Tunnel::new(&target.address)
                .map_err(|error| format!("{error:#}"))?;
            crate::operator::force_discard_gateway_record(&target, &tunnel, &vault_path)
        })
        .await
        .map_err(|error| format!("suppression forcée de la décision en attente : {error}"))?;
    }
    let requested_by = match gesture {
        crate::operator::GatewayGesture::Rollback { .. } => connected_workstation(&state).await?,
        _ => String::new(),
    };
    // A renewal under the chain runs under the step the chain holds; the ceremony refuses one that
    // is not there.
    let chain = match gesture {
        crate::operator::GatewayGesture::Renew { in_chain: true, .. } => held_chain(&state),
        _ => None,
    };
    let gateway = connected_target(&state).await.ok();
    state
        .operator
        .begin_gateway(gesture, gateway, vault_path, requested_by, chain)
        .await
        .map(|_| ())
}

/// The name of the workstation in the connected profile of the domain: the name a rollback's
/// campaign carries as its requester.
async fn connected_workstation(state: &AppState) -> Result<String, String> {
    let view = match state.client.call(EngineCommand::GetConfig).await? {
        EngineReply::Config(view) => view,
        _ => return Err(unexpected_engine_reply()),
    };
    view.selected
        .as_deref()
        .and_then(|name| view.profiles.iter().find(|profile| profile.name == name))
        .map(|profile| profile.name.trim().to_string())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| NO_CONNECTED_GATEWAY.to_string())
}

/// Answers the approval screen of a rotation, against the status the operator saw:
/// this is what opens its campaign.
#[tauri::command]
pub(crate) async fn approve_rotation_ceremony(
    state: State<'_, AppState>,
    terms: astra_operator::operations::rotation::RotationTerms,
    revision: u64,
) -> Result<aether::certificates::operator_session::OperatorStatus, String> {
    state.operator.approve_rotation(terms, revision).await
}

/// Renames a key. No key is asked anything: the label is outside what the
/// vault seals.
#[tauri::command]
pub(crate) async fn rename_operator_key(
    state: State<'_, AppState>,
    slot_id: String,
    label: String,
) -> Result<(), String> {
    let status = state.operator.status().await;
    guarded_operator_write(status.as_ref(), || {
        let vault_path = state.vault_location.path()?;
        crate::operator::rename_key(&vault_path, &slot_id, &label)
    })
}

/// Records values on the domain relay beside the vault. No key: the relay is
/// public, and every value is checked before anything is written.
#[tauri::command]
pub(crate) async fn write_domain_relay(
    state: State<'_, AppState>,
    update: astra_operator::vault_gestures::RelayUpdate,
) -> Result<(), String> {
    let status = state.operator.status().await;
    guarded_operator_write(status.as_ref(), || {
        let vault_path = state.vault_location.path()?;
        astra_operator::vault_gestures::write_relay(&vault_path, &update)
            .map(|_| ())
            .map_err(|error| format!("{error:#}"))
    })
}

/// Records the connected gateway on the relay, from the leaf it serves.
///
/// Before anything is written, three WireGuard keys must be one: the key the
/// leaf certifies, the key the gateway answers with, and the peer key of the
/// connected profile — the one the tunnel is up to. The leaf's subject must
/// also be the server name the gateway answers with. `adopt_gateway` then
/// verifies the leaf under the domain's `CA-PQ` for that identity, and refuses
/// a relay or document that already names another gateway.
#[tauri::command]
pub(crate) async fn adopt_connected_gateway(state: State<'_, AppState>) -> Result<(), String> {
    ensure_no_open_ceremony(&state).await?;
    let vault_path = state.vault_location.path()?;
    adopt_connected_gateway_from(&state.client, vault_path).await
}

async fn adopt_connected_gateway_from(
    engine: &EngineClient,
    vault_path: std::path::PathBuf,
) -> Result<(), String> {
    use orion_core::gateway_admin as admin;

    let (base, tunnel_peer_key, _) = connected_profile(engine).await?;
    let client = admin::orion_client().map_err(|error| error.to_string())?;
    let material = admin::gateway_negotiation(&client, &base)
        .await
        .map_err(|error| error.to_string())?;
    let leaf = admin::decode_pq_certificate(&material.gateway_pq_certificate)
        .map_err(|error| error.to_string())?;
    check_tunnel_leaf(&leaf, &material, &tunnel_peer_key)?;
    on_work_stack(
        "orion-gateway-adoption",
        "l'adoption de la gateway",
        move || {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            astra_operator::vault_gestures::adopt_gateway(&vault_path, &leaf, now)
                .map(|_| ())
                .map_err(|error| format!("{error:#}"))
        },
    )
    .await
}

/// Runs `work` on a thread of its own, with the stack the post-quantum
/// verifications need, and waits for its answer without holding a runtime
/// worker. `what` names the work in the two errors of the thread itself.
async fn on_work_stack<T, F>(name: &str, what: &str, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(astra_operator::WORK_STACK_BYTES)
        .spawn(move || {
            let _ = sender.send(work());
        })
        .map_err(|error| format!("{what} : {error}"))?;
    receiver
        .await
        .map_err(|_| format!("{what} s'est arrêtée"))?
}

/// What the domain creation form starts from: the RP ID the selected
/// profile's endpoint suggests, when it is a name.
#[tauri::command]
pub(crate) async fn operator_domain_defaults(
    state: State<'_, AppState>,
) -> Result<crate::operator::DomainDefaults, String> {
    operator_domain_defaults_from(&state.client).await
}

async fn operator_domain_defaults_from(
    client: &EngineClient,
) -> Result<crate::operator::DomainDefaults, String> {
    let view = match client.call(EngineCommand::GetConfig).await? {
        EngineReply::Config(value) => value,
        _ => return Err(unexpected_engine_reply()),
    };
    let rp_id = view
        .selected
        .as_deref()
        .and_then(|name| view.profiles.iter().find(|profile| profile.name == name))
        .and_then(|profile| crate::operator::suggested_rp_id(&profile.endpoint));
    Ok(crate::operator::DomainDefaults { rp_id })
}

/// The files the current session produced, for the window to save.
#[tauri::command]
pub(crate) async fn operator_artifacts(
    state: State<'_, AppState>,
) -> Result<Vec<crate::operator::OperatorArtifact>, String> {
    Ok(state.operator.artifacts().await)
}

/// The ceremony's current state, for a view opened after it started.
#[tauri::command]
pub(crate) async fn operator_ceremony_status(
    state: State<'_, AppState>,
) -> Result<Option<crate::operator::ObservedStatus>, String> {
    Ok(state.operator.observed().await)
}

/// What rotations left beside the vault, and nothing else: no tunnel, no vault opened,
/// no folder created. Read on a timer by the shell for every user, so it must cost
/// nothing where there is nothing to show.
#[tauri::command]
pub(crate) async fn operator_rotation_journal(
    state: State<'_, AppState>,
) -> Result<crate::operator::rotations::LocalJournal, String> {
    let vault_path = state.vault_location.path_to_look_at();
    Ok(crate::operator::rotations::read_journal(&vault_path))
}

/// The transition file of a CA-PQ replacement without a campaign that the gateway has not
/// taken, read beside the vault: no tunnel, no key, no running session. The operator can
/// still take it to the gateway by hand after a restart; nothing once the journal is gone.
#[tauri::command]
pub(crate) async fn operator_rotation_transition_file(
    state: State<'_, AppState>,
) -> Result<Option<crate::operator::OperatorArtifact>, String> {
    let vault_path = state.vault_location.path_to_look_at();
    Ok(crate::operator::rotations::read_transition_file(
        &vault_path,
    ))
}

/// The operator vault and its trust domain, read without any key.
///
/// Nothing is unwrapped: the slots come back as identifier, label and role, and
/// the domain as the public values of the relay beside the vault. No PIN and no
/// security key are involved, so this is safe to call whenever the tab opens.
///
/// The credential document is verified under `CA-PQ` on the way, so the read
/// runs on a work stack, as the adoption does.
#[tauri::command]
pub(crate) async fn operator_overview(
    state: State<'_, AppState>,
) -> Result<astra_operator::overview::VaultOverview, String> {
    operator_overview_from(state.vault_location.path()?).await
}

async fn operator_overview_from(
    path: std::path::PathBuf,
) -> Result<astra_operator::overview::VaultOverview, String> {
    on_work_stack("orion-vault-overview", "la lecture du coffre", move || {
        astra_operator::overview::read(&path).map_err(|error| error.to_string())
    })
    .await
}

/// Everything the rotations screen shows, in one read and with no key.
///
/// The gateway is the connected profile's. Without a tunnel the gateway reads are
/// `unreachable` and `tunnel` says why. The vault is looked at where it is, and
/// no folder is created for having looked. The page receives display data only.
#[tauri::command]
pub(crate) async fn operator_rotations_overview(
    state: State<'_, AppState>,
) -> Result<crate::operator::rotations::RotationsOverview, String> {
    let vault_path = state.vault_location.path_to_look_at();
    rotations_overview(&state.client, vault_path).await
}

async fn rotations_overview(
    client: &EngineClient,
    vault_path: Result<std::path::PathBuf, String>,
) -> Result<crate::operator::rotations::RotationsOverview, String> {
    use crate::operator::rotations::{read_local, RotationsOverview};
    use orion_core::operator_rotations as reads;

    let target = connected_target_from(client).await.ok();
    // Concurrent: a gateway that hangs for its whole wait must not delay the vault.
    let reads = async {
        match &target {
            Some(target) => {
                tokio::join!(
                    reads::pending(&target.address),
                    reads::authority_status(&target.address),
                    reads::domain(&target.address),
                    reads::peer_certificates(&target.address),
                )
            }
            None => (
                reads::Reach::Unreachable,
                reads::Reach::Unreachable,
                reads::Reach::Unreachable,
                reads::Reach::Unreachable,
            ),
        }
    };
    let now = crate::operator::now_unix();
    let local = on_work_stack(
        "orion-rotations-overview",
        "la lecture du coffre",
        move || Ok(read_local(&vault_path, now)),
    );
    let ((pending, authority, domain, certificates), local) = tokio::join!(reads, local);
    let local = local?;
    Ok(RotationsOverview::assemble(
        target.is_some(),
        pending,
        authority,
        domain,
        certificates,
        local,
    ))
}

/// Everything the *Postes* tab shows, in one read and with no key.
///
/// Each source answers on its own; see [`crate::operator::peers`]. Without a
/// connected gateway the gateway and Astra reads are `unreachable`. The decision
/// waiting on this machine and the workstation's own key are read whatever the
/// tunnel does. The page receives names, public keys and dates only.
#[tauri::command]
pub(crate) async fn operator_peers_overview(
    state: State<'_, AppState>,
) -> Result<crate::operator::peers::PeersOverview, String> {
    let view = match state.client.call(EngineCommand::GetConfig).await? {
        EngineReply::Config(view) => view,
        _ => return Err(unexpected_engine_reply()),
    };
    let vault_path = state.vault_location.path_to_look_at();
    peers_overview(&state.client, &view, vault_path).await
}

async fn peers_overview(
    client: &EngineClient,
    view: &ConfigView,
    vault_path: Result<std::path::PathBuf, String>,
) -> Result<crate::operator::peers::PeersOverview, String> {
    use crate::operator::peers;
    use orion_core::gateway_admin;
    use orion_core::operator_rotations::{self as reads, Reach};

    let target = connected_target_from(client).await.ok();
    // The key of the profile the connected target belongs to, and no other.
    let own_key = peers::own_key_of(view, target.as_ref().map(|target| target.address.as_str()));
    // Concurrent: a gateway that hangs for its whole wait must not delay the others.
    let gateway_reads = async {
        match &target {
            Some(target) => {
                let admitted = async {
                    match gateway_admin::orion_client() {
                        Ok(http) => peers::reach_of_admin(
                            gateway_admin::admitted_peers(&http, &target.address).await,
                        ),
                        Err(_) => Reach::Unreachable,
                    }
                };
                tokio::join!(
                    reads::peer_certificates(&target.address),
                    admitted,
                    reads::authority_status(&target.address),
                    reads::pending(&target.address),
                )
            }
            None => (
                Reach::Unreachable,
                Reach::Unreachable,
                Reach::Unreachable,
                Reach::Unreachable,
            ),
        }
    };
    let (certificates, admitted, astra, pending) = gateway_reads.await;
    // The gateway's clock when it answered: the local one only when it did not.
    let now = peers::clock_of(&certificates).unwrap_or_else(crate::operator::now_unix);
    let gateway_address = target.map(|target| target.address);
    on_work_stack("orion-peers-overview", "la lecture des postes", move || {
        // The tunnel is opened only when a campaign will be fetched: a blocking
        // read, on the work stack, and none at all when nothing is pending.
        let tunnel = match gateway_address.as_deref() {
            Some(address) if peers::will_fetch(&pending) => {
                astra_operator::tunnel::Tunnel::new(address).ok()
            }
            _ => None,
        };
        let pending_revocations = peers::pending_revocations(pending, |id| {
            let tunnel = tunnel
                .as_ref()
                .ok_or_else(|| "aucun tunnel pour lire la campagne".to_string())?;
            tunnel
                .fetch_campaign(id)
                .map(|campaign| campaign.campaign.targets.clone())
                .map_err(|error| format!("{error:#}"))
        });
        let local_pending = match vault_path {
            Ok(path) => match astra_operator::operations::revocation::pending(&path, now) {
                Ok(Some(signed)) => signed.peer().ok().map(|key| key.to_base64()),
                Ok(None) => None,
                Err(error) => {
                    tracing::warn!(%error, "révocation en attente illisible");
                    None
                }
            },
            Err(_) => None,
        };
        Ok(peers::assemble(
            certificates,
            admitted,
            astra,
            pending_revocations,
            own_key,
            local_pending,
        ))
    })
    .await
}

/// Sends the vault copy Astra keeps, and the credential document when it may.
///
/// The vault and the credentials are read here, from beside the vault; the page
/// names nothing. The copy goes only to the gateway the domain's relay names: Orion
/// holds several profiles and one vault, and another domain's gateway must not
/// receive this one. A copy Astra holds back or refuses as stale is an answer, not a
/// failure. `replace_newer` is the forced send: Astra then takes the copy whatever it
/// holds, and the command refuses it while a rotation waits to be resumed.
#[tauri::command]
pub(crate) async fn operator_send_vault_copy(
    state: State<'_, AppState>,
    replace_newer: bool,
) -> Result<crate::operator::rotations::VaultCopyOutcome, String> {
    ensure_no_open_ceremony(&state).await?;
    let vault_path = state.vault_location.path_to_look_at()?;
    let target = connected_target(&state).await?;
    send_vault_copy_to(vault_path, target, replace_newer).await
}

async fn send_vault_copy_to(
    vault_path: std::path::PathBuf,
    target: crate::operator::GatewayTarget,
    replace_newer: bool,
) -> Result<crate::operator::rotations::VaultCopyOutcome, String> {
    let handle = tokio::runtime::Handle::current();
    on_work_stack(
        "orion-vault-copy",
        "l'envoi de la copie du coffre",
        move || {
            let tunnel = astra_operator::tunnel::Tunnel::new(&target.address)
                .map_err(|error| format!("{error:#}"))?;
            crate::operator::rotations::send_copy_with(
                &tunnel,
                &vault_path,
                &target,
                replace_newer,
                || {
                    handle.block_on(orion_core::operator_rotations::authority_status(
                        &target.address,
                    ))
                },
            )
        },
    )
    .await
}

/// Asks the operator where to export the vault, in a dialog over this window, and writes
/// a private copy of it there.
///
/// The path comes from the dialog and never from the WebView. `false` when the operator
/// cancels. The vault is read where it is, and nothing is created for it.
#[tauri::command]
pub(crate) async fn operator_export_vault(
    state: State<'_, AppState>,
    window: tauri::Window,
) -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        // Held until this command returns, whatever the path: one dialog at a time.
        let _picker = state.vault_location.begin_pick()?;
        let vault_path = state.vault_location.path_to_look_at()?;
        let owner = owner_window(&window);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|error| format!("l'horloge du poste est avant 1970 : {error}"))?;
        let proposed = std::path::PathBuf::from(
            crate::operator::rotations::export_file_name(now)
                .ok_or_else(|| "la date du jour est illisible".to_string())?,
        );
        // A thread of its own, as for the location dialog: it sets that thread's COM
        // apartment, which a pooled worker would carry into unrelated work.
        let (sender, receiver) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("orion-vault-export".into())
            .spawn(move || {
                let _ = sender.send(crate::operator::location::pick_export(owner, &proposed));
            })
            .map_err(|error| format!("boîte d'export du coffre : {error}"))?;
        let picked = receiver
            .await
            .map_err(|_| "la boîte d'export du coffre s'est arrêtée".to_string())??;
        export_picked_vault(&vault_path, picked)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (state, window);
        Err("l'export du coffre n'existe que sous Windows".to_string())
    }
}

#[cfg(any(windows, test))]
fn export_picked_vault(
    vault_path: &std::path::Path,
    target: Option<std::path::PathBuf>,
) -> Result<bool, String> {
    let Some(target) = target else {
        return Ok(false);
    };
    crate::operator::rotations::export_vault(vault_path, &target)?;
    Ok(true)
}

/// Opens a campaign for the actions this screen runs outside a rotation ceremony:
/// renewing the workstations and the issuer's delegation.
///
/// `OperatorOpened` is public: identifiers, a fingerprint, counts, an expiry and the
/// delegation's public request. No token and no secret. The gateway is the
/// connected profile's, and must be the one the domain's relay names.
#[tauri::command]
pub(crate) async fn operator_open_campaign(
    state: State<'_, AppState>,
    action: aether::certificates::transport::OperatorOpenAction,
    reason: String,
    requested_by: String,
) -> Result<aether::certificates::transport::OperatorOpened, String> {
    let vault_path = state.vault_location.path_to_look_at()?;
    let target = connected_target(&state).await?;
    on_work_stack(
        "orion-open-campaign",
        "l'ouverture de la campagne",
        move || {
            let tunnel = astra_operator::tunnel::Tunnel::new(&target.address)
                .map_err(|error| format!("{error:#}"))?;
            crate::operator::rotations::open_campaign_with(
                &tunnel,
                &vault_path,
                &target,
                action,
                &reason,
                &requested_by,
            )
        },
    )
    .await
}

/// The certificate chain's held step, a copy. Read under the lock, which is never held across
/// a call.
fn held_chain(state: &AppState) -> Option<aether::certificates::transport::OperatorOpened> {
    held_chain_from(&state.chain_opened)
}

fn held_chain_from(
    held: &StdMutex<Option<aether::certificates::transport::OperatorOpened>>,
) -> Option<aether::certificates::transport::OperatorOpened> {
    held.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Starts the certificate chain « Tout renouveler » at its first step: opens that step's
/// campaign through the tunnel and holds it. The answer is public (identifiers, a fingerprint, the
/// delegation's public request); nothing is written or logged.
#[tauri::command]
pub(crate) async fn operator_chain_start(
    state: State<'_, AppState>,
    reason: String,
    requested_by: String,
) -> Result<aether::certificates::transport::OperatorOpened, String> {
    ensure_no_open_ceremony(&state).await?;
    let vault_path = state.vault_location.path_to_look_at()?;
    let target = connected_target(&state).await?;
    let held = state.chain_opened.clone();
    on_work_stack(
        "orion-chain-start",
        "l'ouverture de la chaîne",
        move || {
            let tunnel = astra_operator::tunnel::Tunnel::new(&target.address)
                .map_err(|error| format!("{error:#}"))?;
            crate::operator::rotations::chain_start_with(
                &tunnel,
                &vault_path,
                &target,
                &reason,
                &requested_by,
                &held,
            )
        },
    )
    .await
}

/// Opens the chain's next step, once the step in progress has taken effect. `expected_step` is
/// the step the page read: Astra refuses a plan that has moved on from it.
#[tauri::command]
pub(crate) async fn operator_chain_next(
    state: State<'_, AppState>,
    expected_step: usize,
) -> Result<crate::operator::rotations::ChainStepOutcome, String> {
    ensure_no_open_ceremony(&state).await?;
    let vault_path = state.vault_location.path_to_look_at()?;
    let target = connected_target(&state).await?;
    let held = state.chain_opened.clone();
    on_work_stack(
        "orion-chain-next",
        "le passage à l'étape suivante",
        move || {
            let tunnel = astra_operator::tunnel::Tunnel::new(&target.address)
                .map_err(|error| format!("{error:#}"))?;
            crate::operator::rotations::chain_next_with(
                &tunnel,
                &vault_path,
                &target,
                expected_step,
                &held,
            )
        },
    )
    .await
}

/// Redeposits the chain's current step once its campaign has ended, and holds the campaign it
/// opens in its place.
#[tauri::command]
pub(crate) async fn operator_chain_reopen(
    state: State<'_, AppState>,
    expected_step: usize,
) -> Result<aether::certificates::transport::OperatorOpened, String> {
    ensure_no_open_ceremony(&state).await?;
    let vault_path = state.vault_location.path_to_look_at()?;
    let target = connected_target(&state).await?;
    let held = state.chain_opened.clone();
    on_work_stack(
        "orion-chain-reopen",
        "la réouverture de l'étape",
        move || {
            let tunnel = astra_operator::tunnel::Tunnel::new(&target.address)
                .map_err(|error| format!("{error:#}"))?;
            crate::operator::rotations::chain_reopen_with(
                &tunnel,
                &vault_path,
                &target,
                expected_step,
                &held,
            )
        },
    )
    .await
}

/// Drops the chain's plan. What was approved keeps its effect. Allowed while a ceremony is open:
/// it is how the operator leaves a plan it cannot finish.
#[tauri::command]
pub(crate) async fn operator_chain_abandon(state: State<'_, AppState>) -> Result<(), String> {
    let vault_path = state.vault_location.path_to_look_at()?;
    let target = connected_target(&state).await?;
    let held = state.chain_opened.clone();
    on_work_stack("orion-chain-abandon", "l'abandon du plan", move || {
        let tunnel = astra_operator::tunnel::Tunnel::new(&target.address)
            .map_err(|error| format!("{error:#}"))?;
        crate::operator::rotations::chain_abandon_with(&tunnel, &vault_path, &target, &held)
    })
    .await
}

/// The campaign of the step the chain holds, if Orion holds one. A copy of what the status shows,
/// with the same public content as the step's own answer.
#[tauri::command]
pub(crate) async fn operator_chain_held(
    state: State<'_, AppState>,
) -> Result<Option<aether::certificates::transport::OperatorOpened>, String> {
    Ok(held_chain(&state))
}

/// Checks that a gateway renewal on `terms` would open now, through the tunnel to the connected
/// gateway, before the chain's step is taken. No key, no campaign: a refusal is its sentence.
#[tauri::command]
pub(crate) async fn operator_gateway_check_renewal(
    state: State<'_, AppState>,
    terms: crate::operator::GatewayRenewTermsArg,
) -> Result<(), String> {
    terms.validate()?;
    let vault_path = state.vault_location.path_to_look_at()?;
    let target = connected_target(&state).await?;
    let options = terms.options();
    on_work_stack(
        "orion-gateway-check",
        "la vérification du renouvellement",
        move || {
            let tunnel = astra_operator::tunnel::Tunnel::new(&target.address)
                .map_err(|error| format!("{error:#}"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            crate::operator::rotations::check_renewal_with(
                &tunnel,
                &vault_path,
                &target,
                options,
                now,
            )
        },
    )
    .await
}

/// Where the operator vault is, and whether it is the default place. A
/// location that cannot be resolved is a view that says why, not an error:
/// the window must still offer to choose again or go back to the default.
#[tauri::command]
pub(crate) async fn operator_vault_location(
    state: State<'_, AppState>,
) -> Result<crate::operator::location::VaultLocationView, String> {
    Ok(state.vault_location.view())
}

/// Asks the operator, in a dialog over this window, where the vault is.
///
/// The path comes from the dialog and never from the WebView, which only asks
/// for the dialog to open. `None` when the operator cancels.
#[tauri::command]
pub(crate) async fn choose_vault_location(
    state: State<'_, AppState>,
    window: tauri::Window,
    app: tauri::AppHandle,
) -> Result<Option<crate::operator::location::VaultLocationView>, String> {
    #[cfg(target_os = "windows")]
    {
        ensure_no_open_ceremony(&state).await?;
        // Held until this command returns, whatever the path: one dialog at a
        // time.
        let _picker = state.vault_location.begin_pick()?;
        let owner = owner_window(&window);
        // An unreadable setting must still be replaceable: the dialog then
        // opens where it would by default.
        let current = state.vault_location.path().unwrap_or_default();
        // A thread of its own: the dialog sets that thread's COM apartment,
        // which a pooled worker would carry into unrelated work.
        let (sender, receiver) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("orion-vault-picker".into())
            .spawn(move || {
                let _ = sender.send(crate::operator::location::pick(owner, &current));
            })
            .map_err(|error| format!("boîte de choix de l'emplacement du coffre : {error}"))?;
        let picked = receiver.await.map_err(|_| {
            "la boîte de choix de l'emplacement du coffre s'est arrêtée".to_string()
        })??;
        match picked {
            // Asked again: the dialog may have stayed open while a ceremony
            // began.
            Some(path) => {
                ensure_no_open_ceremony(&state).await?;
                let view = state.vault_location.choose(path)?;
                look_for_a_rotation_again(app);
                Ok(Some(view))
            }
            None => Ok(None),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (state, window, app);
        Err("le choix d'emplacement n'existe que sous Windows".to_string())
    }
}

/// Goes back to the default vault location.
#[tauri::command]
pub(crate) async fn reset_vault_location(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<crate::operator::location::VaultLocationView, String> {
    ensure_no_open_ceremony(&state).await?;
    let view = state.vault_location.reset()?;
    look_for_a_rotation_again(app);
    Ok(view)
}

/// A vault the tunnel-up did not see may be in place now: the look is made again,
/// once, as after a dismissed screen.
fn look_for_a_rotation_again(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        crate::operator::resume_on_tunnel_up(&app).await;
    });
}

const CEREMONY_OPEN: &str =
    "une cérémonie opérateur est ouverte : la terminer ou l'annuler d'abord";

/// Refuses a key-less write to the vault, its relay or its location while a
/// ceremony is open: that ceremony checked them before its key, and writes
/// them after it.
async fn ensure_no_open_ceremony(state: &AppState) -> Result<(), String> {
    no_open_ceremony(state.operator.status().await.as_ref())
}

/// The decision of [`ensure_no_open_ceremony`], on the last status published.
fn no_open_ceremony(
    status: Option<&aether::certificates::operator_session::OperatorStatus>,
) -> Result<(), String> {
    match status {
        Some(status) if !status.gesture.is_terminal() => Err(CEREMONY_OPEN.to_string()),
        _ => Ok(()),
    }
}

/// Runs a key-less vault/relay write only after the ceremony's last published state permits it.
fn guarded_operator_write<T>(
    status: Option<&aether::certificates::operator_session::OperatorStatus>,
    write: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    no_open_ceremony(status)?;
    write()
}

const NOT_THE_TUNNEL_GATEWAY: &str = "la gateway qui répond n'est pas celle du profil connecté";

/// Whether the leaf a gateway served names that gateway, and the gateway is
/// the one the tunnel is up to: the leaf's key, the key the gateway answers
/// with and the connected profile's peer key are one parsed WireGuard key, and
/// the leaf's subject is the server name the gateway answers with. Any key
/// that does not parse is a mismatch.
fn check_tunnel_leaf(
    leaf: &aether::key_negotiation::PqCertificate,
    material: &orion_core::enrollment_draft::GatewayMaterial,
    tunnel_peer_key: &str,
) -> Result<(), String> {
    use aether::certificates::encoding::WireGuardKey;

    let parse = |value: &str| WireGuardKey::parse(value.trim()).ok();
    let leaf_key = parse(&leaf.wireguard_public_key);
    let one_key = leaf_key.is_some()
        && leaf_key == parse(&material.wireguard_public_key)
        && leaf_key == parse(tunnel_peer_key);
    if one_key && leaf.subject == material.server_name.trim() {
        Ok(())
    } else {
        Err(NOT_THE_TUNNEL_GATEWAY.to_string())
    }
}

/// The invitations of this machine's registry, with whether each device is
/// admitted on the connected gateway.
///
/// The gateway is asked on the runtime, with a wait, and only when one is
/// connected: without it the invitations still list, with `peer_admitted`
/// unknown. No key is involved.
#[tauri::command]
pub(crate) async fn operator_invitations(
    state: State<'_, AppState>,
) -> Result<Vec<crate::operator::invitations::InvitationView>, String> {
    let registry = astra_operator::enrollment::InvitationRegistry::default_location()
        .map_err(|error| format!("{error:#}"))?;
    operator_invitations_from(&state.client, &registry).await
}

async fn operator_invitations_from(
    engine: &EngineClient,
    registry: &astra_operator::enrollment::InvitationRegistry,
) -> Result<Vec<crate::operator::invitations::InvitationView>, String> {
    use orion_core::gateway_admin as admin;

    let admitted = match connected_profile(engine).await {
        Ok((base, _, _)) => match admin::orion_client() {
            Ok(client) => admin::admitted_keys(&client, &base).await.ok(),
            Err(_) => None,
        },
        Err(_) => None,
    };
    crate::operator::invitations::list(registry, crate::operator::now_unix(), admitted.as_deref())
}

/// Revokes an invitation still issued. No key: the registry refuses anything
/// that is not issued, and the revocation destroys its proof key.
#[tauri::command]
pub(crate) async fn revoke_invitation(invitation_id: String) -> Result<(), String> {
    revoke_invitation_with_registry(
        &invitation_id,
        astra_operator::enrollment::InvitationRegistry::default_location,
    )
}

fn revoke_invitation_with_registry(
    invitation_id: &str,
    registry: impl FnOnce() -> anyhow::Result<astra_operator::enrollment::InvitationRegistry>,
) -> Result<(), String> {
    let id = aether::certificates::encoding::Id16::parse_hex(invitation_id.trim())
        .map_err(|error| error.to_string())?;
    let registry = registry().map_err(|error| format!("{error:#}"))?;
    crate::operator::invitations::revoke(&registry, &id, crate::operator::now_unix())
}

const NO_CONNECTED_GATEWAY: &str = "Connectez d'abord le profil de la gateway, avec un pair \
                                    administrateur : l'admission passe par le tunnel.";

/// The control-plane address the operator gestures reach the gateway at.
///
/// Read here, from the engine, and never taken from the WebView: the page names
/// a gesture, not the machine it is carried out against. The profile must be
/// the selected one and its tunnel up, because the admission rides the tunnel
/// and a gateway reached any other way would not be the one the operator
/// connected to.
async fn connected_gateway(state: &AppState) -> Result<String, String> {
    connected_profile(&state.client)
        .await
        .map(|(url, _, _)| url)
}

/// [`connected_gateway`] and the peer key, as the gateway a rotation may be carried to.
pub(crate) async fn connected_target(
    state: &AppState,
) -> Result<crate::operator::GatewayTarget, String> {
    connected_target_from(&state.client).await
}

async fn connected_target_from(
    client: &EngineClient,
) -> Result<crate::operator::GatewayTarget, String> {
    connected_profile(client)
        .await
        .map(
            |(address, peer_key, own_key)| crate::operator::GatewayTarget {
                address,
                peer_key,
                own_key,
            },
        )
}

/// [`connected_gateway`], with the peer key of the connected profile and this
/// workstation's own key, both read from the same answer of the engine.
async fn connected_profile(
    client: &EngineClient,
) -> Result<(String, String, Option<String>), String> {
    let tunnel = match client.call(EngineCommand::GetState).await? {
        EngineReply::State(value) => value,
        _ => return Err(unexpected_engine_reply()),
    };
    let view = match client.call(EngineCommand::GetConfig).await? {
        EngineReply::Config(value) => value,
        _ => return Err(unexpected_engine_reply()),
    };
    let (url, profile) = gateway_profile(&tunnel, &view)?;
    let peer_key = profile.peer_public_key.trim().to_string();
    let own_key = crate::operator::peers::own_key_of(&view, Some(&url));
    Ok((url, peer_key, own_key))
}

/// The decision of [`connected_gateway`], on what the engine answered: the
/// control-plane address of the connected profile, and that profile.
fn gateway_profile<'v>(
    state: &str,
    view: &'v ConfigView,
) -> Result<(String, &'v orion_engine::ProfileView), String> {
    if aether::TunnelState::parse(state) != Some(aether::TunnelState::Up) {
        return Err(NO_CONNECTED_GATEWAY.to_string());
    }
    view.selected
        .as_deref()
        .and_then(|name| view.profiles.iter().find(|profile| profile.name == name))
        .and_then(|profile| {
            profile
                .heliosd_url
                .as_deref()
                .map(str::trim)
                .filter(|url| !url.is_empty())
                .map(|url| (url.to_string(), profile))
        })
        .ok_or_else(|| NO_CONNECTED_GATEWAY.to_string())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "ceremonies/adoption_tests.rs"]
mod adoption_tests;

#[cfg(test)]
#[path = "ceremonies/export_tests.rs"]
mod export_tests;

#[cfg(test)]
#[path = "ceremonies/guarded_write_tests.rs"]
mod guarded_write_tests;

#[cfg(test)]
#[path = "ceremonies/chain_tests.rs"]
mod chain_tests;

#[cfg(test)]
#[path = "ceremonies/vault_tests.rs"]
mod vault_tests;

#[cfg(test)]
#[cfg(not(windows))]
#[path = "ceremonies/gateway_command_tests.rs"]
mod gateway_command_tests;

#[cfg(test)]
#[cfg(not(windows))]
#[path = "ceremonies/operator_campaign_tests.rs"]
mod operator_campaign_tests;

#[cfg(test)]
#[path = "ceremonies/invitation_tests.rs"]
mod invitation_tests;
