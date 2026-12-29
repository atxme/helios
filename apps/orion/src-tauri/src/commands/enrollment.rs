//! Enrollment v5 (NEGOCIATION-DE-CLE-V5 §15): the invitation preview, the
//! request, and the pending enrollments the protected store holds.
//!
//! Nothing here returns private material. The three key pairs are generated
//! and sealed by `orion_core::enrollment`, and only the request — public —
//! comes back to the screen.

use super::*;

use orion_core::enrollment::PendingEnrollment;
use orion_engine::{EngineCommand, EngineReply, InvitationPreviewView};

#[tauri::command]
pub(crate) async fn preview_enrollment_invitation(
    state: State<'_, AppState>,
    contents: String,
) -> Result<InvitationPreviewView, String> {
    preview_enrollment_invitation_from(&state.client, contents).await
}

async fn preview_enrollment_invitation_from(
    client: &EngineClient,
    contents: String,
) -> Result<InvitationPreviewView, String> {
    match client
        .call(EngineCommand::PreviewEnrollmentInvitation { contents })
        .await?
    {
        EngineReply::InvitationPreview(value) => Ok(value),
        _ => Err(unexpected_engine_reply()),
    }
}

/// Generates the keys once the fingerprint is confirmed, seals them, and
/// returns the content of the `.helios-request` to hand to the operator.
#[tauri::command]
pub(crate) async fn begin_enrollment(
    state: State<'_, AppState>,
    invitation: String,
    confirmed_ca_fingerprint: String,
    requested_name: String,
) -> Result<String, String> {
    begin_enrollment_from(
        &state.client,
        invitation,
        confirmed_ca_fingerprint,
        requested_name,
    )
    .await
}

async fn begin_enrollment_from(
    client: &EngineClient,
    invitation: String,
    confirmed_ca_fingerprint: String,
    requested_name: String,
) -> Result<String, String> {
    match client
        .call(EngineCommand::BeginEnrollment {
            invitation,
            confirmed_ca_fingerprint,
            requested_name,
        })
        .await?
    {
        EngineReply::EnrollmentStarted(value) => Ok(value),
        _ => Err(unexpected_engine_reply()),
    }
}

/// The request of « Ajouter ce PC »: this device reads the invitation and
/// confirms the fingerprint of the vault that signed it.
pub(crate) async fn begin_enrollment_for_vault(
    client: &EngineClient,
    invitation: &str,
    ca_fingerprint: &str,
    requested_name: &str,
) -> Result<String, String> {
    let preview = preview_enrollment_invitation_from(client, invitation.to_string()).await?;
    begin_enrollment_from(
        client,
        preview.invitation_token,
        ca_fingerprint.to_string(),
        requested_name.to_string(),
    )
    .await
}

#[tauri::command]
pub(crate) async fn list_pending_enrollments(
    state: State<'_, AppState>,
) -> Result<Vec<PendingEnrollment>, String> {
    list_pending_enrollments_from(&state.client).await
}

async fn list_pending_enrollments_from(
    client: &EngineClient,
) -> Result<Vec<PendingEnrollment>, String> {
    match client.call(EngineCommand::ListPendingEnrollments).await? {
        EngineReply::PendingEnrollments(value) => Ok(value),
        _ => Err(unexpected_engine_reply()),
    }
}

/// The `.helios-request` of a pending enrollment, again: public, as
/// `begin_enrollment` first returned it.
#[tauri::command]
pub(crate) async fn export_pending_request(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<String, String> {
    export_pending_request_from(&state.client, request_id).await
}

async fn export_pending_request_from(
    client: &EngineClient,
    request_id: String,
) -> Result<String, String> {
    match client
        .call(EngineCommand::ExportPendingRequest { request_id })
        .await?
    {
        EngineReply::RequestFile(value) => Ok(value),
        _ => Err(unexpected_engine_reply()),
    }
}

/// Abandons a pending enrollment: its three private keys are destroyed.
#[tauri::command]
pub(crate) async fn discard_pending_enrollment(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<(), String> {
    discard_pending_enrollment_from(&state.client, request_id).await
}

async fn discard_pending_enrollment_from(
    client: &EngineClient,
    request_id: String,
) -> Result<(), String> {
    match client
        .call(EngineCommand::DiscardPendingEnrollment { request_id })
        .await?
    {
        EngineReply::Unit => Ok(()),
        _ => Err(unexpected_engine_reply()),
    }
}

#[cfg(test)]
mod tests;
