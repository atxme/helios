//! « Un autre appareil » (ADR-011): the two key ceremonies of the operator,
//! the new device's join, and what both screens poll.
//!
//! The door is asked from a blocking task: these calls wait on the network.

use super::*;

use aether::{
    certificates::operator_session::OperatorStatus, key_negotiation::DEFAULT_ENROLMENT_PORT,
};
use astra_operator::enrollment::InvitationRegistry;

use crate::operator::{CodeWait, JoinState};

#[tauri::command]
pub(crate) async fn begin_open_code_ceremony(
    state: State<'_, AppState>,
    endpoint: String,
) -> Result<OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    state.operator.begin_open_code(endpoint, vault_path).await
}

#[tauri::command]
pub(crate) async fn begin_authorize_device_ceremony(
    state: State<'_, AppState>,
) -> Result<OperatorStatus, String> {
    let vault_path = state.vault_location.path()?;
    state.operator.begin_authorize_device(vault_path).await
}

fn registry() -> Result<InvitationRegistry, String> {
    InvitationRegistry::default_location().map_err(|error| format!("{error:#}"))
}

async fn off_the_runtime<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
pub(crate) async fn device_code_state() -> Result<CodeWait, String> {
    off_the_runtime(|| crate::operator::code_wait(&registry()?, unix_now())).await
}

#[tauri::command]
pub(crate) async fn join_with_code(
    app: tauri::AppHandle,
    endpoint: String,
    code: String,
    name: String,
) -> Result<(), String> {
    let code = zeroize::Zeroizing::new(code);
    off_the_runtime(move || {
        let request = device_request(app);
        crate::operator::join(
            &registry()?,
            &endpoint,
            DEFAULT_ENROLMENT_PORT,
            &code,
            &name,
            request,
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn joining_state() -> Result<JoinState, String> {
    off_the_runtime(|| crate::operator::join_state(&registry()?, unix_now())).await
}

#[tauri::command]
pub(crate) async fn leave_joining() -> Result<(), String> {
    off_the_runtime(|| {
        crate::operator::leave(&registry()?);
        Ok(())
    })
    .await
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
