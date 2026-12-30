//! « Un autre appareil » (ADR-011), operator side: a first key press opens a
//! code at the gateway's door, a second admits the one device that proved it
//! knows the code and delivers its document.
//!
//! Between the two, this Orion keeps the MAC key and the deposit token, never
//! the code itself.

use std::path::PathBuf;

use aether::key_negotiation::{
    CodeKeys, CodeRequest, CodeResponse, DepositToken, DeviceCode, DeviceRequest,
    EnrollmentDocument, CODE_KEY_BYTES, DEFAULT_ENROLMENT_PORT, MAX_CODE_INVITATION_LIFETIME_SECS,
};
use orion_core::enrolment_door::{code_at_door, DoorError};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::device::{self, door_refusal, prepare, stop, DEVICE_VALIDITY_DAYS};
use super::*;

/// The code in progress, beside the invitation registry.
const PENDING_FILE: &str = "device-code.pending";
/// The artifact carrying the code to the screen.
pub(super) const CODE_ARTIFACT: &str = "device-code";

/// What is kept of an open code until it is used or lapses.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingCode {
    invitation_id: Id16,
    endpoint: String,
    door_port: u16,
    expires_at_unix: u64,
    mac_key: String,
    token: String,
}

impl Drop for PendingCode {
    fn drop(&mut self) {
        self.mac_key.zeroize();
        self.token.zeroize();
    }
}

impl PendingCode {
    fn path(registry: &InvitationRegistry) -> PathBuf {
        registry.directory().join(PENDING_FILE)
    }

    fn keys(&self) -> Result<CodeKeys, String> {
        let bytes = |text: &str| -> Result<Zeroizing<[u8; CODE_KEY_BYTES]>, String> {
            let mut out = Zeroizing::new([0u8; CODE_KEY_BYTES]);
            hex::decode_to_slice(text, out.as_mut_slice())
                .map_err(|_| "le code en attente est illisible".to_string())?;
            Ok(out)
        };
        Ok(CodeKeys {
            invitation_id: self.invitation_id,
            mac_key: bytes(&self.mac_key)?,
            deposit_token: bytes(&self.token)?,
        })
    }

    fn save(&self, registry: &InvitationRegistry) -> Result<(), String> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|error| error.to_string())?);
        aether::private_file::write_private_atomic(&Self::path(registry), &bytes)
            .map_err(|error| format!("{error:#}"))
    }

    /// The code still open at `now`, if any. A lapsed one is removed.
    pub(super) fn load(registry: &InvitationRegistry, now: u64) -> Option<Self> {
        let bytes = Zeroizing::new(std::fs::read(Self::path(registry)).ok()?);
        let pending: Self = serde_json::from_slice(&bytes).ok()?;
        if now > pending.expires_at_unix {
            Self::forget(registry);
            return None;
        }
        Some(pending)
    }

    pub(super) fn forget(registry: &InvitationRegistry) {
        // A file that stays behind lapses with its own date.
        let _ = std::fs::remove_file(Self::path(registry));
    }
}

/// Who has answered the open code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CodeWait {
    /// No code is open, or it lapsed.
    Closed,
    Waiting {
        expires_at_unix: u64,
    },
    Asked {
        name: String,
    },
    /// Two devices proved they know the code: it is spent (ADR-011 §4).
    Exposed,
}

/// The one request made with the code, `None` while there is none.
///
/// A request whose MAC is wrong was not made with the code, and counts for
/// nothing. Two that are right cancel each other.
fn the_one_request(
    keys: &CodeKeys,
    requests: Vec<DeviceRequest>,
) -> Result<Option<DeviceRequest>, CodeWait> {
    let mut valid = requests
        .into_iter()
        .filter(|request| keys.verify_request(request).is_ok());
    let first = valid.next();
    if valid.next().is_some() {
        return Err(CodeWait::Exposed);
    }
    Ok(first)
}

fn ask(pending: &PendingCode, host: &str, request: CodeRequest) -> Result<CodeResponse, DoorError> {
    tauri::async_runtime::block_on(code_at_door(host, pending.door_port, request))
}

fn held_requests(pending: &PendingCode) -> Result<Vec<DeviceRequest>, DoorError> {
    let host = device::endpoint_host(&pending.endpoint).ok_or(DoorError::Refused)?;
    let token = pending
        .keys()
        .map_err(|_| DoorError::Refused)?
        .deposit_token;
    let request = CodeRequest::Requests {
        invitation_id: pending.invitation_id,
        token: DepositToken(*token),
    };
    match ask(pending, host, request)? {
        CodeResponse::Requests { requests } => Ok(requests),
        _ => Err(DoorError::Refused),
    }
}

/// What the screen polls. No key is touched.
pub fn code_wait(registry: &InvitationRegistry, now: u64) -> Result<CodeWait, String> {
    let Some(pending) = PendingCode::load(registry, now) else {
        return Ok(CodeWait::Closed);
    };
    let keys = pending.keys()?;
    let requests = held_requests(&pending).map_err(|error| error.to_string())?;
    Ok(match the_one_request(&keys, requests) {
        Ok(Some(deposited)) => CodeWait::Asked {
            name: deposited.request.requested_name,
        },
        Ok(None) => CodeWait::Waiting {
            expires_at_unix: pending.expires_at_unix,
        },
        Err(exposed) => {
            PendingCode::forget(registry);
            exposed
        }
    })
}

/// Runs the first press: a code opened at the door of the gateway at
/// `endpoint`, handed to `deposit`.
pub fn run_open_code(
    session_id: Id16,
    endpoint: String,
    presses: Receiver<Press>,
    publish: &mut dyn FnMut(OperatorStatus),
    deposit: &mut dyn FnMut(OperatorArtifact),
    vault_path: &Path,
) -> Result<(), String> {
    let (mut ceremony, registry) = begin(session_id, OperationKind::OpenCode, publish)?;
    open_code(
        &mut ceremony,
        &presses,
        publish,
        deposit,
        vault_path,
        &registry,
        &endpoint,
        DEFAULT_ENROLMENT_PORT,
        &connect_key,
    )
}

/// Runs the second press: the device that asked is admitted.
pub fn run_authorize_device(
    session_id: Id16,
    presses: Receiver<Press>,
    publish: &mut dyn FnMut(OperatorStatus),
    deposit: &mut dyn FnMut(OperatorArtifact),
    vault_path: &Path,
) -> Result<(), String> {
    let (mut ceremony, registry) = begin(session_id, OperationKind::AddDevice, publish)?;
    authorize_device(
        &mut ceremony,
        &presses,
        publish,
        deposit,
        vault_path,
        &registry,
        &connect_key,
    )
}

fn begin(
    session_id: Id16,
    kind: OperationKind,
    publish: &mut dyn FnMut(OperatorStatus),
) -> Result<(Ceremony, InvitationRegistry), String> {
    let mut ceremony = Ceremony::new(
        session_id,
        OperationLocator {
            kind,
            operation_id: None,
        },
    );
    publish(ceremony.status());
    match InvitationRegistry::default_location() {
        Ok(registry) => Ok((ceremony, registry)),
        Err(error) => {
            ceremony.refuse(Refusal::VaultUnavailable);
            publish(ceremony.status());
            Err(format!("{error:#}"))
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the step takes each collaborator it reaches as its own parameter, as the other ceremonies do"
)]
pub(super) fn open_code(
    ceremony: &mut Ceremony,
    presses: &Receiver<Press>,
    publish: &mut dyn FnMut(OperatorStatus),
    deposit: &mut dyn FnMut(OperatorArtifact),
    vault_path: &Path,
    registry: &InvitationRegistry,
    endpoint: &str,
    door_port: u16,
    connect: KeyConnector<'_>,
) -> Result<(), String> {
    let now = now_unix();
    let ready = match prepare(vault_path, endpoint, door_port, now) {
        Ok(ready) => ready,
        Err((refusal, message)) => return stop(ceremony, publish, refusal, message),
    };
    let expires_at_unix = now.saturating_add(MAX_CODE_INVITATION_LIFETIME_SECS);
    let manifest = AstraManifest::DeviceCode(DeviceCodeManifest {
        server_name: ready.door.server_name.clone(),
        endpoint: endpoint.trim().to_string(),
        expires_at_unix,
        ca_pq_fingerprint: ready.ca_pq_public_key.authority_fingerprint(),
    });
    let Some(opened) =
        open_for_delivery(ceremony, presses, publish, &ready.vault, manifest, connect)?
    else {
        return Ok(());
    };

    let signed = (|| -> Result<_, String> {
        let code = DeviceCode::generate().map_err(|error| error.to_string())?;
        let keys = code.derive().map_err(|error| error.to_string())?;
        let deposit = astra_operator::signing::sign_code_deposit(
            &ready.vault,
            &opened,
            &astra_operator::signing::InvitationDraft {
                gateway_certificate: &ready.door.certificate,
                gateway_wg_public_key: WireGuardKey::parse(&ready.door.wireguard_public_key)
                    .map_err(|error| error.to_string())?,
                server_name: &ready.door.server_name,
                not_before_unix: now,
                not_after_unix: expires_at_unix,
                allow_readmission: false,
            },
            &keys,
            registry,
            now,
        )
        .map_err(|error| format!("{error:#}"))?;
        Ok((code, keys, deposit))
    })();
    let (code, keys, signed) = match signed {
        Ok(signed) => signed,
        Err(message) => return stop(ceremony, publish, Refusal::Internal, message),
    };

    let pending = PendingCode {
        invitation_id: keys.invitation_id,
        endpoint: endpoint.trim().to_string(),
        door_port,
        expires_at_unix,
        mac_key: hex::encode(keys.mac_key.as_slice()),
        token: hex::encode(keys.deposit_token.as_slice()),
    };
    // Kept before the door hears of it: a code the door holds and this Orion
    // forgot could not be followed.
    if let Err(message) = pending.save(registry) {
        return stop(ceremony, publish, Refusal::Internal, message);
    }
    let request = CodeRequest::Open(Box::new(signed));
    if let Err(error) = ask(&pending, &ready.host, request) {
        PendingCode::forget(registry);
        return stop(ceremony, publish, door_refusal(&error), error.to_string());
    }
    deposit(OperatorArtifact {
        file_name: CODE_ARTIFACT.to_string(),
        contents: code.display().to_string(),
        encoding: ArtifactEncoding::Text,
        fingerprint: None,
    });
    ceremony.gesture = GestureState::Done;
    publish(ceremony.status());
    Ok(())
}

pub(super) fn authorize_device(
    ceremony: &mut Ceremony,
    presses: &Receiver<Press>,
    publish: &mut dyn FnMut(OperatorStatus),
    deposit: &mut dyn FnMut(OperatorArtifact),
    vault_path: &Path,
    registry: &InvitationRegistry,
    connect: KeyConnector<'_>,
) -> Result<(), String> {
    let now = now_unix();
    let Some(pending) = PendingCode::load(registry, now) else {
        let message = "aucun code n'est ouvert".to_string();
        return stop(ceremony, publish, Refusal::WindowExpired, message);
    };
    let ready = match prepare(vault_path, &pending.endpoint, pending.door_port, now) {
        Ok(ready) => ready,
        Err((refusal, message)) => return stop(ceremony, publish, refusal, message),
    };
    let found = pending.keys().and_then(|keys| {
        let requests = held_requests(&pending).map_err(|error| error.to_string())?;
        the_one_request(&keys, requests)
            .map_err(|_| "deux appareils ont utilisé ce code".to_string())?
            .map(|deposited| deposited.request)
            .ok_or_else(|| "aucun appareil n'a encore répondu".to_string())
    });
    let request = match found {
        Ok(request) => request,
        Err(message) => return stop(ceremony, publish, Refusal::HandoffMismatch, message),
    };

    let not_before = now.saturating_sub(LEAF_BACKDATE_SECS);
    let leaf_validity = (
        not_before,
        not_before.saturating_add(DEVICE_VALIDITY_DAYS.saturating_mul(DAY_SECS)),
    );
    let manifest = AstraManifest::DeviceAddition(DeviceAdditionManifest {
        server_name: ready.door.server_name.clone(),
        requested_name: request.requested_name.clone(),
        endpoint: pending.endpoint.clone(),
        leaves_not_after_unix: leaf_validity.1,
        ca_pq_fingerprint: ready.ca_pq_public_key.authority_fingerprint(),
    });
    let Some(opened) =
        open_for_delivery(ceremony, presses, publish, &ready.vault, manifest, connect)?
    else {
        return Ok(());
    };

    let invitation = match registry.load(&pending.invitation_id) {
        Ok(record) => record.invitation,
        Err(error) => {
            return stop(ceremony, publish, Refusal::Internal, format!("{error:#}"));
        }
    };
    // One use: whatever happens next, this code is over.
    PendingCode::forget(registry);
    let delivered = device::accept_and_deliver(
        ceremony,
        publish,
        deposit,
        vault_path,
        registry,
        &ready,
        pending.door_port,
        &opened,
        &invitation,
        request,
        leaf_validity,
        &pending.endpoint,
    )?;
    let Some(artifact) = delivered else {
        return Ok(());
    };

    let sent = EnrollmentDocument::parse(&artifact.contents)
        .map_err(|error| error.to_string())
        .and_then(|document| {
            ask(
                &pending,
                &ready.host,
                CodeRequest::Deliver(Box::new(document)),
            )
            .map_err(|error| error.to_string())
        });
    // The document is kept even undelivered: it can still travel as a file.
    deposit(artifact);
    match sent {
        Ok(_) => {
            ceremony.gesture = GestureState::Done;
            publish(ceremony.status());
            Ok(())
        }
        Err(message) => stop(ceremony, publish, Refusal::DoorUnreachable, message),
    }
}

/// The code this device is waiting on, beside the invitation registry.
const JOINING_FILE: &str = "device-code.joining";

/// What the new device keeps while it waits: the token, never the code.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Joining {
    invitation_id: Id16,
    endpoint: String,
    door_port: u16,
    give_up_at_unix: u64,
    token: String,
}

impl Drop for Joining {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Where the new device stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JoinState {
    Idle,
    Waiting,
    /// The signed `.orion`, still to be imported: the import holds it to the
    /// authority the code authenticated.
    Ready {
        document: String,
    },
}

const CODE_REFUSED: &str = "code refusé : vérifiez-le ou demandez-en un nouveau";

fn door_message(error: DoorError) -> String {
    match error {
        DoorError::Unreachable(_) => "gateway injoignable : vérifiez l'adresse".to_string(),
        _ => CODE_REFUSED.to_string(),
    }
}

/// Uses a code on the new device: authenticates the invitation, has this
/// device make its request, and deposits it.
pub fn join(
    registry: &InvitationRegistry,
    endpoint: &str,
    door_port: u16,
    code: &str,
    name: &str,
    make_request: super::DeviceRequest,
) -> Result<(), String> {
    let keys = DeviceCode::parse(code)
        .and_then(|code| code.derive())
        .map_err(|_| CODE_REFUSED.to_string())?;
    let host = device::endpoint_host(endpoint)
        .ok_or_else(|| "l'adresse de la gateway s'écrit hôte:port".to_string())?;
    let call = |request| {
        tauri::async_runtime::block_on(code_at_door(host, door_port, request)).map_err(door_message)
    };
    let CodeResponse::Invitation(offer) = call(CodeRequest::Invitation {
        invitation_id: keys.invitation_id,
    })?
    else {
        return Err(CODE_REFUSED.to_string());
    };
    let now = now_unix();
    let fingerprint = keys
        .anchor(&offer, now)
        .map_err(|_| CODE_REFUSED.to_string())?
        .authority_fingerprint()
        .to_string();
    let file = make_request(
        &aether::key_negotiation::encode_invitation_file(&offer.invitation),
        &fingerprint,
        name,
    )?;
    let request =
        aether::key_negotiation::decode_request_file(&file).map_err(|error| error.to_string())?;
    let joining = Joining {
        invitation_id: keys.invitation_id,
        endpoint: endpoint.trim().to_string(),
        door_port,
        // Past the invitation and the window the document is then given.
        give_up_at_unix: offer
            .invitation
            .not_after_unix
            .saturating_add(MAX_CODE_INVITATION_LIFETIME_SECS),
        token: hex::encode(keys.deposit_token.as_slice()),
    };
    let mac = keys.request_mac(&request);
    call(CodeRequest::Submit {
        token: DepositToken(*keys.deposit_token),
        request: Box::new(DeviceRequest { request, mac }),
    })?;
    let bytes = Zeroizing::new(serde_json::to_vec(&joining).map_err(|error| error.to_string())?);
    aether::private_file::write_private_atomic(&registry.directory().join(JOINING_FILE), &bytes)
        .map_err(|error| format!("{error:#}"))
}

/// What the new device polls.
pub fn join_state(registry: &InvitationRegistry, now: u64) -> Result<JoinState, String> {
    let path = registry.directory().join(JOINING_FILE);
    let Some(joining) = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Joining>(&Zeroizing::new(bytes)).ok())
    else {
        return Ok(JoinState::Idle);
    };
    if now > joining.give_up_at_unix {
        leave(registry);
        return Ok(JoinState::Idle);
    }
    let host = device::endpoint_host(&joining.endpoint).ok_or("adresse en attente illisible")?;
    let mut token = DepositToken([0; CODE_KEY_BYTES]);
    hex::decode_to_slice(joining.token.as_str(), &mut token.0).map_err(|_| "attente illisible")?;
    let request = CodeRequest::Document {
        invitation_id: joining.invitation_id,
        token,
    };
    // A refusal is the door's one answer to « not yet » and to « no more »:
    // the deadline above is what ends the wait.
    match tauri::async_runtime::block_on(code_at_door(host, joining.door_port, request)) {
        Ok(CodeResponse::Document(document)) => Ok(JoinState::Ready {
            document: document.to_json().map_err(|error| error.to_string())?,
        }),
        Ok(_) | Err(DoorError::Refused) => Ok(JoinState::Waiting),
        Err(error) => Err(door_message(error)),
    }
}

/// Stops waiting, once the profile is imported or the user gives up.
pub fn leave(registry: &InvitationRegistry) {
    let _ = std::fs::remove_file(registry.directory().join(JOINING_FILE));
}
