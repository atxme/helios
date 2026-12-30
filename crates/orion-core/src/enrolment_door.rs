//! The client of a gateway's enrolment door (ADR-010).
//!
//! The door's transport authenticates nobody. Everything read from it is held
//! to `CA-PQ` here: the gateway's identity by its certified PQ leaf, and its
//! answer by that leaf's signature. Nothing unverified leaves this module.

use std::net::SocketAddr;

use aether::{
    certificates::encoding::MlDsa87PublicKey,
    key_negotiation::{
        CodeRequest, CodeResponse, DoorIdentity, DoorRequest, DoorResponse, PqCertificate,
        PqCertificateRole, SignedAdmission,
    },
};
use aether_key_negotiation::door_request;
use base64::{engine::general_purpose::STANDARD, Engine as _};

/// The name sent in the TLS handshake. The door's certificate is not what
/// authenticates it, so the name selects nothing.
const DOOR_SNI: &str = "helios-enrolment";

#[derive(Debug, thiserror::Error)]
pub enum DoorError {
    #[error("the enrolment door at {0} could not be reached")]
    Unreachable(String),
    #[error("the gateway refused: its journal says why")]
    Refused,
    #[error("the door's identity is not certified by this trust domain: {0}")]
    Identity(String),
    #[error("the answer is not signed by the gateway this admission names")]
    Answer,
}

/// A door identity `CA-PQ` certified.
#[derive(Debug, Clone)]
pub struct VerifiedDoor {
    pub server_name: String,
    pub wireguard_public_key: String,
    pub certificate: PqCertificate,
    public_key: MlDsa87PublicKey,
}

/// Reads the door's identity and verifies its leaf under `CA-PQ`.
pub async fn door_identity(
    host: &str,
    port: u16,
    ca_pq_public_key: &MlDsa87PublicKey,
    now_unix: u64,
) -> Result<VerifiedDoor, DoorError> {
    match ask(host, port, &DoorRequest::Identity {}).await? {
        DoorResponse::Identity(identity) => verify_identity(identity, ca_pq_public_key, now_unix),
        DoorResponse::Admitted(_) | DoorResponse::Code(_) | DoorResponse::Refused {} => {
            Err(DoorError::Refused)
        }
    }
}

/// Presents an admission and returns the export the gateway signed for it.
///
/// Sending the same admission again is safe: the gateway answers it with the
/// same export and changes nothing.
pub async fn admit_at_door(
    host: &str,
    port: u16,
    door: &VerifiedDoor,
    admission: &SignedAdmission,
) -> Result<String, DoorError> {
    let request = DoorRequest::Admit(Box::new(admission.clone()));
    match ask(host, port, &request).await? {
        DoorResponse::Admitted(answer) => answer
            .verified_export(admission, &door.public_key)
            .map(str::to_string)
            .map_err(|_| DoorError::Answer),
        DoorResponse::Identity(_) | DoorResponse::Code(_) | DoorResponse::Refused {} => {
            Err(DoorError::Refused)
        }
    }
}

/// Asks the door about a device code (ADR-011).
///
/// Nothing in the answer is authenticated: hold an offer to the code with
/// `CodeKeys::anchor`, a request with `CodeKeys::verify_request`, and a
/// document to the anchor the offer gave.
pub async fn code_at_door(
    host: &str,
    port: u16,
    request: CodeRequest,
) -> Result<CodeResponse, DoorError> {
    match ask(host, port, &DoorRequest::Code(Box::new(request))).await? {
        DoorResponse::Code(response) => Ok(*response),
        DoorResponse::Identity(_) | DoorResponse::Admitted(_) | DoorResponse::Refused {} => {
            Err(DoorError::Refused)
        }
    }
}

/// Asks each address of the host in turn, until one answers.
async fn ask(host: &str, port: u16, request: &DoorRequest) -> Result<DoorResponse, DoorError> {
    let unreachable = || DoorError::Unreachable(format!("{host}:{port}"));
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| unreachable())?
        .collect();
    for address in addresses {
        match door_request(address, DOOR_SNI, request).await {
            Ok(response) => return Ok(response),
            Err(error) => tracing::debug!(%address, %error, "enrolment door attempt failed"),
        }
    }
    Err(unreachable())
}

fn verify_identity(
    identity: DoorIdentity,
    ca_pq_public_key: &MlDsa87PublicKey,
    now_unix: u64,
) -> Result<VerifiedDoor, DoorError> {
    let refuse = |why: &str| DoorError::Identity(why.to_string());
    let certificate: PqCertificate = STANDARD
        .decode(&identity.pq_certificate)
        .ok()
        .and_then(|json| serde_json::from_slice(&json).ok())
        .ok_or_else(|| refuse("unreadable leaf"))?;
    certificate
        .verify(
            ca_pq_public_key.as_bytes(),
            PqCertificateRole::Gateway,
            Some(&identity.server_name),
            &identity.wireguard_public_key,
            now_unix,
        )
        .map_err(|error| DoorError::Identity(error.to_string()))?;
    let public_key = MlDsa87PublicKey::parse(&certificate.ml_dsa_87_public_key)
        .map_err(|_| refuse("unreadable leaf key"))?;
    Ok(VerifiedDoor {
        server_name: identity.server_name,
        wireguard_public_key: identity.wireguard_public_key,
        certificate,
        public_key,
    })
}

#[cfg(test)]
mod tests;
