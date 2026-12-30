//! The enrolment door: a signed admission and the gateway's signed answer
//! (ADR-010).
//!
//! The door's transport authenticates nobody, so both directions are
//! authenticated here. `CA-PQ` signs what may be admitted; the gateway's
//! negotiation key signs the export it answers with, bound to that admission.
//!
//! An admission cannot express an administrator, and admits at the `ml_kem`
//! floor: neither is a field, so neither can be asked for.

use serde::{Deserialize, Serialize};

use super::{
    validate_requested_name, validate_versions, CanonicalBytes, CodeRequest, CodeResponse,
    EnrollmentError, ENROLLMENT_CLOCK_SKEW_SECS,
};
use crate::certificates::encoding::{
    verify_ml_dsa_87, DerCertificate, Fingerprint, Id16, MlDsa87PublicKey, MlDsa87Signature,
    WireGuardKey,
};

/// ALPN of the enrolment door. Never the negotiation's: that port keeps its
/// mandatory client certificate.
pub const ENROLMENT_DOOR_ALPN: &[u8] = b"helios-enrolment/1";
/// Default UDP port of the enrolment door.
pub const DEFAULT_ENROLMENT_PORT: u16 = 51822;
/// Upper bound for one message of the door. An export carries two PQ leaves and
/// a trust block, about 37 KiB in the field.
pub const MAX_ENROLMENT_DOOR_MESSAGE_BYTES: usize = 128 * 1024;
/// Longest window a signed admission may span, in seconds.
pub const MAX_ADMISSION_LIFETIME_SECS: u64 = 15 * 60;
/// Longest base64 PQ leaf an admission carries, in bytes.
pub const MAX_ADMISSION_PQ_CERTIFICATE_BYTES: usize = 32 * 1024;

const ADMISSION_DOMAIN: &[u8] = b"helios-key-negotiation-admission-v5";
const ANSWER_DOMAIN: &[u8] = b"helios-key-negotiation-enrolment-answer-v5";

/// What `CA-PQ` authorizes one gateway to admit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAdmission {
    pub format_version: u16,
    pub protocol_version: u16,
    pub trust_domain_id: Id16,
    pub ca_epoch: u64,
    pub gateway_wg_public_key: WireGuardKey,
    pub invitation_id: Id16,
    pub request_id: Id16,
    pub peer_name: String,
    pub peer_wg_public_key: WireGuardKey,
    pub tls_certificate: DerCertificate,
    /// Base64 of the JSON `PqCertificate`, as the `.orion` document holds it.
    pub pq_certificate: String,
    pub allow_readmission: bool,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub operator_signature: MlDsa87Signature,
}

/// What a gateway holds an admission to: its own identity and its domain's.
#[derive(Debug, Clone, Copy)]
pub struct AdmittingGateway<'a> {
    pub trust_domain_id: Id16,
    pub ca_epoch: u64,
    pub ca_pq_public_key: &'a MlDsa87PublicKey,
    pub gateway_wg_public_key: &'a WireGuardKey,
}

impl SignedAdmission {
    fn transcript(&self) -> CanonicalBytes {
        let mut bytes = CanonicalBytes::new(ADMISSION_DOMAIN);
        bytes
            .u16(self.format_version)
            .u16(self.protocol_version)
            .id(&self.trust_domain_id)
            .u64(self.ca_epoch)
            .key(&self.gateway_wg_public_key)
            .id(&self.invitation_id)
            .id(&self.request_id)
            .text(&self.peer_name)
            .key(&self.peer_wg_public_key)
            .length_prefixed(self.tls_certificate.as_bytes())
            .text(&self.pq_certificate)
            .u8(u8::from(self.allow_readmission))
            .u64(self.not_before_unix)
            .u64(self.not_after_unix);
        bytes
    }

    /// SHA-256 of the signed bytes followed by the length-prefixed signature:
    /// what the gateway's answer names.
    pub fn fingerprint(&self) -> Fingerprint {
        super::fingerprint_of(self.transcript().finish(), &self.operator_signature)
    }

    /// Shape only: versions, name, bounds and window.
    pub fn validate(&self) -> Result<(), EnrollmentError> {
        validate_versions(self.format_version, self.protocol_version)?;
        validate_requested_name(&self.peer_name)?;
        if self.pq_certificate.is_empty()
            || self.pq_certificate.len() > MAX_ADMISSION_PQ_CERTIFICATE_BYTES
        {
            return Err(EnrollmentError::Format("pq_certificate length"));
        }
        let lifetime = self.not_after_unix.checked_sub(self.not_before_unix);
        if !lifetime.is_some_and(|secs| secs > 0 && secs <= MAX_ADMISSION_LIFETIME_SECS) {
            return Err(EnrollmentError::Format("admission window"));
        }
        Ok(())
    }

    /// Verifies the admission for one gateway at one instant.
    ///
    /// The leaves are the caller's to verify, and so is the single use of
    /// `request_id`: both need the gateway's state.
    pub fn verify(
        &self,
        gateway: &AdmittingGateway<'_>,
        now_unix: u64,
    ) -> Result<(), EnrollmentError> {
        self.validate()?;
        verify_ml_dsa_87(
            gateway.ca_pq_public_key,
            &self.transcript().finish_signed(),
            &self.operator_signature,
        )
        .map_err(|_| EnrollmentError::Signature)?;
        if self.trust_domain_id != gateway.trust_domain_id {
            return Err(EnrollmentError::Binding("trust domain"));
        }
        if self.ca_epoch != gateway.ca_epoch {
            return Err(EnrollmentError::Binding("CA epoch"));
        }
        if &self.gateway_wg_public_key != gateway.gateway_wg_public_key {
            return Err(EnrollmentError::Binding("gateway"));
        }
        // Only the opening edge forgives a late clock, as for an invitation.
        if now_unix.saturating_add(ENROLLMENT_CLOCK_SKEW_SECS) < self.not_before_unix
            || now_unix > self.not_after_unix
        {
            return Err(EnrollmentError::Window);
        }
        Ok(())
    }

    /// Signs the admission with the `CA-PQ` private key.
    #[cfg(feature = "key-negotiation-signing")]
    pub fn sign(mut self, ca_pq_private_key: &[u8]) -> Result<Self, EnrollmentError> {
        self.validate()?;
        self.operator_signature = crate::certificates::encoding::sign_ml_dsa_87(
            ca_pq_private_key,
            &self.transcript().finish_signed(),
        )
        .map_err(|_| EnrollmentError::Signing)?;
        Ok(self)
    }
}

/// The gateway's answer to an admission it accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentAnswer {
    /// The enrolment export file, as the exact text that is signed.
    pub export: String,
    pub gateway_signature: MlDsa87Signature,
}

fn answer_transcript(admission: &Fingerprint, export: &str) -> CanonicalBytes {
    let mut bytes = CanonicalBytes::new(ANSWER_DOMAIN);
    bytes.fingerprint(admission).text(export);
    bytes
}

impl EnrolmentAnswer {
    /// The export, once the gateway key `CA-PQ` certified has signed it for
    /// this admission. Nothing in it is to be read before.
    pub fn verified_export(
        &self,
        admission: &SignedAdmission,
        gateway_pq_public_key: &MlDsa87PublicKey,
    ) -> Result<&str, EnrollmentError> {
        verify_ml_dsa_87(
            gateway_pq_public_key,
            &answer_transcript(&admission.fingerprint(), &self.export).finish_signed(),
            &self.gateway_signature,
        )
        .map_err(|_| EnrollmentError::Signature)?;
        Ok(&self.export)
    }

    /// Signs an export with the gateway's negotiation key.
    #[cfg(feature = "key-negotiation-signing")]
    pub fn sign(
        export: String,
        admission: &SignedAdmission,
        gateway_pq_private_key: &[u8],
    ) -> Result<Self, EnrollmentError> {
        let gateway_signature = crate::certificates::encoding::sign_ml_dsa_87(
            gateway_pq_private_key,
            &answer_transcript(&admission.fingerprint(), &export).finish_signed(),
        )
        .map_err(|_| EnrollmentError::Signing)?;
        Ok(Self {
            export,
            gateway_signature,
        })
    }
}

/// What the door may be asked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum DoorRequest {
    /// The gateway's public identity, to be verified under `CA-PQ`.
    Identity {},
    Admit(Box<SignedAdmission>),
    /// Enrolment through a device code (ADR-011).
    Code(Box<CodeRequest>),
}

/// The door's public identity of its gateway. Unsigned: the PQ leaf it carries
/// is already signed by `CA-PQ`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoorIdentity {
    pub server_name: String,
    pub wireguard_public_key: String,
    /// Base64 of the gateway's PQ leaf JSON.
    pub pq_certificate: String,
}

/// What the door answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum DoorResponse {
    Identity(DoorIdentity),
    Admitted(Box<EnrolmentAnswer>),
    Code(Box<CodeResponse>),
    /// One refusal for every cause: no admission state, no policy detail.
    Refused {},
}

/// Reads one request of the door: bounded, then parsed.
pub fn decode_door_request(bytes: &[u8]) -> Result<DoorRequest, EnrollmentError> {
    decode_bounded(bytes, "not an enrolment request")
}

/// Reads one response of the door: bounded, then parsed.
pub fn decode_door_response(bytes: &[u8]) -> Result<DoorResponse, EnrollmentError> {
    decode_bounded(bytes, "not an enrolment response")
}

fn decode_bounded<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    what: &'static str,
) -> Result<T, EnrollmentError> {
    if bytes.len() > MAX_ENROLMENT_DOOR_MESSAGE_BYTES {
        return Err(EnrollmentError::Format("message too large"));
    }
    serde_json::from_slice(bytes).map_err(|_| EnrollmentError::Format(what))
}

#[cfg(test)]
#[cfg(feature = "key-negotiation-signing")]
mod tests;
