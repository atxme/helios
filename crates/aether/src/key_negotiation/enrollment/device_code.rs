//! Enrolling a device that does not hold the vault, through a code (ADR-011).
//!
//! An 80-bit secret `S` is shown by the operator's Orion and typed on the new
//! device. HKDF-SHA-384 derives from it the invitation identifier, the MAC key
//! that authenticates the invitation and the request, and the token the door
//! asks for. `S` and the MAC key never reach the gateway: it can neither forge
//! an invitation nor tell a valid request from an invalid one.

use std::{collections::HashMap, fmt};

use aws_lc_rs::{constant_time, digest, hkdf, hmac};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    validate_requested_name, validate_versions, CanonicalBytes, EnrollmentDocument,
    EnrollmentError, EnrollmentInvitation, EnrollmentRequest, ENROLLMENT_CLOCK_SKEW_SECS,
    ENROLLMENT_DOCUMENT_FORMAT, ENROLLMENT_DOCUMENT_VERSION,
};
use crate::certificates::encoding::{
    verify_ml_dsa_87, Id16, MlDsa87PublicKey, MlDsa87Signature, WireGuardKey,
};

/// Longest window of an invitation reached through a code, in seconds.
pub const MAX_CODE_INVITATION_LIFETIME_SECS: u64 = 15 * 60;
/// Invitations the door holds open at once.
pub const MAX_OPEN_CODES: usize = 4;
/// Distinct requests the door holds for one invitation.
pub const MAX_REQUESTS_PER_CODE: usize = 4;
/// Largest serialized request the door keeps. Four of them must still fit one
/// door message.
pub const MAX_DEVICE_REQUEST_BYTES: usize = 28 * 1024;
/// Length of the MAC key, the deposit token and every MAC, in bytes.
pub const CODE_KEY_BYTES: usize = 48;

const SECRET_BYTES: usize = 10;
const SYMBOLS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const SYMBOL_COUNT: usize = 16;

const SALT: &[u8] = b"helios-key-negotiation-device-code-v5";
const INVITATION_MAC_LABEL: &[u8] = b"helios-key-negotiation-code-invitation-v5";
const REQUEST_MAC_LABEL: &[u8] = b"helios-key-negotiation-code-request-v5";
const DEPOSIT_DOMAIN: &[u8] = b"helios-key-negotiation-code-deposit-v5";

/// The 80-bit secret a person carries from one screen to another.
pub struct DeviceCode(Zeroizing<[u8; SECRET_BYTES]>);

impl fmt::Debug for DeviceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceCode(..)")
    }
}

impl DeviceCode {
    pub fn generate() -> Result<Self, EnrollmentError> {
        crate::random::secret_bytes()
            .map(Self)
            .map_err(|_| EnrollmentError::Random)
    }

    /// Reads a typed code: case, spaces and hyphens do not matter, and the
    /// letters Crockford excludes are read as the digits they look like.
    pub fn parse(text: &str) -> Result<Self, EnrollmentError> {
        let mut value = 0u128;
        let mut count = 0usize;
        for character in text.chars() {
            if character == '-' || character.is_whitespace() {
                continue;
            }
            let symbol = match character.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let index = SYMBOLS
                .iter()
                .position(|known| char::from(*known) == symbol)
                .ok_or(EnrollmentError::Format("device code character"))?;
            count = count.saturating_add(1);
            if count > SYMBOL_COUNT {
                return Err(EnrollmentError::Format("device code length"));
            }
            value = (value << 5) | index as u128;
        }
        if count != SYMBOL_COUNT {
            return Err(EnrollmentError::Format("device code length"));
        }
        let wide = Zeroizing::new(value.to_be_bytes());
        let mut secret = Zeroizing::new([0u8; SECRET_BYTES]);
        for (to, from) in secret.iter_mut().rev().zip(wide.iter().rev()) {
            *to = *from;
        }
        Ok(Self(secret))
    }

    /// Four groups of four characters.
    pub fn display(&self) -> Zeroizing<String> {
        let mut wide = Zeroizing::new([0u8; 16]);
        for (to, from) in wide.iter_mut().rev().zip(self.0.iter().rev()) {
            *to = *from;
        }
        let value = u128::from_be_bytes(*wide);
        let mut text = Zeroizing::new(String::with_capacity(19));
        // Five bits per symbol, most significant first: 75, 70, ... 0.
        for (position, shift) in (0..SYMBOL_COUNT).zip((0..=75u32).rev().step_by(5)) {
            if position != 0 && position % 4 == 0 {
                text.push('-');
            }
            let index = (value.checked_shr(shift).unwrap_or(0) & 31) as usize;
            if let Some(symbol) = SYMBOLS.get(index) {
                text.push(char::from(*symbol));
            }
        }
        text
    }

    /// The three values both Orions derive.
    pub fn derive(&self) -> Result<CodeKeys, EnrollmentError> {
        let key = hkdf::Salt::new(hkdf::HKDF_SHA384, SALT).extract(self.0.as_slice());
        let mut id = [0u8; 16];
        expand(&key, b"invitation-id", &mut id)?;
        let mut mac_key = Zeroizing::new([0u8; CODE_KEY_BYTES]);
        expand(&key, b"mac", mac_key.as_mut_slice())?;
        let mut deposit_token = Zeroizing::new([0u8; CODE_KEY_BYTES]);
        expand(&key, b"deposit", deposit_token.as_mut_slice())?;
        Ok(CodeKeys {
            invitation_id: Id16::new(id).map_err(|_| EnrollmentError::Random)?,
            mac_key,
            deposit_token,
        })
    }
}

struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(key: &hkdf::Prk, info: &[u8], out: &mut [u8]) -> Result<(), EnrollmentError> {
    key.expand(&[info], Length(out.len()))
        .and_then(|material| material.fill(out))
        .map_err(|_| EnrollmentError::Format("device code derivation"))
}

/// What one code gives: the invitation it names, the MAC key and the token.
pub struct CodeKeys {
    pub invitation_id: Id16,
    pub mac_key: Zeroizing<[u8; CODE_KEY_BYTES]>,
    pub deposit_token: Zeroizing<[u8; CODE_KEY_BYTES]>,
}

impl fmt::Debug for CodeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeKeys")
            .field("invitation_id", &self.invitation_id)
            .finish_non_exhaustive()
    }
}

impl CodeKeys {
    fn mac(&self, label: &[u8], signed: &[u8]) -> [u8; CODE_KEY_BYTES] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, self.mac_key.as_slice());
        let mut context = hmac::Context::with_key(&key);
        context.update(label);
        context.update(signed);
        let mut out = [0u8; CODE_KEY_BYTES];
        out.copy_from_slice(context.sign().as_ref());
        out
    }

    pub fn invitation_mac(&self, invitation: &EnrollmentInvitation) -> [u8; CODE_KEY_BYTES] {
        self.mac(INVITATION_MAC_LABEL, &invitation.signed_bytes())
    }

    pub fn request_mac(&self, request: &EnrollmentRequest) -> [u8; CODE_KEY_BYTES] {
        self.mac(REQUEST_MAC_LABEL, &request.signed_bytes())
    }

    /// The anchor the new device may trust: the one an invitation carries,
    /// once the code has authenticated it and it verifies under that anchor.
    pub fn anchor<'a>(
        &self,
        offer: &'a CodeOffer,
        now_unix: u64,
    ) -> Result<&'a MlDsa87PublicKey, EnrollmentError> {
        let invitation = &offer.invitation;
        if invitation.invitation_id != self.invitation_id {
            return Err(EnrollmentError::Binding("invitation_id"));
        }
        same(&self.invitation_mac(invitation), &offer.mac)?;
        invitation.verify(&invitation.operator_ca_public_key, now_unix)?;
        Ok(&invitation.operator_ca_public_key)
    }

    /// Whether a request was made by someone holding the code.
    pub fn verify_request(&self, deposited: &DeviceRequest) -> Result<(), EnrollmentError> {
        same(&self.request_mac(&deposited.request), &deposited.mac)
    }
}

fn same(expected: &[u8], received: &[u8]) -> Result<(), EnrollmentError> {
    constant_time::verify_slices_are_equal(expected, received).map_err(|_| EnrollmentError::Proof)
}

/// SHA-384 of a deposit token: all the gateway keeps of it.
pub fn token_hash(token: &[u8; CODE_KEY_BYTES]) -> [u8; CODE_KEY_BYTES] {
    let mut out = [0u8; CODE_KEY_BYTES];
    out.copy_from_slice(digest::digest(&digest::SHA384, token).as_ref());
    out
}

/// An invitation and its MAC, as the new device reads them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeOffer {
    pub invitation: EnrollmentInvitation,
    #[serde(with = "hex48")]
    pub mac: [u8; CODE_KEY_BYTES],
}

/// What `CA-PQ` signs to open a code at the door.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeDeposit {
    pub offer: CodeOffer,
    #[serde(with = "hex48")]
    pub token_hash: [u8; CODE_KEY_BYTES],
    pub operator_signature: MlDsa87Signature,
}

impl CodeDeposit {
    fn transcript(&self) -> CanonicalBytes {
        let mut bytes = CanonicalBytes::new(DEPOSIT_DOMAIN);
        bytes
            .length_prefixed(&self.offer.invitation.signed_bytes())
            .length_prefixed(self.offer.invitation.operator_signature.as_bytes())
            .length_prefixed(&self.offer.mac)
            .length_prefixed(&self.token_hash);
        bytes
    }

    /// Verifies a deposit for one gateway, under its domain's `CA-PQ`.
    pub fn verify(
        &self,
        ca_pq: &MlDsa87PublicKey,
        gateway_wg_public_key: &WireGuardKey,
        now_unix: u64,
    ) -> Result<(), EnrollmentError> {
        let invitation = &self.offer.invitation;
        invitation.verify(ca_pq, now_unix)?;
        verify_ml_dsa_87(
            ca_pq,
            &self.transcript().finish_signed(),
            &self.operator_signature,
        )
        .map_err(|_| EnrollmentError::Signature)?;
        if &invitation.gateway_wg_public_key != gateway_wg_public_key {
            return Err(EnrollmentError::Binding("gateway"));
        }
        if invitation
            .not_after_unix
            .saturating_sub(invitation.not_before_unix)
            > MAX_CODE_INVITATION_LIFETIME_SECS
        {
            return Err(EnrollmentError::Window);
        }
        Ok(())
    }

    /// Signs the deposit with the `CA-PQ` private key.
    #[cfg(feature = "key-negotiation-signing")]
    pub fn sign(mut self, ca_pq_private_key: &[u8]) -> Result<Self, EnrollmentError> {
        self.operator_signature = crate::certificates::encoding::sign_ml_dsa_87(
            ca_pq_private_key,
            &self.transcript().finish_signed(),
        )
        .map_err(|_| EnrollmentError::Signing)?;
        Ok(self)
    }
}

/// A new device's request with the MAC that says it knows the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRequest {
    pub request: EnrollmentRequest,
    #[serde(with = "hex48")]
    pub mac: [u8; CODE_KEY_BYTES],
}

struct OpenCode {
    deposit: CodeDeposit,
    requests: Vec<DeviceRequest>,
    document: Option<EnrollmentDocument>,
    expires_at: u64,
}

/// What the door remembers of the codes in progress. In memory only: a restart
/// forgets them, and the operator starts again.
///
/// Every method answers `None` for every refusal.
#[derive(Default)]
pub struct CodeBoard {
    open: HashMap<Id16, OpenCode>,
}

impl CodeBoard {
    /// Answers one request of the door.
    pub fn answer(
        &mut self,
        request: CodeRequest,
        ca_pq: &MlDsa87PublicKey,
        gateway_wg_public_key: &WireGuardKey,
        now_unix: u64,
    ) -> Option<CodeResponse> {
        let done = |()| CodeResponse::Done {};
        match request {
            CodeRequest::Open(deposit) => self
                .open(*deposit, ca_pq, gateway_wg_public_key, now_unix)
                .map(done),
            CodeRequest::Invitation { invitation_id } => self
                .offer(&invitation_id, now_unix)
                .map(|offer| CodeResponse::Invitation(Box::new(offer))),
            CodeRequest::Submit { token, request } => {
                self.submit(&token.0, *request, now_unix).map(done)
            }
            CodeRequest::Requests {
                invitation_id,
                token,
            } => self
                .requests(&invitation_id, &token.0, now_unix)
                .map(|requests| CodeResponse::Requests { requests }),
            CodeRequest::Deliver(document) => self.deliver(*document, ca_pq, now_unix).map(done),
            CodeRequest::Document {
                invitation_id,
                token,
            } => self
                .document(&invitation_id, &token.0, now_unix)
                .map(|document| CodeResponse::Document(Box::new(document))),
        }
    }

    fn expire(&mut self, now_unix: u64) {
        self.open.retain(|_, code| now_unix <= code.expires_at);
    }

    /// Opens a code. The same deposit, sent again, changes nothing.
    pub fn open(
        &mut self,
        deposit: CodeDeposit,
        ca_pq: &MlDsa87PublicKey,
        gateway_wg_public_key: &WireGuardKey,
        now_unix: u64,
    ) -> Option<()> {
        self.expire(now_unix);
        deposit
            .verify(ca_pq, gateway_wg_public_key, now_unix)
            .ok()?;
        let id = deposit.offer.invitation.invitation_id;
        if let Some(held) = self.open.get(&id) {
            return (held.deposit == deposit).then_some(());
        }
        if self.open.len() >= MAX_OPEN_CODES {
            return None;
        }
        let expires_at = deposit.offer.invitation.not_after_unix;
        self.open.insert(
            id,
            OpenCode {
                deposit,
                requests: Vec::new(),
                document: None,
                expires_at,
            },
        );
        Some(())
    }

    /// The invitation of a code, to anyone who names it.
    pub fn offer(&mut self, id: &Id16, now_unix: u64) -> Option<CodeOffer> {
        self.expire(now_unix);
        Some(self.open.get(id)?.deposit.offer.clone())
    }

    fn with_token(
        &mut self,
        id: &Id16,
        token: &[u8; CODE_KEY_BYTES],
        now_unix: u64,
    ) -> Option<&mut OpenCode> {
        self.expire(now_unix);
        let code = self.open.get_mut(id)?;
        same(&code.deposit.token_hash, &token_hash(token)).ok()?;
        Some(code)
    }

    /// Keeps a request. The gateway cannot check its MAC.
    pub fn submit(
        &mut self,
        token: &[u8; CODE_KEY_BYTES],
        deposited: DeviceRequest,
        now_unix: u64,
    ) -> Option<()> {
        let request = &deposited.request;
        validate_versions(request.format_version, request.protocol_version).ok()?;
        validate_requested_name(&request.requested_name).ok()?;
        if serde_json::to_vec(&deposited).ok()?.len() > MAX_DEVICE_REQUEST_BYTES {
            return None;
        }
        let code = self.with_token(&request.invitation_id.clone(), token, now_unix)?;
        if code.requests.contains(&deposited) {
            return Some(());
        }
        if code.document.is_some() || code.requests.len() >= MAX_REQUESTS_PER_CODE {
            return None;
        }
        code.requests.push(deposited);
        Some(())
    }

    pub fn requests(
        &mut self,
        id: &Id16,
        token: &[u8; CODE_KEY_BYTES],
        now_unix: u64,
    ) -> Option<Vec<DeviceRequest>> {
        Some(self.with_token(id, token, now_unix)?.requests.clone())
    }

    /// Keeps the signed document of an open code, and gives the new device a
    /// full window to fetch it.
    pub fn deliver(
        &mut self,
        document: EnrollmentDocument,
        ca_pq: &MlDsa87PublicKey,
        now_unix: u64,
    ) -> Option<()> {
        self.expire(now_unix);
        if document.format != ENROLLMENT_DOCUMENT_FORMAT
            || document.format_version != ENROLLMENT_DOCUMENT_VERSION
        {
            return None;
        }
        document.verify(ca_pq).ok()?;
        let code = self.open.get_mut(&document.invitation_id)?;
        if let Some(held) = &code.document {
            return (held == &document).then_some(());
        }
        code.expires_at = now_unix
            .saturating_add(MAX_CODE_INVITATION_LIFETIME_SECS)
            .saturating_add(ENROLLMENT_CLOCK_SKEW_SECS);
        code.document = Some(document);
        Some(())
    }

    pub fn document(
        &mut self,
        id: &Id16,
        token: &[u8; CODE_KEY_BYTES],
        now_unix: u64,
    ) -> Option<EnrollmentDocument> {
        self.with_token(id, token, now_unix)?.document.clone()
    }
}

/// The deposit token as it travels to the door. Never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DepositToken(#[serde(with = "hex48")] pub [u8; CODE_KEY_BYTES]);

impl fmt::Debug for DepositToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DepositToken(..)")
    }
}

/// What the door may be asked about a code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum CodeRequest {
    Open(Box<CodeDeposit>),
    Invitation {
        invitation_id: Id16,
    },
    /// The invitation is the one the request names.
    Submit {
        token: DepositToken,
        request: Box<DeviceRequest>,
    },
    Requests {
        invitation_id: Id16,
        token: DepositToken,
    },
    Deliver(Box<EnrollmentDocument>),
    Document {
        invitation_id: Id16,
        token: DepositToken,
    },
}

/// What the door answers about a code. A refusal is the door's one refusal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum CodeResponse {
    Done {},
    Invitation(Box<CodeOffer>),
    Requests { requests: Vec<DeviceRequest> },
    Document(Box<EnrollmentDocument>),
}

/// A code key or MAC as 96 lowercase hex digits.
pub(super) mod hex48 {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    use super::CODE_KEY_BYTES;

    pub fn serialize<S: Serializer>(
        value: &[u8; CODE_KEY_BYTES],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; CODE_KEY_BYTES], D::Error> {
        let raw = String::deserialize(deserializer)?;
        if raw.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(D::Error::custom("expected 96 lowercase hex digits"));
        }
        let mut out = [0u8; CODE_KEY_BYTES];
        hex::decode_to_slice(&raw, &mut out).map_err(D::Error::custom)?;
        Ok(out)
    }
}

#[cfg(test)]
#[cfg(feature = "key-negotiation-signing")]
mod tests;
