//! A software security key, for the fuzzing of what a FIDO2 key answers.
//!
//! Enrolment authenticator data and assertions are the bytes a hardware key
//! would return, and the fuzz target of the `fuzz/` crate needs to produce
//! them without hardware. [`SoftwareKey`] signs with a real key pair, so an
//! assertion it returns verifies exactly as a genuine one would, and the
//! mutations the target applies are the only thing that changes.
//!
//! Nothing here reaches production: the module exists only under the
//! `fuzzing` feature.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_in_result,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "test support: compiled only for tests or the `fuzzing` feature, which no shipped build enables"
)]

use aether::certificates::encoding::Fingerprint;
use aether::certificates::webauthn::{AssertionExpectation, WebAuthnAssertion};
use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use crate::authenticator::AuthenticatorError;

/// The relying party the software key enrols with.
pub const RP_ID: &str = "astra.helios.test";

/// The origin the client data names, under [`RP_ID`].
pub const ORIGIN: &str = "https://astra.helios.test";

/// The AAGUID the software key attests.
pub const AAGUID: [u8; 16] = [0x3B; 16];

/// Flags of an assertion made with user presence and user verification.
const FLAGS_ASSERTION: u8 = 0x05;
/// Flags of an enrolment: user presence, user verification, attested data.
const FLAGS_ATTESTED: u8 = 0x01 | 0x04 | 0x40;
/// The ED flag: extension output follows the attested data.
const FLAG_EXTENSION_DATA: u8 = 0x80;

/// The challenge a fuzzed approval is taken over.
pub fn challenge() -> Fingerprint {
    Fingerprint::of(b"helios-fuzz-approval")
}

/// The expectation a fuzzed assertion is verified under.
pub fn expectation(challenge: &Fingerprint) -> AssertionExpectation<'_> {
    AssertionExpectation {
        relying_party_id: RP_ID,
        origin: ORIGIN,
        challenge,
    }
}

/// The public credential material a fuzzed enrolment attested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub credential_public_key: Vec<u8>,
}

/// Extracts the attested credential data, as the production reader does.
pub fn attested_credential(authenticator_data: &[u8]) -> Result<Attested, AuthenticatorError> {
    let attested = crate::authenticator::attested_credential(authenticator_data)?;
    Ok(Attested {
        aaguid: attested.aaguid,
        credential_id: attested.credential_id,
        credential_public_key: attested.credential_public_key,
    })
}

/// The `clientDataJSON` for `challenge` and `origin`, composed by production.
pub fn client_data_json(challenge: &Fingerprint, origin: &str) -> Vec<u8> {
    crate::client_data(challenge, origin)
}

/// The signature algorithm of a software key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    Ed25519,
}

enum Pair {
    Es256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

/// A software FIDO2 key: a generated key pair and a random credential.
pub struct SoftwareKey {
    algorithm: Algorithm,
    pair: Pair,
    credential_id: Vec<u8>,
    cose_key: Vec<u8>,
}

impl SoftwareKey {
    /// A fresh key pair and credential identifier.
    ///
    /// Setup failures are fixture failures, so they panic rather than return.
    pub fn new(algorithm: Algorithm) -> Self {
        let mut credential_id = vec![0u8; 32];
        aws_lc_rs::rand::fill(&mut credential_id).expect("system randomness");

        let (pair, cose_key) = match algorithm {
            Algorithm::Es256 => {
                let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
                    .expect("ES256 key generation");
                let point = pair.public_key().as_ref();
                assert_eq!(point.len(), 65, "uncompressed P-256 point");
                assert_eq!(point[0], 0x04, "uncompressed P-256 point");
                let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
                cose.extend_from_slice(&point[1..33]);
                cose.extend_from_slice(&[0x22, 0x58, 0x20]);
                cose.extend_from_slice(&point[33..65]);
                (Pair::Es256(pair), cose)
            }
            Algorithm::Ed25519 => {
                let pair = Ed25519KeyPair::generate().expect("Ed25519 key generation");
                let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
                cose.extend_from_slice(pair.public_key().as_ref());
                (Pair::Ed25519(pair), cose)
            }
        };

        Self {
            algorithm,
            pair,
            credential_id,
            cose_key,
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// The canonical CTAP2 COSE encoding of the public key.
    pub fn cose_key(&self) -> Vec<u8> {
        self.cose_key.clone()
    }

    /// Enrolment authenticator data: attested credential data, then `extensions`.
    pub fn make_credential_data(&self, extensions: &[u8]) -> Vec<u8> {
        let mut flags = FLAGS_ATTESTED;
        if !extensions.is_empty() {
            flags |= FLAG_EXTENSION_DATA;
        }
        let mut data = relying_party_hash().to_vec();
        data.push(flags);
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&AAGUID);
        data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        data.extend_from_slice(&self.credential_id);
        data.extend_from_slice(&self.cose_key);
        data.extend_from_slice(extensions);
        data
    }

    /// Assertion authenticator data with the given flags and counter.
    pub fn authenticator_data(&self, flags: u8, sign_count: u32, extensions: &[u8]) -> Vec<u8> {
        let mut data = relying_party_hash().to_vec();
        data.push(flags);
        data.extend_from_slice(&sign_count.to_be_bytes());
        data.extend_from_slice(extensions);
        data
    }

    /// Signs `authenticator_data || SHA-256(client_data_json)`.
    pub fn sign(&self, authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
        let mut message = authenticator_data.to_vec();
        message.extend_from_slice(digest::digest(&digest::SHA256, client_data_json).as_ref());
        match &self.pair {
            Pair::Es256(pair) => pair
                .sign(&SystemRandom::new(), &message)
                .expect("ES256 signing")
                .as_ref()
                .to_vec(),
            Pair::Ed25519(pair) => pair.sign(&message).as_ref().to_vec(),
        }
    }

    /// An assertion over the given bytes, signed by this key.
    pub fn assertion(
        &self,
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
    ) -> WebAuthnAssertion {
        let signature = self.sign(&authenticator_data, &client_data_json);
        WebAuthnAssertion {
            authenticator_data,
            client_data_json,
            signature,
        }
    }

    /// A correct assertion: user presence and verification, counter 1,
    /// no extensions, over the client data production composes for `challenge`.
    pub fn genuine_assertion(&self, challenge: &Fingerprint) -> WebAuthnAssertion {
        self.assertion(
            self.authenticator_data(FLAGS_ASSERTION, 1, &[]),
            client_data_json(challenge, ORIGIN),
        )
    }
}

fn relying_party_hash() -> [u8; 32] {
    let digest = Fingerprint::of(RP_ID.as_bytes());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(digest.as_bytes());
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether::certificates::webauthn::{assert_supported_credential_key, verify_assertion};
    use aether::certificates::CertificateError;

    const ALGORITHMS: [Algorithm; 2] = [Algorithm::Es256, Algorithm::Ed25519];

    fn enrol(key: &SoftwareKey) -> Attested {
        attested_credential(&key.make_credential_data(&[])).expect("attested credential data")
    }

    #[test]
    fn the_genuine_enrolment_yields_the_software_key() {
        for algorithm in ALGORITHMS {
            let key = SoftwareKey::new(algorithm);
            let attested = enrol(&key);
            assert_eq!(attested.aaguid, AAGUID, "{algorithm:?}");
            assert_eq!(attested.credential_id, key.credential_id(), "{algorithm:?}");
            assert_eq!(
                attested.credential_public_key,
                key.cose_key(),
                "{algorithm:?}"
            );
            assert_supported_credential_key(&key.cose_key())
                .unwrap_or_else(|error| panic!("{algorithm:?}: {error:?}"));
        }
    }

    #[test]
    fn extension_output_is_left_out_of_the_extracted_key() {
        let mut extensions = vec![0xa1, 0x6b];
        extensions.extend_from_slice(b"hmac-secret");
        extensions.push(0xf5);
        for algorithm in ALGORITHMS {
            let key = SoftwareKey::new(algorithm);
            let attested = attested_credential(&key.make_credential_data(&extensions))
                .expect("attested credential data");
            assert_eq!(
                attested.credential_public_key,
                key.cose_key(),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn the_software_keys_bytes_are_pinned() {
        let es256 = SoftwareKey::new(Algorithm::Es256);
        let cose = es256.cose_key();
        assert_eq!(cose.len(), 77, "ES256 COSE key");
        assert_eq!(
            cose[..10],
            [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]
        );
        assert_eq!(cose[42..45], [0x22, 0x58, 0x20]);
        assert_eq!(es256.make_credential_data(&[])[32], 0x45);
        assert_eq!(es256.make_credential_data(&[0xf5])[32], 0xc5);

        let ed25519 = SoftwareKey::new(Algorithm::Ed25519);
        let cose = ed25519.cose_key();
        assert_eq!(cose.len(), 42, "Ed25519 COSE key");
        assert_eq!(
            cose[..10],
            [0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]
        );
        assert_eq!(ed25519.make_credential_data(&[])[32], 0x45);
        assert_eq!(ed25519.make_credential_data(&[0xf5])[32], 0xc5);

        assert_eq!(
            es256.genuine_assertion(&challenge()).authenticator_data[32],
            0x05
        );
    }

    #[test]
    fn the_genuine_assertion_verifies_under_the_enrolled_key() {
        let challenge = challenge();
        for algorithm in ALGORITHMS {
            let key = SoftwareKey::new(algorithm);
            let attested = enrol(&key);
            verify_assertion(
                &key.genuine_assertion(&challenge),
                &attested.credential_public_key,
                &expectation(&challenge),
            )
            .unwrap_or_else(|error| panic!("{algorithm:?}: {error:?}"));
        }
    }

    #[test]
    fn an_assertion_without_user_verification_is_refused() {
        let challenge = challenge();
        for algorithm in ALGORITHMS {
            let key = SoftwareKey::new(algorithm);
            let attested = enrol(&key);
            let assertion = key.assertion(
                key.authenticator_data(0x01, 1, &[]),
                client_data_json(&challenge, ORIGIN),
            );
            let error = verify_assertion(
                &assertion,
                &attested.credential_public_key,
                &expectation(&challenge),
            )
            .expect_err("an assertion without UV must not verify");
            assert!(
                matches!(
                    error,
                    CertificateError::InvalidAssertion("user verification")
                ),
                "{algorithm:?}: {error:?}"
            );
        }
    }

    #[test]
    fn an_assertion_for_another_challenge_is_refused() {
        let challenge = challenge();
        let other = Fingerprint::of(b"other");
        for algorithm in ALGORITHMS {
            let key = SoftwareKey::new(algorithm);
            let attested = enrol(&key);
            let error = verify_assertion(
                &key.genuine_assertion(&other),
                &attested.credential_public_key,
                &expectation(&challenge),
            )
            .expect_err("an assertion over another challenge must not verify");
            assert!(
                matches!(
                    error,
                    CertificateError::InvalidAssertion("challenge binding")
                ),
                "{algorithm:?}: {error:?}"
            );
        }
    }
}
