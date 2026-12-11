#![no_main]

//! Drives what a FIDO2 security key answers, with attacker-controlled bytes,
//! against a software key built by `aether_fido::fuzzing`: enrolment
//! authenticator data (the attested credential of a registration), then the
//! assertion a key returns for an approval, verified as `verify_assertion`
//! verifies it.
//!
//! The software key signs with a real key pair, so an assertion it makes
//! verifies exactly as a hardware key's would. Every fuzzed input is judged
//! against that key: the raw enrolment is read by `attested_credential`, an
//! authentic enrolment is extended with the fuzzed bytes, a fuzzed assertion is
//! verified under the key's public key, and the mutations of an authentic
//! assertion are verified the same way.
//!
//! # Layout
//!
//! Byte 0: the mode `b0 & 3`, and the algorithm, `Es256` when `b0 & 4 == 0`,
//! `Ed25519` otherwise. The rest is the payload. The two software keys are built
//! once per process.
//!
//! - Mode 0, raw enrolment: the whole payload is passed to `attested_credential`.
//! - Mode 1, authentic enrolment: `key.make_credential_data(payload)`, the payload
//!   becoming the extension output. Then coherence: the head of an authentic
//!   enrolment, cut after the credential identifier, followed by the payload, is
//!   passed to `attested_credential`.
//! - Mode 2, raw assertion: `[u16 LE n][authenticator_data][u16 LE m][client_data_json]
//!   [u16 LE s][signature][COSE key: the rest]`. A length is bounded by what is
//!   left. An empty authenticator data or client data is replaced by the one of
//!   `key.genuine_assertion`; an empty signature is what `key` signs over the
//!   assembled authenticator data and client data, so a fuzzed field is judged
//!   as assembled; a non-empty signature is taken raw. An empty key is replaced
//!   by `key.cose_key()`.
//! - Mode 3, mutation: the genuine assertion of `key` and `key.cose_key()`, with
//!   one mutation `k = payload[0] % 15` and material `payload[1]` (0 when absent).
//!   A mutation marked "re-signed" is signed again by `key.assertion`, so only
//!   the field it changed is wrong. `0` none; `1` one byte of the RP ID hash
//!   inverted (re-signed); `2` UP cleared (re-signed); `3` UV cleared
//!   (re-signed); `4` `type` set to `webauthn.create` (re-signed); `5` origin
//!   `https://other-<material>.test` (re-signed); `6` origin
//!   `https://sub.astra.helios.test` (re-signed); `7` the challenge of another
//!   fingerprint (re-signed); `8` the genuine challenge in base64url with `=`
//!   padding (re-signed); `9` one signature byte inverted (not re-signed); `10`
//!   counter changed in the authenticator data (not re-signed); `11` unknown
//!   member `"note"` added to the client data (re-signed); `12` the RP ID hash of
//!   `helios.test` (re-signed); `13` the COSE key of the other algorithm; `14`
//!   extension output `a1 6b "hmac-secret" 58 20` and 32 bytes of `0x5a` after
//!   the counter, flags `0x85` (re-signed).
//!
//! # Oracle
//!
//! 1. The product never panics, whatever the bytes. Every refusal is an `Err`.
//! 2. Mode 0, every acceptance `a` of `attested_credential`: the attested flag
//!    `0x40` is set; `a.aaguid` is the 16 bytes at offset 37; the identifier
//!    length `len` at offset 53 is in `1..=MAX_CREDENTIAL_ID_BYTES`;
//!    `a.credential_id` is the `len` bytes that follow; and
//!    `a.credential_public_key` is non-empty, at most
//!    `MAX_CREDENTIAL_PUBLIC_KEY_BYTES`, and a prefix of what follows the
//!    identifier.
//! 3. Mode 1: the authentic enrolment is accepted, with the AAGUID, the
//!    credential identifier and exactly the COSE key of `key` (the message
//!    "extension output folded into the key" otherwise). Coherence: let `Kv` be
//!    the first prefix of the payload, of length `1..=min(len,
//!    MAX_CREDENTIAL_PUBLIC_KEY_BYTES)`, that `assert_supported_credential_key`
//!    accepts. If `attested_credential(head || payload)` is accepted with the key
//!    `E` and `Kv` exists, then `E == Kv` (the message "enrolment and verifier
//!    disagree on where the key ends" otherwise). A `Kv` the enrolment refuses is
//!    not a finding.
//! 4. Mode 2, every acceptance of the assertion as assembled:
//!    `authenticator_data[..32]` is SHA-256 of `RP_ID`; UP and UV are set;
//!    `clientDataJSON` reads as JSON with
//!    `type == "webauthn.get"`, `origin == ORIGIN`, and a `challenge` that
//!    decodes, as base64url without padding, to `challenge()`. A JSON array of
//!    exactly those three fields, in that order, is judged the same way: the
//!    verifier reads it by position, and the product keeps that reading.
//! 5. Mode 3: `k` in `{0, 11, 14}` is accepted (the message "genuine assertion
//!    refused" otherwise); any other `k` is refused (the message "mutation <k>
//!    accepted" otherwise).

use aether::certificates::encoding::Fingerprint;
use aether::certificates::webauthn::{
    assert_supported_credential_key, verify_assertion, WebAuthnAssertion,
    MAX_CREDENTIAL_PUBLIC_KEY_BYTES,
};
use aether_fido::authenticator::MAX_CREDENTIAL_ID_BYTES;
use aether_fido::fuzzing::{
    attested_credential, challenge, client_data_json, expectation, Algorithm, Attested,
    SoftwareKey, AAGUID, ORIGIN, RP_ID,
};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};
use std::sync::LazyLock;

/// The software keys are built once per process, with fresh key pairs.
static ES256: LazyLock<SoftwareKey> = LazyLock::new(|| SoftwareKey::new(Algorithm::Es256));
static ED25519: LazyLock<SoftwareKey> = LazyLock::new(|| SoftwareKey::new(Algorithm::Ed25519));

fn key(algorithm: Algorithm) -> &'static SoftwareKey {
    match algorithm {
        Algorithm::Es256 => &ES256,
        Algorithm::Ed25519 => &ED25519,
    }
}

fn other(algorithm: Algorithm) -> Algorithm {
    match algorithm {
        Algorithm::Es256 => Algorithm::Ed25519,
        Algorithm::Ed25519 => Algorithm::Es256,
    }
}

/// Consumes up to `count` bytes.
fn take_at_most<'a>(input: &mut &'a [u8], count: usize) -> &'a [u8] {
    let count = count.min(input.len());
    let (head, tail) = input.split_at(count);
    *input = tail;
    head
}

/// Consumes a little-endian `u16` length, which is `0` when fewer than two
/// bytes are left.
fn take_length(input: &mut &[u8]) -> usize {
    match *take_at_most(input, 2) {
        [low, high] => usize::from(u16::from_le_bytes([low, high])),
        _ => 0,
    }
}

/// Consumes one length-prefixed field, bounded by what is left.
fn take_sized<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let length = take_length(input);
    take_at_most(input, length)
}

/// Mode 0: the attested credential of raw enrolment bytes, checked field by field.
fn mode_raw_enrolment(charge: &[u8]) {
    let Ok(attested) = attested_credential(charge) else {
        return;
    };
    assert!(
        charge[32] & 0x40 != 0,
        "an enrolment without attested data was accepted"
    );
    assert_eq!(
        &attested.aaguid[..],
        &charge[37..53],
        "the AAGUID is not the one at offset 37"
    );
    let length = usize::from(u16::from_be_bytes([charge[53], charge[54]]));
    assert!(
        (1..=MAX_CREDENTIAL_ID_BYTES).contains(&length),
        "an identifier outside its bounds was accepted"
    );
    let identifier_end = 55 + length;
    assert_eq!(
        attested.credential_id.as_slice(),
        &charge[55..identifier_end],
        "the credential identifier is not the one its length announces"
    );
    let rest = &charge[identifier_end..];
    assert!(
        !attested.credential_public_key.is_empty(),
        "an empty credential public key was accepted"
    );
    assert!(
        attested.credential_public_key.len() <= MAX_CREDENTIAL_PUBLIC_KEY_BYTES,
        "an oversized credential public key was accepted"
    );
    assert!(
        rest.starts_with(&attested.credential_public_key),
        "the credential public key is not a prefix of the bytes after the identifier"
    );
}

/// The first prefix of `payload` that reads as a supported credential key.
fn leading_key(payload: &[u8]) -> Option<&[u8]> {
    let limit = payload.len().min(MAX_CREDENTIAL_PUBLIC_KEY_BYTES);
    (1..=limit)
        .find(|&length| assert_supported_credential_key(&payload[..length]).is_ok())
        .map(|length| &payload[..length])
}

/// Mode 1: an authentic enrolment with `payload` as its extension output, and
/// the head of an authentic enrolment followed by `payload` as its key.
fn mode_authentic_enrolment(key: &SoftwareKey, payload: &[u8]) {
    let genuine = key.make_credential_data(payload);
    let attested: Attested = attested_credential(&genuine).expect("genuine enrolment refused");
    assert_eq!(attested.aaguid, AAGUID, "genuine enrolment misread");
    assert_eq!(
        attested.credential_id,
        key.credential_id(),
        "genuine enrolment misread"
    );
    assert!(
        attested.credential_public_key == key.cose_key(),
        "extension output folded into the key"
    );

    let head_length = 37 + 16 + 2 + key.credential_id().len();
    let mut bytes = genuine[..head_length].to_vec();
    bytes.extend_from_slice(payload);
    if let (Some(leading), Ok(enrolled)) = (leading_key(payload), attested_credential(&bytes)) {
        assert!(
            enrolled.credential_public_key == leading,
            "enrolment and verifier disagree on where the key ends"
        );
    }
}

/// The `clientDataJSON` of the genuine approval, with `edit` applied to it.
fn client_data_with(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut value: Value =
        serde_json::from_slice(&client_data_json(&challenge(), ORIGIN)).expect("client data is JSON");
    edit(&mut value);
    serde_json::to_vec(&value).expect("client data is JSON")
}

/// The acceptance checks of an assertion for `webauthn.get`.
fn check_get_acceptance(authenticator_data: &[u8], client_data: &[u8]) {
    assert!(
        authenticator_data[..32] == *Fingerprint::of(RP_ID.as_bytes()).as_bytes(),
        "an assertion for another relying party was accepted"
    );
    let flags = authenticator_data[32];
    assert!(
        flags & 0x01 != 0 && flags & 0x04 != 0,
        "an assertion without user presence and verification was accepted"
    );
    let value: Value = serde_json::from_slice(client_data).expect("an accepted client data is JSON");
    // The verifier's `ClientData` is a serde-derived struct, which also reads a
    // JSON array of exactly its three fields, by position (`type`, `challenge`,
    // `origin`). WebAuthn names an object, but the owner kept the product as it
    // is (2026-12-11): the fields are still checked, so the array is judged
    // like the object rather than refused here.
    let (kind, challenge_value, origin) = match &value {
        Value::Array(fields) => {
            assert_eq!(fields.len(), 3, "an accepted client data array has three fields");
            (&fields[0], &fields[1], &fields[2])
        }
        _ => (&value["type"], &value["challenge"], &value["origin"]),
    };
    assert_eq!(*kind, "webauthn.get", "an accepted type is not webauthn.get");
    assert_eq!(*origin, ORIGIN, "an accepted origin is not the expected one");
    let challenge_text = challenge_value
        .as_str()
        .expect("an accepted challenge is a string");
    let decoded = URL_SAFE_NO_PAD
        .decode(challenge_text)
        .expect("an accepted challenge decodes as base64url without padding");
    assert_eq!(
        decoded.as_slice(),
        challenge().as_bytes(),
        "an accepted challenge is not the expected one"
    );
}

/// Mode 2: a raw assertion, verified under the key's public key.
fn mode_raw_assertion(key: &SoftwareKey, charge: &[u8]) {
    let mut input = charge;
    let authenticator_data = take_sized(&mut input);
    let client_data = take_sized(&mut input);
    let signature = take_sized(&mut input);
    let cose = input;

    let ch = challenge();
    let genuine = key.genuine_assertion(&ch);
    let authenticator_data = if authenticator_data.is_empty() {
        genuine.authenticator_data
    } else {
        authenticator_data.to_vec()
    };
    let client_data_json = if client_data.is_empty() {
        genuine.client_data_json
    } else {
        client_data.to_vec()
    };
    let signature = if signature.is_empty() {
        key.sign(&authenticator_data, &client_data_json)
    } else {
        signature.to_vec()
    };
    let assertion = WebAuthnAssertion {
        authenticator_data,
        client_data_json,
        signature,
    };
    let public_key = if cose.is_empty() {
        key.cose_key()
    } else {
        cose.to_vec()
    };

    if verify_assertion(&assertion, &public_key, &expectation(&ch)).is_ok() {
        check_get_acceptance(&assertion.authenticator_data, &assertion.client_data_json);
    }
}

/// Mutation `k` of mode 3, applied to the genuine assertion of `algorithm`.
/// Returns the assertion and the credential public key it is verified under.
fn mutate(algorithm: Algorithm, k: u8, material: u8) -> (WebAuthnAssertion, Vec<u8>) {
    let key = key(algorithm);
    let genuine = key.genuine_assertion(&challenge());
    let mut authenticator_data = genuine.authenticator_data.clone();
    let mut client_data = genuine.client_data_json.clone();
    let mut signature = genuine.signature.clone();
    let mut public_key = key.cose_key();
    let mut resign = false;

    match k {
        0 => {}
        1 => {
            let index = usize::from(material) % 32;
            authenticator_data[index] = !authenticator_data[index];
            resign = true;
        }
        2 => {
            authenticator_data[32] &= !0x01;
            resign = true;
        }
        3 => {
            authenticator_data[32] &= !0x04;
            resign = true;
        }
        4 => {
            client_data = client_data_with(|value| value["type"] = json!("webauthn.create"));
            resign = true;
        }
        5 => {
            client_data = client_data_with(|value| {
                value["origin"] = json!(format!("https://other-{material}.test"));
            });
            resign = true;
        }
        6 => {
            client_data = client_data_with(|value| {
                value["origin"] = json!("https://sub.astra.helios.test");
            });
            resign = true;
        }
        7 => {
            client_data = client_data_json(&Fingerprint::of(&[material]), ORIGIN);
            resign = true;
        }
        8 => {
            client_data = client_data_with(|value| {
                value["challenge"] = json!(URL_SAFE.encode(challenge().as_bytes()));
            });
            resign = true;
        }
        9 => {
            let index = usize::from(material) % signature.len();
            signature[index] = !signature[index];
        }
        10 => {
            authenticator_data[33..37]
                .copy_from_slice(&(u32::from(material) + 2).to_be_bytes());
        }
        11 => {
            client_data = client_data_with(|value| value["note"] = json!(material.to_string()));
            resign = true;
        }
        12 => {
            authenticator_data[..32].copy_from_slice(Fingerprint::of(b"helios.test").as_bytes());
            resign = true;
        }
        13 => public_key = key_of_other(algorithm).cose_key(),
        14 => {
            let mut extensions = vec![0xa1, 0x6b];
            extensions.extend_from_slice(b"hmac-secret");
            extensions.extend_from_slice(&[0x58, 0x20]);
            extensions.extend_from_slice(&[0x5a; 32]);
            authenticator_data = key.authenticator_data(0x85, 1, &extensions);
            resign = true;
        }
        _ => unreachable!("k is reduced modulo 15"),
    }

    let assertion = if resign {
        key.assertion(authenticator_data, client_data)
    } else {
        WebAuthnAssertion {
            authenticator_data,
            client_data_json: client_data,
            signature,
        }
    };
    (assertion, public_key)
}

fn key_of_other(algorithm: Algorithm) -> &'static SoftwareKey {
    key(other(algorithm))
}

/// Mode 3: the mutation `k` of the genuine assertion, and whether it is accepted.
fn mode_mutation(algorithm: Algorithm, charge: &[u8]) {
    let k = charge.first().copied().unwrap_or(0) % 15;
    let material = charge.get(1).copied().unwrap_or(0);
    let (assertion, public_key) = mutate(algorithm, k, material);
    let accepted = verify_assertion(&assertion, &public_key, &expectation(&challenge())).is_ok();
    if matches!(k, 0 | 11 | 14) {
        assert!(accepted, "genuine assertion refused");
    } else {
        assert!(!accepted, "mutation {k} accepted");
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&first, charge)) = data.split_first() else {
        return;
    };
    let algorithm = if first & 4 == 0 {
        Algorithm::Es256
    } else {
        Algorithm::Ed25519
    };
    match first & 3 {
        0 => mode_raw_enrolment(charge),
        1 => mode_authentic_enrolment(key(algorithm), charge),
        2 => mode_raw_assertion(key(algorithm), charge),
        _ => mode_mutation(algorithm, charge),
    }
});
