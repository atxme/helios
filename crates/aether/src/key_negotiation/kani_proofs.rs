//! Kani harnesses of batch B41 (formal tasks RUST-01 and RUST-02). Only pure
//! functions are proved: anything reaching AWS-LC is out of reach.
//! `formal/implementation/rust-0{1,2}/` states the bounds of each one.

use super::*;

/// Longest symbolic field of the length-prefix harnesses.
const FIELD: usize = 4;

fn field(bytes: &[u8; FIELD]) -> &[u8] {
    let length: usize = kani::any();
    kani::assume(length <= FIELD);
    &bytes[..length]
}

/// A length-prefixed field followed by a tail reads back one way only.
#[kani::proof]
#[kani::unwind(16)]
fn rust01_length_prefixed_fields_are_unambiguous() {
    let (a, b): ([u8; FIELD], [u8; FIELD]) = (kani::any(), kani::any());
    let (x, y): ([u8; FIELD], [u8; FIELD]) = (kani::any(), kani::any());
    let (first, second) = (field(&a), field(&b));
    let (tail, other_tail) = (field(&x), field(&y));
    let mut left = Vec::with_capacity(16);
    let mut right = Vec::with_capacity(16);
    assert!(append_bytes(&mut left, first).is_ok());
    assert!(append_bytes(&mut right, second).is_ok());
    left.extend_from_slice(tail);
    right.extend_from_slice(other_tail);
    if left == right {
        assert!(first == second && tail == other_tail);
    }
}

/// The same for an optional field: absent, empty and present stay distinct.
#[kani::proof]
#[kani::unwind(16)]
fn rust01_optional_fields_are_unambiguous() {
    let (a, b): ([u8; FIELD], [u8; FIELD]) = (kani::any(), kani::any());
    let (x, y): ([u8; FIELD], [u8; FIELD]) = (kani::any(), kani::any());
    let first = kani::any::<bool>().then(|| field(&a));
    let second = kani::any::<bool>().then(|| field(&b));
    let (tail, other_tail) = (field(&x), field(&y));
    let mut left = Vec::with_capacity(16);
    let mut right = Vec::with_capacity(16);
    assert!(append_optional_bytes(&mut left, first).is_ok());
    assert!(append_optional_bytes(&mut right, second).is_ok());
    left.extend_from_slice(tail);
    right.extend_from_slice(other_tail);
    if left == right {
        assert!(first == second && tail == other_tail);
    }
}

/// Confirmation and commit: each injective under its domain, and never equal
/// across the two domains, over every version, challenge and transaction.
#[kani::proof]
#[kani::unwind(100)]
fn rust01_transaction_signed_bytes_are_injective() {
    let (v, w): (u16, u16) = (kani::any(), kani::any());
    let (c, d): ([u8; 32], [u8; 32]) = (kani::any(), kani::any());
    let (t, u): ([u8; 16], [u8; 16]) = (kani::any(), kani::any());
    let confirmation = pq_transaction_signing_bytes(PQ_CONFIRMATION_DOMAIN, v, &c, &t);
    let other = pq_transaction_signing_bytes(PQ_CONFIRMATION_DOMAIN, w, &d, &u);
    let commit = pq_transaction_signing_bytes(PQ_COMMIT_DOMAIN, w, &d, &u);
    let first_commit = pq_transaction_signing_bytes(PQ_COMMIT_DOMAIN, v, &c, &t);
    if confirmation == other {
        assert!(v == w && c == d && t == u);
    }
    if first_commit == commit {
        assert!(v == w && c == d && t == u);
    }
    assert!(confirmation != commit);
}

/// A certificate whose text fields are fixed and whose numbers are symbolic.
fn symbolic_certificate() -> PqCertificate {
    let serial: [u8; 16] = kani::any();
    PqCertificate {
        version: kani::any(),
        serial,
        subject: String::from("s"),
        issuer: String::from("i"),
        role: if kani::any() {
            PqCertificateRole::Client
        } else {
            PqCertificateRole::Gateway
        },
        wireguard_public_key: String::from("k"),
        ml_dsa_87_public_key: String::new(),
        not_before_unix: kani::any(),
        not_after_unix: kani::any(),
        ml_dsa_87_signature: String::new(),
    }
}

/// `exceeds_maximum_lifetime` is the mathematical comparison on every pair of
/// instants whose window is not inverted, without overflow.
#[kani::proof]
#[kani::unwind(20)]
fn rust01_the_lifetime_bound_is_exact_over_u64() {
    let certificate = symbolic_certificate();
    let exact = u128::from(certificate.not_after_unix)
        > u128::from(certificate.not_before_unix) + u128::from(MAX_PQ_CERTIFICATE_LIFETIME_SECS);
    assert!(certificate.exceeds_maximum_lifetime() == exact);
    assert!(MAX_PQ_CERTIFICATE_LIFETIME_SECS == 825 * 86_400);
}

/// Stands for the first check that follows the field and lifetime checks of
/// `PqCertificate::verify`. Reaching it fails the proof: a refusal comes before
/// any decoding or cryptography.
fn no_further_check(_: &str) -> Result<(), crate::wg::WgKeyError> {
    panic!("the certificate passed its field checks");
}

/// Contrapositive of IDE-04-P01, P02, P03 and P07: a certificate of another
/// version or role, of zero serial, outside its window or with an empty one is
/// refused before any cryptography.
#[kani::proof]
#[kani::unwind(20)]
#[kani::stub(crate::wg::validate_canonical_key, no_further_check)]
fn rust01_a_certificate_failing_a_field_check_is_refused() {
    let certificate = symbolic_certificate();
    let now: u64 = kani::any();
    kani::assume(
        certificate.version != 2
            || certificate.serial == [0; 16]
            || certificate.role != PqCertificateRole::Client
            || now < certificate.not_before_unix
            || now > certificate.not_after_unix
            || certificate.not_after_unix <= certificate.not_before_unix,
    );
    let outcome = certificate.verify(&[], PqCertificateRole::Client, None, "k", now);
    assert!(matches!(
        outcome,
        Err(KeyNegotiationError::InvalidPqCertificate)
    ));
}

/// A window longer than 825 days is refused, whatever the instant within it.
#[kani::proof]
#[kani::unwind(20)]
#[kani::stub(crate::wg::validate_canonical_key, no_further_check)]
fn rust01_a_certificate_longer_than_825_days_is_refused() {
    let certificate = symbolic_certificate();
    let now: u64 = kani::any();
    kani::assume(certificate.not_before_unix <= now && now <= certificate.not_after_unix);
    kani::assume(
        u128::from(certificate.not_after_unix)
            > u128::from(certificate.not_before_unix) + 825 * 86_400,
    );
    kani::assume(certificate.version == 2 && certificate.serial != [0; 16]);
    kani::assume(certificate.role == PqCertificateRole::Client);
    let outcome = certificate.verify(&[], PqCertificateRole::Client, None, "k", now);
    assert!(matches!(
        outcome,
        Err(KeyNegotiationError::PqCertificateLifetimeExceeded)
    ));
}

/// A fingerprint or commitment of 64 ASCII characters is accepted iff each one
/// is a lowercase hex digit.
#[kani::proof]
#[kani::unwind(70)]
fn rust01_only_lowercase_sha256_text_is_accepted() {
    let bytes: [u8; 64] = kani::any();
    kani::assume(bytes.is_ascii());
    // SAFETY: ASCII bytes are valid UTF-8. Validating them symbolically would
    // cost the solver more than the property itself.
    let text = unsafe { core::str::from_utf8_unchecked(&bytes) };
    let canonical = bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    assert!(validate_hex_sha256(text).is_ok() == canonical);
}

fn request_at(timestamp_unix: u64) -> KeyNegotiationRequest {
    KeyNegotiationRequest {
        protocol_version: KEY_NEGOTIATION_VERSION,
        server_challenge: [1; 32],
        transaction_id: [1; 16],
        mode: ProtectionMode::StaticPsk,
        client_wg_public_key: String::new(),
        gateway_wg_public_key: String::new(),
        server_name: String::new(),
        gateway_certificate_fingerprint: String::new(),
        client_nonce: [1; 16],
        timestamp_unix,
        kem_public_key: None,
        static_psk_commitment: None,
    }
}

/// FRA-04-P02: over all 2^128 pairs, the clock check terminates without
/// overflow and accepts exactly a distance of at most 30 seconds.
#[kani::proof]
fn rust02_freshness_is_total_and_exact_over_u64() {
    let (timestamp, now): (u64, u64) = (kani::any(), kani::any());
    let accepted = request_at(timestamp).assert_fresh(now).is_ok();
    assert!(accepted == (timestamp.max(now) - timestamp.min(now) <= 30));
}

/// The key text rule is assumed here (the parent module tests it): the two
/// keys of the harness are canonical.
fn canonical_key(_: &str) -> Result<(), crate::wg::WgKeyError> {
    Ok(())
}

/// A canonical WireGuard key: 32 zero bytes.
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn any_mode() -> ProtectionMode {
    if kani::any() {
        ProtectionMode::MlKem
    } else {
        ProtectionMode::StaticPsk
    }
}

/// FIL-03-P01, P02, P03 and P05: over both requested and selected modes, every
/// delay and lifetime, with or without a ciphertext of the exact length, a
/// response is accepted iff all four agree with the request.
#[kani::proof]
#[kani::unwind(70)]
#[kani::stub(crate::wg::validate_canonical_key, canonical_key)]
fn rust02_a_response_is_accepted_only_within_its_bounds() {
    let mut request = request_at(1);
    request.mode = any_mode();
    request.client_wg_public_key = String::from(KEY);
    let selected_mode = any_mode();
    let has_ciphertext: bool = kani::any();
    let response = KeyNegotiationResponse {
        protocol_version: KEY_NEGOTIATION_VERSION,
        transaction_id: request.transaction_id,
        server_challenge: request.server_challenge,
        selected_mode,
        gateway_wg_public_key: String::from(KEY),
        client_wg_public_key: String::from(KEY),
        gateway_nonce: [1; 16],
        kem_ciphertext: has_ciphertext.then(|| vec![0; crate::pq::CIPHERTEXT_LEN]),
        confirmation_timeout_secs: kani::any(),
        psk_lifetime_secs: kani::any(),
    };
    let ml_kem = selected_mode == ProtectionMode::MlKem;
    let within = selected_mode == request.mode
        && (1..=45).contains(&response.confirmation_timeout_secs)
        && response.psk_lifetime_secs == if ml_kem { 86_400 } else { 0 }
        && has_ciphertext == ml_kem;
    assert!(response.validate_for(&request, KEY).is_ok() == within);
}
