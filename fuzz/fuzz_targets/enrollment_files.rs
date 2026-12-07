#![no_main]

use std::{fmt::Debug, sync::LazyLock};

use aether::key_negotiation::{
    decode_enrolment_export_file, decode_invitation_file, decode_request_file,
    encode_enrolment_export_file, encode_invitation_file, encode_request_file,
    EnrollmentInvitation, EnrollmentRequest, ENROLLMENT_CLOCK_SKEW_SECS,
};

/// Seeds are `selector`, then a 16-byte clock header, then the text. The
/// header is two little-endian `u64` clock readings used by the invitation
/// checks, so that mutations reach the window edges rather than the JSON.
const HEADER_LEN: usize = 16;
const SEED_PREFIX_LEN: usize = 1 + HEADER_LEN;

/// The signed invitation the reference request is bound to.
const FIXED_INVITATION: &[u8] = include_bytes!("../seeds/enrollment_files/invitation-fixed");
/// A request bound to `FIXED_INVITATION` that verifies. Any other request
/// that verifies against it is a finding.
const REFERENCE_REQUEST: &[u8] = include_bytes!("../seeds/enrollment_files/request-fixed");

static FIXED: LazyLock<EnrollmentInvitation> = LazyLock::new(|| {
    let text = seed_text(FIXED_INVITATION);
    let invitation = decode_invitation_file(text).expect("the fixed invitation seed decodes");
    assert!(
        invitation
            .verify(
                &invitation.operator_ca_public_key,
                invitation.not_before_unix
            )
            .is_ok(),
        "the fixed invitation must verify under the CA it embeds at its opening edge",
    );
    invitation
});

static REFERENCE: LazyLock<EnrollmentRequest> = LazyLock::new(|| {
    let text = seed_text(REFERENCE_REQUEST);
    let request = decode_request_file(text).expect("the reference request seed decodes");
    assert!(
        request.verify(&FIXED).is_ok(),
        "the reference request must verify against the fixed invitation",
    );
    request
});

/// The text of a seed: its selector and clock header removed.
fn seed_text(seed: &[u8]) -> &str {
    std::str::from_utf8(&seed[SEED_PREFIX_LEN..]).expect("seed text is UTF-8")
}

const BOM: char = '\u{feff}';

/// Decodes with and without a leading BOM, and requires the same outcome.
fn decode_with_and_without_bom<T, E>(text: &str, decode: fn(&str) -> Result<T, E>) -> Result<T, E>
where
    T: PartialEq + Debug,
    E: Debug,
{
    // Every leading BOM is removed first, so that `bare` carries none and the
    // comparison below is between exactly one BOM and none.
    let bare = text.trim_start_matches(BOM);
    let plain = decode(bare);
    let with_bom = decode(&format!("{BOM}{bare}"));
    match (&plain, &with_bom) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "a leading BOM changed the decoded object"),
        (Err(_), Err(_)) => {}
        _ => panic!("a leading BOM changed the outcome: {plain:?} / {with_bom:?}"),
    }
    plain
}

fn invitation(text: &str, clocks: [u64; 2]) {
    let Ok(invitation) = decode_with_and_without_bom(text, decode_invitation_file) else {
        return;
    };
    let signed = invitation.signed_bytes();
    assert_eq!(
        invitation.signed_bytes(),
        signed,
        "signed bytes are unstable"
    );
    let fingerprint = invitation.fingerprint();
    assert_eq!(
        invitation.fingerprint(),
        fingerprint,
        "fingerprint is unstable"
    );
    let copy = invitation.clone();
    assert_eq!(copy.signed_bytes(), signed, "a copy signs other bytes");
    assert_eq!(
        copy.fingerprint(),
        fingerprint,
        "a copy has another fingerprint"
    );

    let reencoded = encode_invitation_file(&invitation);
    let decoded = decode_invitation_file(&reencoded).expect("an encoded invitation decodes");
    assert_eq!(decoded, invitation, "invitation round trip");
    assert_eq!(
        decoded.signed_bytes(),
        signed,
        "round trip changed the signed bytes"
    );
    assert_eq!(
        decoded.fingerprint(),
        fingerprint,
        "round trip changed the fingerprint"
    );

    check_window(&invitation, clocks);
    check_pinned_ca(&invitation, clocks[0]);
}

/// The window rule of §15.2 at its edges, and consistency at other clock
/// readings. Decoding has validated the lifetime, so the edges are open.
fn check_window(invitation: &EnrollmentInvitation, clocks: [u64; 2]) {
    let (not_before, not_after) = (invitation.not_before_unix, invitation.not_after_unix);
    assert!(
        invitation.is_open_at(not_before),
        "the opening edge is open"
    );
    assert!(invitation.is_open_at(not_after), "the closing edge is open");
    if let Some(late) = not_after.checked_add(1) {
        assert!(
            !invitation.is_open_at(late),
            "a clock past the window is closed"
        );
    }
    if let Some(early) = not_before.checked_sub(ENROLLMENT_CLOCK_SKEW_SECS + 1) {
        assert!(
            !invitation.is_open_at(early),
            "a clock beyond the skew is closed"
        );
    }
    if let Some(edge) = not_before.checked_sub(ENROLLMENT_CLOCK_SKEW_SECS) {
        assert!(
            invitation.is_open_at(edge),
            "the skew relaxes the opening edge"
        );
    }
    for now in [clocks[0], clocks[1], 0, u64::MAX] {
        let open = invitation.is_open_at(now);
        if open {
            assert!(now <= not_after, "an open clock is inside the window");
        }
        if now.saturating_add(ENROLLMENT_CLOCK_SKEW_SECS) < not_before {
            assert!(!open, "a clock beyond the skew is closed");
        }
        if now.saturating_add(ENROLLMENT_CLOCK_SKEW_SECS) >= not_before && now <= not_after {
            assert!(open, "a clock inside the window is open");
        }
    }
}

/// The pinned CA is the only anchor: an invitation verifies under the key
/// the client pinned, and only the fixed invitation may verify at all.
fn check_pinned_ca(invitation: &EnrollmentInvitation, now: u64) {
    let fixed = LazyLock::force(&FIXED);
    let own_ca = invitation.verify(&invitation.operator_ca_public_key, now);
    let pinned = invitation.verify(&fixed.operator_ca_public_key, now);
    if (own_ca.is_ok() || pinned.is_ok()) && invitation != fixed {
        panic!("a fuzzed invitation verified under a CA: {invitation:?}");
    }
}

fn request(text: &str) {
    let Ok(request) = decode_with_and_without_bom(text, decode_request_file) else {
        return;
    };
    let signed = request.signed_bytes();
    assert_eq!(request.signed_bytes(), signed, "signed bytes are unstable");
    let fingerprint = request.fingerprint();
    assert_eq!(
        request.fingerprint(),
        fingerprint,
        "fingerprint is unstable"
    );
    let copy = request.clone();
    assert_eq!(copy.signed_bytes(), signed, "a copy signs other bytes");
    assert_eq!(
        copy.fingerprint(),
        fingerprint,
        "a copy has another fingerprint"
    );

    let reencoded = encode_request_file(&request);
    let decoded = decode_request_file(&reencoded).expect("an encoded request decodes");
    assert_eq!(decoded, request, "request round trip");
    assert_eq!(
        decoded.signed_bytes(),
        signed,
        "round trip changed the signed bytes"
    );
    assert_eq!(
        decoded.fingerprint(),
        fingerprint,
        "round trip changed the fingerprint"
    );

    // Only the reference request may verify. Any other success is a finding.
    if request.verify(&FIXED).is_ok() && request != *LazyLock::force(&REFERENCE) {
        panic!("a fuzzed enrollment request verified against the fixed invitation: {request:?}");
    }
}

fn export(text: &str) {
    let Ok(export) = decode_with_and_without_bom(text, decode_enrolment_export_file) else {
        return;
    };
    let reencoded = encode_enrolment_export_file(&export);
    let decoded = decode_enrolment_export_file(&reencoded).expect("an encoded export decodes");
    assert_eq!(decoded, export, "export round trip");
    assert_eq!(
        serde_json::to_value(&decoded).expect("export serializes"),
        serde_json::to_value(&export).expect("export serializes"),
        "export round trip changed the JSON value",
    );
}

// Both anchors are forced once before the first input, so that a reference
// which stops verifying fails at start-up instead of disabling the oracle.
libfuzzer_sys::fuzz_target!(
    init: {
        LazyLock::force(&FIXED);
        LazyLock::force(&REFERENCE);
    },
    |data: &[u8]| {
        let Some((&selector, rest)) = data.split_first() else {
            return;
        };
        if rest.len() < HEADER_LEN {
            return;
        }
        let (header, body) = rest.split_at(HEADER_LEN);
        let clocks = [
            u64::from_le_bytes(header[..8].try_into().expect("eight bytes")),
            u64::from_le_bytes(header[8..].try_into().expect("eight bytes")),
        ];
        let Ok(text) = std::str::from_utf8(body) else {
            return;
        };
        match selector % 3 {
            0 => invitation(text, clocks),
            1 => request(text),
            _ => export(text),
        }
    }
);
