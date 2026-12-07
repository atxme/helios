#![no_main]

use std::{fmt::Debug, sync::LazyLock};

use aether::key_negotiation::{
    decode_enrolment_export_file, decode_invitation_file, decode_request_file,
    encode_enrolment_export_file, encode_invitation_file, encode_request_file,
    EnrollmentInvitation,
};

/// A signed invitation, selector byte first. The request the target verifies
/// names another invitation, so a fuzzed request never matches this one by
/// construction and verification is refused at the binding check.
const FIXED_INVITATION: &[u8] = include_bytes!("../seeds/enrollment_files/invitation-fixed");

static FIXED: LazyLock<EnrollmentInvitation> = LazyLock::new(|| {
    let text = std::str::from_utf8(&FIXED_INVITATION[1..]).expect("seed is UTF-8");
    decode_invitation_file(text).expect("the fixed invitation seed decodes")
});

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

/// Eight-byte little-endian clock readings drawn from the input, plus the
/// edges of the `u64` range.
fn instants(body: &[u8]) -> impl Iterator<Item = u64> + '_ {
    body.chunks_exact(8)
        .take(4)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().expect("chunks of eight bytes")))
        .chain([0, u64::MAX])
}

fn invitation(text: &str, body: &[u8]) {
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

    for now in instants(body).chain([invitation.not_before_unix, invitation.not_after_unix]) {
        let _ = invitation.is_open_at(now);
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

    // A fuzzed request must never verify: a success here is a finding.
    if request.verify(&FIXED).is_ok() {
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

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(body) else {
        return;
    };
    match selector % 3 {
        0 => invitation(text, body),
        1 => request(text),
        _ => export(text),
    }
});
