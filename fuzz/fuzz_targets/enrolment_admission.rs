#![no_main]
//! Only the authentic admission is accepted, for its gateway and inside its
//! window; only the gateway's own answer to it yields an export.

use std::sync::LazyLock;

use aether::{
    certificates::encoding::{
        generate_ml_dsa_87_keypair, Id16, MlDsa87PublicKey, MlDsa87Signature, WireGuardKey,
    },
    key_negotiation::{
        decode_door_request, AdmittingGateway, DoorRequest, EnrolmentAnswer, SignedAdmission,
        ENROLLMENT_CLOCK_SKEW_SECS, ENROLLMENT_FORMAT_VERSION, ENROLLMENT_PROTOCOL_VERSION,
    },
};
use libfuzzer_sys::fuzz_target;

const NOT_BEFORE: u64 = 1_800_000_000;
const NOT_AFTER: u64 = NOT_BEFORE + 600;
const EXPORT: &str = "export";

struct Authentic {
    admission: SignedAdmission,
    answer: EnrolmentAnswer,
    ca: MlDsa87PublicKey,
    gateway: MlDsa87PublicKey,
}

// Keys are drawn per process: a raw input can never carry a valid signature,
// and the mutations below start from one that does.
static AUTHENTIC: LazyLock<Authentic> = LazyLock::new(|| {
    let (ca_private, ca) = generate_ml_dsa_87_keypair().expect("CA-PQ");
    let (gateway_private, gateway) = generate_ml_dsa_87_keypair().expect("gateway");
    let admission = SignedAdmission {
        format_version: ENROLLMENT_FORMAT_VERSION,
        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
        trust_domain_id: Id16::new([1; 16]).expect("id"),
        ca_epoch: 1,
        gateway_wg_public_key: WireGuardKey::from_bytes([2; 32]),
        invitation_id: Id16::new([3; 16]).expect("id"),
        request_id: Id16::new([4; 16]).expect("id"),
        peer_name: "laptop".into(),
        peer_wg_public_key: WireGuardKey::from_bytes([5; 32]),
        tls_certificate: aether::certificates::test_x509::client_material("laptop").leaf,
        pq_certificate: "leaf".into(),
        allow_readmission: false,
        not_before_unix: NOT_BEFORE,
        not_after_unix: NOT_AFTER,
        operator_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&ca_private)
    .expect("signed admission");
    let answer = EnrolmentAnswer::sign(EXPORT.into(), &admission, &gateway_private)
        .expect("signed answer");
    Authentic {
        admission,
        answer,
        ca,
        gateway,
    }
});

fn accepted(admission: &SignedAdmission, now: u64) -> bool {
    let authentic = &*AUTHENTIC;
    admission
        .verify(
            &AdmittingGateway {
                trust_domain_id: authentic.admission.trust_domain_id,
                ca_epoch: authentic.admission.ca_epoch,
                ca_pq_public_key: &authentic.ca,
                gateway_wg_public_key: &authentic.admission.gateway_wg_public_key,
            },
            now,
        )
        .is_ok()
}

/// Changes one signed field, chosen by `field`, from `value`.
fn mutate(admission: &mut SignedAdmission, field: u8, value: &[u8]) {
    let mut word = [0; 8];
    for (to, from) in word.iter_mut().zip(value) {
        *to = *from;
    }
    let number = u64::from_le_bytes(word);
    let mut bytes = [0; 32];
    for (to, from) in bytes.iter_mut().zip(value) {
        *to = *from;
    }
    let text = String::from_utf8_lossy(value).into_owned();
    let id = Id16::new([bytes[0]; 16]);
    match field % 12 {
        0 => admission.format_version = number as u16,
        1 => admission.ca_epoch = number,
        2 => admission.gateway_wg_public_key = WireGuardKey::from_bytes(bytes),
        3 => admission.peer_wg_public_key = WireGuardKey::from_bytes(bytes),
        4 => admission.peer_name = text,
        5 => admission.pq_certificate = text,
        6 => admission.allow_readmission = bytes[0] & 1 == 1,
        7 => admission.not_before_unix = number,
        8 => admission.not_after_unix = number,
        9 => admission.request_id = id.unwrap_or(admission.request_id),
        10 => admission.invitation_id = id.unwrap_or(admission.invitation_id),
        _ => admission.trust_domain_id = id.unwrap_or(admission.trust_domain_id),
    }
}

fuzz_target!(|data: &[u8]| {
    // Raw bytes, as the door receives them.
    if let Ok(DoorRequest::Admit(admission)) = decode_door_request(data) {
        assert!(!accepted(&admission, NOT_BEFORE), "a forged admission");
    }

    let [field, offset, rest @ ..] = data else {
        return;
    };
    let authentic = &*AUTHENTIC;
    // Around both edges of the window.
    let now = NOT_BEFORE - 256 + u64::from(*offset) * 8;
    let open = now + ENROLLMENT_CLOCK_SKEW_SECS >= NOT_BEFORE && now <= NOT_AFTER;

    let mut admission = authentic.admission.clone();
    mutate(&mut admission, *field, rest);
    let intact = admission == authentic.admission;
    assert_eq!(accepted(&admission, now), intact && open);

    let mut answer = authentic.answer.clone();
    answer.export = String::from_utf8_lossy(rest).into_owned();
    let answered = answer
        .verified_export(&authentic.admission, &authentic.gateway)
        .is_ok();
    assert_eq!(answered, answer.export == EXPORT, "an export nobody signed");
    let other = authentic
        .answer
        .verified_export(&admission, &authentic.gateway)
        .is_ok();
    assert_eq!(other, intact, "an answer to another admission");
});
