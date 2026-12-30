#![no_main]
//! The door of a device code (ADR-011): whatever the order, the tokens and the
//! clock, nothing is kept or read without what the code gives.

use std::sync::LazyLock;

use aether::{
    certificates::encoding::{
        generate_ml_dsa_87_keypair, DerCertificate, Fingerprint, Id16, MlDsa87PublicKey,
        MlDsa87Signature, WireGuardKey,
    },
    key_negotiation::{
        decode_door_request, token_hash, CodeBoard, CodeDeposit, CodeKeys, CodeOffer, DeviceCode,
        DeviceRequest, DoorRequest, EnrollmentDocument, EnrollmentInvitation, EnrollmentRequest,
        ProtectionMode, CODE_KEY_BYTES, ENROLLMENT_DOCUMENT_FORMAT, ENROLLMENT_DOCUMENT_VERSION,
        ENROLLMENT_FORMAT_VERSION, ENROLLMENT_PROTOCOL_VERSION, MAX_CODE_INVITATION_LIFETIME_SECS,
        MAX_REQUESTS_PER_CODE,
    },
};
use libfuzzer_sys::fuzz_target;

const NOW: u64 = 1_800_000_000;
const GATEWAY: [u8; 32] = [2; 32];

struct Authentic {
    ca: MlDsa87PublicKey,
    keys: CodeKeys,
    deposit: CodeDeposit,
    /// One more than the door keeps.
    requests: Vec<DeviceRequest>,
    document: EnrollmentDocument,
}

// Keys and signatures are made once per process: ML-DSA is too slow, and too
// random, to sign for each input.
static AUTHENTIC: LazyLock<Authentic> = LazyLock::new(|| {
    let (private, ca) = generate_ml_dsa_87_keypair().expect("CA-PQ");
    let keys = DeviceCode::parse("0123-4567-89AB-CDEF")
        .and_then(|code| code.derive())
        .expect("keys");
    let invitation = EnrollmentInvitation {
        format_version: ENROLLMENT_FORMAT_VERSION,
        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
        invitation_id: keys.invitation_id,
        gateway_wg_public_key: WireGuardKey::from_bytes(GATEWAY),
        gateway_certificate_fingerprint: Fingerprint::of(b"gateway"),
        server_name: "helios-gateway".into(),
        operator_ca_public_key: ca.clone(),
        wireguard_proof_public_key: WireGuardKey::from_bytes([8; 32]),
        not_before_unix: NOW,
        not_after_unix: NOW + MAX_CODE_INVITATION_LIFETIME_SECS,
        minimum_mode: ProtectionMode::MlKem,
        allow_readmission: false,
        operator_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&private)
    .expect("invitation");
    let mac = keys.invitation_mac(&invitation);
    let deposit = CodeDeposit {
        offer: CodeOffer { invitation, mac },
        token_hash: token_hash(&keys.deposit_token),
        operator_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&private)
    .expect("deposit");
    let csr = DerCertificate::new(vec![0x30, 0x01, 0x00]).expect("der");
    let requests = (0..=MAX_REQUESTS_PER_CODE)
        .map(|n| {
            let request = EnrollmentRequest {
                format_version: ENROLLMENT_FORMAT_VERSION,
                protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                invitation_id: keys.invitation_id,
                invitation_fingerprint: Fingerprint::of(b"invitation"),
                request_id: Id16::new([4; 16]).expect("id"),
                timestamp_unix: NOW,
                requested_name: format!("device-{n}"),
                client_wg_public_key: WireGuardKey::from_bytes([9; 32]),
                tls_csr: csr.clone(),
                client_ml_dsa_87_public_key: ca.clone(),
                wireguard_proof: [0; 32],
                client_signature: MlDsa87Signature::placeholder(),
            };
            let mac = keys.request_mac(&request);
            DeviceRequest { request, mac }
        })
        .collect();
    let document = EnrollmentDocument {
        format: ENROLLMENT_DOCUMENT_FORMAT.into(),
        format_version: ENROLLMENT_DOCUMENT_VERSION,
        invitation_id: keys.invitation_id,
        request_id: Id16::new([4; 16]).expect("id"),
        request_fingerprint: Fingerprint::of(b"request"),
        operator_ca_fingerprint: ca.authority_fingerprint(),
        issued_at_unix: NOW,
        profile: serde_json::Map::new(),
        client_tls_certificate: csr,
        client_pq_certificate: "cHE=".into(),
        operator_signature: None,
    }
    .sign(&private)
    .expect("document");
    Authentic {
        ca,
        keys,
        deposit,
        requests,
        document,
    }
});

fuzz_target!(|data: &[u8]| {
    let authentic = &*AUTHENTIC;
    let gateway = WireGuardKey::from_bytes(GATEWAY);
    let id = authentic.keys.invitation_id;

    // Raw bytes, as the door receives them: they open nothing.
    if let Ok(DoorRequest::Code(request)) = decode_door_request(data) {
        let answer = CodeBoard::default().answer(*request, &authentic.ca, &gateway, NOW);
        assert!(answer.is_none(), "answered from nothing");
    }

    // A code typed by hand: what is read is what is shown.
    if let Ok(code) = DeviceCode::parse(&String::from_utf8_lossy(data)) {
        let again = DeviceCode::parse(&code.display()).expect("a shown code reads back");
        assert_eq!(
            code.derive().expect("keys").invitation_id,
            again.derive().expect("keys").invitation_id
        );
    }

    let mut board = CodeBoard::default();
    let mut now = NOW;
    let mut delivered = false;
    for step in data.chunks_exact(5).take(64) {
        let [operation, choice, flip, elapsed, bit] = [step[0], step[1], step[2], step[3], step[4]];
        now += u64::from(elapsed) * 8;
        let mut token: [u8; CODE_KEY_BYTES] = *authentic.keys.deposit_token;
        if flip != 0 {
            token[usize::from(flip) % CODE_KEY_BYTES] ^= 1 << (bit % 8);
        }
        let authentic_token = token == *authentic.keys.deposit_token;
        let request = &authentic.requests[usize::from(choice) % authentic.requests.len()];
        match operation % 6 {
            0 => {
                let mut deposit = authentic.deposit.clone();
                if flip != 0 {
                    deposit.token_hash[usize::from(flip) % CODE_KEY_BYTES] ^= 1 << (bit % 8);
                }
                let opened = board.open(deposit, &authentic.ca, &gateway, now);
                assert!(opened.is_none() || flip == 0, "an altered deposit");
            }
            1 => {
                if let Some(offer) = board.offer(&id, now) {
                    assert_eq!(offer, authentic.deposit.offer);
                }
            }
            2 => {
                let kept = board.submit(&token, request.clone(), now);
                assert!(kept.is_none() || authentic_token, "kept without the token");
            }
            3 => {
                if let Some(held) = board.requests(&id, &token, now) {
                    assert!(authentic_token, "read without the token");
                    assert!(held.len() <= MAX_REQUESTS_PER_CODE);
                    for deposited in &held {
                        assert!(authentic.keys.verify_request(deposited).is_ok());
                    }
                }
            }
            4 => {
                let mut document = authentic.document.clone();
                if flip != 0 {
                    document.issued_at_unix += u64::from(flip);
                }
                let taken = board.deliver(document, &authentic.ca, now).is_some();
                assert!(!taken || flip == 0, "an altered document");
                delivered |= taken;
            }
            _ => {
                if let Some(document) = board.document(&id, &token, now) {
                    assert!(authentic_token, "read without the token");
                    assert!(delivered, "a document nobody delivered");
                    assert_eq!(document, authentic.document);
                }
                let mut forged = request.clone();
                forged.request.timestamp_unix ^= 1 << (bit % 64);
                assert!(authentic.keys.verify_request(&forged).is_err());
            }
        }
    }
});
