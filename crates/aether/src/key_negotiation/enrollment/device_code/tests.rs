use super::*;
use crate::certificates::encoding::{DerCertificate, Fingerprint};
use crate::key_negotiation::{
    ProtectionMode, ENROLLMENT_FORMAT_VERSION, ENROLLMENT_PROTOCOL_VERSION,
};

const NOW: u64 = 1_900_000_000;
const END: u64 = NOW + MAX_CODE_INVITATION_LIFETIME_SECS;

struct Operator {
    private: Vec<u8>,
    public: MlDsa87PublicKey,
    gateway: WireGuardKey,
    code: DeviceCode,
}

fn operator() -> Operator {
    let (private, public) = crate::ml_dsa::generate_keypair().expect("ml-dsa");
    Operator {
        private: private.to_vec(),
        public: MlDsa87PublicKey::new(public).expect("public"),
        gateway: WireGuardKey::from_bytes([7; 32]),
        code: DeviceCode::parse("0123-4567-89AB-CDEF").expect("code"),
    }
}

impl Operator {
    fn keys(&self) -> CodeKeys {
        self.code.derive().expect("derived")
    }

    fn invitation(&self, id: Id16) -> EnrollmentInvitation {
        EnrollmentInvitation {
            format_version: ENROLLMENT_FORMAT_VERSION,
            protocol_version: ENROLLMENT_PROTOCOL_VERSION,
            invitation_id: id,
            gateway_wg_public_key: self.gateway,
            gateway_certificate_fingerprint: Fingerprint::of(b"gateway"),
            server_name: "helios-gateway".into(),
            operator_ca_public_key: self.public.clone(),
            wireguard_proof_public_key: WireGuardKey::from_bytes([8; 32]),
            not_before_unix: NOW,
            not_after_unix: END,
            minimum_mode: ProtectionMode::MlKem,
            allow_readmission: false,
            operator_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&self.private)
        .expect("invitation")
    }

    fn deposit_of(&self, invitation: EnrollmentInvitation) -> CodeDeposit {
        let keys = self.keys();
        let mac = keys.invitation_mac(&invitation);
        CodeDeposit {
            offer: CodeOffer { invitation, mac },
            token_hash: token_hash(&keys.deposit_token),
            operator_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&self.private)
        .expect("deposit")
    }

    fn deposit(&self) -> CodeDeposit {
        self.deposit_of(self.invitation(self.keys().invitation_id))
    }

    /// The door with this operator's code open.
    fn board(&self) -> CodeBoard {
        let mut board = CodeBoard::default();
        board
            .open(self.deposit(), &self.public, &self.gateway, NOW)
            .expect("opened");
        board
    }

    fn request(&self, name: &str) -> DeviceRequest {
        let keys = self.keys();
        let request = EnrollmentRequest {
            format_version: ENROLLMENT_FORMAT_VERSION,
            protocol_version: ENROLLMENT_PROTOCOL_VERSION,
            invitation_id: keys.invitation_id,
            invitation_fingerprint: Fingerprint::of(b"invitation"),
            request_id: Id16::new([4; 16]).expect("id"),
            timestamp_unix: NOW,
            requested_name: name.into(),
            client_wg_public_key: WireGuardKey::from_bytes([9; 32]),
            tls_csr: DerCertificate::new(vec![0x30, 0x01, 0x00]).expect("der"),
            client_ml_dsa_87_public_key: self.public.clone(),
            wireguard_proof: [0; 32],
            client_signature: MlDsa87Signature::placeholder(),
        };
        let mac = keys.request_mac(&request);
        DeviceRequest { request, mac }
    }

    fn document(&self) -> EnrollmentDocument {
        EnrollmentDocument {
            format: ENROLLMENT_DOCUMENT_FORMAT.into(),
            format_version: ENROLLMENT_DOCUMENT_VERSION,
            invitation_id: self.keys().invitation_id,
            request_id: Id16::new([4; 16]).expect("id"),
            request_fingerprint: Fingerprint::of(b"request"),
            operator_ca_fingerprint: self.public.authority_fingerprint(),
            issued_at_unix: NOW,
            profile: serde_json::Map::new(),
            client_tls_certificate: DerCertificate::new(vec![0x30, 0x01, 0x00]).expect("der"),
            client_pq_certificate: "cHE=".into(),
            operator_signature: None,
        }
        .sign(&self.private)
        .expect("document")
    }
}

#[test]
fn a_code_reads_back_however_it_is_typed() {
    let code = DeviceCode::generate().expect("code");
    let shown = code.display();
    assert_eq!(shown.len(), 19);
    let id = code.derive().expect("keys").invitation_id;
    for typed in [shown.to_lowercase(), shown.replace('-', " ")] {
        let read = DeviceCode::parse(&typed).expect("parsed");
        assert_eq!(read.derive().expect("keys").invitation_id, id);
    }
    assert_eq!(
        *DeviceCode::parse("oiL0-0000-0000-000z")
            .expect("look-alikes")
            .display(),
        "0110-0000-0000-000Z"
    );
    for refused in [
        "",
        "0123-4567-89AB-CDE",
        "0123-4567-89AB-CDEF0",
        "0123-4567-89AB-CDEU",
    ] {
        assert!(DeviceCode::parse(refused).is_err(), "{refused:?}");
    }
}

#[test]
fn the_three_derived_values_differ_and_follow_the_code() {
    let keys = operator().keys();
    let again = operator().keys();
    assert_eq!(keys.invitation_id, again.invitation_id);
    assert_eq!(*keys.mac_key, *again.mac_key);
    assert_ne!(*keys.mac_key, *keys.deposit_token);
    assert_ne!(keys.invitation_id.as_bytes(), &keys.mac_key[..16]);
}

#[test]
fn the_new_device_takes_its_anchor_only_from_an_offer_the_code_authenticates() {
    let operator = operator();
    let keys = operator.keys();
    let offer = operator.deposit().offer;
    assert_eq!(keys.anchor(&offer, NOW).expect("anchor"), &operator.public);

    let mut altered = offer.clone();
    altered.mac[0] ^= 1;
    assert!(keys.anchor(&altered, NOW).is_err());
    // A gateway that swaps in its own CA can sign, but cannot make the MAC.
    let other = self::operator();
    let swapped = CodeOffer {
        invitation: other.invitation(keys.invitation_id),
        mac: offer.mac,
    };
    assert!(keys.anchor(&swapped, NOW).is_err());
    assert!(keys.anchor(&offer, END + 1).is_err());
}

#[test]
fn a_code_opens_only_on_a_deposit_of_this_domain_for_this_gateway() {
    let operator = operator();
    let now_open = |deposit: CodeDeposit, gateway: &WireGuardKey, now| {
        CodeBoard::default()
            .open(deposit, &operator.public, gateway, now)
            .is_some()
    };
    assert!(now_open(operator.deposit(), &operator.gateway, NOW));
    assert!(!now_open(
        operator.deposit(),
        &WireGuardKey::from_bytes([1; 32]),
        NOW
    ));
    assert!(!now_open(operator.deposit(), &operator.gateway, END + 1));

    let mut altered = operator.deposit();
    altered.token_hash[0] ^= 1;
    assert!(!now_open(altered, &operator.gateway, NOW));

    let mut long = operator.invitation(operator.keys().invitation_id);
    long.not_after_unix += 1;
    let long = long.sign(&operator.private).expect("signed");
    assert!(!now_open(operator.deposit_of(long), &operator.gateway, NOW));
    assert!(!now_open(
        self::operator().deposit(),
        &operator.gateway,
        NOW
    ));
}

#[test]
fn the_door_holds_a_bounded_number_of_codes_and_requests() {
    let operator = operator();
    let mut board = CodeBoard::default();
    let gateway = operator.gateway;
    let deposit = operator.deposit();
    board
        .open(deposit.clone(), &operator.public, &gateway, NOW)
        .expect("opened");
    board
        .open(deposit, &operator.public, &gateway, NOW)
        .expect("the same deposit again");
    for byte in 1..=MAX_OPEN_CODES as u8 {
        let id = Id16::new([byte; 16]).expect("id");
        let opened = board.open(
            operator.deposit_of(operator.invitation(id)),
            &operator.public,
            &gateway,
            NOW,
        );
        assert_eq!(opened.is_some(), usize::from(byte) < MAX_OPEN_CODES);
    }

    let token = operator.keys().deposit_token;
    let id = operator.keys().invitation_id;
    for n in 0..=MAX_REQUESTS_PER_CODE {
        let request = operator.request(&format!("device-{n}"));
        assert_eq!(
            board.submit(&token, request.clone(), NOW).is_some(),
            n < MAX_REQUESTS_PER_CODE
        );
        if n == 0 {
            board.submit(&token, request, NOW).expect("redeposit");
        }
    }
    let held = board.requests(&id, &token, NOW).expect("requests");
    assert_eq!(held.len(), MAX_REQUESTS_PER_CODE);
    operator.keys().verify_request(&held[0]).expect("MAC");
}

#[test]
fn nothing_is_read_or_kept_without_the_token() {
    let operator = operator();
    let mut board = operator.board();
    let id = operator.keys().invitation_id;
    let mut token = *operator.keys().deposit_token;
    token[0] ^= 1;
    assert!(board
        .submit(&token, operator.request("laptop"), NOW)
        .is_none());
    assert!(board.requests(&id, &token, NOW).is_none());
    board
        .deliver(operator.document(), &operator.public, NOW)
        .expect("delivered");
    assert!(board.document(&id, &token, NOW).is_none());
}

#[test]
fn a_request_with_a_wrong_mac_is_told_apart() {
    let operator = operator();
    let mut forged = operator.request("laptop");
    forged.request.requested_name = "intruder".into();
    assert!(operator.keys().verify_request(&forged).is_err());
}

#[test]
fn a_delivered_document_outlives_the_invitation_and_closes_the_requests() {
    let operator = operator();
    let mut board = operator.board();
    let id = operator.keys().invitation_id;
    let token = operator.keys().deposit_token;
    assert!(board.document(&id, &token, NOW).is_none());

    let mut unsigned = operator.document();
    unsigned.issued_at_unix += 1;
    assert!(board.deliver(unsigned, &operator.public, NOW).is_none());

    let document = operator.document();
    board
        .deliver(document.clone(), &operator.public, END - 1)
        .expect("delivered");
    board
        .deliver(document.clone(), &operator.public, END - 1)
        .expect("redelivery");
    assert!(board
        .submit(&token, operator.request("late"), END - 1)
        .is_none());
    assert_eq!(board.document(&id, &token, END + 60), Some(document));
    assert!(board.offer(&id, END * 2).is_none());
}
