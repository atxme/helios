use super::*;

const NOW: u64 = 1_900_000_000;

struct Domain {
    ca_private: Vec<u8>,
    ca_public: MlDsa87PublicKey,
    gateway_key: WireGuardKey,
    id: Id16,
}

fn keys() -> (Vec<u8>, MlDsa87PublicKey) {
    let (private, public) = crate::ml_dsa::generate_keypair().expect("ml-dsa");
    (
        private.to_vec(),
        MlDsa87PublicKey::new(public).expect("public"),
    )
}

fn domain() -> Domain {
    let (ca_private, ca_public) = keys();
    Domain {
        ca_private,
        ca_public,
        gateway_key: WireGuardKey::from_bytes([7; 32]),
        id: Id16::new([1; 16]).expect("id"),
    }
}

impl Domain {
    fn gateway(&self) -> AdmittingGateway<'_> {
        AdmittingGateway {
            trust_domain_id: self.id,
            ca_epoch: 3,
            ca_pq_public_key: &self.ca_public,
            gateway_wg_public_key: &self.gateway_key,
        }
    }

    fn unsigned(&self) -> SignedAdmission {
        SignedAdmission {
            format_version: super::super::ENROLLMENT_FORMAT_VERSION,
            protocol_version: super::super::ENROLLMENT_PROTOCOL_VERSION,
            trust_domain_id: self.id,
            ca_epoch: 3,
            gateway_wg_public_key: self.gateway_key,
            invitation_id: Id16::new([2; 16]).expect("id"),
            request_id: Id16::new([3; 16]).expect("id"),
            peer_name: "laptop".into(),
            peer_wg_public_key: WireGuardKey::from_bytes([9; 32]),
            tls_certificate: DerCertificate::new(vec![0x30, 0x01, 0x00]).expect("der"),
            pq_certificate: "cHE=".into(),
            allow_readmission: false,
            not_before_unix: NOW,
            not_after_unix: NOW + MAX_ADMISSION_LIFETIME_SECS,
            operator_signature: MlDsa87Signature::placeholder(),
        }
    }

    fn signed(&self) -> SignedAdmission {
        self.unsigned().sign(&self.ca_private).expect("signed")
    }
}

#[test]
fn an_admission_verifies_for_its_gateway_inside_its_window() {
    let domain = domain();
    let admission = domain.signed();
    for now in [
        NOW - ENROLLMENT_CLOCK_SKEW_SECS,
        NOW,
        NOW + MAX_ADMISSION_LIFETIME_SECS,
    ] {
        admission
            .verify(&domain.gateway(), now)
            .expect("inside the window");
    }
    for now in [
        NOW - ENROLLMENT_CLOCK_SKEW_SECS - 1,
        NOW + MAX_ADMISSION_LIFETIME_SECS + 1,
    ] {
        assert!(matches!(
            admission.verify(&domain.gateway(), now),
            Err(EnrollmentError::Window)
        ));
    }
}

#[test]
fn every_signed_field_is_covered() {
    let domain = domain();
    let admission = domain.signed();
    let changes: [fn(&mut SignedAdmission); 12] = [
        |a| a.trust_domain_id = Id16::new([8; 16]).expect("id"),
        |a| a.ca_epoch += 1,
        |a| a.gateway_wg_public_key = WireGuardKey::from_bytes([8; 32]),
        |a| a.invitation_id = Id16::new([8; 16]).expect("id"),
        |a| a.request_id = Id16::new([8; 16]).expect("id"),
        |a| a.peer_name = "other".into(),
        |a| a.peer_wg_public_key = WireGuardKey::from_bytes([8; 32]),
        |a| a.tls_certificate = DerCertificate::new(vec![0x30, 0x01, 0x01]).expect("der"),
        |a| a.pq_certificate = "cHI=".into(),
        |a| a.allow_readmission = true,
        |a| a.not_before_unix += 1,
        |a| a.not_after_unix -= 1,
    ];
    for change in changes {
        let mut forged = admission.clone();
        change(&mut forged);
        assert!(matches!(
            forged.verify(&domain.gateway(), NOW + 1),
            Err(EnrollmentError::Signature)
        ));
    }
}

#[test]
fn an_admission_for_another_domain_epoch_or_gateway_is_refused() {
    let domain = domain();
    let admission = domain.signed();
    let other_key = WireGuardKey::from_bytes([8; 32]);
    let mut other_domain = domain.gateway();
    other_domain.trust_domain_id = Id16::new([8; 16]).expect("id");
    let mut other_epoch = domain.gateway();
    other_epoch.ca_epoch = 4;
    let mut other_gateway = domain.gateway();
    other_gateway.gateway_wg_public_key = &other_key;
    for gateway in [other_domain, other_epoch, other_gateway] {
        assert!(matches!(
            admission.verify(&gateway, NOW),
            Err(EnrollmentError::Binding(_))
        ));
    }
    let (_, stranger) = keys();
    let mut under_another_ca = domain.gateway();
    under_another_ca.ca_pq_public_key = &stranger;
    assert!(matches!(
        admission.verify(&under_another_ca, NOW),
        Err(EnrollmentError::Signature)
    ));
}

#[test]
fn a_window_longer_than_the_bound_is_never_signed() {
    let domain = domain();
    let mut long = domain.unsigned();
    long.not_after_unix += 1;
    let mut empty = domain.unsigned();
    empty.not_after_unix = empty.not_before_unix;
    for admission in [long, empty] {
        assert!(matches!(
            admission.sign(&domain.ca_private),
            Err(EnrollmentError::Format("admission window"))
        ));
    }
}

#[test]
fn an_answer_is_bound_to_its_gateway_key_admission_and_bytes() {
    let domain = domain();
    let admission = domain.signed();
    let (gateway_private, gateway_public) = keys();
    let answer = EnrolmentAnswer::sign("export".into(), &admission, &gateway_private)
        .expect("signed answer");
    assert_eq!(
        answer
            .verified_export(&admission, &gateway_public)
            .expect("genuine"),
        "export"
    );

    let (_, stranger) = keys();
    assert!(answer.verified_export(&admission, &stranger).is_err());

    let mut replaced = answer.clone();
    replaced.export = "exporu".into();
    assert!(replaced
        .verified_export(&admission, &gateway_public)
        .is_err());

    let mut unsigned = domain.unsigned();
    unsigned.request_id = Id16::new([8; 16]).expect("id");
    let other = unsigned.sign(&domain.ca_private).expect("signed");
    assert!(answer.verified_export(&other, &gateway_public).is_err());
}

#[test]
fn the_door_messages_are_bounded_and_strict() {
    let admission = domain().signed();
    for request in [
        DoorRequest::Identity {},
        DoorRequest::Admit(Box::new(admission)),
    ] {
        let bytes = serde_json::to_vec(&request).expect("encodes");
        assert_eq!(decode_door_request(&bytes).expect("decodes"), request);
    }
    for refused in [
        br#"{"identity":{"extra":1}}"#.to_vec(),
        br#"{"status":{}}"#.to_vec(),
        vec![b' '; MAX_ENROLMENT_DOOR_MESSAGE_BYTES + 1],
    ] {
        assert!(decode_door_request(&refused).is_err());
    }
}
