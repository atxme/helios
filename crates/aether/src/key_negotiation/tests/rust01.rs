//! Targeted checks of batch B41 (formal tasks RUST-01 and RUST-02), one per
//! gap left by the tests of the parent module. Each one names the property
//! cards it supports; `formal/implementation/rust-0{1,2}/` gives the mapping.

use super::*;

/// Certificate signed by `signer` over the bytes of spec §8.1 as the test
/// computes them, so that a refusal is due to the check and not to a signature
/// left stale by the edit.
#[cfg(feature = "key-negotiation-signing")]
fn resigned(signer: &LenientSigner, edit: impl FnOnce(&mut PqCertificate)) -> PqCertificate {
    let mut certificate = signer.certificate(PqCertificateRole::Client, CLIENT_WG_KEY);
    edit(&mut certificate);
    certificate.ml_dsa_87_signature = authentication::sign_ml_dsa_87(
        &signer.ca_private,
        PQ_CERTIFICATE_DOMAIN,
        &expected_certificate_bytes(&certificate),
    )
    .unwrap();
    certificate
}

/// IDE-04-P01 to P08: every certificate check refuses on its own, and the
/// inclusive bounds of the validity window are accepted.
#[cfg(feature = "key-negotiation-signing")]
#[test]
fn rust01_each_certificate_check_refuses_alone() {
    let signer = LenientSigner::new();
    let now = test_now();
    let verify = |certificate: &PqCertificate| {
        certificate.verify(
            &signer.ca_public,
            PqCertificateRole::Client,
            Some(SERVER_NAME),
            CLIENT_WG_KEY,
            now,
        )
    };
    assert_eq!(verify(&resigned(&signer, |_| {})), Ok(()));
    assert_eq!(
        verify(&resigned(&signer, |c| c.not_before_unix = now)),
        Ok(())
    );
    assert_eq!(
        verify(&resigned(&signer, |c| c.not_after_unix = now)),
        Ok(())
    );

    type Change = Box<dyn FnOnce(&mut PqCertificate)>;
    let refused: Vec<(&str, Change)> = vec![
        ("version", Box::new(|c| c.version = 3)),
        ("serial", Box::new(|c| c.serial = [0; 16])),
        ("blank issuer", Box::new(|c| c.issuer = "  ".into())),
        ("role", Box::new(|c| c.role = PqCertificateRole::Gateway)),
        ("subject", Box::new(|c| c.subject = "other".into())),
        (
            "wireguard key",
            Box::new(|c| c.wireguard_public_key = GATEWAY_WG_KEY.into()),
        ),
        (
            "not yet valid",
            Box::new(move |c| c.not_before_unix = now + 1),
        ),
        ("expired", Box::new(move |c| c.not_after_unix = now - 1)),
        (
            "empty window",
            Box::new(move |c| {
                c.not_before_unix = now;
                c.not_after_unix = now;
            }),
        ),
        (
            "public key length",
            Box::new(|c| c.ml_dsa_87_public_key = STANDARD.encode([1u8; 2591])),
        ),
    ];
    for (name, edit) in refused {
        assert_eq!(
            verify(&resigned(&signer, edit)),
            Err(KeyNegotiationError::InvalidPqCertificate),
            "{name}"
        );
    }

    // A blank subject is refused even when no subject is expected.
    assert_eq!(
        resigned(&signer, |c| c.subject = " ".into()).verify(
            &signer.ca_public,
            PqCertificateRole::Client,
            None,
            CLIENT_WG_KEY,
            now,
        ),
        Err(KeyNegotiationError::InvalidPqCertificate)
    );
    // IDE-04-P04: a signature by another authority.
    let stranger = LenientSigner::new();
    assert_eq!(
        resigned(&signer, |_| {}).verify(
            &stranger.ca_public,
            PqCertificateRole::Client,
            None,
            CLIENT_WG_KEY,
            now,
        ),
        Err(KeyNegotiationError::InvalidPqCertificateSignature)
    );
}

/// IDE-04-P05: a request is refused when its certificate, admitted and signed,
/// is bound to another WireGuard key than the one the request names.
#[cfg(feature = "key-negotiation-signing")]
#[test]
fn rust01_a_certificate_of_another_wireguard_key_is_refused() {
    let signer = LenientSigner::new();
    let certificate = signer.certificate(PqCertificateRole::Client, GATEWAY_WG_KEY);
    let fingerprint = certificate.fingerprint().unwrap();
    let authenticated = authenticate_request(
        request(ProtectionMode::StaticPsk),
        certificate,
        &signer.subject_private,
    )
    .unwrap();
    assert_eq!(
        authenticated.verify(&signer.ca_public, &fingerprint, test_now()),
        Err(KeyNegotiationError::InvalidPqCertificate)
    );
}

/// Decodes `value` re-serialized after `edit` on its JSON text.
fn reread<T: serde::Serialize + serde::de::DeserializeOwned>(
    value: &T,
    edit: impl Fn(&str) -> String,
) -> bool {
    let text = serde_json::to_string(value).unwrap();
    serde_json::from_str::<T>(&edit(&text)).is_ok()
}

/// An unknown member, then the first member given twice.
fn assert_strict<T: serde::Serialize + serde::de::DeserializeOwned>(name: &str, value: &T) {
    assert!(reread(value, str::to_string), "{name}: nominal");
    assert!(
        !reread(value, |t| t.replacen('{', "{\"extra\":1,", 1)),
        "{name}: unknown member accepted"
    );
    assert!(
        !reread(value, |t| {
            let first = &t[1..t.find(',').unwrap()];
            format!("{{{first},{}", &t[1..])
        }),
        "{name}: duplicated member accepted"
    );
}

/// FIL-01-P02 (spec §4.1 and §8): every wire object refuses an unknown member
/// and a duplicated one.
#[test]
fn rust01_every_wire_object_refuses_unknown_and_duplicated_members() {
    let certificate = vector_certificate(CLIENT_WG_KEY);
    let request = vector_request(CLIENT_WG_KEY, GATEWAY_WG_KEY);
    let response = vector_response(CLIENT_WG_KEY, GATEWAY_WG_KEY);
    let confirmation = KeyNegotiationConfirmation {
        protocol_version: KEY_NEGOTIATION_VERSION,
        server_challenge: [1; 32],
        transaction_id: [2; 16],
    };
    let release = PskRelease {
        protocol_version: KEY_NEGOTIATION_VERSION,
        installed_transaction_id: [4; 16],
        client_wg_public_key: CLIENT_WG_KEY.into(),
        gateway_wg_public_key: GATEWAY_WG_KEY.into(),
    };
    assert_strict("certificate", &certificate);
    assert_strict("request", &request);
    assert_strict("response", &response);
    assert_strict("confirmation", &confirmation);
    assert_strict("release", &release);
    assert_strict(
        "challenge",
        &KeyNegotiationChallenge {
            protocol_version: KEY_NEGOTIATION_VERSION,
            server_challenge: [1; 32],
            gateway_wg_public_key: GATEWAY_WG_KEY.into(),
            server_name: SERVER_NAME.into(),
            expires_in_secs: 45,
        },
    );
    assert_strict(
        "authenticated request",
        &AuthenticatedKeyNegotiationRequest {
            request,
            certificate: certificate.clone(),
            ml_dsa_87_signature: "s".into(),
        },
    );
    assert_strict(
        "authenticated response",
        &AuthenticatedKeyNegotiationResponse {
            response,
            certificate: certificate.clone(),
            ml_dsa_87_signature: "s".into(),
        },
    );
    assert_strict(
        "authenticated confirmation",
        &AuthenticatedKeyNegotiationConfirmation {
            confirmation,
            ml_dsa_87_signature: "s".into(),
        },
    );
    assert_strict(
        "commit",
        &AuthenticatedKeyNegotiationCommit {
            protocol_version: KEY_NEGOTIATION_VERSION,
            server_challenge: [1; 32],
            transaction_id: [2; 16],
            ml_dsa_87_signature: "s".into(),
        },
    );
    assert_strict(
        "authenticated release",
        &AuthenticatedPskRelease {
            release,
            certificate,
            ml_dsa_87_signature: "s".into(),
        },
    );
}

/// FIL-01-P04: identifiers, nonces, challenges and serials have one length.
#[test]
fn rust01_fixed_length_arrays_refuse_one_byte_more_or_less() {
    let request = vector_request(CLIENT_WG_KEY, GATEWAY_WG_KEY);
    let value = serde_json::to_value(&request).unwrap();
    for (field, length) in [
        ("transaction_id", 16),
        ("client_nonce", 16),
        ("server_challenge", 32),
    ] {
        for wrong in [length - 1, length + 1] {
            let mut edited = value.clone();
            edited[field] = vec![1u8; wrong].into();
            assert!(
                serde_json::from_value::<KeyNegotiationRequest>(edited).is_err(),
                "{field} of {wrong} bytes"
            );
        }
    }
    let mut certificate = serde_json::to_value(vector_certificate(CLIENT_WG_KEY)).unwrap();
    certificate["serial"] = vec![1u8; 15].into();
    assert!(serde_json::from_value::<PqCertificate>(certificate).is_err());
}

/// FIL-01-P06: no object is accepted under a version other than 5.
#[test]
fn rust01_every_object_refuses_another_version() {
    for version in [0u16, 4, 6, u16::MAX] {
        let refused = Err(KeyNegotiationError::VersionMismatch {
            received: version,
            supported: 5,
        });
        let mut request = request(ProtectionMode::StaticPsk);
        let mut answer = response(&request, ProtectionMode::StaticPsk);
        request.protocol_version = version;
        assert_eq!(request.validate(), refused);
        request.protocol_version = KEY_NEGOTIATION_VERSION;
        answer.protocol_version = version;
        assert_eq!(answer.validate_for(&request, GATEWAY_WG_KEY), refused);
        let challenge = KeyNegotiationChallenge {
            protocol_version: version,
            server_challenge: [1; 32],
            gateway_wg_public_key: GATEWAY_WG_KEY.into(),
            server_name: SERVER_NAME.into(),
            expires_in_secs: 45,
        };
        assert_eq!(
            challenge.validate_against(GATEWAY_WG_KEY, SERVER_NAME),
            refused
        );
        let confirmation = AuthenticatedKeyNegotiationConfirmation {
            confirmation: KeyNegotiationConfirmation {
                protocol_version: version,
                server_challenge: [1; 32],
                transaction_id: [2; 16],
            },
            ml_dsa_87_signature: String::new(),
        };
        assert_eq!(confirmation.verify(""), refused);
        let commit = AuthenticatedKeyNegotiationCommit {
            protocol_version: version,
            server_challenge: [1; 32],
            transaction_id: [2; 16],
            ml_dsa_87_signature: String::new(),
        };
        assert_eq!(commit.verify(""), refused);
        let release = AuthenticatedPskRelease {
            release: PskRelease {
                protocol_version: version,
                installed_transaction_id: [4; 16],
                client_wg_public_key: CLIENT_WG_KEY.into(),
                gateway_wg_public_key: GATEWAY_WG_KEY.into(),
            },
            certificate: vector_certificate(CLIENT_WG_KEY),
            ml_dsa_87_signature: String::new(),
        };
        assert_eq!(release.verify_against(&[], &[], test_now()), refused);
    }
}

/// FIL-01-P07: an all-zero transaction or challenge is refused.
#[test]
fn rust01_all_zero_identifiers_are_refused() {
    let honest = request(ProtectionMode::StaticPsk);
    let mut zero = honest.clone();
    zero.transaction_id = [0; 16];
    assert_eq!(zero.validate(), Err(KeyNegotiationError::ZeroTransaction));
    let mut zero = honest;
    zero.server_challenge = [0; 32];
    assert_eq!(zero.validate(), Err(KeyNegotiationError::ZeroChallenge));
    let challenge = KeyNegotiationChallenge {
        protocol_version: KEY_NEGOTIATION_VERSION,
        server_challenge: [0; 32],
        gateway_wg_public_key: GATEWAY_WG_KEY.into(),
        server_name: SERVER_NAME.into(),
        expires_in_secs: 45,
    };
    assert_eq!(
        challenge.validate_against(GATEWAY_WG_KEY, SERVER_NAME),
        Err(KeyNegotiationError::ZeroChallenge)
    );
    let release = AuthenticatedPskRelease {
        release: PskRelease {
            protocol_version: KEY_NEGOTIATION_VERSION,
            installed_transaction_id: [0; 16],
            client_wg_public_key: CLIENT_WG_KEY.into(),
            gateway_wg_public_key: GATEWAY_WG_KEY.into(),
        },
        certificate: vector_certificate(CLIENT_WG_KEY),
        ml_dsa_87_signature: String::new(),
    };
    assert_eq!(
        release.verify_against(&[], &[], test_now()),
        Err(KeyNegotiationError::ZeroTransaction)
    );
}

/// FIL-01-P02, P04, P05 and FIL-03-P04, P05: the material of a mode is
/// required, exclusive, and of the exact length.
#[test]
fn rust01_mode_material_is_required_and_exactly_sized() {
    let base = request(ProtectionMode::MlKem);
    for length in [crate::pq::PUBLIC_KEY_LEN - 1, crate::pq::PUBLIC_KEY_LEN + 1] {
        let mut wrong = base.clone();
        wrong.kem_public_key = Some(vec![0; length]);
        assert!(matches!(
            wrong.validate(),
            Err(KeyNegotiationError::InvalidKemPublicKeyLength { .. })
        ));
    }
    let mut missing = base.clone();
    missing.kem_public_key = None;
    assert_eq!(
        missing.validate(),
        Err(KeyNegotiationError::MissingKemPublicKey)
    );
    let mut missing = request(ProtectionMode::StaticPsk);
    missing.static_psk_commitment = None;
    assert_eq!(
        missing.validate(),
        Err(KeyNegotiationError::MissingStaticPskCommitment)
    );
    let mut uppercase = request(ProtectionMode::StaticPsk);
    uppercase.static_psk_commitment = Some("A".repeat(64));
    assert_eq!(
        uppercase.validate(),
        Err(KeyNegotiationError::InvalidStaticPskCommitment)
    );

    let mut answer = response(&base, ProtectionMode::MlKem);
    assert_eq!(
        answer.validate_for(&base, GATEWAY_WG_KEY),
        Err(KeyNegotiationError::MissingKemCiphertext)
    );
    for length in [crate::pq::CIPHERTEXT_LEN - 1, crate::pq::CIPHERTEXT_LEN + 1] {
        answer.kem_ciphertext = Some(vec![0; length]);
        assert!(matches!(
            answer.validate_for(&base, GATEWAY_WG_KEY),
            Err(KeyNegotiationError::InvalidKemCiphertextLength { .. })
        ));
    }
    let static_request = request(ProtectionMode::StaticPsk);
    let mut answer = response(&static_request, ProtectionMode::StaticPsk);
    answer.kem_ciphertext = Some(vec![0; crate::pq::CIPHERTEXT_LEN]);
    assert_eq!(
        answer.validate_for(&static_request, GATEWAY_WG_KEY),
        Err(KeyNegotiationError::UnexpectedModeMaterial)
    );
}

/// FIL-01-P03: a signature in any other base64 spelling of the same bytes is
/// refused.
#[cfg(feature = "key-negotiation-signing")]
#[test]
fn rust01_a_non_canonical_signature_text_is_refused() {
    let (private, public) = generate_ml_dsa_87_keypair().unwrap();
    let confirmation = authenticate_confirmation([1; 32], [2; 16], &private).unwrap();
    let public = STANDARD.encode(public);
    confirmation.verify(&public).unwrap();
    // 4 627 bytes: the text ends with two padding characters and its last
    // symbol carries four unused bits.
    let text = confirmation.ml_dsa_87_signature.clone();
    let body = text.strip_suffix("==").unwrap();
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (head, last) = body.split_at(body.len() - 1);
    let dirty = &ALPHABET[ALPHABET.find(last).unwrap() + 1..][..1];
    for spelling in [
        format!(" {text}"),
        format!("{text}\n"),
        body.to_string(),
        format!("{head}{dirty}=="),
    ] {
        let mut edited = confirmation.clone();
        edited.ml_dsa_87_signature = spelling;
        assert_eq!(
            edited.verify(&public),
            Err(KeyNegotiationError::InvalidPqProtocolSignature)
        );
    }
}

/// FIL-01-P11: an encapsulation key of the right length whose coefficients are
/// not reduced modulo q (FIPS 203 modulus check) is not used.
#[test]
fn rust01_an_unreduced_ml_kem_key_is_refused() {
    let (_, valid) = MlKem1024Kem::generate().unwrap();
    assert!(MlKem1024Kem::encapsulate(&valid).is_ok());
    // Every 12-bit coefficient of the first polynomial vector entry reads 4095.
    let mut unreduced = valid;
    unreduced[..384].fill(0xff);
    assert!(MlKem1024Kem::encapsulate(&unreduced).is_err());
}

/// FIL-02-P01 and P07: the twelve domains of spec §8 are registered contexts
/// and none is a prefix of another; the six of the negotiation are the
/// constants of the code.
#[test]
fn rust01_no_signing_domain_is_a_prefix_of_another() {
    let domains = [
        "pq-certificate-v2",
        "pq-request-v5",
        "pq-response-v5",
        "pq-confirmation-v5",
        "pq-commit-v5",
        "pq-in-tunnel-release-v5",
        "enrollment-invitation-v5",
        "enrollment-request-v5",
        "orion-document-v5",
        "admission-v5",
        "enrolment-answer-v5",
        "code-deposit-v5",
    ]
    .map(|suffix| format!("helios-key-negotiation-{suffix}"));
    for (domain, constant) in domains.iter().zip([
        PQ_CERTIFICATE_DOMAIN,
        PQ_REQUEST_DOMAIN,
        PQ_RESPONSE_DOMAIN,
        PQ_CONFIRMATION_DOMAIN,
        PQ_COMMIT_DOMAIN,
        PQ_IN_TUNNEL_RELEASE_DOMAIN,
    ]) {
        assert_eq!(domain.as_bytes(), constant);
    }
    for (i, a) in domains.iter().enumerate() {
        assert!(crate::ml_dsa::Context::new(a.as_bytes()).is_ok(), "{a}");
        for (j, b) in domains.iter().enumerate() {
            assert!(i == j || !b.starts_with(a.as_str()), "{a} prefixes {b}");
        }
    }
}

/// A named change of one field.
type Edit<T> = (&'static str, fn(&mut T));

/// Every edit of `base` must change its signed bytes.
fn assert_each_edit_changes<T: Clone>(base: &T, encode: impl Fn(&T) -> Vec<u8>, edits: &[Edit<T>]) {
    let reference = encode(base);
    for (name, edit) in edits {
        let mut edited = base.clone();
        edit(&mut edited);
        assert_ne!(encode(&edited), reference, "{name} is not signed");
    }
}

/// AUT-01-P20, FIL-02-P03 and P04: every field the contract commits in a
/// request, version included, changes the signed bytes.
#[test]
fn rust01_every_request_field_is_signed() {
    let mut request = vector_request(CLIENT_WG_KEY, GATEWAY_WG_KEY);
    request.mode = ProtectionMode::MlKem;
    request.static_psk_commitment = None;
    request.kem_public_key = Some(vec![9; crate::pq::PUBLIC_KEY_LEN]);
    let base = (request, vector_certificate(CLIENT_WG_KEY));
    assert_each_edit_changes(
        &base,
        |(r, c)| authentication::pq_request_signing_bytes(r, c).unwrap(),
        &[
            ("version", |(r, _)| r.protocol_version += 1),
            ("challenge", |(r, _)| r.server_challenge[31] ^= 1),
            ("transaction", |(r, _)| r.transaction_id[15] ^= 1),
            ("mode", |(r, _)| r.mode = ProtectionMode::StaticPsk),
            ("client key", |(r, _)| {
                r.client_wg_public_key = GATEWAY_WG_KEY.into();
            }),
            ("gateway key", |(r, _)| {
                r.gateway_wg_public_key = CLIENT_WG_KEY.into();
            }),
            ("server name", |(r, _)| r.server_name.push('x')),
            ("gateway fingerprint", |(r, _)| {
                r.gateway_certificate_fingerprint = "b".repeat(64);
            }),
            ("nonce", |(r, _)| r.client_nonce[0] ^= 1),
            ("timestamp", |(r, _)| r.timestamp_unix += 1),
            ("kem key", |(r, _)| {
                r.kem_public_key.as_mut().unwrap()[0] ^= 1
            }),
            ("kem key absent", |(r, _)| r.kem_public_key = None),
            ("commitment", |(r, _)| {
                r.static_psk_commitment = Some("3".repeat(64));
            }),
            ("client certificate", |(_, c)| c.serial[0] ^= 1),
        ],
    );
}

/// AUT-01-P21, FIL-02-P03 and P05: the same for the response.
#[test]
fn rust01_every_response_field_is_signed() {
    let base = (
        vector_response(CLIENT_WG_KEY, GATEWAY_WG_KEY),
        vector_certificate(GATEWAY_WG_KEY),
    );
    assert_each_edit_changes(
        &base,
        |(r, c)| authentication::pq_response_signing_bytes(r, c).unwrap(),
        &[
            ("version", |(r, _)| r.protocol_version += 1),
            ("transaction", |(r, _)| r.transaction_id[15] ^= 1),
            ("challenge", |(r, _)| r.server_challenge[31] ^= 1),
            ("mode", |(r, _)| r.selected_mode = ProtectionMode::StaticPsk),
            ("gateway key", |(r, _)| {
                r.gateway_wg_public_key = CLIENT_WG_KEY.into();
            }),
            ("client key", |(r, _)| {
                r.client_wg_public_key = GATEWAY_WG_KEY.into();
            }),
            ("nonce", |(r, _)| r.gateway_nonce[0] ^= 1),
            ("ciphertext", |(r, _)| {
                r.kem_ciphertext.as_mut().unwrap()[0] ^= 1
            }),
            ("ciphertext absent", |(r, _)| r.kem_ciphertext = None),
            ("timeout", |(r, _)| r.confirmation_timeout_secs -= 1),
            ("lifetime", |(r, _)| r.psk_lifetime_secs -= 1),
            ("gateway certificate", |(_, c)| c.serial[0] ^= 1),
        ],
    );
}

/// FIL-02-P03, P06 and P11, IDE-04-P09: every certificate field changes both
/// the signed bytes and the fingerprint; the signature changes the fingerprint.
#[test]
fn rust01_every_certificate_field_is_signed_and_fingerprinted() {
    let base = vector_certificate(CLIENT_WG_KEY);
    let edits: &[Edit<PqCertificate>] = &[
        ("version", |c| c.version += 1),
        ("serial", |c| c.serial[0] ^= 1),
        ("role", |c| c.role = PqCertificateRole::Gateway),
        ("subject", |c| c.subject.push('x')),
        ("issuer", |c| c.issuer.push('x')),
        // One byte moved across a field boundary.
        ("subject/issuer boundary", |c| {
            c.subject.push('t');
            c.issuer.remove(0);
        }),
        ("wireguard key", |c| {
            c.wireguard_public_key = GATEWAY_WG_KEY.into();
        }),
        ("public key", |c| {
            c.ml_dsa_87_public_key = STANDARD.encode([1u8; ml_dsa::PUBLIC_KEY_LEN]);
        }),
        ("not before", |c| c.not_before_unix += 1),
        ("not after", |c| c.not_after_unix += 1),
    ];
    assert_each_edit_changes(
        &base,
        |c| authentication::pq_certificate_signing_bytes(c).unwrap(),
        edits,
    );
    assert_each_edit_changes(&base, |c| c.fingerprint().unwrap().into_bytes(), edits);
    assert_each_edit_changes(
        &base,
        |c| c.fingerprint().unwrap().into_bytes(),
        &[("signature", |c| {
            c.ml_dsa_87_signature = STANDARD.encode([1u8; ml_dsa::SIGNATURE_LEN]);
        })],
    );
}

/// FIL-02-P02, P08, P09 and P10: confirmation, commit and release.
#[test]
fn rust01_transaction_objects_are_signed_field_by_field() {
    let encode = |domain: &'static [u8]| {
        move |(v, c, t): &(u16, [u8; 32], [u8; 16])| {
            authentication::pq_transaction_signing_bytes(domain, *v, c, t)
        }
    };
    let base = (KEY_NEGOTIATION_VERSION, [1u8; 32], [2u8; 16]);
    for domain in [PQ_CONFIRMATION_DOMAIN, PQ_COMMIT_DOMAIN] {
        assert_each_edit_changes(
            &base,
            encode(domain),
            &[
                ("version", |x| x.0 += 1),
                ("challenge", |x| x.1[31] ^= 1),
                ("transaction", |x| x.2[15] ^= 1),
            ],
        );
    }
    assert_ne!(
        encode(PQ_CONFIRMATION_DOMAIN)(&base),
        encode(PQ_COMMIT_DOMAIN)(&base)
    );
    let release = (
        PskRelease {
            protocol_version: KEY_NEGOTIATION_VERSION,
            installed_transaction_id: [4; 16],
            client_wg_public_key: CLIENT_WG_KEY.into(),
            gateway_wg_public_key: GATEWAY_WG_KEY.into(),
        },
        vector_certificate(CLIENT_WG_KEY),
    );
    assert_each_edit_changes(
        &release,
        |(r, c)| authentication::pq_release_signing_bytes(r, c).unwrap(),
        &[
            ("version", |(r, _)| r.protocol_version += 1),
            ("transaction", |(r, _)| r.installed_transaction_id[0] ^= 1),
            ("client key", |(r, _)| {
                r.client_wg_public_key = GATEWAY_WG_KEY.into();
            }),
            ("gateway key", |(r, _)| {
                r.gateway_wg_public_key = CLIENT_WG_KEY.into();
            }),
            ("certificate", |(_, c)| c.serial[0] ^= 1),
        ],
    );
}

/// FIL-03-P01 and E02: a correctly signed response with a delay outside
/// [1, 45] s is refused by the full verification Orion calls.
#[cfg(feature = "key-negotiation-signing")]
#[test]
fn rust02_a_signed_response_with_a_forbidden_delay_is_refused() {
    let signer = LenientSigner::new();
    let certificate = signer.certificate(PqCertificateRole::Gateway, GATEWAY_WG_KEY);
    let mut request = request(ProtectionMode::StaticPsk);
    request.gateway_certificate_fingerprint = certificate.fingerprint().unwrap();
    let anchors: &[&[u8]] = &[&signer.ca_public];
    let target = TargetedGatewayPair {
        tls_leaf_der: b"leaf",
        pq_certificate: &certificate,
        ca_pq_anchors: anchors,
    };
    for (delay, accepted) in [(0, false), (1, true), (45, true), (46, false)] {
        let mut answer = response(&request, ProtectionMode::StaticPsk);
        answer.confirmation_timeout_secs = delay;
        let signed =
            authenticate_response(answer, certificate.clone(), &signer.subject_private).unwrap();
        let outcome = signed.verify(
            &request,
            &target,
            b"leaf",
            SERVER_NAME,
            GATEWAY_WG_KEY,
            test_now(),
        );
        if accepted {
            assert_eq!(outcome, Ok(()), "{delay}");
        } else {
            assert!(
                matches!(
                    outcome,
                    Err(KeyNegotiationError::ConfirmationTimeoutOutOfRange { .. })
                ),
                "{delay}: {outcome:?}"
            );
        }
    }
}

/// FRA-04-P03 and E03: a request outside the window is refused for its clock
/// even when its certificate, fingerprint and signature are all unusable.
#[test]
fn rust02_a_stale_request_is_refused_before_any_cryptography() {
    let mut stale = request(ProtectionMode::StaticPsk);
    stale.timestamp_unix = test_now() - MAX_REQUEST_CLOCK_SKEW_SECS - 60;
    let mut certificate = vector_certificate(CLIENT_WG_KEY);
    certificate.ml_dsa_87_signature = "unreadable".into();
    let authenticated = AuthenticatedKeyNegotiationRequest {
        request: stale,
        certificate,
        ml_dsa_87_signature: "unreadable".into(),
    };
    assert!(matches!(
        authenticated.verify_against(&[], &[], test_now()),
        Err(KeyNegotiationError::StaleRequest { .. })
    ));
}

/// FIL-01-P08, gap recorded as it stands: spec §4.1 refuses these names, but
/// neither the certificate verification nor the request validation does. A
/// change of behaviour must update this test and the RUST-01 sheet.
#[cfg(feature = "key-negotiation-signing")]
#[test]
fn rust01_names_outside_the_canonical_form_are_currently_accepted() {
    let signer = LenientSigner::new();
    // Not NFC, over 255 bytes, uppercase with a final dot.
    for subject in [
        "e\u{301}".to_string(),
        "a".repeat(300),
        "Gateway.Example.".into(),
    ] {
        let certificate = resigned(&signer, |c| c.subject = subject.clone());
        assert_eq!(
            certificate.verify(
                &signer.ca_public,
                PqCertificateRole::Client,
                None,
                CLIENT_WG_KEY,
                test_now(),
            ),
            Ok(()),
            "{subject:?}"
        );
    }
    // Uppercase with a final dot, over 253 bytes, not ASCII.
    for name in [
        "Gateway.Example.".to_string(),
        "a".repeat(300),
        "\u{e9}".into(),
    ] {
        let mut edited = request(ProtectionMode::StaticPsk);
        edited.server_name = name.clone();
        assert_eq!(edited.validate(), Ok(()), "{name:?}");
    }
}
