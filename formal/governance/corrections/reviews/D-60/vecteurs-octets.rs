// Essai jetable de D-60, non compilé par le dépôt. À ajouter à la fin de
// crates/aether/src/key_negotiation/tests.rs, puis :
//   cargo test -p aether --features key-negotiation-signing --lib key_negotiation::
// Passé le 2026-12-23 sur 1c2d9f09 (73 tests réussis).

/// Byte vectors rebuilt from the text of the contract (§8, §9.1, §10), with
/// none of the encoding helpers of the module.
#[cfg(feature = "key-negotiation-signing")]
#[test]
fn signed_bytes_match_the_contract_text() {
    fn text(value: &str) -> Vec<u8> {
        [&u32::try_from(value.len()).unwrap().to_be_bytes()[..], value.as_bytes()].concat()
    }
    fn blob(value: &[u8]) -> Vec<u8> {
        [&u32::try_from(value.len()).unwrap().to_be_bytes()[..], value].concat()
    }
    fn mac(algorithm: hmac::Algorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(algorithm, key), data).as_ref().to_vec()
    }
    assert_eq!((CLIENT_WG_KEY.len(), GATEWAY_FINGERPRINT.len()), (44, 64));

    let (public, private) = ml_dsa_87::try_keygen().unwrap();
    let public = public.into_bytes();
    let private = private.into_bytes();
    let leaf = pq_certificate(PqCertificateRole::Client, "orion", CLIENT_WG_KEY, &public, &private);
    let certificate = [
        &b"helios-key-negotiation-pq-certificate-v2"[..],
        &2u16.to_be_bytes(),
        &[7; 16],
        &[leaf.role.domain_byte()],
        &text("orion"),
        &text("test-ca"),
        &text(CLIENT_WG_KEY),
        &blob(&public),
        &1u64.to_be_bytes(),
        &u64::MAX.to_be_bytes(),
    ]
    .concat();
    assert_eq!(pq_certificate_signing_bytes(&leaf).unwrap(), certificate);

    let commitment = hex::encode(mac(
        hmac::HMAC_SHA256,
        &[7; 32],
        &[
            &b"helios-static-psk-commitment-v5"[..],
            &[1; 16],
            &[2; 16],
            &[5; 32],
            &text(CLIENT_WG_KEY),
            &text(GATEWAY_WG_KEY),
        ]
        .concat(),
    ));
    for mode in [ProtectionMode::StaticPsk, ProtectionMode::MlKem] {
        let mut asked = request(mode);
        let mut answer = response(&asked, mode);
        let mut shared = None;
        if mode == ProtectionMode::MlKem {
            let (_, key) = MlKem1024Kem::generate().unwrap();
            let (ciphertext, secret) = MlKem1024Kem::encapsulate(&key).unwrap();
            asked.kem_public_key = Some(key);
            answer.kem_ciphertext = Some(ciphertext);
            shared = Some(secret);
        } else {
            assert_eq!(asked.static_psk_commitment.as_deref(), Some(commitment.as_str()));
        }
        let level = if mode == ProtectionMode::MlKem { 2u8 } else { 1 };
        let optional = |value: Option<&[u8]>| {
            value.map_or_else(|| vec![0], |bytes| [&[1u8][..], &blob(bytes)].concat())
        };
        let expected = [
            &b"helios-key-negotiation-pq-request-v5"[..],
            &5u16.to_be_bytes(),
            &[5; 32],
            &[1; 16],
            &[level],
            &text(CLIENT_WG_KEY),
            &text(GATEWAY_WG_KEY),
            &text(SERVER_NAME),
            &text(GATEWAY_FINGERPRINT),
            &[2; 16],
            &asked.timestamp_unix.to_be_bytes(),
            &optional(asked.kem_public_key.as_deref()),
            &optional(asked.static_psk_commitment.as_deref().map(str::as_bytes)),
            &text(&leaf.fingerprint().unwrap()),
        ]
        .concat();
        assert_eq!(pq_request_signing_bytes(&asked, &leaf).unwrap(), expected);
        let expected = [
            &b"helios-key-negotiation-pq-response-v5"[..],
            &5u16.to_be_bytes(),
            &[1; 16],
            &[5; 32],
            &[level],
            &text(GATEWAY_WG_KEY),
            &text(CLIENT_WG_KEY),
            &[3; 16],
            &optional(answer.kem_ciphertext.as_deref()),
            &45u32.to_be_bytes(),
            &answer.psk_lifetime_secs.to_be_bytes(),
            &text(&leaf.fingerprint().unwrap()),
        ]
        .concat();
        assert_eq!(pq_response_signing_bytes(&answer, &leaf).unwrap(), expected);

        if let Some(secret) = shared {
            let short = |value: &str| {
                [&u16::try_from(value.len()).unwrap().to_be_bytes()[..], value.as_bytes()].concat()
            };
            let prk = mac(
                hmac::HMAC_SHA512,
                &[&[5; 32][..], &[1; 16], &[2; 16], &[3; 16]].concat(),
                secret.as_slice(),
            );
            let block = mac(
                hmac::HMAC_SHA512,
                &prk,
                &[
                    &b"helios-key-negotiation-psk-v5"[..],
                    &5u16.to_be_bytes(),
                    &[level],
                    &asked.timestamp_unix.to_be_bytes(),
                    &short(SERVER_NAME),
                    &short(CLIENT_WG_KEY),
                    &short(GATEWAY_WG_KEY),
                    &[1],
                ]
                .concat(),
            );
            let psk = derive_negotiated_psk(&secret, &asked, &answer).unwrap();
            assert_eq!(psk.as_slice(), &block[..32]);
        }
    }
}
