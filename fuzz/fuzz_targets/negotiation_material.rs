#![no_main]

use std::{sync::LazyLock, time::Duration};

use aether::{
    key_negotiation::{
        static_psk_commitment, KeyNegotiationRequest, ProtectionMode, KEY_NEGOTIATION_VERSION,
        MAX_CONFIRMATION_TIMEOUT_SECS, MIN_CONFIRMATION_TIMEOUT_SECS,
    },
    pq::{Kem, MlKem1024Kem},
};
use aether_key_negotiation::prepare_key_material;
use base64::{engine::general_purpose::STANDARD, Engine as _};

const CLIENT_WG_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const GATEWAY_WG_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const FINGERPRINT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

static ML_KEM_PUBLIC_KEY: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let (_private_key, public_key) =
        MlKem1024Kem::generate().expect("the fuzz process must generate one ML-KEM fixture");
    public_key
});

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut transaction_id = bytes::<16>(data, 1);
    transaction_id[0] |= 1;
    let mut server_challenge = bytes::<32>(data, 17);
    server_challenge[0] |= 1;
    let mut client_nonce = bytes::<16>(data, 49);
    client_nonce[0] |= 1;
    let mut gateway_nonce = bytes::<16>(data, 65);
    gateway_nonce[0] |= 1;
    let static_psk = STANDARD.encode(bytes::<32>(data, 81));
    let mode = if data.first().copied().unwrap_or_default() & 1 == 0 {
        ProtectionMode::StaticPsk
    } else {
        ProtectionMode::MlKem
    };
    let mut request = KeyNegotiationRequest {
        protocol_version: KEY_NEGOTIATION_VERSION,
        server_challenge,
        transaction_id,
        mode,
        client_wg_public_key: CLIENT_WG_KEY.into(),
        gateway_wg_public_key: GATEWAY_WG_KEY.into(),
        server_name: "gateway.invalid".into(),
        gateway_certificate_fingerprint: FINGERPRINT.into(),
        client_nonce,
        timestamp_unix: 1 + u64::from(data.get(113).copied().unwrap_or_default()),
        kem_public_key: (mode == ProtectionMode::MlKem).then(|| ML_KEM_PUBLIC_KEY.clone()),
        static_psk_commitment: None,
    };
    if mode == ProtectionMode::StaticPsk {
        request.static_psk_commitment = Some(
            static_psk_commitment(
                &static_psk,
                &request.transaction_id,
                &request.client_nonce,
                &request.server_challenge,
                &request.client_wg_public_key,
                GATEWAY_WG_KEY,
            )
            .expect("the bounded synthetic PSK must produce a commitment"),
        );
    }
    let timeout = Duration::from_secs(u64::from(
        MIN_CONFIRMATION_TIMEOUT_SECS
            + u32::from(data.get(114).copied().unwrap_or_default())
                % (MAX_CONFIRMATION_TIMEOUT_SECS - MIN_CONFIRMATION_TIMEOUT_SECS + 1),
    ));
    let prepared = prepare_key_material(
        &request,
        GATEWAY_WG_KEY,
        gateway_nonce,
        (mode == ProtectionMode::StaticPsk).then_some(static_psk.as_str()),
        timeout,
    )
    .expect("the structured v5 request must prepare");

    assert_eq!(prepared.response.transaction_id, transaction_id);
    assert_eq!(prepared.response.server_challenge, server_challenge);
    assert_eq!(prepared.response.selected_mode, mode);
    assert_eq!(prepared.response.gateway_nonce, gateway_nonce);
    assert_eq!(
        prepared.response.confirmation_timeout_secs,
        timeout.as_secs() as u32
    );
    assert!(prepared.psk.is_some());
    match mode {
        ProtectionMode::StaticPsk => {
            assert!(prepared.response.kem_ciphertext.is_none());
            assert_eq!(
                prepared.psk.as_ref().map(|psk| psk.expose()),
                Some(static_psk.as_str())
            );
        }
        ProtectionMode::MlKem => assert!(prepared.response.kem_ciphertext.is_some()),
    }

    let mut invalid = request;
    match data.get(115).copied().unwrap_or_default() % 8 {
        0 => invalid.protocol_version = KEY_NEGOTIATION_VERSION.saturating_add(1),
        1 => invalid.transaction_id = [0; 16],
        2 => invalid.server_challenge = [0; 32],
        3 => invalid.client_wg_public_key.clear(),
        4 => invalid.server_name.clear(),
        5 => invalid.gateway_certificate_fingerprint = "invalid".into(),
        6 => invalid.client_nonce = [0; 16],
        _ => match invalid.mode {
            ProtectionMode::StaticPsk => invalid.static_psk_commitment = None,
            ProtectionMode::MlKem => invalid.kem_public_key = None,
        },
    }
    assert!(prepare_key_material(
        &invalid,
        GATEWAY_WG_KEY,
        gateway_nonce,
        Some(&static_psk),
        timeout,
    )
    .is_err());
});

fn bytes<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    std::array::from_fn(|index| data.get(offset + index).copied().unwrap_or(index as u8))
}
