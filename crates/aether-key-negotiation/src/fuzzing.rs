//! Offline exercise of the production v5 message types.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_in_result,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "test support: compiled only for tests or the `fuzzing` feature, which no shipped build enables"
)]

use aether::key_negotiation::MAX_KEY_NEGOTIATION_MESSAGE_BYTES;
use serde::{de::DeserializeOwned, Serialize};

use crate::framing::{ClientMessage, ServerMessage};

pub fn messages(data: &[u8]) {
    if data.is_empty() || data.len() > MAX_KEY_NEGOTIATION_MESSAGE_BYTES {
        return;
    }
    round_trip::<ClientMessage>(data);
    round_trip::<ServerMessage>(data);
}

fn round_trip<T: DeserializeOwned + Serialize>(data: &[u8]) {
    if let Ok(message) = serde_json::from_slice::<T>(data) {
        let encoded = serde_json::to_value(message).expect("decoded v5 message must serialize");
        let decoded: T =
            serde_json::from_value(encoded.clone()).expect("serialized v5 message must decode");
        assert!(serde_json::to_value(decoded).is_ok_and(|value| value == encoded));
    }
}
