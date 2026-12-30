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
use std::future::Future as _;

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

/// The door's dispatch over one request: whatever does not decode reaches the
/// gateway for nothing and is refused, and what does is passed on once.
pub fn door(request: &[u8]) {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };

    use aether::key_negotiation::{
        decode_door_request, decode_door_response, CodeRequest, CodeResponse, DoorIdentity,
        DoorRequest, DoorResponse, EnrolmentAnswer, SignedAdmission,
    };

    #[derive(Default)]
    struct Closed {
        identities: AtomicUsize,
        admissions: AtomicUsize,
        codes: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::DoorHandler for Closed {
        async fn identity(&self) -> Option<DoorIdentity> {
            self.identities.fetch_add(1, Ordering::SeqCst);
            None
        }

        async fn admit(&self, _admission: SignedAdmission) -> Option<EnrolmentAnswer> {
            self.admissions.fetch_add(1, Ordering::SeqCst);
            None
        }

        async fn code(&self, _request: CodeRequest) -> Option<CodeResponse> {
            self.codes.fetch_add(1, Ordering::SeqCst);
            None
        }
    }

    let gateway = Closed::default();
    let mut answered = std::pin::pin!(crate::door::answer(request, &gateway));
    // This gateway never waits, so neither does the dispatch.
    let Poll::Ready(response) = answered
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("the dispatch waited on nothing");
    };
    assert_eq!(response, DoorResponse::Refused {});
    let calls = (
        gateway.identities.load(Ordering::SeqCst),
        gateway.admissions.load(Ordering::SeqCst),
        gateway.codes.load(Ordering::SeqCst),
    );
    match decode_door_request(request) {
        Ok(DoorRequest::Identity {}) => assert_eq!(calls, (1, 0, 0)),
        Ok(DoorRequest::Admit(_)) => assert_eq!(calls, (0, 1, 0)),
        Ok(DoorRequest::Code(_)) => assert_eq!(calls, (0, 0, 1)),
        Err(_) => assert_eq!(calls, (0, 0, 0)),
    }

    // The client reads the same bytes as a response: never a panic.
    let _ = decode_door_response(request);
}
