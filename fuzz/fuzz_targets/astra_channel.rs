#![no_main]

//! Drives the private Astra channel router with a recording handler.
//!
//! Byte 0 selects the endpoint: its low six bits, `% 9`, pick one of the eight
//! routes or one unknown path. Bit `0x80` sends the wrong method to a known
//! route, and bit `0x40` moves the unknown path outside `INTERNAL_PREFIX`.
//! Byte 1 selects the answer the handler gives: `% 8` is `0` for `Ok` and
//! `1..=7` for the seven refusals. Bit `0x20` makes `peers` list one key, and
//! bit `0x40` oversizes a POST body. The rest is the POST body, or the
//! `<identity>` segment of the state route.

use std::sync::{Arc, Mutex};

use aether::certificates::{
    client::{ClientCertificateStageAuthorization, GatewayCertificateStageReceipt},
    encoding::WireGuardKey,
    revocation::EmergencyCertificateRevocation,
    transport::TrustUpdateRefusal,
};
use astra_channel::{
    router, AstraChannelHandler, AstraStageHandler, GatewayIdentityView,
    GatewayTransitionPublished, InternalRefusal, PeerCertificateStateView, PeerKeysView,
    RelayedStageCommit, TrustDistribution, DISTRIBUTION_PATH, GATEWAY_IDENTITY_PATH,
    GATEWAY_PUBLISHED_PATH, INTERNAL_PREFIX, MAX_INTERNAL_BODY_BYTES, PEERS_PATH, REVOKE_PATH,
    STAGE_COMMIT_PATH, STAGE_PATH,
};
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use tower::ServiceExt as _;

/// The seven refusals, in the order `answer % 8` selects them.
const REFUSALS: [TrustUpdateRefusal; 7] = [
    TrustUpdateRefusal::Protocol,
    TrustUpdateRefusal::Rejected,
    TrustUpdateRefusal::Unavailable,
    TrustUpdateRefusal::Throttled,
    TrustUpdateRefusal::Conflict,
    TrustUpdateRefusal::Stale,
    TrustUpdateRefusal::Internal,
];

/// Upper bound on the body the test reads back from a `200` response.
const READ_LIMIT: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endpoint {
    Stage,
    StageCommit,
    Revoke,
    PeerState,
    Peers,
    GatewayIdentity,
    Published,
    Distribution,
    Unknown,
}

impl Endpoint {
    fn from_selector(selector: u8) -> Self {
        match (selector & 0x3F) % 9 {
            0 => Self::Stage,
            1 => Self::StageCommit,
            2 => Self::Revoke,
            3 => Self::PeerState,
            4 => Self::Peers,
            5 => Self::GatewayIdentity,
            6 => Self::Published,
            7 => Self::Distribution,
            _ => Self::Unknown,
        }
    }

    fn method(self) -> Method {
        match self {
            Self::PeerState | Self::Peers | Self::GatewayIdentity => Method::GET,
            _ => Method::POST,
        }
    }

    fn is_post(self) -> bool {
        self.method() == Method::POST && self != Self::Unknown
    }

    /// The handler method the route must call, by name.
    fn handler_call(self) -> &'static str {
        match self {
            Self::Stage => "stage_from_astra",
            Self::StageCommit => "commit_recovery",
            Self::Revoke => "revoke",
            Self::PeerState => "peer_state",
            Self::Peers => "peer_keys",
            Self::GatewayIdentity => "gateway_identity",
            Self::Published => "gateway_transition_published",
            Self::Distribution => "distribute",
            Self::Unknown => "",
        }
    }

    /// Whether the route answers with an object rather than a status, so that
    /// `Ok` is not a reachable answer for it.
    fn answers_with_object(self) -> bool {
        matches!(self, Self::Stage | Self::PeerState | Self::GatewayIdentity)
    }
}

/// Records each handler call by method name. Answers with `refusal`, or with
/// success when it is `None`. `one_key` makes `peer_keys` list one key.
struct Recorder {
    refusal: Option<TrustUpdateRefusal>,
    one_key: bool,
    calls: Mutex<Vec<&'static str>>,
}

impl Recorder {
    fn record(&self, method: &'static str) {
        self.calls
            .lock()
            .expect("recorder lock is never poisoned")
            .push(method);
    }

    fn outcome(&self) -> Result<(), TrustUpdateRefusal> {
        self.refusal.map_or(Ok(()), Err)
    }
}

#[async_trait]
impl AstraStageHandler for Recorder {
    async fn stage_from_astra(
        &self,
        _authorization: Box<ClientCertificateStageAuthorization>,
    ) -> Result<Box<GatewayCertificateStageReceipt>, TrustUpdateRefusal> {
        self.record("stage_from_astra");
        Err(self.refusal.unwrap_or(TrustUpdateRefusal::Rejected))
    }
}

#[async_trait]
impl AstraChannelHandler for Recorder {
    async fn revoke(
        &self,
        _revocation: Box<EmergencyCertificateRevocation>,
    ) -> Result<(), TrustUpdateRefusal> {
        self.record("revoke");
        self.outcome()
    }

    async fn peer_state(
        &self,
        _identity: &WireGuardKey,
    ) -> Result<PeerCertificateStateView, TrustUpdateRefusal> {
        self.record("peer_state");
        Err(self.refusal.unwrap_or(TrustUpdateRefusal::Rejected))
    }

    async fn peer_keys(&self) -> Result<Vec<WireGuardKey>, TrustUpdateRefusal> {
        self.record("peer_keys");
        match self.refusal {
            None if self.one_key => Ok(vec![WireGuardKey::from_bytes([0x11; 32])]),
            None => Ok(Vec::new()),
            Some(refusal) => Err(refusal),
        }
    }

    async fn gateway_identity(&self) -> Result<GatewayIdentityView, TrustUpdateRefusal> {
        self.record("gateway_identity");
        Err(self.refusal.unwrap_or(TrustUpdateRefusal::Rejected))
    }

    async fn gateway_transition_published(
        &self,
        _published: GatewayTransitionPublished,
    ) -> Result<(), TrustUpdateRefusal> {
        self.record("gateway_transition_published");
        self.outcome()
    }

    async fn distribute(
        &self,
        _distribution: Box<TrustDistribution>,
    ) -> Result<(), TrustUpdateRefusal> {
        self.record("distribute");
        self.outcome()
    }

    async fn commit_recovery(
        &self,
        _relayed: Box<RelayedStageCommit>,
    ) -> Result<(), TrustUpdateRefusal> {
        self.record("commit_recovery");
        self.outcome()
    }
}

/// Whether the route's POST body reads as the type the route decodes.
///
/// The same bytes, the same type as the handler's `serde_json::from_slice`.
fn readable(endpoint: Endpoint, body: &[u8]) -> bool {
    match endpoint {
        Endpoint::Stage => {
            serde_json::from_slice::<ClientCertificateStageAuthorization>(body).is_ok()
        }
        Endpoint::StageCommit => serde_json::from_slice::<RelayedStageCommit>(body).is_ok(),
        Endpoint::Revoke => serde_json::from_slice::<EmergencyCertificateRevocation>(body).is_ok(),
        Endpoint::Published => serde_json::from_slice::<GatewayTransitionPublished>(body).is_ok(),
        Endpoint::Distribution => serde_json::from_slice::<TrustDistribution>(body).is_ok(),
        _ => unreachable!("only POST routes carry a body"),
    }
}

/// The status a route answers with when the handler gives `refusal`, or
/// `success` when it gives none.
fn expected_status(refusal: Option<TrustUpdateRefusal>, success: StatusCode) -> StatusCode {
    match refusal {
        None => success,
        Some(refusal) => InternalRefusal::from(refusal).status(),
    }
}

/// Percent-encodes every byte outside the unreserved set (RFC 3986 section
/// 2.3), so any byte string is one valid path segment.
fn percent_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 3);
    for &byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// A POST body longer than the limit: the input, repeated to `MAX + 1` bytes.
fn oversized(body: &[u8]) -> Vec<u8> {
    let filler: &[u8] = if body.is_empty() { b" " } else { body };
    filler
        .iter()
        .copied()
        .cycle()
        .take(MAX_INTERNAL_BODY_BYTES + 1)
        .collect()
}

async fn exercise(data: &[u8]) {
    let [selector, answer, body @ ..] = data else {
        return;
    };
    let endpoint = Endpoint::from_selector(*selector);
    let wrong_method = selector & 0x80 != 0 && endpoint != Endpoint::Unknown;
    let outside_prefix = selector & 0x40 != 0;
    let one_key = answer & 0x20 != 0;
    // The handler answers 413 to any POST body over the limit, not only to
    // the oversized ones the selector asks for.
    let oversize = endpoint.is_post()
        && !wrong_method
        && (answer & 0x40 != 0 || body.len() > MAX_INTERNAL_BODY_BYTES);

    let answer_refusal = match answer % 8 {
        0 => None,
        index => Some(REFUSALS[usize::from(index) - 1]),
    };
    // A route that must answer with an object cannot answer `Ok`: it refuses.
    let refusal = if endpoint.answers_with_object() {
        Some(answer_refusal.unwrap_or(TrustUpdateRefusal::Rejected))
    } else {
        answer_refusal
    };

    let recorder = Arc::new(Recorder {
        refusal,
        one_key,
        calls: Mutex::new(Vec::new()),
    });
    let app: Router = router(recorder.clone());

    let method = if wrong_method {
        match endpoint.method() {
            Method::GET => Method::POST,
            _ => Method::GET,
        }
    } else {
        endpoint.method()
    };

    // The state route's `STATE_ROUTE` is private to the crate; its literal
    // form is `{INTERNAL_PREFIX}state/{identity}`.
    let uri = match endpoint {
        Endpoint::Stage => STAGE_PATH.to_owned(),
        Endpoint::StageCommit => STAGE_COMMIT_PATH.to_owned(),
        Endpoint::Revoke => REVOKE_PATH.to_owned(),
        Endpoint::Published => GATEWAY_PUBLISHED_PATH.to_owned(),
        Endpoint::Distribution => DISTRIBUTION_PATH.to_owned(),
        Endpoint::Peers => PEERS_PATH.to_owned(),
        Endpoint::GatewayIdentity => GATEWAY_IDENTITY_PATH.to_owned(),
        Endpoint::PeerState => format!("{INTERNAL_PREFIX}state/{}", percent_encode(body)),
        Endpoint::Unknown => {
            let base = if outside_prefix { "/" } else { INTERNAL_PREFIX };
            format!("{base}x-{}", percent_encode(body))
        }
    };

    // An empty `<identity>` leaves no route to match, whatever the method.
    let unmatched =
        endpoint == Endpoint::Unknown || (endpoint == Endpoint::PeerState && body.is_empty());
    let (status, calls): (StatusCode, Vec<&'static str>) = if unmatched {
        (StatusCode::NOT_FOUND, Vec::new())
    } else if wrong_method {
        (StatusCode::METHOD_NOT_ALLOWED, Vec::new())
    } else {
        match endpoint {
            Endpoint::PeerState => {
                let parses = std::str::from_utf8(body)
                    .ok()
                    .and_then(|identity| WireGuardKey::parse(identity).ok())
                    .is_some();
                if parses {
                    (
                        expected_status(refusal, StatusCode::OK),
                        vec![endpoint.handler_call()],
                    )
                } else {
                    (StatusCode::BAD_REQUEST, Vec::new())
                }
            }
            Endpoint::Peers | Endpoint::GatewayIdentity => (
                expected_status(refusal, StatusCode::OK),
                vec![endpoint.handler_call()],
            ),
            _ if oversize => (StatusCode::PAYLOAD_TOO_LARGE, Vec::new()),
            _ if !readable(endpoint, body) => (StatusCode::BAD_REQUEST, Vec::new()),
            _ => (
                expected_status(refusal, StatusCode::NO_CONTENT),
                vec![endpoint.handler_call()],
            ),
        }
    };

    let sent: Vec<u8> = if method == Method::POST {
        if oversize {
            oversized(body)
        } else {
            body.to_vec()
        }
    } else {
        Vec::new()
    };
    let Ok(request) = Request::builder()
        .method(method.clone())
        .uri(uri.as_str())
        .body(Body::from(sent))
    else {
        return;
    };

    let response = app
        .oneshot(request)
        .await
        .expect("the axum router is infallible");
    let got = response.status();
    assert_eq!(
        got, status,
        "{endpoint:?} via {method} {uri} answered {got}, expected {status}"
    );
    let recorded = recorder
        .calls
        .lock()
        .expect("recorder lock is never poisoned")
        .clone();
    assert_eq!(
        recorded, calls,
        "{endpoint:?} via {method} {uri} called the wrong handler methods"
    );

    if endpoint == Endpoint::Peers && got == StatusCode::OK {
        let bytes = axum::body::to_bytes(response.into_body(), READ_LIMIT)
            .await
            .expect("a bounded peers response is readable");
        let view: PeerKeysView = serde_json::from_slice(&bytes)
            .expect("a 200 of the peers route reads back as PeerKeysView");
        assert_eq!(
            view.peers.len(),
            usize::from(one_key),
            "peers listed the wrong number of keys"
        );
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    helios_fuzz::block_on(exercise(data));
});
