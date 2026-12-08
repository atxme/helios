#![no_main]

//! Drives the public Astra origin, which is reachable without a tunnel, with
//! attacker-controlled bytes: one fresh authority per input.
//!
//! The router is `astra::service::router`, built by `astra::fuzzing::public_router`.
//!
//! Byte 0: `& 0x0F` selects the route (`% 14`: the thirteen routes of the public
//! router in the order of [`Route`], then one unknown path). `0x10` omits
//! `Content-Type`. `0x20` is the live-challenge mode of `status/query`. `0x40`
//! charges the source budget first. `0x80` sends the wrong method.
//! Byte 1: `0x80` selects an IPv6 source, `0x40` sends an `Authorization`
//! header whose token is the first bytes of the body. Byte 2: source material.
//! Byte 3: length of the path identifier, which the rest of the input begins
//! with. The body is what follows it (for routes without an identifier, the
//! whole rest).
//!
//! # Allowed statuses, per route (fresh service, no budget)
//!
//! Line references are to `crates/astra/src/service.rs`. The extractors of
//! axum 0.8 run before the handler: `Path` (non-UTF-8 identifier, 400),
//! `Json` (400 syntax, 413 over `MAX_REQUEST_BYTES`, 415 no JSON content type,
//! 422 data). Then the handler charges the source (`charge`, 429), and only
//! then reads the identifier.
//!
//! | Route | Method | Allowed | Reason |
//! | --- | --- | --- | --- |
//! | `/v1/status/challenge` | POST | 200, 429 | `status_challenge` 518; the body is never read |
//! | `/v1/status/query` | POST | 400, 403, 413, 415, 422, 429 | `status_query` 553: `Json` first; the challenge is unknown, so 403 (`Refused`, 569). A 200 would be an authentication bypass |
//! | `/v1/campaigns` | POST | 501 | `operator_credential_required` 660, no extractor, no charge: 501 whatever the body |
//! | `/v1/client-rotation/challenge` | POST | 200, 429 | the same handler as `/v1/status/challenge` |
//! | `/v1/client-rotation/recovery` | POST | 400, 403, 413, 415, 422, 429 | `open_recovery` 1193: `transcribe_peer` without a gateway channel is `UnknownPeer`, 403 (`renewal/request.rs:38`) |
//! | `/v1/client-rotation/recovery/{operation}` | GET | 400, 403, 404, 429 | `read_recovery` 1215: unknown id is `Refused` 403 |
//! | `…/{operation}/authorization` | POST | 400, 403, 413, 415, 422, 429 | `authorize_recovery` 1234: unknown operation, 403 |
//! | `…/{operation}/grant` | POST | 400, 403, 413, 415, 422, 429 | `grant_recovery` 1259: unknown operation, 403 |
//! | `…/{operation}/commit` | POST | 400, 403, 413, 415, 422, 429 | `commit_recovery` 1278: unknown operation, 403 |
//! | `/v1/operations/{operation}` | GET | 400, 403, 404, 429 | `signing_operation` 794: `Unknown` is `Refused`, 403 |
//! | `/v1/signer-requests/{operation}` | GET | 400, 403, 404, 429 | `signer_request` 833: no approval registry in the fixture, 403 |
//! | `/v1/vaults/{fingerprint}` | GET | 400, 403, 404, 429 | `encrypted_vault` 892: no operation awaits a vault, 403 |
//! | `/v1/signer-results/{operation}` | POST | 400, 403, 404, 413, 415, 422, 429 | `signer_result` 989: no approval registry, 403 |
//! | unknown | any | 404 | no route matches |
//!
//! The error bodies are `{"error": <Display of ServiceError>}`, mapped to
//! their status by `ServiceError::into_response` (`service.rs:114`). An
//! identifier that is empty and ends the path is a routing miss (404); before
//! `/authorization`, `/grant` or `/commit` it is a malformed identifier (403).
//! An identifier longer than `MAX_PATH_IDENTIFIER_BYTES` is refused as
//! `Protocol` (400) by `path_id` (684) and by the vault length check (900),
//! before parsing, as `an_oversized_path_identifier_is_refused_before_it_is_parsed`
//! documents. With the budget spent (`0x40`), the charge comes first, so the
//! answer is 429 (`Throttled`) instead, as the budget property below states.
//!
//! # Properties
//!
//! - no panic, and never a 500 (Review Focus 3): the status is in the allowed
//!   set of its route, and an error body maps to its status;
//! - a wrong method is 405, and an unknown path is 404; an empty identifier is 404;
//! - `/v1/campaigns` is always 501;
//! - a `200` of a challenge route reads back as `ChallengeResponse`; a `200` of
//!   `status/query` is a failure, and a `429` needs a spent budget;
//! - coarse refusal: for an ordinary identifier (non-empty, UTF-8, at most the
//!   ceiling), answered by a handler (a `ServiceError` body, not an extractor
//!   rejection), the same request replayed on a second fresh service with the
//!   identifier replaced by a well-formed unknown identifier gets the same
//!   status and body. On a bearer route without a valid bearer the comparison
//!   holds only for an identifier the route's own parser accepts: a refused one
//!   is answered 403 by `path_id` before the bearer is read, an accepted one 400
//!   by `bearer`.
//!   That format-only difference is documented, not asserted away;
//! - budget: when the source has spent `SOURCE_BUDGET` requests in the current
//!   window, every route that charges answers 429 unless its extractor refuses
//!   the body first. Routes without an extractor answer 429 exactly. The check
//!   runs only when the window did not change between the first charge and the
//!   request. Charging happens in every handler except `campaigns` (2) and the
//!   unknown route, so the budget applies to every other route;
//! - live challenge (`status/query`): the same source obtains a challenge which
//!   replaces the body's `astra_challenge` field. The request then stops at the
//!   certificate fingerprint check (service.rs:600), because the fixture derives
//!   the peer fingerprints itself and the input cannot match them, so ML-DSA
//!   verification is not reached.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::LazyLock,
};

use aether::certificates::encoding::{Fingerprint, Id16};
use astra::fuzzing::public_router;
use astra::service::{
    ChallengeResponse, ServiceError, BUDGET_WINDOW_SECS, MAX_PATH_IDENTIFIER_BYTES, SOURCE_BUDGET,
};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use tower::ServiceExt as _;

/// The public router's routes, in the order `byte0 & 0x0F` selects them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    StatusChallenge,
    StatusQuery,
    Campaigns,
    RotationChallenge,
    RotationOpen,
    RotationRead,
    RotationAuthorize,
    RotationGrant,
    RotationCommit,
    OperationRead,
    SignerRequestRead,
    VaultRead,
    SignerResultSubmit,
    Unknown,
}

const ROUTES: [Route; 14] = [
    Route::StatusChallenge,
    Route::StatusQuery,
    Route::Campaigns,
    Route::RotationChallenge,
    Route::RotationOpen,
    Route::RotationRead,
    Route::RotationAuthorize,
    Route::RotationGrant,
    Route::RotationCommit,
    Route::OperationRead,
    Route::SignerRequestRead,
    Route::VaultRead,
    Route::SignerResultSubmit,
    Route::Unknown,
];

/// What a route's identifier must parse as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IdentifierKind {
    /// `Id16`: 32 lowercase hexadecimal digits.
    Operation,
    /// `Fingerprint`: 64 lowercase hexadecimal digits.
    Fingerprint,
}

/// A well-formed identifier no fresh service has issued, for the coarse refusal.
const REFERENCE_OPERATION: &str = "0123456789abcdef0123456789abcdef";

/// The status codes a fresh service answers with, per route. See the module
/// documentation for the code references.
impl Route {
    fn method(self) -> Method {
        match self {
            Self::StatusChallenge
            | Self::StatusQuery
            | Self::Campaigns
            | Self::RotationChallenge
            | Self::RotationOpen
            | Self::RotationAuthorize
            | Self::RotationGrant
            | Self::RotationCommit
            | Self::SignerResultSubmit
            | Self::Unknown => Method::POST,
            Self::RotationRead
            | Self::OperationRead
            | Self::SignerRequestRead
            | Self::VaultRead => Method::GET,
        }
    }

    /// The path, with the identifier percent-encoded: any byte string is one segment.
    fn path(self, identifier: &[u8]) -> String {
        let segment = percent_encode(identifier);
        match self {
            Self::StatusChallenge => "/v1/status/challenge".into(),
            Self::StatusQuery => "/v1/status/query".into(),
            Self::Campaigns => "/v1/campaigns".into(),
            Self::RotationChallenge => "/v1/client-rotation/challenge".into(),
            Self::RotationOpen => "/v1/client-rotation/recovery".into(),
            Self::RotationRead => format!("/v1/client-rotation/recovery/{segment}"),
            Self::RotationAuthorize => {
                format!("/v1/client-rotation/recovery/{segment}/authorization")
            }
            Self::RotationGrant => format!("/v1/client-rotation/recovery/{segment}/grant"),
            Self::RotationCommit => format!("/v1/client-rotation/recovery/{segment}/commit"),
            Self::OperationRead => format!("/v1/operations/{segment}"),
            Self::SignerRequestRead => format!("/v1/signer-requests/{segment}"),
            Self::VaultRead => format!("/v1/vaults/{segment}"),
            Self::SignerResultSubmit => format!("/v1/signer-results/{segment}"),
            Self::Unknown => "/v1/unknown".into(),
        }
    }

    fn identifier_kind(self) -> Option<IdentifierKind> {
        match self {
            Self::RotationRead
            | Self::RotationAuthorize
            | Self::RotationGrant
            | Self::RotationCommit
            | Self::OperationRead
            | Self::SignerRequestRead
            | Self::SignerResultSubmit => Some(IdentifierKind::Operation),
            Self::VaultRead => Some(IdentifierKind::Fingerprint),
            _ => None,
        }
    }

    /// Whether the identifier ends the path. An empty identifier there leaves
    /// no segment, so routing misses (404). On the three suffixed routes the
    /// empty segment still matches `{operation}`, and it is a malformed
    /// identifier (403, `path_id`).
    fn identifier_ends_path(self) -> bool {
        matches!(
            self,
            Self::RotationRead
                | Self::OperationRead
                | Self::SignerRequestRead
                | Self::VaultRead
                | Self::SignerResultSubmit
        )
    }

    /// Whether the handler reads the `Authorization` header.
    fn reads_bearer(self) -> bool {
        matches!(
            self,
            Self::SignerRequestRead | Self::VaultRead | Self::SignerResultSubmit
        )
    }

    /// Whether the handler charges the source budget (every handler but `campaigns`).
    fn charges(self) -> bool {
        !matches!(self, Self::Campaigns | Self::Unknown)
    }

    /// Whether the route has no body extractor, so its status cannot come from the body.
    fn has_no_extractor(self) -> bool {
        matches!(
            self,
            Self::StatusChallenge | Self::RotationChallenge | Self::Campaigns
        )
    }

    fn allowed(self) -> &'static [u16] {
        match self {
            Self::StatusChallenge | Self::RotationChallenge => &[200, 429],
            // 200 is a failure: no fixture private key is available to the
            // input, so the status is never signed for it (see `exercise`).
            Self::StatusQuery => &[400, 403, 413, 415, 422, 429],
            Self::Campaigns => &[501],
            Self::RotationOpen => &[400, 403, 413, 415, 422, 429],
            Self::RotationRead
            | Self::OperationRead
            | Self::SignerRequestRead
            | Self::VaultRead => &[400, 403, 404, 429],
            Self::RotationAuthorize | Self::RotationGrant | Self::RotationCommit => {
                &[400, 403, 413, 415, 422, 429]
            }
            Self::SignerResultSubmit => &[400, 403, 404, 413, 415, 422, 429],
            Self::Unknown => &[404],
        }
    }
}

/// The rejections of axum's `Json` extractor.
const JSON_REJECTIONS: [u16; 4] = [400, 413, 415, 422];

/// The status `ServiceError` answers with (`service.rs:114`), for the message
/// of its error body. The messages come from the product's own type.
fn refusal_status(message: &str) -> Option<u16> {
    [
        (ServiceError::Protocol, 400),
        (ServiceError::Refused, 403),
        (ServiceError::Throttled, 429),
        (ServiceError::HeldBack, 409),
        (ServiceError::Stale, 412),
        (ServiceError::OperatorCredentialUnavailable, 501),
        (ServiceError::Internal, 500),
    ]
    .into_iter()
    .find(|(error, _)| error.to_string() == message)
    .map(|(_, status)| status)
}

/// Upper bound on the body the harness reads back.
const READ_LIMIT: usize = 1 << 20;

/// One scratch directory per process, which `public_router` empties. It lives
/// in `/dev/shm` when the host has it: every fixture build writes the registry,
/// and the fsyncs of a disk-backed directory dominate the run.
static STATE_DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    let name = format!("helios-fuzz-astra-public-{}", std::process::id());
    let shared = Path::new("/dev/shm").join(&name);
    // A pre-existing symlink at either candidate could redirect the wipe that
    // `public_router` performs, so such a path is never used.
    let is_link = |path: &Path| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
    };
    if Path::new("/dev/shm").is_dir() && !is_link(&shared) {
        shared
    } else {
        let fallback = std::env::temp_dir().join(&name);
        assert!(!is_link(&fallback), "refusing a symlinked state directory");
        fallback
    }
});

fn window() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
        / BUDGET_WINDOW_SECS
}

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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn source_from(selector: u8, octet: u8) -> IpAddr {
    if selector & 0x80 != 0 {
        IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0x0db8,
            0,
            0,
            u16::from(selector & 0x3F),
            u16::from(octet),
            0,
            1,
        ))
    } else {
        IpAddr::V4(Ipv4Addr::new(10, 0, selector & 0x3F, octet))
    }
}

/// One request, sent to `app` from `source`.
struct Sent {
    method: Method,
    uri: String,
    source: IpAddr,
    authorization: Option<String>,
    content_type: bool,
    body: Vec<u8>,
}

async fn send(app: &Router, request: &Sent) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(request.method.clone())
        .uri(request.uri.as_str());
    if request.content_type {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(token) = &request.authorization {
        builder = builder.header(header::AUTHORIZATION, token.as_str());
    }
    let body = if request.method == Method::POST {
        request.body.clone()
    } else {
        Vec::new()
    };
    let mut http = builder
        .body(Body::from(body))
        .expect("request is well-formed");
    http.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(request.source, 40_000)));
    let response = app.clone().oneshot(http).await.expect("infallible");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), READ_LIMIT)
        .await
        .expect("bounded response is readable");
    (status, bytes.to_vec())
}

/// The message of a handler error body `{"error": "..."}`, if the body is one.
fn error_message(body: &[u8]) -> Option<String> {
    let serde_json::Value::Object(fields) = serde_json::from_slice(body).ok()? else {
        return None;
    };
    if fields.len() != 1 {
        return None;
    }
    fields.get("error")?.as_str().map(str::to_owned)
}

/// Fetches a challenge from `app` for `source`, as the client would.
async fn challenge(app: &Router, source: IpAddr) -> [u8; 32] {
    let (status, body) = send(
        app,
        &Sent {
            method: Method::POST,
            uri: "/v1/status/challenge".into(),
            source,
            authorization: None,
            content_type: false,
            body: Vec::new(),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK, "a fresh challenge is answered 200");
    serde_json::from_slice::<ChallengeResponse>(&body)
        .expect("a 200 challenge reads back as ChallengeResponse")
        .astra_challenge
}

/// `body` with its `astra_challenge` field replaced by `challenge`, when it is an object.
fn with_live_challenge(body: &[u8], challenge: [u8; 32]) -> Vec<u8> {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(mut fields)) => {
            fields.insert("astra_challenge".into(), serde_json::json!(challenge));
            serde_json::to_vec(&serde_json::Value::Object(fields)).expect("JSON object encodes")
        }
        _ => body.to_vec(),
    }
}

async fn exercise(data: &[u8]) {
    let [selector, network, octet, length, rest @ ..] = data else {
        return;
    };
    let route = ROUTES[usize::from(selector & 0x0F) % ROUTES.len()];
    let wrong_method = selector & 0x80 != 0 && route != Route::Unknown;
    let content_type = selector & 0x10 == 0;
    let live = selector & 0x20 != 0 && route == Route::StatusQuery;
    let budget = selector & 0x40 != 0;
    let source = source_from(*network, *octet);

    let (identifier, body): (&[u8], &[u8]) = if route.identifier_kind().is_some() {
        rest.split_at(usize::from(*length).min(rest.len()))
    } else {
        (&[], rest)
    };
    let authorization = (network & 0x40 != 0 && route.reads_bearer())
        .then(|| format!("Bearer {}", hex(&body[..body.len().min(8)])));
    let bearer_valid = authorization.as_deref().is_some_and(|value| {
        value
            .strip_prefix("Bearer ")
            .is_some_and(|token| !token.trim().is_empty())
    });
    let method = if !wrong_method {
        route.method()
    } else if route.method() == Method::GET {
        Method::POST
    } else {
        Method::GET
    };
    let is_empty = identifier.is_empty() && route.identifier_kind().is_some();
    let missing = is_empty && route.identifier_ends_path();
    let non_utf8 = !identifier.is_empty() && std::str::from_utf8(identifier).is_err();
    let oversized = identifier.len() > MAX_PATH_IDENTIFIER_BYTES;
    let ordinary = !is_empty && !non_utf8 && !oversized;

    let app = public_router(&STATE_DIR);
    let window_before = window();
    let mut sent_body = body.to_vec();
    if live {
        let issued = challenge(&app, source).await;
        sent_body = with_live_challenge(body, issued);
    }
    if budget {
        // A live challenge already spent one request of the budget.
        for _ in 0..SOURCE_BUDGET - u32::from(live) {
            let (status, _) = send(
                &app,
                &Sent {
                    method: Method::POST,
                    uri: "/v1/status/challenge".into(),
                    source,
                    authorization: None,
                    content_type: false,
                    body: Vec::new(),
                },
            )
            .await;
            assert_eq!(status, StatusCode::OK, "the budget is spent, not exceeded");
        }
    }

    let request = Sent {
        method: method.clone(),
        uri: route.path(identifier),
        source,
        authorization: authorization.clone(),
        content_type,
        body: sent_body.clone(),
    };
    let (status, response) = send(&app, &request).await;
    let code = status.as_u16();
    let stable = window() == window_before;

    assert_ne!(code, 500, "{route:?} answered 500 to {:?}", request.uri);
    if wrong_method {
        assert!(
            missing || code == 405,
            "{route:?} via {method} answered {code}, expected 405"
        );
    }
    if missing || route == Route::Unknown {
        assert_eq!(
            code, 404,
            "{route:?} with a missing identifier or unknown path"
        );
    }
    if route == Route::Campaigns && !wrong_method {
        assert_eq!(code, 501, "/v1/campaigns is always 501");
    }
    if non_utf8 && !wrong_method {
        assert_eq!(code, 400, "a non-UTF-8 identifier is a path rejection");
    }
    assert!(
        route.allowed().contains(&code) || wrong_method && code == 405,
        "{route:?} via {method} {} answered {code}, outside {:?}",
        request.uri,
        route.allowed()
    );
    // Identifier routes list 404 for the empty identifier that ends the path;
    // any other identifier reaching a 404 would be a routing miss, not a refusal.
    assert!(
        route == Route::Unknown || code != 404 || missing,
        "{route:?} via {method} {} answered 404 to a present identifier",
        request.uri
    );

    let message = error_message(&response);
    if let Some(message) = &message {
        let Some(expected) = refusal_status(message) else {
            panic!("{route:?} answered an unknown error body: {message}");
        };
        assert_eq!(
            code, expected,
            "{route:?} error {message:?} has the wrong status"
        );
    }
    // With the budget spent the charge answers first (429), so the identifier
    // is not parsed and this refusal does not apply.
    if oversized && !wrong_method && !budget && message.is_some() {
        assert_eq!(
            message.as_deref(),
            Some("malformed request"),
            "an oversized identifier is refused before it is parsed"
        );
    }

    // Budget: a charging route must answer 429 once the budget is spent,
    // unless its extractor refuses the body first (which answers without a
    // handler error body).
    if budget && stable && route.charges() && !wrong_method && !missing && !non_utf8 {
        assert!(
            code == 429
                || (message.is_none()
                    && JSON_REJECTIONS.contains(&code)
                    && !route.has_no_extractor()),
            "{route:?} with the budget spent answered {code}, expected 429"
        );
        if route.has_no_extractor() {
            assert_eq!(code, 429, "{route:?} with the budget spent");
        }
    }

    // A 200 of the status query would be a signed status for a forged
    // proof: that is an authentication bypass, not a reading to validate.
    assert!(
        route != Route::StatusQuery || code != 200,
        "status/query answered 200 to an input: authentication bypass"
    );
    // 429 needs a spent budget: one or two requests never reach SOURCE_BUDGET.
    assert!(
        code != 429 || budget,
        "{route:?} answered 429 without a spent budget"
    );
    if code == 200 && !budget && matches!(route, Route::StatusChallenge | Route::RotationChallenge)
    {
        serde_json::from_slice::<ChallengeResponse>(&response)
            .expect("a 200 challenge reads back as ChallengeResponse");
    }

    // Coarse refusal: the same request on a second fresh service, with a
    // well-formed unknown identifier, answers the same status and body.
    // Only for a response that a handler produced: an extractor rejection
    // happens before the identifier is read, so it proves nothing about it.
    // On bearer routes without a valid bearer the comparison holds for a
    // identifier the route's parser accepts: a refused one is answered by `path_id`
    // before the bearer is read (signer_request, service.rs:841-842), and that
    // format-only difference is documented in the README row, not asserted.
    // "Accepted" is decided by the product's own parsers, the ones `path_id`
    // and `encrypted_vault` call, so the predicate cannot drift from them. An
    // all-zero operation id is refused by `Id16::new` like a malformed one.
    let parses = std::str::from_utf8(identifier).is_ok_and(|text| match route.identifier_kind() {
        Some(IdentifierKind::Operation) => Id16::parse_hex(text).is_ok(),
        Some(IdentifierKind::Fingerprint) => Fingerprint::parse_hex(text).is_ok(),
        None => false,
    });
    let coarse = !budget
        && ordinary
        && !wrong_method
        && message.is_some()
        && route.identifier_kind().is_some()
        && (!route.reads_bearer() || bearer_valid || parses);
    if coarse {
        let reference = match route.identifier_kind() {
            Some(IdentifierKind::Operation) => REFERENCE_OPERATION.to_owned(),
            Some(IdentifierKind::Fingerprint) => Fingerprint::of(b"reference").to_hex(),
            None => unreachable!("only identifier routes are compared"),
        };
        let second = public_router(&STATE_DIR);
        let replay = Sent {
            method,
            uri: route.path(reference.as_bytes()),
            source,
            authorization,
            content_type,
            body: sent_body,
        };
        let (reference_status, reference_body) = send(&second, &replay).await;
        assert_eq!(
            (code, response),
            (reference_status.as_u16(), reference_body),
            "{route:?}: an unknown identifier is not told apart from the reference one"
        );
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    helios_fuzz::block_on(exercise(data));
});
