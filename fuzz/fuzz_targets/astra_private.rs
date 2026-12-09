#![no_main]

//! Drives the private listener of Astra, the router the gateway calls from
//! inside the tunnel, with attacker-controlled bytes: one fresh authority per
//! input, and a short sequence of requests that shares it.
//!
//! The router is `astra::renewal::router::router`, built by
//! `astra::fuzzing::private_router`. It serves the three renewal routes, the
//! twelve operator routes, and a fallback that answers `404`.
//!
//! # Layout
//!
//! Byte 0: the number of requests, `1 + (b & 0x03)`.
//!
//! Each request starts with four header bytes `h0`..`h3`, then the path
//! identifier (only for the routes that take one), then the bearer selection
//! of `h1 & 0x80` (see below), then the body.
//!
//! - `h0 & 0x0F` selects the route, in the order of [`ROUTES`]: fifteen routes,
//!   and `15` for the unknown path `/v1/status/challenge`, which this listener
//!   does not serve.
//! - `h0 & 0x10` omits `Content-Type`. `h0 & 0x20` presents a minted token on
//!   the three routes that read a bearer: the `signer_request_token`,
//!   `vault_token` or `signer_result_token` of the last successful operation
//!   view, whose scope is the route's own. Each token is bound to the identifier
//!   it was minted for (the operation for the two signer tokens, the
//!   placeholder vault's fingerprint for the vault token).
//!   `h0 & 0x40` takes the live identifier: the `operation_id` of the last
//!   successful opening (for the routes with an operation identifier, when no
//!   opening succeeded, the identifier of the entry is used instead), or the
//!   fingerprint of the vault the fixture holds (for `vaults`). A live
//!   identifier reads no identifier bytes. `h0 & 0x80` sends `GET`.
//! - `h1 & 0x7F`: the length of the path identifier, in the bytes that follow
//!   the header, bounded by what is left.
//! - `h1 & 0x80` selects the bearer, after the identifier:
//!   - with a minted token of the route (`h0 & 0x20`), one selector byte `s`:
//!     `s & 0x01` clear presents a token of another scope, the `s >> 1`-th of
//!     the minted tokens of the other scopes (or, when there is none, the
//!     route's own token); `s & 0x01` set presents the route's own token with
//!     one byte XOR-ed by a non-zero mask, at the offset given by the next byte
//!     (then the mask byte). The bearer of a mutated token is never live;
//!   - otherwise, the forged token: `Bearer ` followed by the sixteen next bytes
//!     in lowercase hexadecimal.
//!   A minted token that is presented unmodified, on its own scope and its own
//!   identifier, is the only live one.
//! - `h2`, `h3`: the body length, little-endian `u16`, bounded by what is left.
//!   The last request takes all that is left.
//!
//! # Oracle
//!
//! Per request, with the status `code` and the body it answered:
//!
//! 1. The status is in the set the product's handlers produce for the route
//!   (see `allowed`), given its identifier and its body. Extractor rejections (`Json`,
//!   `Path`) are admitted on the routes whose body is read by a plain `Json`
//!   extractor (`400`, `413`, `415`, `422`); the routes that read their body
//!   as a `Result` answer any rejection as `400` (`ServiceError::Protocol`),
//!   and `vault-copy` keeps `413`. The renewal routes answer a status alone,
//!   so their `400` and `403` can come from the handler or from an extractor:
//!   both are admitted. `500` is admitted only where a handler produces it
//!   without a gateway channel: on `open` for `gateway_revocation`,
//!   `gateway_identity` and `chain_open`, on `gateway-identity/publish` and on
//!   `chain/next` and `chain/reopen`. A `500` anywhere else is a finding:
//!   `campaign.validate` (`crates/aether/src/certificates/status/campaign.rs:206`)
//!   fails only on invariants the door builds itself, so that path must not
//!   answer `500` to an input.
//!   An unknown path, an empty identifier at the end of the path, is `404`;
//!   a wrong method on a known route is `405`.
//! 2. A `200` on `signer-requests`, `vaults` or `signer-results` is a failure
//!   unless the request carried the live token: unmodified, of the route's own
//!   scope and minted for this identifier. Any other token (another scope's,
//!   a mutated one, a forged one, or one on another identifier) panics with
//!   `authentication bypass`. A `200` on `vaults` is the placeholder
//!   vault, as `application/octet-stream`.
//! 3. A refusal produced by a handler is `{"error": ServiceError::X.to_string()}`
//!   with the status of `X`; every `403` of an operator route with an
//!   identifier has the body of `ServiceError::Refused`. A `409` of `chain/*`
//!   may instead carry an `OperatorChainRefusal`, `{"message": ...}`.
//! 4. An `open` whose body is a JSON object with the action `issuer_request`,
//!   `pin_ca_tls` or `issuer_install` is never `200`: those are the console's
//!   own actions, which the tunnel may not ask for.
//! 5. An unknown path is `404` whatever the method.
//!
//! The admitted statuses are those the product's handlers produce: `operator.rs`
//! for the operator routes, `renewal/router.rs` for the renewal routes, and
//! `DoorRefusal::class` (`door/mod.rs`) for the refusals behind them. `allowed`
//! gives the reference of each route.

use std::{
    path::{Path, PathBuf},
    sync::LazyLock,
};

use aether::certificates::encoding::{Fingerprint, Id16};
use aether::certificates::transport::{OperatorOpenAction, OperatorOpened, SigningOperationView};
use astra::fuzzing::private_router;
use astra::service::ServiceError;
use astra_channel::{
    RelayedOperatorOpen, OPERATOR_CHAIN_ABANDON_ROUTE, OPERATOR_CHAIN_NEXT_ROUTE,
    OPERATOR_CHAIN_REOPEN_ROUTE, OPERATOR_GATEWAY_PUBLISH_ROUTE, OPERATOR_OPEN_ROUTE,
    OPERATOR_OPERATION_ROUTE, OPERATOR_PENDING_ROUTE, OPERATOR_SIGNER_REQUEST_ROUTE,
    OPERATOR_SIGNER_RESULT_ROUTE, OPERATOR_STATUS_ROUTE, OPERATOR_VAULT_COPY_ROUTE,
    OPERATOR_VAULT_ROUTE, ROTATION_OPERATION_ROUTE, ROTATION_REQUEST_PATH,
    TRUST_UPDATE_PREPARE_PATH,
};
use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request},
    Router,
};
use tower::ServiceExt as _;

/// The routes, in the order `h0 & 0x0F` selects them; the last one is unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    RotationRequest,
    RotationOperation,
    TrustUpdatePrepare,
    OperatorPending,
    OperatorStatus,
    OperatorOperation,
    OperatorSignerRequest,
    OperatorVault,
    OperatorSignerResult,
    OperatorOpen,
    OperatorVaultCopy,
    OperatorGatewayPublish,
    OperatorChainNext,
    OperatorChainReopen,
    OperatorChainAbandon,
    Unknown,
}

const ROUTES: [Route; 16] = [
    Route::RotationRequest,
    Route::RotationOperation,
    Route::TrustUpdatePrepare,
    Route::OperatorPending,
    Route::OperatorStatus,
    Route::OperatorOperation,
    Route::OperatorSignerRequest,
    Route::OperatorVault,
    Route::OperatorSignerResult,
    Route::OperatorOpen,
    Route::OperatorVaultCopy,
    Route::OperatorGatewayPublish,
    Route::OperatorChainNext,
    Route::OperatorChainReopen,
    Route::OperatorChainAbandon,
    Route::Unknown,
];

/// What a route's path identifier must parse as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IdentifierKind {
    /// `Id16`: 32 lowercase hexadecimal digits.
    Operation,
    /// `Fingerprint`: 64 lowercase hexadecimal digits.
    Fingerprint,
}

/// The vault the fixture holds, served by `vaults`.
const VAULT: &[u8] = b"placeholder encrypted vault";

/// The rejections of the plain `Json` extractor: `400`, `413`, `415` and `422`.
const EXTRACTOR: [u16; 4] = [400, 413, 415, 422];

/// What the renewal routes answer, as a status alone (`InternalRefusal`).
const RENEWAL: [u16; 7] = [200, 400, 403, 409, 412, 429, 503];

/// The path of the unknown route: a public route this listener does not serve.
const UNKNOWN_PATH: &str = "/v1/status/challenge";

/// The actions only the console may ask for; the tunnel's `open` never answers them `200`.
const CONSOLE_ACTIONS: [&str; 3] = ["issuer_request", "pin_ca_tls", "issuer_install"];

/// The openings whose gateway step answers `500` without a gateway channel.
const GATEWAY_OPENINGS: [OperatorOpenAction; 3] = [
    OperatorOpenAction::GatewayRevocation,
    OperatorOpenAction::GatewayIdentity,
    OperatorOpenAction::ChainOpen,
];

impl Route {
    fn template(self) -> &'static str {
        match self {
            Self::RotationRequest => ROTATION_REQUEST_PATH,
            Self::RotationOperation => ROTATION_OPERATION_ROUTE,
            Self::TrustUpdatePrepare => TRUST_UPDATE_PREPARE_PATH,
            Self::OperatorPending => OPERATOR_PENDING_ROUTE,
            Self::OperatorStatus => OPERATOR_STATUS_ROUTE,
            Self::OperatorOperation => OPERATOR_OPERATION_ROUTE,
            Self::OperatorSignerRequest => OPERATOR_SIGNER_REQUEST_ROUTE,
            Self::OperatorVault => OPERATOR_VAULT_ROUTE,
            Self::OperatorSignerResult => OPERATOR_SIGNER_RESULT_ROUTE,
            Self::OperatorOpen => OPERATOR_OPEN_ROUTE,
            Self::OperatorVaultCopy => OPERATOR_VAULT_COPY_ROUTE,
            Self::OperatorGatewayPublish => OPERATOR_GATEWAY_PUBLISH_ROUTE,
            Self::OperatorChainNext => OPERATOR_CHAIN_NEXT_ROUTE,
            Self::OperatorChainReopen => OPERATOR_CHAIN_REOPEN_ROUTE,
            Self::OperatorChainAbandon => OPERATOR_CHAIN_ABANDON_ROUTE,
            Self::Unknown => UNKNOWN_PATH,
        }
    }

    fn identifier_kind(self) -> Option<IdentifierKind> {
        match self {
            Self::RotationOperation
            | Self::OperatorOperation
            | Self::OperatorSignerRequest
            | Self::OperatorSignerResult => Some(IdentifierKind::Operation),
            Self::OperatorVault => Some(IdentifierKind::Fingerprint),
            _ => None,
        }
    }

    /// The path, with the identifier percent-encoded: any byte string is one segment.
    fn path(self, identifier: &[u8]) -> String {
        let segment = percent_encode(identifier);
        self.template()
            .replace("{operation}", &segment)
            .replace("{fingerprint}", &segment)
    }

    /// The operator routes whose identifier refusal is `Refused`.
    fn is_identified_operator(self) -> bool {
        matches!(
            self,
            Self::OperatorOperation
                | Self::OperatorSignerRequest
                | Self::OperatorVault
                | Self::OperatorSignerResult
        )
    }

    /// The routes that read the `Authorization` header.
    fn reads_bearer(self) -> bool {
        matches!(
            self,
            Self::OperatorSignerRequest | Self::OperatorVault | Self::OperatorSignerResult
        )
    }

    /// The scope of the token the route reads, if it reads one.
    fn scope(self) -> Option<Scope> {
        match self {
            Self::OperatorSignerRequest => Some(Scope::SignerRequest),
            Self::OperatorVault => Some(Scope::Vault),
            Self::OperatorSignerResult => Some(Scope::SignerResult),
            _ => None,
        }
    }

    /// The token minted for the route's own scope, from the last successful operation view.
    fn minted(self, live: &Live) -> Option<&Minted> {
        live.all().find(|minted| Some(minted.scope) == self.scope())
    }
}

/// The scope a minted token grants: one per bearer route.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    SignerRequest,
    Vault,
    SignerResult,
}

/// A capability token, its scope, and the path identifier it was minted for.
struct Minted {
    token: String,
    scope: Scope,
    identifier: String,
}

/// What the sequence has learned from its earlier answers.
#[derive(Default)]
struct Live {
    /// The `operation_id` of the last opening answered `200`.
    opened: Option<Id16>,
    /// Minted for the operation, so bound to its `operation_id`.
    signer_request: Option<Minted>,
    /// Minted for the operation's vault, so bound to the vault's fingerprint.
    vault: Option<Minted>,
    /// Minted for the operation, so bound to its `operation_id`.
    signer_result: Option<Minted>,
}

impl Live {
    /// Every token minted so far, whatever its scope.
    fn all(&self) -> impl Iterator<Item = &Minted> {
        [&self.signer_request, &self.vault, &self.signer_result]
            .into_iter()
            .flatten()
    }
}

/// One request, as its header and body name it.
struct Planned {
    route: Route,
    wrong_method: bool,
    json: bool,
    identifier: Vec<u8>,
    authorization: Option<String>,
    live_token: bool,
    uri: String,
    body: Vec<u8>,
}

/// Consumes `count` bytes, or `None` when fewer are left.
fn take<'a>(input: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    if input.len() < count {
        return None;
    }
    let (head, tail) = input.split_at(count);
    *input = tail;
    Some(head)
}

/// Consumes up to `count` bytes.
fn take_at_most<'a>(input: &mut &'a [u8], count: usize) -> &'a [u8] {
    let count = count.min(input.len());
    let (head, tail) = input.split_at(count);
    *input = tail;
    head
}

/// Reads the next request of the sequence, given what the sequence has learned so far.
fn plan(input: &mut &[u8], last: bool, live: &Live) -> Option<Planned> {
    let header = take(input, 4)?;
    let (h0, h1, h2, h3) = (header[0], header[1], header[2], header[3]);
    let route = ROUTES[usize::from(h0 & 0x0F)];

    let identifier = match route.identifier_kind() {
        None => Vec::new(),
        Some(kind) if h0 & 0x40 != 0 => match (kind, live.opened) {
            (IdentifierKind::Fingerprint, _) => Fingerprint::of(VAULT).to_hex().into_bytes(),
            (IdentifierKind::Operation, Some(opened)) => opened.to_string().into_bytes(),
            (IdentifierKind::Operation, None) => {
                take_at_most(input, usize::from(h1 & 0x7F)).to_vec()
            }
        },
        Some(_) => take_at_most(input, usize::from(h1 & 0x7F)).to_vec(),
    };

    let own = (h0 & 0x20 != 0).then(|| route.minted(live)).flatten();
    let (authorization, live_token) = match (own, h1 & 0x80 != 0) {
        // Own scope, unmodified: live only on the identifier it was minted for.
        (Some(own), false) => (
            Some(bearer(&own.token)),
            own.identifier.as_bytes() == identifier.as_slice(),
        ),
        (Some(own), true) => {
            let selector = take_at_most(input, 1).first().copied().unwrap_or(0);
            if selector & 0x01 == 0 {
                let others: Vec<&Minted> = live
                    .all()
                    .filter(|minted| Some(minted.scope) != route.scope())
                    .collect();
                match others.get(usize::from(selector >> 1) % others.len().max(1)) {
                    // Another scope's token: never live on this route.
                    Some(other) => (Some(bearer(&other.token)), false),
                    None => (
                        Some(bearer(&own.token)),
                        own.identifier.as_bytes() == identifier.as_slice(),
                    ),
                }
            } else {
                let operands = take_at_most(input, 2);
                let offset = operands.first().copied().unwrap_or(0);
                let mask = operands.get(1).copied().unwrap_or(0).max(1);
                // A mutated token is never live.
                (Some(bearer(&mutate(&own.token, offset, mask))), false)
            }
        }
        (None, true) => (Some(bearer(&hex(take_at_most(input, 16)))), false),
        (None, false) => (None, false),
    };

    let body = if last {
        let rest = input.to_vec();
        *input = &[];
        rest
    } else {
        take_at_most(input, usize::from(u16::from_le_bytes([h2, h3]))).to_vec()
    };

    let uri = route.path(&identifier);
    Some(Planned {
        route,
        wrong_method: h0 & 0x80 != 0,
        json: h0 & 0x10 == 0,
        identifier,
        authorization,
        live_token,
        uri,
        body,
    })
}

/// The statuses this request may get, by route, as the product's handlers produce them.
///
/// References: `operator.rs` for the operator routes and `renewal/router.rs` for
/// the renewal routes; the refusal classes are `DoorRefusal::class`
/// (`door/mod.rs:544-584`).
fn allowed(planned: &Planned) -> Vec<u16> {
    let route = planned.route;
    if route == Route::Unknown {
        return vec![404];
    }
    // The identifier is missing: the path does not match, whatever the method.
    if route.identifier_kind().is_some() && planned.identifier.is_empty() {
        return vec![404];
    }
    if planned.wrong_method {
        return vec![405];
    }
    // A non-UTF-8 identifier is refused by `Path` before the body is read.
    if route.identifier_kind().is_some() && std::str::from_utf8(&planned.identifier).is_err() {
        return vec![400];
    }
    let with =
        |base: &[u16], extra: &[u16]| -> Vec<u16> { base.iter().chain(extra).copied().collect() };
    match route {
        Route::RotationRequest | Route::RotationOperation | Route::TrustUpdatePrepare => {
            with(&RENEWAL, &EXTRACTOR)
        }
        Route::OperatorPending | Route::OperatorStatus => with(&[200], &EXTRACTOR),
        Route::OperatorOperation => with(&[200, 403], &EXTRACTOR),
        // The three bearer routes produce only `Protocol` (`bearer`, service.rs:670-677,
        // and the handler's own check in `operator.rs`), `Refused` (`authenticate`,
        // service.rs:785, and the identifier and lookup refusals of
        // `operator_signer_request` 849-884, `operator_encrypted_vault` 915-967 and
        // `operator_signer_result` 1022-1183) and `Internal`, which is excluded:
        // `not_written` (service.rs:1011) and the task failures are findings.
        Route::OperatorSignerRequest | Route::OperatorVault | Route::OperatorSignerResult => {
            with(&[200, 400, 403], &EXTRACTOR)
        }
        // `open` reads its body as a `Result`: every rejection is `Protocol`.
        // 409 is not a class of `DoorRefusal::class`: `AlreadyOpen` is `Refused`.
        // 429 is `Store(Full)`, `Throttled`. A `500` is admitted only for the
        // three gateway openings; anywhere else it is a finding.
        Route::OperatorOpen => {
            let mut statuses = vec![200, 400, 403, 429];
            if let Ok(relayed) = serde_json::from_slice::<RelayedOperatorOpen>(&planned.body) {
                if GATEWAY_OPENINGS.contains(&relayed.request.action) {
                    statuses.push(500);
                }
            }
            statuses
        }
        Route::OperatorVaultCopy => vec![200, 400, 403, 409, 412, 413],
        Route::OperatorGatewayPublish => vec![200, 400, 403, 500],
        // Both open campaigns: `Store(Full)` is `Throttled`, 429 (`door/mod.rs:576`).
        Route::OperatorChainNext | Route::OperatorChainReopen => {
            with(&[200, 400, 403, 409, 429, 500], &EXTRACTOR)
        }
        // Abandon (`operator.rs` chain_abandon): success is 204, every refusal
        // of `DoorRefusal::class` that the route can meet is `Refused`, 403.
        // A join failure answers `Internal`, which is a finding, not admitted.
        Route::OperatorChainAbandon => with(&[204, 403], &EXTRACTOR),
        Route::Unknown => vec![404],
    }
}

/// The message of a handler error body `{"error": "..."}`, if the body is one.
fn error_message(body: &[u8]) -> Option<String> {
    let serde_json::Value::Object(fields) =
        serde_json::from_slice::<serde_json::Value>(body).ok()?
    else {
        return None;
    };
    if fields.len() != 1 {
        return None;
    }
    fields.get("error")?.as_str().map(str::to_owned)
}

/// Whether the body is an `OperatorChainRefusal`, `{"message": "..."}`.
fn is_chain_refusal(body: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice::<serde_json::Value>(body)
    else {
        return false;
    };
    fields.len() == 1
        && fields
            .get("message")
            .is_some_and(serde_json::Value::is_string)
}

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

/// Checks one answer against the oracle of the module documentation.
fn check(planned: &Planned, code: u16, content_type: Option<&str>, body: &[u8]) {
    let route = planned.route;
    let statuses = allowed(planned);
    assert!(
        statuses.contains(&code),
        "{route:?} via {} {} answered {code}, outside {statuses:?}",
        if planned.wrong_method { "GET" } else { "POST" },
        planned.uri
    );

    if code != 200 {
        if let Some(message) = error_message(body) {
            let expected = refusal_status(&message)
                .unwrap_or_else(|| panic!("{route:?} answered an unknown error body: {message}"));
            assert_eq!(
                code, expected,
                "{route:?} error {message:?} has the wrong status"
            );
        }
        if code == 403 && route.is_identified_operator() {
            assert_eq!(
                error_message(body).as_deref(),
                Some(ServiceError::Refused.to_string().as_str()),
                "{route:?} refused an identifier with a body other than Refused"
            );
        }
        let chain = matches!(route, Route::OperatorChainNext | Route::OperatorChainReopen);
        if code == 409 && chain && error_message(body).is_none() {
            assert!(
                is_chain_refusal(body),
                "{route:?} answered 409 with a body that is neither an error nor a chain refusal"
            );
        }
    }

    if code == 200 {
        if route.reads_bearer() {
            assert!(
                planned.live_token,
                "authentication bypass: {route:?} answered 200 to a token the service did not \
                 issue for this sequence"
            );
        }
        if route == Route::OperatorVault {
            assert_eq!(
                body, VAULT,
                "vaults answered something other than the vault"
            );
            assert_eq!(
                content_type,
                Some("application/octet-stream"),
                "vaults answered without the octet-stream content type"
            );
        }
    }

    // A console action, sent as an opening, is refused whatever its other fields.
    if route == Route::OperatorOpen {
        if let Ok(serde_json::Value::Object(fields)) =
            serde_json::from_slice::<serde_json::Value>(&planned.body)
        {
            let action = fields
                .get("request")
                .and_then(|request| request.get("action"))
                .and_then(serde_json::Value::as_str);
            if let Some(action) = action.filter(|action| CONSOLE_ACTIONS.contains(action)) {
                assert_ne!(
                    code, 200,
                    "open answered 200 to the console action {action}"
                );
            }
        }
    }
}

/// Keeps what a successful answer makes live for the rest of the sequence.
fn learn(live: &mut Live, planned: &Planned, code: u16, body: &[u8]) {
    if code != 200 {
        return;
    }
    match planned.route {
        Route::OperatorOpen => {
            let opened: OperatorOpened =
                serde_json::from_slice(body).expect("a 200 opening reads back as OperatorOpened");
            live.opened = Some(opened.operation_id);
        }
        Route::OperatorOperation => {
            let view: SigningOperationView = serde_json::from_slice(body)
                .expect("a 200 operation reads back as SigningOperationView");
            let operation = view.operation_id.to_string();
            if let Some(token) = view.signer_request_token {
                live.signer_request = Some(Minted {
                    token,
                    scope: Scope::SignerRequest,
                    identifier: operation.clone(),
                });
            }
            if let Some(token) = view.vault_token {
                live.vault = Some(Minted {
                    token,
                    scope: Scope::Vault,
                    identifier: Fingerprint::of(VAULT).to_hex(),
                });
            }
            if let Some(token) = view.signer_result_token {
                live.signer_result = Some(Minted {
                    token,
                    scope: Scope::SignerResult,
                    identifier: operation,
                });
            }
        }
        _ => {}
    }
}

/// Upper bound on the body the harness reads back.
const READ_LIMIT: usize = 1 << 20;

/// One scratch directory per process, which `private_router` empties. It lives
/// in `/dev/shm` when the host has it, as the public target's does.
static STATE_DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    let name = format!("helios-fuzz-astra-private-{}", std::process::id());
    let shared = Path::new("/dev/shm").join(&name);
    // A pre-existing symlink at either candidate could redirect the wipe that
    // `private_router` performs, so such a path is never used.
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

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// `token` with one byte XOR-ed by the non-zero `mask`, at `offset` modulo its length.
///
/// A result outside visible ASCII would not be a header value, so it is
/// replaced by `#` or `%`: still a different byte, still visible.
fn mutate(token: &str, offset: u8, mask: u8) -> String {
    let mut bytes = token.as_bytes().to_vec();
    let index = usize::from(offset) % bytes.len().max(1);
    if let Some(byte) = bytes.get_mut(index) {
        let original = *byte;
        let flipped = original ^ mask;
        *byte = if (0x21..=0x7E).contains(&flipped) {
            flipped
        } else if original == b'#' {
            b'%'
        } else {
            b'#'
        };
    }
    String::from_utf8(bytes).expect("a mutated ASCII token stays ASCII")
}

/// Sends one planned request to `app`: the status, the content type and the body.
async fn send(app: &Router, planned: &Planned) -> (u16, Option<String>, Vec<u8>) {
    let method = if planned.wrong_method {
        Method::GET
    } else {
        Method::POST
    };
    let mut builder = Request::builder().method(method).uri(planned.uri.as_str());
    if planned.json {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(authorization) = &planned.authorization {
        builder = builder.header(header::AUTHORIZATION, authorization.as_str());
    }
    let request = builder
        .body(Body::from(planned.body.clone()))
        .expect("request is well-formed");
    let response = app.clone().oneshot(request).await.expect("infallible");
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = to_bytes(response.into_body(), READ_LIMIT)
        .await
        .expect("bounded response is readable")
        .to_vec();
    (status, content_type, body)
}

async fn exercise(data: &[u8]) {
    let Some((&count, mut rest)) = data.split_first() else {
        return;
    };
    let count = 1 + usize::from(count & 0x03);
    let app = private_router(&STATE_DIR);
    let mut live = Live::default();
    for index in 0..count {
        let Some(planned) = plan(&mut rest, index + 1 == count, &live) else {
            return;
        };
        let (code, content_type, body) = send(&app, &planned).await;
        check(&planned, code, content_type.as_deref(), &body);
        learn(&mut live, &planned, code, &body);
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    helios_fuzz::block_on(exercise(data));
});
