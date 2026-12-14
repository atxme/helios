#![no_main]

//! Drives the console door of Astra, the router the local console calls over
//! its Unix socket, with attacker-controlled bytes: one fresh authority per
//! input, and a short sequence of requests that shares it.
//!
//! The router is `astra::door::local::router`, built with the console
//! connector by `astra::fuzzing::door_router`. It serves one route, `POST
//! /door`, whose body is a `DoorRequest`; any other path is `404`, and any
//! other method on `/door` is `405`.
//!
//! # Layout
//!
//! Byte 0: the number of requests, `1 + (b % 3)`.
//!
//! Each request starts with one header byte `h`, then the body length as a
//! little-endian `u16`, bounded by what is left, then the body. The last
//! request takes all that is left, whatever its length field says.
//!
//! - `h & 0x80` sends `GET` instead of `POST`.
//! - `h & 0x40` sends the request to a path the router does not serve.
//! - `h & 0x20` omits `Content-Type`. The door reads the body as bytes, so no
//!   branch of the oracle depends on the header.
//!
//! # Oracle
//!
//! Per request, with the status `code` and the body it answered:
//!
//! 1. An unknown path is `404` whatever the method, and a wrong method on
//!    `/door` is `405`: axum answers both, as the router defines no fallback
//!    (`door/local.rs`, `router`).
//! 2. `POST /door` with a body longer than `MAX_DOOR_BODY_BYTES` is `413`
//!    (`DefaultBodyLimit` in `door/local.rs`, which is inclusive: a body of
//!    exactly the limit is read). A body within the limit is `400` if and only
//!    if `serde_json::from_slice::<DoorRequest>` fails on the bytes sent
//!    (`door` in `door/local.rs`); otherwise it is `200` or `422`. Never `500`.
//! 3. `413`, `400` and `422` carry a `DoorRefused { refusal }` whose sentence
//!    is not empty (`refused` in `door/local.rs`). `200` carries a
//!    `DoorOutcome`.
//! 4. A body that reads as `DoorRequest::VaultCopy { .. }` is `422` with the
//!    sentence of `DoorRefusal::NotAllowedHere`: the console connector may not
//!    ask for the vault copy (`allowed` and `door_within` in `door/mod.rs`).
//! 5. The `Content-Type` header is not a branch of the oracle, see above.
//!
//! `allowed` gives the reference of each action's connector row.

use std::{
    path::{Path, PathBuf},
    sync::LazyLock,
};

use astra::door::local::{DoorRefused, DOOR_ROUTE, MAX_DOOR_BODY_BYTES};
use astra::door::{DoorOutcome, DoorRefusal, DoorRequest};
use astra::fuzzing::door_router;
use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request},
    Router,
};
use tower::ServiceExt as _;

/// A path the router does not serve.
const UNKNOWN_PATH: &str = "/door/unknown";

/// Upper bound on the body the harness reads back.
const READ_LIMIT: usize = 1 << 20;

/// One request of the sequence, as its header byte and its body name it.
struct Planned {
    unknown: bool,
    wrong_method: bool,
    json: bool,
    body: Vec<u8>,
}

/// Consumes up to `count` bytes.
fn take_at_most<'a>(input: &mut &'a [u8], count: usize) -> &'a [u8] {
    let count = count.min(input.len());
    let (head, tail) = input.split_at(count);
    *input = tail;
    head
}

/// Consumes the little-endian `u16` body length, which is `0` when fewer than
/// two bytes are left.
fn take_length(input: &mut &[u8]) -> usize {
    take_at_most(input, 2)
        .iter()
        .rev()
        .fold(0, |length, &byte| (length << 8) | usize::from(byte))
}

/// Reads the next request of the sequence. `last` makes it take the rest.
fn plan(input: &mut &[u8], last: bool) -> Option<Planned> {
    let (&header, rest) = input.split_first()?;
    *input = rest;
    let length = take_length(input);
    let body = take_at_most(input, if last { usize::MAX } else { length }).to_vec();
    Some(Planned {
        unknown: header & 0x40 != 0,
        wrong_method: header & 0x80 != 0,
        json: header & 0x20 == 0,
        body,
    })
}

/// Checks one answer against the oracle of the module documentation.
fn check(planned: &Planned, code: u16, body: &[u8]) {
    if planned.unknown {
        assert_eq!(code, 404, "{UNKNOWN_PATH} answered {code}, not 404");
        return;
    }
    if planned.wrong_method {
        assert_eq!(code, 405, "GET {DOOR_ROUTE} answered {code}, not 405");
        return;
    }
    if planned.body.len() > MAX_DOOR_BODY_BYTES {
        assert_eq!(code, 413, "a body over the limit answered {code}, not 413");
        refusal_of(body);
        return;
    }
    match serde_json::from_slice::<DoorRequest>(&planned.body) {
        Err(error) => {
            assert_eq!(
                code, 400,
                "an unreadable body ({error}) answered {code}, not 400"
            );
            refusal_of(body);
        }
        Ok(request) => {
            assert!(
                code == 200 || code == 422,
                "{} answered {code}, outside 200 and 422",
                request.action()
            );
            if code == 200 {
                serde_json::from_slice::<DoorOutcome>(body)
                    .expect("a 200 answer reads back as DoorOutcome");
            } else {
                refusal_of(body);
            }
            if let DoorRequest::VaultCopy { .. } = request {
                assert_eq!(code, 422, "vault_copy answered {code}, not 422");
                let refused = refusal_of(body);
                assert_eq!(
                    refused,
                    DoorRefusal::NotAllowedHere.to_string(),
                    "vault_copy was not refused as not allowed here"
                );
            }
        }
    }
}

/// The sentence of a `DoorRefused` body, which must be a single non-empty field.
fn refusal_of(body: &[u8]) -> String {
    let refused: DoorRefused =
        serde_json::from_slice(body).expect("a refused answer reads back as DoorRefused");
    assert!(!refused.refusal.is_empty(), "the refusal sentence is empty");
    refused.refusal
}

/// One scratch directory per process, which `door_router` empties. It lives in
/// `/dev/shm` when the host has it, as the other Astra targets' do.
static STATE_DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    let name = format!("helios-fuzz-astra-door-{}", std::process::id());
    let shared = Path::new("/dev/shm").join(&name);
    // A pre-existing symlink at either candidate could redirect the wipe that
    // `door_router` performs, so such a path is never used.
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

/// Sends one planned request to `app`: the status and the body it answered.
async fn send(app: &Router, planned: &Planned) -> (u16, Vec<u8>) {
    let method = if planned.wrong_method {
        Method::GET
    } else {
        Method::POST
    };
    let path = if planned.unknown {
        UNKNOWN_PATH
    } else {
        DOOR_ROUTE
    };
    let mut builder = Request::builder().method(method).uri(path);
    if planned.json {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let request = builder
        .body(Body::from(planned.body.clone()))
        .expect("request is well-formed");
    let response = app.clone().oneshot(request).await.expect("infallible");
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), READ_LIMIT)
        .await
        .expect("bounded response is readable")
        .to_vec();
    (status, body)
}

async fn exercise(data: &[u8]) {
    let Some((&count, mut rest)) = data.split_first() else {
        return;
    };
    let count = 1 + usize::from(count % 3);
    let app = door_router(&STATE_DIR);
    for index in 0..count {
        let Some(planned) = plan(&mut rest, index + 1 == count) else {
            return;
        };
        let (code, body) = send(&app, &planned).await;
        check(&planned, code, &body);
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    helios_fuzz::block_on(exercise(data));
});
