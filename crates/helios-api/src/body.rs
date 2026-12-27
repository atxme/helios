//! JSON request bodies, rejected without repeating them.
//!
//! The rejection of [`axum::Json`] quotes values of the body, and bodies here
//! carry the gateway's private key and PSKs (D-101). The status code is the
//! one axum chose; the answer keeps the position and the field.

use axum::{
    extract::{rejection::JsonRejection, FromRequest, Request},
    http::StatusCode,
    Json,
};
use serde::de::DeserializeOwned;

/// [`axum::Json`] as an extractor, with a rejection that quotes no value.
pub struct SafeJson<T>(pub T);

impl<S, T> FromRequest<S> for SafeJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = (StatusCode, String);

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let path = request.uri().path().to_owned();
        Json::<T>::from_request(request, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|rejection| {
                journalled(&path)((rejection.status(), without_values(&rejection)))
            })
    }
}

/// Writes to the journal, before it is answered, the refusal of what `subject`
/// asked for (SRS-TUN-019). The line holds what the answer holds: no
/// secret of the body, at most an address or a name of the expected shape.
pub(crate) fn journalled(
    subject: &str,
) -> impl Fn((StatusCode, String)) -> (StatusCode, String) + '_ {
    move |(status, reason)| {
        tracing::warn!(%status, "{subject} refused: {reason}");
        (status, reason)
    }
}

/// Messages of `serde`, and of this program's deserializers, that name only
/// fields of the program.
const KEPT_MESSAGES: [&str; 4] = [
    "missing field `",
    "duplicate field `",
    "address_v6: ",
    "wg_address_v6: ",
];

fn without_values(rejection: &JsonRejection) -> String {
    let (kind, is_data) = match rejection {
        JsonRejection::JsonDataError(_) => (
            "Failed to deserialize the JSON body into the target type",
            true,
        ),
        JsonRejection::JsonSyntaxError(_) => ("Failed to parse the request body as JSON", false),
        // Fixed texts: no byte of the body.
        other => return other.body_text(),
    };
    let text = rejection.body_text();
    let detail = text
        .strip_prefix(kind)
        .and_then(|rest| rest.strip_prefix(": "))
        .unwrap_or_default();
    let mut answer = kind.to_string();
    let message = match detail.split_once(": ") {
        Some((path, message)) if is_path(path) => {
            answer.push_str(&format!(": {path}"));
            message
        }
        _ => detail,
    };
    if is_data && KEPT_MESSAGES.iter().any(|kept| message.starts_with(kept)) {
        let message = message
            .rsplit_once(" at line ")
            .map_or(message, |(message, _)| message);
        answer.push_str(&format!(": {message}"));
    }
    if let Some(position) = position(detail) {
        answer.push_str(position);
    }
    answer
}

/// A field path such as `peers[0].address`: the names of the program's fields
/// and indices. A key or a PSK has other characters or is longer.
fn is_path(path: &str) -> bool {
    path.split('.').all(|segment| {
        let name = segment.split('[').next().unwrap_or_default();
        (1..=40).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            && segment
                .bytes()
                .skip(name.len())
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'[' | b']'))
    })
}

/// The ` at line L column C` `serde_json` ends its message with.
fn position(detail: &str) -> Option<&str> {
    let suffix = detail.get(detail.rfind(" at line ")?..)?;
    let (line, column) = suffix.strip_prefix(" at line ")?.split_once(" column ")?;
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    (digits(line) && digits(column)).then_some(suffix)
}

/// What a journal says of a body a handler could not parse: the parser's
/// message quotes values of it, so only its kind and position are kept.
pub(crate) fn unreadable(error: &serde_json::Error) -> String {
    format!(
        "{:?} error at line {} column {}",
        error.classify(),
        error.line(),
        error.column()
    )
}
