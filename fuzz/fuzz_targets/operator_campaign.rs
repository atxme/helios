#![no_main]

//! Drives the campaign acceptance chain of the operator companion, without HTTP,
//! with attacker-controlled bytes: what an authority serves for an operation
//! (the operation view and the signer-request answer), then the encrypted vault
//! the signed request names.
//!
//! The chain is `astra_operator::fuzzing::accept_campaign`, which runs the
//! checks of `Origin::fetch` in the order the origin runs them, then the
//! verification of `operations::campaign`, and `accept_vault` for the vault
//! bytes. The honest authority is built once, by
//! `astra_operator::fuzzing::campaign_fixture`, and every input is judged
//! against it: its operation, its campaign, its signed request and its vault.
//!
//! # Layout
//!
//! Byte 0: the mode, `b0 & 3`. Byte 1: the clock, `now = fixture.now + b1 * 4`,
//! so the window runs from `NOW` to `NOW + 1020` and closes at `EXPIRES = NOW +
//! 300`. The rest is the payload.
//!
//! - Mode 0, raw: `[u16 LE n][view: n bytes][u16 LE m][answer: m bytes][vault:
//!   the rest]`. A length is bounded by what is left. An empty view is replaced
//!   by the genuine view, an empty answer by the genuine answer.
//! - Mode 1, graft: as mode 0, but when the answer reads as a JSON object its
//!   `signer_request` and `campaign` fields are replaced by the genuine ones.
//!   The campaign must be genuine for `Origin::accept` to reach the signature
//!   check, and its fingerprint is random per process, so the bytes cannot name
//!   it: the graft carries the answer's own fields (RP ID, origin, registry) past
//!   `Origin::accept` and the signature check, to the RP ID comparison. Mode 0 keeps the
//!   arbitrary campaigns.
//! - Mode 2, mutation: the genuine view and answer, with one mutation
//!   `k = payload[0] % 13`, material `payload[1]`, and the vault `payload[2..]`.
//!   The mutations are listed in [`mutate`]: each one changes a field the
//!   acceptance checks or a field the signature covers, and every replacement
//!   value differs from the genuine one.
//! - Mode 3, vault: the genuine view and answer, and the vault `payload`.
//!
//! # Oracle
//!
//! 1. The product never panics, whatever the bytes. Every refusal is an `Err`
//!    (`Origin::read_token`, `Origin::accept`, `handoff::verify_campaign_request`
//!    and `Origin::accept_vault` in `origin.rs` and `handoff.rs`).
//! 2. Every acceptance `r` is bound to the fixture:
//!    - `r.operation_id == fixture.operation_id` (`Origin::accept`, `origin.rs`);
//!    - `*r.campaign == fixture.campaign`, else the panic is "campaign
//!      substitution" (`Origin::accept`, which binds it to the signed request's
//!      fingerprint with `assert_unchanged`);
//!    - `r.signer_request` equals `fixture.signer_request` except for
//!      `astra_signature`, else the panic is "signer request substitution"
//!      (`Origin::accept`, and `AstraSignerRequest::verify` in
//!      `aether/src/certificates/status/signer.rs`, which checks the signature
//!      the signed fields carry);
//!    - `r.webauthn_rp_id == fixture.vault.rp_id` (`verify_campaign_request`,
//!      `handoff.rs`);
//!    - `now < r.signer_request.expires_at` (`AstraSignerRequest::verify`);
//!    - the view the bytes decode to, read as `SigningOperationView`, is in
//!      `AwaitingOperator` and carries its read token, and `r.result_token` is
//!      its `signer_result_token`, `r.vault_token` its `vault_token`
//!      (`Origin::read_token` and `Origin::accept`, `origin.rs`).
//! 3. In mode 2, the acceptance is exactly the genuine case: `k = 0` and
//!    `now < EXPIRES` is accepted, else the panic is "genuine campaign
//!    refused"; any `k != 0` is refused, whatever the clock; `now >= EXPIRES`
//!    is refused (`verify_campaign_request` and `AstraSignerRequest::verify`
//!    in `handoff.rs` and `status/signer.rs`).
//! 4. After any acceptance whose `vault_token` is present, `accept_vault(&r,
//!    coffre)` succeeds if and only if `Fingerprint::of(coffre)` matches
//!    `r.signer_request.encrypted_vault_fingerprint`, and then returns exactly
//!    `coffre` (`Origin::accept_vault`, `origin.rs`).

use aether::certificates::encoding::{Fingerprint, MlDsa87Signature};
use aether::certificates::transport::{SigningOperationState, SigningOperationView};
use astra_operator::fuzzing::{accept_campaign, accept_vault, campaign_fixture, CampaignFixture};
use astra_operator::origin::CampaignRequest;
use serde_json::{json, Value};
use std::sync::LazyLock;

/// The fixture is built once per process, with fresh keys: its campaign
/// fingerprint differs from one process to the next, so a seed cannot carry a
/// genuine non-empty answer. The genuine answer is reached by an empty answer
/// (`mode0_genuine`) or by mode 2 with `k = 0`.
static FIXTURE: LazyLock<CampaignFixture> = LazyLock::new(campaign_fixture);

/// Consumes up to `count` bytes.
fn take_at_most<'a>(input: &mut &'a [u8], count: usize) -> &'a [u8] {
    let count = count.min(input.len());
    let (head, tail) = input.split_at(count);
    *input = tail;
    head
}

/// Consumes a little-endian `u16` length, which is `0` when fewer than two
/// bytes are left.
fn take_length(input: &mut &[u8]) -> usize {
    match *take_at_most(input, 2) {
        [low, high] => usize::from(u16::from_le_bytes([low, high])),
        _ => 0,
    }
}

/// Consumes one length-prefixed field, bounded by what is left.
fn take_sized<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let length = take_length(input);
    take_at_most(input, length)
}

/// The hexadecimal form an identifier serializes to.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The acceptance `r` against the fixture, and the view it was read from.
fn check_acceptance(fixture: &CampaignFixture, r: &CampaignRequest, view: &[u8], now: u64) {
    assert_eq!(
        r.operation_id, fixture.operation_id,
        "the acceptance names another operation"
    );
    assert!(*r.campaign == fixture.campaign, "campaign substitution");

    let mut served = (*r.signer_request).clone();
    served.astra_signature = MlDsa87Signature::placeholder();
    let mut signed = fixture.signer_request.clone();
    signed.astra_signature = MlDsa87Signature::placeholder();
    assert!(served == signed, "signer request substitution");

    assert_eq!(
        r.webauthn_rp_id, fixture.vault.rp_id,
        "the acceptance names another relying party"
    );
    assert!(
        now < r.signer_request.expires_at,
        "an expired signed request was accepted"
    );

    let read: SigningOperationView =
        serde_json::from_slice(view).expect("an accepted view decodes");
    assert_eq!(
        read.state,
        SigningOperationState::AwaitingOperator,
        "an acceptance read a view not awaiting the operator"
    );
    assert!(
        read.signer_request_token.is_some(),
        "an acceptance read a view without its read token"
    );
    assert_eq!(
        read.signer_result_token.as_deref(),
        Some(r.result_token.as_str()),
        "the result token is not the one the view served"
    );
    assert_eq!(
        read.vault_token, r.vault_token,
        "the vault token is not the one the view served"
    );
}

fn check_vault(r: &CampaignRequest, vault: &[u8]) {
    if r.vault_token.is_none() {
        return;
    }
    let should_match =
        Fingerprint::of(vault).matches(&r.signer_request.encrypted_vault_fingerprint);
    match accept_vault(r, vault) {
        Ok(bytes) => {
            assert!(
                should_match,
                "a vault whose fingerprint is not the signed one was accepted"
            );
            assert_eq!(
                bytes.as_slice(),
                vault,
                "accept_vault did not return the bytes it was given"
            );
        }
        Err(_) => assert!(
            !should_match,
            "the vault the signed request names was refused"
        ),
    }
}

/// Replaces the signed request and the campaign of an answer by the genuine
/// ones, when the answer reads as a JSON object. Anything else is returned as it
/// was.
fn graft_genuine_campaign(fixture: &CampaignFixture, answer: &[u8]) -> Vec<u8> {
    let Ok(mut value) = serde_json::from_slice::<Value>(answer) else {
        return answer.to_vec();
    };
    let Some(object) = value.as_object_mut() else {
        return answer.to_vec();
    };
    object.insert(
        "signer_request".to_owned(),
        serde_json::to_value(&fixture.signer_request).expect("the signed request is JSON"),
    );
    object.insert("campaign".to_owned(), fixture.answer["campaign"].clone());
    serde_json::to_vec(&value).expect("the answer is JSON")
}

/// Mutation `k` of mode 2, applied to the genuine view and answer. Returns the
/// mutated view and answer as JSON values.
fn mutate(fixture: &CampaignFixture, k: u8, material: u8) -> (Value, Value) {
    let mut view = fixture.view.clone();
    let mut answer = fixture.answer.clone();
    // A replacement that is not the genuine value: the material shifts it by
    // `1..=254`, which is never a multiple of 256 or of any 16-bit wrap.
    let offset = 1 + u64::from(material) % 254;
    match k {
        0 => {}
        1 => {
            let mut bytes = *fixture.operation_id.as_bytes();
            bytes[usize::from(material) % bytes.len()] ^= material | 1;
            view["operation_id"] = json!(hex(&bytes));
        }
        2 => view["state"] = json!("approved"),
        3 => view["signer_request_token"] = Value::Null,
        4 => view["signer_result_token"] = Value::Null,
        5 => {
            view["campaign_fingerprint"] = json!(Fingerprint::of(&[material]).to_hex());
        }
        6 => {
            let campaign = &mut answer["campaign"];
            match material % 7 {
                0 => {
                    let text = campaign["server_name"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    campaign["server_name"] =
                        json!(format!("{text}{}", char::from(b'a' + material % 26)));
                }
                1 => {
                    let text = campaign["reason"].as_str().unwrap_or_default().to_owned();
                    campaign["reason"] =
                        json!(format!("{text}{}", char::from(b'a' + material % 26)));
                }
                2 => {
                    let text = campaign["requested_by"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    campaign["requested_by"] =
                        json!(format!("{text}{}", char::from(b'a' + material % 26)));
                }
                3 => {
                    let value = campaign["created_at"].as_u64().unwrap_or_default();
                    campaign["created_at"] = json!(value.wrapping_add(offset));
                }
                4 => {
                    let value = campaign["expires_at"].as_u64().unwrap_or_default();
                    campaign["expires_at"] = json!(value.wrapping_add(offset));
                }
                5 => {
                    // A `u8`: the shift wraps within it, so the field still
                    // decodes and the fingerprint is what refuses it.
                    let value = campaign["required_credentials"]
                        .as_u64()
                        .unwrap_or_default();
                    campaign["required_credentials"] = json!((value + offset) % 256);
                }
                _ => {
                    let value = campaign["format_version"].as_u64().unwrap_or_default();
                    campaign["format_version"] = json!(value.wrapping_add(offset));
                }
            }
        }
        7 => {
            let targets = answer["campaign"]["targets"]
                .as_array_mut()
                .expect("the genuine campaign lists its targets");
            // Two distinct targets: dropping one or reversing them both change
            // the order-sensitive fingerprint of the campaign.
            if material % 2 == 0 || targets.len() < 2 {
                targets.pop();
            } else {
                targets.reverse();
            }
        }
        8 => {
            let mut bytes = *fixture.operation_id.as_bytes();
            bytes[usize::from(material) % bytes.len()] ^= material | 1;
            answer["signer_request"]["operation_id"] = json!(hex(&bytes));
        }
        9 => {
            // The vault fingerprint is a signed field, and the signature is
            // kept: the signature check refuses it.
            answer["signer_request"]["encrypted_vault_fingerprint"] =
                json!(Fingerprint::of(&[material, 0x5a]).to_hex());
        }
        10 => answer["webauthn_rp_id"] = json!(format!("rp-{material}.invalid")),
        11 => {
            let mut bytes = fixture.signer_request.astra_signature.as_bytes().to_vec();
            let index = usize::from(material).wrapping_mul(17) % bytes.len();
            bytes[index] ^= material | 1;
            let signature = MlDsa87Signature::new(bytes).expect("same length as the genuine one");
            answer["signer_request"]["astra_signature"] = json!(signature.to_base64());
        }
        _ => view["unexpected_field"] = json!(material),
    }
    (view, answer)
}

fn exercise(data: &[u8]) {
    let [mode, clock, payload @ ..] = data else {
        return;
    };
    let fixture = &*FIXTURE;
    let now = fixture.now + u64::from(*clock) * 4;
    let expires = fixture.signer_request.expires_at;
    let genuine_view = serde_json::to_vec(&fixture.view).expect("the view is JSON");
    let genuine_answer = serde_json::to_vec(&fixture.answer).expect("the answer is JSON");

    let (view, answer, vault, mutation) = match mode & 3 {
        mode @ (0 | 1) => {
            let mut rest = payload;
            let view = take_sized(&mut rest);
            let answer = take_sized(&mut rest);
            let view = if view.is_empty() {
                genuine_view
            } else {
                view.to_vec()
            };
            let answer = if answer.is_empty() {
                genuine_answer
            } else if mode == 1 {
                graft_genuine_campaign(fixture, answer)
            } else {
                answer.to_vec()
            };
            (view, answer, rest.to_vec(), None)
        }
        2 => {
            let k = payload.first().copied().unwrap_or(0) % 13;
            let material = payload.get(1).copied().unwrap_or(0);
            let vault = payload.get(2..).unwrap_or(&[]).to_vec();
            let (view, answer) = mutate(fixture, k, material);
            (
                serde_json::to_vec(&view).expect("the view is JSON"),
                serde_json::to_vec(&answer).expect("the answer is JSON"),
                vault,
                Some(k),
            )
        }
        _ => (genuine_view, genuine_answer, payload.to_vec(), None),
    };

    let result = accept_campaign(fixture, &view, &answer, now);

    if let Some(k) = mutation {
        if k == 0 && now < expires {
            assert!(result.is_ok(), "genuine campaign refused");
        } else {
            assert!(
                result.is_err(),
                "mutation {k} accepted at {now}, window closing at {expires}"
            );
        }
    }

    if let Ok(request) = &result {
        assert!(now < expires, "a request past its window was accepted");
        check_acceptance(fixture, request, &view, now);
        check_vault(request, &vault);
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    exercise(data);
});
