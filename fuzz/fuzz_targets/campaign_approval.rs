#![no_main]

//! Drives the approvals of a rotation campaign, with attacker-controlled bytes,
//! against the genuine approvals `astra_operator::fuzzing::approval_fixture`
//! builds once per process: the authority campaign approved by two security
//! keys, and the client campaign approved by one, with the evidence an Astra
//! consumer receives. Every acceptance is judged against those campaigns, and
//! the mutations of the genuine approvals are verified the same way.
//!
//! # Layout
//!
//! Byte 0: the mode `b0 & 3`. Byte 1: the clock, `now = fixture.now + b1 * 4`,
//! which runs past `EXPIRES` for the upper part of the range. The rest is the
//! payload.
//!
//! - Mode 0, raw approval (Astra): the payload is decoded as a `CampaignApproval`
//!   and checked by `verify_authority`.
//! - Mode 1, grafted approval (Astra): the payload is decoded as a
//!   `CampaignApproval`. Its `campaign_id` and `campaign_fingerprint` become
//!   those of the authority campaign, which is built per process, so no seed can
//!   name them. Each approval whose `credential_id` is one of the fixture keys
//!   receives an assertion signed by that key over its own `clientDataJSON`,
//!   where every occurrence of the bytes `CHALLENGE` is first replaced by the
//!   base64url, without padding, of the authority campaign's fingerprint. Its
//!   two fingerprints are recomputed. Then `verify_authority`. Approvals naming
//!   no fixture key are left as decoded.
//! - Mode 2, mutation of the genuine authority approval: `k = payload[0] % 14`,
//!   material `payload[1]` (0 when absent). `0` none; `1` the second approval
//!   replaced by the first; `2` one approval removed; `3` a third approval added
//!   (`credential_assertion(2, ..)`); `4` `required_credentials = 1` and a single
//!   approval; `5` one byte of `campaign_id` inverted; `6`
//!   `campaign_fingerprint = Fingerprint::of(&[material])`; `7` the
//!   `credential_fingerprint` of approval `material % 2` replaced; `8` the
//!   `assertion_fingerprint` of approval `material % 2` replaced; `9` approval 0
//!   keeps the assertion of key 0 but takes the identifier and the row
//!   fingerprint of key 2; `10` approval `material % 2` signed again by its key
//!   over `Fingerprint::of(&[material, 1])`, fingerprints recomputed; `11` the
//!   order of the approvals reversed; `12` `approved_at` changed by
//!   `1 + material`; `13` approval `material % 2` replaced by
//!   `credential_assertion(2, campaign)`.
//! - Mode 3, mutation of the genuine client evidence (consumer): `k = payload[0]
//!   % 10`, material `payload[1]`. `0` none; `1` the row of key 0 carries the
//!   `credential_public_key` of key 1, not re-signed, and approval 0's row
//!   fingerprint is recomputed; `2` `webauthn_origin = "https://other-<material>.test"`;
//!   `3` `webauthn_origin = "https://sub.astra.helios.test"`; `4` the campaign is
//!   the authority campaign and the approval is its genuine approval; `5`
//!   `policy_fingerprint = Fingerprint::of(&[material])`; `6` one byte of the
//!   campaign's `trust_domain_id` inverted; `7` the target's `identity_key` is
//!   `[0x45; 32]`, and the mutated campaign is approved again by key 0 (so only the
//!   coverage of the client refuses it); `8` the approval is the genuine authority
//!   approval, the client campaign kept; `9` the row of key 0 removed from the
//!   registry.
//!
//! # Oracle
//!
//! 1. The product never panics, whatever the bytes. Every refusal is an `Err`.
//! 2. Every acceptance of modes 0 to 2 is checked: it carries
//!    `required_credentials` approvals of the authority campaign; its
//!    `campaign_id` and `campaign_fingerprint` are the campaign's; its
//!    credential identifiers are distinct, each one a row of the registry in
//!    the `Active` state, with `credential_fingerprint` equal to that row's
//!    fingerprint and `assertion_fingerprint` equal to the assertion's; each
//!    `clientDataJSON` reads as JSON, as an object or as an array of its three
//!    fields read by position as the verifier reads them, with
//!    `type == "webauthn.get"`, the fixture origin, and a challenge that decodes,
//!    as base64url without padding, to the authority campaign's fingerprint; and
//!    `now < expires_at`.
//! 3. Mode 2: the genuine approval, `k` in `{0, 11, 12, 13}`, is accepted when
//!    `now < EXPIRES` (the message "genuine approval refused" otherwise); any
//!    other `k`, or `now >= EXPIRES`, is refused (the message "mutation <k>
//!    accepted" otherwise).
//! 4. Mode 3: the genuine evidence, `k = 0`, is accepted when `now < EXPIRES`
//!    (the message "genuine evidence refused" otherwise); any other `k`, or
//!    `now >= EXPIRES`, is refused (the message "evidence mutation <k> accepted"
//!    otherwise).

use aether::certificates::approval::CredentialState;
use aether::certificates::encoding::{Fingerprint, Id16, WireGuardKey};
use aether::certificates::status::CampaignApproval;
use astra_operator::fuzzing::{approval_fixture, ApprovalFixture, FIXTURE_ORIGIN};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;

thread_local! {
    /// The genuine approvals, built once per process: libFuzzer runs the target
    /// on one thread, and the fixture holds `Cell`s, so it is not `Sync`.
    static FIXTURE: ApprovalFixture = approval_fixture();
}

/// The number of simulated keys the fixture enrolls.
const KEYS: usize = 3;

/// Replaces every occurrence of `from` in `bytes` by `to`.
fn replace_all(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some(position) = rest.windows(from.len()).position(|window| window == from) {
        out.extend_from_slice(&rest[..position]);
        out.extend_from_slice(to);
        rest = &rest[position + from.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// The acceptance checks of one `clientDataJSON` for `webauthn.get`.
fn check_client_data(client_data: &[u8], challenge: &Fingerprint) {
    let value: Value =
        serde_json::from_slice(client_data).expect("an accepted client data is JSON");
    // The verifier's `ClientData` is a serde-derived struct, which also reads a
    // JSON array of exactly its three fields, by position (`type`, `challenge`,
    // `origin`). The array is judged like the object.
    let (kind, challenge_value, origin) = match &value {
        Value::Array(fields) => {
            assert_eq!(
                fields.len(),
                3,
                "an accepted client data array has three fields"
            );
            (&fields[0], &fields[1], &fields[2])
        }
        _ => (&value["type"], &value["challenge"], &value["origin"]),
    };
    assert_eq!(
        *kind, "webauthn.get",
        "an accepted type is not webauthn.get"
    );
    assert_eq!(
        *origin, FIXTURE_ORIGIN,
        "an accepted origin is not the expected one"
    );
    let challenge_text = challenge_value
        .as_str()
        .expect("an accepted challenge is a string");
    let decoded = URL_SAFE_NO_PAD
        .decode(challenge_text)
        .expect("an accepted challenge decodes as base64url without padding");
    assert_eq!(
        decoded.as_slice(),
        challenge.as_bytes(),
        "an accepted challenge is not the authority campaign's fingerprint"
    );
}

/// The oracle of an accepted authority approval (item 2).
fn check_accepted(fixture: &ApprovalFixture, approval: &CampaignApproval, now: u64) {
    let campaign = &fixture.authority_campaign;
    assert_eq!(
        approval.approvals.len(),
        usize::from(campaign.required_credentials),
        "an accepted approval carries the wrong number of credentials"
    );
    assert_eq!(
        approval.campaign_id, campaign.campaign_id,
        "an accepted approval names another campaign"
    );
    assert!(
        approval.campaign_fingerprint == campaign.fingerprint(),
        "an accepted approval names another campaign fingerprint"
    );
    let challenge = campaign.fingerprint();
    for (index, credential) in approval.approvals.iter().enumerate() {
        assert!(
            !approval.approvals[..index]
                .iter()
                .any(|earlier| earlier.credential_id == credential.credential_id),
            "an accepted approval repeats a credential"
        );
        let binding = fixture
            .registry
            .binding(&credential.credential_id)
            .expect("an accepted credential is a registry row");
        assert!(
            binding.state == CredentialState::Active,
            "an accepted credential is not active"
        );
        assert!(
            credential.credential_fingerprint == binding.fingerprint(),
            "an accepted credential fingerprint is not the row's"
        );
        assert!(
            credential.assertion_fingerprint == credential.assertion.fingerprint(),
            "an accepted assertion fingerprint is not the assertion's"
        );
        check_client_data(&credential.assertion.client_data_json, &challenge);
    }
    assert!(
        now < campaign.expires_at,
        "an approval past the expiry of its campaign was accepted"
    );
}

/// Mode 0: the payload as a raw approval.
fn mode_raw(fixture: &ApprovalFixture, charge: &[u8], now: u64) {
    let Ok(approval) = serde_json::from_slice::<CampaignApproval>(charge) else {
        return;
    };
    if fixture.verify_authority(&approval, now).is_ok() {
        check_accepted(fixture, &approval, now);
    }
}

/// Mode 1: the payload as an approval, grafted onto the authority campaign.
fn mode_grafted(fixture: &ApprovalFixture, charge: &[u8], now: u64) {
    let Ok(mut approval) = serde_json::from_slice::<CampaignApproval>(charge) else {
        return;
    };
    let campaign = &fixture.authority_campaign;
    approval.campaign_id = campaign.campaign_id;
    approval.campaign_fingerprint = campaign.fingerprint();
    let challenge = URL_SAFE_NO_PAD.encode(campaign.fingerprint().as_bytes());
    for credential in &mut approval.approvals {
        let Some(key) =
            (0..KEYS).find(|&key| fixture.credential_id(key) == credential.credential_id)
        else {
            continue;
        };
        let client_data = replace_all(
            &credential.assertion.client_data_json,
            b"CHALLENGE",
            challenge.as_bytes(),
        );
        let assertion = fixture.assertion(key, &client_data);
        if let Some(binding) = fixture.registry.binding(&credential.credential_id) {
            credential.credential_fingerprint = binding.fingerprint();
        }
        credential.assertion_fingerprint = assertion.fingerprint();
        credential.assertion = assertion;
    }
    if fixture.verify_authority(&approval, now).is_ok() {
        check_accepted(fixture, &approval, now);
    }
}

/// Mode 2: mutation `k` of the genuine authority approval.
fn mode_mutation(fixture: &ApprovalFixture, charge: &[u8], now: u64) {
    let k = charge.first().copied().unwrap_or(0) % 14;
    let material = charge.get(1).copied().unwrap_or(0);
    let campaign = &fixture.authority_campaign;
    let index = usize::from(material % 2);
    let mut approval = fixture.authority_approval.clone();

    match k {
        0 => {}
        1 => approval.approvals[1] = approval.approvals[0].clone(),
        2 => {
            approval.approvals.pop();
        }
        3 => approval
            .approvals
            .push(fixture.credential_assertion(2, &campaign.fingerprint())),
        4 => {
            approval.required_credentials = 1;
            approval.approvals.truncate(1);
        }
        5 => {
            let mut bytes = *approval.campaign_id.as_bytes();
            bytes[0] = !bytes[0];
            approval.campaign_id = Id16::new(bytes).expect("the mutated identifier is not zero");
        }
        6 => approval.campaign_fingerprint = Fingerprint::of(&[material]),
        7 => approval.approvals[index].credential_fingerprint = Fingerprint::of(&[material]),
        8 => approval.approvals[index].assertion_fingerprint = Fingerprint::of(&[material]),
        9 => {
            let credential_id = fixture.credential_id(2);
            let binding = fixture
                .registry
                .binding(&credential_id)
                .expect("key 2 holds a registry row");
            approval.approvals[0].credential_fingerprint = binding.fingerprint();
            approval.approvals[0].credential_id = credential_id;
        }
        10 => {
            approval.approvals[index] =
                fixture.credential_assertion(index, &Fingerprint::of(&[material, 1]));
        }
        11 => approval.approvals.reverse(),
        12 => approval.approved_at = approval.approved_at.wrapping_add(1 + u64::from(material)),
        13 => {
            approval.approvals[index] = fixture.credential_assertion(2, &campaign.fingerprint());
        }
        _ => unreachable!("k is reduced modulo 14"),
    }

    let accepted = fixture.verify_authority(&approval, now).is_ok();
    if accepted {
        check_accepted(fixture, &approval, now);
    }
    let expected = matches!(k, 0 | 11 | 12 | 13) && now < campaign.expires_at;
    if expected {
        assert!(accepted, "genuine approval refused");
    } else {
        assert!(!accepted, "mutation {k} accepted");
    }
}

/// Mode 3: mutation `k` of the genuine client evidence, judged by the consumer.
fn mode_evidence(fixture: &ApprovalFixture, charge: &[u8], now: u64) {
    let k = charge.first().copied().unwrap_or(0) % 10;
    let material = charge.get(1).copied().unwrap_or(0);
    let mut evidence = fixture.client_evidence.clone();

    match k {
        0 => {}
        1 => {
            let key_one = fixture.credential_id(1);
            let key_one_public = evidence
                .credential_registry
                .binding(&key_one)
                .expect("key 1 holds a registry row")
                .credential_public_key
                .clone();
            let key_zero = fixture.credential_id(0);
            let row = evidence
                .credential_registry
                .bindings
                .iter_mut()
                .find(|row| row.credential_id == key_zero)
                .expect("key 0 holds a registry row");
            row.credential_public_key = key_one_public;
            let fingerprint = row.fingerprint();
            evidence.approval.approvals[0].credential_fingerprint = fingerprint;
        }
        2 => evidence.webauthn_origin = format!("https://other-{material}.test"),
        3 => evidence.webauthn_origin = "https://sub.astra.helios.test".into(),
        4 => {
            evidence.campaign = fixture.authority_campaign.clone();
            evidence.approval = fixture.authority_approval.clone();
        }
        5 => evidence.campaign.policy_fingerprint = Fingerprint::of(&[material]),
        6 => {
            let mut bytes = *evidence.campaign.trust_domain_id.as_bytes();
            bytes[0] = !bytes[0];
            evidence.campaign.trust_domain_id =
                Id16::new(bytes).expect("the mutated identifier is not zero");
        }
        7 => {
            evidence.campaign.targets[0].identity_key = WireGuardKey::from_bytes([0x45; 32]);
            // Re-approved, so that the approval is valid for the mutated campaign and
            // only the coverage of the client can refuse it.
            let fingerprint = evidence.campaign.fingerprint();
            evidence.approval.campaign_fingerprint = fingerprint;
            evidence.approval.approvals = vec![fixture.credential_assertion(0, &fingerprint)];
        }
        8 => evidence.approval = fixture.authority_approval.clone(),
        9 => {
            let key_zero = fixture.credential_id(0);
            evidence
                .credential_registry
                .bindings
                .retain(|row| row.credential_id != key_zero);
        }
        _ => unreachable!("k is reduced modulo 10"),
    }

    let accepted = fixture.verify_client(&evidence, now).is_ok();
    let expected = k == 0 && now < fixture.authority_campaign.expires_at;
    if expected {
        assert!(accepted, "genuine evidence refused");
    } else {
        assert!(!accepted, "evidence mutation {k} accepted");
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [mode, clock, charge @ ..] = data else {
        return;
    };
    FIXTURE.with(|fixture| {
        let now = fixture.now + u64::from(*clock) * 4;
        match mode & 3 {
            0 => mode_raw(fixture, charge, now),
            1 => mode_grafted(fixture, charge, now),
            2 => mode_mutation(fixture, charge, now),
            _ => mode_evidence(fixture, charge, now),
        }
    });
});
