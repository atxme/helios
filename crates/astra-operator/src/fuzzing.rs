//! The campaign acceptance chain of the operator companion, without HTTP.
//!
//! `cargo-fuzz` drives [`accept_campaign`] and [`accept_vault`] with
//! attacker-controlled bytes, in the order `Origin::fetch` reads them:
//!
//! 1. the operation view is decoded and its read token taken
//!    ([`Origin::read_token`], `origin.rs`);
//! 2. the signer-request answer is decoded and bound to the view
//!    ([`Origin::accept`], `origin.rs`), which checks the operation identifier,
//!    the campaign fingerprint the signed request names, and the state;
//! 3. the campaign is verified against the signed request, the service key and
//!    the vault ([`handoff::verify_campaign_request`], `handoff.rs`);
//! 4. the vault bytes are checked against the fingerprint the signed request
//!    names ([`Origin::accept_vault`], `origin.rs`).
//!
//! The honest authority is the one the test fixtures of
//! `operations/fixtures.rs` build: one domain, its relay, and a request signed
//! under its service key. Nothing here is compiled outside the `fuzzing`
//! feature, which enables the test fixtures and nothing else.

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

use aether::certificates::encoding::Id16;
use aether::certificates::status::{AstraRotationCampaign, AstraSignerRequest};
use aether::certificates::transport::{SigningOperationState, SigningOperationView};

use crate::handoff::{self, DomainHandoff};
use crate::operations::fixtures::{self, Domain};
use crate::origin::{CampaignRequest, Origin, SignerRequestAnswer, MAX_ANSWER_BYTES};
use crate::store;
use crate::vault::AuthorityVault;

/// The honest authority's answers and the material they are checked against.
pub struct CampaignFixture {
    pub relay: DomainHandoff,
    pub vault: AuthorityVault,
    /// `relay.astra_authority_url`, the value `verify_campaign_request` is given.
    pub authority_url: String,
    pub operation_id: Id16,
    pub signer_request: AstraSignerRequest,
    pub campaign: AstraRotationCampaign,
    /// The `SigningOperationView` an honest authority serves, as JSON.
    pub view: serde_json::Value,
    /// The `GET /v1/signer-requests/<id>` answer an honest authority serves, as JSON.
    pub answer: serde_json::Value,
    /// The bytes whose fingerprint the signed request names.
    pub vault_bytes: Vec<u8>,
    /// `fixtures::NOW`; the signed request expires at `fixtures::EXPIRES`.
    pub now: u64,
}

/// Builds the honest authority once, from the same domain the ceremonies' tests use.
///
/// The domain's directory is removed when this returns: everything the chain
/// needs is held in memory by then.
pub fn campaign_fixture() -> CampaignFixture {
    let domain: Domain = fixtures::domain();
    let campaign = domain.authority_campaign(fixtures::EXPIRES);
    let request = domain.request(campaign.clone());
    let signer_request = *request.signer_request;
    let relay = domain.relay();
    let authority_url = relay
        .astra_authority_url
        .clone()
        .expect("the relay names the authority");
    let vault = store::load(&domain.path).expect("the vault is loaded");
    let operation_id = fixtures::operation();
    let view = SigningOperationView {
        operation_id,
        state: SigningOperationState::AwaitingOperator,
        scope: campaign.scope,
        target_count: campaign.targets.len(),
        required_credentials: campaign.required_credentials,
        campaign_fingerprint: campaign.fingerprint(),
        created_at: fixtures::NOW,
        expires_at: fixtures::EXPIRES,
        signer_request_token: Some("read-token".into()),
        vault_token: Some("vault-token".into()),
        signer_result_token: Some("result-token".into()),
    };
    let answer = serde_json::json!({
        "signer_request": signer_request,
        "campaign": campaign,
        "credential_registry": domain.registry(),
        "webauthn_rp_id": fixtures::RP_ID,
        "webauthn_origin": fixtures::ORIGIN,
    });
    CampaignFixture {
        relay,
        vault,
        authority_url,
        operation_id,
        signer_request,
        campaign,
        view: serde_json::to_value(&view).expect("the view is JSON"),
        answer,
        vault_bytes: b"vault".to_vec(),
        now: fixtures::NOW,
    }
}

/// Decodes and accepts what an authority served, in `Origin::fetch` order, then
/// verifies it as `operations::campaign` does. No HTTP.
pub fn accept_campaign(
    fixture: &CampaignFixture,
    view: &[u8],
    answer: &[u8],
    now: u64,
) -> Result<CampaignRequest> {
    if view.len() > MAX_ANSWER_BYTES {
        bail!("the operation view is beyond the ceiling of its route");
    }
    let view: SigningOperationView =
        serde_json::from_slice(view).context("the operation view is not decodable")?;
    Origin::read_token(&fixture.operation_id, &view)?;
    if answer.len() > MAX_ANSWER_BYTES {
        bail!("the signer-request answer is beyond the ceiling of its route");
    }
    let answer: SignerRequestAnswer =
        serde_json::from_slice(answer).context("the signer-request answer is not decodable")?;
    let request = Origin::accept(&fixture.operation_id, view, answer)?;
    handoff::verify_campaign_request(
        &fixture.relay,
        &fixture.vault,
        &request,
        &fixture.authority_url,
        now,
    )?;
    Ok(request)
}

/// The vault bytes, once they are checked against the signed request.
pub fn accept_vault(request: &CampaignRequest, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Origin::accept_vault(request, bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_vec<T: serde::Serialize>(value: &T) -> Vec<u8> {
        serde_json::to_vec(value).expect("json")
    }

    fn padded(bytes: &[u8], len: usize) -> Vec<u8> {
        let mut padded = bytes.to_vec();
        padded.resize(len, b' ');
        padded
    }

    #[test]
    fn the_genuine_answers_are_accepted() {
        let f = campaign_fixture();
        let r = accept_campaign(&f, &to_vec(&f.view), &to_vec(&f.answer), f.now)
            .expect("the honest authority is accepted");
        assert_eq!(*r.campaign, f.campaign);
        assert_eq!(*r.signer_request, f.signer_request);
        assert_eq!(r.webauthn_rp_id, f.vault.rp_id);
        assert!(r.vault_token.is_some());
    }

    #[test]
    fn the_vault_named_by_the_signed_request_is_the_only_one_accepted() {
        let f = campaign_fixture();
        let r = accept_campaign(&f, &to_vec(&f.view), &to_vec(&f.answer), f.now)
            .expect("the honest authority is accepted");
        let bytes = accept_vault(&r, &f.vault_bytes).expect("the named vault is accepted");
        assert_eq!(bytes.as_slice(), f.vault_bytes.as_slice());
        assert!(accept_vault(&r, b"another vault").is_err());
    }

    #[test]
    fn an_expired_request_and_another_rp_id_are_refused() {
        let f = campaign_fixture();
        let view = to_vec(&f.view);
        assert!(accept_campaign(&f, &view, &to_vec(&f.answer), fixtures::EXPIRES).is_err());

        let mut answer = f.answer.clone();
        answer["webauthn_rp_id"] = serde_json::json!("other.helios.test");
        assert!(accept_campaign(&f, &view, &to_vec(&answer), f.now).is_err());
    }

    #[test]
    fn answers_beyond_the_ceiling_are_refused_before_decoding() {
        let f = campaign_fixture();
        let view = to_vec(&f.view);
        let answer = to_vec(&f.answer);
        assert!(answer.len() < MAX_ANSWER_BYTES);

        // Trailing blanks are valid JSON: only the length ceiling refuses them.
        let oversized_view = padded(&view, MAX_ANSWER_BYTES + 1);
        assert!(accept_campaign(&f, &oversized_view, &answer, f.now).is_err());

        let oversized_answer = padded(&answer, MAX_ANSWER_BYTES + 1);
        assert!(accept_campaign(&f, &view, &oversized_answer, f.now).is_err());

        let ceiling_answer = padded(&answer, MAX_ANSWER_BYTES);
        assert!(accept_campaign(&f, &view, &ceiling_answer, f.now).is_ok());
    }
}
