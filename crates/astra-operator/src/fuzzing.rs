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

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

use aether::certificates::approval::{AstraCampaignApprovalEvidence, CredentialRegistry};
use aether::certificates::encoding::{Fingerprint, Id16, MlDsa87PublicKey, WireGuardKey};
use aether::certificates::status::{
    AstraRotationCampaign, AstraSignerRequest, CampaignApproval, CampaignScope, CampaignTarget,
    CertificateKind, CredentialAssertion,
};
use aether::certificates::transport::{SigningOperationState, SigningOperationView};
use aether::certificates::webauthn::WebAuthnAssertion;
use aether::certificates::CertificateError;
use aether_fido::DomainIdentity;

use crate::authenticator::Authenticator;
use crate::handoff::{self, DomainHandoff};
use crate::operations::fixtures::{self, Domain};
use crate::origin::{CampaignRequest, Origin, SignerRequestAnswer, MAX_ANSWER_BYTES};
use crate::signing;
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

/// The relying party the approval fixture's campaigns are approved for.
pub const FIXTURE_RP_ID: &str = fixtures::RP_ID;
/// The origin the approval fixture's clientDataJSON names, under [`FIXTURE_RP_ID`].
pub const FIXTURE_ORIGIN: &str = fixtures::ORIGIN;
/// The generation the client leaf of the approval fixture is active at.
pub const CLIENT_GENERATION: u64 = 3;

/// The WireGuard identity of the client leaf the approval fixture rotates.
pub fn client_key() -> WireGuardKey {
    WireGuardKey::from_bytes([0x44; 32])
}

/// The active TLS fingerprint of the client leaf the approval fixture rotates.
pub fn client_tls_fingerprint() -> Fingerprint {
    Fingerprint::of(b"client-tls")
}

/// The active PQ fingerprint of the client leaf the approval fixture rotates.
pub fn client_pq_fingerprint() -> Fingerprint {
    Fingerprint::of(b"client-pq")
}

/// The genuine approvals of two campaigns, and what they are checked against.
///
/// The authority campaign is approved by two keys, as `TrustAuthorities`
/// requires; the client campaign by one, as `FleetLeafs` does. Both are
/// approved by the production ceremony, and the client evidence is the one an
/// Astra consumer would receive.
pub struct ApprovalFixture {
    pub registry: CredentialRegistry,
    pub ca_pq: MlDsa87PublicKey,
    pub identity: DomainIdentity,
    pub authority_campaign: AstraRotationCampaign,
    pub authority_approval: CampaignApproval,
    pub client_campaign: AstraRotationCampaign,
    pub client_evidence: AstraCampaignApprovalEvidence,
    /// `fixtures::NOW`, the instant both approvals were made.
    pub now: u64,
    /// Holds the three simulated keys, and the directory they were enrolled in.
    domain: Domain,
}

/// Builds the genuine approvals once, from the domain the ceremonies' tests use.
pub fn approval_fixture() -> ApprovalFixture {
    let domain = fixtures::domain();
    let relay = domain.relay();
    let identity = handoff::identity_of(&relay).expect("identity");
    let ca_pq = MlDsa87PublicKey::parse(relay.ca_pq_public_key.trim()).expect("CA-PQ");
    let registry = domain.registry();
    let now = fixtures::NOW;
    let keys = &domain.keys;

    let authority_campaign = domain.authority_campaign(fixtures::EXPIRES);
    let authority_approval = signing::approve_campaign(
        &[&keys[0], &keys[1]],
        &authority_campaign,
        &registry,
        &identity,
        &ca_pq,
        FIXTURE_RP_ID,
        FIXTURE_ORIGIN,
        &["", ""],
        now,
    )
    .expect("the authority campaign is approved");

    let client_campaign = domain.campaign(
        CampaignScope::FleetLeafs,
        vec![CampaignTarget {
            certificate_kind: CertificateKind::ClientTls,
            identity_key: client_key(),
            epoch: 1,
            generation: CLIENT_GENERATION,
            active_tls_certificate_fingerprint: client_tls_fingerprint(),
            active_pq_certificate_fingerprint: client_pq_fingerprint(),
        }],
        fixtures::EXPIRES,
    );
    let client_approval = signing::approve_campaign(
        &[&keys[0]],
        &client_campaign,
        &registry,
        &identity,
        &ca_pq,
        FIXTURE_RP_ID,
        FIXTURE_ORIGIN,
        &[""],
        now,
    )
    .expect("the client campaign is approved");
    let client_evidence = AstraCampaignApprovalEvidence {
        campaign: client_campaign.clone(),
        approval: client_approval,
        credential_registry: registry.clone(),
        webauthn_origin: FIXTURE_ORIGIN.into(),
    };

    ApprovalFixture {
        registry,
        ca_pq,
        identity,
        authority_campaign,
        authority_approval,
        client_campaign,
        client_evidence,
        now,
        domain,
    }
}

impl ApprovalFixture {
    /// The credential identifier of the simulated key at `key` (0..3).
    pub fn credential_id(&self, key: usize) -> Vec<u8> {
        self.domain.keys[key].credential_id()
    }

    /// The assertion the simulated key at `key` signs over `client_data_json`.
    pub fn assertion(&self, key: usize, client_data_json: &[u8]) -> WebAuthnAssertion {
        let own = self.credential_id(key);
        self.domain.keys[key]
            .approve(FIXTURE_RP_ID, &[own], client_data_json, "")
            .expect("the key signs")
            .assertion
    }

    /// The clientDataJSON the production ceremony composes for `challenge`.
    pub fn client_data_json(&self, challenge: &Fingerprint) -> Vec<u8> {
        aether_fido::fuzzing::client_data_json(challenge, FIXTURE_ORIGIN)
    }

    /// One credential's answer to `challenge`: its registry row, and its assertion.
    pub fn credential_assertion(&self, key: usize, challenge: &Fingerprint) -> CredentialAssertion {
        let credential_id = self.credential_id(key);
        let binding = self
            .registry
            .bindings
            .iter()
            .find(|binding| binding.credential_id == credential_id)
            .expect("the key holds a registry row");
        let client_data = self.client_data_json(challenge);
        let assertion = self.assertion(key, &client_data);
        CredentialAssertion {
            credential_id,
            credential_fingerprint: binding.fingerprint(),
            assertion_fingerprint: assertion.fingerprint(),
            assertion,
        }
    }

    /// The consumer-side check of an authority approval, as Astra runs it.
    pub fn verify_authority(
        &self,
        approval: &CampaignApproval,
        now: u64,
    ) -> Result<(), CertificateError> {
        approval.verify(
            &self.authority_campaign,
            &self.registry,
            FIXTURE_RP_ID,
            FIXTURE_ORIGIN,
            now,
        )
    }

    /// The consumer-side check of a client evidence, as an Astra consumer runs it.
    pub fn verify_client(
        &self,
        evidence: &AstraCampaignApprovalEvidence,
        now: u64,
    ) -> Result<(), CertificateError> {
        evidence.verify(
            &self.ca_pq,
            &fixtures::trust_domain(),
            &fixtures::gateway_key(),
            &client_key(),
            CLIENT_GENERATION,
            &client_tls_fingerprint(),
            &client_pq_fingerprint(),
            FIXTURE_RP_ID,
            &self.authority_campaign.policy_fingerprint,
            self.identity.ca_epoch,
            self.registry.credential_registry_epoch,
            now,
        )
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

    /// An approval of the authority campaign, over the given assertions.
    fn approval_of(f: &ApprovalFixture, approvals: Vec<CredentialAssertion>) -> CampaignApproval {
        CampaignApproval {
            campaign_id: f.authority_campaign.campaign_id,
            campaign_fingerprint: f.authority_campaign.fingerprint(),
            required_credentials: f.authority_campaign.required_credentials,
            approved_at: f.now,
            approvals,
        }
    }

    #[test]
    fn the_genuine_authority_approval_is_accepted() {
        let f = approval_fixture();
        assert!(f.verify_authority(&f.authority_approval, f.now).is_ok());
        assert!(f
            .verify_authority(&f.authority_approval, fixtures::EXPIRES)
            .is_err());
    }

    #[test]
    fn the_genuine_client_evidence_is_accepted() {
        let f = approval_fixture();
        assert!(f.verify_client(&f.client_evidence, f.now).is_ok());
        assert!(f
            .verify_client(&f.client_evidence, fixtures::EXPIRES)
            .is_err());
    }

    #[test]
    fn another_pair_of_active_credentials_is_accepted() {
        let f = approval_fixture();
        let challenge = f.authority_campaign.fingerprint();
        let approval = approval_of(
            &f,
            vec![
                f.credential_assertion(1, &challenge),
                f.credential_assertion(2, &challenge),
            ],
        );
        assert!(f.verify_authority(&approval, f.now).is_ok());
    }

    #[test]
    fn the_same_credential_twice_is_refused() {
        let f = approval_fixture();
        let challenge = f.authority_campaign.fingerprint();
        let approval = approval_of(
            &f,
            vec![
                f.credential_assertion(0, &challenge),
                f.credential_assertion(0, &challenge),
            ],
        );
        assert!(f.verify_authority(&approval, f.now).is_err());
    }

    #[test]
    fn a_tampered_registry_row_is_refused_by_the_consumer() {
        let f = approval_fixture();
        let mut evidence = f.client_evidence.clone();
        evidence.credential_registry.bindings[1].credential_epoch += 1;
        assert!(f.verify_client(&evidence, f.now).is_err());
    }
}
