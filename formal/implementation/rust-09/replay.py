#!/usr/bin/env python3
"""Replays the RUST-09 sheet; the runner is shared with RUST-06.

    python3 -B -I formal/implementation/rust-09/replay.py [--static]

No card of the property registers names RUST-09 as a carrier: the sheet lists
every card of the obligations the task registry gives it.
"""

import importlib.util
import pathlib
import re

here = pathlib.Path(__file__).resolve()
spec = importlib.util.spec_from_file_location(
    "rust_replay", here.parents[1] / "rust-06" / "replay.py"
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

AE = runner.AE
OC = runner.OC
OE = runner.OE
OP = "crates/astra-operator/src/"
ENR = AE + "key_negotiation/enrollment"

# Every structure that leaves a machine as a file or a door message.
EXCHANGED = [
    (ENR + ".rs", "pub struct EnrollmentInvitation {"),
    (ENR + ".rs", "pub struct EnrollmentRequest {"),
    (ENR + ".rs", "pub struct EnrollmentExport {"),
    (ENR + "/document.rs", "pub struct EnrollmentDocument {"),
    (ENR + "/admission.rs", "pub struct SignedAdmission {"),
    (ENR + "/admission.rs", "pub struct EnrolmentAnswer {"),
    (ENR + "/device_code.rs", "pub struct CodeDeposit {"),
    (AE + "certificates/gateway.rs", "pub struct GatewayBootstrapRequest {"),
]

FACTS = [
    ("invitation judged before any key exists", OC + "enrollment.rs", "pub(crate) fn prepare_request(",
     ["if typed != expected.to_hex()", ".verify(&invitation.operator_ca_public_key, now_unix)",
      "generate_keypair()", "wireguard_proof(&wg_private"], []),
    ("zero shared secret named", ENR + ".rs", "fn shared_secret(",
     ["X25519Error::Agreement => EnrollmentError::ZeroSharedSecret"], []),
    ("operator refuses through the same agreement", ENR + ".rs", "pub fn verify_wireguard_proof(",
     ["shared_secret(proof_private_key", "verify_slices_are_equal"], []),
    ("request checks before consumption", OP + "enrollment.rs", "pub fn consume(",
     ["ConsumptionLock::take", "InvitationState::Issued", ".verify(&invitation.operator_ca_public_key",
      ".verify(&invitation)", "verify_wireguard_proof(", "self.readmits(", "self.write(",
      "proof_private_key: None"], []),
    ("consumption before issuance", OP + "signing/enrollment.rs", "pub fn accept_request(",
     [".consume(&request.invitation_id", "issue_tls_leaf(", "assert_csr_matches(", "record_issued("], []),
    ("registry write is synced", AE + "private_file.rs", "pub fn write_private_atomic(",
     ["sync_all()"], []),
    ("document signed over its JCS form", ENR + "/document.rs", "pub fn canonical_unsigned(",
     ["operator_signature: None", "serde_json_canonicalizer::to_vec(&unsigned)"], []),
    ("document refuses unknown fields", ENR + "/document.rs", None,
     ["#[serde(deny_unknown_fields)]\npub struct EnrollmentDocument {"], []),
    ("import checks in order", OC + "enrollment.rs", "pub(crate) fn match_document(",
     ["let pinned = &invitation.operator_ca_public_key;", "document.invitation_id != invitation.invitation_id",
      ".verify(pinned)", "document.request_fingerprint != request.fingerprint()",
      "assert_csr_matches(", "client_leaf", "invitation.gateway_wg_public_key", "invitation.server_name",
      "invitation.gateway_certificate_fingerprint", "&trust_ca != pinned"], []),
    # Gap E1: nothing compares the imported profile with the one it replaces.
    ("E1 replacement judges the kind alone", OC + "config.rs", "pub fn check_replacement_of(",
     ["self.kind() != known.kind()"], ["peer_public_key", "gateway", "trust"]),
    ("E1 amendment applies point 4 to the invitation", "docs/specification/NEGOCIATION-DE-CLE-V5.md", None,
     ["le point 4 du [§15.3]", "strictement", "être ceux de l'invitation"], []),
    ("E1 import wins over the stored profile", OE + "service/profiles.rs", "pub fn profile_edit_base",
     ["pending_import.or(stored)"], []),
    ("E1 save replaces under the same name", OE + "service/profiles.rs", "pub async fn save_profile(",
     ["profile_edit_base(", "check_replacement_of(known)", "save_profile(&profile)"], ["peer_public_key"]),
    ("E1 the screen only announces a replacement", "apps/orion/src/views/ProfilesView.tsx", None,
     ["Enregistrer remplacera le profil existant."], []),
    ("signed profile carries no private key", OC + "profile_import/json.rs", "fn parse_v5(",
     ["!profile.private_key.is_empty()", "profile.preshared_key.is_some()"], []),
    ("unsigned Helios document refused", OC + "profile_import/json.rs", "fn parse_v1(",
     ["UNSIGNED_HELIOS_DOCUMENT"], []),
]


def check_exchanged():
    secretive = re.compile(r"private|secret|passphrase|preshared|\bpsk\b", re.I)
    for path, start in EXCHANGED:
        body = runner.region(runner.read(path), start)
        if body is None:
            runner.fail(f"no structure '{start}' in {path}")
        fields = re.findall(r"^    pub (\w+):", body, re.M)
        bad = [field for field in fields if secretive.search(field)]
        if not fields or bad:
            runner.fail(f"exchanged structure {start} carries {bad or 'no readable field'}")
    print(f"{len(EXCHANGED)} exchanged structures hold no private field", flush=True)


SUITES = [
    (
        "aether",
        ["--features", "key-negotiation-signing", "--lib"],
        [
            "a_request_bound_to_its_invitation_verifies",
            "a_request_naming_another_invitation_fingerprint_is_refused",
            "a_request_outside_the_invitation_window_is_refused",
            "a_tampered_request_is_refused",
            "a_request_signed_by_another_ml_dsa_key_is_refused",
            "a_csr_not_signed_by_its_key_is_refused",
            "the_wireguard_proof_verifies_with_the_ephemeral_private_key",
            "a_proof_made_with_another_wireguard_key_is_refused",
            "a_proof_for_another_name_is_refused",
            "a_proof_from_a_key_that_is_not_the_requested_one_is_refused",
            "a_low_order_point_yields_zero_secret_and_is_refused",
            "a_document_signs_and_verifies_after_key_reordering",
            "any_byte_change_in_the_profile_invalidates_the_signature",
            "an_unsigned_document_does_not_verify",
            "a_duplicate_field_is_refused",
            "a_float_anywhere_is_refused",
            "a_document_under_an_unpinned_ca_is_refused",
            "the_canonical_form_matches_rfc8785_ordering",
        ],
    ),
    (
        "orion-core",
        ["--features", "certificate-signing", "--lib"],
        [
            "a_wrong_confirmation_generates_nothing",
            "an_invitation_signed_by_another_key_than_its_ca_is_refused",
            "a_prepared_request_verifies_and_proves_its_keys",
            "the_request_file_carries_no_private_material",
            "a_matching_document_yields_the_identity_and_the_wireguard_key",
            "a_v5_document_without_pending_request_is_an_unmatched_draft",
            "a_v5_document_under_an_unpinned_ca_is_refused",
            "a_tampered_document_is_refused",
            "a_document_for_another_request_is_refused",
            "leaves_that_do_not_certify_the_local_keys_are_refused",
            "a_v5_document_naming_another_gateway_key_is_refused_before_sealing",
            "a_v5_document_naming_another_gateway_leaf_is_refused_before_sealing",
            "a_trust_block_naming_another_ca_is_refused",
            "a_refused_document_seals_nothing",
            "no_enrollment_document_carries_a_private_key_of_the_client",
            "a_v5_profile_carrying_a_private_key_or_an_identity_is_refused",
            "a_v1_helios_document_is_refused_with_the_new_procedure_named",
        ],
    ),
    (
        "astra-operator",
        ["--test", "enrollment"],
        [
            "accept_consumes_before_issuing",
            "accepted_leaves_certify_the_request_keys",
            "a_signed_document_verifies_under_ca_pq",
        ],
    ),
    (
        "astra-operator",
        ["--lib"],
        [
            "an_issued_invitation_is_consumed_once",
            "a_second_request_on_a_consumed_invitation_is_refused",
            "consumption_destroys_the_ephemeral_key_on_disk",
            "a_bad_proof_leaves_the_invitation_issued",
        ],
    ),
]


if __name__ == "__main__":
    check_exchanged()
    runner.replay(
        "RUST-09",
        here.with_name("RUST-09.md"),
        ("enr",),
        lambda card: card["id"].rsplit("-", 1)[0] in ("ENR-03", "ENR-06", "ENR-07"),
        FACTS,
        SUITES,
    )
