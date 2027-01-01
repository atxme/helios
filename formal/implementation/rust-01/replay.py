#!/usr/bin/env python3
"""Replays the checks of a RUST-01 or RUST-02 sheet and fails closed.

The sheet pins its inputs by git blob; this script refuses a drifted input, a
card of the property registers that the sheet does not list, a named test that
did not run and pass, and a Kani run that does not verify exactly the named
harnesses. Cargo is reached through scripts/wsl-cargo only.

    python3 -B formal/implementation/rust-01/replay.py [--static]

--static checks the inputs and the card list without building anything; it
reports no verdict on the tests or the harnesses.
"""

import os
import pathlib
import re
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
SIGNING = ["--features", "key-negotiation-signing"]
K = "key_negotiation::tests::"
R = K + "rust01::"

TESTS = {
    "RUST-01": [
        (
            "aether",
            SIGNING,
            [
                K + name
                for name in (
                    "a_version_one_certificate_is_refused",
                    "a_certificate_signed_outside_its_context_is_refused",
                    "a_self_signed_gateway_leaf_is_refused_with_an_anchor",
                    "a_ca_issued_gateway_leaf_is_refused_under_a_foreign_anchor",
                    "a_ca_issued_gateway_leaf_verifies_under_the_domain_anchor",
                    "a_fingerprint_that_is_not_admitted_is_refused_before_any_issuer_is_tried",
                    "empty_issuer_and_fingerprint_sets_refuse_everything",
                    "verification_refuses_a_signed_certificate_lasting_more_than_825_days",
                    "issuance_refuses_a_certificate_lasting_more_than_825_days",
                    "certificate_request_and_response_signed_bytes_match_the_specification",
                    "the_in_tunnel_release_signs_decoded_thirty_two_byte_values",
                    "the_negotiation_values_are_pinned",
                    "the_derived_psk_matches_the_specified_hkdf_info",
                    "a_certificate_with_a_non_canonical_key_is_refused",
                    "a_request_with_a_non_canonical_key_is_refused",
                    "a_response_with_a_non_canonical_key_is_refused",
                    "a_release_with_a_non_canonical_key_is_refused",
                    "the_static_psk_commitment_refuses_a_non_canonical_key",
                    "an_uppercase_gateway_fingerprint_is_refused_before_signing",
                    "the_worst_case_frame_fits_the_bound",
                    "classic_mode_is_refused_at_decoding",
                    "unknown_fields_are_rejected",
                    "an_all_zero_nonce_is_refused_on_reception",
                    "a_request_outside_the_clock_window_is_refused",
                )
            ]
            + [
                R + "rust01_" + name
                for name in (
                    "each_certificate_check_refuses_alone",
                    "a_certificate_of_another_wireguard_key_is_refused",
                    "every_wire_object_refuses_unknown_and_duplicated_members",
                    "fixed_length_arrays_refuse_one_byte_more_or_less",
                    "every_object_refuses_another_version",
                    "all_zero_identifiers_are_refused",
                    "mode_material_is_required_and_exactly_sized",
                    "a_non_canonical_signature_text_is_refused",
                    "an_unreduced_ml_kem_key_is_refused",
                    "no_signing_domain_is_a_prefix_of_another",
                    "every_request_field_is_signed",
                    "every_response_field_is_signed",
                    "every_certificate_field_is_signed_and_fingerprinted",
                    "transaction_objects_are_signed_field_by_field",
                    "names_outside_the_canonical_form_are_currently_accepted",
                )
            ]
            + [
                "ml_dsa::tests::a_key_or_signature_of_the_wrong_length_is_refused_before_any_arithmetic",
                "ml_dsa::tests::a_transcript_that_does_not_open_with_its_domain_is_refused_on_both_sides",
                "ml_dsa::tests::another_types_context_refuses_a_cryptographically_valid_signature",
                "pq::tests::malformed_public_key_is_rejected",
                "pq::tests::malformed_ciphertext_is_rejected",
            ],
        ),
        (
            "aether-key-negotiation",
            [],
            [
                "tests::framing_bound::rust01_the_frame_length_is_judged_before_the_payload",
                "tests::framing_bound::rust01_the_envelope_refuses_unknown_and_duplicated_members",
                "tests::framing_bound::rust01_the_public_error_currently_accepts_an_unknown_member",
                "tests::transport::a_negotiation_ends_with_a_commit_and_a_closed_connection",
                "tests::session_rules::a_signed_commit_for_another_transaction_or_challenge_is_refused",
            ],
        ),
        (
            "heliosd",
            [],
            [
                "key_negotiation::tests::transaction::" + name
                for name in (
                    "a_client_certificate_that_expires_while_preparing_does_not_commit",
                    "a_client_whose_pinned_identity_changes_while_preparing_does_not_commit",
                    "a_client_still_valid_at_the_commit_commits",
                )
            ],
        ),
        (
            "orion-core",
            ["--features", "certificate-signing"],
            [
                "config::tests::pinned_gateway_certificate::" + name
                for name in (
                    "a_self_signed_gateway_leaf_is_refused_with_a_trust_block",
                    "a_ca_issued_gateway_leaf_is_refused_without_an_anchor",
                    "a_ca_issued_gateway_leaf_is_refused_under_a_foreign_anchor",
                )
            ],
        ),
    ],
    "RUST-02": [
        (
            "aether",
            SIGNING,
            [
                K + name
                for name in (
                    "a_request_outside_the_clock_window_is_refused",
                    "an_announced_psk_lifetime_must_match_the_mode",
                    "a_confirmation_timeout_outside_the_local_range_is_refused",
                    "response_refuses_mode_downgrade_transaction_and_challenge_replay",
                    "each_mode_rejects_material_from_another_mode",
                )
            ]
            + [
                R + "rust01_mode_material_is_required_and_exactly_sized",
                R + "rust02_a_signed_response_with_a_forbidden_delay_is_refused",
                R + "rust02_a_stale_request_is_refused_before_any_cryptography",
            ],
        ),
    ],
}

HARNESSES = {
    "RUST-01": [
        "rust01_length_prefixed_fields_are_unambiguous",
        "rust01_optional_fields_are_unambiguous",
        "rust01_transaction_signed_bytes_are_injective",
        "rust01_the_lifetime_bound_is_exact_over_u64",
        "rust01_a_certificate_failing_a_field_check_is_refused",
        "rust01_a_certificate_longer_than_825_days_is_refused",
        "rust01_only_lowercase_sha256_text_is_accepted",
    ],
    "RUST-02": [
        "rust02_freshness_is_total_and_exact_over_u64",
        "rust02_a_response_is_accepted_only_within_its_bounds",
    ],
}


def fail(message):
    sys.exit(f"REPLAY FAILED: {message}")


def check_inputs(sheet_text):
    inputs = re.findall(r"\{path: ([^,]+), git_blob_or_sha256: ([0-9a-f]{40})\}", sheet_text)
    if not inputs:
        fail("the sheet pins no input")
    for path, blob in inputs:
        done = subprocess.run(
            ["git", "hash-object", path], cwd=ROOT, capture_output=True, text=True
        )
        if done.returncode != 0 or done.stdout.strip() != blob:
            fail(f"input drifted or missing: {path}")


def check_cards(task, sheet_text):
    carried = set()
    for name in ("ide", "cle", "fra"):
        path = ROOT / f"formal/properties/prop-{name}/prop-{name}.yaml"
        for card in yaml.safe_load(path.read_text(encoding="utf-8"))["properties"]:
            if task in str(card.get("carriers")):
                carried.add(card["id"])
    rows = set(re.findall(r"^\| `([A-Z]+-\d\d-[PE]\d\d)` \|", sheet_text, re.M))
    if not carried or rows != carried:
        fail(f"cards differ, missing {sorted(carried - rows)}, extra {sorted(rows - carried)}")


def cargo(arguments):
    env = dict(os.environ, RUSTUP_TOOLCHAIN="1.100.0", CARGO_INCREMENTAL="0")
    env.setdefault("CARGO_BUILD_JOBS", "2")
    done = subprocess.run(
        [str(ROOT / "scripts/wsl-cargo"), *arguments],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if done.returncode != 0:
        print(done.stdout[-6000:])
        fail(f"cargo {' '.join(arguments[:3])} returned {done.returncode}")
    return done.stdout


def replay(task, sheet):
    sheet_text = sheet.read_text(encoding="utf-8")
    check_inputs(sheet_text)
    check_cards(task, sheet_text)
    if "--static" in sys.argv[1:]:
        print(f"{task}: inputs and cards consistent; nothing built, no verdict")
        return
    for package, features, names in TESTS[task]:
        # heliosd is a binary crate: it has no library target.
        target = "--bins" if package == "heliosd" else "--lib"
        out = cargo(
            ["test", "-p", package, *features, target, "--", "--exact", *names]
        )
        passed = set(re.findall(r"^test (\S+) \.\.\. ok$", out, re.M))
        missing = sorted(set(names) - passed)
        if missing:
            fail(f"tests not run or not passed in {package}: {missing}")
        print(f"{package}: {len(names)} named tests passed", flush=True)
    names = HARNESSES[task]
    arguments = ["kani", "-p", "aether", "-Z", "stubbing"]
    for name in names:
        arguments += ["--harness", name]
    out = cargo(arguments)
    checked = set(re.findall(r"^Checking harness \S+::(\w+)\.\.\.", out, re.M))
    summary = f"Complete - {len(names)} successfully verified harnesses, 0 failures, {len(names)} total."
    if checked != set(names) or summary not in out:
        fail(f"Kani did not verify exactly the named harnesses: {sorted(checked)}")
    print(f"{task}: {len(names)} Kani harnesses verified")


if __name__ == "__main__":
    replay("RUST-01", pathlib.Path(__file__).with_name("RUST-01.md"))
