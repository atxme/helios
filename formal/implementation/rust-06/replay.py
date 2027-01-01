#!/usr/bin/env python3
"""Replays the checks of the RUST-06 sheet and fails closed.

The runner is shared with RUST-09. It refuses a drifted input, a card of the
property registers that the sheet does not list, a code fact the sheet relies
on (gaps included) that no longer holds, and a named test that did not run and
pass. Cargo is reached through scripts/wsl-cargo only.

    python3 -B -I formal/implementation/rust-06/replay.py [--static]

--static checks inputs, cards and code facts without building anything; it
reports no verdict on the tests.
"""

import os
import pathlib
import re
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]


def fail(message):
    sys.exit(f"REPLAY FAILED: {message}")


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def region(text, start):
    """The item opened by the first line containing `start`, up to its closing brace."""
    lines = text.split("\n")
    for index, line in enumerate(lines):
        if start in line:
            indent = line[: len(line) - len(line.lstrip())]
            for end in range(index + 1, len(lines)):
                if lines[end] in (indent + "}", indent + "};"):
                    return "\n".join(lines[index : end + 1])
    return None


def check_facts(facts):
    """Each fact is (label, path, start or None, ordered needles, absent needles)."""
    for label, path, start, present, absent in facts:
        text = read(path)
        if start is not None:
            text = region(text, start)
            if text is None:
                fail(f"{label}: no item '{start}' in {path}")
        position = 0
        for needle in present:
            found = text.find(needle, position)
            if found < 0:
                fail(f"{label}: '{needle}' missing or out of order in {path}")
            position = found + len(needle)
        for needle in absent:
            if needle in text:
                fail(f"{label}: '{needle}' now present in {path}")
    print(f"{len(facts)} code facts hold", flush=True)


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
    return {path for path, _ in inputs}


def check_cards(sheet_text, registers, selected):
    carried = set()
    for name in registers:
        path = f"formal/properties/prop-{name}/prop-{name}.yaml"
        for card in yaml.safe_load(read(path))["properties"]:
            if selected(card):
                carried.add(card["id"])
    rows = set(re.findall(r"^\| `([A-Z]+-\d\d-[PE]\d\d)` \|", sheet_text, re.M))
    if not carried or rows != carried:
        fail(f"cards differ, missing {sorted(carried - rows)}, extra {sorted(rows - carried)}")
    print(f"{len(carried)} registered cards listed", flush=True)


def cargo(arguments):
    env = dict(os.environ, RUSTUP_TOOLCHAIN="1.100.0", CARGO_INCREMENTAL="0")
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


def run_tests(suites):
    """Each suite is (package, cargo options, short test names)."""
    total = 0
    for package, options, names in suites:
        base = ["test", "-p", package, *options, "--"]
        listed = re.findall(r"^(\S+): test$", cargo([*base, "--list"]), re.M)
        full = []
        for name in names:
            matches = [item for item in listed if item == name or item.endswith("::" + name)]
            if len(matches) != 1:
                fail(f"test '{name}' of {package} names {len(matches)} tests: {matches}")
            full.append(matches[0])
        out = cargo([*base, "--exact", *full])
        passed = set(re.findall(r"^test (\S+)(?: - should panic)? \.\.\. ok$", out, re.M))
        missing = sorted(set(full) - passed)
        if missing:
            fail(f"tests not run or not passed in {package}: {missing}")
        total += len(full)
        print(f"{package} {' '.join(options)}: {len(full)} named tests passed", flush=True)
    return total


def replay(task, sheet, registers, selected, facts, suites):
    sheet_text = sheet.read_text(encoding="utf-8")
    pinned = check_inputs(sheet_text)
    unpinned = sorted({fact[1] for fact in facts} - pinned)
    if unpinned:
        fail(f"code facts read unpinned files: {unpinned}")
    check_cards(sheet_text, registers, selected)
    check_facts(facts)
    if "--static" in sys.argv[1:]:
        print(f"{task}: inputs, cards and code facts consistent; nothing built, no verdict")
        return
    print(f"{task}: {run_tests(suites)} named tests passed")


AE = "crates/aether/src/"
KN = "crates/aether-key-negotiation/src/"
HD = "crates/heliosd/src/"
OC = "crates/orion-core/src/"
OE = "crates/orion-engine/src/"

FACTS = [
    # Erasure and secret containers (§16).
    ("secret type wipes and masks", AE + "secret.rs", "impl Drop for SecretString", ["self.0.zeroize();"], []),
    ("secrets are never serialized", AE + "secret.rs", None, ["impl<'de> Deserialize<'de> for SecretString"],
     ["impl Serialize for SecretString", "impl serde::Serialize for SecretString", "derive(Clone"]),
    ("TLS identity wipes its key", KN + "identity.rs", "impl Drop for TlsIdentity", ["self.private_key.zeroize();"], []),
    ("ML-KEM key dropped before derivation", OC + "key_negotiation.rs", "async fn prepare_at(",
     ["MlKem1024Kem::decapsulate", "drop(secret_key);", "derive_negotiated_psk"], []),
    # Gap E1: the shared secret outlives HKDF-Expand on both sides.
    ("E1 client keeps the shared secret", OC + "key_negotiation.rs", "async fn prepare_at(",
     ["let shared_secret", "derive_negotiated_psk(&shared_secret"], ["drop(shared_secret)"]),
    ("E1 gateway keeps the shared secret", KN + "server.rs", "pub fn prepare_key_material(",
     ["shared_secret) =", "derive_negotiated_psk(&shared_secret"], ["drop(shared_secret)"]),
    ("E1 derivation only borrows it", AE + "key_negotiation/derivation.rs", "pub fn derive_negotiated_psk(",
     ["shared_secret: &SharedSecret", "salt.extract(", ".expand(&info"], []),
    ("E1 shared secret type wipes itself", AE + "pq.rs", None,
     ["pub type SharedSecret = Zeroizing<[u8; 32]>;"], []),
    # Gap E2: frame buffers are plain vectors.
    ("E2 sent frame not wiped", KN + "framing.rs", "pub(crate) async fn write_frame",
     ["serde_json::to_vec(message)"], ["zeroize", "Zeroizing"]),
    ("E2 read frame not wiped", KN + "framing.rs", "pub(crate) async fn read_frame",
     ["vec![0u8; length]"], ["zeroize", "Zeroizing"]),
    ("E2 request encoded again for a log size", OC + "key_negotiation.rs", "async fn send_request(",
     ["serde_json::to_vec(&authenticated_request)", ".map(|raw| raw.len())"], []),
    # Gap E3: the data-plane key type of the driver library.
    ("E3 gateway hands the PSK to the driver key", "crates/helios-wireguard/src/kernel.rs", None,
     ["Key::try_from(psk)", "peer.preshared_key = Some(psk);"], []),
    ("E3 client hands the PSK to the driver key", OC + "backend/wireguard.rs", None,
     ["let psk = Key::try_from(psk)", "peer.preshared_key = Some(psk);"], []),
    ("E3 Windows copies the PSK once more", OC + "backend/wireguard.rs", None,
     ["preshared_key: peer.preshared_key.as_ref().map(Key::as_array)"], []),
    ("E3 driver version", "Cargo.lock", None, ['name = "defguard_wireguard_rs"\nversion = "0.12.6"'], []),
    # Gap E4: a static PSK typed in the interface.
    ("E4 typed static PSK", OE + "service/profiles.rs", "pub async fn adopt_preshared_key(",
     ["aether::wg::validate_key(value.expose())", "wg genpsk", "StagedPsk { value }"], ["aether::random"]),
    ("E4 comment denying any free entry", AE + "key_negotiation/derivation.rs", None,
     ["no interface offers free-text entry", "pub fn validate_static_psk("], []),
    # Gap E5: operator secrets derive Debug and Clone.
    ("E5 authority secrets derive Debug", "crates/astra-operator/src/vault.rs", None,
     ["#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]\n#[serde(deny_unknown_fields)]\n#[zeroize(drop)]\npub struct AuthoritySecrets {"], []),
    # Lifecycle and disk.
    ("restoration data replaced before the commit leaves", HD + "key_negotiation/protocol.rs", None,
     ["let commit = authenticate_commit(", "state.active.remove(&transaction_id)", "slot.state = match mode",
      "Ok(commit)"], []),
    ("negotiated PSK lives in the ephemeral profile", OC + "backend/negotiation.rs", None,
     ["let negotiated_profile = ClientProfile {", "preshared_key: negotiated.psk",
      "preshared_key_is_negotiated: negotiated.psk.is_some()", "..profile.duplicate()"], []),
    ("static PSK length judged at load", AE + "config.rs", "pub fn check_static_psk_shape(",
     ["read_backend_key(psk).is_none()", "return Err("], []),
    ("zero keep-alive refused", AE + "config.rs", None,
     ["pq_identity.is_some() && peer.persistent_keepalive_secs == 0", "return Err("], []),
    ("release bounded to two seconds", OC + "key_negotiation.rs", None,
     ["const RELEASE_TIMEOUT: Duration = Duration::from_secs(2);"], []),
    ("tunnel reservation needs a committed slot", HD + "key_negotiation/protocol.rs", None,
     ["only a committed ml_kem slot", "return Err(PublicError::Rejected);"], []),
    # Randomness.
    ("secrets get additional input", AE + "random.rs", None,
     ["aws_lc_sys::RAND_public_bytes(user_material", "aws_lc_sys::RAND_bytes_with_user_prediction_resistance("], []),
    ("static PSK blocking key is a secret draw", HD + "static_psk.rs", "fn blocking_key()",
     ["aether::random::secret_bytes::<32>()"], []),
    ("no compiled validation claim", AE + "random.rs", "impl std::fmt::Display for ProviderDescription",
     ["provider={} version={} mechanism={}"], ["FIPS", "validated", "certificate"]),
    ("gateway resolves the DRBG at start", HD + "main.rs", None, ["aether::random::configure()"], []),
    ("client resolves the DRBG at start", "apps/orion/src-tauri/src/main.rs", None,
     ["aether::random::configure().expect("], []),
    # Disk copies of private keys.
    ("gateway keys sealed at creation", HD + "key_negotiation/identity.rs", "pub(super) fn initialize_at(",
     ["let private_identity = Zeroizing::new(", "keystore\n        .store(", "write_public_atomic("], []),
    ("candidate keys sealed", HD + "key_negotiation/candidate.rs", "fn seal_candidate_identity_at(",
     ["Zeroizing::new(", "SealedKeystore::new(", ".store(", "write_public_atomic("], []),
    ("pending client keys sealed", OC + "enrollment.rs", "pub fn begin_enrollment(",
     ["pending.encode()?", "store.seal_named("], []),
    ("client identity sealed", OC + "identity_store.rs", "fn write_record(",
     ["seal(&plaintext)?", "write_private_atomic(&path, &sealed)"], []),
]

T = "key_negotiation::tests::"

SUITES = [
    (
        "aether",
        ["--features", "key-negotiation-signing", "--lib"],
        [
            "the_derived_psk_matches_the_specified_hkdf_info",
            "the_negotiation_values_are_pinned",
            "a_static_psk_is_exactly_thirty_two_bytes",
            "the_static_psk_commitment_differs_across_transactions",
            "a_static_psk_the_data_plane_cannot_read_is_refused_at_load",
            "every_static_psk_the_data_plane_installs_loads",
            "rust01_all_zero_identifiers_are_refused",
            "an_all_zero_nonce_is_refused_on_reception",
            "the_shipped_provider_produces_distinct_values",
            "the_shipped_provider_matches_the_profile_the_specification_asks_for",
            "a_provider_that_refuses_yields_no_bytes",
            "a_provider_answering_with_an_unfilled_buffer_fails_the_start_up_probe",
            "debug_reveals_neither_the_value_nor_its_length",
            "the_derived_debug_of_an_enclosing_structure_does_not_leak",
            "the_buffer_is_wiped_rather_than_merely_freed",
            "the_debug_of_a_running_configuration_reveals_no_secret",
            "two_encapsulations_yield_different_secrets",
        ],
    ),
    ("aether-key-negotiation", ["--lib"], ["a_failed_challenge_draw_is_answered_as_rejected"]),
    ("helios-provisioning", ["--lib"], ["admission_poses_the_gateway_keep_alive"]),
    (
        "helios-api",
        ["--lib"],
        ["a_refused_release_body_is_journalled_without_its_values"],
    ),
    (
        "heliosd",
        ["--bins"],
        [
            "an_in_tunnel_negotiation_renews_a_committed_slot",
            "an_in_tunnel_negotiation_cannot_post_a_first_psk",
            "a_vip_belonging_to_another_peer_is_not_admitted",
            "a_counter_that_went_backwards_rebases_instead_of_reclaiming",
            "a_committed_psk_is_reclaimed_at_its_byte_ceiling",
            "the_byte_baseline_is_read_at_the_commit",
            "the_lifetime_counts_from_the_pose_and_through_a_suspension",
            "periodic_reclaimer_clears_a_committed_psk_at_the_volume_ceiling",
            "a_suspend_counts_toward_the_lifetime_without_the_wall_clock",
            "the_wall_clock_alone_still_ends_the_lifetime",
            "a_backward_wall_clock_jump_does_not_reclaim",
            "a_forward_wall_clock_jump_does_not_reclaim_a_peer_that_still_speaks",
            "a_peer_gone_across_a_forward_wall_clock_jump_is_reclaimed_after_the_threshold",
            "real_silence_is_reclaimed_at_the_threshold",
            "silence_is_counted_from_the_handshake_read_at_the_commit",
            "a_slot_without_a_handshake_since_its_commit_is_reclaimed",
            "the_byte_ceiling_blocks_a_peer_whose_withdrawal_is_refused",
            "the_age_ceiling_blocks_only_once_every_withdrawal_was_refused_past_it",
            "neither_a_clock_stepped_back_nor_a_reset_counter_lifts_the_block",
            "a_refused_volume_withdrawal_is_asked_again_after_a_counter_reset",
            "a_release_after_commit_clears_the_same_transaction",
            "a_release_that_fails_to_clear_answers_as_a_no_op",
            "a_failed_clear_leaves_the_slot_owned_rather_than_orphaned",
            "a_rollback_after_the_commit_leaves_the_slot_alone",
            "unconfirmed_transaction_restores_the_previous_slot",
            "rolling_back_renewal_restores_the_committed_ml_kem_psk_and_owner",
            "the_sweep_revokes_a_committed_slot_and_its_static_baseline",
            "a_sealed_value_that_is_no_psk_blocks_its_peer_only",
            "no_psk_reaches_the_file_in_the_clear",
            "bootstrap_certificate_is_installed_and_read_with_the_public_tls_material",
        ],
    ),
    (
        "orion-core",
        ["--features", "certificate-signing", "--lib"],
        [
            "a_wide_tunnel_still_renews_inside",
            "a_narrow_tunnel_renews_through_the_public_port",
            "a_failed_renewal_schedules_the_next_attempt",
            "a_failed_confirmation_after_the_proof_keeps_the_renewed_psk",
            "a_renewal_cancelled_while_confirming_keeps_the_proven_psk",
            "a_renewal_without_a_handshake_puts_the_previous_psk_back",
            "a_renewal_cancelled_before_its_proof_puts_the_previous_psk_back",
            "an_expiry_during_a_renewal_that_fails_withdraws_the_candidate",
            "retries_back_off_up_to_fifteen_minutes",
            "at_one_hundred_percent_the_psk_is_erased_and_renewals_stop",
            "the_lifetime_triggers_at_nineteen_hours_twelve",
            "the_volume_triggers_at_eighty_gib",
            "the_psk_expires_at_one_hundred_percent_of_either_limit",
            "a_suspend_seen_only_by_the_wall_clock_still_counts",
            "a_suspend_hidden_by_a_wall_clock_moved_back_still_counts",
            "a_wall_clock_moved_back_never_delays_the_deadline",
            "a_release_whose_identity_load_hangs_gives_up_after_two_seconds",
            "a_release_whose_identity_load_blocks_gives_up_after_two_seconds",
            "a_lost_confirmation_is_repaired_up_to_a_verified_commit",
            "a_stale_handshake_on_a_negotiated_tunnel_renegotiates_by_itself",
            "the_repair_gives_up_after_its_budget_instead_of_looping",
            "a_successful_handshake_restores_the_repair_budget",
            "starting_a_same_profile_renegotiation_keeps_the_previous_receipt",
            "a_renewal_outcome_never_overwrites_a_newer_receipt",
            "a_failed_connection_gives_the_access_back",
            "an_expiry_while_up_takes_the_psk_off_the_data_plane",
            "a_withdrawal_that_fails_is_retried_on_the_next_tick",
            "debug_never_prints_private_material",
            "sealing_fails_loudly_where_no_protected_store_exists",
            "a_pending_record_round_trips_and_never_debugs_a_key",
        ],
    ),
]


if __name__ == "__main__":
    replay(
        "RUST-06",
        pathlib.Path(__file__).with_name("RUST-06.md"),
        ("cle", "obs", "vie"),
        lambda card: "RUST-06" in str(card.get("carriers")),
        FACTS,
        SUITES,
    )
