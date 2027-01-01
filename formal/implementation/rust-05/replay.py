#!/usr/bin/env python3
"""Replays the checks of the RUST-05 sheet and fails closed.

The sheet pins its inputs by git blob. This script refuses a drifted input, a
card of the property registers that the sheet does not list, a fuzz target the
surface inventory misses, an anchor whose line no longer holds the cited text,
an `unsafe` count that differs from the sheet, and a named test that did not
run and pass. Cargo is reached through scripts/wsl-cargo only.

    python3 -B -I formal/implementation/rust-05/replay.py [--static]

--static builds nothing and reports no verdict on the tests.
"""

import collections
import os
import pathlib
import re
import subprocess
import sys

import yaml

TASK = "RUST-05"
ROOT = pathlib.Path(__file__).resolve().parents[3]
SHEET = pathlib.Path(__file__).with_name(f"{TASK}.md")
K = "key_negotiation::tests::"
R = K + "rust01::"

TESTS = [
    (
        "aether",
        ["--features", "key-negotiation-signing"],
        [R + "rust01_" + name for name in (
            "every_wire_object_refuses_unknown_and_duplicated_members",
            "fixed_length_arrays_refuse_one_byte_more_or_less",
            "every_object_refuses_another_version",
            "all_zero_identifiers_are_refused",
            "mode_material_is_required_and_exactly_sized",
            "a_non_canonical_signature_text_is_refused",
            "an_unreduced_ml_kem_key_is_refused",
            "names_outside_the_canonical_form_are_currently_accepted",
        )]
        + [K + name for name in (
            "the_worst_case_frame_fits_the_bound",
            "unknown_fields_are_rejected",
            "a_request_with_a_non_canonical_key_is_refused",
            "classic_mode_is_refused_at_decoding",
        )]
        + [
            "ml_dsa::tests::a_key_or_signature_of_the_wrong_length_is_refused_before_any_arithmetic",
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
        ],
    ),
    (
        "helios-api",
        [],
        ["key_negotiation::tests::a_body_the_api_cannot_use_never_reaches_the_state_machine"],
    ),
]


def fail(message):
    sys.exit(f"REPLAY FAILED: {message}")


def parse_arguments():
    unknown = [a for a in sys.argv[1:] if a != "--static"]
    if unknown:
        sys.exit(f"usage: replay.py [--static]; unknown argument: {unknown[0]}")
    return "--static" in sys.argv[1:]


def git(*arguments):
    done = subprocess.run(["git", *arguments], cwd=ROOT, capture_output=True, text=True)
    if done.returncode != 0:
        fail(f"git {' '.join(arguments)} returned {done.returncode}")
    return done.stdout


def check_inputs(text):
    inputs = re.findall(r"\{path: ([^,]+), git_blob_or_sha256: ([0-9a-f]{40})\}", text)
    if not inputs:
        fail("the sheet pins no input")
    for path, blob in inputs:
        if not (ROOT / path).is_file() or git("hash-object", path).strip() != blob:
            fail(f"input drifted or missing: {path}")


def check_cards(text):
    carried = set()
    for path in sorted(ROOT.glob("formal/properties/prop-*/prop-*.yaml")):
        for card in yaml.safe_load(path.read_text(encoding="utf-8")).get("properties", []):
            if TASK in str(card.get("carriers")):
                carried.add(card["id"])
    rows = set(re.findall(r"^\| `([A-Z]+-\d\d-[PE]\d\d)` \|", text, re.M))
    if not carried or rows != carried:
        fail(f"cards differ, missing {sorted(carried - rows)}, extra {sorted(rows - carried)}")


def check_anchors(text):
    anchors = re.findall(r"^\| A\d+ \| `([^`:]+):(\d+)` \| `([^`]+)` \|", text, re.M)
    if not anchors:
        fail("the sheet cites no anchor")
    for path, line, fragment in anchors:
        fragment = fragment.replace("\\|", "|")
        lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
        if int(line) > len(lines) or fragment not in lines[int(line) - 1]:
            fail(f"anchor moved: {path}:{line} no longer holds {fragment!r}")


def check_fuzz_targets(text):
    present = {p.stem for p in ROOT.glob("fuzz/fuzz_targets/*.rs")}
    section = text.split("## Surfaces d'entrée", 1)[1].split("\n## ", 1)[0]
    listed = set()
    for row in re.findall(r"^\| S\d+ \|(.*)$", section, re.M):
        listed.update(re.findall(r"`([a-z0-9_]+)`", row.split("|")[1]))
    if listed != present:
        fail(f"fuzz targets differ, missing {sorted(present - listed)}, unknown {sorted(listed - present)}")
    for row in re.findall(r"^\| S\d+ \|(.*)$", section, re.M):
        for path in re.findall(r"`((?:crates|apps|tools)/[^`]+\.rs)`", row):
            if not (ROOT / path).is_file():
                fail(f"surface entry file missing: {path}")
    for path in ROOT.glob("fuzz/**/*.rs"):
        if "target" not in path.parts and "PskRelease" in path.read_text(encoding="utf-8"):
            fail(f"a fuzz source now reaches the release body: {path}")


def unsafe_counts():
    counts = collections.Counter()
    for name in git("ls-files", "crates", "apps", "tools").split():
        if not name.endswith(".rs") or re.search(r"(/tests/|tests\.rs$|test_root|kani_proofs)", name):
            continue
        found = 0
        for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
            code = line.split("//")[0]
            found += len(re.findall(r"\bunsafe\s*(?:\{|fn\b|impl\b|extern\b)", code))
        if found:
            parts = name.split("/")
            counts["/".join(parts[:3] if parts[0] == "apps" else parts[:2])] += found
    return dict(counts)


def check_unsafe(text):
    stated = {k: int(v) for k, v in re.findall(r"^\| U \| `([^`]+)` \| (\d+) \|", text, re.M)}
    actual = unsafe_counts()
    if stated != actual:
        fail(f"unsafe counts differ: sheet {stated}, tree {actual}")
    decoders = [
        *ROOT.glob("crates/aether-key-negotiation/src/**/*.rs"),
        *ROOT.glob("crates/heliosd/src/key_negotiation/**/*.rs"),
        *ROOT.glob("crates/aether/src/key_negotiation/**/*.rs"),
        ROOT / "crates/aether/src/pq.rs",
        ROOT / "crates/aether/src/ml_dsa.rs",
        ROOT / "crates/helios-api/src/key_negotiation.rs",
    ]
    for path in decoders:
        if path.name != "kani_proofs.rs" and re.search(
            r"\bunsafe\s*(?:\{|fn\b|impl\b)", path.read_text(encoding="utf-8")
        ):
            fail(f"unsafe code in a negotiation decoder: {path}")
    if "#![forbid(unsafe_code)]" not in (ROOT / "crates/aether-key-negotiation/src/lib.rs").read_text():
        fail("aether-key-negotiation no longer forbids unsafe code")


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


def main():
    static = parse_arguments()
    text = SHEET.read_text(encoding="utf-8")
    check_inputs(text)
    check_cards(text)
    check_anchors(text)
    check_fuzz_targets(text)
    check_unsafe(text)
    if static:
        print(f"{TASK}: inputs, cards, anchors, fuzz targets and unsafe counts consistent; nothing built, no verdict")
        return
    for package, features, names in TESTS:
        out = cargo(["test", "--locked", "-p", package, *features, "--lib", "--", "--exact", *names])
        passed = set(re.findall(r"^test (\S+) \.\.\. ok$", out, re.M))
        missing = sorted(set(names) - passed)
        if missing:
            fail(f"tests not run or not passed in {package}: {missing}")
        print(f"{package}: {len(names)} named tests passed", flush=True)
    print(f"{TASK}: static checks and targeted tests reproduced")


if __name__ == "__main__":
    main()
