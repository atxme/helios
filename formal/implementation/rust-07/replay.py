#!/usr/bin/env python3
"""Replays the checks of the RUST-07 sheet and fails closed.

The sheet pins repository inputs by git blob and the dependency sources it cites
by SHA-256. This script refuses a drifted input, a card the sheet does not list,
a dependency row that differs from Cargo.lock, a crate named by deny.toml that
is locked and not listed, an anchor whose line no longer holds the cited text, a
second door to ML-KEM or ML-DSA, and then, without --static, a dependency graph,
advisory or licence result that differs from the sheet and a named test that
did not run and pass. Cargo is reached through scripts/wsl-cargo only. Nothing
here judges the strength of a primitive.

    python3 -B -I formal/implementation/rust-07/replay.py [--static]

--static starts no cargo and reports no verdict.
"""

import hashlib
import os
import pathlib
import re
import subprocess
import sys
import tomllib

import yaml

TASK = "RUST-07"
ROOT = pathlib.Path(__file__).resolve().parents[3]
SHEET = pathlib.Path(__file__).with_name(f"{TASK}.md")
CARGO_HOME = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
R = "key_negotiation::tests::rust01::rust01_"

TESTS = [
    (
        "aether",
        ["--features", "key-negotiation-signing"],
        "--lib",
        [
            "pq::tests::malformed_public_key_is_rejected",
            "pq::tests::malformed_ciphertext_is_rejected",
            R + "an_unreduced_ml_kem_key_is_refused",
            "ml_dsa::tests::a_key_or_signature_of_the_wrong_length_is_refused_before_any_arithmetic",
            "random::tests::the_shipped_provider_matches_the_profile_the_specification_asks_for",
            "random::tests::a_provider_that_refuses_yields_no_bytes",
            "random::tests::a_provider_answering_with_an_unfilled_buffer_fails_the_start_up_probe",
        ],
    ),
    (
        "heliosd",
        [],
        "--bins",
        ["key_negotiation::tests::interop::the_gateway_and_orion_derive_the_same_psk"],
    ),
]


def fail(message):
    sys.exit(f"REPLAY FAILED: {message}")


def parse_arguments():
    unknown = [a for a in sys.argv[1:] if a != "--static"]
    if unknown:
        sys.exit(f"usage: replay.py [--static]; unknown argument: {unknown[0]}")
    return "--static" in sys.argv[1:]


def check_inputs(text):
    inputs = re.findall(r"\{path: ([^,]+), git_blob_or_sha256: ([0-9a-f]{40})\}", text)
    if not inputs:
        fail("the sheet pins no input")
    for path, blob in inputs:
        done = subprocess.run(
            ["git", "hash-object", path], cwd=ROOT, capture_output=True, text=True
        )
        if done.returncode != 0 or done.stdout.strip() != blob:
            fail(f"input drifted or missing: {path}")


def registry_file(relative):
    found = sorted(CARGO_HOME.glob(f"registry/src/index.crates.io-*/{relative}"))
    if not found:
        fail(f"dependency source absent from the Cargo registry: {relative}")
    return found[0]


def check_external_inputs(text):
    inputs = re.findall(r"\{crate_file: ([^,]+), git_blob_or_sha256: ([0-9a-f]{64})\}", text)
    if not inputs:
        fail("the sheet pins no dependency source")
    for path, digest in inputs:
        if hashlib.sha256(registry_file(path).read_bytes()).hexdigest() != digest:
            fail(f"dependency source drifted: {path}")


def check_cards(text):
    carried = set()
    for path in sorted(ROOT.glob("formal/properties/prop-*/prop-*.yaml")):
        for card in yaml.safe_load(path.read_text(encoding="utf-8")).get("properties", []):
            if TASK in str(card.get("carriers")):
                carried.add(card["id"])
    rows = set(re.findall(r"^\| `([A-Z]+-\d\d-[PE]\d\d)` \|", text, re.M))
    if not carried or rows != carried:
        fail(f"cards differ, missing {sorted(carried - rows)}, extra {sorted(rows - carried)}")


def check_dependencies(text):
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    versions = {}
    for package in packages:
        versions.setdefault(package["name"], []).append(package)
    rows = re.findall(r"^\| D \| `([^`]+)` \| `([^`]+)` \| `([0-9a-f]{16})` \| (.*) \|$", text, re.M)
    if not rows:
        fail("the sheet lists no dependency")
    listed = {name for name, *_ in rows}
    deny = tomllib.loads((ROOT / "deny.toml").read_text(encoding="utf-8"))["bans"]["deny"]
    crypto = {e["crate"] for e in deny if "ADR-009" in e.get("reason", "")}
    unlisted = sorted(crypto & set(versions) - listed)
    if unlisted:
        fail(f"locked crates named by deny.toml are not listed: {unlisted}")
    expected = set()
    for name in listed:
        for package in versions.get(name, []):
            users = set()
            for other in packages:
                for dependency in other.get("dependencies", []):
                    words = dependency.split()
                    if words[0] == name and (len(words) == 1 or words[1] == package["version"]):
                        users.add(other["name"])
            expected.add((name, package["version"], package["checksum"][:16], tuple(sorted(users))))
    stated = {
        (name, version, checksum, tuple(sorted(re.findall(r"`([^`]+)`", users))))
        for name, version, checksum, users in rows
    }
    if stated != expected:
        fail(f"dependency rows differ from Cargo.lock: {sorted(stated ^ expected)}")


def check_anchors(text):
    anchors = re.findall(r"^\| A\d+ \| `([^`:]+):(\d+)` \| `([^`]+)` \|", text, re.M)
    if not anchors:
        fail("the sheet cites no anchor")
    for path, line, fragment in anchors:
        source = ROOT / path if (ROOT / path).is_file() else registry_file(path)
        lines = source.read_text(encoding="utf-8").splitlines()
        if int(line) > len(lines) or fragment.replace("\\|", "|") not in lines[int(line) - 1]:
            fail(f"anchor moved: {path}:{line} no longer holds {fragment!r}")


def check_doors():
    """ML-KEM and ML-DSA are reached from their one module each, tests aside."""
    doors = {
        r"\bML_KEM_1024\b": {"crates/aether/src/pq.rs"},
        r"\bML_DSA_87\b": {"crates/aether/src/ml_dsa.rs"},
        r"\bML_DSA_65\b": {"crates/aether/src/sig.rs"},
        r"\bKey::generate\(": set(),
    }
    files = [
        path
        for base in ("crates", "apps", "tools")
        for path in (ROOT / base).rglob("*.rs")
        if not re.search(r"(/tests/|tests\.rs$|/target/)", str(path))
    ]
    for pattern, allowed in doors.items():
        found = {
            str(path.relative_to(ROOT))
            for path in files
            if re.search(pattern, path.read_text(encoding="utf-8"))
        }
        if found != allowed:
            fail(f"callers of {pattern} differ: {sorted(found)}")


def check_public_key_callers():
    """E1: the one production call of defguard's Key::public_key.

    Looked for in the files that name defguard_wireguard_rs and in their
    submodules. A fix or a new caller changes the count and fails the replay.
    """
    sources = [
        path
        for base in ("crates", "apps", "tools")
        for path in (ROOT / base).rglob("*.rs")
        if "target" not in path.relative_to(ROOT).parts
    ]
    users = [p for p in sources if "defguard_wireguard_rs" in p.read_text(encoding="utf-8")]
    scope = set(users)
    for path in users:
        scope.update(p for p in sources if path.with_suffix("") in p.parents)
    found = {}
    for path in scope:
        if re.search(r"(/tests/|tests\.rs$)", str(path)):
            continue
        count = sum(
            len(re.findall(r"\.public_key\(\)|\bKey::public_key\b", line.split("//")[0]))
            for line in path.read_text(encoding="utf-8").splitlines()
        )
        if count:
            found[str(path.relative_to(ROOT))] = count
    if found != {"crates/orion-core/src/backend/wireguard.rs": 1}:
        fail(f"callers of defguard Key::public_key differ from E1: {found}")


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


def check_graph():
    for target, expected in (
        ("x86_64-pc-windows-msvc", set()),
        ("x86_64-unknown-linux-gnu", {"defguard_boringtun"}),
        ("all", {"defguard_boringtun", "quinn-proto"}),
    ):
        out = cargo(
            ["tree", "--offline", "--locked", "--all-features", "--target", target,
             "-e", "normal", "-i", "ring", "--prefix", "depth"]
        )
        parents = set(re.findall(r"^1([A-Za-z0-9_-]+) v", out, re.M))
        if parents != expected:
            fail(f"ring parents on {target}: {sorted(parents)}")
        print(f"ring on {target}: {sorted(parents) or 'absent'}", flush=True)


def check_policy(text):
    out = cargo(["deny", "--offline", "--log-level", "warn", "check"])
    if "advisories ok, bans ok, licenses ok, sources ok" not in out:
        fail("cargo deny did not report the four checks ok")
    out = cargo(["audit", "--no-fetch"])
    found = set(re.findall(r"RUSTSEC-\d{4}-\d{4}", "\n".join(
        line for line in out.splitlines() if line.startswith("ID:")
    )))
    stated = set(re.findall(r"^\| W \| `(RUSTSEC-\d{4}-\d{4})` \|", text, re.M))
    if found != stated or "Vulnerable crates found" in out or "vulnerabilities found" in out:
        print(out[-4000:])
        fail(f"cargo audit differs from the sheet (advisory database may have moved): {sorted(found ^ stated)}")
    print("cargo deny: ok; cargo audit: no vulnerability, warnings as listed", flush=True)


def main():
    static = parse_arguments()
    text = SHEET.read_text(encoding="utf-8")
    check_inputs(text)
    check_external_inputs(text)
    check_cards(text)
    check_dependencies(text)
    check_anchors(text)
    check_doors()
    check_public_key_callers()
    if static:
        print(f"{TASK}: inputs, cards, dependencies and anchors consistent; no cargo, no verdict")
        return
    check_graph()
    check_policy(text)
    for package, features, target, names in TESTS:
        out = cargo(["test", "--locked", "-p", package, *features, target, "--", "--exact", *names])
        passed = set(re.findall(r"^test (\S+) \.\.\. ok$", out, re.M))
        missing = sorted(set(names) - passed)
        if missing:
            fail(f"tests not run or not passed in {package}: {missing}")
        print(f"{package}: {len(names)} named tests passed", flush=True)
    print(f"{TASK}: static checks, graph, policy and targeted tests reproduced")


if __name__ == "__main__":
    main()
