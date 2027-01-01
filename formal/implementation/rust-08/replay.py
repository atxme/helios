#!/usr/bin/env python3
"""Replays the checks of the RUST-08 sheet and fails closed.

The sheet pins its inputs by git blob. This script refuses a drifted input, a
catalogue event without exactly one row, a state machine transition the sheet
does not list, a cited function or journal literal that is not in the cited
file, a cited test that does not exist, did not run or did not pass, and a
figure that differs from the recomputed one. Cargo is reached through
scripts/wsl-cargo only.

    python3 -B -I formal/implementation/rust-08/replay.py [--static]

--static runs no test and reports no verdict on them.
"""

import collections
import os
import pathlib
import re
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
SHEET = pathlib.Path(__file__).with_name("RUST-08.md")
REFERENCE = ROOT / "formal/specification/reference"
EVENTS = REFERENCE / "spec-events/events.yaml"
STATES = REFERENCE / "spec-state/state.yaml"
ALIASES = {
    "A/": "crates/aether/src/",
    "AS/": "crates/astra-operator/src/",
    "API/": "crates/helios-api/src/",
    "D/": "crates/heliosd/src/",
    "E/": "crates/orion-engine/src/",
    "H/": "crates/heliosd/src/key_negotiation/",
    "N/": "crates/aether-key-negotiation/src/",
    "O/": "crates/orion-core/src/",
    "P/": "crates/helios-provisioning/src/",
    "R/": "crates/astra/src/",
}
STATE_NAMES = ("testée", "lue", "écart", "absente", "hors code")
# Test modules that only exist behind a feature.
FEATURES = {"orion-core": "certificate-signing"}
VERDICTS = ("établie sous hypothèses", "contredite dans le modèle", "ouverte")


def fail(message):
    sys.exit(f"REPLAY FAILED: {message}")


def expand(path):
    alias, _, rest = path.partition("/")
    return ALIASES.get(alias + "/", alias + "/") + rest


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
    return {path for path, _ in inputs}


def quoted(cell):
    return re.findall(r"`([^`]+)`", cell)


def parse_rows(text):
    rows = {}
    pattern = re.compile(r"^\| `([A-Za-z]+)` \|(.*)\|$", re.M)
    for name, rest in pattern.findall(text):
        cells = [cell.strip() for cell in rest.split(" | ")]
        if len(cells) != 5:
            fail(f"row {name} has {len(cells)} cells")
        if name in rows:
            fail(f"event listed twice: {name}")
        code, journal, tests, state, gap = cells
        rows[name] = {
            "code": quoted(code),
            "journal": re.findall(r"«([^»]+)»", journal),
            "tests": quoted(tests),
            "state": state,
            "gaps": re.findall(r"E\d+", gap),
        }
    return rows


def normalized(source):
    """Rust source with the continued string literals joined."""
    return re.sub(r"\\\n[ \t]*", "", source)


def check_rows(text, rows, pinned):
    events = [event["id"] for event in yaml.safe_load(EVENTS.read_text("utf-8"))["events"]]
    if sorted(events) != sorted(rows):
        missing = sorted(set(events) - set(rows))
        extra = sorted(set(rows) - set(events))
        fail(f"events differ, missing {missing}, extra {extra}")
    declared = set(re.findall(r"^- `(E\d+)`", text, re.M))
    sources = {}
    for name, row in rows.items():
        if row["state"] not in STATE_NAMES:
            fail(f"{name}: unknown state {row['state']}")
        if row["state"] == "testée" and not (row["code"] and row["tests"]):
            fail(f"{name}: a tested row needs code and a test")
        if row["state"] == "lue" and not row["code"]:
            fail(f"{name}: a read row needs code")
        if row["state"] == "écart" and not row["gaps"]:
            fail(f"{name}: a gap row names no gap")
        if set(row["gaps"]) - declared:
            fail(f"{name}: undeclared gap {row['gaps']}")
        cited = []
        for anchor in row["code"]:
            path, _, symbol = anchor.rpartition(":")
            path = expand(path)
            if path not in pinned:
                fail(f"{name}: {path} is not a pinned input")
            source = sources.setdefault(path, normalized((ROOT / path).read_text("utf-8")))
            if not re.search(rf"\bfn {symbol}\b", source):
                fail(f"{name}: no function {symbol} in {path}")
            cited.append(source)
        for literal in row["journal"]:
            if not any(literal in source for source in cited):
                fail(f"{name}: journal text not found in the cited files: {literal}")


def check_transitions(text, rows):
    expected = {
        transition["id"]: transition.get("trigger") or transition.get("event")
        for transition in yaml.safe_load(STATES.read_text("utf-8"))["transitions"]
    }
    listed = {
        name: (event, state)
        for name, event, state in re.findall(
            r"^\| (TR-\w+) \| (\w+) \| ([^|]+?) \|$", text, re.M
        )
    }
    if set(expected) != set(listed):
        fail(f"transitions differ: {sorted(set(expected) ^ set(listed))}")
    for name, (event, state) in listed.items():
        if expected[name] != event or rows[event]["state"] != state:
            fail(f"{name}: expected {expected[name]} in state {rows[expected[name]]['state']}")
    return len(expected)


def figures(rows, transitions):
    states = collections.Counter(row["state"] for row in rows.values())
    silent = sum(1 for row in rows.values() if not row["journal"])
    return (
        f"{len(rows)} événements, {transitions} transitions ; "
        + ", ".join(f"{states[state]} « {state} »" for state in STATE_NAMES)
        + f" ; {silent} sans ligne de journal citée"
    )


def locate_tests(names, pinned):
    """Each cited test, grouped by the cargo invocation that runs it."""
    found = collections.defaultdict(set)
    for path in sorted(pinned):
        parts = path.split("/")
        if parts[0] != "crates" or not path.endswith(".rs"):
            continue
        source = (ROOT / path).read_text("utf-8")
        for name in names:
            if re.search(rf"#\[(?:tokio::)?test[^\n]*\n(?:\s*(?:#\[|//)[^\n]*\n)*\s*(?:async )?fn {name}\b", source):
                if parts[2] == "tests":
                    target = ("--test", parts[3].removesuffix(".rs"))
                else:
                    target = ("--bins",) if parts[1] == "heliosd" else ("--lib",)
                found[(parts[1], target)].add(name)
    missing = sorted(set(names) - set().union(*found.values()))
    if missing:
        fail(f"cited tests not found in the pinned files: {missing}")
    return found


def run_tests(groups):
    env = dict(os.environ, RUSTUP_TOOLCHAIN="1.100.0", CARGO_INCREMENTAL="0")
    env.setdefault("CARGO_BUILD_JOBS", "2")
    for (package, target), names in sorted(groups.items()):
        command = [str(ROOT / "scripts/wsl-cargo"), "test", "-p", package, *target]
        command += ["--features", FEATURES[package]] if package in FEATURES else []
        command.append("--")
        done = subprocess.run(
            [*command, *sorted(names)],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if done.returncode != 0:
            print(done.stdout[-6000:])
            fail(f"cargo test -p {package} returned {done.returncode}")
        passed = {
            test.rsplit("::", 1)[-1]
            for test in re.findall(r"^test (\S+)(?: - should panic)? \.\.\. ok$", done.stdout, re.M)
        }
        missing = sorted(names - passed)
        if missing:
            fail(f"tests not run or not passed in {package}: {missing}")
        print(f"{package}: {len(names)} named tests passed", flush=True)


def main():
    arguments = sys.argv[1:]
    if arguments not in ([], ["--static"]):
        print(f"usage: replay.py [--static]; unknown arguments: {arguments}", file=sys.stderr)
        sys.exit(2)
    text = SHEET.read_text("utf-8")
    pinned = check_inputs(text)
    rows = parse_rows(text)
    check_rows(text, rows, pinned)
    transitions = check_transitions(text, rows)
    computed = figures(rows, transitions)
    if computed not in text:
        fail(f"the sheet does not carry the recomputed figures: {computed}")
    verdict = re.search(r"^verdict: (.+)$", text, re.M)
    if not verdict or verdict.group(1) not in VERDICTS:
        fail("the verdict is not one of the three accepted values")
    names = {name for row in rows.values() for name in row["tests"]}
    groups = locate_tests(names, pinned)
    print(computed)
    if arguments:
        print("RUST-08: sheet consistent with its inputs; no test run, no verdict")
        return
    run_tests(groups)
    print(f"RUST-08: {len(names)} cited tests passed; sheet verdict: {verdict.group(1)}")


if __name__ == "__main__":
    main()
