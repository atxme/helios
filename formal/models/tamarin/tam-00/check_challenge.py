"""Replay the exploratory challenge checks locally with Tamarin 1.12.0."""

from pathlib import Path
import re
import subprocess


MODEL = Path(__file__).with_name("challenge.spthy")
INVARIANTS = {
    "reachable_match", "reachable_cross_connection_rejection", "resolved_before_issue",
    "consumed_only_if_issued", "first_read_spends_local_value", "issued_once",
    "match_uses_presented_value", "reachable_unknown", "reachable_rng", "reachable_missing",
    "reachable_duplicate", "reachable_close", "reachable_expired",
}
COLLISIONS = {"distinct_values_across_connections", "no_repeated_pair_across_connections"}
RESTORATION = {"spent_once", "no_match_after_mismatch", "terminal"}


def check(*flags: str) -> None:
    # Tamarin also exits successfully when it finds a counterexample.
    expected = INVARIANTS | COLLISIONS | RESTORATION
    negative = set() if "FRESH" in flags else COLLISIONS.copy()
    if "RETRY" in flags:
        negative.update(RESTORATION)
    name = "+".join(flags) or "BASE"
    result = subprocess.run(
        ["timeout", "90", "tamarin-prover", "--quit-on-warning", "--prove",
         *(f"-D={flag}" for flag in flags), str(MODEL), "+RTS", "-N2", "-M2G", "-RTS"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    output = result.stdout
    summary = output.partition("summary of summaries:")[2]
    rows = re.findall(
        r"^  (\w+) \((?:exists-trace|all-traces)\): (verified|falsified - found trace) \(",
        summary, re.MULTILINE,
    )
    verified = {key for key, status in rows if status == "verified"}
    falsified = {key for key, status in rows if status == "falsified - found trace"}
    if (result.returncode or len(rows) != len(expected)
            or verified != expected - negative or falsified != negative):
        raise SystemExit(f"{name} failed (exit {result.returncode})\n{output[-3000:]}")
    print(f"{name}: {len(verified)} verified, expected counterexamples: {sorted(falsified)}",
          flush=True)


if __name__ == "__main__":
    check()
    check("FRESH")
    check("RETRY")
    check("FRESH", "RETRY")
