"""Replay the exploratory challenge checks locally with Tamarin 1.12.0."""

from pathlib import Path
from replay import replay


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
    replay(MODEL, flags, expected, negative)


if __name__ == "__main__":
    check()
    check("FRESH")
    check("RETRY")
    check("FRESH", "RETRY")
