"""Replay TAM-FRA-02 and retain the complete Tamarin proof output outside Git."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from replay_strict import replay_all  # noqa: E402

ONCE_SPENT = "fra_02_p01_consumed_once"
ONCE = "fra_02_p02_accepted_once"
ISSUED = "fra_02_p03_issued_before"
TARGET = "fra_02_p04_target"
RESTART = "fra_02_p05_issued_since_restart"
ORDER = "fra_02_p06_issue_consume_accept"
TERM = "fra_02_p07_request_once"
BOUND = "fra_02_p08_connections_challenge"
LEMMAS = {"e01_nominal", "e02_replay_refused", "e03_accepted_after_restart",
          "e04_relay_refused",
          ONCE_SPENT, ONCE, ISSUED, TARGET, RESTART, ORDER, TERM, BOUND}
# Mutation flags and the lemmas each one must falsify.
MUTATIONS = [
    ((), set()),
    (("NO_CHALLENGE_CHECK",), {ONCE, ISSUED, RESTART, ORDER, TERM, BOUND}),
    (("KEEPS_CHALLENGE",), {ONCE_SPENT, ONCE, TERM}),
    (("NO_TARGET_CHECK",), {TARGET}),
    (("SURVIVES_RESTART",), {RESTART}),
    (("LATE_CONSUME",), {ORDER}),
]

if __name__ == "__main__":
    replay_all(HERE / "challenge.spthy", LEMMAS, MUTATIONS)
