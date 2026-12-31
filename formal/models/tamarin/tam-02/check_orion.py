"""Replay the Orion side of TAM-02 and retain the proof output outside Git."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from replay_strict import replay_all  # noqa: E402

NAME = "ide_01_p07_profile_name"
ROOT = "ide_01_p08_root_of_the_read_state"
REVOKED = "ide_01_p09_not_revoked"
PIN = "ide_01_p10_enrolment_pin"
LEAF = "ide_01_p12_gateway_leaf"
PQ_STATE = "ide_03_p10_pq_leaf_of_the_read_state"
PQ_ISSUED = "ide_04_p04_pq_leaf_issued"
HOLDS = "ide_01_p12_possession"
LEMMAS = {"reach_with_state", "reach_without_state", "reach_after_rotation",
          "reach_disclosed_gateway_tls_key", "reach_revocation_after_reading", HOLDS,
          NAME, ROOT, REVOKED, PIN, LEAF, PQ_STATE, PQ_ISSUED}
# Mutation flags and the lemmas each set must falsify.
MUTATIONS = [
    ((), set()),
    # Redundant alone: the pin or the roots already exclude another name.
    (("NO_NAME",), set()),
    (("NO_NAME", "NO_PIN"), {NAME, PIN, LEAF}),
    (("NO_NAME", "NO_ROOT"), {NAME, ROOT, REVOKED, LEAF}),
    (("NO_ROOT",), {ROOT, REVOKED, LEAF}),
    (("NO_REVOCATION",), {REVOKED}),
    (("NO_PIN",), {PIN, LEAF}),
    (("PIN_WITH_STATE",), {ROOT, REVOKED}),
    (("STALE_STATE",), {REVOKED}),
    (("NO_READ",), {ROOT, REVOKED, PQ_STATE}),
    (("NO_POSSESSION",), {HOLDS}),
    # Redundant alone: the authorised fingerprint is an issued one.
    (("NO_PQ_CHAIN",), set()),
    (("NO_PQ_AUTHORISED",), {PQ_STATE}),
    (("NO_PQ_CHAIN", "NO_PQ_AUTHORISED"), {PQ_STATE, PQ_ISSUED}),
]

if __name__ == "__main__":
    replay_all(HERE / "orion.spthy", LEMMAS, MUTATIONS)
