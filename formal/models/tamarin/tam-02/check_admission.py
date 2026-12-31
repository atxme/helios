"""Replay TAM-02 and retain the complete Tamarin proof output outside Git."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from replay_strict import replay_all  # noqa: E402

REACH = {
    "reach_commit", "reach_revocation_after_channel", "reach_disclosed_tls_channel",
    "reach_adversary_request_accepted", "reach_revocation_between_reading_and_commit",
}
BY_CONSTRUCTION = {"ide_01_p05_trust_read", "ide_01_p13_tls_key_needed", "ide_02_p01_resolve_first"}
P06 = "ide_01_p06_read_at_open"
P07 = "ide_02_p07_resolve_owner"
P08 = "ide_02_p08_wg_of_peer"
P09 = "ide_02_p09_commit_owner"
ADMISSION = "ide_03_p01_same_admission"
READ_COMMIT = "ide_03_p05_read_before_commit"
TARGET = "ide_03_p11_targeted_leaf"
CERT = "ide_04_p05_certificate_key"
PINNED = "ide_04_p11_pq_admitted"
LEMMAS = REACH | BY_CONSTRUCTION | {P06, P07, P08, P09, ADMISSION, READ_COMMIT, TARGET, CERT, PINNED}
# Mutation flags and the lemmas each one must falsify. An empty set is a check
# that another one covers (TAM-02.md, redundant checks).
MUTATIONS = [
    ((), set()),
    (("STALE_OPEN",), {P06}),
    (("NO_RECHECK",), {READ_COMMIT}),
    (("NO_TARGET",), set()),
    (("NO_GW_TARGET",), set()),
    (("NO_TARGET", "NO_GW_TARGET"), {TARGET}),
    (("RESOLVE_BY_WG",), {P07}),
    (("NO_PEER_RECHECK",), set()),
    (("RESOLVE_BY_WG", "NO_PEER_RECHECK"), {P07, P09, ADMISSION}),
    (("ANY_PQ",), {ADMISSION, CERT, PINNED}),
    (("NO_WG_CHECK",), set()),
    (("NO_CERT_WG",), set()),
    (("SPLIT_SETS",), set()),
    (("NO_WG_CHECK", "ANY_PQ"), {P08, ADMISSION, CERT, PINNED}),
    (("NO_CERT_WG", "ANY_PQ"), {ADMISSION, CERT, PINNED}),
    (("NO_WG_CHECK", "SPLIT_SETS"), {P08, ADMISSION, CERT, PINNED}),
    (("NO_CERT_WG", "NO_WG_CHECK"), {P08, CERT}),
]


if __name__ == "__main__":
    replay_all(HERE / "admission.spthy", LEMMAS, MUTATIONS)
