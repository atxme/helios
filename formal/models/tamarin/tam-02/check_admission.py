"""Replay TAM-02 and retain the complete Tamarin proof output outside Git."""

from pathlib import Path
import sys
from tempfile import mkdtemp

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tam-00"))
from replay import replay  # noqa: E402

REACH = {"reach_commit", "reach_revocation_after_channel", "reach_disclosed_tls_channel"}
LEMMAS = REACH | {
    "ide_01_p05_trust_read", "ide_01_p06_revoked_no_channel", "ide_01_p13_tls_key_needed",
    "ide_02_p01_resolve_first", "ide_02_p07_resolve_owner", "ide_02_p08_wg_of_peer",
    "ide_02_p09_commit_owner", "ide_03_p01_same_admission", "ide_03_p05_commit_trust",
    "ide_03_p11_targeted_leaf", "ide_04_p05_cert_wg", "ide_04_p11_pq_admitted",
}
# Mutation flags and the lemmas each one must falsify. An empty set is a
# comparison that another one already covers (TAM-02.md, redundant checks).
MUTATIONS = [
    ((), set()),
    (("NO_REVOKE_AT_OPEN",), {"ide_01_p06_revoked_no_channel"}),
    (("NO_RECHECK",), {"ide_03_p05_commit_trust"}),
    (("NO_TARGET",), {"ide_03_p11_targeted_leaf"}),
    (("RESOLVE_BY_WG",), {"ide_02_p07_resolve_owner"}),
    (("ANY_PQ",), {"ide_03_p01_same_admission", "ide_04_p11_pq_admitted"}),
    (("NO_WG_CHECK",), set()),
    (("SPLIT_SETS",), set()),
    (("NO_WG_CHECK", "ANY_PQ"), {
        "ide_02_p08_wg_of_peer", "ide_03_p01_same_admission",
        "ide_04_p05_cert_wg", "ide_04_p11_pq_admitted",
    }),
    (("NO_WG_CHECK", "SPLIT_SETS"), {
        "ide_02_p08_wg_of_peer", "ide_03_p01_same_admission", "ide_04_p05_cert_wg",
    }),
]

if __name__ == "__main__":
    logs = Path(mkdtemp(prefix="helios-tam-02-"))
    print(f"Proof logs: {logs}", flush=True)
    for flags, negative in MUTATIONS:
        replay(HERE / "admission.spthy", flags, LEMMAS, negative, logs)
