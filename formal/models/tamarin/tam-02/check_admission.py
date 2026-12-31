"""Replay TAM-02 and retain the complete Tamarin proof output outside Git."""

from pathlib import Path
import re
import subprocess
from tempfile import mkdtemp

HERE = Path(__file__).resolve().parent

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


def replay(flags, negative, logs):
    """Fail closed on warnings, missing lemmas and unexpected counterexamples."""
    name = "+".join(flags) or "BASE"
    result = subprocess.run(
        ["timeout", "150", "tamarin-prover", "--quit-on-warning", "--derivcheck-timeout=80",
         "--prove", *(f"-D={flag}" for flag in flags), "admission.spthy",
         "+RTS", "-N2", "-M2G", "-RTS"],
        cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    (logs / f"admission-{name}.log").write_text(result.stdout)
    rows = re.findall(
        r"^  (\w+) \((?:exists-trace|all-traces)\): (verified|falsified - found trace) \(",
        result.stdout.partition("summary of summaries:")[2], re.MULTILINE,
    )
    verified = {key for key, status in rows if status == "verified"}
    falsified = {key for key, status in rows if status == "falsified - found trace"}
    if (result.returncode or len(rows) != len(LEMMAS)
            or verified != LEMMAS - negative or falsified != negative):
        raise SystemExit(f"{name} failed (exit {result.returncode})\n{result.stdout[-3000:]}")
    print(f"admission/{name}: {len(verified)} verified, expected counterexamples: {sorted(falsified)}",
          flush=True)


if __name__ == "__main__":
    logs = Path(mkdtemp(prefix="helios-tam-02-"))
    print(f"Proof logs: {logs}", flush=True)
    for flags, negative in MUTATIONS:
        replay(flags, negative, logs)
