"""Replay TAM-08 and retain the complete Tamarin proof output outside Git."""

from pathlib import Path
import subprocess
import sys
from tempfile import mkdtemp

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from replay_strict import replay_all  # noqa: E402

E01 = "reach_static_negotiation"
P01 = "cle_03_p01_candidate_is_configured"
P02 = "cle_03_p02_psk_secret"
P05 = "cle_03_p05_commitment_binds_context"
P01B = "cle_03_p01_candidate_is_the_committed_psk"
# Mutation flags and the lemmas each one must falsify.
MUTATIONS = [
    ((), set()),
    (("DERIVE_STATIC",), {P01, P01B}),
    (("PLAIN_FINGERPRINT",), {P02, P05}),
    (("NO_CHALLENGE_IN_MAC",), {P05}),
    (("NO_T",), {P05}),
    (("NO_N",), {P05}),
    (("NO_CWG",), {P05}),
    (("NO_GWG",), {P05}),
]


def replay_equivalence(seconds: int = 300) -> None:
    """CLE-03-P03: observational equivalence, and its stable-fingerprint control."""
    logs = Path(mkdtemp(prefix="helios-tam-08-diff-"))
    print(f"Proof logs: {logs}", flush=True)
    for flags, expected in (((), "verified"),
                            (("STABLE_FINGERPRINT",), "falsified - found trace")):
        name = "+".join(flags) or "BASE"
        result = subprocess.run(
            ["timeout", str(seconds), "tamarin-prover", "--diff", "--quit-on-warning",
             "--derivcheck-timeout=100", "--prove", *(f"-D={flag}" for flag in flags),
             "unlinkable.spthy", "+RTS", "-N2", "-M4G", "-RTS"],
            cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        (logs / f"unlinkable-{name}.log").write_text(result.stdout)
        summary = result.stdout.partition("summary of summaries:")[2]
        if result.returncode or f"Observational_equivalence : {expected} (" not in summary:
            raise SystemExit(f"{name} failed (exit {result.returncode})\n{result.stdout[-3000:]}")
        print(f"unlinkable/{name}: {expected}", flush=True)


if __name__ == "__main__":
    replay_all(HERE / "static.spthy", {E01, P01, P01B, P02, P05}, MUTATIONS)
    replay_equivalence()
