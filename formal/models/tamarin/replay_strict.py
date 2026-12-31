"""Strict replay of one theory: fail closed on warnings, missing lemmas, timeouts
and unexpected counterexamples, for every listed variant."""

from pathlib import Path
import re
import subprocess
from tempfile import mkdtemp


def replay_all(model: Path, lemmas: set[str], variants, seconds: int = 200) -> None:
    # A misspelled flag would silently run the base model.
    text = model.read_text()
    unknown = sorted({flag for flags, _ in variants for flag in flags
                      if not re.search(rf"^#ifdef .*\b{flag}\b", text, re.MULTILINE)})
    if unknown:
        raise SystemExit(f"{model.name}: no such mutation flag: {unknown}")
    logs = Path(mkdtemp(prefix=f"helios-{model.parent.name}-"))
    print(f"Proof logs: {logs}", flush=True)
    for flags, negative in variants:
        name = "+".join(flags) or "BASE"
        result = subprocess.run(
            ["timeout", str(seconds), "tamarin-prover", "--quit-on-warning",
             "--derivcheck-timeout=100", "--prove", *(f"-D={flag}" for flag in flags),
             model.name, "+RTS", "-N2", "-M4G", "-RTS"],
            cwd=model.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        (logs / f"{model.stem}-{name}.log").write_text(result.stdout)
        rows = re.findall(
            r"^  (\w+) \((?:exists-trace|all-traces)\): (verified|falsified - found trace) \(",
            result.stdout.partition("summary of summaries:")[2], re.MULTILINE,
        )
        verified = {key for key, status in rows if status == "verified"}
        falsified = {key for key, status in rows if status == "falsified - found trace"}
        if (result.returncode or len(rows) != len(lemmas)
                or verified != lemmas - negative or falsified != negative):
            raise SystemExit(f"{name} failed (exit {result.returncode})\n{result.stdout[-3000:]}")
        print(f"{model.stem}/{name}: {len(verified)} verified, counterexamples: {sorted(falsified)}",
              flush=True)
