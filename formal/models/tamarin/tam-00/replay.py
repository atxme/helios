"""Fail closed on warnings, missing lemmas and unexpected counterexamples."""

from pathlib import Path
import re
import subprocess


def replay(model: Path, flags: tuple[str, ...], expected: set[str], negative: set[str],
           logs: Path | None = None) -> None:
    name = "+".join(flags) or "BASE"
    result = subprocess.run(
        ["timeout", "90", "tamarin-prover", "--quit-on-warning", "--prove",
         *(f"-D={flag}" for flag in flags), model.name, "+RTS", "-N2", "-M2G", "-RTS"],
        cwd=model.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    output = result.stdout
    if logs is not None:
        (logs / f"{model.stem}-{name}.log").write_text(output)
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
    print(f"{model.stem}/{name}: {len(verified)} verified, expected counterexamples: {sorted(falsified)}",
          flush=True)
