"""Shared runner for the TChecker models of phase 06 (TIM-00 to TIM-02)."""

import resource
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

TIMEOUT_S = 120
MEMORY_BYTES = 2 * 1024**3
ESTABLISHED = "établie sous hypothèses"
CONTRADICTED = "contredite dans le modèle"
OPEN = "ouverte"


@dataclass(frozen=True)
class Property:
    """A safety property: no `bad` label is reachable in the faithful model."""

    model: str
    bad: tuple
    witnesses: tuple
    mutations: tuple  # (name, ((old, new), ...), bad label it must reach)
    expected: str = ESTABLISHED


def _limit():
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))


def run(command):
    return subprocess.run(command, capture_output=True, text=True,
                          timeout=TIMEOUT_S, preexec_fn=_limit, check=False)


def mutate(text, edits):
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"mutation anchor not unique: {old!r}")
        text = text.replace(old, new)
    return text


def reachable(text, label):
    """True or False from `tck-reach`; any tool error raises."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "model.tck"
        path.write_text(text, encoding="utf-8")
        done = run(["tck-reach", "-a", "reach", "-l", label, str(path)])
    output = done.stdout + done.stderr
    verdicts = [line for line in output.splitlines()
                if line.startswith("REACHABLE ")]
    if done.returncode or "ERROR" in output or len(verdicts) != 1:
        raise RuntimeError(f"tck-reach failed on label {label}: {output}")
    return verdicts[0] == "REACHABLE true"


def select(argv, known):
    """Returns the selected names, or exits before running anything."""
    unknown = [name for name in argv if name not in known]
    if unknown:
        print(f"unknown argument(s): {' '.join(unknown)}; known: "
              f"{' '.join(known)}", file=sys.stderr)
        sys.exit(2)
    return argv or list(known)


def check(directory, properties, observations, argv):
    """Replays properties and observations, recomputes every verdict.

    `observations` maps a name to (model, label, expected reachability).
    """
    names = select(argv, list(properties) + list(observations))
    failed = False

    def load(model):
        return (Path(directory) / model).read_text(encoding="utf-8")

    for name in names:
        if name in observations:
            model, label, expected = observations[name]
            actual = reachable(load(model), label)
            failed |= actual != expected
            print(f"{name}: reachable={actual} expected={expected} "
                  f"{'ok' if actual == expected else 'MISMATCH'}")
            continue
        prop = properties[name]
        text = load(prop.model)
        violated = [label for label in prop.bad if reachable(text, label)]
        vacuous = [label for label in prop.witnesses
                   if not reachable(text, label)]
        undetected = [
            mutation for mutation, edits, label in prop.mutations
            if not reachable(mutate(text, edits), label)
        ]
        if violated:
            verdict = CONTRADICTED
        elif vacuous or undetected or not prop.mutations or not prop.witnesses:
            verdict = OPEN
        else:
            verdict = ESTABLISHED
        failed |= verdict != prop.expected
        print(f"{name}: violated={violated} missing_witnesses={vacuous} "
              f"undetected_mutations={undetected} "
              f"mutations={len(prop.mutations)} verdict={verdict} "
              f"{'ok' if verdict == prop.expected else 'MISMATCH'}")
    print("FAIL" if failed else "PASS")
    return 1 if failed else 0
