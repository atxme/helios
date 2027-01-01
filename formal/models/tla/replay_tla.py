"""Fail-closed TLC runner shared by the TLA+ replay scripts of this directory.

A variant is one TLC run: one mutation, a set of invariants and the expected
outcome. Anything but the exact expected outcome fails the replay.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

NO_ERROR = "Model checking completed. No error has been found."
BEHAVIOR = "Error: The behavior up to this point is:"


@dataclass
class Variant:
    name: str
    mutation: str
    invariants: list
    violates: str | None = None  # None: every invariant must hold
    constants: dict = field(default_factory=dict)


def _fail(message):
    print(f"FAIL {message}", flush=True)
    return False


def check_plan(source, variants, safety, exempt):
    """Rejects a plan that leaves an invariant without control or names a ghost."""
    ok = True
    defined = set(re.findall(r"^(\w+) ==", source, re.MULTILINE))
    listed = {name for v in variants for name in v.invariants}
    for name in sorted(listed - defined):
        ok = _fail(f"plan: invariant {name} is not defined in the module")
    controlled = {v.violates for v in variants if v.violates}
    for name in safety:
        if name not in controlled:
            ok = _fail(f"plan: invariant {name} has no negative control")
        if not any(v.mutation == "none" and v.violates is None and name in v.invariants
                   for v in variants):
            ok = _fail(f"plan: invariant {name} is never checked on the faithful model")
    for name in sorted(n for n in defined if n.startswith("Not_")):
        if name not in controlled:
            ok = _fail(f"plan: reachability {name} is never run")
    for name in sorted(listed - set(safety) - set(exempt)):
        if not name.startswith("Not_"):
            ok = _fail(f"plan: invariant {name} is neither a property nor exempt")
    for v in variants:
        if v.mutation != "none" and f'"{v.mutation}"' not in source:
            ok = _fail(f"plan: mutation {v.mutation} is unknown to the module")
        if v.violates and v.violates not in v.invariants:
            ok = _fail(f"plan: {v.name} expects an invariant it does not check")
    return ok


def run_variant(tlc, module_path, variant, constants, work, workers, timeout):
    run_dir = work / variant.name
    run_dir.mkdir()
    shutil.copy(module_path, run_dir)
    values = {**constants, **variant.constants, "Mutation": f'"{variant.mutation}"'}
    config = ["SPECIFICATION Spec", "CHECK_DEADLOCK FALSE", "CONSTANTS"]
    config += [f"  {key} = {value}" for key, value in values.items()]
    config += ["INVARIANTS"] + [f"  {name}" for name in variant.invariants]
    (run_dir / "run.cfg").write_text("\n".join(config) + "\n")
    command = [tlc, "-workers", str(workers), "-metadir", str(run_dir / "states"),
               "-config", "run.cfg", module_path.name]
    try:
        done = subprocess.run(command, cwd=run_dir, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return _fail(f"{variant.name}: no verdict within {timeout} s")
    finally:
        shutil.rmtree(run_dir / "states", ignore_errors=True)
    output = done.stdout + done.stderr
    errors = [line for line in output.splitlines() if line.startswith("Error:")]
    states = re.findall(r"(\d+) distinct states found", output)
    if variant.violates is None:
        good = done.returncode == 0 and NO_ERROR in output and not errors
        outcome = "holds"
    else:
        expected = f"Error: Invariant {variant.violates} is violated."
        good = (done.returncode == 12 and errors[:1] == [expected]
                and all(line in (expected, BEHAVIOR) for line in errors))
        outcome = f"{variant.violates} violated"
    if not good or not states or int(states[-1]) < 2:
        print(output[-4000:])
        return _fail(f"{variant.name}: expected '{outcome}', TLC exit {done.returncode}, "
                     f"errors {errors[:2]}")
    print(f"ok   {variant.name}: {outcome} ({states[-1]} distinct states)", flush=True)
    return True


def replay(module_path, variants, constants, safety, exempt=("TypeOK",),
           workers=4, timeout=1200, argv=None):
    wanted = set(sys.argv[1:] if argv is None else argv)
    tlc = shutil.which("tlc")
    if tlc is None:
        _fail("tlc is not on PATH")
        return 1
    if not check_plan(module_path.read_text(), variants, safety, exempt):
        return 1
    unknown = wanted - {v.name for v in variants}
    if unknown:
        _fail(f"unknown variants: {sorted(unknown)}")
        return 1
    selected = [v for v in variants if not wanted or v.name in wanted]
    with tempfile.TemporaryDirectory(prefix="helios-tla-") as work:
        results = [run_variant(tlc, module_path, v, constants, Path(work), workers, timeout)
                   for v in selected]
    failed = results.count(False)
    scope = "partial replay" if wanted else "full replay"
    print(f"{scope}: {len(results) - failed}/{len(results)} variants as expected")
    return 1 if failed or not results else 0
