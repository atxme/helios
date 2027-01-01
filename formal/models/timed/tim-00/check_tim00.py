#!/usr/bin/env python3
"""Replays the tool probes of TIM-00. Usage: check_tim00.py [probe ...]."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from replay_timed import TIMEOUT_S, run, select  # noqa: E402

TEMPLATE = """system:tim00
event:a
process:P
clock:1:x
clock:1:y
int:1:-40:40:0:d
location:P:l0{initial:}
location:P:l1{}
location:P:l2{labels:goal}
edge:P:l0:l1:a{do: @ACTION@}
edge:P:l1:l2:a{provided: @GUARD@}
"""

# name: (action, guard, expected). `expected` is the reachability of `goal`,
# or the error message with which tck-reach must reject the model.
PROBES = {
    "guard_with_integer_unreachable": ("d=-31", "x<=30+d", False),
    "guard_with_integer_reachable": ("d=1", "x<=30+d", True),
    "reset_to_integer_expression": ("x=d+31", "x>=31 && x<=31", True),
    "read_clock_into_integer": ("d=x", "x<=30", "invalid assignement"),
    "diagonal_constraint": ("d=0", "x-y<=0", "unsupported diagonal constraints"),
    "relative_clock_step": ("x=x+5", "x<=30", "invalid composition"),
    "clock_from_other_plus_offset": ("x=y+1", "x<=30", "invalid composition"),
    "dense_instant_between_45_and_46": ("d=0", "x>45 && x<46", True),
}
# TLC invariant: expected to hold.
TICKS = {
    "ticks_miss_the_instant_between_45_and_46":
        ("NoInstantBetween45And46", True),
    "ticks_reach_45": ("Not_At45", False),
    "ticks_reach_46": ("Not_At46", False),
}


def tchecker(action, guard):
    text = TEMPLATE.replace("@ACTION@", action).replace("@GUARD@", guard)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "probe.tck"
        path.write_text(text, encoding="utf-8")
        done = run(["tck-reach", "-a", "reach", "-l", "goal", str(path)])
    return done.stdout + done.stderr


def tlc_holds(invariant):
    """True or False from TLC; any other outcome raises."""
    with tempfile.TemporaryDirectory() as directory:
        module = Path(directory) / "Ticks.tla"
        module.write_text((HERE / "Ticks.tla").read_text(encoding="utf-8"),
                          encoding="utf-8")
        config = Path(directory) / "Ticks.cfg"
        config.write_text(f"SPECIFICATION Spec\nINVARIANT {invariant}\n",
                          encoding="utf-8")
        done = subprocess.run(
            ["tlc", "-workers", "1", "-deadlock", "-metadir", directory,
             "-config", str(config), str(module)],
            capture_output=True, text=True, timeout=TIMEOUT_S, check=False,
            env={**os.environ, "TLC_JAVA_OPTS": "-Xmx2g"}, cwd=directory)
    if done.returncode == 0 and "No error has been found" in done.stdout:
        return True
    if f"Invariant {invariant} is violated" in done.stdout:
        return False
    raise RuntimeError(f"TLC failed: {done.stdout}{done.stderr}")


def main(argv):
    failed = False
    for name in select(argv, list(PROBES) + list(TICKS)):
        if name in TICKS:
            invariant, expected = TICKS[name]
            actual = tlc_holds(invariant)
            ok = actual == expected
            print(f"{name}: holds={actual} expected={expected} "
                  f"{'ok' if ok else 'MISMATCH'}")
        else:
            action, guard, expected = PROBES[name]
            output = tchecker(action, guard)
            if isinstance(expected, str):
                ok = "ERROR" in output and expected in output \
                    and "REACHABLE" not in output
                print(f"{name}: rejected={ok} expected error '{expected}' "
                      f"{'ok' if ok else 'MISMATCH'}")
            else:
                ok = "ERROR" not in output and \
                    f"REACHABLE {str(expected).lower()}" in output
                print(f"{name}: expected reachable={expected} "
                      f"{'ok' if ok else 'MISMATCH'}")
        failed |= not ok
    print("FAIL" if failed else "PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
