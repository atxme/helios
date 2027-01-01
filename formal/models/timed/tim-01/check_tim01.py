#!/usr/bin/env python3
"""Replays TIM-01 with TChecker. Usage: check_tim01.py [name ...]."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from replay_timed import Property, check  # noqa: E402

NO_DEADLINE = ("edge:G:arrived:consumed:a{provided: code_challenge<=45}",
               "edge:G:arrived:consumed:a")
REARM_AT_REQUEST = ("edge:G:in_flight:arrived:a",
                    "edge:G:in_flight:arrived:a{do: code_challenge=0}")
REARM_PER_FRAME = ("edge:G:waiting:waiting:a",
                   "edge:G:waiting:waiting:a{do: code_life=0}")
ONE_SIDED = (
    ("edge:G:consumed:accepted:a{provided: signed<=30+offset && signed>=offset-30}",
     "edge:G:consumed:accepted:a{provided: signed<=30+offset}"),
    ("edge:G:consumed:rejected_fresh:a{provided: signed<offset-30}", ""),
)
NO_REST = ("edge:G:resting:again:a{provided: code_rest>=10}",
           "edge:G:resting:again:a")

PROPERTIES = {
    "FRA-01-P04": Property(
        "conn.tck", ("bad_FRA_01_P04",), ("FRA_01_E05", "rejected_expired"),
        (("no_deadline", (NO_DEADLINE,), "bad_FRA_01_P04"),
         ("rearm_at_request", (REARM_AT_REQUEST,), "bad_FRA_01_P04"))),
    "FRA-01-P05": Property(
        "conn.tck", ("bad_FRA_01_P05",), ("FRA_01_E05", "accepted_at_45"),
        (("no_deadline", (NO_DEADLINE,), "bad_FRA_01_P05"),
         ("rearm_at_request", (REARM_AT_REQUEST,), "bad_FRA_01_P05"))),
    "FRA-01-P08": Property(
        "conn.tck", ("bad_FRA_01_P08",), ("FRA_01_E05",),
        (("rearm_per_frame", (REARM_PER_FRAME,), "bad_FRA_01_P08"),)),
    "FRA-04-P01": Property(
        "conn.tck", ("bad_FRA_04_P01",), ("FRA_01_E05", "rejected_fresh"),
        (("one_sided_check", ONE_SIDED, "bad_FRA_04_P01"),)),
    "ETAT-05-P05": Property(
        "rest.tck", ("bad_ETAT_05_P05",), ("ETAT_05_E03",),
        (("no_rest", (NO_REST,), "bad_ETAT_05_P05"),)),
}
OBSERVATIONS = {
    "FRA-01-E02": ("relay.tck", "FRA_01_E02", True),
    "FRA-01-E05": ("conn.tck", "FRA_01_E05", True),
    "FRA-04-E01": ("relay.tck", "FRA_04_E01", True),
    "FRA-04-E02": ("relay.tck", "FRA_04_E02", True),
    # Section 6.1 point 4: the announced 45 s is only an upper bound.
    "challenge-issued-already-expired": ("conn.tck", "issued_dead", True),
}

if __name__ == "__main__":
    sys.exit(check(Path(__file__).parent, PROPERTIES, OBSERVATIONS, sys.argv[1:]))
