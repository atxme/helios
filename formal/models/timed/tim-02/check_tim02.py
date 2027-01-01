#!/usr/bin/env python3
"""Replays TIM-02 with TChecker. Usage: check_tim02.py [name ...]."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from replay_timed import CONTRADICTED, Property, check  # noqa: E402

CLAMP = ("edge:O:check:refused_46:a{provided: cto==46}",
         "edge:O:check:installing:a{provided: cto==46 : do: to=45; verified=1}")
INSTALL_FIRST = (
    "edge:O:check:installing:a{provided: cto>=1 && cto<=45 : do: to=cto; verified=1}",
    "edge:O:check:installing:a{do: to=cto}")
BLIND_CONFIRM = ("edge:O:waiting:confirming:a{provided: hs_orion==1}",
                 "edge:O:waiting:confirming:a")
NO_PROOF = ("edge:G:read:commit:a{provided: hs_gateway==1}",
            "edge:G:read:commit:a")
NO_CONF = ("edge:G:wait_conf:read:a{provided: conf_sent==1}",
           "edge:G:wait_conf:read:a")
NO_CONF_TIMEOUT = (
    ("location:G:wait_conf{invariant: sent<=45 && life<=90}",
     "location:G:wait_conf{invariant: life<=90}"),)
NO_LIFETIME = (
    ("location:G:wait_conf{invariant: sent<=45 && life<=90}",
     "location:G:wait_conf{}"),
    ("location:G:posed{invariant: life<=90}", "location:G:posed{}"))

PROPERTIES = {
    "FIL-03-P01": Property(
        "confirm.tck", ("bad_FIL_03_P01",), ("FIL_03_E01", "FIL_03_E02"),
        (("clamp_to_45", (CLAMP,), "bad_FIL_03_P01"),)),
    "FIL-03-P06": Property(
        "confirm.tck", ("bad_FIL_03_P06",), ("FIL_03_E01",),
        (("install_before_check", (INSTALL_FIRST,), "bad_FIL_03_P06"),)),
    "ORDER-confirmation-after-handshake": Property(
        "confirm.tck", ("bad_confirmation_before_handshake",),
        ("orion_committed",),
        (("blind_confirm", (BLIND_CONFIRM,),
          "bad_confirmation_before_handshake"),)),
    "ORDER-commit-after-confirmation-and-proof": Property(
        "confirm.tck",
        ("bad_commit_without_confirmation", "bad_commit_without_proof"),
        ("committed",),
        (("no_proof", (NO_PROOF,), "bad_commit_without_proof"),
         ("no_confirmation", (NO_CONF,), "bad_commit_without_confirmation"))),
    "BOUND-commit-45s-after-response": Property(
        "confirm.tck", ("bad_commit_after_45_of_response",), ("committed",),
        (("no_confirmation_timeout", NO_CONF_TIMEOUT,
          "bad_commit_after_45_of_response"),)),
    "BOUND-commit-90s-of-connection": Property(
        "confirm.tck", ("bad_commit_after_90",), ("committed",),
        (("no_lifetime", NO_LIFETIME, "bad_commit_after_90"),)),
    # Section 4.5: "a later proof finds no candidate left to validate".
    "TEXT-4.5-no-late-proof-commit": Property(
        "confirm.tck", ("commit_on_proof_after_orion_gave_up",),
        ("committed",), (), CONTRADICTED),
}
OBSERVATIONS = {
    "FIL-03-E01": ("confirm.tck", "FIL_03_E01", True),
    "FIL-03-E02": ("confirm.tck", "FIL_03_E02", True),
    "commit-later-than-45s-after-pose": (
        "confirm.tck", "commit_after_45_of_pose", True),
    "gateway-expires-while-orion-still-waits": (
        "confirm.tck", "gateway_expires_while_orion_waits", True),
}

if __name__ == "__main__":
    sys.exit(check(Path(__file__).parent, PROPERTIES, OBSERVATIONS, sys.argv[1:]))
