#!/usr/bin/env python3
"""Replays every TLC variant of TLA-01. Usage: check_slot.py [variant ...]."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from replay_tla import Variant, replay  # noqa: E402

CONSTANTS = {"Tx": "{t1, t2, t3}", "MaxGen": "5", "MaxRestarts": "1"}
SAFETY = ["ETAT_01_P01", "ETAT_01_P02", "ETAT_01_P03", "ETAT_01_P04"]
REACH = [
    "ETAT_01_E01", "ETAT_01_E02", "ETAT_01_E03", "Second", "Renewal", "Revoked",
    "Revived", "Restart", "RefusedReserve", "StaleInstallRefused",
    "StaleSignRefused", "StaleRollbackRefused", "RestoreRefused",
    "CommitAfterRevival",
]
ALL = ["TypeOK"] + SAFETY


def holds(name, mutation, invariants):
    return Variant(name, mutation, invariants)


def broken(mutation, invariant, name=None):
    return Variant(name or mutation, mutation, [invariant], violates=invariant)


VARIANTS = (
    [holds("faithful", "none", ALL)]
    + [broken("none", f"Not_{r}", f"reach_{r}") for r in REACH]
    + [
        broken("split_reserve", "ETAT_01_P01"),
        broken("install_no_gen_no_owner", "ETAT_01_P02"),
        broken("sign_no_gen_no_active", "ETAT_01_P02"),
        broken("restore_no_gen_no_owner", "ETAT_01_P02"),
        broken("restore_no_owner", "ETAT_01_P02"),
        broken("no_inc_commit", "ETAT_01_P03"),
        broken("late_exhaustion", "ETAT_01_P04"),
        # Redundant guards: removing one alone contradicts nothing.
        holds("redundant_install_no_gen", "install_no_gen", ["ETAT_01_P02"]),
        holds("redundant_install_no_owner", "install_no_owner", ["ETAT_01_P02"]),
        holds("redundant_sign_no_gen", "sign_no_gen", ["ETAT_01_P02"]),
        holds("redundant_sign_no_active", "sign_no_active", ["ETAT_01_P02"]),
        holds("redundant_restore_no_gen", "restore_no_gen", ["ETAT_01_P02"]),
    ]
)

if __name__ == "__main__":
    sys.exit(replay(Path(__file__).with_name("Slot.tla"), VARIANTS, CONSTANTS, SAFETY))
