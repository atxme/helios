#!/usr/bin/env python3
"""Replays every TLC variant of TLA-02. Usage: check_challenge.py [variant ...]."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from replay_tla import Variant, replay  # noqa: E402

# Three connections, two of them to gateway 1, one restart.
CONSTANTS = {"Conns": "{1, 2, 3}", "FirstGw": "{1, 2}", "MaxReq": "2", "MaxRestarts": "1"}
# Two connections per gateway, as the cards scope it, with one signed request.
FOUR = {"Conns": "{1, 2, 3, 4}", "MaxReq": "1", "MaxRestarts": "0"}
NO_RESTART = {"MaxRestarts": "0"}
SAFETY = [
    "FRA_01_P01", "FRA_01_P02", "FRA_01_P03", "FRA_01_P04", "FRA_01_P06", "FRA_01_P07",
    "FRA_02_P01", "FRA_02_P02", "FRA_02_P03", "FRA_02_P04", "FRA_02_P05", "FRA_02_P06",
    "FRA_02_P08", "FRA_02_P09",
]
REACH = [
    "FRA_01_E01", "FRA_01_E02", "FRA_01_E03", "FRA_01_E04", "FRA_01_E06",
    "FRA_02_E01", "FRA_02_E02", "FRA_02_E03", "FRA_02_E04", "FRA_02_E05",
]


def holds(name, mutation, invariants, constants=None):
    return Variant(name, mutation, invariants, constants=constants or {})


def broken(mutation, invariant, name=None, constants=None):
    return Variant(name or f"{mutation}_{invariant}", mutation, [invariant],
                   violates=invariant, constants=constants or {})


VARIANTS = (
    [
        holds("faithful", "none", ["TypeOK"] + SAFETY),
        holds("faithful_four_connections", "none", ["TypeOK"] + SAFETY, FOUR),
    ]
    + [broken("none", f"Not_{r}", f"reach_{r}") for r in REACH]
    + [
        broken("cached_challenge", "FRA_01_P01"),
        broken("global_table", "FRA_01_P02"),
        broken("replace_challenge", "FRA_01_P03"),
        broken("no_expiry_check", "FRA_01_P04"),
        broken("refusal_keeps_open", "FRA_01_P06"),
        broken("survive_close", "FRA_01_P07"),
        broken("nonatomic_consume", "FRA_02_P01"),
        broken("nonatomic_no_slot", "FRA_02_P02"),
        broken("nonatomic_end_keeps_open", "FRA_02_P02"),
        broken("global_table", "FRA_02_P03"),
        broken("no_target_check", "FRA_02_P04"),
        broken("persist_challenge", "FRA_02_P05"),
        broken("consume_after_accept", "FRA_02_P06"),
        broken("no_challenge_compare", "FRA_02_P08"),
        broken("consume_at_reserve", "FRA_02_P09"),
        # What each mutation leaves standing.
        broken("nonatomic_consume", "Not_FRA_02_E01", "nonatomic_keeps_E01"),
        # MUT-01 taken literally is inert: one reader takes one request per connection.
        holds("removal_dropped_alone_is_inert", "no_consume", ["FRA_02_P01", "FRA_02_P02"],
              NO_RESTART),
        holds("nonatomic_slot_keeps_P02", "nonatomic_consume", ["FRA_02_P02"], NO_RESTART),
        holds("global_table_keeps_P08", "global_table", ["FRA_02_P08"], NO_RESTART),
        holds("no_target_keeps_P03", "no_target_check", ["FRA_02_P03"], NO_RESTART),
        holds("no_compare_keeps_P02", "no_challenge_compare", ["FRA_02_P02"], NO_RESTART),
        holds("late_consume_keeps_others", "consume_at_reserve",
              ["FRA_02_P01", "FRA_02_P02", "FRA_02_P06"], NO_RESTART),
        # The FRA-01-P01 card expects E01 to survive this mutation; it does not.
        holds("cached_challenge_loses_E01", "cached_challenge", ["Not_FRA_01_E01"],
              NO_RESTART),
    ]
)

if __name__ == "__main__":
    sys.exit(replay(Path(__file__).with_name("Challenge.tla"), VARIANTS, CONSTANTS, SAFETY,
                    workers=4, timeout=3600))
