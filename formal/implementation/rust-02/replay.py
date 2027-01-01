#!/usr/bin/env python3
"""Replays the RUST-02 sheet; the runner is shared with RUST-01.

    python3 -B formal/implementation/rust-02/replay.py [--static]
"""

import importlib.util
import pathlib

here = pathlib.Path(__file__).resolve()
spec = importlib.util.spec_from_file_location(
    "rust_replay", here.parents[1] / "rust-01" / "replay.py"
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
runner.replay("RUST-02", here.with_name("RUST-02.md"))
