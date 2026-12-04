"""Tests of the WSLENV rule of scripts/orion_headless.py.

The rule is a pure function: no `orion` binary is needed.
"""

import importlib.util
from pathlib import Path
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
# The module is imported by path, as scripts/tests/test_orion_headless_enroll.py does.
sys.path.insert(0, str(SCRIPTS))
SCRIPT = SCRIPTS / "orion_headless.py"
SPEC = importlib.util.spec_from_file_location("orion_headless", SCRIPT)
orion_headless = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(orion_headless)


class WslenvTest(unittest.TestCase):
    def test_absent_gives_the_token_alone(self):
        self.assertEqual(orion_headless.wslenv_with(None), "ORION_HEADLESS_TOKEN")
        self.assertEqual(orion_headless.wslenv_with(""), "ORION_HEADLESS_TOKEN")

    def test_existing_entries_are_kept(self):
        self.assertEqual(
            orion_headless.wslenv_with("USERPROFILE/p:PATH/l"),
            "USERPROFILE/p:PATH/l:ORION_HEADLESS_TOKEN",
        )

    def test_the_token_is_not_listed_twice_even_with_a_flag(self):
        self.assertEqual(orion_headless.wslenv_with("ORION_HEADLESS_TOKEN/u"), "ORION_HEADLESS_TOKEN/u")
        self.assertEqual(orion_headless.wslenv_with("A:ORION_HEADLESS_TOKEN"), "A:ORION_HEADLESS_TOKEN")


if __name__ == "__main__":
    unittest.main()
