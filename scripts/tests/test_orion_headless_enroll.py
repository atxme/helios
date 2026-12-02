"""Tests of the resume rule of scripts/orion_headless_enroll.py.

The rule is a pure function: no `orion` binary is needed.
"""

import importlib.util
from pathlib import Path
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
# The script imports its sibling `orion_headless` by name, as when run from scripts/.
sys.path.insert(0, str(SCRIPTS))
SCRIPT = SCRIPTS / "orion_headless_enroll.py"
SPEC = importlib.util.spec_from_file_location("orion_headless_enroll", SCRIPT)
enroll = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(enroll)

DEMANDE = "/coffre/demande.helios-request"
UN = {"request_id": "0" * 32, "requested_name": "poste-essai"}
AUTRE = {"request_id": "1" * 32, "requested_name": "autre"}


class IdentifiantEnAttenteTest(unittest.TestCase):
    def test_one_pending_enrollment_is_resumed(self):
        self.assertEqual(enroll.identifiant_en_attente([UN], DEMANDE), "0" * 32)

    def test_no_pending_enrollment_is_refused(self):
        with self.assertRaises(enroll.EnrollementError) as contexte:
            enroll.identifiant_en_attente([], DEMANDE)
        self.assertIn("sans enrôlement en attente", str(contexte.exception))

    def test_several_pending_enrollments_are_refused_with_the_discard_command(self):
        with self.assertRaises(enroll.EnrollementError) as contexte:
            enroll.identifiant_en_attente([UN, AUTRE], DEMANDE)
        message = str(contexte.exception)
        self.assertIn("discard_pending_enrollment", message)
        self.assertIn("0" * 32, message)
        self.assertIn("1" * 32, message)


if __name__ == "__main__":
    unittest.main()
