"""Tests de scripts/orion_windows_coverage.py : le contrôle des orion.exe après la session.

Aucun Windows n'est nécessaire : la session et la liste des processus sont simulées.
"""

import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("orion_windows_coverage", SCRIPTS / "orion_windows_coverage.py")
wc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wc)
import orion_coverage_e2e as e2e  # noqa: E402
import orion_windows as ow  # noqa: E402


class SessionWindowsTests(unittest.TestCase):
    def jouer(self, session, pids):
        with mock.patch.object(wc, "session_reelle", side_effect=session), \
                mock.patch.object(wc, "orion_pids", side_effect=pids), \
                mock.patch.object(wc, "DELAI_ARRET_S", 0), \
                contextlib.redirect_stdout(io.StringIO()):
            return wc._session_windows("/bin/orion.exe", "poste-essai-windows")

    def test_a_clean_session_returns_its_warnings(self):
        avertissements = self.jouer(lambda *a, **k: ["renouvellement lent"], pids=lambda: [])
        self.assertEqual(avertissements, ["renouvellement lent"])

    def test_a_leftover_engine_after_a_clean_session_is_an_error(self):
        with self.assertRaises(e2e.SessionError) as raised:
            self.jouer(lambda *a, **k: [], pids=lambda: [4242])
        self.assertIn("4242", str(raised.exception))
        self.assertNotIn("session interrompue", str(raised.exception))

    def test_a_leftover_engine_is_reported_when_the_session_raises(self):
        # _attendre_arret tourne quand la session échoue, et nomme le moteur resté là.
        def echec(*args, **kwargs):
            raise e2e.SessionError("le tunnel n'est pas monté dans le délai")

        with self.assertRaises(e2e.SessionError) as raised:
            self.jouer(echec, pids=lambda: [4242])
        self.assertIn("le tunnel n'est pas monté", str(raised.exception))
        self.assertIn("4242", str(raised.exception))

    def test_the_original_error_is_kept_when_no_engine_is_left(self):
        def echec(*args, **kwargs):
            raise e2e.SessionError("le tunnel n'est pas monté dans le délai")

        with self.assertRaises(e2e.SessionError) as raised:
            self.jouer(echec, pids=lambda: [])
        self.assertEqual(str(raised.exception), "le tunnel n'est pas monté dans le délai")

    def test_the_check_is_run_on_the_failure_path(self):
        appels = []

        def echec(*args, **kwargs):
            raise e2e.SessionError("session brisée")

        def pids():
            appels.append(True)
            return []

        with self.assertRaises(e2e.SessionError):
            self.jouer(echec, pids=pids)
        self.assertTrue(appels)

    def test_an_unreadable_process_list_is_named_next_to_the_session_error(self):
        def echec(*args, **kwargs):
            raise e2e.SessionError("session brisée")

        with self.assertRaises(e2e.SessionError) as raised:
            self.jouer(echec, pids=ow.QualifError("tasklist absent"))
        self.assertIn("session brisée", str(raised.exception))
        self.assertIn("tasklist absent", str(raised.exception))



class SessionEcrituresTest(unittest.TestCase):
    def test_the_windows_session_asks_for_the_consented_writes(self):
        recu = {}
        def session(*args, **kwargs):
            recu.update(kwargs)
            return []
        with mock.patch.object(wc, "session_reelle", side_effect=session), \
             mock.patch.object(wc, "orion_pids", return_value=[]):
            wc._session_windows("/bin/orion.exe", "essai")
        self.assertEqual(recu, {"ecritures": True})


if __name__ == "__main__":
    unittest.main()
