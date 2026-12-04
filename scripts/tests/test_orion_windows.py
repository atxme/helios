"""Tests de scripts/orion_windows.py : le poste Windows vu de WSL.

Aucun Windows n'est nécessaire : les fonctions testées sont pures.
"""

from pathlib import Path
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import orion_windows as ow  # noqa: E402

CSV = '"orion.exe","1234","Console","1","50 000 Ko"\r\n"orion.exe","5678","Console","1","80 000 Ko"\r\n'


class TasklistTest(unittest.TestCase):
    def test_pids_are_read_from_csv(self):
        self.assertEqual(ow.parse_tasklist(CSV), [1234, 5678])

    def test_no_match_message_gives_nothing_in_any_language(self):
        self.assertEqual(ow.parse_tasklist("INFORMATION : aucune tâche en service ne correspond aux critères spécifiés.\r\n"), [])
        self.assertEqual(ow.parse_tasklist("INFO: No tasks are running which match the specified criteria.\r\n"), [])


class CommitTest(unittest.TestCase):
    def test_the_expected_clean_commit_passes(self):
        ow.check_commit("a" * 40, False, "a" * 40)

    def test_another_commit_is_refused_with_both_names(self):
        with self.assertRaises(ow.QualifError) as ctx:
            ow.check_commit("a" * 40, False, "b" * 40)
        self.assertIn("aaaaaaa", str(ctx.exception))
        self.assertIn("bbbbbbb", str(ctx.exception))

    def test_tracked_changes_are_refused(self):
        with self.assertRaises(ow.QualifError):
            ow.check_commit("a" * 40, True, "a" * 40)


class ProbeTest(unittest.TestCase):
    def test_only_a_real_http_code_counts(self):
        self.assertTrue(ow.http_reached("200"))
        self.assertTrue(ow.http_reached("404"))
        self.assertFalse(ow.http_reached("000"))
        self.assertFalse(ow.http_reached(""))


class BinaryTest(unittest.TestCase):
    def test_paths(self):
        self.assertEqual(ow.relay_binary("/mnt/c/r"), "/mnt/c/r/target/debug/orion.exe")
        self.assertEqual(ow.relay_binary("/mnt/c/r", instrumented=True), "/mnt/c/r/target/llvm-cov-target/debug/orion.exe")


if __name__ == "__main__":
    unittest.main()
