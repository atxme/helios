"""Tests de scripts/orion_windows.py : le poste Windows vu de WSL.

Aucun Windows n'est nécessaire : les fonctions testées sont pures.
"""

from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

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

class FailClosedTasklistTest(unittest.TestCase):
    def test_unparseable_quoted_line_is_refused(self):
        with self.assertRaises(ow.QualifError):
            ow.parse_tasklist('"orion.exe","pid?","Console"\r\n')

    def test_unknown_unquoted_line_is_refused(self):
        with self.assertRaises(ow.QualifError):
            ow.parse_tasklist("Erreur inattendue du système.\r\n")


class ErrorContractTest(unittest.TestCase):
    def test_tasklist_non_zero_exit_is_qualif_error(self):
        err = subprocess.CalledProcessError(1, "tasklist.exe")
        with mock.patch.object(ow.subprocess, "run", side_effect=err):
            with self.assertRaises(ow.QualifError):
                ow.orion_pids()

    def test_tasklist_missing_is_qualif_error_not_empty_list(self):
        with mock.patch.object(ow.subprocess, "run", side_effect=FileNotFoundError("tasklist.exe")):
            with self.assertRaises(ow.QualifError):
                ow.orion_pids()

    def test_tasklist_output_is_decoded_as_console_text(self):
        out = "\"orion.exe\",\"42\",\"Console\",\"1\",\"1 Ko\"\r\n".encode("cp850")
        with mock.patch.object(ow.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=out)):
            self.assertEqual(ow.orion_pids(), [42])

    def test_repo_state_git_failure_is_qualif_error(self):
        err = subprocess.CalledProcessError(128, "git")
        with mock.patch.object(ow.subprocess, "run", side_effect=err):
            with self.assertRaises(ow.QualifError):
                ow.repo_state("/mnt/c/r")

    def test_repo_state_reads_head_and_dirty_flag(self):
        results = [
            subprocess.CompletedProcess([], 0, stdout="a" * 40 + "\n"),
            subprocess.CompletedProcess([], 0, stdout=" M scripts/x.py\n"),
        ]
        with mock.patch.object(ow.subprocess, "run", side_effect=results):
            self.assertEqual(ow.repo_state("/mnt/c/r"), ("a" * 40, True))

    def test_windows_path_failure_is_qualif_error(self):
        with mock.patch.object(ow.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "wslpath")):
            with self.assertRaises(ow.QualifError):
                ow.windows_path("/mnt/c/r")

    def test_cargo_timeout_is_qualif_error(self):
        with mock.patch.object(ow, "windows_path", return_value="C:\\r"), \
             mock.patch.object(ow.subprocess, "run", side_effect=subprocess.TimeoutExpired("cmd.exe", 1)):
            with self.assertRaises(ow.QualifError):
                ow.cargo("/mnt/c/r", ["--version"], timeout=1)

    def test_cargo_command_line_quotes_the_path(self):
        done = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with mock.patch.object(ow, "windows_path", return_value="C:\\my r"), \
             mock.patch.object(ow.subprocess, "run", return_value=done) as run:
            ow.cargo("/mnt/c/my r", ["build", "--features", "headless"])
        argv = run.call_args.args[0]
        self.assertEqual(argv[:2], ["cmd.exe", "/c"])
        self.assertEqual(argv[2], 'cd /d "C:\\my r" && cargo build --features headless')
        self.assertEqual(run.call_args.kwargs["cwd"], "/mnt/c")

    def test_probe_tunnel_000_is_not_reached_and_has_a_timeout(self):
        done = subprocess.CompletedProcess([], 28, stdout="000")
        with mock.patch.object(ow.subprocess, "run", return_value=done) as run:
            self.assertFalse(ow.probe_tunnel("https://tunnel.example/"))
        self.assertIsNotNone(run.call_args.kwargs["timeout"])
        self.assertGreater(run.call_args.kwargs["timeout"], ow.PROBE_TIMEOUT_S)

    def test_probe_tunnel_hang_is_qualif_error(self):
        with mock.patch.object(ow.subprocess, "run", side_effect=subprocess.TimeoutExpired("curl.exe", 15)):
            with self.assertRaises(ow.QualifError):
                ow.probe_tunnel("https://tunnel.example/")


if __name__ == "__main__":
    unittest.main()
