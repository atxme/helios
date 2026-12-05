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

    def test_cargo_command_line_has_no_quotes(self):
        # WSL interop turns `"` into `\"`, which cmd.exe rejects.
        done = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with mock.patch.object(ow, "windows_path", return_value="C:\\r\\q"), \
             mock.patch.object(ow.subprocess, "run", return_value=done) as run:
            ow.cargo("/mnt/c/r/q", ["build", "--features", "headless,wireguard"])
        argv = run.call_args.args[0]
        self.assertEqual(argv[:2], ["cmd.exe", "/c"])
        self.assertEqual(argv[2], "cd /d C:\\r\\q && cargo build --features headless,wireguard")
        self.assertEqual(run.call_args.kwargs["cwd"], "/mnt/c")

    def test_cargo_refuses_a_path_with_a_space(self):
        with mock.patch.object(ow, "windows_path", return_value="C:\\my r"), \
             mock.patch.object(ow.subprocess, "run") as run, \
             self.assertRaises(ow.QualifError):
            ow.cargo("/mnt/c/my r", ["build"])
        run.assert_not_called()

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


class FauxPremierAppel:
    """Un Orion qui ne répond pas, ou dont le relais est sorti avec ``code``."""

    def __init__(self, leve=None, sorti=False, code=None):
        self.leve = leve
        self.sorti = sorti
        self.code = code
        self.fermes = 0

    def call(self, commande, timeout=30):
        self.timeout = timeout
        if self.leve is not None:
            raise self.leve
        return {"reply": "config", "value": {"selected": None}}

    def exited(self, timeout=0):
        return self.sorti

    def close(self, timeout=15):
        self.fermes += 1
        return self.code


class PremierAppelTests(unittest.TestCase):
    def test_the_first_call_waits_for_uac_and_the_elevated_engine(self):
        orion = FauxPremierAppel()
        ow.premier_appel(orion, {"command": "get_config"})
        self.assertEqual(orion.timeout, ow.DELAI_PREMIER_APPEL_S)
        self.assertEqual(ow.DELAI_PREMIER_APPEL_S, 180)

    def test_no_reply_in_time_names_the_uac(self):
        orion = FauxPremierAppel(leve=TimeoutError("pas de réponse"))
        with self.assertRaises(ow.QualifError) as raised:
            ow.premier_appel(orion, {"command": "get_config"})
        self.assertIn("accord UAC non donné", str(raised.exception))
        self.assertIn("invite UAC", str(raised.exception))

    def test_relay_exit_70_at_the_first_call_names_the_uac(self):
        orion = FauxPremierAppel(
            leve=ow.EngineError("le moteur a fermé sa sortie avant la réponse"),
            sorti=True,
            code=ow.CODE_SORTIE_DEMARRAGE,
        )
        with self.assertRaises(ow.QualifError) as raised:
            ow.premier_appel(orion, {"command": "get_config"})
        self.assertIn("accord UAC non donné", str(raised.exception))
        self.assertEqual(orion.fermes, 1)

    def test_other_relay_exit_keeps_the_engine_error(self):
        orion = FauxPremierAppel(leve=ow.EngineError("le moteur a fermé sa sortie"), sorti=True, code=1)
        with self.assertRaises(ow.EngineError):
            ow.premier_appel(orion, {"command": "get_config"})

    def test_an_engine_refusal_with_the_relay_alive_is_not_a_uac_failure(self):
        orion = FauxPremierAppel(leve=ow.EngineError("refus de test"), sorti=False)
        with self.assertRaises(ow.EngineError):
            ow.premier_appel(orion, {"command": "get_config"})
        self.assertEqual(orion.fermes, 0)



class ValeurTest(unittest.TestCase):
    def test_the_value_of_the_expected_reply(self):
        config = {"profiles": [{"name": "PC_FIXE"}], "selected": "PC_FIXE"}
        self.assertEqual(ow.valeur({"reply": "config", "value": config}, "config"), config)

    def test_another_reply_or_a_bare_value_is_refused(self):
        for reponse in ({"reply": "state", "value": "down"}, {"profiles": []}, None):
            with self.subTest(reponse=reponse), self.assertRaises(ow.QualifError):
                ow.valeur(reponse, "config")


if __name__ == "__main__":
    unittest.main()
