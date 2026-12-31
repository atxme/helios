"""Stub-only regression tests for scripts/coverage.sh."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REAL_SCRIPT = Path(__file__).resolve().parents[1] / "coverage.sh"


class CoverageDriverTests(unittest.TestCase):
    def fixture(self, failure=""):
        temp = tempfile.TemporaryDirectory()
        base = Path(temp.name)
        root = base / "repo with spaces"
        scripts = root / "scripts"
        scripts.mkdir(parents=True)
        shutil.copy2(REAL_SCRIPT, scripts / "coverage.sh")
        (scripts / "cargo-budget.sh").write_text(
            'helios_budget_enter() { export CARGO_TARGET_DIR="$PWD/target"; mkdir -p "$CARGO_TARGET_DIR"; }\n'
            'helios_budget_lock() { :; }\n'
        )
        fake_bin = base / "bin"
        fake_bin.mkdir()
        wrapper = scripts / "wsl-cargo"
        wrapper.write_text(r'''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ['AUDIT_LOG'], 'a') as stream:
    stream.write(json.dumps({'args': args, 'offline': os.environ.get('CARGO_NET_OFFLINE'), 'npm_offline': os.environ.get('npm_config_offline')}) + '\n')
if args[:2] == ['llvm-cov', 'run'] and os.environ.get('AUDIT_FAIL') != 'build':
    binary = pathlib.Path(os.environ['CARGO_TARGET_DIR'], 'llvm-cov-target', 'debug', 'orion')
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text('orion')
    binary.chmod(0o755)
    print('ORION_HEADLESS_TOKEN absente : le jeton de session est requis', file=sys.stderr)
    raise SystemExit(1 if 'ORION_HEADLESS_TOKEN' not in os.environ else 99)
if args == ['llvm-cov', '--version']:
    print('cargo-llvm-cov test')
    raise SystemExit(0)
if os.environ.get('AUDIT_FAIL') == 'json' and '--json' in args:
    raise SystemExit(12)
if os.environ.get('AUDIT_FAIL') == 'lcov' and '--lcov' in args:
    raise SystemExit(13)
if '--output-path' in args:
    pathlib.Path(args[args.index('--output-path') + 1]).write_text('{}')
if '--output-dir' in args:
    path = pathlib.Path(args[args.index('--output-dir') + 1])
    path.mkdir(parents=True, exist_ok=True)
    (path / 'index.html').write_text('html')
''')
        wrapper.chmod(0o755)
        (scripts / "orion_coverage_e2e.py").write_text(r'''import json, os, sys
with open(os.environ['AUDIT_LOG'], 'a') as stream:
    real = sys.argv[sys.argv.index('--real-binary') + 1] if '--real-binary' in sys.argv else None
    stream.write(json.dumps({'python': sys.argv[1:], 'profile': os.environ.get('LLVM_PROFILE_FILE'), 'real_exists': real is not None and os.path.exists(real)}) + '\n')
''')
        sudo = fake_bin / "sudo"
        sudo.write_text("#!/bin/sh\necho \"{\\\"sudo\\\": \\\"$*\\\"}\" >> \"$AUDIT_LOG\"\n")
        sudo.chmod(0o755)
        for name in ("npm", "node"):
            tool = fake_bin / name
            tool.write_text("#!/bin/sh\ntouch \"$AUDIT_UI_MARKER\"\n")
            tool.chmod(0o755)
        log = base / "calls.jsonl"
        env = dict(os.environ, PATH=str(fake_bin) + os.pathsep + os.environ["PATH"], AUDIT_LOG=str(log), AUDIT_FAIL=failure, AUDIT_UI_MARKER=str(base / "ui-called"), HELIOS_AUDIT_FRONTENDS_PREFLIGHTED="1")
        return temp, root, base, env, log

    def calls(self, log):
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def test_help_does_not_run_cargo(self):
        temp, root, base, env, log = self.fixture()
        with temp:
            result = subprocess.run([str(root / "scripts" / "coverage.sh"), "--help"], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Rust and Orion UI", result.stdout)
            self.assertFalse(log.exists())

    def test_no_argument_keeps_ui_pipeline_and_default_rust_flags(self):
        temp, root, base, env, log = self.fixture()
        with temp:
            result = subprocess.run([str(root / "scripts" / "coverage.sh")], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = self.calls(log)
            self.assertIn("--workspace", calls[1]["args"])
            self.assertIn("--all-features", calls[1]["args"])
            self.assertNotIn("--frozen", calls[1]["args"])
            self.assertFalse(any("--lcov" in call["args"] for call in calls))
            self.assertTrue((base / "ui-called").exists())

    def test_workspace_rust_only_order_offline_and_wrapped(self):
        temp, root, base, env, log = self.fixture()
        output = base / "report dir"
        with temp:
            result = subprocess.run([str(root / "scripts" / "coverage.sh"), "--rust-only", "--view", "workspace", "--output-dir", str(output)], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = self.calls(log)
            self.assertEqual(len(calls), 4)
            self.assertEqual(calls[0]["args"], ["llvm-cov", "--version"])
            self.assertIn("--workspace", calls[1]["args"])
            self.assertNotIn("--lib", calls[1]["args"])
            self.assertTrue(calls[1]["args"].index("--json") < len(calls[1]["args"]))
            self.assertTrue("--frozen" in calls[1]["args"])
            self.assertEqual(calls[2]["args"][0:2], ["llvm-cov", "report"])
            self.assertIn("--lcov", calls[2]["args"])
            self.assertNotIn("--frozen", calls[2]["args"])
            self.assertIn("--html", calls[3]["args"])
            self.assertTrue(all(call["offline"] == "true" for call in calls[1:]))
            self.assertTrue(all(call["npm_offline"] == "true" for call in calls[1:]))
            self.assertTrue((output / "workspace.json").exists())
            self.assertTrue((output / "workspace.lcov").exists())
            self.assertTrue((output / "rust-html" / "index.html").exists())
            self.assertFalse((base / "ui-called").exists())

    def test_libraries_view_and_compile_failure_stops_exports(self):
        temp, root, base, env, log = self.fixture(failure="json")
        output = base / "libs"
        with temp:
            result = subprocess.run([str(root / "scripts" / "coverage.sh"), "--rust-only", "--view", "libraries", "--output-dir", str(output)], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 12)
            calls = self.calls(log)
            self.assertEqual(len(calls), 2)
            self.assertIn("--workspace", calls[1]["args"])
            self.assertIn("--lib", calls[1]["args"])
            self.assertFalse(any("report" in call["args"] for call in calls))
            self.assertFalse((base / "ui-called").exists())

    def test_lcov_failure_stops_html_export(self):
        temp, root, base, env, log = self.fixture(failure="lcov")
        output = base / "lcov-failure"
        with temp:
            result = subprocess.run([str(root / "scripts" / "coverage.sh"), "--rust-only", "--output-dir", str(output)], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 13)
            calls = self.calls(log)
            self.assertEqual(len(calls), 3)
            self.assertIn("--lcov", calls[2]["args"])
            self.assertFalse(any("--html" in call["args"] for call in calls))

    def test_e2e_refuses_other_coverage_options(self):
        for extra in (["--rust-only"], ["--view", "workspace"]):
            temp, root, base, env, log = self.fixture()
            with temp, self.subTest(extra=extra):
                result = subprocess.run([str(root / "scripts" / "coverage.sh"), "--e2e", *extra], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn("--e2e only combines with --output-dir", result.stderr)
                self.assertFalse(log.exists())

    def e2e_run(self, extra_env=None, failure=""):
        temp, root, base, env, log = self.fixture(failure=failure)
        env = {k: v for k, v in env.items() if not k.startswith("ORION_HEADLESS_")}
        env.update(extra_env or {})
        output = base / "out"
        result = subprocess.run([str(root / "scripts" / "coverage.sh"), "--e2e", "--output-dir", str(output)], env=env, capture_output=True, text=True)
        return temp, root, output, result, log

    def test_e2e_without_vault_runs_dry_sessions_then_unit_tests_then_merges(self):
        temp, root, output, result, log = self.e2e_run()
        with temp:
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = self.calls(log)
            cargo = [call["args"] for call in calls if "args" in call]
            python = [call for call in calls if "python" in call]
            self.assertFalse(any("sudo" in call for call in calls))
            self.assertEqual(cargo[1], ["llvm-cov", "clean", "--profraw-only"])
            self.assertEqual(cargo[2][:2], ["llvm-cov", "run"])
            self.assertIn("--all-features", cargo[2])
            self.assertEqual(cargo[2][-2:], ["--", "--headless"])
            self.assertEqual(cargo[3], ["llvm-cov", "clean", "--profraw-only"])
            outputs = [args[args.index("--output-path") + 1] for args in cargo if "--output-path" in args]
            self.assertEqual([Path(path).name for path in outputs], ["e2e.json", "unit.json", "merged.json"])
            tests = [args for args in cargo if args[:2] == ["llvm-cov", "--no-report"]]
            self.assertEqual(len(tests), 1)
            for package in ("orion-core", "orion-engine", "orion"):
                self.assertIn(package, tests[0])
            self.assertLess(cargo.index(tests[0]), [i for i, a in enumerate(cargo) if "--output-path" in a][1])
            self.assertEqual(python[0]["python"][0], "sessions")
            self.assertNotIn("--real-binary", python[0]["python"])
            self.assertTrue(python[0]["profile"].endswith("llvm-cov-target/orion-e2e-%p-%m.profraw"))
            self.assertEqual(python[1]["python"][0], "compare")
            self.assertTrue((output / "e2e" / "html" / "index.html").exists())

    def test_e2e_with_vault_grants_the_capability_on_a_copy_then_removes_it(self):
        vault = {"ORION_HEADLESS_VAULT_DIR": "/coffre", "ORION_HEADLESS_VAULT_KEY": "/coffre.key", "ORION_HEADLESS_PROFILE": "poste"}
        temp, root, output, result, log = self.e2e_run(vault)
        with temp:
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = self.calls(log)
            real = str(root / "target" / "debug" / "orion")
            sudo = [call["sudo"] for call in calls if "sudo" in call]
            self.assertEqual(len(sudo), 1)
            self.assertTrue(sudo[0].endswith(f"setcap cap_net_admin+ep {real}"))
            sessions = [call for call in calls if "python" in call][0]
            self.assertEqual(sessions["python"][-2:], ["--real-binary", real])
            self.assertTrue(sessions["real_exists"])
            self.assertFalse(Path(real).exists())

    def test_e2e_puts_back_the_ordinary_debug_binary(self):
        vault = {"ORION_HEADLESS_VAULT_DIR": "/coffre", "ORION_HEADLESS_VAULT_KEY": "/coffre.key", "ORION_HEADLESS_PROFILE": "poste"}
        temp, root, base, env, log = self.fixture()
        with temp:
            debug = root / "target" / "debug"
            debug.mkdir(parents=True)
            (debug / "orion").write_text("ordinary")
            env = dict(env, **vault)
            result = subprocess.run([str(root / "scripts" / "coverage.sh"), "--e2e", "--output-dir", str(base / "out")], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((debug / "orion").read_text(), "ordinary")
            self.assertFalse((debug / "orion.before-e2e").exists())

    def test_e2e_refuses_to_run_over_an_interrupted_backup(self):
        vault = {"ORION_HEADLESS_VAULT_DIR": "/coffre", "ORION_HEADLESS_VAULT_KEY": "/coffre.key", "ORION_HEADLESS_PROFILE": "poste"}
        temp, root, base, env, log = self.fixture()
        with temp:
            debug = root / "target" / "debug"
            debug.mkdir(parents=True)
            (debug / "orion.before-e2e").write_text("ordinary")
            env = dict(env, **vault)
            result = subprocess.run([str(root / "scripts" / "coverage.sh"), "--e2e", "--output-dir", str(base / "out")], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("an earlier --e2e run was interrupted", result.stderr)
            self.assertEqual((debug / "orion.before-e2e").read_text(), "ordinary")
            self.assertFalse(any("sudo" in call for call in self.calls(log)))

    def test_e2e_stops_when_the_instrumented_build_fails(self):
        temp, root, output, result, log = self.e2e_run(failure="build")
        with temp:
            self.assertEqual(result.returncode, 1)
            self.assertIn("instrumented Orion build failed", result.stderr)
            self.assertFalse(any("python" in call for call in self.calls(log)))


if __name__ == "__main__":
    unittest.main()
