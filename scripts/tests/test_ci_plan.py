"""Checks that CI selection covers dependents without rebuilding unrelated apps."""

from contextlib import chdir
import importlib.util
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "ci-plan.py"
SPEC = importlib.util.spec_from_file_location("ci_plan", SCRIPT)
ci_plan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci_plan)


def package(name, directory, dependencies=()):
    return {
        "name": name,
        "manifest_path": f"/repo/{directory}/Cargo.toml",
        "dependencies": [{"path": f"/repo/{dependency}"} for dependency in dependencies],
    }


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.metadata = {
            "workspace_root": "/repo",
            "packages": [
                package("aether", "crates/aether"),
                package("helios-api", "crates/helios-api", ["crates/aether"]),
                package("heliosd", "crates/heliosd", ["crates/helios-api"]),
                package("orion-core", "crates/orion-core", ["crates/aether"]),
                package("orion", "apps/orion/src-tauri", ["crates/orion-core"]),
                package("helios", "tools/helios", ["crates/orion-core"]),
                package("xtask", "tools/xtask"),
            ],
        }

    def select(self, *paths, full=False):
        return ci_plan.plan(self.metadata, paths, full=full)

    def test_docs_do_not_start_builds(self):
        result = self.select("docs/testing/TESTING.md", "README.md")
        self.assertFalse(any(result.values()))

    def test_cli_change_does_not_build_gateway_or_windows(self):
        result = self.select("tools/helios/src/inspect.rs")
        self.assertEqual(result["linux"], "-p helios")
        self.assertFalse(result["windows"])
        self.assertFalse(result["embed_web"])

    def test_api_change_covers_transitive_dependents_and_embedded_ui(self):
        result = self.select("crates/helios-api/src/internal.rs")
        self.assertEqual(result["linux"], "-p helios-api -p heliosd")
        self.assertTrue(result["embed_web"])
        self.assertFalse(result["windows"])

    def test_shared_contract_reaches_both_platforms(self):
        result = self.select("crates/aether/src/secrets.rs")
        self.assertIn("-p heliosd", result["linux"])
        self.assertIn("-p helios", result["linux"])
        self.assertNotIn("-p xtask", result["linux"])
        self.assertEqual(result["windows"], "-p orion -p orion-core")
        self.assertTrue(result["aether"])

    def test_target_build_and_dev_dependencies_are_followed_by_path(self):
        self.metadata["packages"][-1]["dependencies"] = [{
            "name": "renamed_contract", "path": "/repo/crates/aether",
            "kind": "dev", "target": "cfg(windows)", "optional": True,
        }]
        self.assertIn("-p xtask", self.select("crates/aether/src/lib.rs")["linux"])

    def test_frontend_change_starts_only_its_frontend(self):
        result = self.select("apps/orion/src/App.tsx")
        self.assertTrue(result["orion_ui"])
        self.assertFalse(result["web"])
        self.assertFalse(result["linux"])
        self.assertFalse(result["windows"])
        self.assertFalse(result["audit"])

    def test_rust_shell_change_starts_windows_without_frontend_tests(self):
        result = self.select("apps/orion/src-tauri/src/lib.rs")
        self.assertEqual(result["windows"], "-p orion -p orion-core")
        self.assertFalse(result["linux"])
        self.assertFalse(result["orion_ui"])

    def test_lockfile_change_covers_all_rust_and_audits(self):
        result = self.select("Cargo.lock")
        self.assertIn("-p xtask", result["linux"])
        self.assertIn("-p orion ", result["windows"])
        self.assertTrue(result["audit"])

    def test_npm_lockfile_starts_audits_without_rust_builds(self):
        for path in ["web/package-lock.json", "fuzz/frontend/package-lock.json"]:
            with self.subTest(path=path):
                result = self.select(path)
                self.assertTrue(result["audit"])
                self.assertFalse(result["linux"])
                self.assertEqual(result["web"], path.startswith("web/"))
                self.assertFalse(result["orion_ui"])

    def test_dependency_policy_change_starts_audit(self):
        for path in ["deny.toml", "fuzz/Cargo.lock"]:
            with self.subTest(path=path):
                result = self.select(path)
                self.assertTrue(result["audit"])
                self.assertFalse(result["windows"])

    def test_vendor_changes_cover_rust(self):
        self.assertIn("-p heliosd", self.select("vendor/rustables/src/lib.rs")["linux"])

    def test_deleted_files_are_selected_without_existence_check(self):
        self.assertEqual(self.select("tools/helios/src/deleted.rs")["linux"], "-p helios")

    def test_powershell_change_keeps_windows_validation(self):
        self.assertIn("-p orion", self.select("scripts/deploy-app.ps1")["windows"])

    def test_manual_and_ci_config_changes_exercise_all_checks(self):
        for result in [self.select(full=True), self.select(".github/workflows/regression.yml")]:
            self.assertTrue(all(result.values()))

    def test_invalid_package_name_fails_before_producing_shell_arguments(self):
        self.metadata["packages"][0]["name"] = "aether; false"
        with self.assertRaisesRegex(ValueError, "Unsupported Cargo package name"):
            self.select("Cargo.lock")

    def test_selective_modes_include_asset_consumers_only_for_impact(self):
        for path, app, packages in [
            ("web/src/theme.ts", "web", ["helios-api", "heliosd"]),
            ("apps/orion/src/index.css", "apps/orion", ["orion"]),
        ]:
            with self.subTest(path=path):
                fast, mode, _ = ci_plan.select(self.metadata, [path], "fast")
                self.assertEqual(mode, "fast")
                self.assertEqual(ci_plan.local_targets(fast), ([], [app]))
                impacted, mode, _ = ci_plan.select(self.metadata, [path], "impacted")
                self.assertEqual(mode, "impacted")
                self.assertEqual(ci_plan.local_targets(impacted), (packages, [app]))
                if app == "apps/orion":
                    self.assertIn("-p orion-core", impacted["windows"])
                    report = ci_plan.explain(self.metadata, impacted, mode, "", [path])
                    self.assertIn("Windows", report["packages"]["orion-core"]["reason"])

    def test_direct_and_transitive_rust_with_build_dependency_and_assets(self):
        path = "crates/orion-core/src/speedtest/tests.rs"
        self.metadata["packages"][1]["dependencies"].append({
            "path": "/repo/crates/orion-core", "kind": "build", "optional": True,
        })
        fast, _, _ = ci_plan.select(self.metadata, [path], "fast")
        self.assertEqual(ci_plan.local_targets(fast), (["orion-core"], []))
        impacted, _, _ = ci_plan.select(self.metadata, [path], "impacted")
        packages, apps = ci_plan.local_targets(impacted)
        self.assertEqual(set(packages), {"helios", "helios-api", "heliosd", "orion", "orion-core"})
        self.assertEqual(apps, ["web", "apps/orion"])

    def test_uncertainty_or_one_sensitive_input_overrides_fast(self):
        for path in [
            "crates/aether/src/secrets.rs", "crates/orion-engine/src/view/tests.rs",
            "web/src/format.ts", "apps/orion/src/api.ts", "crates/removed/src/lib.rs", "web/build.rs",
            "crates/orion-core/Cargo.toml", "Cargo.lock", "apps/orion/package-lock.json",
            "fuzz/Cargo.lock", "config/network.toml", "deploy/systemd/unit",
            ".github/workflows/release.yml", "scripts/deploy-app.ps1",
            "apps/orion/src-tauri/tauri.conf.json", "unknown", "web/src/format.ts\nX",
        ]:
            with self.subTest(path=path):
                selected, mode, _ = ci_plan.select(self.metadata, ["web/src/theme.ts", path], "fast")
                self.assertEqual(mode, "full")
                self.assertEqual(selected, self.select(full=True))
        self.assertEqual(ci_plan.select(self.metadata, [], "impacted", "no base")[1], "full")
        self.metadata["packages"][3]["manifest_path"] = "/repo/moved/Cargo.toml"
        path = "crates/orion-core/src/speedtest/tests.rs"
        self.assertEqual(ci_plan.select(self.metadata, [path], "fast")[1], "full")
        self.metadata["packages"].pop(1)
        self.assertEqual(ci_plan.select(self.metadata, ["web/src/theme.ts"], "impacted")[1], "full")

    def test_owned_sources_keep_ci_closure_without_relaxing_local_full(self):
        paths = ["crates/helios-api/src/auth.rs", "crates/helios-api/tests/http.rs", "docs/context.md"]
        selected, mode, _ = ci_plan.select(self.metadata, paths, "impacted")
        self.assertEqual(mode, "full")
        self.assertEqual(ci_plan.ci_checks(self.metadata, paths, selected), self.select(*paths))
        for extra in ("crates/gone/src/lib.rs", "crates/helios-api/build.rs",
                      "Cargo.lock", "scripts/check.sh", "web/src/theme.ts"):
            self.assertEqual(ci_plan.ci_checks(self.metadata, paths + [extra], selected),
                             self.select(full=True))

    def test_explanation_distinguishes_excluded_and_extended(self):
        for mode in ("fast", "impacted", "full", "extended"):
            selected, actual, reason = ci_plan.select(self.metadata, ["README.md"], mode)
            report = ci_plan.explain(self.metadata, selected, actual, reason, ["README.md"])
            self.assertEqual(report["packages"]["helios"]["local"], mode in ("full", "extended"))
            self.assertEqual(report["local"]["coverage"] == "selected", mode == "extended")

    def test_git_union_keeps_both_rename_paths_staging_and_untracked(self):
        def git(*args):
            subprocess.run(["git", *args], check=True, capture_output=True)

        with tempfile.TemporaryDirectory() as repo, chdir(repo):
            git("init", "-q")
            Path("old").write_text("a")
            Path("staged").write_text("a")
            git("add", ".")
            git("-c", "commit.gpgsign=false", "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "base")
            git("mv", "old", "new")
            git("-c", "commit.gpgsign=false", "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "move")
            Path("staged").write_text("b")
            git("add", "staged")
            Path("staged").write_text("a")
            Path("new").unlink()
            Path("space and\nnewline").touch()
            self.assertEqual(ci_plan.changed_paths("HEAD~1", False), ["new", "old"])
            self.assertEqual(ci_plan.changed_paths("HEAD~1", True),
                             ["new", "old", "space and\nnewline", "staged"])
            self.assertEqual(ci_plan.changed_paths("HEAD", True),
                             ["new", "space and\nnewline", "staged"])


class ExecutionTests(unittest.TestCase):
    def test_shell_commands_and_failure_propagation(self):
        with tempfile.TemporaryDirectory() as repo:
            scripts = Path(repo) / "scripts"
            scripts.mkdir()
            shutil.copyfile(SCRIPT.with_name("check.sh"), scripts / "check.sh")
            for tool in ("npm", "cargo", "python3", "wsl-cargo"):
                file = scripts / tool
                file.write_text('#!/bin/bash\necho "${0##*/} $*" >>calls\n'
                                'if [[ $1 == "$FAIL" ]]; then exit 17; fi\n')
                file.chmod(0o755)
            calls = Path(repo) / "calls"

            def run(*args, fail=""):
                calls.write_text("")
                env = dict(os.environ, PATH=f"{scripts}:{os.environ['PATH']}", FAIL=fail)
                result = subprocess.run(["bash", "scripts/check.sh", *args], cwd=repo,
                                        capture_output=True, env=env)
                self.assertEqual(result.returncode, 17 if fail else 0, result.stderr)
                return calls.read_text()

            full = run()
            self.assertEqual(full.count("npm ci"), 2)
            self.assertEqual(full.count("wsl-cargo clippy --workspace"), 2)
            self.assertIn("wsl-cargo test --workspace --all-features", full)
            self.assertIn("wsl-cargo test -p aether --lib", full)
            self.assertIn("wsl-cargo test -p heliosd", full)
            docs = run("--selected", "--")
            self.assertIn("engineering_docs.py", docs)
            self.assertNotIn("cargo", docs)
            self.assertNotIn("npm", docs)
            web = run("--selected", "web", "--", "-p", "helios-api", "-p", "heliosd")
            self.assertEqual(web.count("npm ci"), 1)
            self.assertIn("wsl-cargo test -p helios-api -p heliosd --all-features", web)
            self.assertIn("wsl-cargo test -p heliosd", web)
            self.assertNotIn("aether", web)
            self.assertNotIn("wsl-cargo test", run("--selected", "--", "-p", "orion-core", fail="clippy"))


if __name__ == "__main__":
    unittest.main()
