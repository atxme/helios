"""Publication checks catch new values without allowing entire fixture files."""

import base64
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "check-public-repository.py"
SPEC = importlib.util.spec_from_file_location("public_repository", SCRIPT)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class PublicationTests(unittest.TestCase):
    def test_examples_are_publishable(self):
        for line in (
            "ssh operator@gateway.example.net",
            "ssh operator@192.0.2.10",
            "endpoint = '[2001:db8::42]:51820'",
            "wg_private_key = ''",
            "public_key = '" + base64.b64encode(bytes(range(32))).decode() + "'",
        ):
            self.assertEqual(list(audit.line_findings("config/example.toml", line)), [])

    def test_wireguard_literal_in_fixture_still_requires_specific_review(self):
        key = base64.b64encode(bytes(range(32))).decode()
        for field in ("PrivateKey", "PresharedKey", '"wg_private_key"', '"static_psk"'):
            line = f'{field} = "{key}"'
            self.assertIn("wireguard-secret", audit.line_findings("crates/test.rs", line))

    def test_personal_environment_is_detected(self):
        cases = {
            "personal-home": "/home/" + "workstation-owner/secret-dir",
            "tailnet-dns": "gateway." + "tail1a2b3c." + "ts.net",
            "unreviewed-email-or-ssh": "user@" + "company." + "dev",
            "literal-ssh-address": "user@" + ".".join(("172", "24", "17", "30")),
            "hardcoded-deployment-target": "$" + "{HELIOS_CIBLE:-workstation}",
            "public-ipv6": "endpoint = [" + "2003" + "::1]",
            "hardware-identifier": 'machine_id = "' + "a1b2c3d4" * 4 + '"',
        }
        for rule, line in cases.items():
            self.assertIn(rule, audit.line_findings("docs/sample.md", line))

    def test_public_runner_and_pins_are_checked(self):
        path = ".github/workflows/sample.yml"
        cases = {
            "unpinned-github-action": "- uses: actions/checkout@v7",
            "nonstandard-public-runner": "runs-on: [self-hosted, windows]",
            "privileged-public-trigger": "pull_request_target:",
        }
        for rule, line in cases.items():
            self.assertIn(rule, audit.line_findings(path, line))
        self.assertEqual(list(audit.line_findings(path, "runs-on: ubuntu-24.04")), [])

    def test_deleted_credential_path_and_host_record_remain_findings_in_new_history(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)

            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Test", "-c", "user.email=test@example.net", *args],
                    cwd=path, text=True, stderr=subprocess.PIPE,
                )

            git("init", "--quiet")
            git("commit", "--quiet", "--allow-empty", "-m", "Base")
            base = git("rev-parse", "HEAD").strip()
            (path / "local.md").write_text("hostname: gateway." + "tail1a2b3c." + "ts.net\n")
            (path / "example.pk8").write_bytes(b"synthetic data")
            git("add", "local.md", "example.pk8")
            git("commit", "--quiet", "-m", "Add local data")
            git("rm", "--quiet", "local.md", "example.pk8")
            git("commit", "--quiet", "-m", "Remove local data")
            with patch.object(audit, "ROOT", path):
                findings = {(rule, filename) for rule, filename, _, _ in audit.history_findings(base)}
            self.assertIn(("tailnet-dns", "local.md"), findings)
            self.assertIn(("private-file", "example.pk8"), findings)


if __name__ == "__main__":
    unittest.main()
