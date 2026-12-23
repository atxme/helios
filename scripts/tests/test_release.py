"""Checks what a release build records, and what publishing refuses to upload."""

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release", SCRIPTS / "release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)

VERSIONS = {"helios": "6.8.6", "orion": "7.8.6"}


class ReleaseCase(unittest.TestCase):
    """A repository with an `origin`, whose main holds one commit."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "work"
        self.git("init", "-q", "--bare", "-b", "main", self.base / "origin.git", cwd=self.base)
        self.git("init", "-q", "-b", "main", self.root, cwd=self.base)
        self.git("remote", "add", "origin", self.base / "origin.git")
        (self.root / ".gitignore").write_text("target\n")
        self.commit = self.commit_all()
        self.git("push", "-q", "origin", "main")
        for name, value in (("ROOT", self.root), ("product_versions", lambda: VERSIONS)):
            patch = mock.patch.object(release, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def git(self, *arguments, cwd=None):
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *map(str, arguments)],
            cwd=cwd or self.root, check=True, capture_output=True, text=True,
        ).stdout.strip()

    def commit_all(self):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "feat: x")
        return self.git("rev-parse", "HEAD")

    def built(self, product="orion", commit=None, channel="production"):
        directory = release.directory_of(release.tag_of(product, VERSIONS[product]))
        directory.mkdir(parents=True)
        (directory / f"{product}.bin").write_bytes(b"artifact")
        release.record_build(
            directory, product, VERSIONS[product], commit or self.commit, channel, [f"{product}.bin"],
        )
        return directory

    def publish(self, *products, draft=False):
        """Runs `publish` with real git and a recorded `gh`. Returns the gh commands."""
        uploads, real_run = [], release.run

        def run(*command, **options):
            if command[0] == "gh":
                uploads.append([str(part) for part in command])
            else:
                real_run(*command, **options)

        with mock.patch.object(release, "run", run):
            try:
                release.publish(products, draft)
            finally:
                self.uploads = uploads
        return uploads


class PublishTests(ReleaseCase):
    def test_it_uploads_the_recorded_files_and_their_digests_on_the_built_commit(self):
        directory = self.built()
        [command] = self.publish("orion")
        self.assertEqual(command[:4], ["gh", "release", "create", "orion-v7.8.6"])
        self.assertEqual(command[4:6], [str(directory / "orion.bin"), str(directory / "SHA256SUMS")])
        self.assertEqual(command[command.index("--target") + 1], self.commit)
        self.assertIn(release.digest(directory / "orion.bin"), command[command.index("--notes") + 1])
        self.assertNotIn("--prerelease", command)
        self.assertNotIn("--draft", command)

    def test_a_file_added_after_the_build_is_not_uploaded(self):
        (self.built() / "ed25519-private.pk8").write_text("secret")
        [command] = self.publish("orion")
        self.assertFalse([part for part in command if "private" in part])

    def test_testing_builds_and_drafts_are_marked(self):
        self.built(channel="testing")
        [command] = self.publish("orion", draft=True)
        self.assertIn("--prerelease", command)
        self.assertIn("--draft", command)

    def test_it_refuses_a_file_changed_since_the_build(self):
        (self.built() / "orion.bin").write_bytes(b"other")
        with self.assertRaisesRegex(release.ReleaseError, "a changé depuis le build"):
            self.publish("orion")

    def test_it_refuses_a_version_that_was_not_built(self):
        with self.assertRaisesRegex(release.ReleaseError, "n'est pas construit ici"):
            self.publish("orion")

    def test_it_refuses_a_commit_missing_from_the_published_main(self):
        self.built(commit=self.commit_all())
        with self.assertRaisesRegex(release.ReleaseError, "absent de origin/main"):
            self.publish("orion")

    def test_it_refuses_to_replace_a_published_tag(self):
        self.built()
        self.git("push", "-q", "origin", "HEAD:refs/tags/orion-v7.8.6")
        with self.assertRaisesRegex(release.ReleaseError, "existe déjà"):
            self.publish("orion")

    def test_nothing_is_uploaded_when_one_product_is_refused(self):
        self.built("helios")
        with self.assertRaises(release.ReleaseError):
            self.publish("helios", "orion")
        self.assertEqual(self.uploads, [])

    def test_tags_do_not_start_the_ci_release_workflow(self):
        workflow = (SCRIPTS.parent / ".github/workflows/release.yml").read_text()
        self.assertIn('- "v*"', workflow)
        for product, number in VERSIONS.items():
            self.assertFalse(release.tag_of(product, number).startswith("v"))


class BuildTests(ReleaseCase):
    def options(self, epoch=None):
        return SimpleNamespace(channel="production", sequence=42, epoch_dir=epoch or self.epoch())

    def epoch(self):
        directory = self.base / "epoch"
        directory.mkdir()
        for name in ("ed25519-private.pk8", "ml-dsa-65-private.bin"):
            (directory / name).write_bytes(b"key")
        (directory / "publisher-keyring.json").write_text(json.dumps([{"key_epoch": 1}, {"key_epoch": 2}]))
        return directory

    def test_it_refuses_an_uncommitted_tree(self):
        (self.root / "change").write_text("x")
        with self.assertRaisesRegex(release.ReleaseError, "non commités"):
            release.build(["orion"], self.options())

    def test_it_refuses_an_incomplete_publisher_epoch(self):
        epoch = self.epoch()
        (epoch / "ml-dsa-65-private.bin").unlink()
        with self.assertRaisesRegex(release.ReleaseError, "époque éditeur incomplète"):
            release.build(["helios"], self.options(epoch))

    def test_a_rebuild_drops_every_file_of_the_previous_one(self):
        stale = self.built() / "stale.msi"
        stale.write_bytes(b"old")

        def builder(directory, *_):
            (directory / "new.msi").write_bytes(b"new")
            return ["new.msi"]

        with mock.patch.dict(release.BUILDERS, orion=builder):
            release.build(["orion"], self.options())
        self.assertFalse(stale.exists())
        self.assertEqual(set(release.load_build(stale.parent, "orion", "7.8.6")["files"]), {"new.msi", "SHA256SUMS"})

    def test_the_gateway_bundle_and_daemon_share_one_signed_identity(self):
        commands = []

        def run(*command, **_):
            command = [str(part) for part in command]
            commands.append(command)
            if "xtask" in command and "bundle" in command:
                staging = Path(command[command.index("--output") + 1])
                staging.mkdir()
                (staging / "heliosd").write_bytes(b"elf")
            elif "--output" in command:
                Path(command[command.index("--output") + 1]).write_bytes(b"signed")

        docker = subprocess.CompletedProcess([], 0)
        with mock.patch.object(release, "run", run), \
                mock.patch.object(release.subprocess, "run", return_value=docker):
            directory = self.base / "out"
            directory.mkdir()
            assets = release.build_helios(directory, "6.8.6", self.commit, self.options())

        self.assertEqual(
            assets, ["helios-6.8.6-x86_64-unknown-linux-gnu.tar.gz", "heliosd", "heliosd.release.json"],
        )
        self.assertEqual({path.name for path in directory.iterdir()}, set(assets))
        # Default container build: `--native` would leak local paths (ADR-004).
        self.assertFalse([command for command in commands if "--native" in command])
        signatures = [command for command in commands if "helios-publisher" in command]
        self.assertEqual(len(signatures), 2)
        for command in signatures:
            for flag, value in (
                ("--release-sequence", "42"), ("--key-epoch", "2"),
                ("--version", "6.8.6"), ("--git-commit", self.commit[:16]),
            ):
                self.assertEqual(command[command.index(flag) + 1], value)

    def test_the_windows_checkout_follows_the_commit_and_keeps_ignored_caches(self):
        checkout = self.base / "windows" / "src"
        release.sync_checkout(checkout, self.commit)
        (checkout / "target").mkdir()
        (checkout / "leftover").write_text("x")
        (self.root / "added").write_text("x")
        commit = self.commit_all()
        release.sync_checkout(checkout, commit)
        self.assertTrue((checkout / "added").exists())
        self.assertTrue((checkout / "target").is_dir())
        self.assertFalse((checkout / "leftover").exists())
        with self.assertRaisesRegex(release.ReleaseError, "HEAD a changé"):
            release.sync_checkout(checkout, self.commit)


class WindowsScriptTests(unittest.TestCase):
    def test_orion_is_built_by_xtask_and_never_unsigned(self):
        script = (SCRIPTS / "release-orion.ps1").read_text(encoding="ascii")
        self.assertIn("cargo +stable xtask orion-msi", script)
        self.assertNotIn("--unsigned", script)
        self.assertIn("Remove-Item -Path Env:ORION_UNSIGNED_FOR_OFFLINE_SIGNING", script)
        for check in ("Get-AuthenticodeSignature", "TimeStamperCertificate", "SignerCertificate.Thumbprint"):
            self.assertIn(check, script)

    def test_the_signing_setup_reads_the_usage_as_powershell_exposes_it(self):
        # ObjectId is a string: strict mode rejects `.ObjectId.Value`.
        script = (SCRIPTS / "setup-orion-signing.ps1").read_text(encoding="utf-8")
        self.assertIn("EnhancedKeyUsageList.ObjectId -contains", script)


if __name__ == "__main__":
    unittest.main()
