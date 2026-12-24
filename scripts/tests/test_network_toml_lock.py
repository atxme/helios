"""Les scripts qui réécrivent `network.toml` prennent le verrou des écrivains.

Le verrou est celui de `aether/src/file_lock.rs` : un `flock(2)` exclusif sur
le fichier voisin `network.toml.lock`, attendu deux secondes au plus.
"""

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

if sys.platform.startswith("linux"):
    import fcntl

SCRIPTS = Path(__file__).resolve().parents[1]
CONFIG = 'wg_listen_port = 1234\n\n[[peers]]\nname = "alice"\n'


def bootstrap(config):
    return [
        "sh", str(SCRIPTS / "network-bootstrap.sh"), "--config", str(config),
        "--wan", "eth0", "--ssh-cidr", "192.0.2.0/24", "--escrow-public-key", "key",
    ]


def open_port(config):
    """Le script que `key-negotiation-setup.sh` envoie sur la gateway."""
    source = (SCRIPTS / "key-negotiation-setup.sh").read_text(encoding="utf-8")
    body = source.split('cat >> "$SORTIE/ouvrir-port.sh" <<\'EOF\'\n', 1)[1].split("\nEOF\n", 1)[0]
    script = config.parent / "ouvrir-port.sh"
    script.write_text(f'set -eu\nCONF="{config}"\nPORT="51821"\n{body}\n', encoding="utf-8")
    return ["sh", str(script)]


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("flock"), "flock(1) requis")
class NetworkTomlLockTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.config = Path(directory.name) / "network.toml"
        self.config.write_text(CONFIG, encoding="utf-8")
        self.lock = Path(f"{self.config}.lock")

    def held(self):
        holder = open(self.lock, "a", encoding="utf-8")
        self.addCleanup(holder.close)
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return holder

    def run_script(self, command):
        return subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)

    def test_a_kept_lock_fails_the_script_and_leaves_the_file(self):
        for script in (bootstrap, open_port):
            with self.subTest(script=script.__name__):
                command = script(self.config)
                holder = self.held()
                result = self.run_script(command)
                holder.close()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("still locked by another writer after 2 s", result.stderr)
                self.assertEqual(self.config.read_text(encoding="utf-8"), CONFIG)
                self.assertEqual(sorted(path.name for path in self.config.parent.glob("*.tmp")), [])
                self.assertFalse(Path(f"{self.config}.bak").exists())
                self.assertFalse(Path(f"{self.config}.deploy-backup").exists())

    def test_a_released_lock_is_waited_for_then_the_file_is_rewritten(self):
        for script in (bootstrap, open_port):
            with self.subTest(script=script.__name__):
                self.config.write_text(CONFIG, encoding="utf-8")
                command = script(self.config)
                holder = self.held()
                release = threading.Timer(0.5, holder.close)
                release.start()
                result = self.run_script(command)
                release.join()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("key_negotiation_port = 51821", self.config.read_text(encoding="utf-8"))

    def test_the_lock_file_is_private_and_a_symbolic_link_is_refused(self):
        for script in (bootstrap, open_port):
            with self.subTest(script=script.__name__):
                command = script(self.config)
                self.lock.unlink(missing_ok=True)
                result = self.run_script(command)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(os.stat(self.lock).st_mode & 0o777, 0o600)

                self.lock.unlink()
                target = self.config.parent / "target"
                self.lock.symlink_to(target)
                before = self.config.read_text(encoding="utf-8")
                result = self.run_script(command)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse(target.exists())
                self.assertEqual(self.config.read_text(encoding="utf-8"), before)
                self.lock.unlink()


if __name__ == "__main__":
    unittest.main()
