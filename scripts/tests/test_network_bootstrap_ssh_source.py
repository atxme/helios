"""`network-bootstrap.sh` n'épingle aucune source SSH quand on lui passe `none`.

ECA-73 : une adresse du réseau du tunnel ne matche que tunnel monté, et heliosd
l'écarte à son démarrage. `target-bootstrap.sh` passe alors `none`, l'accès
passant par l'interface d'administration.
"""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
FRESH = "wg_listen_port = 1234\n"


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("flock"), "flock(1) requis")
class NetworkBootstrapSshSourceTest(unittest.TestCase):
    def merged(self, source, existing=FRESH):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        config = Path(directory.name) / "network.toml"
        config.write_text(existing, encoding="utf-8")
        result = subprocess.run(
            [
                "sh", str(SCRIPTS / "network-bootstrap.sh"), "--config", str(config),
                "--wan", "eth0", "--ssh-cidr", source, "--escrow-public-key", "key",
                "--admin-ifaces", "nordlynx",
            ],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return config.read_text(encoding="utf-8")

    def test_none_pins_no_source(self):
        self.assertIn("allow_ssh_from = []\n", self.merged("none"))

    def test_a_source_is_still_pinned(self):
        self.assertIn('allow_ssh_from = ["192.0.2.7/32"]\n', self.merged("192.0.2.7/32"))

    def test_the_sources_of_the_file_are_left_to_heliosd(self):
        existing = 'allow_ssh_from = ["100.102.179.1/32"]\n' + FRESH
        self.assertIn('allow_ssh_from = ["100.102.179.1/32"]\n', self.merged("none", existing))

if __name__ == "__main__":
    unittest.main()
