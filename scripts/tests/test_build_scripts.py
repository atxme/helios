"""What a Cargo build script may not do in a cache several checkouts share."""

import pathlib
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]


class BuildScripts(unittest.TestCase):
    def test_no_build_script_keeps_the_directory_it_was_compiled_in(self):
        """`env!` freezes the checkout; Cargo reuses the script for another one."""
        listed = subprocess.run(
            ["git", "ls-files", "build.rs", "**/build.rs"],
            cwd=REPO, capture_output=True, text=True, check=True,
        ).stdout.split()
        self.assertIn("apps/orion/src-tauri/build.rs", listed)
        frozen = [
            name for name in listed
            if 'env!("CARGO_MANIFEST_DIR")' in (REPO / name).read_text(encoding="utf-8")
        ]
        self.assertEqual(frozen, [])


if __name__ == "__main__":
    unittest.main()
