"""What a build script or xtask may not do in a cache several checkouts share."""

import pathlib
import re
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
FROZEN = re.compile(r'env!\s*\(\s*"CARGO_MANIFEST_DIR"')


class BuildScripts(unittest.TestCase):
    def test_no_build_tool_keeps_the_directory_it_was_compiled_in(self):
        """`env!` freezes the checkout; Cargo reuses the program for another one."""
        listed = subprocess.run(
            ["git", "ls-files", "build.rs", "**/build.rs", "tools/xtask/src/*.rs"],
            cwd=REPO, capture_output=True, text=True, check=True,
        ).stdout.split()
        self.assertIn("apps/orion/src-tauri/build.rs", listed)
        self.assertIn("tools/xtask/src/main.rs", listed)
        frozen = [
            name for name in listed
            if FROZEN.search((REPO / name).read_text(encoding="utf-8"))
        ]
        self.assertEqual(frozen, [])


if __name__ == "__main__":
    unittest.main()
