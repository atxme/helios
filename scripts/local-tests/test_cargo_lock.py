"""The scripts that compile hold the lock of the shared WSL cache (stub Cargo)."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
ON_WSL = "microsoft" in Path("/proc/sys/kernel/osrelease").read_text().lower()
# Says whether another process could compile now, then fails: the script stops.
CARGO = """#!/bin/sh
if flock -n "$CARGO_TARGET_DIR/.helios-build.lock" true; then state=free; else state=held; fi
echo "$state $*" >> "$CARGO_LOG"
exit "${CARGO_STATUS:-1}"
"""


@unittest.skipUnless(ON_WSL, "the shared cache and its lock only exist on WSL")
class CargoLockTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.root = base / "repo"
        self.lock = base / "target" / ".helios-build.lock"
        self.lock.parent.mkdir()
        self.log = base / "cargo.log"
        shutil.copytree(SCRIPTS, self.root / "scripts", ignore=shutil.ignore_patterns("*tests"))
        # Another build may leave too little memory: not what is tried here.
        with (self.root / "scripts" / "cargo-budget.sh").open("a") as budget:
            budget.write("\nhelios_budget_limit_cargo_jobs() { :; }\n")
        self.script("check.sh", "#!/bin/sh\nexec scripts/wsl-cargo from-check\n")
        fake_bin = base / "bin"
        fake_bin.mkdir()
        tools = {name: "#!/bin/sh\nexit 1\n" for name in ("curl", "npm")}
        tools |= {name: "#!/bin/sh\n" for name in ("ip", "wg", "nft", "unshare", "ping")}
        for name, body in (tools | {"cargo": CARGO}).items():
            (fake_bin / name).write_text(body)
            (fake_bin / name).chmod(0o755)
        self.env = {
            "HOME": str(base),
            "PATH": f"{fake_bin}:{os.environ['PATH']}",
            "HELIOS_WSL_TARGET_DIR": str(self.lock.parent),
            "CARGO_LOG": str(self.log),
        }

    def script(self, name, body):
        path = self.root / "scripts" / name
        path.write_text(body)
        path.chmod(0o755)

    def run_script(self, name, **env):
        """The lines of the stub Cargo; a script that waits for itself times out."""
        subprocess.run(
            ["bash", f"scripts/{name}"], cwd=self.root, env=self.env | env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False,
        )
        return self.log.read_text().splitlines()

    def test_every_script_that_compiles_holds_the_lock(self):
        for name in ("campaign.sh", "lab.sh", "netns-bench.sh", "orion-driver-trial.sh"):
            with self.subTest(name):
                self.log.unlink(missing_ok=True)
                calls = self.run_script(name)
                self.assertTrue(calls)
                self.assertEqual([call for call in calls if not call.startswith("held ")], [])

    def test_the_regression_holds_it_for_what_it_starts_too(self):
        calls = self.run_script("regression.sh", CARGO_STATUS="0")
        self.assertEqual(calls[:2], ["held from-check", "held +nightly --version"])
        self.assertEqual([call for call in calls if not call.startswith("held ")], [])

    def test_what_outlives_a_script_does_not_keep_the_lock(self):
        for name in ("campaign.sh", "lab.sh"):
            with self.subTest(name):
                daemon = [
                    line for line in (SCRIPTS / name).read_text().splitlines()
                    if line.endswith("&") and "heliosd" in line
                ]
                self.assertEqual(len(daemon), 1)
                self.assertTrue(daemon[0].endswith(" 9>&- &"), daemon[0])
        self.script("outlived.sh", """set -euo pipefail
source scripts/cargo-budget.sh
helios_budget_enter "$PWD"
helios_budget_lock
sleep 5 9>&- &
flock -n "$CARGO_TARGET_DIR/.helios-build.lock" true && echo free >> "$CARGO_LOG" || echo held >> "$CARGO_LOG"
""")
        self.assertEqual(self.run_script("outlived.sh"), ["held"])
        free = subprocess.run(["flock", "-n", str(self.lock), "true"], check=False)
        self.assertEqual(free.returncode, 0)

    def test_every_script_entering_the_budget_reserves_a_cache(self):
        unreserved = [
            path.name for path in sorted(SCRIPTS.glob("*.sh")) + [SCRIPTS / "wsl-cargo"]
            if path.name != "cargo-budget.sh"
            and "helios_budget_enter " in (text := path.read_text())
            and "helios_budget_lock\n" not in text
        ]
        self.assertEqual(unreserved, [])

    def test_a_second_build_takes_the_other_cache(self):
        del self.env["HELIOS_WSL_TARGET_DIR"]
        first, second = (self.root.parent / ".cache" / name
                         for name in ("helios-target", "helios-target-2"))
        first.mkdir(parents=True)
        self.script("which.sh", """set -euo pipefail
source scripts/cargo-budget.sh
helios_budget_enter "$PWD"
helios_budget_lock
echo "$CARGO_TARGET_DIR" >> "$CARGO_LOG"
""")
        with subprocess.Popen(
            ["flock", str(first / ".helios-build.lock"), "sh", "-c", "echo; cat"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        ) as other:
            other.stdout.readline()
            self.assertEqual(self.run_script("which.sh"), [str(second)])
            other.stdin.close()
        # The worktree that compiles in a cache waits for it instead of
        # compiling the same sources in the other one.
        with subprocess.Popen(
            ["flock", str(second / ".helios-build.lock"), "sh", "-c", "echo; cat"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        ) as other:
            other.stdout.readline()
            with self.assertRaises(subprocess.TimeoutExpired):
                subprocess.run(
                    ["timeout", "10", "bash", "scripts/which.sh"], cwd=self.root,
                    env=self.env, stderr=subprocess.DEVNULL, timeout=2, check=False,
                )
            other.stdin.close()
        # The worktree returns to its own cache although the first is free again.
        self.assertEqual(self.run_script("which.sh"), [str(second)] * 2)

    def test_a_script_waits_for_the_one_that_compiles(self):
        with subprocess.Popen(["flock", str(self.lock), "cat"], stdin=subprocess.PIPE) as other:
            while subprocess.run(["flock", "-n", str(self.lock), "true"], check=False).returncode == 0:
                pass
            waiting = subprocess.Popen(
                ["bash", "scripts/campaign.sh"], cwd=self.root, env=self.env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                waiting.wait(2)
            self.assertFalse(self.log.exists())
            other.stdin.close()
            waiting.wait(20)
        self.assertTrue(self.log.read_text().startswith("held "))


if __name__ == "__main__":
    unittest.main()
