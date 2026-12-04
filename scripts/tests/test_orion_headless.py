"""Tests of the Python client of `orion --headless` (scripts/orion_headless.py).

A fake engine, a small Python script launched with `sys.executable -I`, plays
the wire protocol of `crates/orion-engine/src/wire.rs`. The real binary is
exercised only when `ORION_HEADLESS_BIN` names it.
"""

import importlib.util
import logging
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import sys
import tempfile
import time
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "orion_headless.py"
SPEC = importlib.util.spec_from_file_location("orion_headless", SCRIPT)
orion_headless = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(orion_headless)

REPO = Path(__file__).resolve().parents[2]
WIRE_RS = REPO / "crates/orion-engine/src/wire.rs"

SECRET = "PSK-DE-TEST-" + secrets.token_hex(16)

# The fake engine. `__MODE__` is replaced by the behaviour under test:
#   normal        answers requests, pushes events on `push`, exits 0 on EOF
#   ignore_stdin  ignores SIGTERM and never reads again: only SIGKILL ends it
#   garbage       answers `get_state` with a line that is not JSON
#   huge          answers `get_state` with a line over the reply limit
FAKE_ENGINE = r'''
import json
import os
import signal
import sys
import time

MODE = "__MODE__"
EXPECTED_TOKEN = os.environ.get("ORION_HEADLESS_TOKEN", "")


def send(frame):
    sys.stdout.write(json.dumps(frame) + "\n")
    sys.stdout.flush()


def main():
    if MODE == "ignore_stdin":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        while True:
            time.sleep(60)
    hello = json.loads(sys.stdin.buffer.readline())
    if (
        hello.get("frame") != "hello"
        or hello.get("protocol_version") != 4
        or hello.get("token") != EXPECTED_TOKEN
    ):
        return 71
    for line in sys.stdin.buffer:
        request = json.loads(line)
        command = request["command"]["command"]
        rid = request["id"]
        if command == "get_state" and MODE == "garbage":
            sys.stdout.write("pas du json, ligne brute\n")
            sys.stdout.flush()
        elif command == "get_state" and MODE == "huge":
            sys.stdout.write("x" * (1024 * 1024 + 10) + "\n")
            sys.stdout.flush()
        elif command == "get_state":
            send({"frame": "reply", "id": rid,
                  "result": {"Ok": {"reply": "state", "value": "down"}}})
        elif command == "fail":
            send({"frame": "reply", "id": rid,
                  "result": {"Err": "refus de test"}})
        elif command == "push":
            send({"frame": "event", "type": "log", "level": "info",
                  "message": "journal de test"})
            send({"frame": "event", "type": "error",
                  "message": "erreur de test"})
            send({"frame": "event", "type": "state_changed", "state": "up"})
            send({"frame": "reply", "id": rid,
                  "result": {"Ok": {"reply": "unit"}}})
        else:
            send({"frame": "reply", "id": rid,
                  "result": {"Ok": {"reply": "unit"}}})
    return 0


sys.exit(main())
'''


class FakeEngines(unittest.TestCase):
    """Writes the fake engines into a temporary directory, one per mode."""

    def fake_engine(self, mode):
        directory = Path(tempfile.mkdtemp(prefix="fake-orion-"))
        self.addCleanup(shutil.rmtree, directory, True)
        script = directory / f"engine_{mode}.py"
        script.write_text(FAKE_ENGINE.replace("__MODE__", mode), encoding="utf-8")
        launcher = directory / f"orion_{mode}"
        launcher.write_text(
            "#!/bin/sh\n"
            f"exec {shlex.quote(sys.executable)} -I {shlex.quote(str(script))} \"$@\"\n",
            encoding="utf-8",
        )
        launcher.chmod(0o700)
        return str(launcher)


class ProtocolConstantsTest(unittest.TestCase):
    def test_protocol_version_matches_rust(self):
        text = WIRE_RS.read_text(encoding="utf-8")
        match = re.search(r"pub const PROTOCOL_VERSION: u16 = (\d+);", text)
        self.assertIsNotNone(match, "PROTOCOL_VERSION not found in wire.rs")
        self.assertEqual(int(match.group(1)), orion_headless.PROTOCOL_VERSION)

        # The size limits of `wire.rs`, `1024 * 1024`-style expressions included.
        for name in ("HELLO_BYTES", "REQUEST_BYTES", "REPLY_BYTES", "EVENT_BYTES"):
            match = re.search(rf"pub const {name}: usize = ([\d\s*]+);", text)
            self.assertIsNotNone(match, f"{name} not found in wire.rs")
            expected = eval(match.group(1), {"__builtins__": {}}, {})  # digits and '*' only
            self.assertEqual(expected, getattr(orion_headless, name), name)


class FakeEngineTest(FakeEngines):
    def test_call_returns_the_reply_and_close_ends_cleanly(self):
        binary = self.fake_engine("normal")
        with orion_headless.OrionHeadless(binary) as orion:
            reply = orion.call({"command": "get_state"})
            self.assertEqual(reply, {"reply": "state", "value": "down"})
            self.assertEqual(orion.close(timeout=5), 0)

    def test_exited_reports_the_process_without_stopping_it(self):
        binary = self.fake_engine("normal")
        orion = orion_headless.OrionHeadless(binary)
        self.assertFalse(orion.exited())
        orion.start()
        self.assertFalse(orion.exited(timeout=0.2))
        self.assertEqual(orion.call({"command": "get_state"}), {"reply": "state", "value": "down"})
        self.assertEqual(orion.close(timeout=5), 0)
        self.assertTrue(orion.exited())

    def test_an_err_reply_raises_engine_error(self):
        binary = self.fake_engine("normal")
        with orion_headless.OrionHeadless(binary) as orion:
            with self.assertRaises(orion_headless.EngineError) as raised:
                orion.call({"command": "fail"})
            self.assertIn("refus de test", str(raised.exception))
            orion.close(timeout=5)

    def test_wait_event_keeps_other_events_aside(self):
        binary = self.fake_engine("normal")
        with orion_headless.OrionHeadless(binary) as orion:
            orion.call({"command": "push"})
            state = orion.wait_event(lambda e: e.get("type") == "state_changed")
            self.assertEqual(state["state"], "up")
            # The log and error events pushed before it were not dropped.
            log = orion.wait_event(lambda e: e.get("type") == "log", timeout=5)
            self.assertEqual(log["message"], "journal de test")
            error = orion.wait_event(lambda e: e.get("type") == "error", timeout=5)
            self.assertEqual(error["message"], "erreur de test")
            orion.close(timeout=5)

    def test_wait_event_timeout_lists_the_types_seen(self):
        binary = self.fake_engine("normal")
        with orion_headless.OrionHeadless(binary) as orion:
            orion.call({"command": "push"})
            with self.assertRaises(TimeoutError) as raised:
                orion.wait_event(lambda e: e.get("type") == "never", timeout=0.5)
            message = str(raised.exception)
            self.assertIn("log", message)
            self.assertIn("error", message)
            self.assertIn("state_changed", message)
            orion.close(timeout=5)

    def test_close_kills_an_engine_that_ignores_stdin(self):
        binary = self.fake_engine("ignore_stdin")
        orion = orion_headless.OrionHeadless(binary)
        orion.__enter__()
        started = time.monotonic()
        code = orion.close(timeout=1)
        self.assertNotEqual(code, 0)
        self.assertLess(time.monotonic() - started, 30)

    def test_bad_frames_are_refused_without_their_contents(self):
        for mode, marker in (("garbage", "pas du json"), ("huge", "xxxxxxxxxx")):
            with self.subTest(mode=mode):
                binary = self.fake_engine(mode)
                with orion_headless.OrionHeadless(binary) as orion:
                    with self.assertRaises(orion_headless.EngineError) as raised:
                        orion.call({"command": "get_state"}, timeout=10)
                    self.assertNotIn(marker, str(raised.exception))
                    orion.close(timeout=1)


class SecretLoggingTest(FakeEngines):
    def test_secrets_are_not_logged(self):
        binary = self.fake_engine("normal")
        with self.assertLogs("orion_headless", level=logging.DEBUG) as captured:
            with orion_headless.OrionHeadless(binary) as orion:
                orion.call(
                    {"command": "import_profile", "contents": SECRET, "file_name": "p.conf"}
                )
                orion.close(timeout=5)
        logged = "\n".join(captured.output)
        self.assertIn("import_profile", logged)
        self.assertNotIn(SECRET, logged)


@unittest.skipUnless(
    os.environ.get("ORION_HEADLESS_BIN"),
    "ORION_HEADLESS_BIN absent : test du binaire réel ignoré",
)
class RealBinaryTest(unittest.TestCase):
    def test_real_binary_dry_run(self):
        binary = os.environ["ORION_HEADLESS_BIN"]
        log_dir = tempfile.mkdtemp(prefix="orion-headless-log-")
        self.addCleanup(shutil.rmtree, log_dir, True)
        orion = orion_headless.OrionHeadless(
            binary, dry_run=True, log=Path(log_dir) / "orion.log"
        )
        with orion:
            state = orion.call({"command": "get_state"})
            self.assertEqual(state["reply"], "state")
            public_key = orion.call({"command": "generate_private_key"})
            self.assertEqual(public_key["reply"], "public_key")
            draft = {
                "name": "poste",
                "endpoint": "203.0.113.10:51820",
                "peer_public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "allowed_ips": "0.0.0.0/0",
                "persistent_keepalive": 25,
                "useStagedKey": True,
            }
            orion.call({"command": "save_profile", "draft": draft})
            orion.call({"command": "connect", "name": "poste"})
            event = orion.wait_event(lambda e: e.get("type") == "state_changed", timeout=60)
            self.assertIn("state", event)
            self.assertEqual(orion.close(), 0)


if __name__ == "__main__":
    unittest.main()
