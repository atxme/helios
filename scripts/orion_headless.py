"""Client of `orion --headless`: the engine channel on stdin and stdout.

The engine speaks one JSON object per line (`crates/orion-engine/src/wire.rs`).
A session is:

    with OrionHeadless("…/orion", dry_run=True) as orion:
        orion.call({"command": "get_state"})
        orion.wait_event(lambda e: e.get("type") == "state_changed")

A command is the dict serde writes for an `EngineCommand`: its `command` key
is the snake_case name of the variant, and its other keys are the variant's
fields, as in `command/tests.rs` (`label` and `the_command_list_matches_the_partition`),
for example `{"command": "connect", "name": "poste"}`.

A reply is `{"reply": <variant>, "value": <payload>}`, or `{"reply": "unit"}`
when the variant carries nothing. An engine-side failure raises `EngineError`.

Only the standard library is used. The session token is generated here, passed
to the child in its environment only, and never logged or put in an exception.
"""

import json
import logging
import os
import secrets
import subprocess
import threading
import time

PROTOCOL_VERSION = 4

# Size limits of `crates/orion-engine/src/wire.rs`, newline excluded.
HELLO_BYTES = 1024
REQUEST_BYTES = 1024 * 1024
REPLY_BYTES = 1024 * 1024
EVENT_BYTES = 64 * 1024

TOKEN_ENV = "ORION_HEADLESS_TOKEN"

_log = logging.getLogger("orion_headless")


class EngineError(Exception):
    """The engine refused a command, or the channel carried something it must not."""


class OrionHeadless:
    """One `orion --headless` process and its engine channel.

    Use it as a context manager: entering starts the process and sends `Hello`,
    leaving closes it. Commands are issued from one thread; the reader runs in
    its own thread and hands replies and events over under a condition.
    """

    def __init__(self, binary, vault_dir=None, vault_key=None, dry_run=False, log=None):
        if (vault_dir is None) != (vault_key is None):
            raise ValueError("vault_dir et vault_key vont ensemble")
        self._binary = str(binary)
        self._vault_dir = vault_dir
        self._vault_key = vault_key
        self._dry_run = dry_run
        self._log_file = log
        self._token = secrets.token_hex(32)
        self._proc = None
        self._reader = None
        self._write_lock = threading.Lock()
        self._cond = threading.Condition()
        self._replies = {}
        self._events = []
        self._seen_types = set()
        self._fatal = None
        self._stdout_closed = False
        self._next_id = 1
        self._returncode = None

    # Context manager ----------------------------------------------------

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False

    def start(self):
        """Starts the process and sends `Hello`. The token goes in the child's environment only."""
        if self._proc is not None:
            raise EngineError("la session est déjà démarrée")
        argv = [self._binary, "--headless"]
        if self._dry_run:
            argv.append("--dry-run")
        if self._vault_dir is not None:
            argv += ["--vault-dir", str(self._vault_dir), "--vault-key", str(self._vault_key)]
        if self._log_file is not None:
            argv += ["--log", str(self._log_file)]
        env = os.environ.copy()
        env[TOKEN_ENV] = self._token
        env["WSLENV"] = wslenv_with(env.get("WSLENV"))
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=env,
        )
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self._send(
            {"frame": "hello", "protocol_version": PROTOCOL_VERSION, "token": self._token},
            HELLO_BYTES,
        )
        _log.debug("session démarrée")

    # Commands and events ------------------------------------------------

    def call(self, command, timeout=30):
        """Sends one command and returns the `Ok` reply. Raises `EngineError` on `Err`."""
        request_id = self._next_id
        self._next_id += 1
        _log.debug("commande %s", command.get("command"))
        self._send({"frame": "request", "id": request_id, "command": command}, REQUEST_BYTES)

        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                if request_id in self._replies:
                    result = self._replies.pop(request_id)
                    return _unwrap(result)
                if self._fatal is not None:
                    raise self._fatal
                if self._stdout_closed:
                    raise EngineError("le moteur a fermé sa sortie avant la réponse")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"pas de réponse du moteur en {timeout} s")
                self._cond.wait(remaining)

    def wait_event(self, predicate, timeout=60):
        """Returns the first pushed event that `predicate` accepts.

        Events it does not accept stay queued for later calls. On timeout, raises
        `TimeoutError` naming the event types seen so far.
        """
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for index, event in enumerate(self._events):
                    if predicate(event):
                        return self._events.pop(index)
                if self._fatal is not None:
                    raise self._fatal
                if self._stdout_closed:
                    raise EngineError("le moteur a fermé sa sortie avant l'événement attendu")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    seen = ", ".join(sorted(self._seen_types)) or "aucun"
                    raise TimeoutError(
                        f"aucun événement attendu en {timeout} s ; types vus : {seen}"
                    )
                self._cond.wait(remaining)

    # Shutdown -----------------------------------------------------------

    def close(self, timeout=15):
        """Closes stdin and waits; then SIGTERM, then SIGKILL. Returns the exit code."""
        if self._proc is None:
            raise EngineError("la session n'est pas démarrée")
        if self._returncode is not None:
            return self._returncode
        try:
            self._proc.stdin.close()
        except OSError:
            pass
        try:
            code = self._proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self._proc.terminate()
            try:
                code = self._proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                code = self._proc.wait()
        if self._reader is not None:
            self._reader.join(5)
        self._proc.stdout.close()
        self._returncode = code
        _log.debug("session terminée, code %s", code)
        return code

    def exited(self, timeout=0):
        """True once the process has exited, waiting up to `timeout` s. It is not stopped."""
        if self._proc is None:
            return False
        if self._returncode is not None:
            return True
        try:
            self._proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return False
        return True

    # Internals ----------------------------------------------------------

    def _send(self, frame, limit=REQUEST_BYTES):
        data = json.dumps(frame).encode("utf-8")
        if len(data) > limit:
            raise EngineError("trame trop grande pour le canal : envoi refusé")
        with self._write_lock:
            try:
                self._proc.stdin.write(data + b"\n")
                self._proc.stdin.flush()
            except OSError as error:
                raise EngineError("le moteur n'accepte plus de trames") from error

    def _read_loop(self):
        """Reads stdout frame by frame until EOF or the first bad frame."""
        stdout = self._proc.stdout
        try:
            while True:
                # Same window as `wire::read_frame`: the limit plus the newline.
                raw = stdout.readline(REPLY_BYTES + 1)
                if not raw:
                    break
                if not raw.endswith(b"\n"):
                    if len(raw) > REPLY_BYTES:
                        raise EngineError(f"trame trop grande sur stdout (limite {REPLY_BYTES} octets)")
                    raise EngineError("trame tronquée sur stdout")
                body = raw[:-1]
                try:
                    frame = json.loads(body)
                except ValueError as error:
                    raise EngineError("trame JSON invalide sur stdout") from error
                self._dispatch(frame, len(body))
        except EngineError as error:
            with self._cond:
                self._fatal = error
                self._cond.notify_all()
        finally:
            with self._cond:
                self._stdout_closed = True
                self._cond.notify_all()

    def _dispatch(self, frame, size):
        if not isinstance(frame, dict):
            raise EngineError("trame inattendue sur stdout")
        kind = frame.get("frame")
        if kind == "reply":
            request_id = frame.get("id")
            if not isinstance(request_id, int) or "result" not in frame:
                raise EngineError("réponse mal formée sur stdout")
            _log.debug("réponse %s", request_id)
            with self._cond:
                self._replies[request_id] = frame["result"]
                self._cond.notify_all()
        elif kind == "event":
            if size > EVENT_BYTES:
                raise EngineError(f"événement trop grand sur stdout (limite {EVENT_BYTES} octets)")
            event_type = frame.get("type")
            with self._cond:
                self._seen_types.add(str(event_type))
                self._events.append(frame)
                self._cond.notify_all()
        else:
            raise EngineError("trame inconnue sur stdout")


def wslenv_with(existing, name=TOKEN_ENV):
    """Returns `existing` (a WSLENV value) with `name` listed, once.

    WSLENV is a `:`-separated list of variable names, each optionally followed by
    `/flags`. WSL passes a variable to a Windows process only when it is listed,
    so `orion.exe` started through interop receives the session token only this
    way. Outside WSL the variable is ignored.
    """
    entries = [entry for entry in (existing or "").split(":") if entry]
    if not any(entry.split("/", 1)[0] == name for entry in entries):
        entries.append(name)
    return ":".join(entries)


def _unwrap(result):
    """Turns the serde `Result` of a reply into its `Ok` value, or raises."""
    if not isinstance(result, dict) or len(result) != 1:
        raise EngineError("réponse mal formée sur stdout")
    if "Ok" in result:
        return result["Ok"]
    if "Err" in result and isinstance(result["Err"], str):
        raise EngineError(result["Err"])
    raise EngineError("réponse mal formée sur stdout")
