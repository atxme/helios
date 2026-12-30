#!/usr/bin/env python3
"""« Ajouter ce PC » (ADR-010) et « Un autre appareil » (ADR-011), de bout en bout.

Même banc que `emergency_exit_trial.py`. Les cérémonies de l'opérateur sont le
code d'Orion lui-même, lancé par le test ignoré
`ceremony/tests/real_gateway.rs` contre un vrai `heliosd` ; le nouvel appareil
est un vrai Orion (`--headless`), qui tire ses clés, importe le document et
monte le tunnel. Seules les clés de sécurité et la puce TPM sont simulées, et
la fenêtre elle-même n'est pas exercée.

    scripts/device_code_trial.py [--no-build]

Hors CI. Avec `--no-build`, le binaire de test reste recompilé si ses sources
ont changé.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emergency_exit_trial as bench  # noqa: E402
from orion_headless import OrionHeadless  # noqa: E402

FIELDS = ("name", "endpoint", "peer_public_key", "address", "address_v6", "allowed_ips",
          "persistent_keepalive", "heliosd_url", "ssh_target", "dns", "key_negotiation")
TEST = "this_pc_and_another_device_are_added_at_a_running_gateway"


def build_test(binaries):
    """The test binary of Orion, copied beside the other programs."""
    built = subprocess.run(
        [str(bench.REPO / "scripts/wsl-cargo"), "test", "--locked", "-p", "orion", "--bins",
         "--no-run", "--message-format=json"],
        cwd=bench.REPO, check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    for line in built.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("executable") and message.get("profile", {}).get("test"):
            shutil.copy2(message["executable"], binaries / "orion-ceremonies")
            return
    raise SystemExit("binaire de test d'Orion introuvable")


def trial(work, operator, vault, heliosd, gateway, authority_service, orion, authority):
    check, step, until = bench.check, bench.step, bench.until
    network_toml = pathlib.Path("/var/lib/helios/network.toml")
    exchange = work / "exchange"
    exchange.mkdir()

    gateway.start()
    gateway.ready(lambda: "web interface on" in gateway.since_start())

    def engine(name):
        directory = work / f"vault-{name}"
        directory.mkdir(mode=0o700)
        started = OrionHeadless(
            work / "orion", vault_dir=directory, vault_key=work / "orion.key",
            log=work / f"orion-{name}.log")
        started.start()
        return started

    devices = {}
    log = work / "ceremonies.log"
    ceremonies = None
    try:
        step("Cérémonies d'Orion contre la gateway")
        with open(log, "wb") as out:
            ceremonies = subprocess.Popen(
                ["ip", "netns", "exec", "cl", str(work / "bin/orion-ceremonies"), TEST,
                 "--ignored", "--nocapture"],
                stdout=out, stderr=out,
                env={**os.environ, "HELIOS_TRIAL_VAULT": vault,
                     "HELIOS_TRIAL_ENDPOINT": f"{bench.GATEWAY}:{bench.WG_PORT}",
                     "HELIOS_TRIAL_EXCHANGE": str(exchange)})
        for name in ("pc", "autre"):
            invitation = exchange / name / "invitation"
            until(lambda: invitation.exists() or ceremonies.poll() is not None, 120, 0.2)
            if not invitation.exists():
                raise SystemExit(f"pas d'invitation pour {name} :\n{log.read_text()[-3000:]}")
            devices[name] = engine(name)
            request = devices[name].call({
                "command": "begin_enrollment", "invitation": invitation.read_text(),
                "confirmed_ca_fingerprint": (exchange / name / "fingerprint").read_text(),
                "requested_name": name,
            }, timeout=60)["value"]
            (exchange / name / "request.part").write_text(request)
            (exchange / name / "request.part").rename(exchange / name / "request")
        status = ceremonies.wait(180)
        check("les deux parcours d'Orion aboutissent contre le vrai heliosd", status == 0,
              log.read_text()[-3000:])
        check("les deux pairs sont admis, sans droit d'administration",
              all(f'name = "{name}"' in network_toml.read_text() for name in devices)
              and "admin = true" not in network_toml.read_text())

        for name, device in devices.items():
            step(f"Le nouvel appareil « {name} »")
            document = exchange / f"{name}.orion"
            check("il a son document signé", document.exists())
            if not document.exists():
                continue
            imported = device.call({
                "command": "import_profile", "contents": document.read_text(),
                "file_name": f"{name}.orion",
            }, timeout=60)["value"]
            device.call({"command": "save_profile",
                         "draft": {field: imported["profile"].get(field) for field in FIELDS}},
                        timeout=60)
            device.call({"command": "connect", "name": name}, timeout=60)

            def settled():
                now = device.call({"command": "get_state"})["value"]
                return now if now in ("up", "failed", "down") else None
            outcome = until(settled, 75) or "sans issue"
            through = subprocess.run(
                ["ip", "netns", "exec", "cl", "ping", "-c", "1", "-W", "3", "100.64.0.1"],
                capture_output=True, check=False).returncode == 0
            check("son tunnel monte et porte un paquet", outcome == "up" and through, outcome)
            device.call({"command": "disconnect"}, timeout=60)
            until(lambda: device.call({"command": "get_state"})["value"] == "down", 20)
    finally:
        if ceremonies and ceremonies.poll() is None:
            ceremonies.kill()
        for device in devices.values():
            device.close()


bench.trial = trial
bench.__file__ = str(pathlib.Path(__file__).resolve())
bench.EXTRA_PROGRAMS.append(build_test)

if __name__ == "__main__":
    sys.exit(bench.main())
