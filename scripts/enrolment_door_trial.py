#!/usr/bin/env python3
"""Le guichet d'enrôlement (ADR-010), de bout en bout.

Même banc que `emergency_exit_trial.py` : un vrai `heliosd`, un vrai Astra et de
vrais Orion (`--headless`), entre espaces réseau privés. Les clés de sécurité de
l'opérateur et la puce TPM sont simulées. « Ajouter ce PC » est refait pas à pas
par `examples/emergency_exit_operator.rs` : l'essai éprouve la gateway et les
bibliothèques d'Orion, pas la cérémonie de la fenêtre, que ses tests couvrent.
Seul le refus sous une identité révoquée est joué par la cérémonie d'Orion.

    scripts/enrolment_door_trial.py [--no-build]

Hors CI.
"""

import argparse
import json
import os
import pathlib
import shlex
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emergency_exit_trial as bench  # noqa: E402
from device_code_trial import build_test  # noqa: E402
from orion_headless import OrionHeadless  # noqa: E402

DOOR_PORT = 51822
REFUSED_TEST = "this_pc_is_refused_at_a_running_gateway_whose_identity_was_revoked"
FIELDS = ("name", "endpoint", "peer_public_key", "address", "address_v6", "allowed_ips",
          "persistent_keepalive", "heliosd_url", "ssh_target", "dns", "key_negotiation")


def trial(work, operator, vault, heliosd, gateway, authority_service, orion, authority):
    check, step, until, inside = bench.check, bench.step, bench.until, bench.inside
    network_toml = pathlib.Path("/var/lib/helios/network.toml")

    def peers():
        return sorted(line.split("=", 1)[1].strip().strip('"')
                      for line in network_toml.read_text().splitlines()
                      if line.startswith("name ="))

    opened = []

    def pace(connections):
        """Stays under the door's 8 connections a minute, so that a refusal is
        never the rate limit passing for the rule under test."""
        while len([at for at in opened if time.monotonic() - at < 61]) + connections > 8:
            time.sleep(1)
        opened.extend([time.monotonic()] * connections)

    def send(admission, out):
        """« admitted », or what Orion says of the refusal."""
        pace(2)
        return operator("door-send", vault, bench.GATEWAY, DOOR_PORT, admission, out)

    def refused(label, admission, cause):
        """Refused, and for the cause the gateway's journal gives."""
        mark = gateway.log.stat().st_size
        outcome = send(admission, work / "refused.export")
        journal = gateway.log.read_bytes()[mark:].decode(errors="replace")
        lines = [line for line in journal.splitlines() if "admission refused" in line]
        check(label, outcome != "admitted" and any(cause in line for line in lines),
              f"{outcome} ; journal : {lines}")
        check("  Orion n'en apprend que le refus",
              outcome == "the gateway refused: its journal says why", outcome)

    def engine(name):
        directory = work / f"vault-{name}"
        directory.mkdir(mode=0o700)
        started = OrionHeadless(
            work / "orion", vault_dir=directory, vault_key=work / "orion.key",
            log=work / f"orion-{name}.log")
        started.start()
        return started

    def add_device(name, device):
        """The steps of « Ajouter ce PC » up to the gateway's answer."""
        invitation = work / f"{name}.helios-invite"
        pace(1)
        fingerprint = operator("door-invite", vault, bench.GATEWAY, DOOR_PORT, invitation)
        request = device.call({
            "command": "begin_enrollment", "invitation": invitation.read_text(),
            "confirmed_ca_fingerprint": fingerprint, "requested_name": name,
        }, timeout=60)["value"]
        (work / f"{name}.helios-request").write_text(request)
        operator("door-admission", vault, work / f"{name}.helios-request", 0,
                 work / f"{name}.admission.json")
        return send(work / f"{name}.admission.json", work / f"{name}.export")

    def join(name, device):
        """The signed document, imported and saved on the new device."""
        operator("document", vault, work / f"{name}.helios-request", work / f"{name}.export",
                 f"{bench.GATEWAY}:{bench.WG_PORT}", "100.64.0.0/10", work / f"{name}.orion")
        imported = device.call({
            "command": "import_profile", "contents": (work / f"{name}.orion").read_text(),
            "file_name": f"{name}.orion",
        }, timeout=60)["value"]
        device.call({"command": "save_profile",
                     "draft": {field: imported["profile"].get(field) for field in FIELDS}},
                    timeout=60)

    def connect(device, name):
        device.call({"command": "connect", "name": name}, timeout=60)

        def settled():
            now = device.call({"command": "get_state"})["value"]
            return now if now in ("up", "failed", "down") else None
        return until(settled, 75) or "sans issue"

    def disconnect(device):
        device.call({"command": "disconnect"}, timeout=60)
        until(lambda: device.call({"command": "get_state"})["value"] == "down", 20)

    gateway.start()
    gateway.ready(lambda: "web interface on" in gateway.since_start())
    authority_service.start()
    devices = []
    try:
        step("Ajouter un PC par le guichet")
        relay = json.loads((work / "operator/astra-domain.json").read_text())
        check("le domaine est neuf : son relais ne porte pas d'époque de CA-PQ",
              relay.get("ca_epoch") is None, relay.get("ca_epoch"))
        first = engine("portable")
        devices.append(first)
        outcome = add_device("portable", first)
        check("le guichet admet le nouveau poste", outcome == "admitted", outcome)
        join("portable", first)
        outcome = connect(first, "portable")
        check("son tunnel monte", outcome == "up", outcome)
        disconnect(first)
        admitted = peers()
        check("le pair est dans la table", admitted == ["portable"], admitted)
        check("aucun droit d'administration n'est donné",
              "admin = true" not in network_toml.read_text())

        step("Réponse perdue, rejeu, falsification")
        admission = work / "portable.admission.json"
        table = network_toml.read_text()
        outcome = send(admission, work / "again.export")
        check("la même admission rend le même export",
              outcome == "admitted"
              and (work / "again.export").read_text() == (work / "portable.export").read_text(),
              outcome)
        check("le fichier des pairs n'a pas changé", network_toml.read_text() == table)
        forged = json.loads(admission.read_text())
        forged["peer_name"] = "intrus"
        (work / "forged.json").write_text(json.dumps(forged))
        refused("une admission falsifiée est refusée", work / "forged.json", "signature")
        operator("door-admission", vault, work / "portable.helios-request", 1200,
                 work / "stale.json")
        refused("une admission périmée est refusée", work / "stale.json", "window")
        check("le fichier des pairs n'a toujours pas changé", network_toml.read_text() == table)

        step("Pair retiré")
        inside("gw", heliosd, "peer", "remove", "--name", "portable")
        check("le pair est retiré", "portable" not in peers(), peers())
        refused("la même admission ne le ramène pas", admission, "no longer admitted")
        time.sleep(1)
        operator("door-admission", vault, work / "portable.helios-request", 0,
                 work / "fresh.json")
        refused("un autre objet sous le même request_id non plus", work / "fresh.json",
                "request_id already carried")

        step("Redémarrage de la gateway")
        gateway.stop()
        gateway.start()
        gateway.ready(lambda: "web interface on" in gateway.since_start())
        refused("le rejeu reste refusé après redémarrage", admission, "no longer admitted")
        check("le poste retiré n'est pas revenu", "portable" not in peers(), peers())

        step("Identité de la gateway révoquée par ce coffre")
        administrator = engine("admin")
        devices.append(administrator)
        # The door never grants `admin`: the first administrator goes by file.
        fingerprint = operator("invite", vault, work / "admin.helios-invite")
        request = administrator.call({
            "command": "begin_enrollment",
            "invitation": (work / "admin.helios-invite").read_text(),
            "confirmed_ca_fingerprint": fingerprint, "requested_name": "admin",
        }, timeout=60)["value"]
        (work / "admin.helios-request").write_text(request)
        key, line = operator("accept", vault, work / "admin.helios-request", work).splitlines()
        arguments = shlex.split(line)
        inside("gw", heliosd, *arguments[arguments.index("peer"):], "--admin", cwd=work)
        export = until(lambda: subprocess.run(
            ["ip", "netns", "exec", "gw", heliosd, "export-enrolment", "--public-key", key],
            capture_output=True, text=True, check=False).stdout, 20)
        (work / "admin.export").write_text(export)
        join("admin", administrator)
        outcome = connect(administrator, "admin")
        check("le tunnel d'administration monte", outcome == "up", outcome)
        operator("revoke-gateway", vault, bench.TUNNEL_API)
        check("la gateway se dit révoquée",
              "gateway certificate identity revoked" in gateway.since_start())
        disconnect(administrator)
        # The daemon still serves the revoked identity until it restarts, and
        # Orion's own « Ajouter ce PC » refuses it (ECA-85): the ceremony's code,
        # not this trial's step by step.
        exchange = work / "exchange"
        exchange.mkdir()
        ran = subprocess.run(
            ["ip", "netns", "exec", "cl", str(work / "bin/orion-ceremonies"), REFUSED_TEST,
             "--ignored", "--nocapture"],
            capture_output=True, text=True, check=False, timeout=120,
            env={**os.environ, "HELIOS_TRIAL_VAULT": vault,
                 "HELIOS_TRIAL_ENDPOINT": f"{bench.GATEWAY}:{bench.WG_PORT}",
                 "HELIOS_TRIAL_EXCHANGE": str(exchange)})
        check("« Ajouter ce PC » refuse le guichet sous l'identité révoquée",
              ran.returncode == 0 and "1 passed" in ran.stdout, ran.stdout + ran.stderr)
    finally:
        for device in devices:
            device.close()


bench.trial = trial
# Importing the other trial has added it already; said here so the need shows.
if build_test not in bench.EXTRA_PROGRAMS:
    bench.EXTRA_PROGRAMS.append(build_test)
bench.__file__ = str(pathlib.Path(__file__).resolve())

if __name__ == "__main__":
    sys.exit(bench.main())
