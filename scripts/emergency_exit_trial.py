#!/usr/bin/env python3
"""Sortie d'urgence de la gateway, de bout en bout (ROTATION §10.2, D-185).

Un vrai `heliosd`, un vrai Astra et un vrai Orion (`--headless`), reliés par un
vrai tunnel WireGuard entre espaces réseau privés de ce poste. À part la
compilation, rien n'est créé hors de ces espaces ni du dossier temporaire du banc. Deux choses sont simulées :
la puce TPM (`swtpm`, présentée comme `/dev/tpmrm0`) et les clés de
sécurité de l'opérateur (`examples/emergency_exit_operator.rs`).

    scripts/emergency_exit_trial.py [--no-build]

Hors CI : il demande le module WireGuard du noyau, `swtpm` et les espaces de noms
utilisateur.
"""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import tty

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "scripts"))
from orion_headless import EngineError, OrionHeadless  # noqa: E402

GATEWAY = "192.0.2.1"
CLIENT = "192.0.2.2"
WG_PORT = 51820
NEGOTIATION_PORT = 4433
SERVER_NAME = "gateway.trial"
RP_ID = "astra.trial"
AUTHORITY_URL = "https://astra.trial"
TUNNEL_API = "http://100.64.0.1:8080"
PROFILE = "poste"
PACKAGES = [
    "-p", "heliosd", "-p", "helios", "-p", "astra", "-p", "orion", "--bins",
    "--example", "emergency_exit_operator", "--features",
    "heliosd/netlink,heliosd/wireguard,heliosd/tpm,helios/laboratory,orion/headless,orion/wireguard",
]


# What a trial built on this bench adds beside the programs: each gets the directory.
EXTRA_PROGRAMS = []


# ── Hors de l'espace isolé ──────────────────────────────────────────────────


def outer(arguments):
    cargo = str(REPO / "scripts/wsl-cargo")
    if not arguments.no_build:
        subprocess.run([cargo, "build", "--locked", *PACKAGES], cwd=REPO, check=True)
    metadata = subprocess.run(
        [cargo, "metadata", "--format-version", "1", "--no-deps"],
        cwd=REPO, check=True, capture_output=True, text=True,
    ).stdout
    target = json.loads(metadata)["target_directory"]
    work = tempfile.mkdtemp(prefix="emergency-exit-")
    # A copy: another build in the shared cache may replace them meanwhile.
    binaries = pathlib.Path(work, "bin")
    binaries.mkdir()
    for name in ("heliosd", "helios", "astra", "orion", "examples/emergency_exit_operator"):
        shutil.copy2(pathlib.Path(target, "debug", name), binaries)
    for prepare in EXTRA_PROGRAMS:
        prepare(binaries)
    status = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork",
         "--kill-child", "--mount-proc", sys.executable, "-B", __file__, "--inner", work],
    ).returncode
    if status == 0:
        shutil.rmtree(work)
    else:
        print(f"  Dossier du banc conservé : {work}", file=sys.stderr)
    return status


# ── La puce TPM ─────────────────────────────────────────────────────────────


def tpm_device(state):
    """Relays a pseudo-terminal, which reads and writes like `/dev/tpmrm0`, to swtpm."""
    ours, theirs = socket.socketpair()
    master, slave = os.openpty()
    tty.setraw(master)
    tty.setraw(slave)
    name = os.ttyname(slave)
    if os.fork():
        theirs.close()
        return name
    subprocess.Popen(
        ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}",
         "--fd", str(theirs.fileno()), "--flags", "not-need-init,startup-clear"],
        pass_fds=[theirs.fileno()],
    )
    theirs.close()

    def message(read):
        data = b""
        while len(data) < 10 or len(data) < struct.unpack(">I", data[2:6])[0]:
            part = read(4096)
            if not part:
                os._exit(0)
            data += part
        return data

    while True:
        ours.sendall(message(lambda size: os.read(master, size)))
        os.write(master, message(ours.recv))


def private_devices(tpm):
    """A `/dev` of this mount namespace, with the few nodes used and the TPM."""
    new = pathlib.Path("/run/dev")
    new.mkdir()
    for name in ("null", "zero", "full", "random", "urandom", "tty", "ptmx"):
        (new / name).touch()
        run("mount", "--bind", f"/dev/{name}", str(new / name))
    (new / "tpmrm0").touch()
    run("mount", "--bind", tpm, str(new / "tpmrm0"))
    for name in ("pts", "shm"):
        (new / name).mkdir()
    run("mount", "--rbind", "/dev/pts", str(new / "pts"))
    run("mount", "--rbind", str(new), "/dev")


# ── Outils ──────────────────────────────────────────────────────────────────


def run(*command, **options):
    done = subprocess.run(command, capture_output=True, text=True, check=False, **options)
    if done.returncode:
        raise SystemExit(
            f"échec ({done.returncode}) : {' '.join(map(str, command))}\n{done.stdout}{done.stderr}"
        )
    return done.stdout.strip()


def inside(namespace, *command, **options):
    return run("ip", "netns", "exec", namespace, *command, **options)


def field(output, name, separator="="):
    for line in output.splitlines():
        key, found, value = line.partition(separator)
        if found and key.strip() == name:
            return value.strip()
    raise SystemExit(f"« {name} » absent de :\n{output}")


FAILED = []


def check(label, holds, detail=""):
    print(f"    {'PASS' if holds else 'FAIL'}  {label}{'' if holds else f' : {detail}'}", flush=True)
    if not holds:
        FAILED.append(label)


def step(title):
    print(f"==> {title}", flush=True)


def until(probe, seconds, every=0.5):
    deadline = time.monotonic() + seconds
    while True:
        value = probe()
        if value or time.monotonic() > deadline:
            return value
        time.sleep(every)


class Service:
    """A daemon in its namespace, and its log."""

    def __init__(self, work, name, namespace, command, environment=None):
        self.log = work / f"{name}.log"
        self.command = ["ip", "netns", "exec", namespace, *map(str, command)]
        self.environment = {**os.environ, **(environment or {})}
        self.process = None

    def start(self):
        self.mark = self.log.stat().st_size if self.log.exists() else 0
        with open(self.log, "ab") as log:
            self.process = subprocess.Popen(
                self.command, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                env=self.environment,
            )

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            self.process.wait(30)

    def since_start(self):
        with open(self.log, "rb") as log:
            log.seek(self.mark)
            return log.read().decode(errors="replace")

    def ready(self, probe, seconds=60):
        def alive():
            if self.process.poll() is not None:
                raise SystemExit(f"{self.log.name} : arrêté\n{self.since_start()[-4000:]}")
            return probe()
        if not until(alive, seconds):
            raise SystemExit(f"{self.log.name} : pas prêt\n{self.since_start()[-4000:]}")


# ── Dans l'espace isolé ─────────────────────────────────────────────────────


def topology():
    run("mount", "--make-rprivate", "/")
    run("mount", "-t", "tmpfs", "none", "/run")
    run("mount", "-t", "tmpfs", "none", "/var/lib")
    for path in ("/run/netns", "/run/helios/astra", "/var/lib/helios", "/var/lib/astra"):
        pathlib.Path(path).mkdir(parents=True)
    for name in ("gw", "cl", "au"):
        run("ip", "netns", "add", name)
        run("ip", "-n", name, "link", "set", "lo", "up")
    for left, near, right, far, near_ip, far_ip in (
        ("gw", "wan0", "cl", "eth0", f"{GATEWAY}/24", f"{CLIENT}/24"),
        ("gw", "astra0", "au", "eth0", "10.88.7.1/30", "10.88.7.2/30"),
    ):
        run("ip", "link", "add", near, "netns", left, "type", "veth",
            "peer", "name", far, "netns", right)
        for namespace, interface, address in ((left, near, near_ip), (right, far, far_ip)):
            run("ip", "-n", namespace, "addr", "add", address, "dev", interface)
            run("ip", "-n", namespace, "link", "set", interface, "up")
    run("ip", "-n", "gw", "route", "add", "default", "via", CLIENT)
    run("ip", "-n", "cl", "route", "add", "default", "via", GATEWAY)


def inner(work):
    binaries = work / "bin"
    heliosd, helios, astra = (str(binaries / name) for name in ("heliosd", "helios", "astra"))
    vault = str(work / "operator" / "authority-vault.json")
    (work / "operator").mkdir(mode=0o700)
    (work / "tpm").mkdir()

    def operator(*arguments, namespace="cl"):
        return inside(namespace, str(binaries / "emergency_exit_operator"), *map(str, arguments))

    step("Topologie et puce TPM simulée")
    topology()
    private_devices(tpm_device(work / "tpm"))

    step("Gateway : identités scellées")
    pathlib.Path("/var/lib/helios/network.toml").write_text(
        f'wan_iface = "wan0"\nwg_iface = "helios0"\nwg_private_key = ""\n'
        f'wg_address = "100.64.0.1/10"\nwg_listen_port = {WG_PORT}\n'
        f'allow_client_internet = false\nadmin_iface = "helios0"\n'
        f"key_negotiation_port = {NEGOTIATION_PORT}\n"
    )
    inside("gw", heliosd, "provision-tpm")
    inside("gw", heliosd, "init-identity")
    run(helios, "key-nego", "init-client-ca", "--name", "trial", "--output-dir", str(work / "client-ca"))
    inside(
        "gw", heliosd, "init-key-negotiation", "--server-name", SERVER_NAME,
        "--client-ca", str(work / "client-ca/orion-client-ca.der"),
        "--client-pq-ca", str(work / "client-ca/orion-client-pq-ca-public.bin"),
    )

    step("Opérateur : domaine créé, gateway amorcée")
    domain = operator("create", vault, RP_ID, AUTHORITY_URL)
    leaf = operator(
        "bootstrap", vault, "/var/lib/helios/gateway-bootstrap-certificate-request.json")
    anchor = operator("relay", vault, "ca_pq_public_key")
    ca_tls = base64.b64decode(operator("relay", vault, "ca_tls_certificate"))
    (work / "ca-tls.der").write_bytes(ca_tls)
    gateway_key = operator("relay", vault, "gateway_wg_public_key")

    step("Astra : amorçage et canal privé")
    booted = run(
        astra, "bootstrap", "--ca-public-key", anchor, "--trust-domain-id", domain,
        "--gateway-wireguard-public-key", gateway_key, "--server-name", SERVER_NAME,
        "--authority-url", AUTHORITY_URL, "--webauthn-rp-id", RP_ID,
        "--ca-tls-fingerprint", hashlib.sha256(ca_tls).hexdigest(),
    )
    service_key = field(booted, "service key", ":")
    operator("service-key", vault, service_key)
    inside(
        "gw", heliosd, "init-trust-domain", "--trust-domain-id", domain,
        "--ca-public-key", anchor, "--gateway-certificate", leaf,
        "--astra-service-public-key", service_key, "--authority-url", AUTHORITY_URL,
        "--webauthn-rp-id", RP_ID, "--client-tls-ca", str(work / "ca-tls.der"),
    )
    channel = run(astra, "init-channel")
    for name in ("astra_channel_certificate", "astra_authority_certificate"):
        (work / f"{name}.der").write_bytes(base64.b64decode(field(channel, name)))
    pinned = inside(
        "gw", heliosd, "init-astra-channel", "--bind", "10.88.7.1:8444",
        "--astra-certificate", str(work / "astra_channel_certificate.der"),
        "--authority", "10.88.7.2:8445",
        "--astra-authority-certificate", str(work / "astra_authority_certificate.der"),
    )
    credentials = work / "operator/astra-credentials.json"
    # Both public or encrypted: Astra opens neither.
    for name in ("astra-credentials.json", "authority-vault.json"):
        shutil.copy(work / "operator" / name, "/var/lib/astra")
    inside("gw", heliosd, "install-astra-credentials", str(credentials))

    step("Poste : invitation, demande, admission")
    orion_command = work / "orion"
    orion_command.write_text(f'#!/bin/sh\nexec ip netns exec cl "{binaries}/orion" "$@"\n')
    orion_command.chmod(0o700)
    (work / "orion-vault").mkdir(mode=0o700)
    with open(work / "orion.key", "wb", opener=lambda p, f: os.open(p, f, 0o600)) as key:
        key.write(os.urandom(32))
    authority = operator("invite", vault, work / "poste.helios-invite")

    gateway = Service(work, "heliosd", "gw", [heliosd, "run"])
    authority_service = Service(
        work, "astra", "au", [astra, "run", "--bind", "127.0.0.1:8443"],
        {
            "ASTRA_GATEWAY_CHANNEL": "10.88.7.1:8444",
            "ASTRA_GATEWAY_CERTIFICATE": field(pinned, "gateway_channel_certificate"),
            "ASTRA_PRIVATE_BIND": "10.88.7.2:8445",
            "ASTRA_GATEWAY_CLIENT_CERTIFICATE": field(pinned, "gateway_client_certificate"),
        },
    )
    orion = OrionHeadless(
        orion_command, vault_dir=work / "orion-vault", vault_key=work / "orion.key",
        log=work / "orion.log",
    )
    try:
        orion.start()
        trial(work, operator, vault, heliosd, gateway, authority_service, orion, authority)
    finally:
        for closing in (orion.close, authority_service.stop, gateway.stop):
            try:
                closing()
            except (EngineError, subprocess.TimeoutExpired) as error:
                print(f"  à l'arrêt : {error}", file=sys.stderr)
    if FAILED:
        print(f"{len(FAILED)} vérification(s) en échec", file=sys.stderr)
    return 1 if FAILED else 0


def trial(work, operator, vault, heliosd, gateway, authority_service, orion, authority):
    gateway.start()
    gateway.ready(lambda: "web interface on" in gateway.since_start())
    authority_service.start()
    request = orion.call({
        "command": "begin_enrollment",
        "invitation": (work / "poste.helios-invite").read_text(),
        "confirmed_ca_fingerprint": authority,
        "requested_name": PROFILE,
    }, timeout=60)["value"]
    (work / "poste.helios-request").write_text(request)
    # The very line Orion gives, `--admin` added for the first workstation.
    peer, line = operator("accept", vault, work / "poste.helios-request", work).splitlines()
    # Orion names the installed binary, under `sudo`: the bench has its own.
    arguments = shlex.split(line)
    inside("gw", heliosd, *arguments[arguments.index("peer"):], "--admin", cwd=work)
    # The running gateway takes the admission from its queue within seconds.
    export = until(lambda: subprocess.run(
        ["ip", "netns", "exec", "gw", heliosd, "export-enrolment", "--public-key", peer],
        capture_output=True, text=True, check=False).stdout, 20)
    (work / "export.json").write_text(export)
    operator(
        "document", vault, work / "poste.helios-request", work / "export.json",
        f"{GATEWAY}:{WG_PORT}", "100.64.0.0/10", work / "poste.orion")
    imported = orion.call({
        "command": "import_profile", "contents": (work / "poste.orion").read_text(),
        "file_name": "poste.orion",
    }, timeout=60)["value"]
    fields = ("name", "endpoint", "peer_public_key", "address", "address_v6", "allowed_ips",
              "persistent_keepalive", "heliosd_url", "ssh_target", "dns", "key_negotiation")
    orion.call({"command": "save_profile",
                "draft": {name: imported["profile"].get(name) for name in fields}}, timeout=60)

    step("Premier tunnel, sous l'identité d'origine")
    leaf_path = pathlib.Path("/var/lib/helios/key-negotiation-pq-cert.json")
    first_leaf = leaf_path.read_text()

    def state():
        return orion.call({"command": "get_state"})["value"]

    def connect(engine=orion, seconds=75):
        """`up`, or why not."""
        try:
            engine.call({"command": "connect", "name": PROFILE}, timeout=60)
        except EngineError as error:
            return str(error)
        def settled():
            now = engine.call({"command": "get_state"})["value"]
            return now if now in ("up", "failed", "down") else None
        return until(settled, seconds) or "sans issue"

    def disconnect():
        orion.call({"command": "disconnect"}, timeout=60)
        until(lambda: state() == "down", 20)

    def api():
        return subprocess.run(
            ["ip", "netns", "exec", "cl", "curl", "-sf", "-m", "5", f"{TUNNEL_API}/api/status"],
            capture_output=True, check=False).returncode == 0

    def shown(engine=orion):
        """The gateway identity on Orion's certificate screen."""
        inventory = engine.call({"command": "certificate_overview"})["value"][0]["inventory"]
        facts = inventory["gateway_pq"]
        return facts and facts["fingerprint"]

    def refused(log, mark=0):
        return b"invalid peer certificate" in log.read_bytes()[mark:]

    outcome = connect()
    check("le tunnel monte et porte l'API de la gateway", outcome == "up" and api(), outcome)
    first = shown()
    # What a workstation away from now on would hold.
    shutil.copytree(work / "orion-vault", work / "away-vault")

    step("Révocation de la gateway avec remplacement, par le tunnel")
    operator("revoke-gateway", vault, TUNNEL_API)
    check("la gateway se dit révoquée",
          "gateway certificate identity revoked" in gateway.since_start())
    check("le tunnel monté porte encore l'API", state() == "up" and api(), state())
    # A workstation takes its trust updates when a tunnel comes up.
    disconnect()
    connect()
    replacement = until(lambda: shown() not in (None, first) and shown(), 30)
    check("le poste reçoit le remplacement et montre la nouvelle identité", replacement, shown())
    disconnect()
    mark = (work / "orion.log").stat().st_size
    outcome = connect()
    check("il refuse l'ancienne identité, encore servie",
          outcome != "up" and refused(work / "orion.log", mark), outcome)
    disconnect()

    step("Redémarrage de la gateway, sous l'identité de remplacement")
    gateway.stop()
    gateway.start()
    gateway.ready(lambda: "web interface on" in gateway.since_start())
    check("la feuille active de la gateway a changé", leaf_path.read_text() != first_leaf)
    outcome = connect()
    check("le tunnel remonte et porte l'API", outcome == "up" and api(), outcome)
    check("l'identité montrée est celle du remplacement", shown() == replacement, shown())
    orion.close()

    step("Poste resté absent pendant la révocation")
    away = OrionHeadless(
        work / "orion", vault_dir=work / "away-vault", vault_key=work / "orion.key",
        log=work / "away.log",
    )
    try:
        away.start()
        check("il en est resté à l'ancienne identité", shown(away) == first, shown(away))
        outcome = connect(away)
        check("il refuse la nouvelle : à réenrôler",
              outcome != "up" and refused(work / "away.log"), outcome)
    finally:
        away.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-build", action="store_true", help="reprendre les programmes déjà construits")
    parser.add_argument("--inner", type=pathlib.Path, help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    return inner(arguments.inner) if arguments.inner else outer(arguments)


if __name__ == "__main__":
    sys.exit(main())
