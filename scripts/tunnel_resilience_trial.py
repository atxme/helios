#!/usr/bin/env python3
"""Un tunnel monté quand la gateway, le réseau ou l'admission manquent.

Même banc que `emergency_exit_trial.py` : un vrai `heliosd` et un vrai Orion
(`--headless`) entre espaces réseau privés. Vérifie ce que SRS promet d'un
tunnel établi : adaptateur conservé (ORI-001), retrait effectif (ADM-006),
reprise bornée et échec affiché (PSK-050), levée en un geste (ORI-025).

    scripts/tunnel_resilience_trial.py [--no-build]

Hors CI. Le retrait d'un pair attend la reprise d'Orion : plusieurs minutes.
"""

import pathlib
import shlex
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emergency_exit_trial as bench  # noqa: E402

FIELDS = ("name", "endpoint", "peer_public_key", "address", "address_v6", "allowed_ips",
          "persistent_keepalive", "heliosd_url", "ssh_target", "dns", "key_negotiation")


def trial(work, operator, vault, heliosd, gateway, authority_service, orion, authority):
    check, step, until, inside = bench.check, bench.step, bench.until, bench.inside
    started = time.monotonic()
    seen = []

    def state():
        now = orion.call({"command": "get_state"})["value"]
        if not seen or seen[-1][1] != now:
            seen.append((round(time.monotonic() - started), now))
            print(f"      état à {seen[-1][0]} s : {now}", flush=True)
        return now

    def client(*command):
        return subprocess.run(["ip", "netns", "exec", "cl", *command],
                              capture_output=True, text=True, check=False)

    def api():
        return client("curl", "-sf", "-m", "3", f"{bench.TUNNEL_API}/api/status").returncode == 0

    def held():
        """What the profile routes still leaves through the adapter, and nowhere else."""
        route = client("ip", "route", "get", "100.64.0.1").stdout
        return "dev orion0" in route

    def routes():
        return client("ip", "-4", "route", "show", "table", "all").stdout

    def normal():
        """Back on the workstation's own link, with no guard and no adapter
        route left in any table."""
        return ("dev eth0" in client("ip", "route", "get", "100.64.0.1").stdout
                and "unreachable" not in routes() and "orion0" not in routes())

    def pings():
        return client("ping", "-c", "1", "-W", "2", "100.64.0.1").returncode == 0

    def relayed():
        return inside("gw", "wg", "show", "helios0", "peers").split()

    def connect():
        orion.call({"command": "connect", "name": bench.PROFILE}, timeout=60)
        return until(lambda: state() if state() in ("up", "failed", "down") else None, 75)

    def back(seconds):
        """Seconds until the API answers through the tunnel again, or None."""
        begin = time.monotonic()

        def probe():
            state()
            return api()
        return round(time.monotonic() - begin) if until(probe, seconds, 2) else None

    gateway.start()
    gateway.ready(lambda: "web interface on" in gateway.since_start())
    step("Enrôlement du poste")
    request = orion.call({
        "command": "begin_enrollment",
        "invitation": (work / "poste.helios-invite").read_text(),
        "confirmed_ca_fingerprint": authority, "requested_name": bench.PROFILE,
    }, timeout=60)["value"]
    (work / "poste.helios-request").write_text(request)
    peer, line = operator("accept", vault, work / "poste.helios-request", work).splitlines()
    arguments = shlex.split(line)
    inside("gw", heliosd, *arguments[arguments.index("peer"):], "--admin", cwd=work)
    export = until(lambda: subprocess.run(
        ["ip", "netns", "exec", "gw", heliosd, "export-enrolment", "--public-key", peer],
        capture_output=True, text=True, check=False).stdout, 20)
    (work / "export.json").write_text(export)
    operator("document", vault, work / "poste.helios-request", work / "export.json",
             f"{bench.GATEWAY}:{bench.WG_PORT}", "100.64.0.0/10", work / "poste.orion")
    imported = orion.call({
        "command": "import_profile", "contents": (work / "poste.orion").read_text(),
        "file_name": "poste.orion",
    }, timeout=60)["value"]
    orion.call({"command": "save_profile",
                "draft": {name: imported["profile"].get(name) for name in FIELDS}}, timeout=60)

    outcome = connect()
    check("le tunnel monte et porte l'API", outcome == "up" and api(), outcome)

    step("La gateway redémarre, tunnel monté")
    gateway.stop()
    check("gateway arrêtée : la route reste dans le tunnel", held())
    gateway.start()
    gateway.ready(lambda: "web interface on" in gateway.since_start())
    delay = back(200)
    print(f"      API de retour après {delay} s", flush=True)
    check("le tunnel reporte l'API sans geste", delay is not None and held(), state())

    step("Le réseau est coupé 40 s")
    inside("cl", "ip", "link", "set", "eth0", "down")
    time.sleep(40)
    check("coupé : la route reste dans le tunnel", held())
    inside("cl", "ip", "link", "set", "eth0", "up")
    client("ip", "route", "replace", "default", "via", bench.GATEWAY)
    delay = back(240)
    print(f"      API de retour après {delay} s", flush=True)
    check("le tunnel reporte l'API au retour du réseau", delay is not None and held(), state())

    step("heliosd arrêté, noyau intact")
    gateway.stop()
    check("le tunnel transporte encore : « up » reste juste", held() and pings() and state() == "up", state())
    gateway.start()
    gateway.ready(lambda: "web interface on" in gateway.since_start())
    check("l'API revient", back(200) is not None and held(), state())

    step("La gateway devient injoignable")
    check("le tunnel est « up » avant la coupure", state() == "up" and pings(), state())
    inside("gw", "ip", "link", "set", "wan0", "down")
    mark = time.monotonic()
    lost = until(lambda: state() != "up", 420, 5)
    print(f"      « up » quitté après {round(time.monotonic() - mark)} s : {bool(lost)}", flush=True)
    check("Orion cesse d'afficher « up »", lost, state())
    final = until(lambda: state() == "failed", 180, 5)
    check("la reprise s'arrête sur un échec affiché", final, state())
    check("l'adaptateur reste monté : la route est toujours dans le tunnel", held())
    inside("gw", "ip", "link", "set", "wan0", "up")
    orion.call({"command": "disconnect"}, timeout=60)
    until(lambda: state() == "down", 20)
    check("une déconnexion rend les routes normales", state() == "down" and normal(),
          routes() or state())

    step("Le poste est retiré, tunnel monté")
    outcome = connect()
    check("le tunnel remonte", outcome == "up" and api() and peer in relayed(), outcome)
    inside("gw", heliosd, "peer", "remove", "--name", bench.PROFILE)
    mark = time.monotonic()
    cut = until(lambda: peer not in relayed(), 30, 1)
    check("la gateway ôte le pair de son plan de données en quelques secondes", cut,
          f"{time.monotonic() - mark:.0f} s")
    check("plus aucun paquet ne passe alors qu'Orion dit encore « up »",
          not any([pings(), pings(), pings()]) and state() == "up", state())
    lost = until(lambda: state() != "up", 420, 5)
    print(f"      « up » quitté après {round(time.monotonic() - mark)} s : {bool(lost)}", flush=True)
    check("le poste retiré cesse d'afficher « up »", lost, state())
    final = until(lambda: state() == "failed", 180, 5)
    check("il finit sur un échec affiché", final, state())
    check("rien n'est retombé hors du tunnel", held())
    check("le pair retiré n'est pas revenu au plan de données",
          peer not in relayed() and not pings(), relayed())
    orion.call({"command": "disconnect"}, timeout=60)
    until(lambda: state() == "down", 20)


bench.trial = trial
bench.__file__ = str(pathlib.Path(__file__).resolve())

if __name__ == "__main__":
    sys.exit(bench.main())
