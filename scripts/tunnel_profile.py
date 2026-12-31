#!/usr/bin/env python3
"""Profil du tunnel réel : où le débit plafonne, de la gateway au poste.

Lance depuis WSL le speedtest brut d'Orion (exemple `raw_speedtest`) vers
`100.64.0.1` à travers le tunnel qu'Orion tient ouvert sur le poste Windows,
et relève chaque seconde pendant la mesure :

- sur la gateway, par SSH et en lecture seule : charge et softirq par cœur
  (`mpstat`), octets et pertes de l'uplink et de `helios0`, erreurs UDP de la
  pile et compteurs de la carte (`ethtool -S`) ;
- sur le poste Windows : charge, DPC et interruptions par processeur.

    python3 scripts/tunnel_profile.py --gateway 100.72.220.76
    python3 scripts/tunnel_profile.py --gateway HOST --modes tcp,full --seconds 10
    python3 scripts/tunnel_profile.py --gateway HOST --watch 60

`--watch` ne lance rien : il relève les deux machines pendant le temps donné,
le temps de lancer le speedtest depuis Orion. C'est la mesure de référence du
poste : depuis WSL, le NAT de Hyper-V et la VM chargent le poste et divisent
le débit par deux (12 décembre 2026 : 370/280 Mb/s depuis WSL, 766/669 Mb/s
depuis Orion sur le même tunnel).

Rien n'est modifié ni sur la gateway ni sur le poste. Le trafic de WSL sort
par le NAT de Hyper-V avant d'entrer dans le tunnel : ce coût est compté côté
poste, et un plafond du poste peut venir de là plutôt que de WireGuardNT. Le
speedtest s'arrête sur une socket de la gateway : il mesure le tunnel, pas le
relais FORWARD/NAT vers Internet.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

GATEWAY_VIP = "100.64.0.1"
SPEEDTEST_PORT = 55182
# The most recent build, whichever WSL cache it went to.
DEFAULT_SPEEDTEST = max(
    (Path.home() / f".cache/{cache}/release/examples/raw_speedtest"
     for cache in ("helios-target", "helios-target-2")),
    key=lambda path: path.stat().st_mtime if path.exists() else 0,
)
# Marge de collecte autour du speedtest : sa latence, son échauffement, sa fin.
SAMPLING_MARGIN_S = 8
# Un cœur au-delà de ce seuil pendant une seconde est saturé pour cette seconde.
SATURATED_PERCENT = 90.0
WINDOWS_SAMPLER = (
    "1..{n} | % {{ Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation"
    " | ? {{ $_.Name -notlike '*_Total' }}"
    " | % {{ '{{0}};{{1}};{{2}};{{3}}' -f $_.Name,$_.PercentProcessorTime,"
    "$_.PercentDPCTime,$_.PercentInterruptTime }}; '--'; Start-Sleep 1 }}"
)


class ProfileError(Exception):
    """Un prérequis manque : le message dit lequel."""


# ── Analyse, sans effet de bord : testée par scripts/tests ──────────────────


@dataclass
class CoreLoad:
    """Pire seconde observée pour un cœur."""

    busy: float = 0.0
    soft: float = 0.0
    saturated_seconds: int = 0


def parse_mpstat(text: str) -> dict[str, CoreLoad]:
    """Pire charge par cœur sur l'échantillonnage JSON de `mpstat -P ALL`."""
    cores: dict[str, CoreLoad] = {}
    host = json.loads(text)["sysstat"]["hosts"][0]
    for sample in host["statistics"]:
        for load in sample["cpu-load"]:
            name = load["cpu"]
            if name == "all":
                continue
            busy = 100.0 - float(load["idle"])
            core = cores.setdefault(name, CoreLoad())
            core.busy = max(core.busy, busy)
            core.soft = max(core.soft, float(load["soft"]))
            if busy >= SATURATED_PERCENT:
                core.saturated_seconds += 1
    return cores


def parse_windows(text: str) -> dict[str, CoreLoad]:
    """Même lecture pour les échantillons `Nom;%total;%DPC;%interruptions`."""
    cores: dict[str, CoreLoad] = {}
    for line in text.splitlines():
        parts = line.strip().split(";")
        if len(parts) != 4:
            continue
        name, total, dpc, interrupt = parts
        try:
            busy, kernel = float(total), float(dpc) + float(interrupt)
        except ValueError:
            continue
        core = cores.setdefault(name, CoreLoad())
        core.busy = max(core.busy, busy)
        core.soft = max(core.soft, kernel)
        if busy >= SATURATED_PERCENT:
            core.saturated_seconds += 1
    return cores


def parse_counters(text: str) -> dict[str, int]:
    """Compteurs à plat d'un relevé de la gateway (`clé valeur` par ligne)."""
    counters: dict[str, int] = {}
    for line in text.splitlines():
        key, _, value = line.strip().rpartition(" ")
        if key and value.lstrip("-").isdigit():
            counters[key.strip().rstrip(":")] = int(value)
    return counters


def counter_deltas(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
    return {key: after[key] - before.get(key, 0) for key in after}


@dataclass
class Findings:
    lines: list[str] = field(default_factory=list)

    def add(self, line: str) -> None:
        self.lines.append(line)


def verdict(
    gateway: dict[str, CoreLoad],
    deltas: dict[str, int],
    windows: dict[str, CoreLoad],
) -> list[str]:
    """Ce que les relevés désignent comme limite, du plus net au plus faible."""
    findings = Findings()
    hot = [(name, core) for name, core in gateway.items() if core.saturated_seconds]
    if hot:
        name, core = max(hot, key=lambda item: item[1].saturated_seconds)
        what = "softirq (réception, WireGuard)" if core.soft >= core.busy / 2 else "processus"
        findings.add(
            f"gateway : le cœur {name} sature {core.saturated_seconds} s, surtout en {what}"
        )
    for key, label in (
        ("nic rx_missed", "la carte de la gateway manque des trames (anneau RX plein)"),
        ("wan rx_dropped", "l'uplink de la gateway jette des paquets reçus"),
        ("tunnel rx_dropped", "helios0 jette des paquets reçus"),
        ("tunnel tx_dropped", "helios0 jette des paquets émis"),
        ("udp: RcvbufErrors", "la pile UDP de la gateway déborde ses tampons de réception"),
        ("udp: SndbufErrors", "la pile UDP de la gateway déborde ses tampons d'émission"),
    ):
        if deltas.get(key, 0) > 0:
            findings.add(f"{label} ({deltas[key]} pendant la mesure)")
    hot = [(name, core) for name, core in windows.items() if core.saturated_seconds]
    if hot:
        name, core = max(hot, key=lambda item: item[1].saturated_seconds)
        findings.add(
            f"poste : le processeur {name} sature {core.saturated_seconds} s "
            f"(DPC + interruptions jusqu'à {core.soft:.0f} %)"
        )
    if not findings.lines:
        findings.add(
            "aucun cœur saturé ni perte locale : la limite est hors des deux machines "
            "(accès Internet d'un côté ou de l'autre, ou trajet entre elles)"
        )
    return findings.lines


# ── Collecte ────────────────────────────────────────────────────────────────


def ssh(gateway: str, command: str, timeout: float) -> str:
    result = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", gateway, command],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise ProfileError(f"ssh {gateway} a échoué : {result.stderr.strip()[:200]}")
    return result.stdout


def gateway_snapshot(gateway: str, wan: str, tunnel: str) -> dict[str, int]:
    """Compteurs cumulés de la gateway, préfixés par leur source."""
    script = f"""
set -e
for spec in wan:{shlex.quote(wan)} tunnel:{shlex.quote(tunnel)}; do
  tag=${{spec%%:*}}; dev=${{spec#*:}}
  for c in rx_bytes tx_bytes rx_packets tx_packets rx_dropped tx_dropped; do
    echo "$tag $c $(cat /sys/class/net/$dev/statistics/$c)"
  done
done
for proto in Udp Tcp; do
  awk -v p="$proto:" '$1 == p {{ if (!h) {{ for (i=2;i<=NF;i++) n[i]=$i; h=1 }} else {{ for (i=2;i<=NF;i++) print tolower(p), n[i], $i }} }}' /proc/net/snmp
done
ethtool -S {shlex.quote(wan)} 2>/dev/null | awk 'NR>1 {{ sub(":", "", $1); print "nic", $1, $2 }}'
echo "uptime_cs $(awk '{{ printf "%d", $1 * 100 }}' /proc/uptime)"
"""
    return parse_counters(ssh(gateway, script, timeout=30))


def local_tcp() -> dict[str, int]:
    """Compteurs TCP de WSL, où vivent les sockets du speedtest côté poste."""
    lines = [line.split() for line in Path("/proc/net/snmp").read_text().splitlines()]
    rows = [words for words in lines if words and words[0] == "Tcp:"]
    names, values = rows[0][1:], rows[1][1:]
    return {f"local tcp: {name}": int(value) for name, value in zip(names, values)}


def gateway_wan(gateway: str) -> str:
    """L'uplink que suit la route par défaut de plus faible métrique."""
    routes = ssh(gateway, "ip -o route show default", timeout=30).splitlines()
    best = None
    for route in routes:
        words = route.split()
        if "dev" not in words:
            continue
        metric = int(words[words.index("metric") + 1]) if "metric" in words else 0
        dev = words[words.index("dev") + 1]
        if best is None or metric < best[0]:
            best = (metric, dev)
    if best is None:
        raise ProfileError("la gateway n'a pas de route par défaut")
    return best[1]


def sample_in_background(command: list[str], into: dict, key: str) -> threading.Thread:
    def run() -> None:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=600)
            into[key] = result.stdout
        except (OSError, subprocess.TimeoutExpired) as error:
            into[key] = ""
            into[f"{key}_error"] = str(error)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def run_speedtest(binary: Path, mode: str, seconds: int) -> dict:
    result = subprocess.run(
        [str(binary), mode, str(seconds)], capture_output=True, text=True, timeout=300
    )
    if result.returncode != 0:
        raise ProfileError(f"speedtest {mode} en échec : {result.stderr.strip()[-300:]}")
    return json.loads(result.stdout)


def tunnel_is_up() -> bool:
    import socket

    try:
        with socket.create_connection((GATEWAY_VIP, SPEEDTEST_PORT), timeout=3):
            return True
    except OSError:
        return False


# ── Rapport ─────────────────────────────────────────────────────────────────


def mbps(byte_count: int, centiseconds: int) -> float:
    return byte_count * 8 / (centiseconds / 100) / 1e6 if centiseconds > 0 else 0.0


def top(cores: dict[str, CoreLoad], count: int = 3) -> str:
    ranked = sorted(cores.items(), key=lambda item: item[1].busy, reverse=True)[:count]
    return ", ".join(
        f"{name} {core.busy:.0f} % (soft/noyau {core.soft:.0f} %)" for name, core in ranked
    )


def report(mode: str, result: dict, gateway, deltas, windows) -> None:
    keep = (
        "tcp_download_mbps", "tcp_upload_mbps", "udp_download_mbps", "udp_upload_mbps",
        "latency_ms", "jitter_ms", "udp_loss_percent", "tcp_streams",
    )
    figures = {key: result[key] for key in keep if result.get(key) is not None}
    for direction in ("udp_download", "udp_upload"):
        quality = result.get(direction)
        if quality:
            figures[direction] = (
                f"offert {quality.get('offered_mbps') or 0:.0f} Mb/s, reçu "
                f"{quality.get('received_mbps') or 0:.0f} Mb/s, perte "
                f"{quality.get('loss_pct') or 0:.2f} %, gigue {quality.get('jitter_ms') or 0:.2f} ms"
            )
    elapsed = deltas.get("uptime_cs", 0)
    print(f"\n== Mode {mode}")
    if figures:
        print(f"   speedtest : {json.dumps(figures, ensure_ascii=False)}")
    print(
        f"   gateway, moyenne sur {elapsed / 100:.0f} s : uplink "
        f"↓{mbps(deltas.get('wan rx_bytes', 0), elapsed):.0f} "
        f"↑{mbps(deltas.get('wan tx_bytes', 0), elapsed):.0f} Mb/s, helios0 "
        f"↓{mbps(deltas.get('tunnel rx_bytes', 0), elapsed):.0f} "
        f"↑{mbps(deltas.get('tunnel tx_bytes', 0), elapsed):.0f} Mb/s"
    )
    sent = deltas.get("tcp: OutSegs", 0)
    if sent:
        print(
            f"   gateway, TCP : {deltas.get('tcp: RetransSegs', 0)} segments retransmis "
            f"sur {sent} émis ({100 * deltas.get('tcp: RetransSegs', 0) / sent:.2f} %), "
            "pertes du trajet dans le sens gateway → poste"
        )
    sent = deltas.get("local tcp: OutSegs", 0)
    if sent:
        print(
            f"   poste (WSL), TCP : {deltas.get('local tcp: RetransSegs', 0)} segments "
            f"retransmis sur {sent} émis "
            f"({100 * deltas.get('local tcp: RetransSegs', 0) / sent:.2f} %), "
            "pertes du trajet dans le sens poste → gateway"
        )
    print(f"   gateway, pires cœurs : {top(gateway)}")
    if windows:
        print(f"   poste, pires processeurs : {top(windows)}")
    for line in verdict(gateway, deltas, windows):
        print(f"   → {line}")


def sample(args, window: int) -> tuple[dict, list[threading.Thread]]:
    samples: dict = {}
    threads = [
        sample_in_background(
            ["ssh", "-o", "BatchMode=yes", args.gateway,
             f"LANG=C mpstat -P ALL -o JSON 1 {window}"],
            samples, "gateway",
        )
    ]
    if not args.no_windows:
        threads.append(
            sample_in_background(
                ["powershell.exe", "-NoProfile", "-Command", WINDOWS_SAMPLER.format(n=window)],
                samples, "windows",
            )
        )
    return samples, threads


def watch(args) -> int:
    """Relève les deux machines pendant un speedtest lancé depuis Orion."""
    wan = gateway_wan(args.gateway)
    print(
        f"gateway {args.gateway}, uplink {wan} : lancer maintenant le speedtest dans "
        f"Orion, relevé pendant {args.watch} s"
    )
    samples, threads = sample(args, args.watch)
    before = gateway_snapshot(args.gateway, wan, args.tunnel_iface)
    for thread in threads:
        thread.join()
    after = gateway_snapshot(args.gateway, wan, args.tunnel_iface)
    if not samples.get("gateway"):
        raise ProfileError(f"mpstat sans sortie : {samples.get('gateway_error', '')}")
    report(
        "écoute (speedtest d'Orion)",
        {},
        parse_mpstat(samples["gateway"]),
        counter_deltas(before, after),
        parse_windows(samples.get("windows", "")),
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gateway", required=True, help="hôte SSH de la gateway")
    parser.add_argument("--tunnel-iface", default="helios0")
    parser.add_argument("--modes", default="full")
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--speedtest", type=Path, default=DEFAULT_SPEEDTEST)
    parser.add_argument("--no-windows", action="store_true", help="ne pas relever le poste")
    parser.add_argument(
        "--watch", type=int, metavar="SECONDES",
        help="relever sans lancer de speedtest, pendant celui d'Orion",
    )
    args = parser.parse_args(argv)

    try:
        if args.watch:
            return watch(args)
        if not args.speedtest.is_file():
            raise ProfileError(
                f"{args.speedtest} absent : scripts/wsl-cargo build --release "
                "-p orion-core --example raw_speedtest"
            )
        if not tunnel_is_up():
            raise ProfileError(
                f"{GATEWAY_VIP}:{SPEEDTEST_PORT} injoignable : connecter Orion sur le poste"
            )
        wan = gateway_wan(args.gateway)
        print(f"gateway {args.gateway}, uplink {wan}, tunnel {args.tunnel_iface}")
        modes = [m.strip() for m in args.modes.split(",") if m.strip()]
        if "udp" in modes:
            raise ProfileError(
                "le mode udp seul exige un débit cible que raw_speedtest ne passe pas : "
                "utiliser full, qui le dérive du TCP mesuré"
            )
        for mode in modes:
            # Les deux jambes TCP se suivent, chacune de `seconds`.
            legs = 2 if mode in ("tcp", "udp") else 4
            window = args.seconds * legs + SAMPLING_MARGIN_S
            samples, threads = sample(args, window)
            before = gateway_snapshot(args.gateway, wan, args.tunnel_iface) | local_tcp()
            result = run_speedtest(args.speedtest, mode, args.seconds)
            after = gateway_snapshot(args.gateway, wan, args.tunnel_iface) | local_tcp()
            for thread in threads:
                thread.join()
            if not samples.get("gateway"):
                raise ProfileError(f"mpstat sans sortie : {samples.get('gateway_error', '')}")
            report(
                mode,
                result,
                parse_mpstat(samples["gateway"]),
                counter_deltas(before, after),
                parse_windows(samples.get("windows", "")),
            )
    except ProfileError as error:
        print(f"profil du tunnel : {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    os.environ.setdefault("LANG", "C")
    sys.exit(main())
