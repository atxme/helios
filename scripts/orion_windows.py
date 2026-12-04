"""Le poste Windows vu depuis WSL : processus, dépôt, cargo et sonde réseau.

Les campagnes de qualification tournent sous WSL mais construisent Orion et
sondent le tunnel côté Windows. Ce module appelle les outils Windows
(`tasklist.exe`, `cmd.exe`, `curl.exe`) et les outils WSL (`git`, `wslpath`).
Il ne lance rien de lui-même et n'utilise que la bibliothèque standard.

Un prérequis non tenu lève `QualifError` avec un message en français.
"""

import csv
import io
import subprocess

ORION_IMAGE = "orion.exe"
# Console du poste français : la sortie de tasklist n'est pas en UTF-8.
CONSOLE_ENCODING = "cp850"
PROBE_TIMEOUT_S = 10


class QualifError(Exception):
    """Un prérequis du poste n'est pas tenu."""


def parse_tasklist(csv_text: str) -> list[int]:
    """Lit les PID de la sortie CSV de tasklist ; les autres lignes sont ignorées."""
    pids = []
    for row in csv.reader(io.StringIO(csv_text)):
        if len(row) >= 2 and row[1].isdigit():
            pids.append(int(row[1]))
    return pids


def orion_pids() -> list[int]:
    """PID des `orion.exe` en cours sur le poste Windows."""
    result = subprocess.run(
        ["tasklist.exe", "/FI", f"IMAGENAME eq {ORION_IMAGE}", "/FO", "CSV", "/NH"],
        capture_output=True,
        check=True,
    )
    return parse_tasklist(result.stdout.decode(CONSOLE_ENCODING, errors="replace"))


def check_commit(head: str, dirty: bool, expected: str) -> None:
    """Refuse un dépôt qui n'est pas au commit attendu, ou qui a des modifications suivies."""
    if head != expected:
        raise QualifError(
            f"le dépôt est au commit {head[:7]}, attendu {expected[:7]}"
        )
    if dirty:
        raise QualifError("le dépôt a des modifications suivies non validées")


def repo_state(repo: str) -> tuple[str, bool]:
    """SHA complet de HEAD du dépôt WSL, et indicateur de modifications suivies."""
    head = subprocess.run(
        ["git", "-C", repo, "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "-C", repo, "status", "--porcelain", "--untracked-files=no"],
        capture_output=True, text=True, check=True,
    ).stdout
    return head, bool(status.strip())


def windows_path(path: str) -> str:
    """Chemin Windows équivalent à un chemin WSL."""
    return subprocess.run(
        ["wslpath", "-w", path], capture_output=True, text=True, check=True,
    ).stdout.strip()


def _quote(arg: str) -> str:
    return f'"{arg}"' if " " in arg else arg


def cargo(repo: str, args: list[str], timeout: int = 3600) -> subprocess.CompletedProcess:
    """Lance cargo dans le dépôt Windows correspondant, via cmd.exe."""
    command = f"cd /d {windows_path(repo)} && cargo " + " ".join(_quote(a) for a in args)
    return subprocess.run(
        ["cmd.exe", "/c", command],
        cwd="/mnt/c",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def relay_binary(repo: str, instrumented: bool = False) -> str:
    """Chemin WSL de `orion.exe` construit dans le dépôt Windows."""
    base = repo.rstrip("/")
    if instrumented:
        return f"{base}/target/llvm-cov-target/debug/{ORION_IMAGE}"
    return f"{base}/target/debug/{ORION_IMAGE}"


def http_reached(code: str) -> bool:
    """Vrai si curl a obtenu une réponse HTTP (code à trois chiffres, sauf 000)."""
    return len(code) == 3 and code.isdigit() and code != "000"


def probe_tunnel(url: str) -> bool:
    """Vrai si l'URL répond depuis le poste Windows, à travers le tunnel."""
    result = subprocess.run(
        ["curl.exe", "-s", "-o", "NUL", "-w", "%{http_code}",
         "--max-time", str(PROBE_TIMEOUT_S), url],
        capture_output=True, text=True,
    )
    return http_reached(result.stdout.strip())
