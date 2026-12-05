"""Le poste Windows vu depuis WSL : processus, dépôt, cargo et sonde réseau.

Les campagnes de qualification tournent sous WSL mais construisent Orion et
sondent le tunnel côté Windows. Ce module appelle les outils Windows
(`tasklist.exe`, `cmd.exe`, `curl.exe`) et les outils WSL (`git`, `wslpath`).
Il ne lance rien de lui-même et n'utilise que la bibliothèque standard.

Contrat d'erreur : toute fonction qui lance un outil ne lève que `QualifError`
quand l'outil échoue, est absent ou ne répond pas. Le message nomme l'outil,
jamais une valeur d'environnement.
"""

import csv
import io
import subprocess

from orion_headless import EngineError

ORION_IMAGE = "orion.exe"
# Console du poste français : la sortie de tasklist n'est pas en UTF-8.
CONSOLE_ENCODING = "cp850"
PROBE_TIMEOUT_S = 10
# Marge au-delà de --max-time de curl, pour que seul curl décide en temps normal.
PROBE_KILL_MARGIN_S = 5
# Préfixe des messages « aucune tâche » de tasklist, quelle que soit la langue.
TASKLIST_INFO_PREFIXES = ("info",)
# Sortie du relais quand l'UAC est refusé ou qu'un autre Orion tourne (engine_launch).
CODE_SORTIE_DEMARRAGE = 70
# Le premier appel après start() attend l'accord UAC, puis le démarrage du moteur élevé.
DELAI_PREMIER_APPEL_S = 180
# Le relais attend jusqu'à 60 s la sortie du moteur élevé (démontage de l'adaptateur).
DELAI_FERMETURE_S = 75
DELAI_SORTIE_RELAIS_S = 2
MESSAGE_UAC = (
    "accord UAC non donné ou moteur non démarré : vérifier l'invite UAC, "
    "éventuellement derrière la fenêtre WSL"
)


class QualifError(Exception):
    """Un prérequis du poste n'est pas tenu."""


def premier_appel(orion, commande: dict) -> dict:
    """Premier appel après ``start()`` : il couvre l'accord UAC et le démarrage du moteur élevé.

    Pas de réponse dans ``DELAI_PREMIER_APPEL_S``, ou relais sorti avec
    ``CODE_SORTIE_DEMARRAGE`` : ``QualifError`` qui nomme l'UAC. Les autres
    refus du moteur passent tels quels.
    """
    try:
        return orion.call(commande, timeout=DELAI_PREMIER_APPEL_S)
    except TimeoutError as exc:
        raise QualifError(f"{MESSAGE_UAC} (pas de réponse en {DELAI_PREMIER_APPEL_S} s)") from exc
    except EngineError:
        if orion.exited(timeout=DELAI_SORTIE_RELAIS_S) and orion.close() == CODE_SORTIE_DEMARRAGE:
            raise QualifError(f"{MESSAGE_UAC} (relais sorti avec le code {CODE_SORTIE_DEMARRAGE})") from None
        raise


def valeur(reponse, nature: str):
    """Valeur d'une réponse du moteur, enveloppée en ``{"reply": nature, "value": ...}``.

    Une autre nature, ou une enveloppe absente, est une ``QualifError`` : lire les
    champs au mauvais niveau rendrait une configuration vide sans le dire.
    """
    if isinstance(reponse, dict) and reponse.get("reply") == nature and "value" in reponse:
        return reponse["value"]
    recue = reponse.get("reply") if isinstance(reponse, dict) else type(reponse).__name__
    raise QualifError(f"réponse inattendue du moteur : « {nature} » attendue, « {recue} » reçue")


def _run(args: list[str], what: str, check: bool = True, timeout: float | None = None, **kwargs):
    """subprocess.run qui ne laisse sortir que QualifError en cas d'échec."""
    try:
        return subprocess.run(args, check=check, timeout=timeout, **kwargs)
    except subprocess.CalledProcessError as exc:
        raise QualifError(f"{what} a échoué (code {exc.returncode})") from exc
    except subprocess.TimeoutExpired as exc:
        raise QualifError(f"{what} n'a pas répondu dans le délai imparti") from exc
    except OSError as exc:
        raise QualifError(f"{what} est introuvable ou ne peut pas être lancé") from exc


def parse_tasklist(csv_text: str) -> list[int]:
    """Lit les PID de la sortie CSV de tasklist.

    Fail closed : une ligne entre guillemets qui n'est pas une ligne CSV avec
    un PID numérique lève QualifError ; une ligne sans guillemet est acceptée
    seulement si c'est le message « aucune tâche » (INFO: ou INFORMATION :).
    """
    pids = []
    for line in csv_text.splitlines():
        if not line.strip():
            continue
        if '"' not in line:
            if line.strip().casefold().startswith(TASKLIST_INFO_PREFIXES):
                continue
            raise QualifError("sortie de tasklist non reconnue")
        row = next(csv.reader([line]), [])
        if len(row) < 2 or not (row[1].isascii() and row[1].isdigit()):
            raise QualifError("sortie de tasklist non reconnue")
        pids.append(int(row[1]))
    return pids


def orion_pids() -> list[int]:
    """PID des `orion.exe` en cours sur le poste Windows."""
    result = _run(
        ["tasklist.exe", "/FI", f"IMAGENAME eq {ORION_IMAGE}", "/FO", "CSV", "/NH"],
        "tasklist.exe",
        capture_output=True,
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
    head = _run(
        ["git", "-C", repo, "rev-parse", "HEAD"], "git rev-parse",
        capture_output=True, text=True,
    ).stdout.strip()
    status = _run(
        ["git", "-C", repo, "status", "--porcelain", "--untracked-files=no"], "git status",
        capture_output=True, text=True,
    ).stdout
    return head, bool(status.strip())


def windows_path(path: str) -> str:
    """Chemin Windows équivalent à un chemin WSL."""
    return _run(
        ["wslpath", "-w", path], "wslpath", capture_output=True, text=True,
    ).stdout.strip()


# L'interopérabilité WSL échappe les guillemets en `\"` sur la ligne de commande
# Windows : cmd.exe ne les reconnaît plus. Aucun argument n'est donc mis entre
# guillemets ; un espace ou un métacaractère de cmd.exe est refusé.
_CMD_UNSAFE = set(' "&|<>^%()')


def _cmd_arg(arg: str) -> str:
    if not arg or _CMD_UNSAFE.intersection(arg):
        raise QualifError(f"argument inutilisable par cmd.exe (espace ou métacaractère) : {arg!r}")
    return arg


def cargo(repo: str, args: list[str], timeout: int = 3600) -> subprocess.CompletedProcess:
    """Lance cargo dans le dépôt Windows correspondant, via cmd.exe.

    Le code de retour n'est pas vérifié ici : l'appelant teste `returncode`.
    """
    command = f"cd /d {_cmd_arg(windows_path(repo))} && cargo " + " ".join(_cmd_arg(a) for a in args)
    return _run(
        ["cmd.exe", "/c", command], "cargo (cmd.exe)", check=False, timeout=timeout,
        cwd="/mnt/c", capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )


def relay_binary(repo: str, instrumented: bool = False) -> str:
    """Chemin WSL de `orion.exe` construit dans le dépôt Windows."""
    base = repo.rstrip("/")
    if instrumented:
        return f"{base}/target/llvm-cov-target/debug/{ORION_IMAGE}"
    return f"{base}/target/debug/{ORION_IMAGE}"


def http_reached(code: str) -> bool:
    """Vrai si curl a obtenu une réponse HTTP (code à trois chiffres, sauf 000)."""
    return len(code) == 3 and code.isascii() and code.isdigit() and code != "000"


def probe_tunnel(url: str) -> bool:
    """Vrai si l'URL répond depuis le poste Windows, à travers le tunnel."""
    result = _run(
        ["curl.exe", "-s", "-o", "NUL", "-w", "%{http_code}",
         "--max-time", str(PROBE_TIMEOUT_S), url],
        "curl.exe", check=False,
        timeout=PROBE_TIMEOUT_S + PROBE_KILL_MARGIN_S,
        capture_output=True, text=True,
    )
    return http_reached(result.stdout.strip())
