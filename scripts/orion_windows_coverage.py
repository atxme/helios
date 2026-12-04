#!/usr/bin/env python3
"""Couverture de bout en bout du moteur Orion Windows réel.

Pendant Windows de `scripts/coverage.sh --e2e`, lancé depuis WSL. Le clone
Windows d'Helios (`--repo`, chemin Linux `/mnt/c/…`) construit Orion instrumenté
avec `cargo llvm-cov` ; une session `orion.exe --headless` réelle est jouée
(relais, puis moteur élevé à travers l'UAC) ; les rapports sont produits sur
Windows, dans `<repo>\\target\\coverage-e2e\\`, puis copiés dans `--output-dir` :

* `e2e.json` : la session seule ;
* `unit.json` : les tests unitaires d'Orion, sans les profils de la session ;
* `merged.json` : la fusion des deux, et `html/` ;
* `summary.txt` : la comparaison par groupe et par fichier.

Prérequis sur le poste : `cargo-llvm-cov` et `llvm-tools-preview` dans la
chaîne Windows, Orion quotidien fermé, profil enrôlé dans son coffre, présence
pour l'accord UAC. Le dépôt Windows doit être au commit de ce dépôt-ci, sans
modification suivie.

Code 0 si la mesure aboutit ; sinon 1, avec une ligne d'erreur sur stderr.
Aucun jeton n'est affiché.
"""

import argparse
import os
from pathlib import Path
import shutil
import sys
import time

import orion_coverage_e2e as couverture
from orion_coverage_e2e import SessionError, session_reelle
from orion_headless import EngineError
from orion_windows import (
    QualifError,
    cargo,
    check_commit,
    orion_pids,
    relay_binary,
    repo_state,
    windows_path,
)

RACINE_DEPOT = str(Path(__file__).resolve().parents[1])
# Variable que le binaire instrumenté lit pour lancer une session : absente de
# la preuve de build, qui doit s'arrêter à l'erreur « jeton absent ».
ENV_JETON = "ORION_HEADLESS_TOKEN"
DELAI_ARRET_S = 10
PAUSE_S = 0.5
RAPPORTS = Path("target") / "coverage-e2e"
SESSIONS_MISES_DE_COTE = "profraw-sessions"
TESTS_UNITAIRES = ["-p", "orion-core", "-p", "orion-engine", "-p", "orion", "--all-features"]


def _derniere_ligne(resultat) -> str:
    """Dernière ligne non vide de la sortie d'un `cargo`, pour le message d'erreur."""
    sortie = f"{resultat.stdout or ''}\n{resultat.stderr or ''}"
    lignes = [ligne.strip() for ligne in sortie.splitlines() if ligne.strip()]
    return lignes[-1] if lignes else "aucune sortie"


def _cargo_ok(repo: str, args: list[str], quoi: str):
    resultat = cargo(repo, args)
    if resultat.returncode != 0:
        raise QualifError(f"{quoi} a échoué (code {resultat.returncode}) : {_derniere_ligne(resultat)}")


def _chemin_windows(repo: str, *morceaux: str) -> str:
    parties = [windows_path(repo).rstrip("\\"), *(m.replace("/", "\\") for m in morceaux)]
    return "\\".join(parties)


def _rapport_json(repo: str, nom: str):
    _cargo_ok(
        repo,
        ["llvm-cov", "report", "--json", "--summary-only", "--output-path", _chemin_windows(repo, str(RAPPORTS), nom)],
        f"rapport {nom}",
    )


def _deplacer_profils(source: Path, cible: Path) -> None:
    for profil in source.glob("*.profraw"):
        shutil.move(str(profil), str(cible / profil.name))


def _attendre_arret(echec: BaseException | None = None) -> None:
    """Après la session, plus aucun orion.exe ; sinon la mesure n'est pas celle annoncée.

    `echec` : l'erreur de la session si elle a échoué. Elle est citée dans l'erreur
    levée, sans être remplacée.
    """
    nommee = f"session interrompue ({echec}) ; " if echec is not None else ""
    try:
        pids = orion_pids()
        fin = time.monotonic() + DELAI_ARRET_S
        while pids:
            if time.monotonic() >= fin:
                raise SessionError(
                    f"{nommee}orion.exe encore en cours {DELAI_ARRET_S} s après la session "
                    f"(PID {', '.join(str(pid) for pid in pids)}) : le fermer"
                )
            time.sleep(PAUSE_S)
            pids = orion_pids()
    except QualifError as exc:
        raise SessionError(f"{nommee}contrôle des orion.exe impossible : {exc}") from exc


def _session_windows(binaire: str, profil: str) -> list[str]:
    """Session réelle sur le poste, puis contrôle qu'aucun orion.exe ne reste.

    Le contrôle tourne aussi quand la session échoue : un moteur élevé resté là
    est nommé dans l'erreur. Renvoie les avertissements de la session.
    """
    echec = None
    try:
        return session_reelle(binaire, None, None, profil, ecritures=True)
    except Exception as exc:
        echec = exc
        raise
    finally:
        _attendre_arret(echec)


def _build_instrumente(repo: str) -> str:
    """Construit Orion instrumenté ; renvoie son chemin WSL.

    `cargo llvm-cov` n'a pas de commande de build seul pour un binaire : le
    lancer sans jeton le fait s'arrêter tout de suite, après sa compilation.
    Cette sortie prouve la feature headless dans le binaire.
    """
    binaire = relay_binary(repo, instrumented=True)
    build = cargo(repo, [
        "llvm-cov", "run", "--no-report", "-p", "orion", "--bin", "orion",
        "--features", "headless,wireguard", "--", "--headless",
    ])
    if ENV_JETON not in f"{build.stdout or ''}{build.stderr or ''}" or not os.path.isfile(binaire):
        raise QualifError(f"build d'Orion instrumenté échoué : {_derniere_ligne(build)}")
    return binaire


def mesurer(repo: str, profil: str, sortie: str) -> None:
    attendu, _ = repo_state(RACINE_DEPOT)
    check_commit(*repo_state(repo), expected=attendu)
    if orion_pids():
        raise QualifError("orion.exe déjà en cours : quitter l'Orion quotidien avant la mesure")
    if cargo(repo, ["llvm-cov", "--version"]).returncode != 0:
        raise QualifError("cargo-llvm-cov est absent du poste : cargo install cargo-llvm-cov --locked")

    rapports = Path(repo) / RAPPORTS
    mis_de_cote = rapports / SESSIONS_MISES_DE_COTE
    if mis_de_cote.is_dir() and any(mis_de_cote.glob("*.profraw")):
        raise QualifError(
            f"des profils de session sont restés dans {mis_de_cote} après une mesure interrompue : "
            "les remettre dans target/llvm-cov-target ou les supprimer"
        )
    shutil.rmtree(rapports / "html", ignore_errors=True)
    mis_de_cote.mkdir(parents=True, exist_ok=True)

    # Les profils du build de preuve ne doivent pas entrer dans la session.
    _cargo_ok(repo, ["llvm-cov", "clean", "--profraw-only"], "llvm-cov clean")
    binaire = _build_instrumente(repo)
    _cargo_ok(repo, ["llvm-cov", "clean", "--profraw-only"], "llvm-cov clean")

    print("==> session réelle")
    for avertissement in _session_windows(binaire, profil):
        print(f"  avertissement : {avertissement}", file=sys.stderr)
    _rapport_json(repo, "e2e.json")

    # Les profils de session sont mis de côté : le rapport unitaire ne les compte pas.
    llvm = Path(repo) / "target" / "llvm-cov-target"
    print("==> tests unitaires Orion")
    try:
        _deplacer_profils(llvm, mis_de_cote)
        _cargo_ok(repo, ["llvm-cov", "--no-report", *TESTS_UNITAIRES], "tests unitaires Orion")
        _rapport_json(repo, "unit.json")
    finally:
        _deplacer_profils(mis_de_cote, llvm)

    print("==> rapport fusionné")
    _rapport_json(repo, "merged.json")
    _cargo_ok(repo, ["llvm-cov", "report", "--html", "--output-dir", _chemin_windows(repo, str(RAPPORTS), "html")],
              "rapport HTML")

    destination = Path(sortie)
    destination.mkdir(parents=True, exist_ok=True)
    for nom in ("e2e.json", "unit.json", "merged.json"):
        shutil.copy2(rapports / nom, destination / nom)
    shutil.rmtree(destination / "html", ignore_errors=True)
    shutil.copytree(rapports / "html", destination / "html")
    couverture.main([
        "compare", "--root", windows_path(repo),
        "--unit", str(destination / "unit.json"),
        "--e2e", str(destination / "e2e.json"),
        "--merged", str(destination / "merged.json"),
        "--output", str(destination / "summary.txt"),
    ])


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", required=True, help="clone Windows d'Helios, chemin Linux (/mnt/c/…)")
    p.add_argument("--profile", required=True, help="profil enrôlé dans le coffre de l'Orion quotidien")
    p.add_argument("--output-dir", required=True, help="dossier WSL où copier les rapports et summary.txt")
    args = p.parse_args(argv)
    # Une variable de jeton héritée fausserait la preuve de build : Orion
    # démarrerait au lieu de refuser. Les sessions posent leur jeton elles-mêmes.
    os.environ.pop(ENV_JETON, None)
    try:
        mesurer(args.repo, args.profile, args.output_dir)
    except (QualifError, SessionError, EngineError, TimeoutError, OSError) as exc:
        print(f"Couverture Windows interrompue : {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
