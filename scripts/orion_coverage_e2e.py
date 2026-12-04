#!/usr/bin/env python3
"""Couverture de bout en bout d'Orion : sessions headless et comparaison.

Appelé par `scripts/coverage.sh --e2e`, qui compile le binaire instrumenté et
fixe `LLVM_PROFILE_FILE`. Deux sous-commandes :

* `sessions` joue des sessions `orion --headless` :
  - toujours une session simulée (`--dry-run`), sans privilège ni réseau ;
  - une session réelle contre la passerelle si `ORION_HEADLESS_VAULT_DIR`,
    `ORION_HEADLESS_VAULT_KEY` et `ORION_HEADLESS_PROFILE` sont posées (le
    coffre de `scripts/orion_headless_enroll.py`) et `--real-binary` donné :
    connexion, renouvellement du PSK, déconnexion.
* `compare` met côte à côte la couverture des tests unitaires, celle des
  sessions et leur fusion, par crate puis par fichier.

Aucun secret n'est affiché : le jeton de session reste dans l'environnement
du processus Orion, les réponses du moteur ne sont pas imprimées.
"""

import argparse
import json
import os
from pathlib import Path
import sys
import time

from orion_headless import EngineError, OrionHeadless
from orion_windows import DELAI_FERMETURE_S, QualifError, premier_appel, valeur

ENV_COFFRE_DOSSIER = "ORION_HEADLESS_VAULT_DIR"
ENV_COFFRE_CLE = "ORION_HEADLESS_VAULT_KEY"
ENV_PROFIL = "ORION_HEADLESS_PROFILE"

# Nom de l'adaptateur Linux d'Orion (`net_pin::TUNNEL_IFNAME`).
ADAPTATEUR = "orion0"

# Groupes affichés à part ; tout autre fichier se range sous son crate.
GROUPES = ("crates/orion-core/", "crates/orion-engine/", "apps/orion/src-tauri/")

# Lectures sans effet, jouées dans les deux sessions.
LECTURES = (
    "get_state", "backend_kind", "about_orion", "key_negotiation_support",
    "vault_posture", "get_config", "list_pending_enrollments",
    "certificate_overview", "certificate_inventory",
)


class SessionError(Exception):
    """Une session n'a pas tenu : le rapport ne serait pas celui annoncé."""


# Sessions -------------------------------------------------------------------


def coffre_reel(environ):
    """(dossier, clé, profil) si les trois variables sont posées, sinon None.

    Une seule ou deux posées est une erreur : la session réelle a été voulue,
    la sauter en silence rendrait un rapport plus pauvre sans le dire.
    """
    valeurs = [environ.get(nom, "") for nom in (ENV_COFFRE_DOSSIER, ENV_COFFRE_CLE, ENV_PROFIL)]
    if not any(valeurs):
        return None
    if not all(valeurs):
        raise SessionError(
            f"{ENV_COFFRE_DOSSIER}, {ENV_COFFRE_CLE} et {ENV_PROFIL} vont ensemble : "
            "les poser toutes les trois, ou aucune"
        )
    return tuple(valeurs)


def _essai(orion, commande, delai=60, **champs):
    """Envoie une commande ; un refus du moteur est un résultat, pas une panne."""
    try:
        orion.call({"command": commande, **champs}, timeout=delai)
        print(f"  {commande} : ok")
    except EngineError as exc:
        print(f"  {commande} : refusée ({str(exc)[:80]})")


def _fermer(orion, nom, delai=15):
    try:
        code = orion.close(timeout=delai)
    except EngineError:
        return  # jamais démarrée : l'erreur de démarrage suit son cours
    if code != 0:
        raise SessionError(f"session {nom} : Orion est sorti avec le code {code}")


def session_simulee(binaire):
    print("==> session simulée (--dry-run)")
    orion = OrionHeadless(binaire, dry_run=True)
    try:
        orion.start()
        for commande in LECTURES:
            _essai(orion, commande)
        _essai(orion, "generate_private_key")
        _essai(orion, "discard_staged_key")
        _essai(orion, "last_certificate_error", name="absent")
        # Chemins de refus : documents invalides.
        _essai(orion, "preview_enrollment_invitation", contents="invitation invalide")
        _essai(orion, "import_profile", contents="profil invalide", file_name="invalide.orion")
    finally:
        _fermer(orion, "simulée")


def adaptateur_present(racine="/sys/class/net"):
    return (Path(racine) / ADAPTATEUR).exists()


# Champs d'un brouillon de profil (`ProfileDraft`) que la vue `get_config` porte.
CHAMPS_BROUILLON = (
    "name", "endpoint", "peer_public_key", "address", "address_v6", "allowed_ips",
    "persistent_keepalive", "heliosd_url", "ssh_target", "dns", "key_negotiation",
)


def brouillon(vue):
    """Brouillon de profil tiré de sa vue : `validate_profile` le juge sans rien écrire."""
    return {champ: vue.get(champ) for champ in CHAMPS_BROUILLON if champ in vue}


def _lectures_tunnel(orion, profil):
    """Tunnel monté : lectures, validation et refus qui n'écrivent rien dans le coffre.

    La clé générée reste dans l'emplacement de staging de la session, vidé aussitôt ;
    les documents invalides et l'identifiant absent sont refusés avant toute écriture.
    """
    try:
        config = valeur(orion.call({"command": "get_config"}, timeout=60), "config")
    except (EngineError, TimeoutError, QualifError) as exc:
        print(f"  get_config : refusée ({str(exc)[:80]})")
        config = {}
    vue = next((p for p in config.get("profiles") or [] if p.get("name") == profil), None)
    if vue is not None:
        _essai(orion, "validate_profile", draft=brouillon(vue))
    _essai(orion, "ssh_command", name=profil)
    for commande in ("key_negotiation_support", "certificate_overview", "certificate_inventory"):
        _essai(orion, commande)
    _essai(orion, "certificate_approval_manifest", name=profil)
    _essai(orion, "run_speed_test", delai=180, mode="tcp")
    _essai(orion, "generate_private_key")
    _essai(orion, "discard_staged_key")
    # Chemins de refus.
    _essai(orion, "adopt_private_key", private_key="clé invalide")
    _essai(orion, "discard_staged_key")
    _essai(orion, "preview_enrollment_invitation", contents="invitation invalide")
    _essai(orion, "import_profile", contents="profil invalide", file_name="invalide.orion")
    _essai(orion, "export_pending_request", request_id="absent")


# Plage d'adresses que la gateway n'attribue pas : le profil jetable n'a aucun pair.
ADRESSE_JETABLE = "100.127.255.253/32"


def profil_jetable(vue, nom):
    """Brouillon d'un profil classique jetable, calqué sur le point d'accès du profil d'essai.

    Sa clé est celle que `generate_private_key` vient de poser en staging ; la
    gateway ne le connaît pas, il ne monte jamais de tunnel.
    """
    return {
        "name": nom,
        "endpoint": vue.get("endpoint"),
        "peer_public_key": vue.get("peer_public_key"),
        "address": ADRESSE_JETABLE,
        "allowed_ips": "100.64.0.1/32",
        "persistent_keepalive": 25,
        "ssh_target": "essai@100.64.0.1",
        "key_negotiation": None,
        "useStagedKey": True,
    }


def _ecritures_essai(orion, profil, avertissements):
    """Écritures consenties : renouvellement du certificat du profil d'essai, profil jetable.

    Le profil jetable est supprimé dans un ``finally`` ; s'il survit, c'est un
    avertissement nommé, jamais un silence.
    """
    _essai(orion, "run_certificate_action", delai=180, name=profil, action="renew_now")
    _essai(orion, "certificate_overview")
    _essai(orion, "last_certificate_error", name=profil)
    config = valeur(orion.call({"command": "get_config"}, timeout=60), "config")
    vue = next((p for p in config.get("profiles") or [] if p.get("name") == profil), None)
    if vue is None:
        avertissements.append(f"profil {profil} introuvable : profil jetable non joué")
        return
    nom = f"essai-couverture-{int(time.time())}"
    _essai(orion, "generate_private_key")
    brouillon_jetable = profil_jetable(vue, nom)
    _essai(orion, "validate_profile", draft=brouillon_jetable)
    try:
        _essai(orion, "save_profile", draft=brouillon_jetable)
        _essai(orion, "ssh_command", name=nom)
        _essai(orion, "certificate_actions")
    finally:
        _essai(orion, "delete_profile", name=nom)
        _essai(orion, "discard_staged_key")
        restants = valeur(orion.call({"command": "get_config"}, timeout=60), "config")
        if any(p.get("name") == nom for p in restants.get("profiles") or []):
            avertissements.append(f"profil jetable {nom} encore présent dans le coffre : le supprimer dans Orion")


def session_reelle(binaire, dossier, cle, profil, ecritures=False):
    """Connexion, renouvellement, déconnexion. Renvoie les avertissements.

    `dossier` et `cle` à None : pas de coffre passé à Orion, qui ouvre alors le
    coffre de son propre poste (cas du relais Windows). Ce coffre est celui de
    l'Orion quotidien : le profil qui y était sélectionné est rétabli à la fin.
    `ecritures` (Windows, consenti par l'opérateur) ajoute le renouvellement du
    certificat du profil d'essai et un profil jetable, supprimé en fin de session.
    """
    print(f"==> session réelle (profil {profil})")
    if adaptateur_present():
        raise SessionError(f"{ADAPTATEUR} existe déjà : la retirer (sudo ip link del {ADAPTATEUR}) avant la mesure")
    avertissements = []
    windows = dossier is None
    coffre = {} if windows else {"vault_dir": dossier, "vault_key": cle}
    orion = OrionHeadless(binaire, **coffre)
    precedent = None  # profil sélectionné dans le coffre réel avant la session (Windows)
    try:
        orion.start()
        if windows:
            # Premier appel : il couvre l'accord UAC et le démarrage du moteur élevé.
            config = valeur(premier_appel(orion, {"command": "get_config"}), "config")
            print("  get_config : ok")
            precedent = config.get("selected") if isinstance(config, dict) else None
            lectures = [commande for commande in LECTURES if commande != "get_config"]
        else:
            lectures = LECTURES
        for commande in lectures:
            _essai(orion, commande)
        orion.call({"command": "select_profile", "name": profil}, timeout=60)
        orion.call({"command": "connect"}, timeout=60)
        try:
            orion.wait_event(lambda e: e.get("type") == "state_changed" and e.get("state") == "up", timeout=60)
            orion.wait_event(lambda e: e.get("type") == "protection", timeout=60)
        except TimeoutError as exc:
            raise SessionError("le tunnel n'est pas monté dans le délai") from exc
        print("  tunnel monté, protection annoncée")
        _essai(orion, "adapter_is_up")
        _lectures_tunnel(orion, profil)
        _essai(orion, "renew_psk")
        try:
            orion.wait_event(lambda e: e.get("type") == "renewal" and e.get("in_flight") is False, timeout=120)
            print("  renouvellement terminé")
        except TimeoutError:
            message = "renouvellement sans réponse en 120 s"
            if not windows:
                message += (
                    " : sous une MTU de sous-couche < 1308, QUIC ne passe pas dans le tunnel "
                    "(MTU du chemin vers la gateway, WSL démarre à 1280)"
                )
            avertissements.append(message)
        _essai(orion, "certificate_actions")
        _essai(orion, "last_certificate_error", name=profil)
        if ecritures:
            _ecritures_essai(orion, profil, avertissements)
    finally:
        try:
            orion.call({"command": "disconnect"}, timeout=60)
        except (EngineError, TimeoutError) as exc:
            avertissements.append(f"déconnexion : {exc}")
        if precedent not in (None, profil):
            try:
                orion.call({"command": "select_profile", "name": precedent}, timeout=60)
            except (EngineError, TimeoutError, OSError) as exc:
                avertissements.append(f"profil « {precedent} » non rétabli dans Orion : {exc}")
        try:
            _fermer(orion, "réelle", delai=DELAI_FERMETURE_S if windows else 15)
        finally:
            # Un Orion tué pendant le démontage laisse l'adaptateur et ses routes.
            if adaptateur_present():
                print(
                    f"{ADAPTATEUR} est restée montée : la retirer (sudo ip link del {ADAPTATEUR})",
                    file=sys.stderr,
                )
                raise SessionError(f"{ADAPTATEUR} est restée montée après la session")
    return avertissements


def cmd_sessions(args):
    try:
        coffre = coffre_reel(os.environ)
        session_simulee(args.binary)
        avertissements = []
        if coffre is None:
            print(f"==> session réelle sautée : {ENV_COFFRE_DOSSIER}, {ENV_COFFRE_CLE} et {ENV_PROFIL} absentes")
        elif not args.real_binary:
            raise SessionError("coffre réel donné sans --real-binary (binaire muni de CAP_NET_ADMIN)")
        else:
            avertissements = session_reelle(args.real_binary, *coffre)
    except (SessionError, EngineError, TimeoutError, OSError) as exc:
        print(f"Session interrompue : {exc}", file=sys.stderr)
        return 1
    for message in avertissements:
        print(f"  avertissement : {message}", file=sys.stderr)
    return 0


# Comparaison ----------------------------------------------------------------


def _separateurs_slash(chemin):
    """llvm-cov écrit les chemins Windows avec `\\` : on les ramène à `/`."""
    return chemin.replace("\\", "/")


def lignes_par_fichier(rapport, racine):
    """{chemin relatif à `racine`: (lignes, couvertes)} d'un export `llvm-cov --json --summary-only`.

    Les chemins et `racine` sont comparés à séparateurs `/`, et sans tenir compte
    de la casse du préfixe : NTFS ne fait pas la différence, et la lettre de
    lecteur peut être en minuscule dans un chemin, en majuscule dans l'autre.
    """
    prefixe = _separateurs_slash(racine).rstrip("/") + "/"
    fichiers = {}
    for entree in rapport["data"][0]["files"]:
        chemin = _separateurs_slash(entree["filename"])
        if chemin[: len(prefixe)].casefold() == prefixe.casefold():
            chemin = chemin[len(prefixe):]
        lignes = entree["summary"]["lines"]
        fichiers[chemin] = (lignes["count"], lignes["covered"])
    return fichiers


def groupe(chemin):
    for prefixe in GROUPES:
        if chemin.startswith(prefixe):
            return prefixe.rstrip("/")
    morceaux = chemin.split("/")
    if len(morceaux) > 2 and morceaux[0] in ("crates", "tools", "apps"):
        return "/".join(morceaux[:2])
    return "autre"


def comparer(unitaire, e2e, fusion):
    """Lignes (chemin, total, unitaire, e2e, fusion) ; la fusion fixe la liste des fichiers."""
    lignes = []
    for chemin, (total, couvertes) in sorted(fusion.items()):
        lignes.append((chemin, total, unitaire.get(chemin, (total, 0))[1], e2e.get(chemin, (total, 0))[1], couvertes))
    return lignes


def _pct(couvertes, total):
    return f"{100 * couvertes / total:5.1f}" if total else "    -"


def tableau(lignes, fichiers=25):
    """Texte du résumé : par groupe, puis les fichiers que seules les sessions atteignent le plus."""
    groupes = {}
    for chemin, total, unit, e2e, fusion in lignes:
        cumul = groupes.setdefault(groupe(chemin), [0, 0, 0, 0])
        for i, valeur in enumerate((total, unit, e2e, fusion)):
            cumul[i] += valeur
    sortie = [f"{'groupe':34} {'lignes':>7} {'unit %':>7} {'e2e %':>7} {'fusion %':>8} {'+e2e':>6}"]
    for nom, (total, unit, e2e, fusion) in sorted(groupes.items(), key=lambda kv: (-(kv[1][3] - kv[1][1]), kv[0])):
        sortie.append(
            f"{nom:34} {total:7} {_pct(unit, total):>7} {_pct(e2e, total):>7} {_pct(fusion, total):>8} {fusion - unit:6}"
        )
    gains = sorted((l for l in lignes if l[4] > l[2]), key=lambda l: (-(l[4] - l[2]), l[0]))
    if gains:
        sortie.append("")
        sortie.append("Fichiers que seules les sessions atteignent le plus :")
        for chemin, total, unit, _e2e, fusion in gains[:fichiers]:
            sortie.append(f"  {chemin:66} {total:6}  {_pct(unit, total)} → {_pct(fusion, total)}  (+{fusion - unit})")
    return "\n".join(sortie) + "\n"


def cmd_compare(args):
    charges = []
    for chemin in (args.unit, args.e2e, args.merged):
        with open(chemin, encoding="utf-8") as fichier:
            charges.append(lignes_par_fichier(json.load(fichier), args.root))
    texte = tableau(comparer(*charges))
    with open(args.output, "w", encoding="utf-8") as fichier:
        fichier.write(texte)
    sys.stdout.write(texte)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sous = p.add_subparsers(dest="commande", required=True)
    s = sous.add_parser("sessions", help="joue les sessions headless instrumentées")
    s.add_argument("--binary", required=True, help="orion instrumenté (session simulée)")
    s.add_argument("--real-binary", help="copie munie de CAP_NET_ADMIN (session réelle)")
    s.set_defaults(func=cmd_sessions)
    c = sous.add_parser("compare", help="compare unitaire, sessions et fusion")
    c.add_argument("--root", required=True, help="racine du dépôt, retirée des chemins")
    c.add_argument("--unit", required=True)
    c.add_argument("--e2e", required=True)
    c.add_argument("--merged", required=True)
    c.add_argument("--output", required=True, help="fichier texte du résumé")
    c.set_defaults(func=cmd_compare)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
