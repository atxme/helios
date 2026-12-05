#!/usr/bin/env python3
"""Enrôlement unique du poste d'essai dans un coffre d'Orion headless.

Préparation faite une fois, avant la catégorie `orion` de target_campaign.py :

1. crée le dossier du coffre (0700) et le fichier de clé (32 octets, 0600) s'ils
   manquent : Orion ne crée jamais la clé, pour qu'une faute de frappe ne
   fabrique pas un second coffre ;
2. lance `orion --headless` persistant et envoie `BeginEnrollment` avec
   l'invitation et l'empreinte CA confirmée ; la réponse est le document
   `.helios-request`, qui est public et part à l'opérateur ;
3. attend le document signé par l'opérateur (`--signed`, ou invite) ;
4. envoie `ImportProfile` avec ce document, et affiche le nom du profil.

Ce script n'a pas besoin de WireGuard : il ouvre Orion en `dry_run=True`, donc
sans CAP_NET_ADMIN ni setcap. Seule la bibliothèque standard est utilisée.

Ne sont jamais affichés : clés, jeton de session, invitation, contenu des
documents. Le chemin de la demande et le nom du profil sont affichés.

Usage (le binaire doit être compilé avec `--features headless`) :

    python3 scripts/orion_headless_enroll.py \\
        --orion target/release/orion \\
        --vault-dir ~/.local/share/helios-orion-essai \\
        --vault-key ~/.local/share/helios-orion-essai.key \\
        --invitation-fichier invitation.txt \\
        --ca-fingerprint <empreinte> --name poste-essai \\
        --signed document-signe.helios
"""

import argparse
import os
import stat
import sys

from orion_headless import EngineError, OrionHeadless

CLE_OCTETS = 32
NOM_DEMANDE = "demande.helios-request"
# Champs de `ProfileDraft` (crates/orion-engine/src/command.rs) repris de la vue
# rendue par `import_profile` ; les secrets restent dans le moteur.
CHAMPS_BROUILLON = (
    "name", "endpoint", "peer_public_key", "address", "address_v6", "allowed_ips",
    "persistent_keepalive", "heliosd_url", "ssh_target", "dns", "key_negotiation",
)


class EnrollementError(Exception):
    """Un prérequis du coffre n'est pas tenu : rien n'a été modifié au-delà."""


def _preparer_dossier(dossier: str) -> None:
    if not os.path.lexists(dossier):
        os.mkdir(dossier, 0o700)
        os.chmod(dossier, 0o700)  # mkdir subit le umask : on repose le mode exact
    etat = os.lstat(dossier)
    if not stat.S_ISDIR(etat.st_mode) or etat.st_uid != os.getuid():
        raise EnrollementError(f"{dossier} doit être un dossier appartenant à l'utilisateur courant")
    if stat.S_IMODE(etat.st_mode) != 0o700:
        raise EnrollementError(f"{dossier} doit être en mode 0700")


def _preparer_cle(cle: str) -> None:
    if not os.path.lexists(cle):
        # O_EXCL : on ne remplace jamais une clé existante. O_NOFOLLOW : pas de lien.
        drapeaux = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(cle, drapeaux, 0o600)
        with os.fdopen(fd, "wb") as fichier:
            fichier.write(os.urandom(CLE_OCTETS))
        return
    etat = os.lstat(cle)
    if not stat.S_ISREG(etat.st_mode) or etat.st_uid != os.getuid():
        raise EnrollementError(f"{cle} doit être un fichier ordinaire appartenant à l'utilisateur courant")
    if stat.S_IMODE(etat.st_mode) != 0o600 or etat.st_size != CLE_OCTETS:
        raise EnrollementError(f"{cle} doit faire {CLE_OCTETS} octets, en mode 0600")


def _ecrire_nouveau(chemin: str, contenu: bytes) -> None:
    """Écrit un fichier qui n'existe pas encore, en 0600."""
    drapeaux = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(chemin, drapeaux, 0o600)
    with os.fdopen(fd, "wb") as fichier:
        fichier.write(contenu)


def _lire_texte(chemin: str) -> str:
    with open(chemin, encoding="utf-8") as fichier:
        return fichier.read()


def identifiant_en_attente(en_attente: list, demande_chemin: str) -> str:
    """Identifiant de l'unique enrôlement en attente, qui doit être celui de la demande écrite.

    Pure : aucune commande n'est envoyée. Plusieurs enrôlements, ou aucun, sont
    refusés : rien ne se choisit à la place de l'opérateur.
    """
    if len(en_attente) == 1:
        return en_attente[0]["request_id"]
    if not en_attente:
        raise EnrollementError(
            f"{demande_chemin} existe sans enrôlement en attente : le supprimer si l'enrôlement "
            "est abandonné, ou s'il est déjà importé, ne rien refaire"
        )
    identifiants = ", ".join(entree["request_id"] for entree in en_attente)
    raise EnrollementError(
        f"plusieurs enrôlements en attente ({identifiants}) : en abandonner les inutiles avec "
        "la commande `discard_pending_enrollment` (request_id) du mode headless, puis relancer"
    )


def _reprendre_demande(orion: OrionHeadless, demande_chemin: str) -> str:
    """Relit la demande déjà écrite, sans recommencer `begin_enrollment`."""
    en_attente = orion.call({"command": "list_pending_enrollments"}, timeout=60)["value"]
    request_id = identifiant_en_attente(en_attente, demande_chemin)
    demande = orion.call(
        {"command": "export_pending_request", "request_id": request_id},
        timeout=60,
    )["value"]
    if demande != _lire_texte(demande_chemin):
        raise EnrollementError(
            f"{demande_chemin} ne correspond pas à l'enrôlement en attente {request_id}"
        )
    return demande


def main() -> int:
    p = argparse.ArgumentParser(
        description="Enrôle le poste d'essai dans un coffre d'Orion headless.",
        epilog=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--orion", required=True, help="binaire orion compilé avec la feature headless")
    p.add_argument("--vault-dir", required=True, help="dossier du coffre (créé en 0700 si absent)")
    p.add_argument("--vault-key", required=True, help="fichier de clé de 32 octets (créé en 0600 si absent)")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--invitation", help="texte de l'invitation (visible dans la liste des processus)")
    source.add_argument("--invitation-fichier", help="fichier contenant l'invitation")
    p.add_argument("--ca-fingerprint", required=True, help="empreinte CA confirmée par l'opérateur")
    p.add_argument("--name", required=True, help="nom demandé pour ce poste")
    p.add_argument("--signed", help="document signé par l'opérateur ; sinon demandé à l'invite")
    args = p.parse_args()

    try:
        _preparer_dossier(args.vault_dir)
        _preparer_cle(args.vault_key)
        if args.invitation_fichier:
            invitation = _lire_texte(args.invitation_fichier)
        else:
            invitation = args.invitation

        demande_chemin = os.path.join(args.vault_dir, NOM_DEMANDE)
        with OrionHeadless(
            args.orion,
            vault_dir=args.vault_dir,
            vault_key=args.vault_key,
            dry_run=True,
        ) as orion:
            if os.path.lexists(demande_chemin):
                # Reprise après interruption : `begin_enrollment` recréerait un
                # enrôlement en attente, en plus de celui qui a déjà la demande.
                demande = _reprendre_demande(orion, demande_chemin)
                print(f"Demande d'enrôlement déjà écrite, reprise : {demande_chemin}")
            else:
                demande = orion.call(
                    {
                        "command": "begin_enrollment",
                        "invitation": invitation,
                        "confirmed_ca_fingerprint": args.ca_fingerprint,
                        "requested_name": args.name,
                    },
                    timeout=60,
                )["value"]
                _ecrire_nouveau(demande_chemin, demande.encode("utf-8"))
                print(f"Demande d'enrôlement écrite : {demande_chemin}")
            print("La remettre à l'opérateur, qui la signe depuis l'Orion Windows.")

            signe_chemin = args.signed
            if not signe_chemin:
                signe_chemin = input("Chemin du document signé : ").strip()
            document = _lire_texte(signe_chemin)
            issue = orion.call(
                {
                    "command": "import_profile",
                    "contents": document,
                    "file_name": os.path.basename(signe_chemin),
                },
                timeout=60,
            )["value"]
            # `import_profile` ne fait que préparer le profil : ses secrets
            # attendent dans le moteur, et disparaissent avec la session. C'est
            # `save_profile` qui l'écrit dans le coffre, comme le bouton
            # « Enregistrer » de la fenêtre.
            if issue.get("identity_sealed"):
                vue = issue["profile"]
                orion.call(
                    {"command": "save_profile", "draft": {k: vue.get(k) for k in CHAMPS_BROUILLON}},
                    timeout=60,
                )
    except EnrollementError as exc:
        print(f"Coffre refusé : {exc}", file=sys.stderr)
        return 1
    except (EngineError, TimeoutError, OSError, EOFError) as exc:
        print(f"Enrôlement interrompu : {exc}", file=sys.stderr)
        return 1

    nom = issue["profile"]["name"]
    print(f"Profil importé et enregistré : {nom}")
    print(f"Pour la campagne : export ORION_HEADLESS_PROFILE={nom}")
    if not issue.get("identity_sealed"):
        print("Identité non scellée : le document n'a pas complété la demande.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
