# B62 : relecture du classement de D-145 à D-147
Date : 2026-12-25. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `803d82e2` (rien compilé ni exécuté :
« confirmé » veut dire confirmé par lecture). Chemins sous `crates/`. NEG =
`docs/specification/NEGOCIATION-DE-CLE-V5.md`.

| Fiche | Verdict sur le constat | Disposition retenue | Gravité |
| --- | --- | --- | --- |
| D-145 | confirmé, précisé | `code+contrat` | faible |
| D-146 | exact sur le code de la route, inatteignable hors démarrage | `clos` | nulle (message erroné à part) |
| D-147 | précisé : voulu et écrit ; un sous-cas non dit | `code+contrat` | faible |

## D-145
- **Chemin.** Classique : `orion-core/src/backend/controller.rs:946` retire l'entrée orpheline avant `backend.up` (947). Négocié : `negotiation.rs:668` la remplace avant `up` (682) : candidat en `ml_kem`, rien en `static_psk`.
- **Réel.** Un seul backend (`wireguard.rs:1023`) pour Linux, Windows et macOS. Rien n'est posé si échouent la validation, les adresses, la clé, `build_peer`, `api()` ou `create_interface` ; dès `configure_interface`, la pose peut être partielle.
- **D-110 / D-132.** Même profil avec négociation : reçu gardé (836), couvert. Restent le changement de profil et la reconnexion devenue classique, vers une connexion classique ou `static_psk`. En `ml_kem`, le candidat a une échéance : borné, mais sa réinscription vise le pair du nouveau profil (autre clé de gateway : hors Windows, l'ancien pair peut rester, lecture du backend).
- **Correction.** Erreur typée interne `NothingPosed` (contexte `anyhow`, signature du trait inchangée, aucun format), posée par le backend aux seuls points ci-dessus. Contrôleur et négociation : à cette erreur seulement, remettre l'ancienne entrée, échue, et la retirer.
- Conditions : toute autre erreur garde la règle actuelle (l'ancien pair n'est plus réinscrit) ; l'entrée reste retirée de l'emplacement pendant `up` (une annulation ne doit pas la faire resservir) et le verrou de l'emplacement est tenu jusqu'à la remise ; `peer_key` (`wireguard.rs`, avant `api()`) n'est écrit qu'après les points « rien posé » ; aucun `down`.
- **Contrat.** NEG §12.2 (2470) déclare ce reste « connu » : il devient faux, d'où `code+contrat` et non `code`. Interne, sans affaiblissement : Fable.
- **Essais** (contrôleur, backend d'essai) : `NothingPosed` en classique, `static_psk`, `ml_kem` : ancien pair réinscrit sous clé aléatoire ; erreur ordinaire : jamais ; adaptateur monté ; même profil : reçu toujours vieilli ; annulation pendant `up`. Le backend réel ne sera vérifié qu'à la lecture.

## D-146
- **Code.** Sans identité en mémoire, `names_another_identity` (`helios-api/src/routes/network.rs:310`) accepte celle du corps ; `persist_over` garde la valeur du fichier (garde `Unknown`) : ni écrite ni scellée.
- **Atteinte.** `heliosd run` sans identité ne reste pas en marche : `orchestrator/mod.rs:282-292` propage le refus de `connect_with_ipv6` (`data_plane.rs:548`, `wireguard_ready`), `--dev` et maintenance compris. L'identité en service n'est ensuite jamais vidée (`commands.rs:73`, `reload.rs`).
- **Fenêtre.** API et socket locale sont lancées avant (`daemon.rs:467-501`) ; en réel l'écoute TCP échoue sans interface, seule la socket locale (root ou groupe) peut répondre pendant quelques millisecondes. Effet : un `200` trompeur avant l'arrêt ; rien de perdu ni d'ouvert. `clos` : aucun refus ni scellement à ajouter, contrat inchangé.
- **À part (nouvelle fiche possible, faible, `code`).** `daemon.rs:226-229` annonce un démarrage fermé et propose `POST /api/gateway/wireguard-key` : le démon s'arrête, la route est inutilisable ; le message doit nommer le provisionnement local.

## D-147
- **Chemin.** `apply_revocation` (`network.rs:532-577`) puis `aether/src/config.rs:1546-1557` : attente de 2 s déjà faite (`LOCK_WAIT`), puis écriture sans verrou, avec `warning`. Renommage atomique : jamais de fichier tronqué.
- **Voulu.** D-96, NEG §11.2, SRS-ADM-021 et 032, SDD. Refuser en 503 affaiblirait la garantie (un détenteur suspendu bloquerait le retrait, le pair reste admis) : plus dangereux qu'une écriture non ordonnée et signalée. Ce serait une escalade ; ne pas le faire.
- **Perte possible.** (a) Le détenteur réécrit le pair : dit. (b) L'écriture sans verrou écrase celle qu'il a faite entre sa lecture et son renommage (admission, plancher relevé par la CLI ou un commit, autre retrait) : non dit, fenêtre de quelques millisecondes après 2 s de blocage. Démon et commit restent exclus par le verrou mémoire.
- **Sous-cas évitable.** Deux révocations par l'API, verrou tenu ailleurs : elles ne tiennent que `network.read()` (545), lisent le même fichier, et la seconde écriture remet le premier pair ; `applicable_file` peut alors le republier. Les deux répondent succès, avec un avertissement qui accuse le détenteur.
- **Correction la plus sûre.** `apply_revocation` prend `s.network.write()` au lieu de `read()` : les sections d'écriture du démon s'excluent, sans rien refuser ni attendre de plus le détenteur. Aucune suspension ni reprise du verrou sous la garde ; verrou de fichier toujours pris avant.
- **Contrat.** NEG §11.2 et SDD : dire (b), et que les retraits de l'API s'excluent entre eux. Restent sans remède : processus distincts (CLI, scripts), édition à la main.
- **Essais.** Verrou tenu, deux révocations concurrentes : les deux pairs absents du fichier, de la mémoire et des publications (ordre d'arrivée inversé compris, et fichier inapplicable à chaud) ; révocation jamais refusée ; `warning` présent.

## Questions au responsable
Aucune. Seul un refus de révocation (D-147) ou un scellement par `POST /api/network` (D-146) en demanderait une.

## Ordre de correction recommandé
D-147 (petit, échec ouvert étroit), puis D-145 (`controller.rs` et `negotiation.rs`, touchés par D-132 à D-134). D-146 à clore.

## Non vérifié
Rien exécuté. Validation de la clé privée et des adresses d'un profil Orion avant `up` (mesure la portée réelle de D-145) ; comportement du noyau avec deux pairs de mêmes `AllowedIPs` ; ordre d'arrivée des deux publications (D-147) face aux époques d'admission : à couvrir par l'essai.
