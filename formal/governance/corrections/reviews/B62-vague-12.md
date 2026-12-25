# B62, vague 12 : relectures de D-117, D-118, D-122 et D-129

Date : 2026-12-25. Coordinateur : Fable. Lots écrits par des implémenteurs et
relus par des agents distincts, sur `fix/formal-D-117`, `fix/formal-D-122` et
`fix/formal-D-118-msg`. Ce fichier résume les verdicts et sert de source aux
fiches D-140 et D-141. Régression complète sur `main` `513f58f6` : 32 étapes,
code de retour 0.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-117` | D-117, D-118 | approuvé avec réserves ; ronde 2 relue par un second agent, en lecture seule : approuvé avec réserves (mineures) |
| `fix/formal-D-122` | D-122, D-129 | approuvé avec réserves (mineures) |
| `fix/formal-D-118-msg` | D-118 | deux retouches mineures demandées par la seconde relecture, écrites par le coordinateur, non relues |

## D-117 et D-118

- Les clés WireGuard sont ramenées au base64 standard des 32 octets à la
  désérialisation et dans les lectures du TOML brut ; la table scellée des
  PSK statiques est relue sous cette forme. Aucun format sur disque ne change.
- Reproduit avant correction : une table scellée sous l'écriture hexadécimale
  perdait son pair (PSK absent, purge sans effet) ; un même pair sous les deux
  écritures était accepté ; avec TPM, une clé privée hexadécimale donnait une
  identité absente.
- Important de la relecture, reproduit par un essai sur la route : un
  `POST /api/network` portant une autre `wg_private_key` rendait 200 et, en
  `--dev`, écrivait cette clé dans le fichier. Corrigé en ronde 2 : `409`
  avant toute écriture, comparaison sur les octets ; clé absente, vide ou
  identique : acceptée ; premier provisionnement possible.
- Seconde relecture (lecture seule) : aucun script, aucune procédure
  documentée du dépôt ne poste une autre clé sur cette route ; console web et
  Orion ne font que des lectures. Le message du 409 dit aussi quoi faire sans
  TPM (retouche du coordinateur).
- Compatibilité : un parc en base64 ne voit ni réécriture, ni re-scellement,
  ni pair reposé. Retour à un binaire antérieur : confirmé dangereux dans les
  deux sens quand le fichier et la table ne portent pas la même écriture
  d'une clé (l'ancien binaire poserait le pair sans PSK) ; pas de parade
  complète dans ce lot. Avertissements de déploiement dans `CORRECTIONS.md`.
- Mutations : 11 sur 12 ; la survivante est sans effet observable.
- Restes mis en fiche : D-140 (identité en clair effacée du fichier par
  `POST /api/network`, antérieur, confirmé par essai sur le fichier), D-141
  (pair bloqué pour PSK hors forme visible dans le journal seulement).
- Non vérifié : noyau et TPM matériels ; retour arrière avec un ancien
  binaire (lecture seule) ; mise à jour d'un parc de bout en bout.

## D-122 et D-129

- D-122 : la bibliothèque `defguard_wireguard_rs` 0.12.6 journalise à `trace`
  les réponses netlink brutes, clés comprises (`netlink.rs:195`) ; cette
  cible est plafonnée à `debug` dans `heliosd` et dans Orion (fenêtre, moteur,
  mode sans interface). Aucun contournement trouvé ; rien d'autre n'est
  réduit ; toutes les mutations détectées.
- Sous Windows, le pilote `wireguard-nt` journalise sous une autre cible,
  hors du plafond ; son contenu n'a pas pu être vérifié (binaire).
- D-129 : l'essai « un 409 ne marque aucun PSK » échoue sous la mutation ; la
  limite de la fenêtre de démarrage est écrite au §11.1, précisée après
  relecture (l'ancien PSK n'est repris que s'il était dans le fichier chargé
  ou encore dans la table).
- À signaler au responsable, non modifié : `docs/engineering/RTM.md` ligne 392
  (SRS-SEC-008) pourrait citer les essais de journal.
- Non vérifié : compilation Windows et macOS ; une écriture netlink refusée
  portant une vraie clé.

## Conflit de fusion

Les deux lots ajoutaient des essais au même endroit de
`crates/helios-api/src/routes/tests.rs` ; les deux blocs sont gardés.
