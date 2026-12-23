# Relecture du classement des fiches D-73, D-76 à D-78, D-81, D-83 à D-87

Date : 2026-12-23. Relecteur : agent Claude Sonnet distinct de Fable, lecture
seule sur `main` `536a5687` (état local, avant régression), rien compilé ni
exécuté. Chaque constat a été vérifié sur le code avant le classement.

| Ordre | Fiche | Constat sur le code | Classement retenu | Proposition de Fable | Gravité |
|---|---|---|---|---|---|
| 1 | D-81 | confirmé (`helios-api/src/routes/network.rs` 236-250 persiste avant d’envoyer) | `escalade` | d’accord | élevée |
| 2 | D-76 | partiel : (1) et (3) confirmés ; (2) plus grave, la CLI ne purge pas non plus en production | `code`, avec réserve | d’accord, réserves | moyenne |
| 3 | D-78 | confirmé (`transaction.rs` 527-545) | `escalade` | d’accord | moyenne à élevée |
| 4 | D-73 | confirmé (`orchestrator/data_plane.rs` 352 et 407) | `code+contrat` | Fable proposait `code` | moyenne à faible |
| 5 | D-77 | confirmé ; le point (2) échoue ouvert, pas fermé | (1) `contrat`, (2) `code` | Fable proposait `contrat` seul | faible |
| 6 | D-84 | confirmé (`transaction.rs` 221-226) | `code+contrat` | Fable proposait `code` | faible |
| 7 | D-83 | confirmé (`orchestrator/observation.rs` 72-76) | `code`, sous conditions | d’accord, réserves | faible |
| 8 | D-87 | confirmé (`transaction.rs` 1105-1129, 1244-1250) | `code` | d’accord | faible |
| 9 | D-85 | partiel : la sonde est refaite avant chaque lancement, pas avant les retraits ni les `pkill` | `code` | d’accord | faible (banc) |
| 10 | D-86 | (1) confirmé ; (2) sans objet depuis D-64 | `contrat` | d’accord | faible |

## Réserves à porter dans les corrections

- **D-76.** La fiche disait que la CLI purge la table scellée : en production
  `commands/peer.rs` lit l’identité dans `network.toml`, vide quand elle est
  scellée, et la purge est sautée sans message. La purge doit se faire dans le
  démon, qui détient l’identité. Sous-cas à ne pas traiter sans annonce :
  AJOUTER des épingles compte comme changement d’identité (§11.1) ; purger
  alors détruit sans retour le PSK statique d’un parc ancien sans épingles.
  Purger au retrait dans tous les cas ; au changement d’identité, seulement si
  c’est journalisé et annoncé, sinon escalader ce sous-cas.
- **D-73.** Mémoire = PSK précédent, pas « aucun » (une baseline statique
  serait perdue). La règle ne vaut que pour la restauration : un `release` qui
  échoue garde le PSK committé. Refuser la repose pendant `preparing` serait un
  changement d’architecture.
- **D-77 (2).** Si une publication B est en file et que l’opérateur revient à A
  (égale à `running`), A est ignorée puis B s’applique : un pair ajouté par B
  reste admis alors que le fichier l’a retiré. Comparer aussi à la dernière
  configuration envoyée.
- **D-83.** Reprendre telle quelle la mesure de D-58 affaiblirait la porte
  `Up` : à la première observation un vieux handshake aurait un âge nul ; après
  une veille `Instant` n’a pas avancé. Conditions : première observation jugée
  à l’horloge murale seule ; temps depuis un changement réellement observé, en
  `CLOCK_BOOTTIME` ; recul d’horloge sans changement observé = périmé. Pas de
  fail-open en production (`aether/src/config.rs` fixe `FailClosed`).
- **D-84.** Lire `CLOCK_BOOTTIME` ET garder le maximum avec l’horloge murale :
  remplacer le mural affaiblirait la borne (pause d’hyperviseur). Le texte doit
  alors admettre le maximum. Orion a le même motif
  (`orion-core/src/backend/renewal.rs` 44-45) : à étendre ou à ficher.
- **D-85.** Sonder avant chaque retrait de table et avant chaque `pkill`.
- **D-87.** Déplacer aussi le journal « reclaiming », écrit avant l’effacement.

Aucun doublon entre ces fiches. Aucune autre escalade que D-78, D-81 et le
sous-cas de D-76 : les autres corrections font respecter les invariants sans
les modifier.
