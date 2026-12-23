# B62 : relecture du classement de D-88 à D-94

Date : 2026-12-23. Classement proposé par Fable, relu par un agent distinct en
lecture seule sur `main` `9b32a15a` (rien compilé ni exécuté).

| Fiche | Verdict | Disposition retenue |
|---|---|---|
| D-88 | confirmé, moyen corrigé | `code` |
| D-89 | confirmé, partiel | `code` |
| D-90 | confirmé | `contrat` |
| D-91 | confirmé, sous conditions | `code+contrat` |
| D-92 | confirmé, plus grave | `code` |
| D-93 | à scinder | (2) `code` avec D-91 ; (1) et (3) `escalade` |
| D-94 | confirmé, plus large | `code+contrat` (et non `escalade`) |

Ordre conseillé : D-94, D-91, D-92, D-93 (2), D-89, D-88, D-90.

## Conditions et corrections

- **D-88.** La piste Windows du classement était fausse :
  `QueryUnbiasedInterruptTime` exclut la veille. `Instant` lit
  `QueryPerformanceCounter`, qui la compterait ; sous macOS `Instant` l'exclut.
  Rien de cela n'est vérifié ici (de mémoire). Conditions : garder le maximum
  avec l'horloge murale ; horloge illisible = règle actuelle, journalisée ;
  source injectable en test.
- **D-89.** Un consommateur oublié : `tools/helios/src/main.rs` (vers 434)
  recalcule aussi la fraîcheur. Condition : champ de verdict additif et
  facultatif dans l'API d'administration, sans changer le sens de
  `last_handshake_age_seconds`.
- **D-90.** Dire « depuis l'acceptation du flux » et que `expires_in_secs`
  annoncé est une borne haute.
- **D-91.** Le compteur d'écritures ferme les trois cas (candidat reposé,
  commit annulé, PSK relâché reposé), pas « confirm après restauration
  refusée » (limite laissée au §11.3). Il ouvrirait un cas : un PSK statique
  changé par l'opérateur dans le fichier, perdu si une écriture négociée
  s'intercale. Conditions : `LoadNetworkConfig` porte les PSK fournis par la
  source ; compteur distinct des époques ; avancé à toute modification de la
  mémoire, restauration refusée comprise ; instantané pris sous le même verrou
  que la copie ; tests des trois cas et du changement par l'opérateur.
- **D-92.** Avec une identité en clair, `save()` refuse toujours : la
  révocation par la CLI est impossible (et `peer add` aussi), le pair reste
  admis. Ordre sûr : enregistrer, puis purger. Conditions : refuser avant tout
  effet si l'enregistrement effacerait les `preshared_key` d'autres pairs ;
  purge échouée après enregistrement = pair retiré, message explicite, code de
  sortie non nul ; une erreur de table n'empêche jamais la révocation.
- **D-93.** (2), PSK fourni avec la nouvelle identité : message interne, ni fil
  ni disque, donc `code`, traité avec D-91 ; le PSK fourni n'est gardé que s'il
  diffère de celui de la configuration courante. (1) ajout d'épingles et (3)
  format de la table scellée : `escalade`.
- **D-94.** Scénario confirmé : le commit persiste tout `running` sous le seul
  verrou de `network` pendant que l'orchestrateur synchronise le plan de
  données. Deux issues : réadmission par le veilleur, ou retour du pair retiré
  au redémarrage. Atteignable sans attaquant, rare (relèvement réel de plancher
  pendant la synchronisation). Correction locale : sous le même verrou, éditer
  le document sur disque pour le seul plancher du pair, comme
  `migrate_legacy_classic_floor`. Conditions : pas de `load` puis
  `save_redacted` ; pair absent du fichier = commit refusé ; fichier illisible
  ou écriture refusée = commit refusé, plancher en mémoire restauré ; tests des
  deux issues. Cas miroir ouvert en D-95.

## Non vérifié

Aucun essai. Comportement de `Instant` sous Windows et macOS ; `static_psk.rs`
non relu pour D-93 (3) ; comportement d'Orion envers un plancher `static_psk`.
