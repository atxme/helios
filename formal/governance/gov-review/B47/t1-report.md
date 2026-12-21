# B47 tâche 1 : rapport du réexamen d'EXP-01 et EXP-02

Statut : DONE_WITH_CONCERNS. Commit : `7669f0ac` sur `formal-v5/B47` (base `66eac551`). Aucune mesure, aucun build, aucun réseau. Écritures : `formal/validation/exp-01/` et `exp-02/` seulement (plus scratch sous `~/.cache/helios-formal/b47/`).

## 1. Chemin du code

### EXP-01 (anciennes ancres, puis nouvelles)

Recalées sans changement de rôle : CP-01 283, CP-02 364, CP-03 378, CP-06 58, CP-07 275, CP-14 364 (inchangées) ; CP-09 737 -> 777 ; CP-13 620 -> 601 ; CP-15 1247 -> 1268 ; CP-16 1046 -> 1056 (rôle précisé : fondement de « aucun handshake »).

Recalées et rôle réécrit :
- CP-04 831 -> 968 : `install_candidate` passe d'abord la garde de propriété du slot (génération réservée et transaction propriétaire, D-08).
- CP-05 837 -> 974 : lecture par `observe_handshake` ; `Ok(None)` = aucun handshake enregistré ; une lecture en échec refuse la négociation et défait la pose (nouveau).
- CP-08 594 -> 603 : même test, dit inchangé côté gateway par D-56.
- CP-10 579 -> 625, symbole `let reference =` -> `let reference = backend.take_pose_reference()` : n'est plus une lecture « avant `up` ». Prise unique, après `up`, de ce que la pose a enregistré (`Unknown`, `Never`, `At`). Plus d'étape `reference.is_none_or`.
- CP-11 586 -> 617 : `up` enregistre `Never` entre `configure_interface` et `configure_peer_routing` ; `candidate_going_up` levé avant.
- CP-12 656 -> 678 : preuve = `Never` (toute valeur non nulle) ou `At` (strictement supérieure) ; `Unknown` échoue aussitôt sans lecture (l. 683) ; ancienne ligne `reference.is_none_or` (l. 664) retirée.

Ajoutées : CP-17 (gateway, `protocol.rs` 688, relecture de confiance au commit, D-12), CP-18 (`pose_and_await_proof` 607), CP-19 (`wireguard.rs` 1069, enregistrement de `Never` par `up`), CP-20 (`wireguard.rs` 1285, `take_pose_reference`, `down` l'oublie l. 1140), CP-21 (`backend/mod.rs` 156, défaut `Unknown` fail-closed), CP-22 (`slot_renewal.rs` 213, `rekey_and_await_proof`).
Retirées : aucune ; l'étape « référence lue avant up, None si pair non fixé » est réécrite, pas supprimée.
Sources tierces ajoutées : TPR-08 (`netlink.rs` l. 223, `create_interface` tolère `FileAlreadyExists` : la variante (c) est atteignable), TPR-09 (`netlink.rs` l. 418, `delete_peer`, base du renouvellement Linux). SHA-256 relus : inchangés.

### EXP-02

CP-02 837 -> 974 ; CP-03 594 -> 603 ; CP-04 737 -> 777 ; CP-05 579 -> 625 (même réécriture que CP-10 d'EXP-01) ; CP-06 586 -> 617 ; CP-07 656 -> 678 ; CP-08 620 -> 601 ; CP-09 364 ; CP-10 1046 -> 1056 ; CP-11 314 -> 324 (`replace_peer_on_adapter`, enregistre `Never` ensuite l. 1188) ; CP-12 1247 -> 1268. Ajoutées : CP-13 (D-12, 688), CP-14 (607), CP-15 (1069, `Never` après `set_config`/REPLACE_PEERS), CP-16 (1285), CP-17 (`mod.rs` 156), CP-18 (`slot_renewal.rs` 213). Commentaires de `wireguard.rs` cités : l. 320 et 1064-1068 (au lieu de l. 310).

Références numériques corrigées dans les notes et le texte : LQ-0x-02/03/05 (l. 606 -> 587, 606-620 -> 587-601, 737 -> 777), CV-01 (1247 -> 1268), Q-04 (837 -> 974), Q-06 (565-574 -> 583-585, commentaire de `protocol.rs`), `.md` §1 et §3.

## 2. Protocole, contrat d'observation, contre-épreuves

- Q-10 (EXP-01) et Q-13 (EXP-02) : gardées comme grandeurs, rôle changé. Elles donnent l'ancienne valeur de la série juste avant `up`, que le code ne doit pas laisser passer pour preuve ; la référence du code (`Never`/`Unknown`) n'est ni lue sur le noyau ni journalisée. Manques G-05 (EXP-01) et G-07 (EXP-02).
- S-03 : variante (c) réécrite (le noyau publie une valeur non nulle avant la pose, plus de « référence None »). Attendu du code corrigé, écrit avant exécution : `Never` dans les trois variantes ; série INS-02/INS-09 en remise à zéro ou sans valeur après l'appel de pose, puis valeur seulement après un message 1 postérieur.
- S-06 : ajout du refus possible par D-12 (journal « the client's trust no longer holds at the commit »), pas de LQ de commit dans ce cas.
- CR-04 réécrit (plus de « au-dessus de Q-10 ») ; CR-01 d'EXP-02 précisé ; `qualification` : un refus D-12 écarte l'essai de la population nominale.
- PC-08 ajoutée aux deux lots : configuration figée pendant l'essai à cause de D-57 (voir §3).
- CE-04 : écrite comme attendu du code corrigé, sans le déclarer observé. Trois issues : (1) échec après 45 s, sans confirmation ni commit, série remise à zéro (attendu) ; (2) échec en moins d'une seconde = référence `Unknown` (échec fermé, non attendu) ; (3) confirmation sur la valeur antérieure = la prémisse « un pair recréé n'a aucun handshake » est fausse sur la cible, le code corrigé échoue la contre-épreuve. La mention « écart attendu du code actuel » est retirée.
- CE-02 d'EXP-02, branche 1 : l'ancien attendu (« Orion échouerait après 45 s avec une session conservée ») était faux avec la référence `Never` ; remplacé par « Orion confirmerait sur la valeur antérieure ». La branche suppose une mutation du code ou un pilote qui conserve la session : dit non établi.
- CE-01, CE-02 d'EXP-01, CE-03 : inchangées (CE-02 d'EXP-01 vise toujours la fenêtre D-03 de la gateway).
- D-08, D-16, D-17 : les protocoles ne les citent pas et ne mesurent aucun rollback ; dit en Limites et en « reste ouvert ». D-12 est dans S-06 et CP-17/CP-13.

## 3. Réserves levées et gardées

Levées (avec fiche et commits) : « référence absente prise pour preuve » côté Orion, CE-04 de B46 (D-56, commits `19c7dca0`, `b12dcbca`, `22808aa7`, fusion `42ab5f0e`) ; le *watcher* de §11.2 (reste de D-01, retiré du contrat par B61).
Gardées : prémisse noyau/pilote (TP-04, TP-05 non lus) ; D-56 non validée sur cible, CI Windows non lancée ; écart de référentiel IFC-04.c7/c12 (`sync_peers`, et c7 dit encore que la référence est lue avant la dérivation du PSK et qu'Orion prend la sienne avant `backend.up`) ; aucune trace, instruments INS-02/INS-09 à écrire.
D-57 : touche l'observation (un PSK d'une ancienne admission sur un pair réadmis fausserait la comparaison d'empreintes de S-06 et le slot lu par INS-03). Traitée par PC-08 plus une ligne de Limites, pas par une grandeur. Raison : seul un essai pendant une publication retirant/réadmettant le pair est concerné.

## 4. `batch` et `repo_sha`

- `repo_sha` : `66eac551d6ee4f4933dc7bbb74f1e8fdbccaa7d3` (tête de la branche à l'ouverture, avant mon commit) dans `.md`, `result-*`, `baseline` des `exp-0x.yaml`, `model.revision`.
- `batch` : reste `B46`. Raison : `RESULT-HEADER.md` et `PROP-SCHEMA` définissent `batch` comme l'identifiant du batch du livrable, `repo_sha` comme la révision de lecture des entrées ; le livrable reste celui de B46 (tâche du registre), le réexamen se lit dans `repo_sha`, les entrées et le paragraphe « Réexamen de B47 » des `.md`. Le validateur impose `B46` (E-01, E-15, E-14) : passer à `B47` aurait exigé un changement de règle. `producer` : « Claude Sonnet 5.5 (B46, EXP-0x ; réexamen B47) ». À Fable de trancher si elle préfère `B47`.
- Entrées : 26 (EXP-01) et 24 (EXP-02), blobs courants ; ajoutées en fin de liste (pour ne pas décaler les cas invalides à index) : `fixes.yaml`, `B61.md`, `NEGOCIATION-DE-CLE-V5.md`, `backend/mod.rs`, `slot_renewal.rs`. `reviewer: à désigner`, `label`, `verdict` inchangés.

## 5. Validateur

Aucune règle de `check_exp_0102.py` modifiée (fichier non touché). Seuls des fixtures ont suivi les nouvelles données, sans changer ce qu'ils testent : `INV-127` (EXP-01) et `INV-131` (EXP-02) basculent aussi les nouveaux CP d'Orion côté gateway ; `INV-75`, `INV-169`, `INV-200` (EXP-01) et `INV-79`, `INV-173`, `INV-204` (EXP-02) portent le nouveau blob de `TASK-REGISTRY.yaml`. Pas de nouveau cas, donc pas de mutation du validateur rejouée (score de B46 repris : 549 mutants, 531 tués ; dit dans §7 des `.md`). Auto-contrôle des 404 cas : passe.

## 6. Contrôles

`python3 -I` de tous les `check_*.py` et de `validate_registry.py` : `errors: 0`, sauf `check_ind01.py` (2 erreurs de régénération avant import, `errors: 0` après `import_results.py` ; `tracking.yaml` et `SUIVI.md` restaurés par `git checkout`, non commités). `check_exp_0102.py` : `errors: 0`, aucune note E-14. `__pycache__` supprimés, `git status` propre. Aucun `/home/` ni `TODO` ajouté.

## 7. Écarts hors périmètre (à traiter par le coordinateur)

EXP-PLAN (non modifié) :
- `exp-plan.yaml` Q-10 (« relevée juste avant backend.up (negotiation.rs l. 579) ») et Q-13 (« comme Q-10 ») ; `EXP-PLAN.md` ligne « Côté Orion » (« la référence est lue juste avant `backend.up` ») : périmés depuis D-56.
- `EXP-PLAN.md` ligne « Référence côté gateway » cite `transaction.rs` l. 837-857 (maintenant ~974), « Relecture » cite `protocol.rs` l. 570-610 (maintenant ~583-640) et « Comparaison » parle encore d'un *watcher* ; le plan dit aussi que les deux plateformes ne réinitialisent pas la session « par la même primitive » (toujours vrai pour les primitives, mais plus décisif depuis que les deux enregistrent `Never`).
- `exp-plan.yaml` `pose_orion` Linux : « la session est réinitialisée » est affirmé sans source noyau.
Référentiel : `interfaces.yaml` IFC-04.c7 (référence gateway « avant la dérivation du PSK », Orion « avant `backend.up` sans lecture de valeur (D-34) »), c12 (`sync_peers`).
Code : le message d'échec de `pose_and_await_proof` (`negotiation.rs`) dit « within 45 s » même pour l'échec immédiat sur référence `Unknown` (message trompeur, mineur) ; le défaut `take_pose_reference` documente « a backend that updates the peer in place records a live reading inside the pose call » alors qu'aucun backend du dépôt ne le fait.
Contrat : rien d'incohérent trouvé avec le protocole dans §11.2 (« Règle de l'état initial », l. 1692-1715), qui dit exactement ce que le code fait ; la prémisse du pair recréé y est affirmée comme un fait, alors que le noyau et le pilote ne sont pas lus (le contrat devrait le dire hypothèse, à la discrétion du propriétaire).

## Fix round 1

Commit unique, sur `formal-v5/B47`, après `7669f0ac` (texte seulement, aucune règle du validateur).
- I-1 : CE-04 des deux lots (`.yaml` et `.md`) dit désormais sa portée : elle éprouve la prémisse noyau/pilote (un pair recréé n'a aucun handshake), non la logique de preuve d'Orion ; une régression du code (référence `Unknown` acceptée, référence lue avant la pose) ne change aucune sortie observable. Les gardes de D-56 sont les tests unitaires de la fiche, nommés : `a_prior_handshake_on_an_up_interface_does_not_prove_the_pose`, `an_unknown_reference_fails_the_proof`, `the_wait_refuses_an_unknown_reference_whatever_the_handshake`, `a_re_registration_records_a_never_reference`, `a_re_registered_peer_proves_only_a_handshake_after_the_rekey`. CP-19/CP-15 : « prémisse éprouvée par CE-04 ».
- m-1 : réserve du *watcher* : fiche D-01 (fusionnée en `42ab5f0e`) et commit `2731f505` cités (EXP-01.md §3.2).
- m-2 : les 8 commits de D-56 cités : code d'Orion `19c7dca0`, `b12dcbca`, `22808aa7` ; contrat `9b3593e0`, `208e772b`, `27e6b594`, `1d6371b0`, `fcd55d2f` ; fusion `42ab5f0e` (`open` des `.yaml`, §3.2 et §6 des `.md`).
- m-3 : G-05 (EXP-01) et G-07 (EXP-02) disent que `OrionPoseReferenceTaken` est un nom hérité d'EXP-PLAN et d'`events.yaml`, qui date ici la valeur de série d'avant la pose ; non renommé.
- m-4 : CE-02 d'EXP-02, branche 1 : le texte de B46 est requalifié (il supposait qu'une ancienne valeur serait refusée comme référence ; avec `Never` elle est acceptée), au lieu de « référence lue avant la pose ».
- m-5 : CE-02 d'EXP-01 : « pour éprouver la correction de D-03 (fenêtre de l'ancien PSK, corrigée hors campagne sur main) ».
- Blobs des entrées recalculés (`hdr2.py`) après modification des `.yaml`.

Commandes : `python3 -I formal/validation/exp-01/check_exp_0102.py` -> `errors: 0` ; boucle `check_*.py` + `validate_registry.py` -> tous `errors: 0` sauf `check_ind01.py` (`errors: 2` avant import, `errors: 0` après `import_results.py` ; fichiers ind-01 restaurés par `git checkout`) ; `__pycache__` supprimés.
