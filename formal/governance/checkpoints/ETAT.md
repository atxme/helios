# État courant de la campagne

Point d’entrée d’une nouvelle session. Mis à jour à chaque clôture de batch
et à chaque interruption prévisible. Dernière mise à jour : 2026-12-23 (passe de relecture de Fable, intégration de B19, clôture de B15) ; auparavant 2026-12-21 (clôture de B47), 2026-12-19 (clôture de B61), 2026-12-18 (clôture de B46), 2026-12-16 (clôture de B14), 2026-12-14,
reprise sur l’hôte sans conteneur (`DEC-20`) après la fusion de `main`
(Helios 6.7.14 / Orion 7.7.10).

**Session Fable : commencer par [REPRISE-FABLE.md](REPRISE-FABLE.md)** (travail
fait depuis `4e3ccae4`, vérifications à faire, branches, règle `DEC-22`, point
de reprise).

## Démarrer

```sh
git status -sb && git log --oneline -3
python3 formal/governance/tools-pin/validate_registry.py   # prochain batch éligible
git worktree list && git branch --list 'formal-v5/*' 'fix/formal-*'   # travaux en vol
python3 formal/governance/corrections/check_corrections.py   # état des fiches d'écart
git log --oneline --first-parent docs/verification-formelle-v5..main | head   # main à fusionner ?
```

Si `main` contient des commits absents de la branche dédiée (fusion d’une
branche `fix/formal-<lot>` par le responsable), **commencer par fusionner
`main` dans la branche dédiée** (fusion, jamais rebase), puis appliquer
l’étape « Au retour » de [corrections/METHODE.md](../corrections/METHODE.md).

Lire ensuite ce fichier, **[CORRECTIONS.md](../CORRECTIONS.md)** (section
suivante), le point de reprise du batch en cours ou du dernier
batch clos, puis les `reads` du batch dans `formal/BATCHES.yaml` et sa ligne
dans les conditions de
[l’arbitrage B01](../gov-review/ARBITRAGE-B01.md).

## Reprise sur l’hôte (2026-12-14, `DEC-20`)

- **Plus de conteneur.** La campagne tourne sur l’hôte WSL2 ; outils
  installés par `tools-pin/install-host.sh`, vérifiés par
  `tools-pin/verify-tools-host` et la fumée de B02 rejouée
  ([TOOLS-PIN](../tools-pin/TOOLS-PIN.md), §11). Mémoire 15 Gio : une seule
  exécution lourde à la fois.
- **Rôles** : la session hôte (Claude Opus 5.5) coordonne et classe ;
  implémenteurs et relecteurs Sonnet distincts inchangés. **Fable relit
  l’avancement une fois par semaine**, sans bloquer l’hôte :
  [RELECTURE-HEBDO.md](../gov-review/RELECTURE-HEBDO.md). À chaque clôture
  de batch ou remise de branche `fix/formal-*`, y ajouter une ligne.
- **`main` fusionnée** (`f9d46a90`) : 169 commits depuis `de8aa32c`, sans
  conflit ; tous les validateurs passent. Aucune fiche `corrige` à reprendre.
  Le contrat a bougé (renouvellement sur lien étroit et repli par le port
  public, §12 ; pose du PSK par pair) : tout lot qui ouvre ces zones part de
  la nouvelle base et le note à son point de reprise.
- **B14 et B46 repris en `partial`** : arrêtés le 2026-12-05 sans point de
  reprise. B14 : `SPEC-GATE` accepté ; `PROP-SCHEMA` et `IND-01` refaits, B14 clos le 2026-12-16.
  B46 : aucun livrable commité.
- **Isolement (`DEC-21`)** : rien de la campagne ne fusionne vers `main`
  avant sa fin ; **amendé par `DEC-22` (2026-12-23) pour les corrections** :
  elles partent de `main`, y sont fusionnées, puis `main` revient dans la
  branche dédiée. Jusque-là, les branches `fix/formal-<lot>` partent
  de la branche dédiée et y reviennent ; `main` continue d’y être fusionnée.
  B60a est intégrée ainsi (`1a353976`), puis B60b (`23da95b2`) ; B14 suit la même voie
  (`formal-v5/B14`).
- **Régression après la fusion de `main` (`358d2e44`, 2026-12-16)** : 90 suites
  `test result: ok`, aucune en échec ; `cargo audit` et `cargo deny` (fuzz compris)
  conformes, RUSTSEC-2026-0682 levé par `fips204` 0.5.1. Arrêt à l’audit npm :
  `vite` 8.3.4 (`web`, `apps/orion`) sous GHSA-p4f5-76q4-ffq7 (critique, serveur
  de développement exposé), **aussi sur `main`** (verrous identiques). Les étapes
  suivantes (campagne de provisioning, trousseau éditeur, Orion headless) n’ont
  pas tourné. Correctif attendu sur `main`, puis fusion et régression rejouée.
  **Levé le 2026-12-19** : `vite` 8.3.8 sur `main` (`f848379b`, puis `59179d43`,
  Helios 6.7.16 / Orion 7.7.12, non poussé), fusionné dans la branche dédiée
  (`3be02901`) ; régression complète verte sur `26ed00d1` (code de retour 0,
  `npm audit` propre, 90 suites `ok` : [B61.md](B61.md) §7).
- **En attente côté responsable** : lancer la passe hebdomadaire de Fable
  (file : cette reprise, B60a, B60b, B14, B46, B61, B47).
  ProVerif installé (OCaml 5.4.0), fumée conforme.

## Pour Fable (2026-12-21, clôture de B47)

À relire en priorité, dans [RELECTURE-HEBDO.md](../gov-review/RELECTURE-HEBDO.md)
§4 (ligne B47) et [B47.md](B47.md) :

- **D-58** et **D-59** (`a_classer`) : à classer et à ranger dans un batch `FIX`
  (D-58 : disponibilité seule, hypothèse sur l’horloge du noyau à vérifier ;
  D-59 : correction de contrat proposée).
- **Validateur EXP-01/EXP-02** : recalé par le réexamen de B47 (le point
  « rouge » ci-dessous est levé).
- **`IFC-11.c6` côté Orion** non couvert par B47 (`EXP-03` G-09) ; reprise
  d’`EXP-PLAN` à prévoir avant B49 (taxonomie de trace, Q-01, Q-10, Q-13).
- Revue d’ensemble Opus « avec corrections », une vague unique ; arbitrages
  listés dans B47.md §3.

## Pour Fable (2026-12-19, clôture de B61)

À relire en priorité, dans [RELECTURE-HEBDO.md](../gov-review/RELECTURE-HEBDO.md)
§4 (ligne B61) et [B61.md](B61.md) :

- **Validateur EXP-01/EXP-02 rouge** : `check_exp_0102.py` signale 20 erreurs
  E-08 depuis la fusion de B61 (`42ab5f0e`). Les ancres de ligne du chemin du
  code de B46 ont bougé : EXP-01 CP-04, 05, 08, 09, 10, 11, 12, 13, 15, 16 ;
  EXP-02 CP-02 à 08, 10, 11, 12. Décalages d’EXP-01 : CP-04 831→968, CP-05
  837→974, CP-08 594→603, CP-09 737→777, CP-10 579→625, CP-11 586→617, CP-12
  656→678, CP-13 620→601, CP-15 1247→1255, CP-16 1046→1056. CP-10 et CP-11
  décrivent Orion avant D-56 (référence lue avant `up`), alors qu’elle est
  établie à la pose. À faire : recaler les ancres et réécrire CP-10 et CP-11
  (réexamen des livrables touchés par des corrections, `DEC-16`, `DEC-18`),
  puis relancer le validateur et `import_results.py`.
- **D-57** (`a_classer`) : à classer et à ranger dans un batch `FIX`. Résidu de
  D-17 relevé par la revue d’ensemble : un PSK d’une ancienne admission peut
  rester posé au plan de données d’un pair retiré puis réadmis. B61 a été
  fusionné avec cet Important ouvert (décision de la session hôte, B61.md §4).
- **D-56**, règle « référence établie à la pose » (conception finale, sans
  escalade) ; **D-17**, révocation paresseuse et réécriture du contrat ; **D-12**,
  relecture au commit, révocation non testée.
- **Mineurs reportés** (B61.md §5) et **points signalés au responsable** : ADR-005
  l. 377-378 et l. 816-819 non modifiés ; lecture de « touche un invariant »
  comme « modifie ou relâche ».
- **B47** s’ouvre sur le contrat modifié : ses protocoles (`EXP-01`, `EXP-02`
  de B46) citent la référence de handshake et le rollback à relire.
- **Isolement** : rien n’est parti vers `main` ; seule la mise à jour de
  `vite` y a été faite, par la session hôte, puis fusionnée dans la branche
  dédiée (jamais l’inverse).

## Corrections : à lire avant de reprendre (2026-12-05)

**Nouvelle consigne du responsable (`DEC-19`) : la campagne corrige
désormais elle-même chaque écart**, le contrat s’il est mal formulé, sinon
le code, selon [corrections/METHODE.md](../corrections/METHODE.md) : Fable
classe, un implémenteur corrige, un relecteur distinct valide le classement
puis la correction, sur une branche `fix/formal-<lot>` partie de `main` ;
le responsable fusionne vers `main`. Registre :
[corrections/fixes.yaml](../corrections/fixes.yaml) (55 fiches : 23
fusionnées, 6 closes, 3 classées par le responsable, 23 à classer). Premiers
batches : **B60** (code : D-37, D-41, D-42 décidés par le responsable ;
D-45, D-47, D-52 à classer) et **B61** (contrat : 20 fiches à classer). Ils
sont éligibles dès maintenant, en parallèle de B14 et B46 dans la limite de
4 agents, et précèdent B15 et B16.

### Ce qui a été fait avant, hors campagne

Pendant B10 à B13, le responsable a fait corriger sur `main`, depuis l’hôte,
une grande partie des écarts relevés par `AUD-08` et la fenêtre `ETAT-03`.
Ces corrections sont fusionnées dans la branche dédiée (`de8aa32c`, Helios
6.4.4 / Orion 7.4.3). La campagne n’a rien modifié elle-même. Elles sont
reprises au registre en `fusionne`.

- **Règle du responsable** (`DEC-18`) : un écart se résout. Contrat mal
  formulé → on corrige le contrat ; sinon → on corrige le code.
- **Inventaire** : [CORRECTIONS.md](../CORRECTIONS.md). §2 : écarts corrigés
  (D-01, D-03, D-04, D-09, D-11, D-14, D-15, D-21, D-25, D-27, D-29, D-32,
  D-33, D-35, D-36, D-38, D-39, D-44, D-48 à D-50, D-53, D-54 ; D-06 et D-34
  sans objet). §4 : entrées de `gate.yaml` et des YAML de `SPEC-*` qui les
  citent. Ce qui reste est au registre (`a_classer`, `classe`) et confié
  à B60 et B61.
- **Conséquence pour les lots** : une variante « implémentation »
  (`AUD-GATE` R-G5) qui ne porte qu’un écart corrigé ne décrit plus le Rust.
  Ne pas la modéliser comme comportement du code sans l’avoir réexaminée
  (`DEC-16`, « À réexaminer »). En particulier `AMB-01` L3, `CT-56`,
  `IMP-14` et la liste `rust_divergences` de `gate.yaml`.
- **À arbitrer par Fable à la reprise** (`DEC-18` (3), proposée) : passage
  des livrables à venir à la nouvelle base. Les livrables clos restent des
  constats à `fced071d` et ne sont pas réécrits ; leurs ancres restent
  épinglées.
- **B14 clos le 2026-12-16** ([B14.md](B14.md)) : format des résultats fixé, SG-5 levée, suivi `IND-01` en place (régénérer `tracking.yaml` et `SUIVI.md` à chaque ajout ou retrait d’un `formal/**/*.md`). **B46 clos le 2026-12-18** ([B46.md](B46.md)) : cadre `EXP-PLAN` et protocoles `EXP-01`/`EXP-02` (étiquette `protocole`, verdict `ouverte`) ; réserve transmise à B61 : une référence absente côté Orion et gateway accepte tout handshake antérieur comme preuve (`ETAT-03`, contre-épreuve `CE-04`) ; tout résultat produit sur l’hôte naît `périmé` tant que `TOOLS-PIN` §11 n’épingle pas Python et PyYAML de l’hôte. **B61 clos le 2026-12-19** ([B61.md](B61.md)). **B47 clos le 2026-12-21** ([B47.md](B47.md)) : protocoles `EXP-03`, `EXP-04`, `EXP-05` (`protocole`, `ouverte`) et réexamen d’`EXP-01`/`EXP-02` après B61 ; fiches D-58 (saut d’horloge murale de la gateway) et D-59 (état restauré par le backend) `a_classer`. Prochain batch : B15 selon `validate_registry.py` ; B48 éligible. Historique : `B46` (`EXP-01`, `EXP-02`) conçoit les mesures
  du handshake, la zone la plus changée (référence prise après la pose côté
  gateway, relecture jusqu’à la fin du délai, valeurs brutes côté Orion).
  Reprendre ces lots à la lumière de `CORRECTIONS.md` §2 et §4.
- **Point de reprise** : chaque batch ouvert désormais cite les corrections
  qui touchent ses entrées. Chaque nouveau lot de corrections arrive par une
  nouvelle fusion de `main` et complète `CORRECTIONS.md`.
- **Réserve** : les corrections Helios 6.4.4 / Orion 7.4.3 ont été fusionnées
  sans régression complète (tests ciblés seulement) ; la régression complète
  de B60, partie de `main`, les couvre. Aucune n’est validée sur cible.

## Consignes du responsable de l’environnement (2026-11-28)

- **Pas de push par l’agent.** Le conteneur n’a pas d’accès Git au remote.
  Commits en local seulement ; le responsable pousse lui-même en fin de
  campagne. Ne pas retenter le push.
- **Plusieurs batches par session autorisés** (« commit en local et
  continue »), en dérogation à la règle « une session, un batch ».
- **Reprise le 2026-12-05** : le responsable de l’environnement a demandé de
  continuer. B09 a été exécuté par une session lancée sur l’hôte WSL2, hors
  du conteneur (arrêté depuis le 2026-11-29), avec `python3` 3.12.3 et
  PyYAML 6.0.1 identiques à ceux du conteneur. Ses commits portent l’identité
  Git de l’hôte.
- **Suite dans le conteneur** : le responsable relance une session `claude`
  dans le conteneur pour B10 et les batches suivants. Les worktrees de
  l’hôte sont supprimés ; ceux des agents se créent sous
  `/workspaces/helios-worktrees/<lot>`.
- **Historique réécrit le 2026-12-05** depuis l’hôte (adresse d’auteur des
  commits de B09) : les 21 derniers SHA ont changé. Table de correspondance :
  [REECRITURE-2026-12-05.md](REECRITURE-2026-12-05.md). `B09.md` et les
  livrables `AUD-04`, `AUD-05`, `AUD-06` ont depuis été recalés sur les
  nouveaux SHA (commit `35eedf85`, section « Réécriture de l’historique » de
  `B09.md`) ; seule la table cite encore les anciens.
- **Usage réinitialisé le 2026-12-05** par le responsable de l’environnement,
  après une interruption de B11 par la limite hebdomadaire Sonnet. B11 a
  repris à sa seconde passe de revue.
- **Batches en parallèle autorisés** (2026-12-05) : des batches sans
  dépendance entre eux peuvent tourner en même temps, avec **4 agents actifs au plus**
  (consigne du responsable, plus stricte que les 6 d’`APPROVAL.md`), dont 2
  exécutions lourdes. Chaque batch
  garde son producteur, son relecteur distinct et son worktree.
- Identité Git absente du conteneur : les commits portent
  `Claude Fable 5.2 <noreply@anthropic.com>` (sous-agents :
  `Claude Sonnet 5.5`), posée par variables d’environnement
  `GIT_AUTHOR_*` / `GIT_COMMITTER_*`.

## Batches

| Batch | Tâches | État | Point de reprise |
| --- | --- | --- | --- |
| B01 | `GOV-REVIEW` | clos | [B01.md](B01.md) |
| B02 | `TOOLS-PIN` | clos | [B02.md](B02.md) |
| B03 | `AUD-01` §1 à §10 | clos | [B03.md](B03.md) |
| B04a | `AUD-01` §11 à §15 | clos | [B04a.md](B04a.md) |
| B04b | `AUD-01` §16 à §22 et préambule | clos | [B04b.md](B04b.md) |
| B06 | `AUD-07` | clos | [B06.md](B06.md) |
| B07 | `AUD-08` gateway | clos | [B07.md](B07.md) |
| B08 | `AUD-08` Orion et enrôlement | clos | [B08.md](B08.md) |
| B50 | `CMP-01` | clos, revue spécialisée en attente | [B50.md](B50.md) |
| B05 | `AUD-02`, `AUD-03` | clos | [B05.md](B05.md) |
| B09 | `AUD-04`, `AUD-05`, `AUD-06` | clos | [B09.md](B09.md) |
| B10 | `AUD-09`, `AUD-GATE` | clos | [B10.md](B10.md) |
| B11 | `SPEC-EVENTS`, `SPEC-STATE` | clos | [B11.md](B11.md) |
| B12 | `SPEC-ADVERSARY`, `SPEC-HYPOTHESES` | clos | [B12.md](B12.md) |
| B13 | `SPEC-INTERFACES`, `SPEC-SEMANTICS` | clos | [B13.md](B13.md) |
| B14 | `SPEC-GATE`, `PROP-SCHEMA`, `IND-01` | clos (2026-12-16) ; intégré à la branche dédiée ; SG-5 levée | [B14.md](B14.md) |
| B46 | `EXP-PLAN`, `EXP-01`, `EXP-02` | clos (2026-12-18) ; intégré à la branche dédiée ; protocoles `ouverte`, aucune cible | [B46.md](B46.md) |
| B61 | `FIX-02` : contrat et cinq points de code (D-08, D-12, D-16, D-17, D-56) | clos (2026-12-19) ; intégré à la branche dédiée (`42ab5f0e`) ; D-57 ouverte (`a_classer`) | [B61.md](B61.md) |
| B60a | `FIX-01` : D-41, D-45, D-47, D-52 | clos (2026-12-14) ; intégré à la branche dédiée (`1a353976`) | [B60a.md](B60a.md) |
| B60b | `FIX-01` : D-37, D-42, D-55 | clos (2026-12-15) ; intégré à la branche dédiée (`23da95b2`) | [B60b.md](B60b.md) |
| B47 | `EXP-03` à `EXP-05` (et réexamen d’`EXP-01`/`EXP-02`) | clos (2026-12-21) ; intégré à la branche dédiée ; protocoles `ouverte`, aucune cible ; D-58, D-59 `a_classer` | [B47.md](B47.md) |
| B48 | `EXP-06` à `EXP-09` | éligible | |
| **B62** | `FIX-03` : D-57 cas 1, D-58, D-59, D-61, D-63, D-64, D-67, D-68, D-69, D-71, D-72 | **in_progress** (2026-12-23) ; classement relu ([B62-classement.md](../corrections/reviews/B62-classement.md)) ; **fusionnées sur `main` `475c033c`** (Helios 6.8.2 / Orion 7.8.3, régression complète verte, poussé) : D-59, D-67, D-75, D-57 cas 1 avec D-72 (3) ; **D-63 corrigée et relue, retenue** (branche `fix/formal-D-63`) en attente de la réponse du responsable sur D-74 ; restent D-58, D-72 (1), D-68, D-69, D-64, D-61, D-71 ; D-73 et D-74 à classer ; D-65, D-66, D-70 et D-57 cas 2 chez le responsable (dix questions, [PASSE.md](../gov-review/HEBDO-2026-12-23/PASSE.md) §3) | |
| **B15** | `PROP-FRA`, `PROP-IDE` | **clos** (2026-12-23) : 148 propriétés élémentaires, 44 atteignabilités ; revue d’ensemble approuvée avec réserves ; fusion `7bb73680` | [B15.md](B15.md) |
| B19 | `TAM-00` (noyau Tamarin, Codex) | clos ; relu par Fable le 2026-12-23 (validé avec réserves, [R5-B19.md](../gov-review/HEBDO-2026-12-23/R5-B19.md)) et intégré à la branche dédiée ; aucune obligation prouvée | [B19.md](B19.md) |
| B63 | `EXP-REEX` : rôles et attendus d'`EXP-01` à `EXP-05` à `e53942de` | fait (2026-12-28) ; deux lectures distinctes, « à corriger » puis « à corriger » sur trois points courts, toutes deux suivies ; dernière passe non relue, le relecteur n'en demandant pas d'autre ; aucun essai joué | [exp-reex-2026-12-28.md](../gov-review/exp-reex-2026-12-28.md) |
| B16 et suivants | | non ouverts | |

B04 a été scindé en B04a et B04b. B50 a été avancé (aucune dépendance).

## Résultats à connaître avant de modéliser

Tous sont des constats d’audit par lecture, sans exécution ni backend réel.
Aucun verdict n’a encore été rendu sur une obligation du protocole.

- Index du contrat : 1787 clauses, règles de lecture au
  [README de l’index](../../specification/audit/aud-01/README.md), §0.
- Preuve de handshake (`ETAT-03`) : à `fced071d`, le code comparait deux
  horodatages et lisait la référence avant la pose (`D-01`, `D-03`, `D-33`,
  `D-34`). **Corrigé** depuis (`CORRECTIONS.md`) : référence relevée après
  la prise d’effet de la pose, relecture jusqu’à la fin du délai, valeurs
  brutes côté Orion. La séquence monotone de *watcher* (`D-01` résiduel) est
  retirée du contrat par B61 ; la référence d’Orion est établie à la pose
  (`D-56`) et une référence inconnue fait échouer la preuve.
- Commit et rollback : `D-05`, `D-24` corrigés au contrat par B61 ; `D-25`,
  `D-32`, `D-39` corrigés ; `D-08`, `D-16`, `D-12` corrigés dans le code par B61
  (garde de génération au rollback, expiration appliquée après rollback,
  confiance du client relue au commit).
- Frontière Astra : 9 points de réévaluation de la confiance non spécifiés
  par les textes ([AUD-07](../../specification/audit/aud-07/AUD-07.md), §4).
- Composition : 13 trous dans la chaîne ML-KEM → HKDF → PSK → WireGuard
  ([NOTIONS.md](../../models/composition/cmp-01/NOTIONS.md)).
- Amendements de l’ADR-005 : une disposition du corps v4 n’est en vigueur que
  si un amendement la nomme
  ([AUD-02](../../specification/audit/aud-02/AUD-02.md)).
- Couverture du §17 : 15 propriétés sur 32 portées en entier par une
  obligation, 23 exigences du contrat sans obligation
  ([AUD-03](../../specification/audit/aud-03/AUD-03.md)).
- Contradictions normatives : 58 relevées, dont 6 réelles et 14 incertaines,
  sans arbitrage
  ([AUD-04](../../specification/audit/aud-04/AUD-04.md)).
- Ambiguïtés : 101, dont 5 bloquantes (séquence d’observation, « la pose »,
  « handshake apparu après la pose », « persisté », données protégées au
  premier handshake) ; questions `Q-10` à `Q-18` proposées, non ouvertes
  ([AUD-05](../../specification/audit/aud-05/AUD-05.md)).
- Exigences implicites : 33, dont 4 nécessaires ; `IMP-01` et `IMP-02` sont
  des candidats de contenu pour `H-ETAT03`, pas une décharge
  ([AUD-06](../../specification/audit/aud-06/AUD-06.md)).
- Lectures de travail du référentiel : 20 contradictions, 5 ambiguïtés
  bloquantes et 33 exigences implicites arbitrées, sans verdict ; lire
  [AUD-GATE](../../specification/audit/aud-gate/AUD-GATE.md) et son
  `gate.yaml` avant tout énoncé. Réserve bloquante sur le référentiel de 12
  obligations ([AUD-09](../../specification/audit/aud-09/AUD-09.md)).
  Questions `Q-10` à `Q-19` ouvertes.
- Vocabulaire commun : 156 événements et 82 transitions à déclencheur
  unique, sans atomicité affirmée
  ([SPEC-EVENTS](../../specification/reference/spec-events/SPEC-EVENTS.md),
  [SPEC-STATE](../../specification/reference/spec-state/SPEC-STATE.md)).
  La réserve N-01 de B11 est levée par B13 (104 transitions).
- Adversaire et hypothèses : 67 capacités, 55 profils dont un noyau de 19 ;
  20 hypothèses du catalogue, dont aucune n’est justifiée par une preuve
  importée complète ; 21 candidates ; quatre fiches `H-ETAT03` non
  déchargées
  ([SPEC-ADVERSARY](../../specification/reference/spec-adversary/SPEC-ADVERSARY.md),
  [SPEC-HYPOTHESES](../../specification/reference/spec-hypotheses/SPEC-HYPOTHESES.md)).
  `static_psk` reste sans chemin établi (`NV-01`, `NV-02`).
- Contrats d’interface : 11 contrats, 121 clauses, dont 81 sont des
  suppositions (39 non justifiées, 42 relayées d’un audit) et 4 seulement
  citent le contrat. `IFC-04` existe en trois versions nommées, la permissive
  d’abord ; sous la stricte, `ETAT-03` n’est établie que sous la fiche
  `H-ETAT03`, non déchargée
  ([SPEC-INTERFACES](../../specification/reference/spec-interfaces/SPEC-INTERFACES.md),
  [SPEC-SEMANTICS](../../specification/reference/spec-semantics/SPEC-SEMANTICS.md)).
- Règles de verdict et de lecture : `DEC-11` à `DEC-19`
  ([journal](../DECISIONS.md)).

## Actions en attente côté responsable

**Passe de Fable du 2026-12-23** : huit questions au responsable (la huitième : D-65, durée de 825 jours contre les feuilles émises jusqu’à 3650 jours) dans
[PASSE.md](../gov-review/HEBDO-2026-12-23/PASSE.md), §3 (D-57 cas 2, portée de
`DEC-22`, D-66, D-63 registre supprimé, D-70, slot vide au plancher `ml_kem`,
essai Windows avant de déployer Orion 7.8.0).

1. Pousser `main` puis la branche dédiée (fusions `de8aa32c` et précédente
   faites depuis l’hôte, non poussées). Fusionner vers `main`, par
   `python3 scripts/version.py merge <branche>`, chaque branche
   `fix/formal-<lot>` remise par B60 ou B61 (la campagne inscrit ici la
   branche et son point de reprise).
2. `git push origin docs/verification-formelle-v5` (annoncé depuis l’hôte
   le 2026-12-05 après réécriture ; les commits de B10 sont locaux). L’hôte a les droits d’écriture depuis le 2026-11-28 ; le
   conteneur n’a toujours pas d’accès au remote.
3. Empreinte de l’image du conteneur : relevée sur l’hôte le 2026-12-05
   ([B09.md](B09.md), *Relevé sur l’hôte*), à reporter dans `TOOLS-PIN.md`.
4. PDF des sources ePrint et extracteur de texte PDF pour `CMP-02`
   ([B50.md](B50.md)).
5. Confirmer ou réécrire l’identité d’auteur des commits avant publication.
