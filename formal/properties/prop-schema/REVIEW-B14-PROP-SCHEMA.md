---
task: PROP-SCHEMA
batch: B14
reviewed_commit: 099bf00d
method: >-
  Relecteur distinct du producteur, lecture seule. Rejeu de check_prop_schema.py, de validate_registry.py et de tous les
  check_*.py ; 44 mutations de check_prop_schema.py sur copie hors dépôt (scratch ~/.cache/helios-formal/b14/review-scratch/,
  PROP_SCHEMA_ROOT pointant le worktree) ; sondes directes de validate_result sur des documents forgés ; deux mutations
  du registre (copie) pour le contrôle DEC-09 ; contrôle des blobs d'entrée par git rev-parse contre 33759479 ; lecture
  de schema.yaml, mutation-lot.yaml, PROP-SCHEMA.md et du diff ; vérification des quatre arbitrages du coordinateur.
  Aucun cargo, aucun réseau, aucun outil de preuve.
verdict: accepté avec réserves
verdict_premiere_passe: accepté sous corrections listées
reviewed_commit_seconde_passe: 07eb72d2
---

# REVIEW-B14 : PROP-SCHEMA

Aucun P0. Deux P1 : le contrôle machine de l'objection non résolue (DEC-13) et celui de l'héritage des hypothèses (DEC-12) se
contournent par omission d'un champ. Le reste du livrable est conforme : exigences 1 à 13 du brief couvertes, sources citées,
aucun verdict réel rendu, rattachements mutation vers lot marqués « proposé », comptage DEC-09 explicitement dit hors couverture
de preuve, périmètre d'écriture respecté, aucun `/home/`, aucun `TODO`.

## 1. Commandes et sorties

```text
$ python3 -I formal/properties/prop-schema/check_prop_schema.py
legacy headers: 23/23 valid under the extended format ; 10 review reports out of scope ; 5 headers not parsable as YAML (not modified here)
rules=51 cases=76 examples=8 mutations=7
errors: 0                                            (code de retour 0)

$ python3 -I formal/governance/tools-pin/validate_registry.py
tasks=113 batches=60 errors=0
DEC-09: 51 obligations, 112 (obligation, nature) pairs, 112 carried by a task of the matching method family; this count is not a proof coverage (arbitrage B01 N9)

$ for f in $(find formal -name 'check_*.py'); do python3 -I $f; done      # aucun échec (dont aud-07/check_anchors.py)
$ git diff --stat 33759479 HEAD   # 14 fichiers : formal/properties/prop-schema/** et validate_registry.py seulement
$ grep -rn "/home/" ... ; grep -rn TODO ...                                 # vide
```

Les 18 empreintes d'entrée de l'en-tête de PROP-SCHEMA.md égalent `git rev-parse 33759479:<chemin>`. Le champ d'écriture est respecté
(ni `docs/`, ni `AGENTS.md`, ni `TASK-REGISTRY.yaml`, ni `BATCHES.yaml`, ni `RESULT-HEADER.md`).

## 2. Constats

### P0

Aucun.

### P1

**P1-1. Objection P0/P1 ouverte contournable par la portée** (`check_prop_schema.py` l. 366-375, DEC-13, brief 9). Le périmètre
d'une objection n'est interprété que s'il vaut exactement `"result"` ou une liste d'identifiants de composantes. Une portée absente,
`[]` ou toute autre chaîne (`"autre"`) donne `targets = []` sans constat. Sonde : `result-established.yaml` avec
`objections: [{id: O1, severity: P1, status: open, author: x}]` est **accepté** (idem avec `scope: []` et `scope: "autre"`).
Une objection P1 ouverte coexiste donc avec « établie ». Correction : exiger `scope` dans `result` ou une liste non vide de
composantes existantes, sinon constat `O-01` ; ajouter les trois cas invalides.

**P1-2. Héritage des hypothèses transitives non vérifié contre le référentiel** (l. 191-193, 319-322, 346-348 ; règles I-05 et I-06 ;
DEC-12, brief 5). Le script compare le résultat et les composantes à `transitive_hypotheses`, liste **déclarée par la fiche d'import
elle-même**, et non aux `hypotheses` de la clause dans `interfaces.yaml` (que `load_reference` charge pourtant, `ref["clauses"][c]["hypotheses"]`).
Sonde : import de `IFC-05.c6` (clause « écrite dans le texte », hypothèse réelle `HYP-05`) dans un résultat établi, avec
`transitive_hypotheses: []` et `hypotheses_status: []` : **accepté** (seul `contract_variant` doit être rempli, voir P3-3). Un producteur
qui oublie l'hypothèse la fait disparaître du résultat sans que la règle « hypothèse non héritée » s'applique. Correction : exiger que
`transitive_hypotheses` contienne au moins les `hypotheses` de la clause (et du contrat : `contracts[].hypotheses`) et qu'elles soient héritées.

### P2

**P2-1. Décharge croisée indirecte non détectée** (l. 186-190 contre 298-311, règle I-09, brief 5 « aucune décharge croisée »). L'état d'une
hypothèse du résultat n'est pas comparé à l'état porté par `hypotheses_status` de l'import. Sonde : dans `result-import-ifc04.yaml`,
passer `HYP-18` de « mesure sur cible requise » à « écrite dans le texte » côté résultat est **accepté**. Correction : état du résultat
au plus favorable égal à l'état de l'import, sinon constat `I-09`.

**P2-2. Branche portée par composante de O-01 sans cas invalide.** Mutation « targets ignorées » (l. 373) : 0 erreur. Aucun cas ne
couvre une objection ouverte visant une composante établie dans un résultat non établi. Ajouter ce cas.

**P2-3. Chemin `allow_example=False` jamais exercé** (l. 242, règle H-04 ; `main` appelle `validate_result(doc, ref)` avec la valeur
par défaut `True`). C'est l'appel que fera `IND-01` ; la mutation « exemple importable » survit. Ajouter un cas rejeté avec `allow_example=False`
(champ `allow_example` dans la table des cas).

**P2-4. Preuves de robustesse et branches creuses non couvertes** : mutation du gestionnaire d'exception (l. 226, réserve B12 N-4)
survit : aucun cas de document mal formé ; l'argument de circularité de la clause importée (l. 463-465) survit ; `custom_description` (l. 438)
survit. Les sondes manuelles (types incohérents sur douze clés) ne plantent pas, mais rien ne le protège en régression. Ajouter les cas.

**P2-5. Une seule couverture par règle** : « le script échoue si une règle machine n'a aucun cas » (§11) est vrai, mais un cas par règle
laisse les six survivants ci-dessus. Le §11 ne doit pas être lu comme une couverture de branches ; l'écrire.

### P3

**P3-1.** `P-01` second alinéa (l. 294) : étiquette « protocole » avec verdict établi sur un livrable non `EXP-` n'est jamais testée (mutation survivante, redondante pour `EXP-`).

**P3-2.** `N-01` (l. 422-423) : `reachability_id` accepte toute chaîne `XXX-nn-Enn`, sans lien avec `property_ids` du résultat ni avec un registre. Le témoin est libre (limite déjà dite §13) ; ajouter le lien à `property_ids` suffirait.

**P3-3.** `contract_variant` obligatoire non nul (l. 164-166) force une valeur factice (« aucune ») pour les contrats sans variante ; non documenté dans PROP-SCHEMA.md. Documenter la valeur attendue.

**P3-4.** Résolution d'objection : « coordinateur » repéré par une liste de noms codée en dur (l. 50, 379) ; le rôle `second_reviewer` est déclaratif. Limite à écrire en §13. De plus l'import du module hors dépôt lève `RuntimeError` (l. 35-44) sans `PROP_SCHEMA_ROOT` : à signaler pour `IND-01`.

## 3. Vérification des exigences du brief

| Brief | Verdict | Remarque |
| --- | --- | --- |
| 1 en-tête étendu, migration | conforme | MIG-1..3 ; 23/23 en-têtes hérités valides ; onze clés retenues, contrôle `legacy_header_keys ⊂ result_required_keys`. |
| 2 fiche de propriété | conforme | `property_required_keys`, `formal_required_keys`, `rust` avec révision propre (C-06) ; FRA-02 P01-P03 et E01. |
| 3 identifiants et symboles | conforme | table outil, symboles hérités `FRA_02_unique_acceptance` / `FRA_02_connection_binding`. |
| 4 verdicts, ouverte, portée | conforme | V-01, V-02, V-04 ; mutations détectées. |
| 5 garanties importées | conforme sauf P1-2, P2-1 | I-01 à I-13 ; refusée, variante, `source tierce à lire`, `lecture du code` en `residual_assumptions`. |
| 6 hypothèses résiduelles, 81 clauses | conforme | I-07 (42 + 39 + 8 + 17 clauses forcées ouvertes) ; I-13. |
| 7 table mutation vers lot | conforme | 7 mutations, « proposé » en tête et §9, lots contrôlés contre le registre, pas de lot RUST. |
| 8 Cible sans trace | conforme | T-01, deux mutations détectées. |
| 9 objection non résolue | **non conforme** (P1-1) | O-01/O-02 contournables par `scope`. |
| 10 étiquette protocole | conforme | P-01. |
| 11 non-vacuité, sensibilité, circularité, contre-exemple | conforme | N-01..N-05, V-06/V-07 ; B12 N-4 (contenu, plantage) et B13 R-3, R-5 traités ; R-5 noté limite L-01. |
| 12 statut opérationnel | conforme | S-01, S-02, `stale_inputs` sans propagation (L-03). |
| 13 DEC-09 | conforme | 112/112 portés, aucun écart ; message « pas une couverture de preuve » en sortie et en §10 ; écart artificiel détecté (§5). |

Arbitrages du coordinateur : (1) numérotation FRA-02 selon SPEC-SEMANTICS l. 509 appliquée (P01 consommation, P02 unicité, P03 liaison) ;
(2) « source tierce à lire » forcé ouvert (schema.yaml `forced_open_justifications`, I-07) ; (3) « lecture du code » importable, listée en
résiduelle (I-13, cas INV-76) ; (4) cinq en-têtes illisibles et dix `REVIEW-*` intacts, comptés et remis à `IND-01` (§13). Les quatre sont respectés.

## 4. Table des mutations de check_prop_schema.py (44 exécutées sur copie hors dépôt)

Résultat : 37 détectées, 6 survivantes, 1 sans objet (marquée SKIP : substitution identique, ignorée). Détectée = le script sort `errors > 0`.

| Mutation | Résultat |
| --- | --- |
| V-01 quatrième verdict accepté | détectée |
| V-02 `tried` non exigé | détectée |
| O-01 P1 non bloquant | détectée |
| O-01 portée `result` ignorée | détectée |
| O-01 composantes visées ignorées | **survit** (P2-2) |
| O-02 coordinateur accepté | détectée |
| O-02 second relecteur = auteur accepté | détectée |
| T-01 trace Cible non contrôlée | détectée |
| T-01 drapeau cible réelle ignoré | détectée |
| P-01 étiquette EXP ignorée | détectée |
| P-01 protocole + établie accepté | **survit** (P3-1) |
| N-01 `reached`/témoin non contrôlés | détectée |
| N-01 boucle sur les modes supprimée | détectée |
| N-02 `expected_before_run` ignoré | détectée |
| N-02 aucune mutation acceptée | détectée |
| N-03 longueur minimale retirée | détectée |
| N-03 nom de l'élément retiré | détectée |
| N-03 doublon retiré | détectée |
| N-03 argument de la clause importée retiré | **survit** (P2-4) |
| N-04 reproduction par le producteur acceptée | détectée |
| I-03 clause refusée acceptée | détectée |
| I-04 variante non contrôlée | détectée |
| I-05 héritage par le résultat supprimé | détectée |
| I-05 héritage par la composante supprimé | détectée |
| I-07 ouverture forcée supprimée | détectée |
| I-08 dépendance à un import ouvert acceptée | détectée |
| I-09 décharge non contrôlée | détectée |
| I-11 pendant permissif non vide supprimé | détectée |
| I-13 résiduelles supprimées | détectée |
| S-01 valeurs de statut libres | détectée |
| S-02 relu par le producteur accepté | détectée |
| M-01 NV-01/NV-02 non contrôlés | détectée |
| V-05 établie avec composante non établie | détectée |
| V-06 qualification non exigée | détectée |
| V-07 contre-exemple non exclu | détectée |
| V-04 nature de portée libre | détectée |
| H-04 exemple importable (`allow_example=False`) | **survit** (P2-3) |
| H-02 gestionnaire d'exception supprimé | **survit** (P2-4) |
| C-03 implication sans atteignabilité acceptée | détectée |
| C-06 révision Rust non exigée | détectée |
| C-09 verdict non ouvert sans résultat | détectée |
| C-08 doublons d'identifiants acceptés | détectée |
| `custom_description` ignoré | **survit** (P2-4) |
| substitution identique (SKIP) | sans objet |

Sondes de fond (hors mutation du script, documents forgés) : P1-1 (3 variantes acceptées à tort), P1-2 (accepté à tort), P2-1 (accepté à tort).
Fuzz : douze clés remplacées par chaîne, entier, liste, dictionnaire ; clé de composante en liste ; clause en liste : aucun plantage (constats `H-02` / `I-01`).

DEC-09 sur copie du registre : retrait de `FRA-02` des tâches TAM donne `ERROR DEC-09: FRA-02 nature 'Accord injectif' is carried by no task of family ['TAM']`, code 1, compteur 111/112 ; catalogue absent donne une erreur, code 1.

## 5. Fidélité aux sources

SPEC-INTERFACES §7-8 : champs de la fiche (18), clause refusée, variante nommée, héritage (voir P1-2). ACCEPTANCE-CRITERIA : trois verdicts, portée,
non-vacuité, sensibilité, circularité, contre-exemple, cible : conformes. RESULT-HEADER : compatibilité arrière démontrée sur 23 en-têtes. DEC-02, 11, 12,
13 (voir P1-1), 15, 16 : conformes, avec les réserves ci-dessus. Aucune affirmation excessive : exemples `example: true`, verdict de PROP-SCHEMA.md « ouverte »,
rattachements « proposé ». Utilisabilité par `IND-01` : API `validate_result(doc, allow_example=False)`, `stale_inputs`, `prêt/revu/périmé` distincts du verdict ;
voir P2-3 et P3-4. Utilisabilité par B15+ et lots d'outils : identifiants, symboles et variantes de `schema.yaml` suffisants.

## 6. Corrections requises pour l'acceptation

1. P1-1 : exiger une portée valide pour toute objection P0/P1 ouverte ; ajouter les cas invalides (absente, vide, inconnue).
2. P1-2 : contrôler `transitive_hypotheses` contre les `hypotheses` de la clause et du contrat dans `interfaces.yaml` ; ajouter le cas invalide.
3. P2-1 : interdire qu'un état d'hypothèse du résultat soit plus favorable que celui de l'import ; cas invalide.
4. P2-2, P2-3, P2-4 : ajouter les cas invalides pour les cinq branches survivantes (objection par composante, `allow_example=False`, document mal formé, argument de la clause importée, `custom_description`) ; la suite doit alors détecter ces mutations.
5. P2-5 et P3-3, P3-4 : une phrase dans PROP-SCHEMA.md (§11, §13) sur la couverture d'un cas par règle, la valeur de `contract_variant` hors variante et les limites de DEC-13 (liste de noms, rôle déclaratif).

Le P3-1 et le P3-2 sont facultatifs. Après corrections, une seconde passe suffit (rejeu des validateurs et des mutations de ce document).

## 7. Seconde passe (commits 089007aa et 07eb72d2)

Rejeu : `check_prop_schema.py` donne `rules=51 cases=91 examples=9 mutations=7`, `errors: 0` ; `validate_registry.py` : `errors=0`, DEC-09 112/112 avec la mention « pas une couverture de preuve » ; tous les `check_*.py` passent (dont `check_anchors.py`).

Arbitrage du coordinateur sur P1-2 (héritage contrôlé contre la clause, non contre le contrat, aucun contrat n'ayant d'hypothèse propre) : retenu. Il est cohérent avec SPEC-INTERFACES §7, qui lie l'import à une clause ; il évite d'imposer à un import `IFC-04` linux/ml_kem les fiches H-ETAT03 des autres backends et modes.

### Verdict par correction

| Correction | Verdict | Preuve |
| --- | --- | --- |
| 1 (P1-1) portée d'objection | levée | portée absente, `[]`, `"autre"` : constat `O-01` (sondes rejouées) ; `continue` après constat sans conséquence. |
| 2 (P1-2) héritage contre la clause | levée | `IFC-05.c6` avec `transitive_hypotheses: []` : `I-05 ... omits HYP-05` ; nouvel exemple `result-established-import.yaml` valide. |
| 3 (P2-1) décharge croisée | levée | échelle `hypothesis_state_rank` ; `HYP-18` relevé côté résultat : `I-09`. |
| 4 (P2-2, P2-3, P2-4) branches survivantes | levée | les 6 survivantes sont détectées (tableau ci-dessous) ; INV-77 à INV-91 ajoutés. |
| 5 (P2-5, P3-3, P3-4) documentation | levée | §11 (couverture non exhaustive), §13 (`contract_variant` = `n/a`, liste de noms DEC-13, `RuntimeError` hors dépôt). |
| P3-1, P3-2 (facultatifs) | levés | P-01 testé ; `reachability_id` rattaché à `property_ids`. |

### Mutations rejouées (même ensemble de 44)

| Mutation | Première passe | Seconde passe |
| --- | --- | --- |
| O-01 composantes visées ignorées | survit | détectée |
| P-01 protocole + établie accepté | survit | détectée |
| N-03 argument de la clause importée retiré | survit | détectée |
| H-04 exemple importable | survit | détectée |
| H-02 gestionnaire d'exception supprimé | survit | détectée (le script plante : code non nul) |
| `custom_description` ignoré | survit | détectée |
| 38 autres mutations | détectées | détectées (SKIP identique inchangé) |

Résultat : 43 détectées, 0 survivante, 1 sans objet. Sondes de fond P1-1, P1-2 et P2-1 : rejetées. Le fuzz de types incohérents ne plante pas.

### Nouveaux constats

**P3-5.** PROP-SCHEMA.md §13 garde « À arbitrer par le coordinateur » alors que l'arbitrage est rendu, et motive le choix par « presque tous les contrats portent une hypothèse mesure sur cible requise », au lieu de l'argument vérifié (hypothèses de contrat = union de celles des clauses). Reformuler. Le compte « dix `REVIEW-*.md` » du même paragraphe est désormais onze au script (cette revue incluse). Cosmétique, sans effet sur l'acceptation.

Aucun défaut introduit par les corrections : `I-09` ne s'applique qu'aux hypothèses présentes dans un import (pas de faux positif sur les exemples), les constats `O-01` ne masquent plus l'objection suivante, le rattachement de `reachability_id` compare le préfixe d'obligation.

### Verdict final

**accepté avec réserves** (réserve : P3-5, reformulation de §13). P0 = 0, P1 = 0, P2 = 0, P3 = 1 (P3-5, nouveau ; P3-1 à P3-4 levés).

## Amendement status.review (B14, IND-01 tour 1)

Relu comme une modification d'un livrable accepté (commits `11124d67` et `8ef7e4b0`, relus à `49fa05a6`). Lecture du diff de `check_prop_schema.py`, `schema.yaml`, `PROP-SCHEMA.md`, des cas `INV-92` à `INV-102` et des exemples ; rejeu de `check_prop_schema.py` (rules=52 cases=102, errors 0) ; 10 mutations du producteur et 5 de moi sur `_check_review` (copie hors dépôt) ; 12 sondes directes de `validate_result` sur des documents forgés.

**Cohérence avec le reste du schéma.** Conforme. `S-03` complète `S-02` sans le contredire (`S-02` : relecteur distinct et motif de péremption ; `S-03` : la revue consignée) ; le catalogue (52 règles), `covered_by: INV-92`, la table de §13 (limites) et le texte de §5 disent la même chose. `review_verdicts` et `review_required_keys` sont dans `schema.yaml`, aucune règle n'est recopiée dans l'import (`IND-01` appelle `validate_result` et lit `SCHEMA["review_verdicts"]`). Les exemples `revu` portent `example: true` et la revue (SG-5 : aucun résultat réel, aucun verdict revendiqué).

**DEC-13.** Conforme : `S-03` ne lève aucune objection et n'autorise rien de plus qu'avant ; `O-01` et `O-02` restent inchangés. **DEC-15.** Conforme : le vocabulaire de verdict de revue (`accepté`, `accepté avec réserves`, `accepté sous corrections listées`, `refusé`) est disjoint des statuts `prêt` / `revu` / `périmé`, donc `S-01` tient ; un résultat `revu` avec une revue `refusé` reste `revu` (le statut dit qu'une revue existe, pas qu'elle est favorable) et n'est pas compté « instruit et revu » par l'import.

**Choix `reviewed_commit` plutôt qu'une empreinte.** Fondé : une empreinte du fichier ne peut pas figurer dans ce fichier, et consigner la revue modifie `status`. Le texte de §5 le dit. Le lien effectif est fait par l'import (résultat privé de `status` comparé entre `reviewed_commit` et la révision), non par le schéma ; §5 et §13 le disent aussi, sans prétendre à une preuve d'indépendance.

**Mutations.** 10 mutations de `S-03` du producteur : 10 détectées. Mes 5 : 2 survivantes réelles, voir P3-a et P3-b.

**Constats (P3, facultatifs).**
- P3-a : pas de cas invalide pour un `status.review` non mapping sur un `revu` (le code le refuse, aucun `INV` ne le prouve) ; un `status.review` non mapping sur un résultat `périmé` n'est pas refusé (`_check_review` retourne sans erreur) ; `ref` non chaîne (liste) n'est pas refusé par `S-03` (l'import le traite alors comme « document de revue absent »).
- P3-b : `..` écrit avec des barres obliques inverses (`a\..\b`) : le code le normalise, aucun cas ne le protège (`INV-98`, `INV-101` couvrent `/`).
- P3-c : les exemples valides pointent `REVIEW-B14-PROP-SCHEMA.md` ; `S-03` exige l'existence de `ref`, donc renommer ce fichier casse les exemples. Fragile, sans effet aujourd'hui.

**Verdict sur l'amendement : accepté avec réserves** (P0 = 0, P1 = 0, P2 = 0, P3 = 3, facultatifs). Le verdict du livrable PROP-SCHEMA (`accepté avec réserves`) est inchangé.
