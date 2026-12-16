---
task: IND-01
batch: B14
reviewed_commit: 25ab8eb4
method: >-
  Relecteur distinct du producteur, lecture seule. Rejeu de import_results.py (--check et deux régénérations successives),
  de check_ind01.py, de check_prop_schema.py, de validate_registry.py et de tous les check_*.py ; lecture complète de
  import_results.py, check_ind01.py, scenarios.yaml, mutation_harness.py, IND-01.md ; 29 mutations de import_results.py de mon choix sur
  copie hors dépôt (scratch ~/.cache/helios-formal/b14/review-scratch/, IND01_ROOT pointant le worktree), distinctes des 24 du
  producteur ; contrôle du champ d'écriture, des chemins personnels et des TODO dans tous les fichiers, générés compris ;
  lecture de TOOLS-PIN pour la table des versions ; analyse du point soumis (status.review). Aucun cargo, aucun réseau,
  aucun outil de preuve.
verdict: accepté avec réserves
verdict_premiere_passe: accepté avec réserves
reviewed_commit_seconde_passe: 49fa05a6
method_seconde_passe: >-
  Relecteur distinct du producteur, lecture seule, sans sous-agent ni cargo. Rejeu de tous les check_*.py, de validate_registry.py et de
  import_results.py --check ; lecture du diff 25ab8eb4..49fa05a6 (import_results.py, check_prop_schema.py, schema.yaml, PROP-SCHEMA.md, IND-01.md) ;
  rejeu des 29 mutations S1 à S29, 15 mutations nouvelles de review_evidence et 15 de S-03 (copies hors dépôt, scratch ~/.cache/helios-formal/b14/pass2-scratch/) ;
  sondes directes de validate_result sur des documents forgés.
---

# REVIEW-B14 : IND-01

Aucun P0, aucun P1. L'import tient ses exigences 1 à 6 : réutilisation (sans copie) des fonctions de `check_prop_schema.py`, échec sur un fichier
PROP-SCHEMA invalide, classement explicite des en-têtes hérités, états prêt/revu/périmé distincts du verdict, péremption directe plus un niveau,
registre vide dit exactement, aucune couverture revendiquée. Les réserves portent sur la solidité de l'état « revu » (P2-1, P2-2) et sur des règles
d'état que la suite de tests ne protège pas (P2-3).

## 1. Commandes et sorties

```text
$ python3 -I formal/results/ind-01/import_results.py --check
results=0 states={'prêt': 0, 'revu': 0, 'périmé': 0} legacy=24+16 anomalies=0          (rc 0)
$ python3 -I formal/results/ind-01/check_ind01.py
fixture results=16 legacy cases=5 ; repository results=0 legacy=24+16
errors: 0                                                                             (rc 0)
$ python3 -I formal/properties/prop-schema/check_prop_schema.py   -> rules=51 cases=91 examples=9 mutations=7 ; errors: 0
$ python3 -I formal/governance/tools-pin/validate_registry.py     -> errors=0 ; DEC-09 112/112, « pas une couverture de preuve »
$ for f in $(find formal -name 'check_*.py'); do python3 -I $f; done   # aucun échec
```

Régénération : deux exécutions successives de `import_results.py` sur le dépôt courant reproduisent `tracking.yaml` et `SUIVI.md` octet pour octet
(`cmp` sans écart, arbre de travail resté propre). `grep` de `/home/` et de `TODO` sur `formal/results/ind-01` (fichiers générés compris) : vide. Le diff
`ef049d71..25ab8eb4` ne touche que `formal/results/ind-01/` (12 fichiers). `__pycache__/` est ignoré par `.gitignore`.

## 2. Point soumis : la revue consignée `status.review`

**Est-ce un défaut ?** Oui, mineur (P2-1) : l'exigence 3 du brief demande une « référence à la revue » et un « verdict de revue » pour l'état *revu*, et
PROP-SCHEMA ne définit ni l'emplacement ni la forme (`S-02` exige seulement `reviewed_by` distinct du producteur). Le schéma est l'objet versionné que
`IND-01` doit consommer ; une convention lue par l'importeur et ignorée du validateur laisse deux lectures possibles (un autre outil peut écrire `status.review`
autrement, `validate_result` l'accepte sans la regarder).

**Où corriger ?** Dans PROP-SCHEMA, par amendement : un champ `status.review: {ref, verdict}` avec une règle (par exemple `S-03` : « revu » exige `review.ref`
chemin relatif et `review.verdict` du vocabulaire d'acceptation ; `review.ref` interdit si l'état est `prêt`) et un cas invalide. L'importeur garde seulement le
contrôle qui exige Git : existence de `ref` dans la révision. Corriger seulement dans IND-01 reproduirait le défaut (règle hors du schéma, hors de
`check_prop_schema.py`). L'amendement relève du coordinateur (PROP-SCHEMA est accepté) ; il n'est pas une condition d'acceptation d'IND-01.

**L'état « revu » est-il sain sans cela, au regard de `DEC-13` ?** Pour `DEC-13` : oui. `O-01` interdit déjà « établie » avec une objection P0/P1 ouverte et `O-02`
interdit la levée par le coordinateur seul ; ces règles s'appliquent avant l'import (un résultat qui les viole est rejeté). IND-01 rapporte les objections P0/P1
ouvertes sans changer l'état et ne compte pas le résultat « instruit et revu » tant qu'elles existent : c'est cohérent avec `DEC-13`, qui ne bloque que l'« établie ».
Pour la solidité de la revue elle-même : en partie seulement (P2-2). La revue est vérifiée par l'existence du fichier cité dans la révision, un relecteur distinct du
producteur et un verdict du vocabulaire ; mais le verdict est **déclaré** par le résultat, jamais lu dans le document de revue, et la revue n'est liée ni à l'empreinte du
résultat relu ni à son propre blob. Un résultat peut citer comme revue n'importe quel fichier existant, avec un verdict « accepté », et passer à `revu`.

## 3. Constats

### P0, P1

Aucun.

### P2

**P2-1. Revue consignée hors schéma** (`import_results.py` l. 195-212, `IND-01.md` §7). Voir §2. Correction : amendement PROP-SCHEMA proposé au coordinateur ; en
attendant, IND-01.md garde la limite écrite (c'est déjà le cas).

**P2-2. Preuve de revue faible** (l. 195-212, 296-300). `review.verdict` n'est pas comparé à l'en-tête du document cité ; `reviewed_by` n'est pas lié à l'auteur de ce document ;
le blob du document (`ref_blob`, calculé) n'est pas figé dans le résultat, de sorte qu'une revue réécrite ou un résultat modifié après relecture reste `revu`. `IND-01.md` §4
dit « vérifiée » : le mot dépasse ce qui est vérifié (existence). Correction : écrire dans §4 et §7 que la vérification est l'existence du document et la forme de la déclaration, et que le
contenu de la revue n'est pas lu ; l'amendement P2-1 devrait porter l'empreinte du document relu.

**P2-3. Règles d'état non protégées par les tests.** Mes mutations laissent survivre 11 règles que `check_ind01.py` ne couvre pas (tableau §4) : priorité « périmé l'emporte sur revu »
(S9), relecteur distinct du producteur (S6), vocabulaire du verdict de revue (S7), empreinte courte préfixe du blob (S3), péremption déclarée comptée comme directe pour un producteur (S5),
producteur identifié par tâche (S12), échec sur une fiche de propriété invalide (S18), hypothèses résiduelles déchargées (S20), correspondances Rust non examinées (S22), fiche citant un
résultat inconnu (S26), révision par défaut (S27). Le jeu de fixtures ne contient aucune fiche `property-*.yaml` : toute la branche des fiches n'est exercée que sur un dépôt vide.
Le brief exige que l'import échoue pour « un fichier au format PROP-SCHEMA invalide » : seul le chemin résultat est testé. Correction : ajouter les scénarios correspondants (résultat revu mais
périmé par entrée ; revu par le producteur ; verdict de revue hors vocabulaire ; empreinte courte ; producteur déclaré périmé ; producteur identifié par tâche ; registre de fiches invalide, avec
une fiche valide qui alimente résiduels, Rust et résultat inconnu) ; les 11 mutations doivent alors être détectées.

### P3

**P3-1.** Le suivi liste chaque livrable `.md` de `formal/` : tout nouveau `REVIEW-*.md` ou en-tête (dont ce fichier) change `tracking.yaml` et `SUIVI.md` et fait échouer `--check` et
`check_ind01.py` tant que l'import n'est pas rejoué (constaté : avec ce fichier présent, `--check` donne `legacy=24+17` et rc 1). Conforme au brief (liste explicite des cas non importables) mais fragile : le commit qui ajoute cette revue doit régénérer. À noter dans
IND-01.md §2.

**P3-2.** Les empreintes sont comparées à `HEAD` (documenté §7) : une entrée modifiée mais non commitée n'est pas vue ; un fichier neuf non suivi est `absente`, donc périmé.

**P3-3.** Les mutations S10 et S11 (investigation et motif d'un verdict ouvert, règle `MASTER-PLAN.md` l. 138-139) survivent car la règle est redondante avec `V-02` de PROP-SCHEMA, qui rejette
déjà un ouvert sans essai ni motif avant l'import ; ce sont des mutants équivalents, pas un défaut. L'application de la règle reste correcte (`instruite_et_revue` exige état `revu`, verdict `accepté…`, aucune P0/P1 ouverte).

**P3-4.** Un chemin Git non UTF-8 lèverait `UnicodeDecodeError` (non intercepté, code 1 au lieu de 2).

## 4. Mutations de import_results.py (29 de mon choix, hors dépôt)

Résultat : 16 détectées, 13 survivantes dont 2 équivalentes (S10, S11), soit 11 lacunes de test (P2-3).

| Mutation | Résultat |
| --- | --- |
| S1 comparaison des entrées tronquée | détectée |
| S2 fichier absent jamais périmé | détectée |
| S3 empreinte courte jamais préfixe du blob | **survit** |
| S4 péremption déclarée ignorée | détectée |
| S5 péremption déclarée hors péremption directe d'un producteur | **survit** |
| S6 revu sans relecteur distinct du producteur | **survit** |
| S7 vocabulaire du verdict de revue non contrôlé | **survit** |
| S8 revu déclaré sans revue accepté | détectée |
| S9 revu l'emporte sur périmé | **survit** |
| S10 ouvert sans investigation compté | survit (équivalent, `V-02`) |
| S11 ouvert sans motif compté | survit (équivalent, `V-02`) |
| S12 producteur identifié par tâche désactivé | **survit** |
| S13 producteur identifié par `result_id` désactivé | détectée |
| S14 version d'outil enregistrée alignée sur l'épingle | détectée |
| S15 noms d'outil ambigus non écartés | détectée |
| S16 en-tête hérité valide non importé | détectée |
| S17 en-tête incomplet classé « revue » | détectée |
| S18 fiche de propriété invalide sans échec | **survit** |
| S19 résultat invalide ignoré sans échec | détectée |
| S20 résiduelles incluent les hypothèses déchargées | **survit** |
| S21 imports ouverts inversés | détectée |
| S22 Rust : « non examinée » listées | **survit** |
| S23 comptage des états faussé | détectée |
| S24 `all_properties_reviewed` toujours vrai | détectée |
| S25 anomalie « revu sans revue » supprimée | détectée |
| S26 fiche citant un résultat inconnu non signalée | **survit** |
| S27 révision par défaut `HEAD^` | **survit** |
| S28 phrase « aucun résultat » supprimée | détectée |
| S29 comptage `DEC-09` présenté comme couverture | détectée |

## 5. Exigences du brief

| Brief | Verdict | Remarque |
| --- | --- | --- |
| 1 import, réutilisation, registre déterministe | conforme | validation par `mod.validate_result(allow_example=False)` et `validate_property_registry` ; `PROP_SCHEMA_ROOT` fixé ; deux régénérations identiques. |
| 2 en-têtes existants | conforme | 24 importés, 16 « hérité, non importable : motif » (illisible, revue, incomplet), listés dans `tracking.yaml` et `SUIVI.md`, sans échec ; échec seulement pour un fichier PROP-SCHEMA invalide, exemple, doublon, YAML illisible. |
| 3 états prêt/revu/périmé | conforme sauf P2-1, P2-2 | péremption directe (blob, sha256, absent, outil via TOOLS-PIN §1.2, déclarée) ; producteur périmé à un niveau (fixture `R-IMPORTER-2` : non marqué au deuxième niveau) ; statut distinct du verdict (`DEC-15`). |
| 4 suivi | conforme | 51 obligations ; registre vide dit (SG-5), pas de verdict ; DEC-09 explicitement non présenté comme couverture ; règle du MASTER-PLAN l. 138-139 appliquée. |
| 5 tests | conforme avec P2-3 | fixtures dans un dépôt Git temporaire hors dépôt, déterminisme, `--check`, 24 mutations du producteur détectées (rejouées en partie : S1-S2, S8, S13-S16 concordent). |
| 6 livrable | conforme | IND-01.md : commandes, emplacements, états, limites IND-02, dépendance TOOLS-PIN ; en-tête étendu, `reviewer: à désigner`. |

Aucun empiètement sur IND-02 : pas de propagation au-delà d'un niveau, pas de contrôle de PR ni de CI. Aucune couverture revendiquée.

## 6. Corrections requises pour l'acceptation

1. P2-3 : ajouter les scénarios et cas qui font détecter S3, S5, S6, S7, S9, S12, S18, S20, S22, S26, S27, y compris au moins une fiche `property-*.yaml` valide et une invalide dans les fixtures ; consigner le résultat de la suite de mutations.
2. P2-2 : IND-01.md §4 et §7 doivent dire que la revue « vérifiée » l'est par existence et forme, que le verdict est déclaré et non lu, et que la revue n'est pas liée à l'empreinte du résultat.
3. P2-1 : transmettre au coordinateur l'amendement PROP-SCHEMA proposé en §2 (règle et cas invalide) ; IND-01.md §7 conserve la limite tant qu'il n'est pas fait.
4. P3-1 : le commit qui ajoute cette revue régénère `tracking.yaml` et `SUIVI.md` (le rejeu doit repasser `check_ind01.py` avec ce fichier présent) ; une phrase dans §2 d'IND-01.md.

Les P3-2 à P3-4 sont facultatifs. Après corrections, une seconde passe suffit (rejeu des validateurs et des mutations S3 à S27).

## Seconde passe (commit relu : 49fa05a6)

Le producteur a répondu par quatre commits (`38e008ec`, `11124d67`, `8ef7e4b0`, `49fa05a6`). Je les ai relus sur le code et les textes, pas sur le rapport.

### Sort des corrections du §6

1. **P2-3 : levé.** Le jeu de fixtures passe de 16 à 27 résultats, avec fiches `property-*.yaml` valides et invalides. Rejeu de mes 29 mutations (script du producteur relu ligne à ligne, chaque motif retrouvé une seule fois dans le code) : 27 détectées, S10 et S11 seules survivent. S3, S5, S6, S7, S9, S12, S18, S20, S22, S26 et S27 sont toutes détectées, chacune par un scénario ou un test qui lui correspond (par exemple S9 par `R-REVIEWED-STALE-INPUT`, S3 par `R-FP-SHORT`, S12 par `R-IMPORTER-BY-TASK`). S8 est détectée par le test unitaire de `review_evidence`.
2. **P2-2 : levé, et au-delà.** `review_evidence` lit l'en-tête du document de revue (verdict égal au verdict déclaré, parenthèse ignorée ; `reviewed_commit` compatible si l'en-tête en porte un), vérifie que `reviewed_commit` existe, compare le résultat privé de `status` entre `reviewed_commit` et la révision comparée, et rend le résultat `périmé` si le contenu a changé (cause directe, comptée pour le producteur d'un import). `IND-01.md` §4 et §7 disent exactement ce qui est vérifié et ce qui ne l'est pas (contenu de la revue, identité réelle, indépendance, fait que la revue relise bien ce résultat). Le mot « vérifiée » est désormais défini.
3. **P2-1 : levé.** `status.review` et la règle `S-03` sont dans le schéma ; voir la note de `REVIEW-B14-PROP-SCHEMA.md` (verdict : accepté avec réserves). L'importeur ne duplique pas la règle : il appelle `validate_result`.
4. **P3-1 : levé.** Phrase de régénération obligatoire au §2 d'`IND-01.md` ; `tracking.yaml` et `SUIVI.md` ont été régénérés à `38e008ec` avec la revue présente (`--check` rc 0, `legacy=24+17`). Mes propres modifications de cette revue changent l'en-tête de ce fichier : le coordinateur régénère au commit (voir ci-dessous).

P3-2 (comparaison à `HEAD`) reste documenté. P3-3 est noté au §8 d'`IND-01.md`. P3-4 : `decode("utf-8", "replace")` et `UnicodeError` rattrapé (code 2).

### Rejeu

Tous les `check_*.py` et `validate_registry.py` : errors 0 (`check_ind01` : 27 résultats d'essai, 5 cas hérités ; `check_prop_schema` : rules=52 cases=102 ; `validate_registry` : errors=0). `import_results.py --check` : rc 0 avant mes modifications, `results=0 legacy=24+17 anomalies=0`.

### Mutations

- S1 à S29 (code corrigé) : 27 détectées, 2 survivantes (S10, S11).
- **S10 et S11 sont bien équivalentes.** `import_results.py` valide chaque résultat par `validate_result` avant de l'enregistrer, et `V-02` rejette un verdict ouvert dont `tried`, `reason` ou `resume` est vide. Le `_blank` de `V-02` est plus strict (il rejette aussi les textes de remplissage) que celui de l'import : tout ce que l'import compterait à tort est déjà refusé en amont. La condition `investigated` est donc redondante et non atteignable avec un fichier valide.
- 15 mutations nouvelles de `review_evidence` et de la péremption par revue : 11 détectées, 4 survivantes. N6 (péremption par revue appliquée aussi à un résultat non `revu`) est équivalente : `S-03` interdit une revue sur un `prêt` et un `périmé` l'est déjà. N8, N14 et N15 sont de vraies lacunes de test (P3-5).
- 10 mutations de `S-03` du producteur rejouées : 10 détectées. 5 mutations de plus de moi : 2 lacunes mineures (P3-6), les autres sont équivalentes ou plus strictes que le code.

### Nouveaux constats

Aucun P0, P1, P2.

**P3-5. Trois branches de la vérification de revue non protégées par les fixtures.** (a) N8 : un résultat `revu` dont le fichier est absent de `reviewed_commit` ou de la révision (revue « non liée au contenu », résultat `prêt` avec anomalie) n'a aucun scénario ; sans le garde, un résultat non suivi par Git passerait `revu`. (b) N14 : le suffixe entre parenthèses de l'en-tête du document de revue, retiré avant comparaison, n'est pas testé. (c) N15 : un résultat `périmé` qui garde sa revue (le §4 le promet : « la revue reste consignée ») n'a pas de scénario. Correction facultative : trois scénarios de fixtures.

**P3-6. Deux angles de `S-03` sans cas invalide** (voir la note de `REVIEW-B14-PROP-SCHEMA.md`) : un `status.review` non mapping sur un `revu`, et un `..` écrit avec des barres obliques inverses. Plus : un `status.review` non mapping sur un résultat `périmé` n'est pas refusé.

**P3-7. §8 d'`IND-01.md` renvoie au « rapport de tâche » pour les mutations de `S-03`.** Ce rapport est hors dépôt : le résultat n'est pas consigné. Écrire le chiffre (10 appliquées, 10 détectées) dans le §8.

Remarque sans constat : le lien au contenu repose sur le `reviewed_commit` que déclare le producteur ; le document de revue ne le confirme que s'il en porte un dans son en-tête. C'est écrit dans `IND-01.md` §4 (« s'il en porte un », « non vérifié »), donc honnête.

### Verdict final

**accepté avec réserves** (inchangé). P0 = 0, P1 = 0, P2 = 0 (les trois P2 sont levés), P3 = 3 nouveaux (P3-5 à P3-7, facultatifs).

Corrections encore requises : aucune pour l'acceptation. Au commit : régénérer `tracking.yaml` et `SUIVI.md` (le fichier ajoute ou change l'en-tête d'une revue de `formal/`) puis rejouer `import_results.py --check` et `check_ind01.py`.
