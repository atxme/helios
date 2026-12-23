---
task: IND-01
batch: B14
repo_sha: ef049d71b07b5ef2ceb03a8ce3a17a60fd012a8d   # tête de la branche formal-v5/B14 à l'ouverture de la tâche (après PROP-SCHEMA)
inputs:
  - {path: formal/properties/prop-schema/PROP-SCHEMA.md, git_blob_or_sha256: fa080ada4dae73d641d6ef348e4974c5bb9a4b43}
  - {path: formal/properties/prop-schema/check_prop_schema.py, git_blob_or_sha256: 57274d0aa005890af81be37127cc48399472445f}
  - {path: formal/properties/prop-schema/schema.yaml, git_blob_or_sha256: 2d29b6771ef9afc6d616e28d28f014ca39284e24}
  - {path: formal/governance/tools-pin/TOOLS-PIN.md, git_blob_or_sha256: 0d9963cb6dd5bdc056f2a9b58403a8ad8f71fa02}
  - {path: formal/governance/tools-pin/RESULT-HEADER.md, git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5}
  - {path: formal/MASTER-PLAN.md, git_blob_or_sha256: f3aa066f2e224b8197ebce5479f56a29b10557b7}
  - {path: formal/governance/gov-review/REVIEW-OPERATIONS-B01.md, git_blob_or_sha256: b170dbd7a0322453f43c2c8c90eb15d5eac32c85}
  - {path: formal/governance/gov-review/REVIEW-OPERATIONS.md, git_blob_or_sha256: 5eb8e43c41131e9e818dfbabf53e934f2b9c512b}
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}
  - {path: formal/TASK-REGISTRY.yaml, git_blob_or_sha256: d88213b51e546443494fed7458d805fde2b51a66}
  - {path: formal/specification/reference/spec-gate/SPEC-GATE.md, git_blob_or_sha256: 4c4d124ecdad55626aa2a6da6e97b7eb0fbbc972}
  - {path: formal/governance/DECISIONS.md, git_blob_or_sha256: 2d298120c181fe2556a6c293e2161382a22ba676}
  - {path: formal/AGENTS.md, git_blob_or_sha256: 93136df5036fa34335962e7c012eae2f5864120e}
tool:
  name: python3 + PyYAML
  version: "3.14.4 / 6.0.3"
command: >-
  python3 -I formal/results/ind-01/import_results.py ;
  python3 -I formal/results/ind-01/check_ind01.py ;
  python3 -I formal/results/ind-01/mutation_harness.py
bounds: n/a (format et import par lecture des fichiers du dépôt ; aucun outil de preuve, aucun build, aucune cible)
verdict: ouverte
limits: >-
  Aucun résultat au format PROP-SCHEMA n'existe (SG-5) : l'import n'a été exercé que sur des fixtures et sur les en-têtes hérités.
  Les états prêt, revu et périmé sont définis ici ; la revue consignée (status.review) est définie par PROP-SCHEMA (règle S-03) et vérifiée ici par
  existence, forme, correspondance du verdict avec l'en-tête du document et lien au contenu relu : ni le contenu de la revue ni l'indépendance réelle du relecteur ne sont prouvés.
  Péremption directe seulement, plus un niveau pour les producteurs ; propagation transitive, contrôles de PR et CI : IND-02.
  Accepté avec réserves en seconde passe ; réserves P3-5 à P3-7 de REVIEW-B14-IND-01.md reportées à IND-02 et à la passe hebdomadaire.
reviewer: Relecteurs Sonnet distincts du producteur (B14 ; seconde passe par un second relecteur, le premier ayant été interrompu) ; verdict de revue « accepté avec réserves », REVIEW-B14-IND-01.md
artifacts: []
---

# IND-01 : import et suivi des résultats

Livrable : import et suivi des résultats au format versionné de [PROP-SCHEMA](../../properties/prop-schema/PROP-SCHEMA.md).
Les registres structurés deviennent la source du rapport d'avancement ([MASTER-PLAN.md](../../MASTER-PLAN.md), phase 11).
Aucun verdict n'est rendu ici : l'import ne juge pas le fond d'une preuve.

## 1. Fichiers

| Fichier | Rôle |
| --- | --- |
| [import_results.py](import_results.py) | Découverte, validation (par `check_prop_schema.py`), états, génération. |
| [tracking.yaml](tracking.yaml) | Registre de suivi, généré, déterministe. |
| [SUIVI.md](SUIVI.md) | Rapport de suivi en français, généré depuis `tracking.yaml`. |
| [check_ind01.py](check_ind01.py) | Contrôle : rejoue l'import sur des fixtures et compare les fichiers commités. |
| [fixtures/](fixtures/) | Scénarios (`scenarios.yaml`) et en-têtes hérités d'essai (`*.fixture`). |
| [mutation_harness.py](mutation_harness.py) | Mutations de `import_results.py` rejouées sur une copie hors dépôt. |

## 2. Commandes

```sh
python3 -I formal/results/ind-01/import_results.py            # régénère tracking.yaml et SUIVI.md
python3 -I formal/results/ind-01/import_results.py --check    # échoue si les fichiers commités diffèrent
python3 -I formal/results/ind-01/check_ind01.py               # fixtures, déterminisme, fichiers commités
python3 -I formal/results/ind-01/mutation_harness.py          # mutations (environ trois minutes)
```

Régénération obligatoire : le suivi liste chaque livrable `.md` de `formal/` (importé ou « hérité, non importable »). Tout commit qui ajoute, retire ou modifie l'en-tête d'un fichier `formal/**/*.md` (une revue `REVIEW-*.md`, ce livrable) doit régénérer `tracking.yaml` et `SUIVI.md` dans le même commit ; sinon `--check` et `check_ind01.py` échouent.

Options : `--root DIR` (racine du dépôt, aussi `IND01_ROOT`), `--rev REV` (révision de comparaison des empreintes, `HEAD` par défaut).
Le script fixe `PROP_SCHEMA_ROOT` et charge `check_prop_schema.py` du dépôt visé : aucune règle n'est recopiée.
Il lit `git ls-tree -r REV` (équivalent de `git rev-parse REV:chemin` pour tous les fichiers) et n'écrit rien d'autre que les deux fichiers générés.
Sortie : `0` import réussi, `1` fichier `PROP-SCHEMA` invalide (rien n'est écrit) ou, avec `--check`, écart, `2` erreur Git.

## 3. Emplacements et motifs

Chemins relatifs à la racine du dépôt ; les dossiers `examples/`, `fixtures/` et `invalid/` ne sont jamais parcourus.

| Objet | Motif | Traitement |
| --- | --- | --- |
| Résultat | `formal/{properties,models,implementation,validation,results}/**/result-*.yaml` | `validate_result(doc, allow_example=False)` ; invalide : l'import échoue. |
| Fiches de propriété | `formal/properties/**/property-*.yaml` | `validate_property_registry` ; invalide : l'import échoue. |
| Livrable hérité | `formal/**/*.md` à en-tête YAML portant `task` | Importé, non modifié ; ou « hérité, non importable : motif ». |

`formal/reviews/` accueille les documents de revue cités par `status.review.ref` ; ce ne sont pas des résultats. Les identifiants `result_id` sont uniques (doublon : échec).

### Livrables hérités (B02 à B13)

Un en-tête provisoire valide (`validate_legacy_header`) est importé : tâche, lot, verdict, relecteur, outils. Il n'est pas un résultat noté (MIG-1) : il n'a ni état prêt/revu/périmé ni objection suivie. Sont classés « hérité, non importable : motif », listés dans `tracking.yaml` et `SUIVI.md`, sans faire échouer l'import :

- `en-tête illisible` : YAML invalide (`PROP-SCHEMA` §13, cinq cas au commit d'ouverture) ;
- `revue` : `REVIEW-*.md` sans les onze clés ou au vocabulaire de verdict d'acceptation (MIG-3, onze au commit d'ouverture) ;
- `en-tête incomplet` ou `en-tête non conforme` : clés manquantes ou verdict hors des trois valeurs.

## 4. États de suivi (`DEC-15`)

L'état opérationnel est distinct du verdict (règle `S-01`) et du statut de tâche du registre. Il est calculé par l'import ; `status.operational` du résultat est la déclaration de son auteur.

| État | Définition | Source |
| --- | --- | --- |
| `périmé` | Au moins une cause directe : (1) une entrée `inputs` dont l'empreinte enregistrée diffère de la révision courante (blob Git de `REV:chemin` ; sha256 du fichier pour une empreinte de 64 caractères, hors Git ; fichier absent : `absente`) ; (2) une version d'outil différente de `TOOLS-PIN` ; (3) un import dont le résultat producteur est périmé directement (un niveau) ; (4) péremption déclarée ; (5) pour un résultat `revu`, un résultat modifié depuis `reviewed_commit` (§ suivant). | `DEC-15`, `S-02`, `stale_inputs()`, §1.2 de `TOOLS-PIN.md` |
| `revu` | Déclaré `revu` et revue consignée **vérifiée** au sens ci-dessous. Les objections P0/P1 ouvertes sont rapportées sans changer l'état (`DEC-13`). | `DEC-13`, `DEC-15`, `S-02`, `S-03`, `O-01`, `O-02` |
| `prêt` | Résultat valide, verdict posé, sans péremption ni revue vérifiée. Un `revu` déclaré dont la revue n'est pas vérifiée devient `prêt` et figure aux anomalies ; une revue qui ne couvre plus le résultat le rend `périmé`. | `DEC-15` |

Priorité : `périmé` l'emporte sur `revu` ; la revue reste consignée. Les relecteurs distincts et la levée des objections par un auteur ou un second relecteur indépendant sont contrôlés par `PROP-SCHEMA` (`S-02`, `O-02`), pas par l'import.

### Revue consignée : ce qui est vérifié, ce qui ne l'est pas

`status.review = {ref, verdict, reviewer, reviewed_commit}` est défini par `PROP-SCHEMA` (règle `S-03`, qui contrôle la forme, le vocabulaire `accepté` / `accepté avec réserves` / `accepté sous corrections listées` / `refusé`, l'existence de `ref` et la distinction du relecteur et du producteur). L'import ajoute, sur la révision comparée (Git) :

- le document `ref` existe dans la révision ; son en-tête YAML porte un `verdict` égal à `status.review.verdict` (un suffixe entre parenthèses est ignoré) ; son `reviewed_commit`, s'il en porte un, est compatible avec celui du résultat ;
- `reviewed_commit` existe dans Git ; le résultat **privé de son bloc `status`** est identique à `reviewed_commit` et à la révision courante (empreinte sha256 du document canonique). Le bloc `status` est exclu parce que l'enregistrement de la revue le modifie : une empreinte du fichier ne peut pas figurer dans ce même fichier. Si le résultat a changé, il est `périmé` (« la revue ne le couvre plus ») et non `revu` ; si l'un des deux états est introuvable, la revue n'est pas liée au contenu et le résultat reste `prêt` avec une anomalie.

**Non vérifié** : le contenu de la revue (ses constats, sa portée, ce qu'elle a effectivement relu), l'identité réelle de son auteur (`reviewer` est un nom déclaré, comparé au producteur et à `reviewed_by`), l'indépendance du relecteur, le fait que le document de revue relise bien ce résultat. Cette vérification n'est pas une preuve d'indépendance (`DEC-13`, §13 de `PROP-SCHEMA`) ; elle élimine seulement une revue absente, d'un autre verdict, d'une autre révision ou antérieure à une modification du résultat.

**Instruit et revu** (compté au suivi) : état `revu`, verdict de revue `accepté…`, aucune objection P0/P1 ouverte et, pour un verdict `ouverte`, une investigation (`open.tried`) et un motif (`open.reason`) non vides. Règle de `MASTER-PLAN.md` (phase 11) : un verdict ouvert n'est compté que s'il contient une investigation et un motif revus. Ce n'est pas le comptage `DEC-09`.

### Détection directe de la péremption

- Empreinte courante : `git ls-tree -r REV` (blob) ; fichier hors Git : sha256 du fichier. Une empreinte courte est acceptée comme préfixe du blob.
- Outils : la table de §1.2 de `TOOLS-PIN.md` donne la version observée (premier numéro de version de la cellule). Un outil absent de la table, ou dont le nom est ambigu (ligne `rustc`), n'est pas jugé. Les lignes `toolchain` sont ignorées.
- Producteur : `imports[*].producer` désigne un `result_id`, ou une tâche portée par un seul résultat. Le producteur compte comme périmé s'il l'est **directement** (entrées, outil, déclaration). Un importateur de cet importateur n'est pas marqué : la propagation transitive est `IND-02`.

## 5. Suivi généré

`tracking.yaml` : comptages, 51 obligations du catalogue (natures, fiches, résultats, verdicts, états, instruits et revus, toutes propriétés revues ou non), fiches de propriété (verdict courant, correspondance Rust), résultats (état, causes, revue, objections, hypothèses, imports, contre-exemple), hypothèses résiduelles (`conditions_result` vrai et non déchargées par une mesure sur cible), contre-exemples, garanties importées ouvertes, correspondances Rust non « non examinée », livrables hérités, anomalies. Aucun commit, date ni chemin personnel : même arbre, mêmes octets.

`SUIVI.md` : rendu de `tracking.yaml`, sans autre source. Sur un registre vide il dit qu'aucun résultat n'est enregistré (`SPEC-GATE` SG-5), ne rapporte aucun verdict et ne présente pas le comptage `DEC-09` comme une couverture.

## 6. Contrôles

`check_ind01.py` construit hors du dépôt un dépôt Git temporaire (registres copiés, entrées d'essai, résultats dérivés des exemples `PROP-SCHEMA` avec `example: false`) et vérifie : résultat prêt, revu (verdicts établie et ouverte), revue refusée, objection P1 ouverte, revue absente de la révision, verdict déclaré différent de l'en-tête, document sans en-tête, commit relu incompatible ou inconnu, résultat modifié après la revue (périmé), revu et entrée périmée (périmé l'emporte), empreinte courte, hypothèse déchargée (cible réelle fictive du dépôt d'essai), producteur déclaré périmé, producteur par tâche (unique et ambigu), fiches de propriété valides et invalides, périmé par blob modifié, par sha256 modifié, par fichier absent, par version d'outil, par déclaration, import dont le producteur est périmé, import dont le producteur est lui-même importateur d'un périmé (non marqué), import frais ; échec sur verdict inconnu, exemple, clé manquante, décharge sans cible réelle ou à trace non suivie par Git, YAML illisible, doublon ; en-tête hérité lisible, illisible, revue, incomplet, fichier sans en-tête ; déterminisme (deux imports, deux dépôts neufs) ; `--check` ; puis `tracking.yaml` et `SUIVI.md` commités contre une régénération sur le dépôt courant, 51 obligations, absence de chemin personnel.

Mutations (`mutation_harness.py`) : 40 remplacements de texte dans une copie de `import_results.py` hors dépôt ; chacun doit faire échouer `check_ind01.py`. Résultats : voir §8. Les 29 mutations du relecteur (`REVIEW-B14-IND-01.md` §4) ont été rejouées ; deux (S10, S11) restent des mutants équivalents, car `V-02` de `PROP-SCHEMA` refuse déjà un verdict ouvert sans essai ni motif.

## 7. Dépendance à `TOOLS-PIN` et limites

- Les versions épinglées sont lues dans `TOOLS-PIN.md` (§1.2) à chaque import ; un changement de cette table périme les résultats dont la version diffère. Le format de ce tableau est une dépendance : si `TOOLS-PIN.md` change de structure, le script échoue (`2`) plutôt que de supposer.
- La revue consignée est définie par `PROP-SCHEMA` (`S-03`, amendement de la ronde 1) ; voir le paragraphe « ce qui est vérifié, ce qui ne l'est pas » du §4. Le lien au contenu relu repose sur `reviewed_commit` et exclut `status` ; il ne dit rien de la qualité de la revue.
- Un résultat `revu` doit être suivi par Git à la révision comparée et à `reviewed_commit` ; un résultat non commité n'a pas de revue liée.
- Les empreintes des entrées sont comparées à la révision `HEAD` (ou `--rev`), pas à l'arbre de travail pour les fichiers suivis : une modification non commitée n'est vue qu'une fois commitée.
- Hors périmètre, à `IND-02` (B55) : propagation transitive de la péremption, périmètre des résultats lisant une part modifiée (`SG-6`), contrôles de PR, intégration continue, nombre de niveaux au-delà de un.
- Les empreintes de producteur (`producer_revision`) ne sont pas recomparées ; l'identification du producteur par tâche ou identifiant de résultat est une lecture proposée.
- Le suivi ne juge ni la fidélité d'un énoncé (`L-02`) ni le fond d'une circularité (`L-01`).

## 8. Résultats des mutations

- `mutation_harness.py` : 40 mutations appliquées, 40 détectées, aucune survivante (dernier rejeu, ronde 1 ; la mutation « revue qui périme un producteur » a d'abord survécu et a motivé `R-IMPORTER-REVIEWSTALE`).
- Mutations S1 à S29 de `REVIEW-B14-IND-01.md` §4 rejouées sur le code corrigé : 27 détectées ; S10 et S11 survivent (mutants équivalents, `V-02` de `PROP-SCHEMA`). S8 survivait aussi (le schéma refuse déjà un `revu` sans revue) : un test unitaire de `review_evidence` la détecte désormais, comme S6 et S7.
- Mutations de la règle `S-03` de `check_prop_schema.py` : voir le rapport de tâche.
