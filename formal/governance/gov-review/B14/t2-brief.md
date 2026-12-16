# B14 — Tâche 2 : IND-01

Worktree : `~/helios-wt/formal-b14`, branche `formal-v5/B14`, après la
tâche 1 (`PROP-SCHEMA`, livrée sous `formal/properties/prop-schema/`).
Champ d'écriture : `formal/results/ind-01/` (nouveau). Rien d'autre n'est
modifié. Si `PROP-SCHEMA` doit changer pour que l'import marche, ne pas le
modifier : décrire le besoin dans le rapport (statut DONE_WITH_CONCERNS).

## Ce que la tâche doit livrer (registre)

`IND-01` : « Intégrer le format de résultats et le suivi ». Livrable :
« Import et suivi des résultats au format versionné de PROP-SCHEMA ».
Dépend de `PROP-SCHEMA` et `TOOLS-PIN`. Phase 11 (`MASTER-PLAN.md` l. 128-140 :
les registres structurés deviennent la source des rapports d'avancement ;
suivre les obligations instruites, leur verdict et leur revue, les propriétés
élémentaires, les scénarios couverts, les hypothèses justifiées, les résultats
périmés, les contre-exemples et les correspondances Rust ; un verdict ouvert
ne compte comme couvert que s'il contient une investigation et un motif revus).

Revue opérationnelle B01 (`gov-review/REVIEW-OPERATIONS-B01.md` l. 22 et
l. 198-210, `REVIEW-OPERATIONS.md` l. 29) : `IND-01` est consacré à l'import et
au suivi ; la distinction **prêt / revu / périmé** n'est pas encore définie et
revient à ce lot. La propagation de la péremption à travers les consommateurs,
les contrôles de PR et la CI relèvent d'`IND-02` (B55) : ne pas les faire.

## Exigences

1. **Import** : un script `formal/results/ind-01/import_results.py`
   (`python3 -I`, PyYAML, stdlib) qui découvre les fichiers de résultat et les
   fiches de propriété au format `PROP-SCHEMA` (emplacements et motifs à
   fixer, en cohérence avec `MASTER-PLAN.md` l. 124-130 : `properties/`,
   `models/…`, `implementation/`, `validation/`, `reviews/`, `results/`),
   les valide **en réutilisant** les fonctions de
   `formal/properties/prop-schema/check_prop_schema.py` (pas de copie des
   règles), et produit un registre de suivi machine
   (`formal/results/ind-01/tracking.yaml` ou équivalent, généré,
   déterministe : même entrée ⇒ même octets).
2. **En-têtes existants** (B02–B13, en-tête provisoire `RESULT-HEADER.md`) :
   les importer comme livrables hérités, sans les modifier. Les cas que
   `PROP-SCHEMA` §13 laisse à ce lot (en-têtes YAML illisibles, `REVIEW-*`
   au vocabulaire de verdict différent) sont classés explicitement
   (« hérité, non importable : motif ») et listés ; l'import n'échoue pas
   pour eux, mais il échoue pour un fichier au format `PROP-SCHEMA` invalide.
3. **États de suivi**, définis dans le livrable avec leur source :
   - *prêt* : résultat au format valide, verdict posé, revue non encore
     consignée ;
   - *revu* : revue d'un relecteur distinct consignée (référence à la revue,
     verdict de revue, objections P0/P1 levées ou non, `DEC-13`) ;
   - *périmé* : au moins une entrée `inputs` dont l'empreinte enregistrée
     (`git_blob_or_sha256`) ne correspond plus à la révision courante
     (`git rev-parse <rev>:<path>` ou sha256 du fichier hors Git), ou une
     version d'outil différente de `TOOLS-PIN` ; détection **directe**
     seulement. Marquer aussi, sans propager plus loin, un import dont le
     résultat producteur est lui-même périmé (un niveau) ; la propagation
     transitive est `IND-02`.
   Le statut opérationnel reste distinct du verdict (`DEC-15`).
4. **Suivi** : un rapport généré `formal/results/ind-01/SUIVI.md` (français)
   depuis le registre de suivi : par obligation du catalogue
   (`docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md`, 51
   obligations), propriétés élémentaires connues, verdicts et leur portée,
   états prêt/revu/périmé, hypothèses résiduelles, contre-exemples, garanties
   importées ouvertes, correspondance Rust. Aujourd'hui aucun résultat noté
   n'existe (`SPEC-GATE` SG-5) : le rapport doit le dire et rester exact sur
   un registre vide, sans présenter le comptage `DEC-09` comme une couverture.
   La règle `MASTER-PLAN.md` l. 138-139 (verdict ouvert compté seulement avec
   investigation et motif revus) est appliquée.
5. **Tests** : `formal/results/ind-01/check_ind01.py` (même style que les
   `check_*.py` : sortie finale `errors: N`, code de retour non nul si
   erreur), qui rejoue l'import sur un jeu de fixtures sous
   `formal/results/ind-01/fixtures/` (dépôt Git temporaire construit par le
   script hors du dépôt, sous un répertoire temporaire) couvrant : résultat
   prêt, revu, périmé par entrée modifiée, périmé par version d'outil,
   import dont le producteur est périmé, résultat invalide (l'import échoue),
   en-tête hérité lisible, en-tête hérité illisible, et le déterminisme
   (deux exécutions ⇒ mêmes octets). Il vérifie aussi que le `tracking.yaml`
   et le `SUIVI.md` commités correspondent à une régénération sur le dépôt
   courant. Mutations : sur une copie hors dépôt, au moins 10 mutations du
   script d'import détectées par `check_ind01.py` ; consigner le résultat.
6. **Livrable** `formal/results/ind-01/IND-01.md` (français, en-tête YAML de
   `RESULT-HEADER.md` étendu par `PROP-SCHEMA`, `reviewer: à désigner`) :
   commandes, emplacements, états, limites (ce qui reste à `IND-02`),
   dépendance à `TOOLS-PIN`.

## Règles

- Tous les validateurs de la campagne passent avant chaque commit :
  `for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f; done`
  (le nouveau `check_ind01.py` en fait partie).
- `formal/AGENTS.md` cité par numéro de ligne ailleurs : ne pas le modifier.
- Livrables en français ; code et commentaires en anglais ; commits en
  anglais, style conventionnel, ex. `docs(formal): ... (IND-01)`.
- Aucun chemin personnel (`/home/...`) dans les fichiers commités, y compris
  dans les fichiers générés (chemins relatifs à la racine du dépôt).
- Pas de `TODO`. Pas de cargo, pas de réseau, pas d'outil de preuve.
- Ne lance aucun sous-agent ; ne fusionne pas ; ne pousse pas.

## Rapport

Rapport complet dans `~/.cache/helios-formal/b14/t2-report.md` : fichiers,
choix et sources, sortie des validateurs, mutations, limites, commits. Rendre
seulement : statut, commits, une ligne de résultat des validateurs, points
d'attention.

## Contexte de la tâche 1 (acceptée avec réserves, tête `ef049d71`)

- Lire `formal/properties/prop-schema/PROP-SCHEMA.md` (§11 « Validateur et
  API pour `IND-01` », §13 « Limites ») et sa revue
  `REVIEW-B14-PROP-SCHEMA.md`.
- `check_prop_schema.py` lève `RuntimeError` hors dépôt sans
  `PROP_SCHEMA_ROOT` : l'import doit fixer cette variable ou s'exécuter
  depuis le dépôt ; les fixtures hors dépôt doivent en tenir compte.
- Les cinq en-têtes illisibles et les fichiers `REVIEW-*.md` cités au §13
  sont listés dans `~/.cache/helios-formal/b14/t1-report.md` (section des
  en-têtes existants) : ce sont les cas « hérité, non importable » de
  l'exigence 2.
