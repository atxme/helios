# B14 — Tâche 1 : PROP-SCHEMA

Worktree : `~/helios-wt/formal-b14`, branche `formal-v5/B14` (partie de la
branche dédiée `docs/verification-formelle-v5`, commit `33759479`).
Champ d'écriture : `formal/properties/prop-schema/` (nouveau) et, pour le
contrôle `DEC-09` uniquement, `formal/governance/tools-pin/validate_registry.py`.
Rien d'autre n'est modifié (ni le contrat, ni `docs/`, ni les livrables B02–B13,
ni `TASK-REGISTRY.yaml`, ni `BATCHES.yaml` : la session hôte s'en charge).

## Ce que la tâche doit livrer (registre)

`PROP-SCHEMA` : « Définir le format du registre de propriétés et des
résultats ». Livrable : « Schéma, identifiants, exemples et critères de
non-vacuité ». Dépend de `SPEC-EVENTS` et `SPEC-HYPOTHESES`. C'est la source du
format machine minimal **avant toute exécution notée** (`DEC-05`, `SPEC-GATE`
règle SG-5 : aucun résultat n'est noté tant que PROP-SCHEMA n'est pas accepté).
Le schéma sert à B15 et suivants (propriétés élémentaires `PROP-*`), aux lots
Tamarin, TLA+, temps, composition, Rust et expérimentation, et à `IND-01`
(tâche 2 de ce batch : import et suivi des résultats).

## Exigences déjà fixées (toutes obligatoires, citer la source dans le livrable)

1. **Étendre l'en-tête provisoire** `formal/governance/tools-pin/RESULT-HEADER.md`
   (B02, arbitrage B01 P1-1) sans le casser : un livrable B02–B13 qui le porte
   reste valide ou reçoit une règle de migration explicite.
2. **Fiche de propriété** reprenant les champs du catalogue
   (`docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md`, « Traçabilité
   et verdict attendu », l. 314-362, exemple FRA-02) : spécification normative,
   scénarios `MEN-XX`, obligation et nature(s), hypothèses `HYP-XX`, propriété
   formelle (identifiant stable, événements, portée, quantificateurs, énoncé,
   trace nominale atteignable), résultat, correspondance Rust (révision
   distincte, `ACCEPTANCE-CRITERIA.md` l. 14-15).
3. **Identifiants (`DEC-02`)** : `<obligation>-Pnn` pour une propriété
   élémentaire, `<obligation>-Enn` pour une atteignabilité ; table de
   correspondance explicite avec les symboles propres aux outils
   (`SPEC-SEMANTICS.md` l. 498, `semantics.yaml` l. 3512).
4. **Verdicts** : exactement les trois valeurs d'`ACCEPTANCE-CRITERIA.md`
   (établie sous hypothèses, contredite dans le modèle, ouverte) ; pas de
   quatrième. Un verdict ouvert porte ce qui a été essayé, le motif et la
   reprise. Un résultat conditionnel nomme ses hypothèses et leur état.
   Portée déclarée (symbolique, exploration finie, argument computationnel,
   test, mesure), bornes, états exclus, cause d'interruption.
5. **Garanties importées** (arbitrage B01 N6, `DEC-11`, `DEC-12`) : partir de
   la proposition `SPEC-INTERFACES.md` §7 (l. 388-416) et de ses règles :
   producteur, révision, verdict, hypothèses transitives, backend, mode,
   variante de contrat, lectures de gate, etc. Héritage obligatoire des
   hypothèses ; aucune décharge croisée ; clause « mesure sur cible requise »
   ⇒ import ouvert ; clause refusée pour circularité (§8) non importable ;
   variante nommée pour IFC-02, IFC-04, IFC-06, IFC-11. Voir aussi
   `interfaces.yaml` l. 834 et l. 6516, `hypotheses.yaml` l. 2308.
6. **Hypothèses résiduelles** : les hypothèses qui conditionnent encore le
   résultat sont listées avec leur état de justification ; les 81 clauses non
   justifiées ou relayées de B13 s'importent comme suppositions, verdict
   « ouverte » pour la part qui en dépend (`checkpoints/B13.md` l. 73, réserve R-1).
7. **Table mutation → lot** (arbitrage B01 N10, `ACCEPTANCE-CRITERIA.md`
   l. 33-38) : pour chaque mutation de référence (consommation du challenge,
   liaison à la gateway, divulgation du PSK, signature sans handshake
   correspondant, rollback après signature, plancher non persisté,
   propriétaire obsolète), le lot porteur (identifiant du registre) et le
   résultat négatif attendu. Les rattachements se déduisent des `obligations`
   et `deliverable` des tâches de `TASK-REGISTRY.yaml` ; dire « proposé » quand
   c'est une déduction.
8. **Nature Cible sans trace = composante ouverte** (`ACCEPTANCE-CRITERIA.md`
   l. 56-57, `TASK-REGISTRY.yaml` `defaults.target`) : machine-vérifiable.
9. **Objection non résolue** (`DEC-13`) : une objection P0/P1 non résolue
   interdit « établie » sur son périmètre ; levée par son auteur ou un second
   relecteur indépendant, pas par le coordinateur seul. Machine-vérifiable.
10. **Étiquette « protocole »** (arbitrage B01 N11) : les livrables `EXP-*`
    sans cible réelle sont étiquetés « protocole » et ne portent pas de verdict
    établi.
11. **Critères de non-vacuité** (`ACCEPTANCE-CRITERIA.md`, tableau « Contrôles
    de validité ») : non-vacuité (exécution qui atteint l'antécédent dans
    chaque mode/profil nécessaire), sensibilité (mutation), circularité,
    contre-exemple rattaché. Le format doit permettre de les consigner et le
    validateur d'exiger leur présence pour un verdict « établie ». Reprendre
    les réserves de script restées ouvertes : `checkpoints/B12.md` l. 74 (N-4,
    contenu des arguments de circularité, plantage sur deux mutations),
    `checkpoints/B13.md` l. 76 (R-3 : `permissive_counterpart` non vide ; R-5
    noté comme limite de script, relevant de la revue).
12. **Statut opérationnel ≠ verdict** (`DEC-15`) : les deux sont distincts dans
    le format. Préparer la distinction prêt / revu / périmé que `IND-01` suivra
    (empreintes d'entrée `inputs` : un résultat dont une entrée a changé est
    périmé) ; la propagation automatique relève d'`IND-02`, ne pas la faire.
13. **Contrôle `DEC-09` dans `validate_registry.py`** : chaque nature déclarée
    par le catalogue pour une obligation (colonne « Nature » des tableaux
    « Obligations », l. 233-312) est portée par au moins un lot de la méthode
    correspondante (table « Natures de propriété et méthodes envisagées »,
    l. 208-226 ; familles de tâches TAM, TLA, TIM, CMP, RUST, EXP selon la
    méthode). Le validateur doit énoncer, dans sa sortie et dans le livrable,
    que ce comptage **n'est pas une couverture de preuve** (arbitrage B01 N9).
    Si un écart apparaît dans le registre actuel, ne pas modifier
    `TASK-REGISTRY.yaml` : le lister dans le livrable et le rapport.

## Forme attendue

- `formal/properties/prop-schema/PROP-SCHEMA.md` (français, avec l'en-tête
  YAML de `RESULT-HEADER.md` en tête, `reviewer: à désigner`) : le format,
  les règles, la table mutation → lot, les critères, les migrations, les
  limites. Concis ; chaque règle cite sa source.
- Un ou plusieurs fichiers machine (YAML) du schéma : registre de propriétés
  et format de résultat, et la table mutation → lot.
- `examples/` : au moins la fiche FRA-02 du catalogue (propriétés
  `FRA-02-P01`, `FRA-02-P02`, atteignabilité `FRA-02-E01`) et des résultats
  d'exemple qui exercent chaque verdict, un import de garantie (IFC-04 en
  variante nommée), une composante Cible sans trace, une objection P1 non
  résolue, un livrable « protocole ». Les exemples sont marqués exemples :
  aucun verdict réel n'est rendu.
- `check_prop_schema.py` : même style que les `check_*.py` existants
  (`python3 -I`, PyYAML, sortie finale `errors: N`, code de retour non nul si
  erreur). Il valide le schéma et les exemples, et expose une fonction
  réutilisable de validation d'un résultat et d'une fiche de propriété que
  `IND-01` importera. Ajouter des exemples **invalides** (un par règle
  machine-vérifiable : quatrième verdict, établie avec objection P1 ouverte,
  établie avec composante Cible sans trace, import d'une clause refusée,
  hypothèse non héritée, IFC-04 sans variante, établie sans non-vacuité…) que
  le script doit rejeter ; il échoue si l'un d'eux passe.
- Mutations du script : sur une copie hors dépôt, montrer qu'au moins 10
  mutations des règles du validateur sont détectées par les exemples
  invalides ; consigner le résultat dans le rapport.

## Règles

- Tous les validateurs de la campagne passent avant chaque commit :
  `for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f; done`.
  Ne pas casser `aud-07/check_anchors.py` (ancres de lignes) : n'éditer que
  les fichiers du champ d'écriture.
- `formal/AGENTS.md` est cité par numéro de ligne ailleurs : ne pas le modifier.
- Livrables en français ; code et commentaires des scripts en anglais ;
  commits en anglais, style conventionnel, ex. `docs(formal): ... (PROP-SCHEMA)`.
- Aucun chemin personnel (`/home/...`) dans les fichiers commités ; utiliser `~`.
- Pas de `TODO`. Pas de cargo, pas de réseau, pas d'outil de preuve.
- Ne lance aucun sous-agent ; ne fusionne pas ; ne pousse pas.

## Rapport

Écrire le rapport complet dans `~/.cache/helios-formal/b14/t1-report.md` :
fichiers, décisions de format et leurs sources, écarts `DEC-09` trouvés, sortie
des validateurs, mutations du script, limites, commits. Rendre seulement :
statut (DONE / DONE_WITH_CONCERNS / BLOCKED / NEEDS_CONTEXT), commits, une
ligne de résultat des validateurs, points d'attention.
