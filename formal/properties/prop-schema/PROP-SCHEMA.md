---
task: PROP-SCHEMA
batch: B14
repo_sha: 337594792c700330263dfc2bb2161bcb481e9745   # tête de la branche formal-v5/B14 à l'ouverture (commit 33759479 ; SHA tronqué corrigé à la clôture)
inputs:
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}
  - {path: formal/AGENTS.md, git_blob_or_sha256: 93136df5036fa34335962e7c012eae2f5864120e}
  - {path: formal/ACCEPTANCE-CRITERIA.md, git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf}
  - {path: formal/governance/tools-pin/RESULT-HEADER.md, git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5}
  - {path: formal/specification/reference/spec-semantics/SPEC-SEMANTICS.md, git_blob_or_sha256: 0f8b8e9bbd13b6f5d6e0b9ee162fe9d8fcdda6cb}
  - {path: formal/specification/reference/spec-semantics/semantics.yaml, git_blob_or_sha256: df152b4ea59ced5693817a3527105e7f0e5a314a}
  - {path: formal/specification/reference/spec-interfaces/SPEC-INTERFACES.md, git_blob_or_sha256: e141b00d988e7bf14a6de11eb3688c5c5e42b3c7}
  - {path: formal/specification/reference/spec-interfaces/interfaces.yaml, git_blob_or_sha256: 9e38b2cacac666fbf82622618dcb1abe8be0eade}
  - {path: formal/specification/reference/spec-hypotheses/hypotheses.yaml, git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955}
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2}
  - {path: formal/specification/reference/spec-gate/SPEC-GATE.md, git_blob_or_sha256: 4c4d124ecdad55626aa2a6da6e97b7eb0fbbc972}
  - {path: formal/TASK-REGISTRY.yaml, git_blob_or_sha256: d88213b51e546443494fed7458d805fde2b51a66}
  - {path: formal/governance/DECISIONS.md, git_blob_or_sha256: 2d298120c181fe2556a6c293e2161382a22ba676}
  - {path: formal/governance/gov-review/ARBITRAGE-B01.md, git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01}
  - {path: formal/governance/checkpoints/B12.md, git_blob_or_sha256: acc770889c7c1f8c4e587c522a0da8e53d7e74b0}
  - {path: formal/governance/checkpoints/B13.md, git_blob_or_sha256: 9e48e06bed8cb1fdb1eb1e1d8458a1d58256829d}
  - {path: formal/specification/MODEL-SEMANTICS.md, git_blob_or_sha256: 48687c4d602eba04f0573ab38ab853d1ce89b1a0}
  - {path: formal/governance/tools-pin/validate_registry.py, git_blob_or_sha256: 5250cd810e420998edd352e497351faf7ce542d0}
tool:
  name: python3 + PyYAML
  version: "3.14.4 / 6.0.3"
command: >-
  python3 -I formal/properties/prop-schema/check_prop_schema.py ;
  python3 -I formal/governance/tools-pin/validate_registry.py
bounds: n/a (format et contrôles par lecture des registres ; aucun outil de preuve, aucun build, aucune cible)
verdict: ouverte
limits: >-
  Format accepté avec réserves par le relecteur du lot (REVIEW-B14-PROP-SCHEMA.md, deux passes et une note sur
  l'amendement status.review) ; SG-5 est levée à la clôture de B14. Le texte du §13 (P3-5) a été écrit par le
  coordinateur après la seconde passe, sans relecture : à la passe hebdomadaire. Les exemples ne sont pas des résultats. Le script contrôle la forme et les liens entre champs, pas la justesse
  d'une preuve ni le fond d'un argument de circularité (L-01). Les rattachements mutation vers lot sont des
  déductions proposées.
reviewer: Relecteur Sonnet distinct du producteur (B14) ; verdict de revue « accepté avec réserves », REVIEW-B14-PROP-SCHEMA.md
artifacts: []
---

# PROP-SCHEMA : format du registre de propriétés et des résultats

Source du format machine minimal avant toute exécution notée (`DEC-05`, `SPEC-GATE` SG-5 : aucun résultat n'est
noté tant que ce lot n'est pas accepté). Le schéma sert `PROP-ENR` à `PROP-OBS` (B15 et suivants), aux lots
Tamarin, TLA+, temps, composition, Rust et expérimentation, et à `IND-01` (import et suivi). Il ne rend aucun
verdict : tous les exemples portent `example: true`.

## 1. Fichiers

| Fichier | Rôle |
| --- | --- |
| [schema.yaml](schema.yaml) | Vocabulaires, champs requis, table des symboles d'outil, familles `DEC-09`, catalogue des règles. |
| [mutation-lot.yaml](mutation-lot.yaml) | Table mutation vers lot (§9). |
| [check_prop_schema.py](check_prop_schema.py) | Validateur et API réutilisable par `IND-01` (§11). |
| [examples/](examples/) | Fiche FRA-02, sept résultats ou en-têtes valides, et [121 cas invalides](examples/invalid/invalid-cases.yaml). |

## 2. En-tête étendu et migration

L'en-tête de [RESULT-HEADER.md](../../governance/tools-pin/RESULT-HEADER.md) (arbitrage B01 P1-1) est **étendu, jamais
cassé** : les onze clés gardent leur sens ; `verdict` n'admet toujours que les trois valeurs ; aucun champ n'est omis.

- **MIG-1.** Un livrable de B02 à B13 dont l'en-tête porte les onze clés reste valide tel quel (profil « en-tête hérité »,
  règle `H-01`). Le script le vérifie sur les en-têtes existants de `formal/**/*.md`. Un tel livrable n'est pas un
  résultat noté : il ne sert que de producteur référencé (révision, verdict) et n'est pas réécrit.
- **MIG-2.** Un **résultat** est un document YAML `kind: result`, `schema_version: 1`, qui reprend les onze clés puis ajoute
  : `result_id`, `example`, `producer`, `label`, `target_real`, `status`, `property_ids`, `natures`, `modes`, `backend`, `model`,
  `scope`, `gate_readings`, `fairness`, `deviations`, `hypotheses`, `imports`, `components`, `objections`, `validity`
  (`open`, `static_psk`, `flags` selon le cas). Le bloc de tête d'un livrable Markdown reste l'en-tête hérité ; le résultat
  structuré l'accompagne en fichier YAML.
- **MIG-3.** Les fichiers `REVIEW-*.md` portent un `verdict` d'acceptation (« accepté avec réserves ») : autre objet, hors
  de ce schéma, non migré. Cinq en-têtes existants ne sont pas du YAML valide (le script les compte, ne les modifie pas :
  hors champ d'écriture).

## 3. Fiche de propriété

Reprend les champs du catalogue (« Traçabilité et verdict attendu », l. 314-362) : `normative_spec` (document, section,
clause), `threats` (`MEN-xx`), `obligation` (id, objectif, natures), `hypotheses` (`HYP-xx`, paramètres,
`conditions_result` : l'hypothèse conditionne encore le résultat), `formal` (`events`, `scope`, `quantifiers`, `statement`,
`nominal_trace`, `form`), `current_result`, `rust` (statut, révision propre, correspondance, tests, écarts, validations
restantes ; `ACCEPTANCE-CRITERIA.md` l. 14-15). Les événements citent `events.yaml` (SG-1) : le schéma n'en redéfinit aucun.
Les natures d'une fiche sont un sous-ensemble de celles du catalogue pour l'obligation (`-Enn` y ajoute
`Atteignabilité`). Exemple : [property-FRA-02.yaml](examples/property-FRA-02.yaml).

## 4. Identifiants (`DEC-02`) et symboles d'outil

`<obligation>-Pnn` (propriété élémentaire), `<obligation>-Enn` (atteignabilité). Table de correspondance
(`SPEC-SEMANTICS.md` l. 498-509, `semantics.yaml` l. 3512) appliquée par `tool_symbol()` :

| Outil | Symbole de `ETAT-03-P01` | Remarque |
| --- | --- | --- |
| registre, cible | `ETAT-03-P01` | identifiant conservé dans le protocole `EXP` |
| tamarin, tla, timed | `ETAT_03_P01` | `-Enn` : lemme `exists-trace` (Tamarin), invariant `~..._Reach` (TLA+, `NV-R1`) |
| rust | `etat_03_p01` | harnais Kani |

Symboles hérités (liste fermée) : `FRA_02_unique_acceptance` pour `FRA-02-P02`, `FRA_02_connection_binding` pour `FRA-02-P03`.
`FRA-02-P01` reprend `MODEL-SEMANTICS.md` l. 79 (au plus une consommation par émission), proposé. La consigne de ce lot
citait `P01` et `P02` pour les deux énoncés du catalogue ; le dépôt (`SPEC-SEMANTICS` l. 509, `MODEL-SEMANTICS` l. 79-83)
les numérote `P02` et `P03` : le dépôt fait foi (arbitrage du coordinateur). Les deux énoncés nommés du catalogue sont
`FRA_02_unique_acceptance` pour `FRA-02-P02` et `FRA_02_connection_binding` pour `FRA-02-P03` (`SPEC-SEMANTICS.md` l. 509,
`MODEL-SEMANTICS.md` l. 79-83) ; la fiche d'exemple ajoute `P01` et `E01`.

## 5. Résultat : verdict, portée, statut

- **Verdict** : exactement `établie sous hypothèses`, `contredite dans le modèle`, `ouverte` (`V-01`). Un verdict ouvert porte
  `open.tried`, `open.reason`, `open.resume` (`V-02`). Un résultat conditionnel nomme ses hypothèses avec leur état
  (`V-03`) et leur effet sur le résultat. États : ceux de `SPEC-HYPOTHESES` plus `non déchargée` (fiches `H-ETAT03`).
- **Portée** (`V-04`) : `scope.kind` parmi symbolique, exploration finie, argument computationnel, test, mesure ; bornes,
  états exclus, cause d'interruption (`aucune` si non interrompu). Une recherche interrompue reste ouverte.
- **Composantes** : un résultat agrège des composantes `{id, nature, verdict}`. Établie exige toutes les composantes établies ;
  contredite exige une composante contredite (`V-05`, obligation agrégée d'`ACCEPTANCE-CRITERIA.md`).
- **Contre-exemple** (`V-06`, `V-07`) : trace, événements, hypothèses, clauses et qualification (divergence du modèle,
  ambiguïté normative, écart d'implémentation confirmé).
- **Statut opérationnel** (`DEC-15`) : `status.operational` parmi `prêt`, `revu`, `périmé`, distinct du verdict (`S-01`) et du statut
  de tâche du registre. `revu` exige un relecteur distinct du producteur ; `périmé` exige le motif et les entrées changées
  (`S-02`). Les `inputs` portent leur empreinte : `stale_inputs(result, current)` détecte une entrée modifiée. La propagation
  automatique aux résultats dépendants relève d'`IND-02` et n'est pas faite ici.
- **Revue consignée** (`S-03`, amendement de la ronde 1 d'`IND-01`) : un résultat `revu` porte `status.review` = `{ref, verdict, reviewer,
  reviewed_commit}`. `ref` : chemin relatif à la racine du dépôt, sans `..`, d'un fichier existant (le document de revue) ; `verdict` : l'un de
  `accepté`, `accepté avec réserves`, `accepté sous corrections listées`, `refusé` (`review_verdicts`, vocabulaire des `REVIEW-*.md`) ;
  `reviewer` : distinct du producteur et égal à `status.reviewed_by` ; `reviewed_commit` : SHA de la révision relue. Un résultat `prêt` ne porte
  aucune revue ; un résultat `périmé` peut garder celle qu'il avait. **Lien au contenu relu** : `reviewed_commit` plutôt qu'un `reviewed_sha256`
  du fichier de résultat, parce qu'une empreinte du fichier ne peut pas figurer dans ce même fichier (circularité) ; enregistrer la revue modifie
  d'ailleurs le bloc `status`, donc le blob du fichier. L'import compare le résultat privé de son bloc `status` à `reviewed_commit` et à la révision
  courante, et déclare périmée une revue qui ne couvre plus le résultat. Le script de schéma contrôle la forme et l'existence de `ref`, pas le contenu du document ni que
  `verdict` y figure : l'import (`IND-01`) lit l'en-tête du document et compare. L'indépendance réelle du relecteur n'est pas prouvée (§13).

## 6. Garanties importées (arbitrage B01 N6, `DEC-11`, `DEC-12`)

Chaque import remplit la fiche de `SPEC-INTERFACES.md` §7 (18 champs, `I-01`) ; les règles de §7 et §8 sont machine-vérifiables :

- clause existante (`I-02`), jamais une clause refusée pour circularité (`I-03`, `IFC-04.r1`) ;
- variante nommée pour `IFC-02`, `IFC-04`, `IFC-06`, `IFC-11`, cohérente avec la variante de la clause (`I-04`) ;
- héritage obligatoire des hypothèses transitives, par le résultat et par chaque composante qui dépend de l'import ; `transitive_hypotheses` contient au moins les `hypotheses` de la clause dans `interfaces.yaml`, fermées transitivement par `depends_on_hyp` de `hypotheses.yaml` (`I-05`, `I-06`, §13) ;
- les 81 clauses « non justifiée » (39) ou « relayée d'un audit » (42) de B13 (réserve R-1), les clauses « mesure sur cible
  requise » et toute hypothèse « mesure sur cible requise » s'importent avec le verdict `ouverte` ; une composante qui en
  dépend n'est pas établie (`I-07`, `I-08`). Les huit clauses « source tierce à lire » sont traitées comme « non justifiée » : import
  forcé ouvert tant que la source n'est pas lue et que la justification n'a pas changé (`DEC-16`, lecture la plus défavorable au
  protocole ; `SPEC-INTERFACES.md` l. 103). Une clause « lecture du code » reste importable mais figure parmi les hypothèses
  résiduelles du résultat (`residual_assumptions`, `I-13`) ;
- aucune décharge croisée : une hypothèse n'est déchargée que par une mesure sur cible tracée, et le résultat ne la tient jamais dans un état plus favorable que celui de l'import (échelle `hypothesis_state_rank`, `I-09`) ;
- l'état d'une hypothèse est lu dans [hypotheses.yaml](../../specification/reference/spec-hypotheses/hypotheses.yaml) (`justification.state` des `HYP`, `proposed_state` des `HC`, « non déchargée » pour les fiches `H-ETAT03`) : ni l'import ni le résultat ne peuvent en déclarer un plus favorable, et au rang le plus faible ils reprennent l'état même du registre (`I-09`). Tant que le registre dit une hypothèse « mesure sur cible requise » ou « non déchargée », un résultat ne peut pas la déclarer déchargée. Pour les autres, une décharge (`discharged_by.kind: measurement`, seul genre admis) n'est acceptée qu'avec `target_real: true` sur le résultat et sur la décharge et une `target_trace` qui nomme un fichier suivi par Git dans le dépôt (chemin relatif à la racine, sans `..`, hors de `.git`) : une mesure sans cible réelle n'est pas une décharge, même à état inchangé. La borne du registre n'est alors levée que pour l'hypothèse du résultat. Le script contrôle que le fichier existe et est suivi, non son contenu, qui relève de la revue. Une hypothèse « mesure sur cible requise » au registre, ou une clause dans cet état, force l'import à `ouverte` (`I-07`, `SPEC-INTERFACES` §7). Chaque import est cité par au moins une composante (`I-08`), et un import forcé à `ouverte`, quel qu'en soit le motif, interdit `établie` au résultat (`I-07`). La règle vise les imports : une hypothèse posée directement par le résultat (`ETAT-03` sous `H-ETAT03`, par exemple) reste une condition nommée de « établie sous hypothèses » (`DEC-11`) ;
- sous variante stricte ou d'implémentation, le pendant permissif est non vide et existe (`I-11`, réserve R-3) ;
- sous la variante d'implémentation, les écarts `D-xx` sont cités (`M-03`).

Exemple : [result-import-ifc04.yaml](examples/result-import-ifc04.yaml) (`IFC-04.c3`, variante `IFC-04-strict`).

## 7. Cible, objections, protocole

- **Cible** (`T-01`) : une composante de nature Cible sans trace exécutée sur une cible réelle est `ouverte`
  (`ACCEPTANCE-CRITERIA.md`, `defaults.target` de `TASK-REGISTRY.yaml`). Aucune cible réelle n'existe (`APPROVAL.md`).
- **Objection non résolue** (`O-01`, `O-02`, `DEC-13`) : une objection P0 ou P1 ouverte interdit `établie` sur son périmètre
  (résultat ou composantes) ; elle est levée par son auteur ou par un second relecteur indépendant, jamais par le coordinateur seul.
- **Protocole** (`P-01`, arbitrage B01 N11) : un livrable `EXP-*` sans cible réelle porte `label: protocole` et aucun verdict établi.
- **`static_psk`** (`M-01`, `NV-R2`, `SG-8`, `DEC-17`) : cite `NV-01` et `NV-02` et dit que la population peut être vide ;
  `N-01` exige son atteignabilité pour être établie. **Vivacité** : hypothèses d'équité nommées (`M-02`, `SR-06`).

## 8. Critères de validité d'une « établie » (`ACCEPTANCE-CRITERIA.md`, « Contrôles de validité »)

Un verdict établi exige le bloc `validity` : non-vacuité par mode déclaré avec identifiant `-Enn` et témoin (`N-01`) ;
sensibilité : mutation, copie du modèle, attendu écrit avant l'exécution, observé, détection, ou explication revue (`N-02`,
`NV-R3`) ; circularité : un argument par élément examiné et par clause importée, non vide, d'au moins 40 caractères, nommant
l'élément, distinct des autres, rejoué par un tiers (`N-03`, réserve B12 N-4) ; reproduction et relecteur distincts du
producteur (`N-04`) ; aucun contre-exemple dans la portée (`V-07`) ; mutation de clause importée rejouée ou signalée
(`N-05`). Limite (réserves B12 N-4 et B13 R-5, règle `L-01`) : une circularité reformulée ou un test creux de plus de
40 caractères nommant son sujet passe le script ; la revue de chaque lot le juge.

## 9. Table mutation vers lot (arbitrage B01 N10, `ACCEPTANCE-CRITERIA.md` l. 33-38)

**Proposé** : déduit des `obligations` et `deliverable` de `TASK-REGISTRY.yaml` ; le script vérifie que chaque lot existe,
porte une obligation visée et n'est pas un lot Rust (mutations sur modèles de vérification seulement, `AGENTS.md`). Le propriétaire
de chaque lot confirme le rattachement. Source : [mutation-lot.yaml](mutation-lot.yaml).

| Mutation | Retrait ou ajout | Obligations | Lot porteur ; autres lots | Résultat négatif attendu |
| --- | --- | --- | --- | --- |
| `MUT-01` | Retirer la consommation du challenge | FRA-02 | `TAM-FRA-02` ; `TAM-05`, `TLA-02` | FRA-02-P01 et FRA-02-P02 (au plus une consommation, unicité de l'acceptation) sont contredites : deux RequestAccepted portent le même couple gateway-challenge sur des instants ou des transactions distincts (rejeu, MEN-09 ; MEN-03 pour la concurrence en TLA+). La non-vacuité FRA-02-E01 reste atteinte. |
| `MUT-02` | Retirer la liaison à la gateway | FRA-02, AUT-01 | `TAM-FRA-02` ; `TAM-05`, `TAM-04` | FRA-02-P03 (liaison à la connexion et à la gateway) est contredite : une acceptation sur la gateway g' d'un challenge émis par g (MEN-08, rejeu vers une autre gateway) ; l'accord d'AUT-01 sur la gateway attendue est contredit dans TAM-04. |
| `MUT-03` | Ajouter une divulgation du PSK | CLE-02, CLE-05, CLE-03 | `TAM-06` ; `TAM-07`, `TAM-08` | La propriété de secret du PSK (CLE-02, CLE-05 pour la sortie du protocole) est contredite sous la divulgation ajoutée : le PSK est dans la connaissance de l'adversaire après l'instant de divulgation (trace attendue) ; hors divulgation, le résultat nominal est inchangé. En static_psk la conséquence de la divulgation du PSK statique (CLE-03) est rapportée, NV-01 et NV-02 cités. |
| `MUT-04` | Rendre la signature possible sans handshake correspondant | ETAT-03 | `TLA-04` ; `TLA-03`, `CMP-05` | ETAT-03 est contredite : un commit signé sans confirmation valide ni observation d'un handshake du pair avec le candidat de la transaction courante. Sous IFC-04-permissive le contre-exemple se rapporte « contredite dans le modèle » ; le résultat sous contrat restreint est donné à côté (DEC-11, DEC-12). |
| `MUT-05` | Autoriser un rollback après la signature | ETAT-06, ETAT-05 | `TLA-04` ; `TLA-05`, `TAM-04` | ETAT-06 est contredite : une trace où le slot est restauré après la signature du commit (perte du commit, erreur d'envoi ou fermeture QUIC) ; ETAT-05 reste établie dans la portée avant le point de non-retour. |
| `MUT-06` | Retirer la persistance préalable du plancher | ETAT-04, ETAT-08 | `TLA-06` ; `TLA-04`, `TLA-07`, `EXP-06` | ETAT-04 est contredite : une panne entre la signature et la synchronisation laisse un commit signé dont le plancher manque après redémarrage. Dans EXP-06 aucun résultat négatif n'est observé : le livrable est un protocole, verdict ouverte. |
| `MUT-07` | Laisser agir un propriétaire obsolète | ETAT-01, ETAT-07 | `TLA-01` ; `TLA-08`, `TLA-02`, `TAM-09` | ETAT-01 et ETAT-07 sont contredites : une écriture d'un propriétaire de génération antérieure modifie le slot courant, ou restaure un pair retiré, son ancien PSK ou un état moins protecteur (MEN de révocation et de réadmission). |

## 10. Contrôle `DEC-09` dans `validate_registry.py`

Pour chaque obligation du catalogue (51) et chaque nature de sa colonne « Nature » (112 couples), une tâche de la famille de la
méthode doit porter l'obligation (`obligations`). Familles : Secret, Authentification, Accord, Accord injectif, Équivalence :
`TAM` ; Unicité : `TAM` ou `TLA` ; État, Vivacité, Atteignabilité, Persistance : `TLA` ; Temps : `TIM` ; Fonctions, Audit :
`RUST` ; Composition : `CMP` ; Cible : `EXP`. Résultat sur le registre actuel : **112 couples sur 112 portés, aucun écart**.
`TASK-REGISTRY.yaml` n'est pas modifié. La sortie du validateur rappelle que **ce comptage n'est pas une couverture de preuve**
(arbitrage B01 N9) : une obligation portée par un lot n'est ni modélisée, ni établie. Le choix des familles est une lecture
du tableau « Natures de propriété et méthodes envisagées » (par exemple Persistance : TLA+ ; l'`EXP` de validation système n'est
pas exigé) ; `schema.yaml` et le validateur portent la même table, le script le contrôle.

## 11. Validateur et API pour `IND-01`

`check_prop_schema.py` expose `load_reference`, `validate_result(result, ref, allow_example)`, `validate_property_registry`,
`validate_property_card`, `validate_legacy_header`, `stale_inputs`, `tool_symbol`. Un import réel appelle
`validate_result(doc, allow_example=False)`. Un document mal formé produit des constats (`H-02`), jamais une exception
(réserve B12 N-4). Exécution : `python3 -I formal/properties/prop-schema/check_prop_schema.py` (sortie finale `errors: N`).
Le script échoue si un exemple valide est refusé, si un cas invalide passe ou déclenche une autre règle que celle qu'il nomme,
si une règle machine n'a aucun cas, si la table mutation vers lot s'écarte du registre, ou si un en-tête hérité cesse d'être valide.

Couverture : la règle « une règle machine a au moins un cas » n'est pas une couverture de branches. Les branches qui portent un
contrôle distinct (portée d'une objection, état plus favorable, argument par clause importée, `custom_description`, `allow_example=False`,
document mal formé) ont chacune leur cas, et le harnais de mutations du script (hors dépôt) les rejoue ; un cas par règle ne suffit pas à le
démontrer pour une branche nouvelle.

## 12. Catalogue des règles

| Règle | Énoncé | Source | Contrôle |
| --- | --- | --- | --- |
| `H-01` | Un en-tête hérité porte les onze clés du bloc provisoire et un verdict parmi les trois valeurs. | RESULT-HEADER.md | script |
| `H-02` | Un résultat porte schema_version 1, kind result et toutes les clés requises (aucune omise). | RESULT-HEADER.md ; DEC-05 | script |
| `H-03` | Les entrées (inputs) portent chacune une empreinte ; les artefacts un sha256. | ACCEPTANCE-CRITERIA.md (lot livrable) | script |
| `H-04` | Un exemple est marqué example: true ; un import réel (IND-01) refuse les exemples. | PROP-SCHEMA | script |
| `V-01` | Le verdict est l'une des trois valeurs ; pas de quatrième. | ACCEPTANCE-CRITERIA.md | script |
| `V-02` | Un verdict ouvert porte ce qui a été essayé, le motif et la reprise. | ACCEPTANCE-CRITERIA.md (lot ouvert) | script |
| `V-03` | Un résultat établie nomme ses hypothèses avec leur état de justification, ou justifie leur absence. | ACCEPTANCE-CRITERIA.md (résultat conditionnel) | script |
| `V-04` | Portée déclarée parmi cinq natures, bornes, états exclus et cause d'interruption. | ACCEPTANCE-CRITERIA.md (Portée) | script |
| `V-05` | Établie exige toutes les composantes établies ; contredite exige une composante contredite. | ACCEPTANCE-CRITERIA.md (obligation agrégée) | script |
| `V-06` | Contredite rattache la trace, les événements, les hypothèses, les clauses et une qualification. | ACCEPTANCE-CRITERIA.md (Contre-exemples) | script |
| `V-07` | Établie déclare qu'aucun contre-exemple n'a été trouvé dans la portée. | ACCEPTANCE-CRITERIA.md (Contre-exemples) | script |
| `N-01` | Établie consigne une atteinte de l'antécédent par mode déclaré (ou une inapplicabilité justifiée) ; l'identifiant -Enn relève d'une obligation des property_ids. | ACCEPTANCE-CRITERIA.md (Non-vacuité) ; NV-R1 | script |
| `N-02` | Établie consigne au moins une mutation avec attendu écrit avant l'exécution, observé, détection ; sans détection, explication revue. | ACCEPTANCE-CRITERIA.md (Sensibilité) ; NV-R3 | script |
| `N-03` | Établie consigne un argument de circularité par élément examiné : non vide, non creux, nommant l'élément, distinct des autres, rejoué par un tiers. | ACCEPTANCE-CRITERIA.md (Circularité) ; B12 N-4 | script |
| `N-04` | Établie : relecteur désigné et distinct du producteur ; reproduction par un tiers. | ACCEPTANCE-CRITERIA.md (Revue) | script |
| `N-05` | Un import dont la clause n'a pas de mutation rejouée est signalé dans flags. | NV-R3 | script |
| `I-01` | Chaque import remplit les dix-huit champs de la fiche. | SPEC-INTERFACES §7 | script |
| `I-02` | La clause importée existe dans interfaces.yaml. | SPEC-INTERFACES §7 | script |
| `I-03` | Une clause refusée pour circularité n'est pas importable. | SPEC-INTERFACES §8 | script |
| `I-04` | Variante nommée pour IFC-02, IFC-04, IFC-06, IFC-11, cohérente avec la variante de la clause. | SPEC-INTERFACES §7 ; DEC-11 ; DEC-12 | script |
| `I-05` | Le résultat hérite des hypothèses transitives de chacun de ses imports ; transitive_hypotheses contient au moins les hypothèses de la clause dans interfaces.yaml, fermées par depends_on_hyp de hypotheses.yaml. | SPEC-INTERFACES §7 ; DEC-12 | script |
| `I-06` | hypotheses_status couvre chaque hypothèse transitive de l'import. | SPEC-INTERFACES §7 | script |
| `I-07` | Une clause non justifiée, relayée, à source tierce non lue ou à mesurer sur cible, ou une hypothèse à mesurer (état lu au registre, non à la déclaration), s'importe avec le verdict ouverte (DEC-16) ; le résultat qui porte un import forcé à ouverte n'est pas établie. | SPEC-INTERFACES §7 ; B13 R-1 ; DEC-11 | script |
| `I-08` | Chaque import est cité par au moins une composante (depends_on_imports) ; une composante qui dépend d'un import ouvert n'est pas établie. | DEC-11 | script |
| `I-09` | Aucune hypothèse n'est déchargée par un import ni tenue dans un état plus favorable que celui de l'import ou du registre des hypothèses, et au rang le plus faible porte l'état même du registre ; une hypothèse que le registre dit à mesurer ou non déchargée n'est pas déclarée déchargée ; ailleurs, une décharge n'est acceptée que par une mesure avec target_real: true sur le résultat et sur la décharge et une trace suivie par Git dans le dépôt, et elle seule lève la borne du registre ; une fiche H-ETAT03 ne l'est que par une mesure sur cible tracée. | SPEC-INTERFACES §7 ; DEC-12 | script |
| `I-10` | importing_result de chaque fiche est l'identifiant du résultat. | SPEC-INTERFACES §7 | script |
| `I-11` | Sous une variante stricte ou d'implémentation, le pendant permissif est non vide et existe. | B13 R-3 ; DEC-12 | script |
| `I-12` | Un producteur « aucun » ou une révision non SHA ne s'importe pas comme établie. | SPEC-INTERFACES §7 | script |
| `I-13` | Une clause justifiée par lecture du code reste importable mais figure parmi les hypothèses résiduelles du résultat (residual_assumptions). | SPEC-INTERFACES l.103 (« lecture du code ») | script |
| `T-01` | Une composante Cible sans trace exécutée sur cible réelle est ouverte. | ACCEPTANCE-CRITERIA.md (Cible) ; TASK-REGISTRY defaults.target | script |
| `O-01` | Une objection P0 ou P1 non résolue interdit établie sur son périmètre ; la portée est « result » ou une liste non vide de composantes existantes. | DEC-13 | script |
| `O-02` | Une objection est levée par son auteur ou par un second relecteur indépendant, jamais par le coordinateur seul. | DEC-13 | script |
| `P-01` | Un livrable EXP sans cible réelle porte l'étiquette protocole et aucun verdict établie. | ARBITRAGE-B01 N11 | script |
| `S-01` | Le statut opérationnel (prêt, revu, périmé) est distinct du verdict et ne reprend aucune de ses valeurs. | DEC-15 | script |
| `S-02` | Revu exige un relecteur distinct du producteur ; périmé exige le motif et l'entrée changée. | DEC-15 ; IND-01 | script |
| `S-03` | Revu exige status.review {ref, verdict, reviewer, reviewed_commit} : ref est un chemin relatif d'un fichier existant, verdict du vocabulaire d'acceptation, reviewer distinct du producteur et égal à reviewed_by, reviewed_commit un SHA du dépôt ; prêt ne porte aucune revue. | DEC-13 ; DEC-15 ; IND-01 | script |
| `M-01` | Un résultat static_psk cite NV-01 et NV-02, dit que la population peut être vide et, sans atteinte, n'est pas établie. | NV-R2 ; SG-8 ; DEC-17 | script |
| `M-02` | Une nature Vivacité nomme ses hypothèses d'équité. | SPEC-SEMANTICS SR-06 | script |
| `M-03` | Un résultat sous la variante implémentation cite les écarts D-xx. | SPEC-SEMANTICS SR-07 ; DEC-16 | script |
| `M-04` | Modes et backends appartiennent aux vocabulaires du référentiel. | SPEC-SEMANTICS SR-05 | script |
| `C-01` | Identifiant <obligation>-Pnn ou -Enn, obligation du catalogue. | DEC-02 | script |
| `C-02` | La fiche porte tous les champs du catalogue. | catalogue l.314-362 | script |
| `C-03` | Une propriété en forme d'implication cite une atteignabilité -Enn du même registre et de la même obligation. | SPEC-SEMANTICS NV-R1 | script |
| `C-04` | Les symboles d'outil et les symboles hérités sont ceux de la table de correspondance. | SPEC-SEMANTICS naming | script |
| `C-05` | Une fiche static_psk cite NV-01, NV-02 et la population possiblement vide. | NV-R2 ; SG-8 | script |
| `C-06` | La correspondance Rust porte sa propre révision quand elle est examinée. | ACCEPTANCE-CRITERIA.md l.14-15 | script |
| `C-07` | Menaces, hypothèses, événements et natures existent au référentiel ; les natures sont celles du catalogue pour l'obligation. | catalogue l.314-362 | script |
| `C-08` | Les identifiants d'un registre sont uniques. | DEC-02 | script |
| `C-09` | Le résultat résumé d'une fiche est l'un des trois verdicts ; établie renvoie à un résultat. | ACCEPTANCE-CRITERIA.md | script |
| `L-01` | Une circularité reformulée ou un test creux n'est pas détecté par script : relève de la revue. | B12 R-5 ; B13 R-5 | revue |
| `L-02` | Un changement de quantificateur, de population, d'observable ou de condition est une révision de propriété approuvée par le relecteur du lot (DEC-13, SG-7). | ACCEPTANCE-CRITERIA.md (Fidélité normative) | revue |
| `L-03` | La propagation automatique de l'état périmé relève d'IND-02 ; ce schéma fournit seulement les empreintes d'entrée. | IND-02 | revue |

## 13. Limites

- `contract_variant` est obligatoire et non nul dans la fiche d'import ; pour un contrat sans variante (hors `IFC-02`, `IFC-04`, `IFC-06`, `IFC-11`)
  la valeur attendue est `n/a`.
- L'héritage des hypothèses est contrôlé contre celles de la **clause** dans `interfaces.yaml`, non contre celles de tout le contrat
  (arbitrage du coordinateur, B14) : la liste d'un contrat est exactement l'union des listes de ses clauses (vérifié sur les onze
  contrats), l'exiger entière surapproximerait l'héritage (un import d'`IFC-04.c6`, clause `ml_kem`, hériterait aussi des deux fiches
  `H-ETAT03` `static_psk`). Le producteur peut en ajouter (`transitive_hypotheses` inclut celles des imports de la clause).
  La liste de la clause n'est pas fermée : elle est complétée par les dépendances déclarées au registre (`depends_on_hyp`),
  transitivement, pour les hypothèses de la clause comme pour celles ajoutées par le producteur (relecture R4, I-2). Toute
  fiche `H-ETAT03` entraîne ainsi `HYP-09` et `HYP-18`, puis `HYP-08` (dont dépend `HYP-09`). La clause et `interfaces.yaml`
  ne sont pas modifiés. Cette fermeture porte sur les imports, non sur les hypothèses posées directement par un résultat.
- `DEC-13` : le coordinateur est reconnu par une liste de noms codée en dur et le rôle `second_reviewer` est déclaratif ; le script ne prouve
  pas l'indépendance réelle du second relecteur.
- `S-03` ne lit pas le document de revue : ni son verdict, ni son auteur, ni le commit qu'il relit. Le relecteur est distinct du producteur par nom
  déclaré ; l'indépendance réelle n'est pas prouvée. `ref` est résolu contre `PROP_SCHEMA_ROOT` (ou la racine du dépôt) à l'exécution, pas contre
  une révision Git.
- `check_prop_schema.py` lève `RuntimeError` hors dépôt sans `PROP_SCHEMA_ROOT` : `IND-01` doit le fixer ou l'importer depuis le dépôt.

- En-têtes existants non conformes : cinq en-têtes de livrables ne sont pas du YAML valide et les `REVIEW-*.md` (onze au commit `9537a99c`) portent un
  autre vocabulaire de verdict ; non modifiés ici, à traiter par l'import d'`IND-01`. Fichiers listés au rapport de tâche.
- Aucun résultat réel : les exemples sont fictifs (`example: true`) ; SG-5 reste en vigueur jusqu'à l'acceptation.
- Le script ne vérifie ni qu'un témoin de trace existe, ni qu'un modèle tourne, ni la fidélité d'un énoncé (`L-02`, `SG-7`).
- Les empreintes des `inputs` sont recopiées, non recalculées par le script (`IND-01`/`IND-02`).
- Les attachements mutation vers lot sont des propositions. Le lot `CMP-05` y figure pour la mutation « sans handshake »
  par déduction d'obligation, pas de livrable de mutation.
- `FRA-02-P01` à `P03` et `E01` sont des fiches d'exemple proposées, pas le contenu de `PROP-FRA` (B15).
