# Rapport T1 : PROP-SCHEMA (B14)

Statut : DONE_WITH_CONCERNS. Worktree ~/helios-wt/formal-b14, branche formal-v5/B14.
Commits : 85b217e2 (contrôle DEC-09 dans validate_registry.py), 0dde73be (formal/properties/prop-schema/).

## Fichiers
- formal/properties/prop-schema/PROP-SCHEMA.md : en-tête YAML (reviewer: à désigner, verdict ouverte), format, règles, table mutation -> lot, DEC-09, migrations, limites.
- schema.yaml : vocabulaires, champs requis, table des symboles d'outil, familles DEC-09, 50 règles (47 machine, 3 de revue) avec source et cas invalide qui les couvre.
- mutation-lot.yaml : 7 mutations de référence, lot porteur, autres lots, résultat négatif attendu (statut proposé).
- check_prop_schema.py : validateur et API (validate_result, validate_property_registry, validate_property_card, validate_legacy_header, stale_inputs, tool_symbol, load_reference).
- examples/ : property-FRA-02.yaml (FRA-02-P01..P03, E01), result-established, -contradicted, -open (statut périmé), -import-ifc04 (IFC-04.c3, IFC-04-strict, composante Cible sans trace), -objection-p1, -protocol, legacy-header ; examples/invalid/invalid-cases.yaml (74 cas par correctif d'un exemple valide).
- formal/governance/tools-pin/validate_registry.py : contrôle DEC-09 (option --catalogue).

## Décisions de format (sources)
- En-tête étendu sans casse (RESULT-HEADER, B01 P1-1) : MIG-1 (les 11 clés restent valides ; 23/23 en-têtes hérités valides au script), MIG-2 (résultat = YAML kind result), MIG-3 (REVIEW-*.md hors schéma).
- Fiche de propriété = champs du catalogue l.314-362 ; Rust avec révision propre (ACCEPTANCE l.14-15).
- Identifiants DEC-02 et table des symboles (SPEC-SEMANTICS l.498-509, semantics.yaml l.3512) ; symboles hérités en liste fermée.
- Trois verdicts exactement ; ouverte = tried/reason/resume ; portée à cinq natures, bornes, états exclus, cause d'interruption.
- Import (SPEC-INTERFACES §7-8, DEC-11, DEC-12) : 18 champs, clause refusée non importable, variante nommée (IFC-02/04/06/11) cohérente avec la clause, héritage des hypothèses (résultat et composante), pas de décharge croisée, H-ETAT03 déchargée seulement par mesure sur cible, clauses non justifiée (39) + relayée (42) + mesure sur cible requise => import ouverte, pendant permissif non vide (B13 R-3).
- Cible sans trace => composante ouverte ; objection P0/P1 ouverte interdit établie, levée par auteur ou second relecteur (DEC-13) ; EXP sans cible => label protocole (B01 N11).
- Statut opérationnel prêt/revu/périmé distinct du verdict (DEC-15) ; stale_inputs détecte, ne propage pas (IND-02).
- Établie exige validity : non-vacuité par mode, sensibilité (attendu avant exécution), circularité (contenu : longueur, nomme son sujet, distinct, rejoué par un tiers, un argument par clause importée : B12 N-4), reproduction distincte, aucun contre-exemple.
- Robustesse : un document mal formé produit des constats H-02, jamais une exception (B12 N-4, plantage).

## Écarts DEC-09
Aucun : 51 obligations, 112 couples (obligation, nature), 112 portés par une tâche de la famille de la méthode. TASK-REGISTRY.yaml non modifié. Sortie : "ce comptage n'est pas une couverture de preuve (arbitrage B01 N9)". Détection d'un écart vérifiée sur une copie du registre (OBS-01/Cible retiré des EXP : 1 erreur). Le choix des familles est ma lecture du tableau des méthodes (Secret, Équivalence -> TAM ; Persistance -> TLA seul ; Audit, Fonctions -> RUST) ; la table est dans schema.yaml et dans le validateur, le script contrôle leur égalité.

## Validateurs
Tous les check_*.py et validate_registry.py passent avant chaque commit, dont aud-07 check_anchors (failures=0). check_prop_schema.py : rules=50 cases=74 examples=8 mutations=7, errors: 0. validate_registry.py : tasks=113 batches=60 errors=0, ligne DEC-09 ci-dessus.

## Mutations du script (copie hors dépôt, PROP_SCHEMA_ROOT pointant le dépôt)
80 mutations, 80 détectées : 47 désactivations d'une règle (une par règle machine), 30 mutations de texte (seuils, comparaisons, conditions de circularité, de résolution d'objection, de variante, de pendant permissif, de Cible, etc.), 3 mutations du schema.yaml (quatrième verdict, covered_by cassé, forced_open vidé). Première passe : 4 survivantes (V-01 sur import, I-07 par hypothèse à mesurer, I-07 par justification, T-01 avec ref renseignée) et un défaut du harnais ; 4 cas invalides ajoutés (INV-71 à INV-74), seconde passe 80/80. Le harnais est dans le scratchpad, non commité.

## Limites et points d'attention
1. Numérotation FRA-02 : la consigne demandait P01/P02/E01 pour les deux énoncés du catalogue ; SPEC-SEMANTICS l.509 et MODEL-SEMANTICS l.79-83 les nomment P02/P03 (P01 = au plus une consommation). Fiche d'exemple : P01 (MODEL-SEMANTICS, proposé), P02 = unique_acceptance, P03 = connection_binding, E01. Les noms demandés existent ; à trancher par le coordinateur.
2. Huit clauses IFC "source tierce à lire" ne sont pas forcées ouvertes (la consigne ne vise que les 81 et la mesure sur cible) ; décision laissée au coordinateur.
3. Table mutation -> lot : déductions "proposé" ; CMP-05 y figure par obligation (ETAT-03), non par livrable de mutation.
4. 5 en-têtes existants ne sont pas du YAML valide (comptés, non modifiés, hors champ) ; 10 REVIEW-*.md portent un autre verdict d'acceptation (hors schéma).
5. Le script ne juge pas le fond d'un argument de circularité ni l'existence d'une trace (B12 N-4, B13 R-5 : limite L-01).
6. ROOT surchargeable par PROP_SCHEMA_ROOT (utile pour les mutations hors dépôt).
7. L'en-tête de PROP-SCHEMA.md est verdict ouverte, reviewer à désigner : revue, puis acceptation et levée de SG-5 par la session hôte ; TASK-REGISTRY et BATCHES non touchés.

## Round 1 (arbitrages du coordinateur)
1. Numérotation FRA-02 : le dépôt fait foi (P01 à P03 plus E01) ; phrase ajoutée à PROP-SCHEMA.md §4 avec le renvoi à SPEC-SEMANTICS l.509 et MODEL-SEMANTICS l.79-83.
2. « source tierce à lire » (8 clauses) forcée ouverte à l'import (règle I-07, DEC-16, SPEC-INTERFACES l.103) ; cas invalide INV-75. « lecture du code » reste importable mais doit figurer dans residual_assumptions (nouvelle règle I-13, cas INV-76) : ce n'était pas déjà le cas. Mutations rejouées : 83 appliquées, 83 détectées (48 désactivations de règle dont I-13, 32 mutations de texte, 3 de schéma).
3. CMP-05 annoté « rattaché par son obligation ETAT-03, pas parce qu'il livre une mutation » dans mutation-lot.yaml.
4. En-têtes existants : limite ajoutée à PROP-SCHEMA.md §13 (traitement par l'import IND-01). Non parsables (5) : aud-01/README-11-15.md, aud-01/README-16-22.md, aud-01/REVIEW-B03.md, aud-01/REVIEW-B04a.md, aud-03/AUD-03.md. REVIEW-* à autre vocabulaire (10) : aud-01/REVIEW-B04b.md, aud-02/REVIEW-B05-AUD-02.md, aud-03/REVIEW-B05-AUD-03.md, aud-08/REVIEW-B07.md, aud-08/REVIEW-B08.md, aud-gate/REVIEW-B10.md, reference/REVIEW-B11.md, REVIEW-B12.md, REVIEW-B13.md, spec-gate/REVIEW-B14-SPEC-GATE.md.

## Round 2 (review fixes, REVIEW-B14-PROP-SCHEMA.md §6)
Commits : 089007aa (code, schema, exemples, cas invalides), 07eb72d2 (PROP-SCHEMA.md).
- Correction 1, P1-1 (O-01) : portée d'une objection = "result" ou liste non vide de composantes existantes. Cas INV-77 (absente), INV-78 (vide), INV-79 ("autre"), INV-80 (composante inconnue).
- Correction 2, P1-2 (I-05) : transitive_hypotheses doit contenir les hypotheses de la clause dans interfaces.yaml. Cas INV-82, INV-83 sur le nouvel exemple result-established-import.yaml (établie avec import établi IFC-01.c6). Écart au point 2 de la revue : les hypotheses du CONTRAT ne sont pas exigées (presque chaque contrat porte une hypothèse « mesure sur cible requise » : tout import serait forcé ouvert, aucun exemple établi possible) ; dit en §13, à arbitrer par le coordinateur.
- Correction 3, P2-1 (I-09) : état d'hypothèse du résultat au plus égal en faveur à celui de l'import (hypothesis_state_rank dans schema.yaml). Cas INV-84, INV-85.
- Correction 4 : INV-81 (objection par composante), INV-86 (allow_example=False, champ allow_example des cas), INV-87 (document mal formé, handler d'exception), INV-88 (argument de la clause importée), INV-89 (custom_description). Facultatifs faits : P3-1 INV-90 (protocole sur non-EXP), P3-2 INV-91 (reachability_id lié aux property_ids, N-01).
- Correction 5 : PROP-SCHEMA.md §11 (un cas par règle n'est pas une couverture de branches), §13 (contract_variant "n/a", héritage clause vs contrat, limites DEC-13, RuntimeError sans PROP_SCHEMA_ROOT), §6 mis à jour, catalogue des règles régénéré. 
- Mutations rejouées hors dépôt : 95 appliquées, 95 détectées (la suppression du gestionnaire d'exception l'est par plantage du script) ; les 6 survivantes de la revue (O-01 composantes, P-01 protocole, N-03 clause importée, H-04 allow_example, H-02 handler, custom_description) sont détectées, plus 6 mutations des nouvelles branches.
- Validateurs : tous passent ; check_prop_schema.py rules=51 cases=91 examples=9, errors: 0. Le compteur d'en-têtes REVIEW passe à 11 (REVIEW-B14-PROP-SCHEMA.md).
