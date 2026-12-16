# B14 tâche 2 : IND-01 (rapport)

Commit : 25ab8eb4 (branche formal-v5/B14, au-dessus de ef049d71). Statut : DONE_WITH_CONCERNS.

## Fichiers (formal/results/ind-01/)
import_results.py, tracking.yaml (généré), SUIVI.md (généré), check_ind01.py, mutation_harness.py, IND-01.md,
fixtures/scenarios.yaml (16 résultats d'essai) et fixtures/legacy-*.md.fixture (5 en-têtes hérités d'essai).

## Choix
- Motifs : résultats formal/{properties,models,implementation,validation,results}/**/result-*.yaml ; fiches formal/properties/**/property-*.yaml ; hérités formal/**/*.md avec en-tête portant task. Dossiers examples/, fixtures/, invalid/ exclus.
- Validation par check_prop_schema (chargé du dépôt visé, PROP_SCHEMA_ROOT fixé) : validate_result(allow_example=False), validate_property_registry, validate_legacy_header, stale_inputs, load_reference. Aucune règle recopiée.
- Hérités : 24 importés (dont IND-01.md), 16 non importables listés (5 en-têtes illisibles, 11 REVIEW-*), sans échec.
- États prêt/revu/périmé, définis dans IND-01.md §4. Péremption directe : blob (git ls-tree HEAD) ou sha256, version d'outil contre TOOLS-PIN.md §1.2, producteur direct (un niveau, test du non-propagé).
- Revue consignée : convention status.review {ref, verdict} (PROP-SCHEMA ne la valide pas : besoin à signaler, PROP-SCHEMA non modifié).
- « Instruite et revue » : état revu, verdict de revue accepté*, aucune objection P0/P1 ouverte, et pour ouverte tried+reason non vides.
- SUIVI.md sur registre vide : dit qu'aucun résultat n'est enregistré (SG-5), 51 obligations « aucun résultat noté », DEC-09 non présenté comme couverture.

## Validateurs
Tous les check_*.py et validate_registry.py : errors 0 / rc 0 (check_ind01 inclus : fixtures, déterminisme sur deux dépôts neufs, --check, fichiers commités).

## Mutations
24 mutations de import_results.py (copie hors dépôt) : 24 détectées, 0 survivante. Première passe : M02 (fichier sha256 absent) survivait ; scénario R-STALE-SHA256-ABSENT ajouté.

## Limites
Aucun résultat réel (testé sur fixtures). Comparaison à HEAD, pas à l'arbre de travail non commité. Identification du producteur d'un import par result_id ou tâche unique (lecture proposée). Alias d'outils TOOLS-PIN déduits du tableau (heuristique ; outils ambigus non jugés). Propagation transitive, PR, CI : IND-02. IND-01.md porte verdict ouverte, reviewer à désigner. Mutation harness ~4 minutes.

## Round 1 (review fixes)

Commits : 38e008ec (review file + regeneration + P3-1 sentence, IND-01), 11124d67 (PROP-SCHEMA: status.review, rule S-03, 11 cases, fixtures adapted),
puis le commit PROP-SCHEMA de précision du lien au contenu, puis le commit IND-01 de vérification de la revue et des scénarios (voir git log).

- P2-1 : status.review {ref, verdict, reviewer, reviewed_commit} dans schema.yaml, PROP-SCHEMA.md (§5, §12, §13) et règle S-03 dans check_prop_schema.py (revu exige la revue ; prêt n'en porte pas ; chemin relatif sans .., fichier existant ; verdict parmi accepté / avec réserves / sous corrections listées / refusé ; reviewer distinct du producteur et égal à reviewed_by ; reviewed_commit SHA). Cas invalides INV-92 à INV-102 (11), total 102 ; exemples revu mis à jour. Choix : reviewed_commit, pas reviewed_sha256 (une empreinte du fichier ne peut figurer dans ce fichier ; le bloc status change à l'enregistrement de la revue ; l'import compare donc le résultat privé de status à reviewed_commit et à la révision). Mutations du harnais T1-style sur S-03 (scratch t2-scratch/mut_schema.py) : 10 appliquées, 10 détectées après ajout de INV-100 à INV-102 et durcissement d'INV-95 (3 survivantes à la première passe). check_prop_schema : rules=52 cases=102, errors 0.
- P2-2 : import_results.py lit l'en-tête du document de revue (verdict égal au verdict déclaré, parenthèse ignorée ; reviewed_commit compatible), vérifie que reviewed_commit existe et que le résultat sans status est identique à reviewed_commit et à la révision ; sinon périmé (revue ne couvre plus le résultat) ou prêt + anomalie si non liable. IND-01.md §4 et §7 disent exactement ce qui est vérifié et non vérifié (pas une preuve d'indépendance).
- P2-3 : 27 scénarios de fixtures (11 ajoutés pour S3, S5, S6, S7, S9, S12, S18, S20, S22, S26, S27 et pour le lien de revue), registre de fiches valide et invalide, tests unitaires de review_evidence (S6, S7, S8). mutation_harness.py : 40 mutations, 40 détectées (M32 survivait d'abord : scénario R-IMPORTER-REVIEWSTALE). Liste du relecteur S1-S29 rejouée (mut2b.py adapté) : 27 détectées ; S10, S11 équivalentes (V-02). S8 détectée par test unitaire.
- P3-1 : phrase de régénération obligatoire ajoutée au §2 d'IND-01.md (ajout/retrait/en-tête d'un .md de formal/). P3-4 : chemins Git non UTF-8 (decode replace, UnicodeError -> code 2). P3-2 : documenté (HEAD), non changé. P3-3 : mutants équivalents notés au §8.
- Notes : REVIEW-B14-IND-01.md non modifié. Fixtures : dates Git fixées, déterminisme sur deux dépôts neufs conservé. Tous les validateurs passent ; import_results.py --check et check_ind01.py verts au dernier commit.
