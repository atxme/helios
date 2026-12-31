# REV-PLAN : affectations et grille de contrôle (B18)

## Règle

Le relecteur d'un lot n'en est pas l'auteur, ne corrige pas ce qu'il relit et ne
lit que le livrable, ses sources et ses contrôles. Il travaille en lecture
seule. Un bloquant corrigé est relu ; une correction non relue est écrite comme
telle dans le point d'étape.

## Affectations

| Revue | Objet | Auteur attendu | Relecteur | Entrée |
| --- | --- | --- | --- | --- |
| `REV-TAM` | résultats symboliques | producteur des blocs `TAM` | agent distinct, contexte neuf | `TAM-RESULTS` |
| `REV-TLA` | résultats d'état | producteur des blocs `TLA` | agent distinct, contexte neuf | `TLA-13` |
| `REV-TIM` | résultats temporels | producteur des blocs `TIM` | agent distinct, contexte neuf | `TIM-RESULTS` |
| `REV-COMP` | composition et interfaces | producteur des blocs `CMP` | agent qui n'a produit aucune des interfaces | `CMP-04`, `CMP-05`, `EXP-RESULTS` |
| `REV-RUST` | correspondances et expériences | producteur des blocs `RUST` | agent distinct, contexte neuf | `RUST-RESULTS`, `EXP-RESULTS` |
| `REV-GATE` | consolidation | coordinateur | responsable humain pour les arbitrages | les cinq revues |

Le modèle de chaque agent se choisit au lancement, pas ici.

## Grille commune

1. **Fidélité** : l'énoncé dit ce que le contrat dit, ni plus ni moins ; la
   clause citée le porte.
2. **Non-vacuité** : l'antécédent est atteint par une trace, celle que la fiche
   nomme.
3. **Mutation** : la mutation contredit la fiche, et elle seule est attendue.
4. **Hypothèses** : déclarées, pas plus fortes que nécessaire, sans cycle.
5. **Sorties** : toute vivacité nomme ses issues, dont l'arrêt, et son équité.
6. **Profils** : un profil revendiqué ne contredit pas trivialement l'énoncé.
7. **Cohérence** : pas de contradiction entre registres.
8. **Reproduction** : commandes, versions d'outils et sorties, depuis un arbre
   propre ; un échec ou un non-terminé est écrit tel quel.
9. **Limites** : bornes et abstractions écrites ; aucun verdict au-delà.

## Grille par revue

| Revue | En plus |
| --- | --- |
| `REV-TAM` | profils adverses effectifs, restrictions qui excluraient une attaque, lemmes auxiliaires prouvés |
| `REV-TLA` | entrelacements, équité déclarée, taille des bornes, abstraction du pilote et du disque |
| `REV-TIM` | sources d'horloge, veille, recul et saut, bornes numériques |
| `REV-COMP` | hypothèses de l'un déchargées par l'autre, interfaces identiques, cycles |
| `REV-RUST` | révision figée, correspondance point par point, expériences sur cible et non sur WSL2 |

## Reste avant la première revue

Aucun résultat à relire n'existe : ce plan ne lance rien.
