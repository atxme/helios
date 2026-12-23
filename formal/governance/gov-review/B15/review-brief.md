# B15 — consigne de relecture (une tâche)

Lis `common.md`, la consigne de la tâche (`tN-brief.md`), puis le rapport du producteur comme une suite d'affirmations non vérifiées. Tu es indépendant : lecture seule sur le worktree, pas de sous-agent.

Tu es aussi le relecteur au sens de `DEC-13`/SG-7 : tu approuves ou refuses **chaque** révision de quantificateur, population, observable ou condition de compromission.

## À vérifier, par ordre d'importance
1. **Fidélité** : pour chaque obligation, relis le contrat courant et le catalogue, puis juge si les `-Pnn` disent bien cela, ni plus faible ni plus fort. Cherche un comportement interdit par l'obligation que toutes les propriétés laisseraient passer : c'est le défaut le plus grave.
2. **Falsifiabilité** : énoncé vrai par construction, antécédent impossible, hypothèse qui impose le résultat, variable libre ou quantificateur manquant, événement employé hors de sa définition dans `events.yaml`.
3. **Non-vacuité** : chaque `-Enn` atteint-il vraiment l'antécédent, dans chaque mode déclaré ?
4. **Exploitabilité** : un modélisateur Tamarin ou TLA+ peut-il écrire le lemme sans reposer de question ? Prends-en trois et esquisse-les.
5. **Réfutations et mutations** : la mutation nommée produit-elle le contre-exemple annoncé ?
6. Lots porteurs, ambiguïtés, réexamens de corrections, ancres (échantillon d'au moins 20, sur la ligne exacte), couverture clause par clause.
7. Validateur : lance `check_props.py`, essaie 6 mutations de ton choix dans une copie sous `~/.cache/helios-formal/b15/review-mut/`, vérifie que chaque affirmation « contrôlé par le script » l'est. Supprime ta copie ensuite.

Commandes lentes : en parallèle, 4 processus au plus.

## Rendu
`~/.cache/helios-formal/b15/tN-review.md` : conformité (✅/❌), qualité (approuvé / avec réserves / refusé), constats Critique / Important / Mineur avec `fichier:ligne`, pourquoi, correction proposée ; décision sur chaque révision SG-7 ; ce que tu n'as pas vérifié. Réponse finale : verdicts, comptes, chemin.
