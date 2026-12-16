# B14 — seconde passe de relecture IND-01 (et amendement PROP-SCHEMA status.review)

Tu es relecteur, distinct du producteur. Campagne de vérification formelle Helios,
batch B14. Worktree : `~/helios-wt/formal-b14`, branche `formal-v5/B14`.
Ne commite pas. Ne lance aucun sous-agent. Pas de cargo, aucun build.

## Ce que tu relis

La première passe (déjà dans le dépôt) : `formal/results/ind-01/REVIEW-B14-IND-01.md`,
verdict « accepté avec réserves », P2 3, P3 4, corrections requises au §6 :
1. P2-3 scénarios et cas faisant détecter S3, S5, S6, S7, S9, S12, S18, S20, S22, S26, S27
   (au moins une fiche `property-*.yaml` valide et une invalide dans les fixtures).
2. P2-2 formulation de la revue « vérifiée » dans IND-01.md §4 et §7.
3. P2-1 amendement PROP-SCHEMA (consigner la revue dans le résultat, lier la revue au contenu revu).
4. P3-1 régénération de `tracking.yaml` / `SUIVI.md` au commit de la revue, phrase dans IND-01.md §2.

La première passe portait sur `25ab8eb4`. Le producteur a répondu par quatre commits :
`38e008ec`, `11124d67`, `8ef7e4b0`, `49fa05a6`.
Paquet de revue (journal, stat, diff complet `25ab8eb4..49fa05a6`) :
`~/.cache/helios-formal/b14/t2-fix1-package.diff`.
Rapport du producteur (section « Round 1 » en fin) : `~/.cache/helios-formal/b14/t2-report.md`.

Arbitrages déjà pris par le coordinateur (à vérifier, pas à rediscuter sur le principe) :
- P2-1 traité dans ce batch : PROP-SCHEMA gagne `status.review` et la règle S-03 ; le producteur
  IND-01 a eu le droit d'écrire dans `formal/properties/prop-schema/` pour ce seul champ.
- P2-2 renforcé au-delà de la formulation : le verdict de revue est lu dans l'en-tête du fichier
  de revue ; le résultat devient « périmé » quand le lien ne correspond plus.
- Lien choisi : `reviewed_commit` (le résultat, champ status exclu, comparé entre
  `reviewed_commit` et l'état courant), parce qu'un fichier ne peut porter sa propre empreinte
  et que consigner la revue modifie `status`.

Le producteur annonce : 40/40 mutations IND-01, 10/10 mutations S-03, 27/29 de tes S1–S29
(S10 et S11 dits équivalents car V-02 les rejette déjà).

## Ce que tu fais

1. Vérifie chaque correction du §6 sur le code et les textes, pas sur le rapport.
2. Rejoue les validateurs depuis le worktree :
   `for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f; done`
   et `python3 -I formal/results/ind-01/import_results.py --check`.
3. Rejoue les mutations S3 à S27 de la première passe (scripts de l'ancien relecteur dans
   `~/.cache/helios-formal/b14/review-scratch/` et `t2-scratch/`, à adapter ; travaille sur des
   copies hors dépôt). Juge toi-même si S10/S11 sont vraiment équivalents.
4. Relis l'amendement PROP-SCHEMA (`status.review`, S-03, cas INV-92..102, texte de
   PROP-SCHEMA.md) comme un changement d'un livrable déjà accepté : cohérence avec le reste du
   schéma, SG-5, DEC-13, DEC-15 (statut distinct du verdict).

## Ce que tu écris (sans commiter)

- Dans `formal/results/ind-01/REVIEW-B14-IND-01.md` : une section « Seconde passe » en fin de
  fichier (sort de chaque correction, mutations rejouées, nouveaux constats éventuels avec
  sévérité P0–P3, verdict) et mise à jour de l'en-tête (verdict final). Vocabulaire de verdict
  identique à la première passe.
- Dans `formal/properties/prop-schema/REVIEW-B14-PROP-SCHEMA.md` : une note en fin de fichier
  « Amendement status.review (B14, IND-01 tour 1) » avec ton jugement et ton verdict sur
  l'amendement.
- Ne régénère pas `tracking.yaml` / `SUIVI.md`. Dis seulement si
  `import_results.py --check` échoue après tes modifications (attendu : le coordinateur
  régénère au commit).
- Aucun chemin personnel (`/home/<utilisateur>`) dans les fichiers : écris `~`.

## Ce que tu rends (réponse finale, courte)

Verdict IND-01, verdict amendement PROP-SCHEMA, nombre de constats par sévérité, mutations
détectées/survivantes, résultat de `--check` après tes modifications, et la liste des corrections
encore requises s'il y en a.
