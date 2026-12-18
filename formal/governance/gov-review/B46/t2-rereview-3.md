# Relecture ronde 3, T2 (EXP-01/EXP-02, B46)

Base 9f4f3b6f, tête 95a4ed79.

## Verdicts
- Important (forme de l'empreinte) : ADRESSÉ. `fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}")` est testé avant toute comparaison, erreur E-14, `continue`. Un fixture par lot (INV-200, INV-204) où seul ce contrôle se déclenche. Choix « minuscules seulement » dit dans la règle E-14 et le §7 des deux .md.
- Mineur (entrée absente) : ADRESSÉ. Lecture dans `try/except OSError` (constat « illisible », erreur), plus de traceback. Le mutant sans contrôle d'existence est tué proprement.
- Mineur (score de mutation) : ADRESSÉ. Rejoué et mis à jour dans le §7 des deux .md (549 mutants, 531 tués, 96,7 %). Je n'ai pas rejoué le banc de mutation moi-même, seulement les deux mutants ci-dessous.

## Contrôles
- Validateur depuis le worktree (`python3 -B -I`) : `errors: 0`, 404 cas. Worktree propre, aucun __pycache__.
- Clone jetable rr3-clone :
  - `abc` dans result-EXP-01.yaml et l'en-tête de EXP-01.md : erreur `E-14 ... empreinte mal formée`.
  - `abc` dans le seul yaml : erreur de forme plus erreur d'écart en-tête/résultat.
  - 40 hex en majuscules : erreur E-14 « mal formée » (cohérent avec le choix annoncé).
  - 41 hex : erreur E-14.
  - 64 hex minuscules mais fausse : note N-14 (dérive), pas d'erreur.
  - Dérive réelle (statut modifié dans TASK-REGISTRY.yaml, commité) : deux notes `note E-14` (EXP-01 et EXP-02), `errors: 0`.
  - Dans les cas de modification des deux fichiers, INV-75/INV-200 échouent en plus : leurs `md_replace` visent le blob d'origine, donc c'est attendu et sans portée (le dépôt réel n'est pas touché).
- Mutants (copies dans ~/.cache/helios-formal/b46/review-mut/t2-rr3/, EXP_0102_ROOT sur le worktree) :
  - Contrôle de forme retiré : TUÉ proprement par INV-200 et INV-204 (« cas invalide accepté, obtenu N-14 »), `errors: 2`, pas de traceback.
  - Contrôle d'existence retiré : TUÉ proprement par INV-172 et INV-176 (« constat attendu manque : ... absent du dépôt »), `errors: 2`, pas de traceback.

## Branches touchées
Rien de rétrogradé : chemin hors dépôt, absent, doublon, illisible, forme mal formée restent des erreurs ; seule la dérive de blob bien formé est une note. Les fixtures INV-75/INV-79 exigent maintenant les messages de note.

## Constats nouveaux
Critique : 0. Important : 0. Mineur : 0.
