# Relecture ronde 2, T2 (EXP-01/EXP-02, B46)

Base 1aedb604, tête 9f4f3b6f.

## Verdict sur le constat
ADRESSÉ pour la dérive de blob. Une entrée modifiée depuis la production est maintenant une note (`note E-14 ... péremption suivie par IND-01`) et n'est plus comptée dans `errors`.
- Worktree : `python3 -I formal/validation/exp-01/check_exp_0102.py` donne `errors: 0` (402 cas). Aucun fichier du worktree n'a été modifié.
- Clone jetable rr2-clone, un statut modifié dans TASK-REGISTRY.yaml puis commit : deux lignes `note E-14` (EXP-01 et EXP-02), puis `errors: 0`.
- Chemin d'entrée inexistant (result-EXP-01.yaml pointé sur formal/nonexistent.yaml) : erreur. C'est le comportement attendu.

## Branches touchées, rien à rétrograder sauf un point
- Chemin hors dépôt (`/`, `~`, `.cargo`, `..`) : reste une erreur.
- Fichier absent : reste une erreur. Le fixture INV-172 le couvre côté EXP-01 et INV-176 côté EXP-02.
- Doublon, entrées obligatoires manquantes, écart entre l'en-tête du .md et le résultat : inchangés, restent des erreurs.
- Fixtures INV-75 et INV-79 : elles exigent maintenant « note sans erreur ». Le chemin `verdict_case` pour `N-14` rejette toute règle non `N-` et exige la présence de `N-14`. Il est correct.

## Constats nouveaux
Critique : 0. Important : 1. Mineur : 1.

- **Important : le contrôle de forme de l'empreinte n'existe pas, contrairement au rapport et à la règle E-14.** Le texte de E-14, le §7 des deux .md et le rapport de correction disent « empreintes bien formées », « empreinte mal formée reste une erreur ». Le code ne contient aucun contrôle de ce type. Avant le correctif, une empreinte mal formée échouait par accident, parce qu'elle ne correspondait à aucun blob. Maintenant une empreinte quelconque tombe dans la branche de dérive (`want != got`, `sha256` si la longueur n'est pas 40) et devient une note.
  - Test : j'ai remplacé le blob de TASK-REGISTRY par `abc` à la fois dans result-EXP-01.yaml et dans EXP-01.md. Le résultat est `note E-14 ... blob consigné abc`, `errors` ne compte que le fixture INV-75 qui ne s'applique plus. Le lot réel ne produit donc aucune erreur.
  - PROP-SCHEMA H-03 ne rattrape que le champ vide, pas une valeur mal formée.
  - Correction attendue : tester `want` avec `fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}")` avant la comparaison, en erreur E-14, et ajouter un fixture. Sinon, retirer la promesse « empreintes bien formées » des textes.
- **Mineur : la mutation 536/522 n'a pas été rejouée** et le chiffre reste cité dans le §7 des .md. Le score est probablement un peu périmé, et la branche `N-14` du validateur n'a pas été mutée.

## Mutants (copies dans ~/.cache/helios-formal/b46/review-mut/t2-rr2/, avec EXP_0102_ROOT pointé sur le worktree)
- a : la dérive est de nouveau émise comme `E-14`. TUÉ : INV-75 et INV-79 échouent, `errors: 2`.
- b : le contrôle « fichier absent » est supprimé. TUÉ : INV-172 provoque une FileNotFoundError, donc le validateur plante et le fixture le détecte, mais par un crash et non par un constat propre.
- Pas de mutant sur la forme de l'empreinte : le contrôle n'existe pas. Un tel mutant survivrait, puisque le fixture manque.

Nettoyage : aucun __pycache__ ni fichier créé dans le worktree (`-B` utilisé, `git status` propre).
