# Re-relecture B47 T2, tour de correction 1 (97de5da0..7c801eed)

Verdict : conformité ✅ ; qualité approuvé. Critique 0, Important 0, Mineur 0 nouveau.

## Vérifications
- Périmètre : `git diff --name-only` ne touche que `formal/validation/exp-03/` et `exp-04/` (34 fichiers : 16 cas ajoutés, 11 modifiés, 2 générateurs, validateur, .md/.yaml). `exp-05/` non tracké, ignoré. Aucun `/home/` ni TODO dans les fichiers commités hors invalid/.
- Validateur dans le worktree : `regles=32 cas_invalides=669`, `errors: 0` (669 = 653 + 16 ajoutés).

## I-1 : corrigé
- E-31 (`md_drift`, check_exp_0304.py ~1160) charge `gen_md_0304.py` commité, rend le yaml (empreintes d'entrées lues dans l'en-tête du .md) et compare au .md octet pour octet. Appelée dans `validate_markdown` et aussi dans `judge_case` quand seul le yaml est patché.
- Essai en copie scratch (arbre complet sous /tmp/claude-1000/s/339488717711/scratchpad/t, `EXP_0304_ROOT`) : base `errors: 0` ; « seuil d'obsolescence de 150 s » changé en « 120 s » dans EXP-04.md seul (le même rôle de CP-19 que dans mon essai d'origine) : `ERROR E-31 EXP-04 : le .md diffère ... ligne 263 ... CP-19`, `errors: 1`. La règle tire.
- Cas invalides E-31 : INV-03-317..319, INV-04-336..338 (phrase du .md, rôle code_path sans régénération, ligne ajoutée).
- `gen_exp04_yaml.py` : justifié. C'est le générateur de la source commitée exp-04.yaml (reprend des pièces d'exp-03.yaml). Aucune règle ne l'importe (seul `gen_md_0304.py` est chargé). Je l'ai rejoué en copie : il reproduit exp-04.yaml à l'identique (cmp), donc il n'est pas périmé par rapport aux corrections. La phrase du rapport sur « toute dérive » est corrigée dans « Fix round 1 ».

## I-2 : corrigé
EXP-04 S-05 devient la variante sans négociation (dite sans portée sur BO-03) ; S-06 nouvelle : slot ml_kem commité, pair vivant, âge s relevé (Q-07), CI-05/CI-01/CI-03 en avant, journal « reclaiming a negotiated PSK » et état du slot ; l'attendu écrit que sans slot commité ni pair vivant l'essai est écarté. Renumérotation S-07/S-08 cohérente (restauration, SC-03/SC-04, CR-03). yaml et .md concordent (E-31 l'impose).

## M-1..M-6
- M-1 : G-10 ajouté (suspension non couverte), repris dans « reste ouvert » et le texte d'hypothèse. OK.
- M-2 : BO-03 et hypothèse : J ≥ 300 − s, 300 s suffisant non nécessaire ; CI-05 (200 s) ajouté, avec l'effet dit (s ≥ 100 s). OK.
- M-3 : cas E-16 pour /Users/ et C:\Users\ (INV-03-320..323, INV-04-339..342) ; `_expand_reste` étendu à `@MACHOME@`/`@WINHOME@` et appliqué au chargement des cas. Plausible ; non rejoué en mutation.
- M-4 : cas E-06 INV-03-324 et INV-04-343 (LQ-03-01 à LQ-03-03 sur une même horloge). Vérifié : mutation `(ca != cb or fa != fb)` -> `(ca != cb)` en copie donne `errors: 3`, dont INV-04-343. Survivant 140 tué.
- M-5 : survivants cités par fonction. OK.
- M-6 : S-07 d'EXP-03 qualifie trois issues (a) PSK déclaré, D-17 ; (b) PSK absent, conforme seulement si le pair est déclaré sans PSK ; (c) empreinte d'ancienne admission, résidu D-57, échec. Identique dans .md et yaml. OK.
- Chiffres du producteur (32 règles, 669 cas, 823/850, 27 survivants listés par fonction) : plausibles, cohérents avec ce que j'ai pu recouper (32/669 exacts ; une mutation rejouée tuée).

## Out of scope notes
- Le commentaire de la règle E-31 est placé entre E-29 et E-30 dans `RULES` (ordre non strict) : cosmétique, sans effet.
- Les points hors périmètre (observation.rs l. 5-52, point 4) restent inchangés, signalés dans le rapport d'origine.
