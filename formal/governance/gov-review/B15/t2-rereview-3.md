# B15 tâche 2, PROP-IDE : re-relecture ciblée de la ronde 3

Périmètre : `ac2874cc` et `0f278bff`, base `7230865f`. « md:N » : lignes de `PROP-IDE.md` à `0f278bff`.

## Verdict

- **Conformité : ❌** (C-R2-1 n'est pas levé).
- **Qualité : refusée.**
- **Total ouvert : Critique 1, Important 1, Mineur 1.**

## 1. Constats de la ronde 2

| Constat | État | Preuve |
| --- | --- | --- |
| C-R2-1 | NOT ADDRESSED | md:407, 425, 984, 1020, 1038, 1056 : la lecture est exigée pour la connexion, alors qu'Orion lit une fois par tentative et peut ouvrir plusieurs connexions |
| I-R2-1 | ADDRESSED (reste I-R3-1) | md:652, instantanés `pt_reload_entry` et `pt_reload_failed`, sans exclusions |
| I-R2-2 | ADDRESSED | `activation_at` dans `tls_root` md:190 et `pair_authorised` md:157 ; `pq_target` md:158 implique `pair_authorised` |
| m-R2-1 | ADDRESSED | définitions propres au décodeur ; `cert_checks_ok` md:95 à cinq arguments, IDE-04-P10 md:1331 lit `pt_commit` ; `client_trusted` md:100 en équivalence ; `at` md:89 |
| m-R2-2 | ADDRESSED | AUT-03-P10 md:2861, `w = gw(profile_of(t))` |

### C-R2-1 (Critique) : l'argument `connection` rend les six énoncés faux sur une implémentation fidèle

Code Rust :

- `orion-core/src/key_negotiation.rs`, l. 1201-1205 : `gateway_trust` est lu **une fois** par tentative, avant toute connexion.
- Même fichier, `prepare`, l. 710-795 : sur `rejected`, la seconde cible part sur une **nouvelle connexion**, avec le même instantané. Les courses de candidats ouvrent aussi plusieurs connexions.
- Le contrat demande cet enchaînement (§13 étape 7 : « puis l'autre, sur `rejected`, sans attendre ») et n'impose aucune lecture par connexion.

Essai à l'évaluateur : un début de tentative, une lecture, connexion `s1` refusée, connexion `s2` acceptée. Que la lecture porte `s1` ou `none`, **IDE-01-P08, P09, IDE-03-P10, P12, P13 et P14 valent « faux ».** Aucune trace du registre ne contient deux connexions dans une même tentative : IDE-03-E04 modélise les deux cibles comme deux tentatives, chacune avec sa lecture, ce que le code ne fait pas.

**La trace concurrente du rédacteur** (deux tentatives du même profil) n'est pas fidèle au code : `VpnController::connect` annule la tâche précédente (`abort_task`, `controller.rs`), les trois essais sont une boucle séquentielle (`negotiation.rs`, l. 218), et le renouvellement sur port public refuse tant qu'une connexion négocie. Le contrat n'interdit pas explicitement la concurrence (recherche textuelle). Mon énoncé de la ronde 2 tient donc pour le code, y compris avec deux connexions ; je n'avais alors pas vérifié l'absence de concurrence.

**Observabilité de `connection`** : non. La lecture précède la connexion et le choix de la cible ; à cet instant aucune connexion n'existe, et une même lecture en sert plusieurs. `none` (« hors tentative ») ne convient pas non plus.

**Correction à retenir** : remplacer l'argument `connection` par un identifiant de **tentative**, connu à la lecture, et relier chaque connexion à sa tentative par une fonction `att(s)` :

`OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ Q` (avec `s` pour IDE-01-P08 et P09)

Essais : deux connexions d'une tentative, vrai ; cache d'une tentative précédente, faux ; deux tentatives concurrentes, vrai (six fiches). L'identifiant doit être unique : `attempt_no` recommence à chaque séquence.

Sans nouvel argument, mon énoncé de la ronde 2 est aussi acceptable si l'on écrit l'hypothèse « un Orion n'a qu'une tentative à la fois par profil ».

## 2. SG-7

| Révision | Décision |
| --- | --- |
| R-12 (lecture pour la connexion) | **refusée** |
| R-13, argument `connection` | **refusée** (identifiant de tentative à la place) |
| R-13, points `pt_reload_entry` et `pt_reload_failed` | approuvés, sous réserve d'I-R3-1 |
| R-13, IDE-02-E02 et IDE-04-P10 | approuvés |
| R-13, AUT-03-P10 | approuvée |

## 3. IDE-02-P06 et H-RELOAD-SER

- **Non vide sans instantanés** : la conclusion les exige (`∃`). Une implémentation qui ne les prend pas rend l'énoncé faux, pas vrai.
- La mutation « applique les ajouts puis refuse » est détectée.
- L'hypothèse n'est **pas** un fait du contrat : voir I-R3-1.

### I-R3-1 (Important) : H-RELOAD-SER n'est ni établie, ni inscrite, et sa rédaction contient la conclusion

md:652-655 et md:3347.

- Le contrat ne donne qu'un sérialiseur **par pair** (§11.1). Rien ne dit qu'un commit de génération cliente, qui change `admits_*`, attend la fin d'un rechargement.
- H-RELOAD-SER n'existe pas dans `hypotheses.yaml` et n'est pas dans le champ `hypotheses` de la fiche (HYP-01, HYP-07 seulement). HC-09, citée, concerne les écrivains du plan de données et n'est pas admise.
- « Aucune admission, rotation, retrait ni autre rechargement ne s'applique » : les ajouts partiels du rechargement fautif sont des admissions qui s'appliquent. Lue à la lettre, l'hypothèse implique la conclusion.

Correction : écrire « aucune opération **autre que ce rechargement** ne modifie les attributions entre les deux instantanés », l'inscrire comme hypothèse proposée et la lier à la fiche.

## 4. IDE-03-E04 : le fait ajouté

Il ne masque pas de contradiction : avec la paire (`gl1`,`gpf2`) ajoutée de façon cohérente à `on_s1`, `oq1` et `op1`, les 90 propriétés d'événements donnent le même résultat (toutes vraies) et E04 reste vraie. Les faits restent incohérents : les instantanés de `s2` autorisent deux paires et ceux de `s1` une seule, sans `OrionTrustStateUpdated` entre eux.

- **m-R3-1 (Mineur)** : rendre les instantanés de IDE-03-E04 identiques tant qu'aucune mise à jour n'a lieu. La modélisation en deux tentatives est à reprendre avec C-R2-1.

## 5. Casse nouvelle et hors diff

Casse nouvelle : la forme actuelle de C-R2-1, I-R3-1, m-R3-1. Hors diff : rien.

## Contrôles et non vérifié

Sur un clone jetable de `0f278bff` : `check_ide.py` 0 erreur (44 cas invalides), `check_props.py` 0 erreur (100). Non relancés : mutants, `check-all.sh`. Aucun modèle, cargo, Tamarin ou TLC. Le rechargement de `heliosd` n'a été lu qu'en partie. Seul le contrôleur d'`orion-core` a été examiné pour la concurrence. La « réserve 4 » citée par la consigne n'apparaît pas dans la section « Fix round 3 » : j'ai pris le fait signalé à la ligne I-R2-2.
