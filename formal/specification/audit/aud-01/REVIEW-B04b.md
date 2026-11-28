---
task: AUD-01
batch: B04b
type: revue indépendante de l'index des clauses §16 à §22 et du préambule / §0 (lignes 1-337)
reviewed_commit: d17d0d20 (commit producteur, branche formal-v5/aud-01-b04b-review)
source: docs/specification/NEGOCIATION-DE-CLE-V5.md à la baseline fced071d8946c6a9c04ce050b06a9d36b11aafc3, lignes 2622-3145 et 1-337 (identique à la tête)
verdict: accepté sous corrections listées
reviewer: relecteur indépendant (Claude Sonnet 5.5), distinct du producteur
---

# Revue AUD-01 / B04b : `clauses-16-22.yaml` (385 clauses), `clauses-00.yaml` (220 clauses)

## 1. Méthode, graines, scripts

Contrat lu d'abord en entier (l. 2622-3145 puis 1-337, tranches d'environ 230 lignes), avec relevé personnel des revendications,
non-revendications, limites et exigences de §16, §17.1 à §17.3, §19, §21, avant toute lecture de l'index. L'index a ensuite été lu
entrée par entrée contre le texte : les 385 clauses de `clauses-16-22.yaml` et les 220 de `clauses-00.yaml` (résumé, citation,
intervalle, kind/modalité, acteur). Notes lues en entier pour §16, §17, §18, §19, §21 et §0 ; pour le préambule, notes des clauses
non `rationale-only` ; pour §20 et §22, notes lues par sondage. Scripts jetables (hors dépôt) :
`/tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/review-aud01-b04b/` (`load.py`, `show.py`,
`old_check.py`, `wid.txt`, `notes40.txt`, `alt1.yaml` à `alt3.yaml`). Le « script donné » pour les tirages ne figurait pas dans le lot :
tirages refaits avec `random.seed(20261206)` et mes propres scripts.

- Étape 3 : la population « intervalle élargi par la règle de début de puce » compte 71 clauses (début de `lines` = première ligne d'une puce,
  `quote` sur une ligne ultérieure ; le producteur en annonce 51) : examinées toutes les 71 (plus que les 70 demandés), plus la lecture de
  l'ensemble de §18 (39), §20 (157) et §22 (22) = 218 entrées. Six fenêtres de 25 lignes (même graine) : 2926-2950, 3049-3073, 2657-2681,
  3009-3033, 2760-2784, 2957-2981 ; seules lignes non couvertes : titres 3020, 2779, 2968.
- Étape 4(d) : 15 « seuls » tirés : C-P-107, -05, -158, -51, -115, -57, -101, -72, -73, -46, -01, -86, -117, -80, -12 ; 10 « avec équivalent » :
  C-00-17, C-P-24, C-00-59, C-P-84, C-00-33, C-P-99, C-00-04, C-P-109, C-P-124, C-00-54.
- Étape 5 : extraction mécanique de 179 jetons numériques (chiffres, unités, nombres écrits devant une unité) sur l. 2622-3145 et 1-337.
- Étape 7 : ambiguïtés 1 à 15 et 20, 31, 33, 36, 38, 40, 50, 54, 57, 64 ; lignes §17.1 tirées : C-17.1-05, -25, -09, -21, -28, -11, -18, -12, -13, -08.
- Étape 8 : 40 notes tirées (C-18-03, C-21-32, C-P-03, C-P-38, C-P-86, C-21-03, C-17.1-09, C-00-03, C-22-12, C-17.3-04, C-00-15, C-00-50,
  C-P-08, C-20.1-37, C-P-103, C-00-58, C-22-14, C-P-98, C-20.1-94, C-20.1-93, C-20.1-51, C-18-11, C-21-29, C-20.1-20, C-P-43, C-16-02,
  C-00-31, C-20.2-27, C-20.1-74, C-21-28, C-20.1-86, C-21-60, C-18-06, C-00-26, C-18-01, C-19-03, C-20.1-02, C-P-134, C-19-19, C-21-64)
  et existence de toutes les 1247 occurrences d'id en note des deux fichiers.

## 2. Script producteur : sortie et jugement

Reproduit à la racine du worktree. Répertoire entier : 1787 clauses, 0 erreur, 3 alertes (C-10.1-01, C-15.2-10, C-17.3-07, toutes des faux
positifs de vocabulaire). `clauses-16-22.yaml` seul : 385 clauses, 0 erreur, 1 alerte (C-17.3-07), couverture 442/463 = 95,5 %. `clauses-00.yaml`
seul : 220 clauses, 0 erreur, 0 alerte, couverture 258/315 = 81,9 %. `clauses-01-10.yaml` et `clauses-11-15.yaml` : 0 erreur ; leur sortie
est identique octet pour octet à celle de la version `734c5496` du script (`cmp` sur chaque fichier et sur les deux ensemble).

Diff `734c5496..d17d0d20` (15 lignes ajoutées, 7 supprimées) : `ID_RE` accepte `P`, `ORDER`/`idpre` ajoutés, section initiale `P`, `tops` en chaînes,
zone de couverture par `ORDER`. Aucun contrôle affaibli (schéma, doublons, ordre des débuts, bornes, citation littérale, section des lignes
de départ et de fin, `security-claim` en `is`, `prohibition` en `must-not`, `requirement` jamais `is`). Altérations testées sur copies :
(1) citation altérée : « quote not found » ; (2) `C-P-01` avec `section: '0'` : 3 erreurs (id/section, section de la ligne) ; (3) `security-claim`
en `must` : erreur. Remarque : `section: 0` non quoté (entier YAML) fait planter le script (`AttributeError` sur `split`) au lieu d'une erreur propre ;
défaut antérieur au lot (même motif dans l'ancien code), sans effet sur les fichiers livrés. Le script ne vérifie que les lignes de départ et de fin de
`lines` pour la section, ni le sens des résumés, ni les modalités hors règles, ni l'exhaustivité.

## 3. Constats

Gravité : **bloquant** = revendication/non-revendication de §17 ou limite de §21 omise, renforcée ou rétrécie ; résumé qui change le sens ; ancre qui
pointe ailleurs ; état d'implémentation présenté comme garantie ou exigence. **À corriger** = condition perdue, classification, date, quote. **Mineur**.

Aucune revendication de §17.1 (32 lignes comparées une à une : propriété, mécanisme, condition, gras, classement `security-claim`/`is`), aucune
non-revendication de §17.3 (13 clauses, scissions -07/-08 et -11 à -13 correctes), aucune limite de §21 (13 paragraphes, 69 clauses, « Restreint / Levée »
exacts) n'est omise, renforcée ou rétrécie. Les 32 lignes du tableau 17.1 ont une propriété et un mécanisme identiques au texte (contrôle programmatique : 0 écart).

### 3.1 Bloquant (1 constat, 15 clauses)

**B1. État d'implémentation présenté comme exigence dans le préambule.** `README-16-22.md` §1 point 7 promet que les déclarations d'état sont
`rationale-only` ; or deux séries de clauses sont `requirement`/`must` (ou `must-not`) alors que le texte les range parmi des constats d'implémentation.
(a) Bloc « Choix d'implémentation que ce texte ne fixait pas » (l. 131 : « Choix d'implémentation que ce texte ne fixait pas : »), amendement du 2026-10-23 :
C-P-81 (l. 133, « une invitation exige un domaine de confiance »), C-P-85 (« chaque invitation y a son verrou »), C-P-87 (« jamais à l'échéance »), C-P-90
(« le document refuse flottants et entiers au-delà de 2^53 »), C-P-92, C-P-93, C-P-94, C-P-95 (« appliqué strictement »), C-P-96, C-P-97. Le contrat
dit lui-même que ce texte ne fixe pas ces choix ; l'index les présente comme exigences contractuelles (seule C-P-81 porte « choix d'implémentation » en note).
(b) Cinq clauses dont la `note` dit « état d'implémentation déclaré au <date> » restent `requirement`/`must` : C-P-18 (l. 50-52, « 8 août : un `release` arrivé
pendant `preparing` ne restaure plus rien »), C-P-26 (l. 61-64), C-P-70 (l. 113-114, « avec l'admission du pair par l'API d'administration »), C-P-80 (l. 130), C-P-99
(l. 159-160) : la note contredit le `kind`. Correction attendue : (a) et (b) en `rationale-only`/`is` avec la date du texte, ou, si le producteur maintient
une lecture « comportement contractuel », une `note` explicite « énoncé d'état/de livraison, non contractuel au sens de l. 131 » et le renvoi à l'équivalent du corps ;
dans les deux cas, interdire en README la lecture de ces clauses comme exigences.

### 3.2 À corriger (4 constats)

**A1. Date `2026-08-09` attribuée à 37 déclarations d'état** (C-P-01 à -04, C-P-125 à -152, C-P-158 à -160, C-21-63, C-21-64). Le texte ne les date pas ; la
date `2026-08-09` (l. 231) est celle d'une ligne d'en-tête manifestement périmée : le même texte porte des amendements au 2026-10-09, -18, -19, -23, -27,
une décision du 24 octobre (l. 2989) et « retirée au lot 7 de F14 (15 novembre 2026) » (l. 118). Les notes de C-P-125 à -150 disent elles-mêmes « le bloc n'est
pas daté et liste des éléments décrits par des amendements postérieurs à cette date » tout en écrivant « déclaré au 2026-08-09 » (par exemple C-P-142 « keep-alive
posé par la gateway », C-P-143 « plancher `ml_kem` à l'admission », C-P-151 « cycle complet des certificats est implémenté », l. 222). Réponse à la question posée :
la date n'est pas justifiée ; écrire « non daté (en-tête 2026-08-09, l. 231, antérieur à des amendements du 2026-10-27 et du 15 novembre 2026) ».

**A2. Rapports de correction et de livraison du préambule en `requirement`/`must` sans signalement** (environ 50 clauses : C-P-08 à -13, -15 à -17, -19 à -21, -24, -25,
-27 à -29, -32 à -40, -42, -43, -48, -60, -68, -76 à -78, -101 à -105, -109, -111 à -116, -118, -121, -122). Ce sont des phrases en passé ou en constat
(« sont corrigés », « est livré », « Sont posés au passage », amendements d'implémentation) ; seules 6 clauses sur 65 de ce type portent « état d'implémentation
déclaré ». Beaucoup ont un équivalent dans le corps (note exacte : par exemple C-P-33 ↔ C-08-11) ; celles qui n'en ont pas (C-P-12, -102, -115 à -118, C-P-60 `--rotate`) sont des
comportements d'implémentation seulement dans le préambule. Correction : même signalement que B1 en `note` (« rapport de livraison »), ou `kind`/`modality` homogènes avec les entrées de
`rationale-only` voisines (C-P-30, -31, -73).

**A3. Condition perdue dans C-20.2-21 et C-20.2-22** (l. 2989-2991). Texte : « le rejeu sur un chemin dégradé [...] est écarté [...] et un renouvellement qui **n'y** aboutit pas
laisse l'ancienne clé en place jusqu'à son échéance et reprogramme un essai ». Index : « Un renouvellement qui n'aboutit pas laisse l'ancienne clé [...] », `requirement`/`must`,
sans la condition « chemin dégradé » (la `quote` garde « n'y aboutit pas »). La portée devient générale et entre en tension avec C-12.3-93/C-20.0-07 (repli) sans que la clause le dise.
Correction : « Sur un chemin dégradé, un renouvellement qui n'y aboutit pas laisse... ». Si l'aval lit ces clauses sans condition, la gravité monte à bloquant.

**A4. `quote` qui ne porte pas l'énoncé résumé** (5 clauses) : C-20.2-18 (`lines` [2977,2986], `quote` « - **renouvellement à chaud d'un PSK... » l. 2977, résumé « À défaut, le renouvellement
devient la reconnexion complète », l. 2986) ; C-20.1-30 (`quote` identique à C-20.1-29, l. 2882, résumé « réinstanciation ou reseed dans l'enfant après fork », l. 2883) ; C-20.1-60 (« renégociation
converge » l. 2918, `quote` l. 2917) ; C-20.1-68 (« journalisé » l. 2926, `quote` l. 2925) ; C-P-145 (« challenge unique par connexion » l. 217, `quote` l. 216). Correction : prendre la `quote` sur la ligne de l'énoncé.

### 3.3 Mineurs (14)

M1. C-16-14 (l. 2643-2644, « est un défaut »), `definition`/`is` : affaiblissement documenté ; c'est la contrepartie de C-16-13 ; à lire comme `must-not` côté aval.
M2. C-17.2-06, -07, -08 (l. 2699-2704) `definition`/`is` ; « par un calcul vérifié qui ne déborde sur aucune valeur `u64` » (l. 2701-2702) prescrit une méthode ; la `note` renvoie à C-13-35/-36 (`must`).
M3. C-P-161 (l. 245) `requirement`/`must` pour « Les noms [...] sont ceux qu'attend le code Rust » : constat descriptif ; `is` attendu.
M4. C-P-50 (l. 89 « rien ne la revendique ») et C-P-56 (l. 93-95 « La bannière ne revendique pas cette garantie ») sont des non-revendications classées `definition` ; invisibles à un filtre `security-claim`.
M5. C-21-38 (« se réparent seuls en moins de trois minutes », l. 3075) : affirmation chiffrée classée `definition` ; ni `security-claim` ni `state`.
M6. C-21-52 (« L'invitation précède la demande », l. 3095, `ordering`/`must`) et C-21-16, -17, -20, -36 (`must-not`, constats de limite à valeur normative au présent) : lecture convention README §1.5 ; à signaler.
M7. Tableau de §0 : modalités non homogènes (C-00-02 `must` pour « QUIC est fermé », C-00-24 `is` pour « le commit signé est le point de non-retour », C-00-12 `is` pour « toutes les signatures », C-00-14 `error`/`is`).
M8. C-20.1-86 (« aucun socket QUIC nouveau », l. 2943) : équivalents C-06.1-16 et C-04.5-40 ne le disent pas (C-12.2-33, C-21-17 sont plus proches).
M9. `quote` sans la valeur du résumé : C-P-47 (4096, l. 86), C-P-52 (32), C-P-87 (300), C-P-90 (2^53), C-P-146 (90 s), C-20.1-89 (100 Gio), C-20.2-28 (300 s), C-20.2-34 (4032/4896), C-20.2-38 (1200), C-20.2-41 (35 s).
M10. Les 71 intervalles élargis englobent chacun les lignes d'au moins une autre clause (71/71), de même C-20.2-10 à -18 ([2977, 2986]) et C-P-125 à -150 ([203, N]) : `lines` ne discrimine plus la sous-exigence, seule la `quote` le fait ; à dire en README.
M11. Dates des amendements (l. 111, 121, 159, 177, 196) absentes des `summary` (présentes en `note` de C-P-69, -73, -99, -108 seulement).
M12. README §8 : C-P-101 est listée parmi les 27 « seuls » alors que sa note cite C-11.1-34 (« puis retire le pair », l. 1563-1564) ; seule la moitié « refuse toute pose de PSK » est propre au préambule (partiel).
M13. `kind` de §20.1/§20.2 : les 146 puces d'essai sont `requirement`/`must` « Essai... » sans distinction machine entre « essai à exécuter » et « comportement exigé » ; le préfixe du résumé est le seul indice.
M14. Script : voir §2 (plantage sur section non quotée).

## 4. Résultats détaillés par contrôle

- §16 (17), §17.1 (33), §17.2 (10), §17.3 (13), §19 (23), §21 (69) : lus entièrement ; 0 omission, 0 renforcement, 0 rétrécissement. Distinction WSL2 / machines cibles (préfixes « Essai WSL2 : » /
  « Essai sur machines cibles : », C-20.2-03, -44, C-21-67 à -69) conservée ; seuils de §20 tous présents (128, 2^20, 150 s, 300 s, 80 %, 100 Gio, 24 h, 86400, `[1, 45]`, 32 Kio, 64 Kio, 1200 octets, 5 s, 20 renouvellements,
  35 s, cinq et trois minutes, deux secondes, dix secondes, 4032/4896).
- Étape 4 : (a) préambule et §0 lus en entier : aucun énoncé contraignant ni aucune revendication omis (le non-indexé est de l'historique : l. 14-20, 26-30, 42-44, 54-56, 283-285, 296, 306, 323-325, colonnes « Défaut v4 »/« Verdict » ;
  trois valeurs de ces colonnes ne sont nulle part ailleurs dans l'index : « 4096 identifiants » l. 258, « 128 permis » l. 333, « 25 h » l. 335, toutes décrivant l'état v4 ou l'ancienne rédaction, non retenues par choix). (b) voir B1, A1, A2.
  (c) les 26 clauses C-P-125 à -150 : chaque puce de la liste l. 203-220 est présente et seule ; la `quote` porte l'énoncé sauf C-P-145 (A4) ; intervalles [203, N] larges (M10). (d) 15 « seuls » : 14 confirmés par grep et lecture des l. 338-3145 ;
  1 partiel (C-P-101, M12). 10 équivalents : 10/10 dits exactement (C-P-99 ↔ C-11.1-29/-33 ; C-00-04 ↔ C-01-28, C-12.2-11 à -17 ; C-P-109 ↔ C-09-02, C-19-05, etc.). (e) divergences préambule/corps relevées : reseed 4096 contre 2^20 (C-P-47, exacte), tolérance
  de 300 s contre ±30 s (C-P-86), `admin: false` (C-P-70), `mode_id` 0 (C-P-118), « chemin sain puis dégradé » (C-P-66), limites prédiction/reseed (C-P-54/-55), date de la note, `--rotate`, 2^53 ; toutes exactes ; aucune divergence supplémentaire trouvée.
- Étape 5 : 34 jetons sans clause couvrante portant la valeur : 13 numéros de titre, des dates d'en-tête d'amendement ou de revue (l. 11, 111, 121, 177, 196, 306 ; M11), 3 valeurs de description v4 (4096, 25 h, 128 permis), « dix secondes » l. 19 et « 90 s » l. 26 (historique), « 65 » (ML-DSA-65, colonne v4), « 24 h » l. 291 (colonne constat) : 0 valeur normative absente.
- Étape 6 : `must`/`must-not` de §20/§21 sans prescription marquée : tous relus (§21 : C-21-16, -17, -20, -34, -36, -52, -53, -56 ; §20 : toutes les puces) : 0 renforcement de sens, voir M6, M13 ; `is` de §16, §19, §21 qui prescrivent : C-16-14 (M1), C-21-47, -48, -66, -69 (formulations descriptives, acceptables).
- Étape 7 : 25 ambiguïtés du README vérifiées contre le contrat : 25/25 exactes. §17.1 → corps (10 lignes tirées) : mécanismes portés par les ids cités, avec la réserve du README sur C-17.1-11 et -13. §17.1 → catalogue : les 13 obligations dont la colonne « Contrat » cite §16 à §22 sont exactement les 13 du README ;
  colonnes « Catalogue » cohérentes (CLE-02, CLE-03, OBS-01, OBS-03, OBS-05) ; toutes les lignes cohérentes. Renvois ouverts (README §7) : tous résolus vers des clauses existantes. **Ambiguïté majeure manquante** : les lignes 2657-2660 de §17.1 (premier handshake « ML-KEM-1024 », ciphertext, confusion de pair « dans le HKDF ») ne sont pas conditionnées au mode `ml_kem`,
  alors que `static_psk` reste un mode v5 (C-19-20) et ne passe ni par ML-KEM ni par la dérivation (C-10-11, README point 34 ne le dit que pour §20.1) ; la `note` de C-17.1-01 écrit « condition : aucune dans la ligne ». À ajouter en README §4.
- Étape 8 : 1247/1247 ids en note existent ; 40 notes : 39 dites correctement, 1 rapprochement faible (M8).

## 5. Liste complète des omissions

Aucune exigence, revendication, non-revendication ni limite de §16-§22 omise. Préambule et §0 : aucune exigence omise. Non retenus par choix du producteur (acceptables, non comptés comme fautes) : historique l. 14-20, 26-30, 42-44, 54-56, 283-285, 296, 306, 323-325 ; verdicts et défauts v4 du tableau de §0 ;
dates d'amendement en `summary` (M11).

## 6. Taux d'erreur (trouvé / examiné)

| Catégorie | Trouvé / examiné |
|---|---|
| Omission d'exigence, revendication, limite | 0 / 605 |
| Revendication, non-revendication, limite renforcée ou rétrécie (§17 : 56, §21 : 69) | 0 / 125 |
| Résumé qui change le sens | 0 / 605 ; 1 condition perdue (A3, 2 clauses) |
| Ancre fausse ou qui pointe ailleurs | 0 / 605 |
| Intervalle trop large (§20.1/§20.2, élargis) | 71 / 71 (politique documentée, M10) |
| `quote` hors énoncé (A4) | 4 / 385 (§16-§22), 1 / 220 (préambule) |
| Modalité/kind fautif §16-§22 | 5 / 385 (1,3 % : M1, M2 (3), M5 ; M6 non compté) |
| Modalité/kind fautif préambule/§0 | 15 bloquantes + ≈ 50 à signaler / 220 (A2/B1) ; 1 (M3) |
| Date d'état fautive | 37 / 220 + 2 / 385 (A1) |
| Notes à id inexistant | 0 / 1247 ; rapprochement faible 1 / 40 |
| Ambiguïtés du README fausses | 0 / 25 ; 1 majeure manquante |

Par section : §16 1 mineur / 17 ; §17 0 bloquant ou à corriger, 3 mineurs / 56 ; §18 0 / 39 ; §19 0 / 23 ; §20 6 à corriger (A3 ×2, A4 ×4), 5 mineurs de quote (M9) / 157 ; §21 0 bloquant, 2 mineurs / 69 ; §22 0 / 22 ; préambule 15 bloquantes, 37 + ≈ 50 à corriger / 161 ; §0 0 bloquant, 1 mineur (M7) / 59.

## 7. Avis final : accepté sous corrections listées

Contenu de sécurité de §17 et §21 : fidèle, sans correction de sens. Corrections exigées avant usage aval : B1 (reclasser ou signaler les 15 clauses de préambule), A1 (retirer la date `2026-08-09` ou la remplacer par « non daté »), A2 (signaler les rapports de livraison), A3 (restaurer la
condition « chemin dégradé »), A4 (5 quotes). Réserves pour l'aval : ne pas lire les clauses du préambule `requirement`/`must` comme des exigences du contrat v5 sans passer par leur `note` ; ne pas utiliser `lines` comme discriminant dans §20 et C-P-125 à -150 ; considérer les lignes 2657-2660 de §17.1 comme propres à `ml_kem`
sous réserve de la décision d'AUD-04/05.

## 8. Périmètre NON couvert

Non lus : ROTATION-CERTIFICATS.md, TESTING.md, ADR, OPERATOR-TOOLING.md, AGENTS.md, Rust ; contrat hors l. 1-337 et 2622-3145 sauf greps ciblés (l. 338-3145) pour l'étape 4(d). Champs `refs`, `obligations` autres que le tableau §17.1/catalogue, `HYP-*` et `MEN-*` non examinés. Notes de §20 et §22 lues par sondage seulement (la note
des 146 puces de §20 et des 22 lignes de §22 n'a pas été confrontée une à une aux ids cités). Les « équivalents » cités en notes du préambule : 10 vérifiés en détail, 15 « seuls » vérifiés ; les autres ≈ 170 équivalents non revérifiés un à un. Corrections B1, A1 à A4 non appliquées (non demandé) ; pas de relecture après correction.

## Contre-revue des corrections (commit 961d43c3)

Méthode : fast-forward sur `formal-v5/aud-01-b04b` (961d43c3) ; diff `84670acc..961d43c3` chargé clause par clause (YAML ancien contre nouveau, scripts `ch_*.json` du répertoire de travail) ; chaque modification contrôlée contre le contrat, non contre le récit du producteur. Script : répertoire entier 1787 clauses, 0 erreur, 3 alertes (inchangées) ; chacun des 4 fichiers 0 erreur ; `section: 0` non quoté : « ERROR C-P-01: section must be a quoted string, got 0 », 1 erreur, plus de plantage ; sorties de `clauses-01-10` et `clauses-11-15` toujours identiques à l'ancienne version.

### État de chaque constat

- **B1 : corrigé** dans la forme (les 15 clauses ne sont plus `requirement`/`must`), mais voir N1 sur la `note`. **A2 : corrigé** (97 clauses). **A1 : corrigé** : plus aucune note « déclaré au 2026-08-09 » ; dates conservées contrôlées sur le texte (2026-10-23 dans l. 121-157, -18 dans l. 177-194, -19 dans l. 159-175, -27 dans l. 111-119, -09 dans l. 102-109 et 196-201, C-21-29/-30/-32) : 0 écart ; le reste est « non daté » avec raison. **A3 : corrigé** (C-20.2-21/-22 : « Sur un chemin dégradé... n'y aboutit pas », [2987,2991], l. 2987 ajoutée). **A4 : corrigé** (C-20.2-18 l. 2986, C-20.1-30 l. 2883, C-20.1-60 l. 2918, C-20.1-68 l. 2926, C-P-145 l. 217) ; en plus C-20.2-26 et C-20.2-36 (défauts nouveaux du producteur) : `quote` désormais sur l'énoncé, exact.
- **M1 : corrigé** (C-16-14 `must-not` : « est un défaut », l. 2643-2644, contrepartie de C-16-13 ; pas de renforcement au-delà de la règle 1). **M2 : corrigé avec réserve** (voir N2). **M3, M4 : corrigés** (C-P-161 `definition`, C-P-50 et C-P-56 `security-claim`). **M5 : corrigé** (C-21-38 `state`/`is`, aucun renforcement). **M6 : corrigé** (notes). **M8 : corrigé**. **M12 : corrigé** (README §8 : 26 seuls, 26 partiels). **M14 : corrigé**. Ambiguïté manquante : ajoutée (README §4 point 11), exacte.
- **M9 : partiellement corrigé** (C-P-47, -52, -90, -146, C-20.2-28, -34, -38 : valeur désormais dans la `quote`, vérifié). Contestations tranchées sur le texte : C-P-87 **recevable** (l. 139 « jamais à l'échéance » est l'énoncé propre, « 300 s » est l. 138 dans l'intervalle) ; C-20.1-89 **recevable** (« 80 % » l. 2945 dans la citation, « 100 Gio » même puce) ; C-20.2-41 **recevable** (« 35 secondes » l. 3012, tête de puce, dans l'intervalle ; l'énoncé propre l. 3013). **M7 : contestation recevable** (C-00-02 `must` suit C-12.1-01, C-00-24 `is` suit C-11-02, C-00-14 `is` suit C-05.3-02 : l'hétérogénéité vient du corps ; la note le dit). **M11 : recevable** (dates en `note`, avec ligne). **M13 : recevable** (pas de champ dans le schéma ; préfixe « Essai » = seul indice : réserve R5). **M10 : corrigé en partie** : 7 intervalles resserrés (C-20.1-05, -32 à -35, -61, C-20.2-42) exacts ; 55 « Intervalle partagé avec <ids> » : échantillon de 20 (`random.seed(20261207)`) : 20/20 ids cités existent, chevauchent l'intervalle et sont les voisins de la même puce ; `quote` sur l'énoncé propre dans 20/20.

### Sur-correction du préambule : lecture une par une des 97 reclassements

Les 97 modifications (`requirement` 49, `definition` 25, `prohibition` 7, `parameter` 6, `error` 5, `ordering` 3, `format` 1, `state` 1) ont toutes un `summary` inchangé (valeurs et conditions gardées : 4096, 300 s, 2^53, 32 octets, 10 s, 50 s, 196620, `admin: false`, etc.) ; aucune n'a gagné ni perdu de contenu. Chacune relève d'un bloc que le texte présente comme rapport (« sont corrigés », « est livré », « Sont posés au passage », « Choix d'implémentation que ce texte ne fixait pas », amendements « est implémenté », « livré auparavant »). 70 ont un équivalent complet ou principal dans le corps (ids en note, vérifiés par sondage : C-P-24 ↔ C-04.1-04/-15, C-P-33 ↔ C-08-11, C-P-109 ↔ C-09-02/C-19-05, C-P-121 ↔ C-04.5-18, C-P-68 ↔ C-20.0-07) : rien n'est perdu pour l'aval.
**Règles présentes seulement (ou en partie seulement) dans le préambule, maintenant `rationale-only`**, donc invisibles à un filtre `requirement`/`prohibition` :
- seules (aucun équivalent) : C-P-12 (l. 32-34 « La garde ne se désarme qu'**après** le retour du rollback »), C-P-102 (l. 164-166 « confronte d'abord ce slot à l'admission courante »), C-P-86 et C-P-87 (l. 138-139 tolérance de 300 s à l'ouverture, « jamais à l'échéance »), C-P-80 (l. 130 « Orion refuse un document v1 Helios »), C-P-115 (l. 185-187 « `heliosd run` le réécrit »), C-P-107 (l. 174-175), C-P-91, C-P-117, C-P-46, C-P-51, C-P-52 ;
- partiellement seules (le complément n'existe que là) : C-P-10 (« chaque phase bornée par ce qui reste de l'échéance », l. 31-32), C-P-13, C-P-15, C-P-28 (budget débité du seul pair admis, l. 67), C-P-34 (« octet non imprimable »), C-P-48 (« reprise d'instantané »), C-P-90 (2^53), C-P-93, C-P-94 (« jamais complété par une clé locale »), C-P-95 (« strictement »), C-P-101 (« refuse toute pose de PSK »), C-P-103, C-P-111 à -116, C-P-96/-97 (règle contraire à C-15.3-19). README §8 les signale correctement : étiquette « règle de l'index avant revue, maintenant déclaration d'état : était <kind>/<modality> », 26 seuls et 26 partiels, distinction faite avec les « déclaration d'état ou énoncé non prescriptif ».

### Nouveaux constats

**Bloquant : 0.**
**À corriger : 1.** N1. Les notes de ces reclassements écrivent « non exigence du contrat ; à ne pas lire comme exigence ». Pour les règles seules ou partielles ci-dessus situées hors du bloc l. 131-154 (C-P-12, -102, -10, -28, -34, -48, -107, -115, -80, -101), le texte ne tranche pas : il dit « Cette note reste un contrat à finir d'implémenter » (l. 4-5) et formule ces règles au présent prescriptif (l. 33 « ne se désarme qu'**après** », l. 165 « confronte d'abord »). L'index arbitre à la place du contrat. Correction : remplacer par « statut normatif non tranché par le contrat ; règle présente seulement ici ; à reprendre comme hypothèse de modèle ou à trancher en AUD-04/05 ».
**Mineur : 2.** N2. C-17.2-06 et C-17.2-08 (l. 2699-2704, « Son rôle en v5 est double ») passent en `requirement`/`must` alors que le texte décrit un rôle, sans « doit » : C-17.2-06 a l'exigence du corps (C-13-35), C-17.2-08 (message qui nomme l'horloge) n'en a pas ; lire comme « rôle visé ». N3. C-P-87/C-20.1-89/C-20.2-41 : quote sans la valeur (acceptés, réserve de grep).

### Régressions

82 clauses modifiées dans `clauses-16-22.yaml` : 5 `kind` (C-16-14, C-17.2-06/-07/-08, C-21-38), 9 `lines`, 9 `quote`, 2 `summary` (C-20.2-21/-22), 67 `note` ; toutes répondent à un constat ; aucune ne touche une clause de §17.1 ni §17.3, ni le sens d'une clause de §21 (kind de C-21-38 et notes de C-21-16/-17/-20/-36/-52/-63/-64 seulement). 0 régression.

### Taux d'erreur mis à jour

Omission, ancre fausse, sens changé : 0 / 605 ; renforcement ou rétrécissement §17 + §21 : 0 / 125 ; bloquants : 0 / 605 (15 avant) ; à corriger : 1 note-type (N1, environ 10 clauses) ; mineurs : 2 ; intervalles partagés : 55 / 55 documentés, 20 / 20 vérifiés ; dates : 0 / 220 attribution fausse.

### Périmètre encore non couvert

Les 97 reclassements : lus un à un contre le contrat, équivalents du corps vérifiés par sondage (une vingtaine), non tous. Les 35 « intervalle partagé » non tirés ; notes de §20/§22 par sondage ; `refs`, `HYP-*`, `MEN-*` ; documents hors contrat et Rust non lus ; ambiguïtés du README ajoutées après la revue (point 11, 56, 61) relues, les autres non ré-échantillonnées.

### Réserves que l'aval doit porter

R1. Ne jamais filtrer `clauses-00.yaml` sur `kind`/`modality` pour trouver des règles : la section `P` (lignes 3-227) est quasi entièrement `rationale-only`/`is` (155 clauses sur 161 ; les 6 autres : 2 `security-claim`, 2 `parameter`, 2 `definition`) ; les règles du préambule sont dans le corps (§1 à §22, ids en `note`) sauf les 12 seules et 14 partielles listées ci-dessus, à lire par leur `note` et leur étiquette README §8. R2. Les clauses de §0 (tableau des 20 lignes, constats A à N, canal de libération) restent des traitements normatifs et gardent leur modalité (elle suit celle de l'équivalent du corps). R3. Aucune clause du préambule n'est datée 2026-08-09 ; « non daté » = antérieur ou non à des amendements du 2026-10 et du 15 novembre 2026 non établi. R4. Les lignes 2657-2660 de §17.1 sont propres à `ml_kem` sous réserve d'AUD-04/05. R5. §20 : `requirement`/`must` = « essai à exécuter » ; le comportement exigé est dans le corps ; `lines` n'est pas discriminant pour les 55 clauses « Intervalle partagé » et C-P-125 à -150, la `quote` l'est.

### AVIS FINAL : accepté avec réserves listées

Corrections encore à faire à la prochaine passe : N1 (notes des reclassements de règles seules ou partielles). R1 à R5 s'appliquent à tout lot aval. B1, A1 à A4, M1 à M6, M8, M12, M14 : levés ; M7, M11, M13 : contestations reconnues fondées.
