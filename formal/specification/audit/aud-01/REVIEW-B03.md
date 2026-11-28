---
task: AUD-01
batch: B03
type: revue indépendante de l'index des clauses §1 à §10
reviewed_commit: 67289a42 (commit producteur, branche formal-v5/aud-01-b03-review)
source: docs/specification/NEGOCIATION-DE-CLE-V5.md à la baseline fced071d8946c6a9c04ce050b06a9d36b11aafc3, lignes 338-1508 (identique au fichier du worktree : `git diff` vide)
verdict: accepté sous corrections listées
reviewer: relecteur indépendant (Claude Sonnet 5.5), distinct du producteur
---

# Revue AUD-01 / B03 : index `clauses-01-10.yaml`

## 1. Méthode, graines, outils

Contrat lu d'abord, index comparé ensuite pour les plages de l'étape 2 ; index lu contre le contrat pour l'étape 3.
Scripts jetables : `/tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/review-aud01/`
(`win.py`, `sample.py`, `anchor.py`, `nums.py`, `obl.py`, `mech.py`, `chk.py`, `idx.py`).

- Graine unique `20261128` (`random.seed`). Fenêtres de 25 lignes, non chevauchantes, hors sous-sections obligatoires (`win.py`) : 388-412, 438-462, 488-512, 538-562, 563-587, 588-612, 963-987, 1013-1037, 1213-1237, 1288-1312, 1338-1362, 1388-1412 (12 fenêtres).
- Sous-sections obligatoires lues en entier : §4.3 (631-705), §4.5 (733-803, avec §4.4 en 706-732), §6.1 (884-938, avec §6.2), §7.5 (1067-1149), §10 (1437-1508).
- Étape 3 : 80 entrées tirées avec `random.sample(clauses, 80)` (graine ci-dessus, `sample.py`) + les 32 `security-claim` + 25 `prohibition` = 132 entrées distinctes ; avec les clauses des plages lues, 370 entrées distinctes sur 502 examinées (74 %).
- Contrôles mécaniques sur les 502 entrées : couverture de ligne, ordre des champs des octets signés (8.1 à 8.4, 9.1, 10), jetons et nombres du `summary` présents dans `lines` (`anchor.py`), recouvrement phrase du contrat / clauses (heuristique `0,6`), refs recalculées, ids d'obligations contre le catalogue.

## 2. Sortie du script producteur (reproduite, rc=0)

```text
clauses: 502
by section: 1=30, 2.1=8, 2.2=8, 3.1=1, 3.2=4, 3.3=9, 3.4=37, 4.1=38, 4.2=17, 4.3=33, 4.4=8, 4.5=43, 5.1=4, 5.2=8, 5.3=16, 6.1=22, 6.2=4, 7.1=24, 7.2=17, 7.3=2, 7.4=3, 7.5=42, 7.6=20, 8=31, 8.1=3, 8.2=3, 8.3=2, 8.4=7, 9=5, 9.1=15, 9.2=10, 10=10, 10.1=4, 10.2=14
by kind: assumption=2, definition=53, error=23, format=84, ordering=15, parameter=90, prohibition=25, rationale-only=15, requirement=161, security-claim=32, state=2
quotes under 30 chars (entire short line): 17
scope lines 338-1508: non-blank covered 847/948 = 89.3%
uncovered ranges over 25 lines: none
errors: 0
```

Jugement sur le script. Il contrôle réellement : présence littérale de `quote` dans une ligne de l'intervalle (sans normalisation), section des deux extrémités, ordre des débuts, schéma, énumérations, ids uniques. Le script n'accepte pas de chemin (`DIR` figé) ; je l'ai testé sur une copie dans le scratchpad dont `DIR` est lu sur `argv[1]`, exécutée depuis la racine du worktree.
- Altération 1 : une lettre changée dans la `quote` de C-01-01 (`connaître` en `connaitre`) : rejet, `quote not found in lines 340-340`. Contrôle efficace.
- Altération 2 : `lines` de C-01-03 décalées de [345,345] à [346,346] : rejet, `found at [345]`. Efficace.
- Altération 3 : intervalle de C-01-06 élargi de [348,349] à [348,360] : accepté, 0 erreur. Le script ne vérifie pas qu'un intervalle est serré ; seuls 12 intervalles dépassent 8 lignes (blocs de code), mais rien ne l'empêche.
- Limites : (a) aucun lien `summary` / `quote` / `lines` : les quatre ancres fausses du §4 passent toutes ; (b) la couverture est au niveau de la ligne et gonflée par les intervalles chevauchants (1182 est « couverte » par C-07.6-15 alors que C-07.6-16 est mal ancrée) ; (c) le seuil de « plage non couverte » est de 25 lignes, alors que les lignes réellement non couvertes sont 10 (toutes des amorces ou en-têtes, vérifié) ; (d) la fin d'intervalle n'est pas contrôlée dans l'ordre (seul le début) ; (e) `obligations` non confrontées au catalogue (je l'ai fait : 0 id inconnu) ; (f) la règle des citations courtes est correcte (17 lignes entières, vérifiées).
- Vérifié hors script : `refs` correctes sur 502/502 (affirmation du README exacte), ids contigus par section, ordre des champs de 8.1, 8.2, 8.3, 8.4 (confirmation, commit, release) conforme au contrat.

## 3. Constats

Gravité : **bloquant** = omission d'une exigence, résumé qui change le sens, ancre qui pointe ailleurs ; **à corriger** = classification, fusion/scission, condition perdue ; **mineur**.

### 3.1 Bloquants (4)

| # | Id / lignes | Contrat (citation, ligne) | Index | Correction attendue |
|---|---|---|---|---|
| B1 | C-03.4-36 `[534,535]` | « Elle est représentée en / hexadécimal minuscule. » (535-536) | `quote` = « canonique : les octets signés définis au [§8.1]… » (l. 534, autre énoncé, déjà C-03.4-35) ; `summary` = représentation hexadécimale minuscule | `lines` [535,536], `quote` = « signature ML-DSA-87 préfixée par sa longueur `u32`. Elle est représentée en » (l. 535) ou la fin de l. 536 |
| B2 | C-07.6-16 `[1181,1181]` | « Le ruleset reste construit en entier puis appliqué atomiquement. » (1182) | `quote` = fin de la règle de pare-feu (« …nulle part », l. 1181) ; `summary` parle de l'application atomique | `lines` [1182,1182], `quote` = « ailleurs. Le ruleset reste construit en entier puis appliqué atomiquement. » à ajuster sur la ligne 1182 |
| B3 | C-07.5-29 `[1126,1127]` | « Il / attend au plus deux secondes » (1127-1128) | `quote` l. 1126 (« fonde aucune décision dessus… ») ; l'intervalle et la `quote` ne contiennent pas la borne « deux secondes » | `lines` [1127,1128], `quote` = « attend au plus deux secondes, journalise « demandé » si la réponse se perd, puis » |
| B4 | omission l. 788-790 (§4.5) | « une identité de négociation volée mais privée de la clé WireGuard ne peut pas maintenir le slot en oscillation continue » | aucune clause (C-04.5-37 s'arrête à « arme dix secondes de repos pour ce pair ») ; revendication de sécurité, donc clause selon la définition du producteur | ajouter une clause `security-claim` [787,790] (obligation ETAT-05 ou OBS-03) |

### 3.2 À corriger (8)

| # | Id / lignes | Contrat | Index | Correction attendue |
|---|---|---|---|---|
| A1 | C-03.2-04 `[467,467]` | « En v4 elle / n'entrait pas dans la requête : c'était le défaut n° 8. » (467-468) | l'intervalle s'arrête avant 468 ; « n'entrait pas dans la requête » et « défaut n° 8 » sont hors intervalle | `lines` [467,468] |
| A2 | C-04.4-08 | « Remplacer la première par la seconde, au lieu d'ajouter, casserait `aether::sig` » (730-731) | « …est interdit car cela casserait » : modalité renforcée (le contrat décrit une conséquence), contraire au README §1.5 | « remplacer au lieu d'ajouter casserait `aether::sig` » ; garder `must` pour l'ajout seulement |
| A3 | C-07.1-19 et C-07.1-20 `[987,993]` | « …— et le challenge est de surcroît à usage unique. Un client qui répéterait son nonce… n'obtiendrait donc jamais deux fois le même PSK » (990-992) | la condition « challenge à usage unique » (l. 990) est absente des deux résumés ; le « donc » de C-07.1-20 perd sa prémisse | ajouter la prémisse à C-07.1-19 (ou clause dédiée) et la rappeler en C-07.1-20 |
| A4 | C-09.1-15 | « C'est la différence avec `ml_kem`… et la raison pour laquelle `ml_kem` est le plancher par défaut de toute admission » (1417-1419) | deux énoncés indépendants fusionnés : secret neuf par négociation (propriété) et plancher par défaut de toute admission (exigence présentée comme fait) | scinder ; la seconde, `requirement` (ETAT-09, ENR-05) |
| A5 | C-04.3-23 `[682,684]` | reseed : « ≤ 2^20 appels generate, après chaque fork, et avant toute génération de clé privée ML-DSA-87, ML-KEM ou TLS » | trois exigences de reseed indépendantes dans une entrée | scinder en trois (bornes, fork, clé privée) ; la note de tension §4 point 8 vise surtout la troisième |
| A6 | C-06.1-21 `[930,932]` | « Un challenge injecté par un attaquant actif ne lui sert à rien — la gateway n'accepte que… » (930-932) | règle (« n'accepte que les challenges émis sur cette connexion », « inconnu = `rejected` ») et revendication de sécurité fusionnées ; la revendication n'a pas d'entrée propre | scinder, la revendication en `security-claim` |
| A7 | C-10-01 `[1439,1440]` | « `static_psk` installe exactement le secret configuré et ne le passe jamais dans cette dérivation » | classée `definition`/`is` : contient une interdiction (« jamais ») | scinder : portée de §10 (definition) ; `prohibition`/`must-not` pour le PSK statique hors dérivation |
| A8 | systémique : modalité `is` | README §1.5 : « jamais » codé `must-not` | 369 `is` sur 502 ; 93 couples `requirement`/`is` ; 13 résumés avec « jamais / ne peut ni / interdit » en `is` (C-01-13, C-03.4-17, C-07.1-18, C-07.5-33, C-09.1-01, C-09-04, C-10-01 ...) ; en sens inverse C-05.3-07 (« ne peut pas distinguer ») en `must` | revue de cohérence kind/modality avant tout filtrage par modalité aux lots suivants ; mettre à jour le README §1.5 ou le YAML |

Fusions secondaires (même catégorie) : C-04.3-20 (émettre seulement si DRBG `instantiated` et dernier apport réussi ; sinon erreur fatale sans sortie), C-09.1-11 (recalcul pour chaque PSK ; comparaison en temps constant). Un défaut de scission inverse, perdant une condition, a été trouvé (A3).

### 3.3 Mineurs (10)

| # | Id / lignes | Constat |
|---|---|---|
| M1 | omission l. 778-779 | « quelques centaines de millisecondes en régime nominal » : seule valeur non reprise par la vérification des nombres (descriptif) |
| M2 | omission l. 727-728 | « aucune dépendance nouvelle n'est nécessaire » (`fips204` expose déjà `ml_dsa_87`) |
| M3 | omission l. 890-891 | « La défense était probabiliste et dépendait d'un état volatil » (justification v4, C-06.1-02 s'arrête à 889) |
| M4 | C-03.4-22 | « les sept points » : le compte est ajouté par l'index (exact : 7 puces) |
| M5 | C-05.2-01 | « quatre formes » : compte ajouté (exact) |
| M6 | C-06.1-05 | le résumé omet le champ `"type":"challenge"` de l'enveloppe (l. 897) |
| M7 | C-04.5-26, C-04.5-30, C-07.2-15 | valeurs 150/300 s et `[1, 45]` ajoutées depuis des lignes hors intervalle (justes, mais non ancrées) |
| M8 | C-08-25 | « Dans les sérialisations signées » est ajouté ; le contrat dit « Les entiers sont big-endian. Les champs de longueur sont des `u32` » (la note signale l'exception `u16` de 10.2) |
| M9 | C-07.5-14 / -18 | l'ordre complet des vérifications (source, clé du pair, clé gateway, « enfin » certificat, empreinte, signature) n'est restitué que partiellement |
| M10 | C-02.2-01 à -08 | exclusions de périmètre classées `definition` : défendable, aucun `kind` dédié |

Obligations (30 entrées contrôlées sur 40 lues) : aucun rattachement absurde ; trois faibles : C-01-02 (CLE-01), C-09.1-03 (ETAT-08), C-04.5-08 (FRA-04) ; incohérence entre phrases sœurs : C-01-13 a ETAT-09, C-01-14 et C-01-15 n'ont rien. Obligations du catalogue dont la colonne cite §1 à §10 et absentes de toute clause : **VIE-08** seulement (`§7, §11–13, §15`) ; ENR-04 (§15.1–15.2) est hors §1-§10 (le README dit vrai). 34 obligations ont une colonne touchant §1-§10 ; 33 sont rattachées. HYP-* et MEN-* non rattachées (annoncé).

## 4. Constats par étape

- Étape 2 (exhaustivité) : voir omissions §6. Hors B4, les fenêtres et sous-sections ne montrent aucune exigence omise. Les fusions sont rares et signalées (A4, A5, A6).
- Étape 3 : (a) quote+lines portant l'énoncé : 4 ancres défaillantes sur 502 (B1, B2, B3, A1) ; (b) 5 résumés infidèles ou amputés (A2, A3 x2, A4, M8) ; (c) 0 entrée dont `quote` et `summary` parlent de choses totalement différentes hors B1 et B2.
- Étape 4 (nombres) : 153 nombres avec ou sans unité extraits des lignes 338-1508 ; 0 absent du `summary` ou de la `quote` d'une clause couvrant la ligne ; nombres écrits en lettres : une absence, « quelques centaines de millisecondes » (l. 779). Réserve : le test est au niveau de la ligne, il ne détecte pas B3 (« deux secondes » est couverte par la `quote` de C-07.5-30).
- Étape 6 (README) : seules 15 des 30 ambiguïtés ont été vérifiées contre le contrat : points 1 à 10 plus 11, 14, 23, 25, 29 (tirage graine `20261128`) : 15 sur 15 exacts (dont 75 s = 10+5+15+45 ; 3 x 65540 = 196620 ; 65536/23552 ≈ 2,8). Non relevées par le README : (i) l. 1079 fixe `:8080` alors que l'adresse du `release` « vient de `heliosd_url` » (l. 1083) : le port n'est pas dit être celui de l'URL ; (ii) la référence de l'horloge pour la dérive de ±30 s appliquée à `timestamp_unix` (l. 737, 974, 1497) n'est pas définie (le point 16 ne traite que le certificat).

## 5. Taux d'erreur estimés

| Catégorie | Trouvé / examiné | Taux |
|---|---|---|
| Omission (énoncés du contrat, plages lues ≈ 650 lignes) | 4 / ≈ 320 énoncés (1 bloquant, 3 mineurs) | ≈ 1,3 % |
| Ancre fausse ou incomplète | 4 / 502 (contrôle lexical complet + lecture de 370) | ≈ 0,8 % |
| Résumé infidèle ou amputé | 5 / 370 | ≈ 1,4 % |
| Fusion / scission fautive | 5 / 370 (A4, A5, A6, C-04.3-20, C-09.1-11) | ≈ 1,4 % |
| Classification discutable (modalité ou kind) | ≈ 23 / 370 (13 « jamais » en `is`, C-05.3-07, C-10-01, 8 exclusions 2.2) ; incohérence couple `requirement`/`is` : 93 / 502 | ≈ 6 % ; 18,5 % |
| Obligations faibles | 3 / 40 | ≈ 7,5 % |

Extrapolation à 502 entrées, avec incertitude large sur les sections peu lues (§3.3, §7.3, §7.6, §8.1 hors ordre) : ≈ 5 à 8 défauts de contenu non vus au plus.

## 6. Liste complète des omissions

1. B4, l. 788-790 : revendication « oscillation continue » (bloquant).
2. M1, l. 778-779 : durée d'une connexion QUIC « quelques centaines de millisecondes » (mineur).
3. M2, l. 727-728 : « aucune dépendance nouvelle n'est nécessaire » (mineur).
4. M3, l. 890-891 : « probabiliste et dépendait d'un état volatil » (mineur).

Aucune autre omission dans §4.3, §4.5, §6.1, §7.5, §10 ni dans les 12 fenêtres ; l'heuristique par phrase sur tout le périmètre (15 candidats) ne retrouve que les points ci-dessus, B2 (l. 1182, présent mais mal ancré) et des justifications v4 déjà résumées.

## 7. Avis : accepté sous corrections listées

Condition : lever B1 à B4 et A1 à A8 (ou consigner un refus motivé), puis relancer le script et `anchor.py`-équivalent (jetons du `summary` présents dans `lines`). Le contenu est globalement fidèle : 502 clauses, valeurs numériques complètes, ordre des champs signés exact, README exact sur les 15 ambiguïtés contrôlées ; les défauts sont locaux. Pas de `refusé` car aucune erreur ne change une borne, une valeur ou un quantificateur normatif ; la fidélité normative des nombres et des quantificateurs est conservée sur tout l'échantillon.

Recommandations de contrôle, non appliquées : faire échouer le script si un jeton entre accents graves ou un nombre du `summary` est absent de `lines` ; refuser un intervalle contenant plus de 3 lignes sans bloc de code ; valider `obligations` contre le catalogue.

## 8. Ce que la revue n'a PAS couvert

Lignes du contrat jamais lues directement : 338-387 (§1, début), 413-424 (§2.1), 471-487 (§3.3), 1001-1012 (7.2, en-tête), 1038-1052 (7.3), 1150-1175 (7.6, début), 1195-1212 (§8, début), 1238-1287 (§8.1, §8.2 hors ordre) et 1313-1337 (§8.3 fin, §8.4 début). Sur ces lignes seuls les contrôles mécaniques s'appliquent (couverture, nombres, ancres, ordre des champs signés, recouvrement de phrases) ; la fidélité des résumés correspondants n'a été vue que si l'entrée figure dans le tirage au sort ou la liste `security-claim`/`prohibition`.
Non faits : rapprochement des obligations HYP-* et MEN-* ; lecture des lignes 1-337 et de §11 et suivants (B04) ; code Rust, ADR ; vérification de l'exhaustivité des champs `note` (non demandée) ; le YAML complet n'a pas été relu entrée par entrée (132 entrées tirées + 238 par plages).

## Contre-revue des corrections (commit 06f40db6)

Méthode : fast-forward sur 06f40db6 ; `git diff 6877f0b6..06f40db6` reconstruit par id (`diff2.py` : 32 ajoutées, 0 supprimée, 175 entrées avec au moins un champ modifié, dont 129 pour kind/modality, 45 `lines`, 36 `summary`, 8 `quote`). Relu contre le contrat : les 32 ajouts un à un ; toutes les modifications de `summary`/`quote`/`lines` ; les 129 changements de kind/modality (au lieu d'un tirage de 40, graine 20261129 conservée dans `samp40.json` : la liste complète a été lue, 109 passages `is` vers `must`/`must-not` classés selon la phrase du contrat) ; les 9 plages non lues (338-387, 413-424, 471-487, 1001-1012, 1038-1052, 1150-1175, 1195-1212, 1238-1287, 1313-1337). Scripts de contrôle rejoués sur le nouvel index (ancres par jetons, nombres, recouvrement, ordre des champs signés) : 153 nombres couverts, aucune ancre bloquante.

### État de chaque constat

- B1 C-03.4-36 : corrigé (`lines` [535,536], `quote` sur 535, C-03.4-35 ramenée à [533,535]). B2 C-07.6-16 : corrigé ([1182,1182], quote l. 1182). B3 C-07.5-29 : corrigé ([1127,1128], « attend au plus deux secondes » dans la quote). B4 : corrigé par C-04.5-44 (l. 788-790, `security-claim`, conforme).
- A1 corrigé ([467,468]). A2 corrigé (C-04.4-08 limité à l'ajout ; « casserait » en C-04.4-10, `rationale-only`/`is`, fidèle). A3 corrigé (prémisse « usage unique » dans C-07.1-19 et C-07.1-20). A4 corrigé (C-09.1-17 ajoutée). A5 corrigé (C-04.3-34, -35). A6 corrigé (C-06.1-23). A7 corrigé (C-10-11, `must-not`).
- A8 : cohérence obtenue (plus de `requirement`/`prohibition` en `is`, plus de « jamais » en `is`) mais par inversion de la règle du README §1.5 (« aucune modalité renforcée » devient « présent normatif = `must` »). 91 `is` passent en `must`, 17 en `must-not` ; voir N1 et N2. Partiellement corrigé.
- A (fusions secondaires) C-04.3-20 et C-09.1-11 : corrigées (C-04.3-36, C-09.1-16).
- M1 (C-04.5-45), M2 (C-04.4-09), M3 (C-06.1-02), M4, M5, M6, M8, M9 (C-07.5-44) : corrigés. M7 : partiel (150/300 retirés ; mais voir N4). M10 : contestation acceptée (aucun `kind` dédié ; `definition` défendable). Obligations : retraits corrects ; VIE-08 rattachée à C-01-22 et C-07.6-01 (plausible).
- Recommandation « intervalle de plus de 3 lignes » non appliquée : acceptée, les intervalles larges restants sont des blocs de code ou des phrases continues ; réserve mineure.

### 32 clauses ajoutées : bilan

Les 32 ont une `quote` littérale sur une ligne de l'intervalle, un `summary` fidèle, aucune exigence inventée ; aucun doublon : chaque ajout a été retiré du `summary` de l'entrée d'origine (vérifié pour C-01-31/-21, C-03.4-38/-37, C-04.1-39/-37, C-04.3-34/-35/-23, C-04.3-36/-20, C-04.3-37/-08, C-04.3-38/-18, C-04.3-39/-27, C-04.5-46/-43, C-05.3-17/-09, C-06.1-23/-21, C-07.2-18/-15, C-07.5-43/-03, -45/-16, C-07.6-22/-05, -23/-08, -21/-18, C-08-32/-09, -33/-10, C-09-06/-02, C-09.1-16/-11, -17/-15, -18/-01, -19/-06, C-10-11/-01). Seules réserves : C-07.5-43 et C-07.5-46 en `must-not` pour un constat (voir N1/N2), C-07.5-44 redondante avec C-07.5-14 à -18 (assumé, mineur). Plages non lues relues : aucune omission, aucune infidélité (la seule remarque : C-07.6-06, N3).

### Nouveaux constats

Bloquant : aucun.

| # | Gravité | Id / lignes | Contrat | Index | Correction attendue |
|---|---|---|---|---|---|
| N1 | à corriger | C-06.2-02 ; C-06.2-01 ; C-07.5-33 ; C-07.1-18 ; C-04.1-37 / C-07.5-46 | « Il détecte une répétition évidente et l'écarte tôt, ce qui économise une vérification » (942-943) ; « conservé, mais il change de statut : il n'est plus une propriété de sécurité » (941-942) ; « Les statuts HTTP sont bornés et ne révèlent jamais l'état du slot » (1132) ; « ne vérifie pas que `client_nonce` n'a jamais été vu. C'est délibéré » (986) ; « Le `release` ne passe pas dans cette trame QUIC » (603) | `must` / `must-not` sur un constat, une fonction décrite ou un choix de conception ; C-07.5-33 est un `security-claim` en `must-not`, contraire au README §1.5 (les `security-claim` sont en `is`) et non vu par le script | repasser en `is` (C-06.2-02, C-06.2-01, C-07.5-33, C-04.1-37 en `definition`, C-07.5-46) ; C-07.1-18 en `is` avec note, ou justifier `must-not` |
| N2 | mineur | C-04.4-05 (721-723 « restent Ed25519 et ML-DSA-65 ») ; C-09.1-08 (1393 « remplace l'empreinte ») ; C-09.2-07, -08 (1430-1431, résultats d'étapes) ; C-01-12 (359-360 « Orion conserve `classic` ») ; C-03.2-01 (460 « est identifié ») ; C-01-06 (348-349) | constats ou descriptions de conception | `must` | `is` ou `definition` ; à porter comme réserve par l'aval : `must` signifie « présent normatif du contrat », pas « formulation impérative » |
| N3 | mineur | C-07.6-06 (1164-1165) | « aucun renouvellement n'est tenté : l'échéance mène au chemin de reconnexion existant » | `prohibition` portant aussi une partie positive, contre la règle de scission du README | scinder ou classer `requirement`/`must` |
| N4 | mineur | C-04.5-30 (jeton `HANDSHAKE_STALE_AFTER_SECS`, l. 771) ; C-07.2-18 (`[1, 45]`, l. 1030) | | jeton ou borne hors de `lines` (même classe que M7) | élargir `lines` ou retirer le jeton |
| N5 | mineur | README §4 (point 143 et §8) | « les `should`/`may` sont peu utilisés » | texte non remis à jour avec la règle révisée | harmoniser |

### Script

Rejoué : 534 clauses, 0 erreur, 1 avertissement (C-10.1-01, faux positif confirmé : le résumé nomme l'extraction, la ligne ne porte que la formule). Altérations sur copies (`z/a..f.yaml`) : `requirement`/`is` rejeté ; `prohibition`/`must` rejeté ; une lettre de `quote` changée rejetée ; `summary` sans lien avec les lignes signalé par un avertissement (non bloquant) ; en revanche `deux` changé en `trois` dans un résumé et un intervalle élargi de 348-349 à 348-360 passent sans erreur ni avertissement. Le script accepte un répertoire ou des fichiers (testé).

### Taux d'erreur mis à jour

| Catégorie | Avant | Après |
|---|---|---|
| Omission | 4 / ≈320 | 0 / ≈470 énoncés (9 plages relues incluses) |
| Ancre fausse ou incomplète | 4 / 502 | 0 bloquante ; 2 mineures / 534 (N4) |
| Résumé infidèle | 5 / 370 | 0 / ≈115 résumés modifiés ou ajoutés |
| Fusion / scission fautive | 5 / 370 | 1 / 534 (N3) |
| Classification (renforcement ou kind) | ≈6 % | N1 : 6 / 129 changements (≈5 %) ; N2 : 7 / 129 (≈5 %) |

### Périmètre encore non couvert

Les lignes 1-337 et §11+ (B04) ; HYP-* et MEN-* ; l'ensemble des 534 entrées n'a pas été relu intégralement : les entrées inchangées hors des plages lues et de l'échantillon initial (132 tirées + plages) n'ont été vues que par contrôles mécaniques ; le critère de couverture par ligne reste gonflé par les intervalles chevauchants (réserve du producteur exacte).

### AVIS FINAL : corrections encore requises

Liste exacte : (1) N1 : passer en `is` (ou `definition`) C-06.2-01, C-06.2-02, C-07.5-33, C-04.1-37, C-07.5-46, et trancher C-07.1-18. Tout le reste (N2 à N5) peut être porté comme réserve mineure. Après ces cinq modifications ponctuelles, l'index serait « accepté avec réserves » (N2 à N5, plus la convention `must` = présent normatif à rappeler aux lots aval).

## Avis final (commit 08af5811)

Contrôlé : `git diff 4107cf27..08af5811` rejoué par id contre le contrat. Entrées modifiées : C-01-06, C-01-12, C-03.2-01, C-04.1-37, C-04.4-05, C-04.5-30, C-06.2-01, C-06.2-02, C-07.1-18, C-07.2-18, C-07.5-33, C-07.5-46, C-07.6-06, C-09.1-08, C-09.2-07, C-09.2-08 ; une ajoutée, C-07.6-24 ; aucune autre entrée n'a changé (535 clauses). Script rejoué : 0 erreur, 1 avertissement (faux positif C-10.1-01) ; le contrôle « `security-claim` doit être en `is` » est présent (2 lignes) ; je ne l'ai pas rejoué par altération.

État : N1 corrigé (C-06.2-01, -02, C-04.1-37, C-07.5-46, C-07.1-18 en `definition`/`is` avec note, C-07.5-33 en `security-claim`/`is`). N3 corrigé : C-07.6-06 réduite à « aucun renouvellement n'est tenté » (l. 1164), C-07.6-24 ajoutée pour « l'échéance mène au chemin de reconnexion existant » (quote l. 1164, `must` : défendable, conséquence prescriptive, à la limite). N4 corrigé : C-04.5-30 [771,774] contient le jeton (l. 771) et l'énoncé (l. 774) ; C-07.2-18 [1030,1032] contient `[1, 45]`. N5 corrigé (README §1.5 et §7, 535 clauses).

N2, sept entrées passées en `is`/`definition`, jugées une à une : pas de sur-correction massive, mais le gain est inégal.
- C-03.2-01 (l. 460 « est identifié ») : `definition` juste.
- C-09.2-07 (l. 1430, résultat de l'étape 6) : `definition` juste ; C-09.2-08 (l. 1431, « dérivent le PSK ») : juste car C-10-02 (`must`) porte l'exigence ; mais ces deux étapes sortent de `ordering`, donc la séquence 9.2 n'apparaît plus entièrement dans un filtre `ordering` (étapes 1 à 5 seulement).
- C-04.4-05 (l. 721-723, « REQUIRED_ALGS inchangé ») : `is` défendable ; la contrainte de build reste portée par C-04.4-07 et -08 (`must`).
- C-09.1-08 (l. 1393, « remplace l'empreinte ») : `is` défendable ; le format de l'engagement est en C-09.1-09 et -10 ; mais « `SHA-256(static_psk)` n'est plus envoyé » n'existe plus sous `must`.
- C-01-12 (l. 359-360, « Orion conserve `classic` ») : `is` limite ; la frontière est tenue par C-01-13 à -15 (`must-not`) et C-09-03/-04 ; un filtre `must` ne verra pas l'obligation de préserver le chemin `classic`.
- C-01-06 (l. 348-349, « prépare le slot… puis se tait ») : la plus fragile : « se tait » fixe un comportement du port ; seule C-01-05 (`must-not`) le protège en partie.
Un énoncé au présent qui fixe un comportement perd donc sa force pour un lecteur qui filtre sur `must` ; la convention du README §1.5 dit exactement ce que signifie `must`, mais ne dit pas l'inverse : `is` couvre aussi 215 paramètres, formats et définitions à valeur contractuelle (bornes, tailles, ctx) et quelques descriptions qui fixent un comportement. Elle ne suffit pas seule.

Réserves que l'aval doit porter : (1) lire les trois modalités ainsi : `must`/`must-not` = présent normatif du contrat, `is` = peut encore porter une valeur ou un comportement contractuel ; ne jamais filtrer sur `must` seul, filtrer aussi `kind` (`parameter`, `format`, `definition`, `state`, `ordering`) ; (2) pour C-01-06, C-01-12, C-09.1-08, C-09.2-08, C-04.4-05, relire le contrat (l. 348-349, 359-360, 1393, 1431, 721-723) avant de conclure qu'il n'y a pas d'exigence ; (3) environ 20 % des entrées (hors plages lues, échantillons de la revue initiale et ajouts) n'ont subi que les contrôles mécaniques (ancres, nombres, recouvrement, ordre des champs signés) : aucune lecture de leur résumé ; (4) le script ne détecte ni un nombre changé dans un `summary` ni un intervalle `lines` trop large ; (5) la couverture par ligne est gonflée par les intervalles chevauchants ; (6) lignes 1-337 et §11 et suivants hors périmètre (B04) ; obligations HYP-* et MEN-* non rattachées, rattachements `obligations` = propositions.

Avis : **accepté avec réserves listées** (réserves 1 à 6 ci-dessus). Aucun constat bloquant ni à corriger ne reste ouvert.
