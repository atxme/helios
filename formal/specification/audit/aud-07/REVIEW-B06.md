# REVIEW-B06 : relecture indépendante de AUD-07 (frontière Astra)

- Artefact relu : `formal/specification/audit/aud-07/AUD-07.md` (248 l.) et `anchors.yaml` (238 ancres), commit producteur `3fa9879c`. Sources inchangées depuis `fced071d` (blobs de l'en-tête vérifiés par `git rev-parse` : identiques à la baseline et à la tête pour les 4 fichiers `docs/`).
- Rôle : relecteur indépendant, sans accès au raisonnement du producteur. Aucun correctif appliqué à l'audit.
- **Avis : refusé en l'état** (2 constats bloquants, 9 « à corriger », 7 mineurs). Les corrections sont locales (valeurs de P06 et P07, conditions de quelques G-A, qualifications d'E-10/E-11/E-12) ; une relecture limitée aux lignes modifiées suffirait.

## 1. Méthode et graines

- Contrôle d'ancres rejoué. Lecture du script avant usage : il joint le chemin relatif au dépôt du **producteur** (`/workspaces/helios-worktrees/aud-07`). J'ai donc relancé avec le chemin absolu de ce worktree ; fichiers identiques (`diff -q` vide), même résultat.
- Relecture des 17 G-A ancre par ancre avec 12 à 20 lignes de contexte (script jetable `show.py`, scratchpad `review-aud07/`), puis lecture intégrale des passages que le producteur déclare ne pas avoir lus.
- Échantillonnage (`random.seed(20260704)`) : N-A01, 02, 05, 06, 07, 14, 16, 18 ; ND-01, 03, 06, 08, 12, 13, 14, 15 ; E-01, 04, 09, 12, 14 (en plus d'E-10 et E-11).
- Greps dans les deux spécifications et l'ADR : révo, expir, génération, relu, revérif, recharg, admission, courant, à chaque, avant de, snapshot, instantan, mixte, union, couple, appari, redémarr, PSK.

## 2. Contrôle mécanique des ancres

Résultat rejoué : `anchors=238 cited=238 files_from_HEAD_fallback=3 failures=0`, exit 0.

**Ce qu'il prouve** : chaque `quote` (30 à 200 car.) est une sous-chaîne exacte d'**une** ligne de l'intervalle `lines`, lue à la baseline (ou à `HEAD` du dépôt pour les 3 fichiers `formal/*`) ; ids uniques ; chaque `[ID]` cité existe et chaque ancre est citée.
**Ce qu'il ne prouve pas** : que l'affirmation qui cite l'ancre soit fidèle (portée, modalité, condition, exception) ; que l'ancre vienne d'une section normative ; qu'une clause voisine ne la restreigne pas ; que `lines` soit étroit (`R-CL-MIXED` couvre 5 lignes pour une citation d'une ligne) ; l'absence d'un passage contraire non cité. Les erreurs ci-dessous sont toutes des erreurs que ce contrôle ne peut pas voir. Aucune ancre n'est fausse ; une est mal employée (N-A05, constat C2).

## 3. Garanties importables G-A01 à G-A17

Aucune n'est l'obligation `IDE-03` ou `ETAT-07` ni ne l'implique trivialement (C-01 à C-03 sont correctement écartés). Verdicts :

| ID | Verdict | Lignes sources relues | Correction attendue |
| --- | --- | --- | --- |
| G-A01 | trop forte (mineur) | R 1266-1270, 1286-1290 | Ajouter « transition **ordinaire** » (R 1266 : « Une transition ordinaire doit porter exactement `current + 1` »). |
| G-A02 | fidèle | R 1083-1097, 1272-1278 | Aucune. |
| G-A03 | fidèle | R 56, 1078-1081 ; V 514-517 | Préciser « par famille » (R 1080-1081 : « au plus deux leafs TLS et deux leafs PQ ») ; E-03 montre que V 514-517 est ambigu. |
| G-A04 | fidèle | R 1106-1154 | Remplacer « `pending` XOR `next` » par « jamais les deux » (R 1152-1153) : le texte n'exige pas que l'un soit présent. |
| G-A05 | trop forte | R 1220-1243 | Restreindre aux transitions **ordinaires** (R 1220) ; signaler l'exception `emergency_replacement` (R 3730-3732, I : « servi immédiatement : il n'y a plus d'identité sortante avec laquelle se recouvrir »), hors des fenêtres lues par le producteur. |
| G-A06 | fidèle | R 1288-1290, 1345-1347 | Aucune. |
| G-A07 | trop forte | R 1523-1532, 3008-3010 | Même restriction « ordinaire » ; « la gateway ne sert jamais une leaf non publiée » vient de §11 (projection opérationnelle, R 2984-2987), à dire ; l'exception R 3730 n'est pas traitée. |
| G-A08 | trop forte (mineur) | R 1541-1545 ; V 2616-2620 | Même restriction : le cas `emergency_replacement` (R 3730-3735) est servi sans recouvrement. |
| G-A09 | trop forte (condition) | R 1731-1769 | La condition « commit reçu de la source WireGuard exacte » n'est vraie que pour le renouvellement ordinaire ; en récupération expirée Astra relaie le commit par le veth sous l'autorisation de récupération (R 1736-1740). Énoncer les deux canaux. |
| G-A10 | fidèle | R 2949-2961, 2979-2980 | Aucune. |
| G-A11 | fidèle | R 1478-1487 | Aucune. |
| G-A12 | fidèle | R 472-475, 1781-1785, 2971-2973 | Noter que `POST /api/peers/revoke` (R 473) et `helios peer remove` (V 1826) ne sont pas dits identiques. |
| G-A13 | circulaire (partielle) | R 68, 1789, 3061 ; A 436-440 | Retirer « elle ne franchit aucune étape de négociation » : c'est un énoncé sur la négociation (IDE-01 « authentification courante », IDE-04 fenêtre de validité, catalogue l. 250 et 253). L'importer fait supposer ce que les modèles doivent vérifier (F-ACC-CIRC). Garder : un statut Astra ne rend pas acceptable une leaf hors période (A 438-439) ; la validation historique n'est jamais le validateur de négociation (A 456-457). |
| G-A14 | fidèle | R 1846-1856, 1771-1774 ; R 3058-3059 | Aucune. |
| G-A15 | fidèle | R 559-562, 2718-2729, 70 | Aucune. |
| G-A16 | fidèle | R 537-549 | Aucune. |
| G-A17 | fidèle | R 497-499 ; A 889 | Aucune (R 226-229 : Astra vérifie l'admission pour émettre, sans l'accorder). |

Bilan : 11 fidèles, 5 trop fortes, 1 circulaire partielle, 0 mal sourcée. La colonne « Circularité : OK » de G-A13 est à corriger.

## 4. Points de réévaluation P01 à P24

| Point | Verdict | Constat |
| --- | --- | --- |
| P01, P02, P04, P05, P09, P10 | confirmés | V 477-484, 563-565, 872-880, 2256-2266, 2300-2303. P05 : ajouter « autorisée à l'instant courant » (R 4082-4084, que le producteur classe en C-01). |
| P03 | NS confirmé | Aucune clause n'indique l'instant ni le bornage par `activation_at` côté Orion (V 474-475, 2300-2303). |
| **P06** | **faux : NS infirmé** | R 1144-1148 : « La gateway ne traite pas les empreintes TLS et PQ comme deux ensembles indépendants… doit présenter et utiliser le certificat PQ de cette même génération… couples… refusés » ; test R 4124. Valeur correcte : `exigé (R §3.3)`, étape V non nommée (E-04). Le NS ne vaut que pour la liste V 2249-2266. |
| **P07** | **faux : NS infirmé** | V 519-531 : « La vérification du certificat contrôle… la période de validité courante » ; R 68, 1789, 3061 ; A 436-440 ; catalogue IDE-04 (l. 253). Valeur correcte : `exigé (§3.4)`, étape et instant non nommés (V 2260 ne cite que `CA-PQ`). |
| P08 | à corriger | Le compteur n'est pas nommé aux étapes (vrai), mais R 2949 retire « l'empreinte nommée » ; l'étape 8 « admise » l'exclut donc. Dire : NS pour le compteur, effet via l'admission (P05). |
| P11, P12, P14, P17, P21 | confirmés | V 2616-2620, 1557-1565, 1588, 1577, 1617-1618, 1152-1172. |
| P13, P15, P16, P18, P19 | NS confirmés | V 1050-1051, 1064-1065, 1588-1595 : aucune relecture de confiance nommée. P13 : `hot-reload` figure dans V 1556-1557 ; la gateway applique les changements d'admission par `hot-reload` (V 482) ; la non-appartenance de la promotion au sérialiseur reste une inférence. |
| P20 | à corriger | V 1105-1112 vérifie « le certificat PQ » donc, selon V 519-531, sa validité ; la remarque « période de validité : non dites » est à aligner sur P07. Ajouter le sérialiseur (V 1123). |
| P22 | confirmé, mais contradictoire | Voir C1 (N-A07, ND-08). |
| P23 | à préciser | R 3815-3817 dit « avant chaque négociation **pré-WireGuard** », pas les renouvellements en tunnel. |
| P24 | NS confirmé | R 3301-3302 est un « état de l'implémentation ». |

Décompte corrigé : exigé 11 (+P06, +P07), interdit/figé 4, NS 9. Aucune clause normative n'exige, parmi les NS restants, un instant de relecture ; les greps ne trouvent rien de plus dans V, R ni l'ADR.

## 5. Fenêtres de chevauchement et paires (TLS, PQ)

- Valeurs numériques vérifiées : 30 j / 2 592 000 s (R 1234-1235), 24 h (R 61, 1762), 3600 s (R 483-485), 825 j (V 528), ±30 s (V 737), 45 s (V 738), 90 s (V 749), 24 h et 100 Gio (V 752-755), 150 s et 300 s (V 760-761), 5 min (R 1794), 80 %, 90 %, 95 % (R 1305, 1315-1318). Toutes exactes. Le §3 omet le plafond 100 Gio qui retire aussi le PSK (V 1878-1881) : mineur.
- Paires mixtes côté client : refus explicite (R 1144-1148). Côté gateway : confirmé, **aucune clause n'interdit ni n'autorise une union ou un couple mixte** (grep `mixte|mélang|union|couple|appari|cohérent` : R 1079, 1145-1148, 2061, 4124, 4229 ; V 3132 sans rapport). Nuance non relevée : une transition `GatewayIdentityTransition` porte les empreintes actives TLS **et** PQ attendues et des `next_*` facultatifs (R 1392-1406) ; pour une transition mono-famille la paire résultante est donc déterminée, seul le cas TLS+PQ atomique est silencieux. À ajouter à E-03 et ND-15.
- E-13 : la génération cliente ne porte pas d'époque `CA-PQ` (R 1109-1117, vrai), mais l'autorisation de stage signée porte `ca_epoch` (R 1609). Préciser.

## 6. Les cinq constats mis en avant

| | Verdict | Détail |
| --- | --- | --- |
| (a) | confirmé avec réserve | mTLS : V 477-484, 563-565 ; requête : V 2258-2261. Confirmation, commit : rien (V 1050, 1064). `release` : l'admission **est** relue (VIP vers pair admis, empreinte admise, V 1105-1112) ; seuls validité et génération sont non dites. L'AUD-07 §8.1 est exact, N-A09 (l. 178) est ambigu. Réserve : validité de la requête, voir P07. |
| (b) | confirmé | Liste fermée V 1819-1829 sans événement de certificat ; la dérivation (V 1469-1478) ne contient aucune empreinte de certificat. Omission : R 4293-4294 (voir C1). |
| (c) | confirmé avec réserve | V 1521-1525, 2616-2620 ; R 1541-1543, 3003, 3756-3767. Mais R 1543 (« Astra planifie ce redémarrage ») et R 4347-4348 (« Astra peut ordonner et observer ») contredisent en apparence « rien ne le fait à sa place » (R 3765, 3948-3950). Voir C2. |
| (d) | confirmé | R 1144-1148 pour le client ; silence pour la gateway (§5). |
| (e) | confirmé | R 2971-2973 : l'objet « sert surtout à distribuer et auditer » ; V 1826 seule cause liée à l'admission ; R 2942-2945 : Astra refuse l'effet futur, le gestionnaire « appliquerait immédiatement » (conditionnel, l'audit le rend correctement en N-A03 ; le libellé « appliquées immédiatement » serait trop fort). |

## 7. Constats

### Bloquants

- **B1. P06 « non spécifié » est infirmé.** AUD-07.md:120 ; R:1144-1148 « La gateway… doit présenter et utiliser le certificat PQ de cette même génération » ; l'audit dit NS et renvoie à la règle en R sans la compter. Corriger : `exigé (R §3.3)`, étape V non nommée ; corriger E-04 (:218), l'acteur est nommé (la gateway, R:1144).
- **B2. P07 « non spécifié » est infirmé.** AUD-07.md:121 ; V:528-529 « la période de validité courante » dans « La vérification du certificat contrôle » ; R:1789 « Une leaf expirée reste refusée par mTLS, QUIC et les validateurs ordinaires ». Corriger : `exigé (§3.4)`, étape et instant non dits ; aligner P20 (:134), P10 (:124 : validité de la leaf gateway), ND-07 (:199).

### À corriger

- **C1. P22 / N-A07 / ND-08 / E-05 incohérents.** AUD-07.md:136, 176, 200, 219. P22 dit `interdit/figé` (V:1819-1820 « et seulement ceux-là »), N-A07 dit NS, ND-08 laisse libre en citant V-PSK-LIST qui **exclut** la branche. Omis : R:4293-4294 « rotation cliente sous trafic, sans changement… du PSK négocié courant » et V:1913. Corriger : lecture littérale (le PSK survit hors des six causes) comme valeur par défaut, question d'intention en E-05, ND-08 sourcée correctement.
- **C2. Redémarrage : contradiction interne non relevée.** AUD-07.md:77, 174 ; R:1543 « Astra planifie ce redémarrage », R:4347-4348 « Astra peut ordonner et observer le redémarrage » contre R:3765 (I) et R:3948-3950. N-A05 cite R:4345-4348 à l'appui d'une proposition qu'il ne porte pas. Ajouter un E ; (c) reste vrai.
- **C3. G-A01, G-A05, G-A07, G-A08 sans « ordinaire »**, et exception `emergency_replacement` ignorée (R:1220, 1266, 3723-3735). Voir §3.
- **C4. G-A09 : canal du commit** (R:1736-1740). Voir §3.
- **C5. G-A13 circulaire en partie.** Voir §3.
- **C6. E-10 qualifié « contradiction » à tort.** AUD-07.md:224 ; R:97-100 réconcilie : « Astra conserve le coffre chiffré… sur la machine gateway, mais une clé maîtresse n'y est jamais déchiffrée : le compagnon… ouvre le coffre localement » ; V:508-509 « reste sur le poste opérateur » est imprécis. Qualifier « formulation divergente ». « Sur la machine gateway » ne vient pas d'A-HVLT (A:115) mais de R:97-98.
- **C7. E-11 surqualifié.** AUD-07.md:225 ; R:2942 intitule la clause « Limitation actuelle » et dit ce que la prise en charge complète exige (R:2946-2947). C'est une limite déclarée (comme N-A03 l'écrit), pas une contradiction.
- **C8. E-12 inexact.** AUD-07.md:226 ; `expired` figure dans le vocabulaire de statut (R:2339-2341, 2358-2361, 3168). Manque la définition et le lien à la machine d'état, pas le terme.
- **C9. P08 et omissions de non-garanties/non-déterminismes.** AUD-07.md:122. Absents : (i) révocation signée impossible sous la clé sortante à moins d'une heure de `not_after`, seule la coupure reste (R:483-485) ; (ii) de `not_after` à la re-délégation l'émission en ligne d'Astra est refusée (R:459-460) ; (iii) ND « profil Orion modifié pendant une transaction » (R:2152-2155 ; P10 le note sans ND) ; (iv) ND « slot choisi au démarrage, y compris par sélection de rollback » (R:3753-3756).

### Mineurs

- M1 : G-A03 « par famille », G-A04 « XOR » (§3). M2 : P23 « pré-WireGuard » (R:3815). M3 : N-A09 (:178) ambigu sur le `release` (V:1105-1112). M4 : ND-14 (:206) cite le catalogue (C:146) comme « clause » ; ce n'est pas une clause de spécification. M5 : ND-03 (:195) « laisser libre » : l'adversaire peut proposer les quatre couples, mais le refus gateway est exigé par R:1146-1148 ; formuler « ne pas coder le refus dans IFC-02 » sans suggérer que la spec l'ouvre. M6 : E-13 (R:1609). M7 : plafond 100 Gio absent de §3.

## 8. Omissions

Voir C9, C1 (R:4293-4294), §5 (paires mono-famille R:1392-1406), M7. Aucun ND évident manquant pour restauration d'instantané (ND-09), horloge (ND-04), ordre des mises à jour (ND-02), révocation pendant `preparing` (ND-05).

## 9. Portée : ce que j'ai lu et ce que je n'ai pas lu

Lu intégralement par moi : R 20-46, 49-506 (§0.1 à §0.11), 507-563, 1025-1348, 1388-1551, 1596-1884, 1962-2000, 2326-2384, 2686-2760, 2876-3108, 3700-3835, 3922-3960, 4086-4397 ; V 10-30, 425-457, 466-570, 733-790, 855-885, 1037-1200, 1319-1350, 1437-1670, 1796-1925, 2055-2125, 2236-2345, 2600-2735, 2890-2915, 3040-3145 (grep) ; ADR 14-40, 436-472, 851-959 ; catalogue l. 163-200, 244-292 (partiel) ; INTERFACE-CONTRACTS l. 8-12 ; Q-07, Q-08 ; ACCEPTANCE-CRITERIA l. 20-30.
Non lu : R §5 (1349-1387), §7.1-7.2 hors 1596-1656, §7.6 (1884-1961), §8.1.2-8.5 (2159-2325, 2385-2685), §9.4-9.6 (2751-2875) hors en-têtes, §13.1-13.2 (3962-4075), §16-17, §2.3-2.4 (564-1024) ; V §1-2.1 (1-424), §4.2-4.4, §5.1-5.2, §6-7.2 (884-1036), §8.1-8.3, §9, §15.1-15.3, §16, §18-22 ; ADR 41-435, 473-850 (grep seul) ; catalogue 1-74 et fiches 202-313 hors lignes citées ; INTERFACE-CONTRACTS et OPEN-QUESTIONS hors lignes citées. Les greps ciblés sur ces zones n'ont révélé aucun énoncé modifiant une G-A, un P ou un E au-delà de ceux listés. Aucune lecture du Rust, aucun outil de preuve.

## Contre-revue des corrections (commit fc11d50d)

Méthode : fast-forward sur `fc11d50d` ; `git diff 0f15b9ac..fc11d50d` sur `AUD-07.md`, `anchors.yaml`, `check_anchors.py` ; chaque correction rouverte dans les sources aux lignes citées. `python3 -I formal/specification/audit/aud-07/check_anchors.py` rejoué depuis la racine de ce worktree : `anchors=260 cited=260 files_from_HEAD_fallback=3 failures=0`. Le script versionné déduit ses chemins de son emplacement (`HERE`), ce qui corrige le défaut de chemin relevé en §2 ; mêmes limites sémantiques qu'avant.

### État de chaque constat

| Constat | État | Vérification |
| --- | --- | --- |
| B1 (P06) | corrigé | AUD-07.md:120 : `exigé`, acteur « la gateway », portée « génération cliente seulement », étape et instant non nommés. Conforme à R:1144-1148 et R:4124 ; pas trop fort : le texte dit « La gateway… doit présenter et utiliser », sans nommer d'étape. E-04 (:224) cohérent. |
| B2 (P07) | corrigé, avec réserve | AUD-07.md:121 : `exigé (V §3.4)`, étape et instant non nommés. V:519-531 vise « la vérification du certificat » sans acteur ni étape : l'attribution à la gateway repose sur R:1789 (« mTLS, QUIC et validateurs ordinaires »). Acceptable car la colonne remarque dit ce qui n'est pas nommé. P10, P20, ND-07 alignés. |
| C1 | corrigé | P22, N-A07, ND-08, E-05 cohérents ; R:4293-4294 ajouté (`R-TEST-PSKTRAFFIC`). |
| C2 | corrigé | E-17 (:237), N-A05 (:176), §2 étape 5 ; R:1543, 4346-4348, 3765, 3948-3950 cités exactement. |
| C3 | corrigé | G-A05 (:154), G-A07 (:156), G-A08 (:157) disent « ordinaire » + exception `emergency_replacement` étiquetée état d'implémentation (R:3723-3732). G-A01 : voir M8. |
| C4 | corrigé | G-A09 (:158) : deux canaux, R:1736-1740. |
| C5 | corrigé | G-A13 (:162) : énoncé réduit à A:438-439 et A:456-457 ; C-04 (:168) écarte « ne franchit aucune étape de négociation » (R:3061) vers IDE-01/IDE-04. |
| C6, C7, C8 | corrigés | E-10 « formulation divergente », E-11 « limite déclarée », E-12 « lien non défini » (R:2339-2341, 2358). |
| C9 | corrigé, avec réserve | N-A19, ND-16, ND-17 fidèles (R:483-485, 2152-2155, 3753-3758). N-A20 : voir M9. P08 précisé (:122). |
| M1 à M7 | corrigés | G-A03 « par famille », G-A04 « jamais ensemble », P23 « pré-WireGuard », N-A09, ND-14, ND-03, E-13 (R:1609), plafond 100 Gio (V:755). |

### Éléments nouveaux (22 ancres + N-A19, N-A20, ND-16, ND-17, E-17, C-04)

- Les 22 ancres nouvelles ont été relues une à une dans les sources : toutes exactes et employées pour ce qu'elles disent, sauf `R-TRANS-ACTIVE` (M8). `R-DEC-EXPIRED` et `R-PQ-TWOCA-HVLT` sont supprimées sans perte (remplacées par `R-EXPIRED`, `R-VAULT-GW`/`R-VAULT-NEVER`).
- N-A19, ND-16, ND-17, E-17, C-04 : fidèles, qualifications justes (E-17 « contradiction » est cette fois exact : R:1543 et 4347-4348 contre R:3765 et 3948-3950).
- Régressions : aucune ligne modifiée hors de mes constats n'altère le sens (relues : §1, §2 étape 5, §3 colonne gateway, P05, P10, P13, P20, P22, G-A03, G-A04, G-A12, N-A06, N-A09, N-A10, ND-03, ND-14, ND-15, E-03, E-13).

### Les 9 « non spécifié » restants : recherche refaite

P15, P16, P18, P19 : relu V:1037-1135 (confirmation, commit, `release`), 1584-1660 (ordre au commit, causes de rollback), 2286-2340 (pose, preuve WireGuard), 2340-2385 (plancher et admission), et les préambules V:10-52, 205-222, 310-320 ; grep `relu|revérif|recharg|appartenance|admis|courant|expir|révo` sur tout V. Résultat : aucune clause ne nomme une relecture de validité, de génération de certificat ou de révocation à la confirmation (V:1588-1589, 1050-1051) ni à la vérification du commit (V:1064-1065) ; les seules « relectures » sont le plancher et les PSK sous le sérialiseur (V:1539), l'appartenance du slot (V:24, génération runtime) et, au `release`, la VIP résolue vers le pair admis (V:1105-1112, P20). Les NS de P15, P16, P18, P19 sont confirmés. P03, P08, P13, P23, P24 : confirmés (R:3302, 3815 sont des états d'implémentation).

### Nouveaux constats

Bloquant : aucun. À corriger : aucun.

Mineurs :
- M8 : AUD-07.md:150 (G-A01) dit que « le texte ne dit pas ici la règle des transitions non ordinaires » et cite `R-TRANS-ACTIVE` (R:1403-1406, champ d'empreinte PQ active), ancre qui ne porte pas cette affirmation. R:1400 donne `gateway_decision_epoch + 1` pour toute `GatewayIdentityTransition`, quelle que soit `reason` (R:1408). La restriction « ordinaire » reste prudente et exacte ; retirer ou re-sourcer la phrase.
- M9 : AUD-07.md:191 (N-A20) « De `not_after` à la re-délégation, l'émission en ligne d'Astra est refusée » omet le contexte de R:457-460 (§0.10, rotation d'une ancre `CA-PQ` : « Limites connues… De `Applied` à `not_after`… ») ; énoncé trop général, ajouter « après une rotation d'ancre ».
- M10 : AUD-07.md:127 (P13) affirme que `hot-reload` « applique l'admission [V-HOTRELOAD] » ; V:482 dit seulement que l'admission, le chargement et le hot-reload « refusent les doublons ». Erreur que j'avais moi-même induite (§4) ; reformuler en « inférence ».
- M11 : AUD-07.md:177 (N-A06) « seul V l.1497 sur la fraîcheur » : V:1601-1606 parle aussi d'horloge (observation WireGuard, hors certificat) ; le NS reste vrai.

### Périmètre encore non couvert

Inchangé pour le fond (§9) : R §5, §7.6, §8.1.2-8.5, §9.4-9.6, §13.1-13.2, §16-17, §2.3-2.4 ; V §1-2.1 (hors préambules lus), §4.2-4.4, §6, §8.1-8.3, §9, §15, §16, §18-22 ; ADR 41-435 et 473-850 (grep seul) ; catalogue 1-74 et fiches 202-313 hors lignes citées. Aucune lecture du Rust.

### Réserves que l'aval doit porter

- IFC-02 : P06 et P07 sont « exigés » par une règle écrite, pas par une étape nommée de la procédure v5 (E-04, E-07) ; ne pas figer d'instant de relecture. L'intention du sort du PSK après `not_after`, expiration ou révocation signée hors `peer remove` est ouverte (E-05, N-A07, ND-08) : garder les deux branches hors lecture littérale.
- SPEC-INTERFACES : « génération » a quatre sens (E-08), « activation » au moins quatre (E-09, E-17) ; le déclencheur de l'activation gateway (Astra ou opérateur) n'est pas tranché. Aucune garantie G-A ne couvre `emergency_replacement` ni les transitions `key_recovery` au-delà de ce qu'elles disent.
- SPEC-ADVERSARY : l'adversaire peut proposer les quatre couples TLS/PQ ; le refus est `IDE-03`, pas une entrée. Gel de révocation (N-A01), co-implantation (N-A02), effet futur de `effective_at` (N-A03, E-11) restent des non-garanties.
- TLA-08 : points NS à modéliser comme non-déterminisme ou comme question ouverte, jamais comme garantie : P03, P08, P13, P15, P16, P18, P19, P23, P24 ; en particulier validité, génération et révocation du certificat client à la confirmation et au commit (P15, P18), et état de confiance lu par Orion à la vérification du commit (P19).

### AVIS FINAL : accepté avec réserves listées

Aucun constat bloquant ni « à corriger » ne subsiste. Les réserves sont les mineurs M8 à M11 (corrections de forme, sans effet sur les valeurs P, la liste G-A ni les non-garanties) et les réserves aval ci-dessus.
