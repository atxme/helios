---
task: AUD-01
batch: B04a
type: revue indépendante de l'index des clauses §11 à §15
reviewed_commit: 9a2944e5 (commit producteur, branche formal-v5/aud-01-b04a-review)
source: docs/specification/NEGOCIATION-DE-CLE-V5.md à la baseline fced071d8946c6a9c04ce050b06a9d36b11aafc3, lignes 1509-2621 (`git diff fced071d -- ` du contrat : vide)
verdict: accepté sous corrections listées
reviewer: relecteur indépendant (Claude Sonnet 5.5), distinct du producteur
---

# Revue AUD-01 / B04a : index `clauses-11-15.yaml` (647 clauses)

## 1. Méthode, graines, scripts

Contrat lu d'abord, en entier, lignes 1509-2621 (trois passes de ~250 lignes) ; puis l'index relu entrée par entrée contre le texte
(`show.py` : id, lignes, kind/modality, résumé, citation, note). Les 647 entrées ont donc été lues ; les sous-sections critiques
(§11.1 49, §11.2 34, §11.3 14, §11.5 30, §12.2 46, §12.4 32, §12.5 33, §14 25 = 263 entrées) l'ont été avec relevé préalable des états,
étapes, bornes et exceptions du texte. Je n'ai pas rouvert chaque intervalle `lines` à la main : ancres vérifiées par script sur les 647
(jetons et nombres du `summary` présents dans `lines`) et par relecture sur les entrées critiques et l'échantillon.
Scripts jetables : `/tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/review-aud01-b04a/`
(`show.py`, `anchor.py`, `nums.py`, `words.py`, `mod.py`, `mod2.py`, `xref.py`, `obl.py`, `ov.py`).

- Graine `20261130` (`random.seed`). Étape 3 : `random.sample(clauses, 150)` + 141 `security-claim`/`prohibition`/`state` = 254 entrées distinctes ;
  10 fenêtres de 25 lignes non chevauchantes tirées avec la même graine : 1533-1557, 1605-1629, 1824-1848, 1928-1952, 2028-2052,
  2153-2177, 2192-2216, 2423-2447, 2507-2531, 2588-2612 (lues contrat d'abord, puis confrontées à l'index).
- Étape 5 : pas de tirage de 60 : contrôle exhaustif des 145 `must`/`must-not` à citation sans verbe prescriptif marqué (heuristique `mod2.py`, relus un à un) et lecture de toutes les `is` `definition`/`rationale-only`.
- Étape 6 : `random.sample(…, 30)` parmi les 170 notes citant un id (aucun id inexistant, 170/170 présents dans les deux index).
- Étape 7 : ambiguïtés 1 à 12 + 6 choisies à la main (14, 19, 21, 24, 28, 30, hors tirage scripté) ; renvois : les 11 lignes sources du tableau §5 vérifiées.
- Étape 8 : 30 rattachements tirés (même graine).
- Non fait : altération du script producteur (la sortie seule est reproduite) ; ce que le script ne contrôle pas est listé au §6.

## 2. Sortie du script producteur (reproduite, rc=0)

`python3 formal/specification/audit/aud-01/check_index.py` (répertoire) :

```text
clauses: 1182
by section: 1=31, … 10.2=14, 11=3, 11.1=49, 11.2=34, 11.3=14, 11.4=10, 11.5=30, 12.1=31, 12.2=46, 12.3=102, 12.4=32, 12.5=33, 13=95, 14=25, 15.1=13, 15.2=89, 15.3=23, 15.4=18
by kind: assumption=14, definition=145, error=55, format=118, ordering=105, parameter=110, prohibition=111, rationale-only=60, requirement=340, security-claim=65, state=59
quotes under 30 chars (entire short line): 30
scope lines 338-2621: non-blank covered 1692/1852 = 91.4%
uncovered ranges over 25 lines: none
WARN C-10.1-01: no significant summary word found in lines 1458-1458
WARN C-15.2-10: no significant summary word found in lines 2423-2423
warnings: 2
errors: 0
```

Sur `clauses-11-15.yaml` seul : 647 clauses ; kinds assumption=12, definition=67, error=32, format=34, ordering=91, parameter=20, prohibition=54,
rationale-only=44, requirement=206, security-claim=31, state=56 ; `scope lines 1509-2621: non-blank covered 846/904 = 93.6%` ; une alerte
(C-15.2-10, faux positif : la ligne 2423 est `A --> B --> …`) ; `warnings: 1`, `errors: 0`. Les 58 lignes non couvertes (README-11-15 §3) :
liste recalculée par moi, identique (titres, séparateurs de tableaux, balises de code, deux amorces).

## 3. Constats

Gravité : **bloquant** = omission d'une exigence, résumé qui change le sens, ancre qui pointe ailleurs, ordre faux ; **à corriger** = classification,
fusion/scission, condition perdue, ordre non établi ; **mineur**. Aucun bloquant : je n'ai trouvé ni exigence omise, ni ancre pointant ailleurs,
ni valeur numérique fausse, ni quantificateur inversé. Les sept « à corriger » sont des défauts réels que le producteur a manqués.

### 3.1 Bloquants (0)

Aucun. Vérifié en particulier : toutes les valeurs de §11 à §15 (45, 90, 150, 180, 300, 5, 10, 11, 25, 250 ms, 24 h, 80 %, 19 h 12, 4 h 48, 100/80/20 Gio,
`[1, 45]`, 86400, 255, 16384, 16 octets, 32 octets) sont exactes ; 8 causes de rollback = 8 puces (10 entrées après scission) ; 8 étapes de §11.2,
8 contrôles de l'Étape 2, 12 de l'Étape 4, 5 priorités de §11.1, 6 lignes du tableau 12.2 : tous présents, rangs « précède / après » corrects sauf A1 à A3.

### 3.2 À corriger (7)

| # | Id / lignes | Contrat (citation, ligne) | Index | Correction attendue |
|---|---|---|---|---|
| A1 | C-12.2-19, C-12.2-20 [1831,1833] | « déclenche un `release` sur l'API / interne **avant** le démontage de l'adaptateur, puis la zéroïsation locale » (1831-1832) ; contre-ordre en l. 1128-1129 (C-07.5-31) : « puis / zéroïse sa copie et démonte l'adaptateur dans tous les cas » | C-12.2-20 `ordering` : « La zéroïsation locale du PSK suit le démontage de l'adaptateur » ; aucune note ; aucune ambiguïté au README | le texte fixe release < démontage et release < zéroïsation ; l'ordre démontage / zéroïsation n'est pas établi (§7.5 dit l'inverse). Reformuler C-12.2-20 (« après le `release` »), noter la divergence avec C-07.5-31 et l'ajouter au README §4 |
| A2 | C-13-05 [2209,2218] | « Orion charge le profil, vérifie que `mode >= minimum_mode`, charge l'identité / protégée, résout l'endpoint, puis ouvre un socket UDP » (2211-2213) | `ordering` : « dans l'ordre : charger le profil, vérifier le mode, charger l'identité protégée, résoudre l'endpoint, ouvrir un socket UDP » ; la note de la même entrée dit « L'ordre interne de l'Étape 1 n'est pas dit explicitement » | résumé et note se contredisent ; seul « puis ouvre » est un ordre. Retirer « dans l'ordre » ou reclasser `requirement` ; rang réduit à : socket après les quatre autres (et avant la montée WireGuard, C-13-08) |
| A3 | C-13-21 (« 7b après 7a »), C-13-46 (« 11b après 11a »), C-11.2-05, -06 | « 7. un seul flux bidirectionnel, aucun flux unidirectionnel, fenêtres bornées ; » (2231) ; « 11. absence de transaction concurrente et de période de repos pour ce pair ; » (2264) ; « 4. élever le plancher si le mode est plus fort, puis **persister le plancher et attendre la synchronisation disque** » (1593-1594) | 7b et 11b reçoivent un rang « après 7a / 11a » qui n'est pas dans le texte (conjonctions d'un même rang) ; à l'inverse C-11.2-05 (4a) ne dit pas « avant 4b » et C-11.2-06 (4b) ne dit pas « après 4a », alors que le « puis » de 1593 est le seul ordre interne explicite | 7a/7b et 11a/11b : « même rang, avant 8 / 12 » sans intra-ordre ; 4a « avant 4b », 4b « après 4a » |
| A4 | C-11.5-21 [1716,1719] | « Si l'opérateur / décide **ensuite** de **redescendre** le mode du profil client — typiquement parce qu'il croit que `ml_kem` a échoué alors que seul le commit s'est perdu — la gateway refuse toute connexion suivante, avec `rejected` et sans motif » (1715-1719) | « Si l'opérateur redescend le mode du profil client, la gateway refuse toute connexion suivante » : « ensuite » (après élévation du plancher par C-11.5-20, l. 1715) perdu ; le déclencheur devient inconditionnel | rattacher la condition (plancher déjà élevé, mode du profil inférieur au plancher) ; la note actuelle (« donné par l'exemple ») ne suffit pas |
| A5 | C-11.5-14 [1695,1696] | « L'objection naturelle est d'ajouter un `commit_ack` signé par le client et de ne / persister le plancher qu'à sa réception. **Cette solution n'existe pas.** » (1695-1696) | « Le protocole n'a pas de `commit_ack` signé par le client : le plancher n'est pas persisté à la réception d'un accusé. » : la seconde moitié se lit « pas de persistance quand un accusé arrive », sens contraire à « ne persister qu'à sa réception » ; « n'a pas de `commit_ack` » vient du titre l. 1693, hors `lines` | « Le contrat écarte la solution consistant à ajouter un `commit_ack` signé par le client et à ne persister le plancher qu'à sa réception » ; `lines` [1693,1696] |
| A6 | modalité `is` pour des énoncés au présent prescriptif : C-11.2-19, C-12.1-05, C-12.1-06, C-12.1-08, C-12.4-21, C-12.5-21, C-14-12, C-15.2-32 | « La gateway ne fait donc plus confiance à la seule affirmation du client » (1609-1610) ; « Disparaissent avec elle : le keep-alive QUIC de 10 secondes ; le délai de vivacité de 35 secondes ; … la détention du lien par `VpnController` » (1752-1757) ; « Le protocole n'introduit pas un seuil concurrent » (2092-2093) ; « L'espacement n'est pas celui de deux secondes » (2158-2159) ; « Aucun processus ne veille sur le registre » (2453-2454) | `definition`/`is` pour ces huit, alors que la même puce de §12.1 « toute libération ou rollback de PSK déclenché par une fermeture » est `must-not` (C-12.1-07) et que README §1.5 range « n'est jamais » en `must-not` | harmoniser selon README §1.5 : `must-not` (ou `requirement`/`must`) pour C-11.2-19, C-12.1-05/-06/-08 (même liste que -07), C-12.4-21, C-12.5-21, C-15.2-32 ; C-14-12 en `state` ; sinon documenter que `is` y vaut constat |
| A7 | README-11-15 §4 : ambiguïtés manquantes | (a) « Il n'existe aucun rollback / après son **émission** » (1516-1517) face à « signer le commit — point de non-retour » (1595), « envoyer le commit » (1598), « détruites au moment où le commit est signé » (1581) ; (b) A1 | C-11-03 reprend « l'émission » sans note ; README §4 n'a ni (a) ni (b) | ajouter : « émission » = signature (étape 5), envoi (étape 7) ou fin d'écriture ? ; et l'ordre démontage / zéroïsation |

### 3.3 Mineurs (10)

| # | Id / lignes | Constat |
|---|---|---|
| M1 | 31 entrées dont le sujet ou un jeton du `summary` est hors de `lines` (la ligne qui nomme le sujet précède l'intervalle) : C-11.1-35/-37/-38, C-12.2-09/-21/-22/-35, C-12.3-03, C-12.5-03, C-13-82, C-14-22, C-15.1-05/-09, C-15.2-29/-41/-79 à -83, C-15.3-06 à -11, C-15.4-03/-04/-05/-10/-17 | `quote` bien dans `lines` ; l'énoncé est porté mais le sujet (`release`, `.orion`, `heliosd init-key-negotiation`, `preparing`) est en ligne précédente. Deux cas de fond : C-15.1-09 (« ML-DSA-87 » absent de 2404-2405, déduit du contexte) et C-15.2-29 (le chemin `~/.helios/enrollment-invitations` se termine l. 2452, hors [2450,2451]) |
| M2 | C-12.5-25 (« budget de tentatives » : « de tentatives » ajouté à « Le budget », l. 2163), C-15.2-28 (« leaf gateway » ajouté à « Le slot suivant », l. 2448), C-11.1-47 (parenthèse explicative ajoutée à « Sinon il est un no-op », l. 1578), C-13-06 (« avant de négocier » ajouté, signalé en note) | gloses du producteur dans un `summary` ; la note de C-12.5-25 dit seulement que « le budget » n'est pas défini |
| M3 | C-12.2-23 [1834,1837] | « La désinstallation d'un profil fait de même » (1834) : le résumé ne garde que le `release` ; « avant le démontage, puis la zéroïsation » et « en mode `ml_kem` » sont perdus (la note les mentionne) |
| M4 | C-12.2-36 [1847,1849] | « En `static_psk`, la fermeture rollbacke vers `configured_static` et aucun `release` n'est envoyé » : le résumé « En `static_psk`, aucun `release` n'est envoyé » perd le cadre « déconnexion pendant `preparing` » (C-12.2-35 le garde) |
| M5 | C-15.2-75 à -77 | `actor: operator` alors que le résumé dit « Orion assemble / signe » (l. 2512-2515) ; défendable (Orion sur le poste opérateur) mais incohérent avec C-15.2-83 à -88 (`orion`) |
| M6 | 34 `format` en `must` et 6 `parameter` en `must` (C-11.4-07, C-12.2-21, C-12.3-40, C-12.5-17, C-12.5-22, C-13-86) contre 14 `parameter`/`is` | le texte de la consigne du lot (README §1.5 : `is` pour « paramètres, formats ») et README-11-15 §1.4 (formats d'invitation en `must`) se contredisent ; le tableau 12.3 (`is`) et le tableau 15.2 (`must`) portent pourtant le même genre de valeur. Choisir une règle |
| M7 | C-12.3-73, note | « 80 Gio à 1 Gbit/s : environ 11 à 12 minutes » ; README §4 point 3 dit 10,7 à 11,5 (exact : 10,67 min en 10^9, 11,45 min en 2^30) |
| M8 | l. 2089 « Le seuil de 300 secondes se lit à côté… » | seul nombre avec unité absent des clauses couvrant sa ligne (C-12.4-19 ne porte que 150 s) ; phrase d'amorce, valeur déjà en C-12.4-04 |
| M9 | C-15.2-12 | « Il exige un domaine de confiance… » (2426) : sujet « Il » = l'action « Inviter un poste… » ou l'invitation ; le résumé tranche (« L'invitation exige ») sans note |
| M10 | README-11-15 §5, ligne « l. 775, C-04.5-30 » | la ligne 775 (renvoi §12.4) n'est pas dans `lines` [771,774] de C-04.5-30 (clause de B03, même classe que N4 de REVIEW-B03) ; non imputable à B04a |

## 4. Constats par étape

- Étape 2 (lecture intégrale, comparaison entrée par entrée) : états, transitions et priorités de §11.1 corrects (5 états, 5 priorités, destruction à l'épuisement,
  no-op des `release`) ; §11.2 : 8 étapes, rangs corrects (A3 : intra-rang), « seule la signature de l'étape 5 est le point de non-retour » rendu par C-11.2-22/-24/-28 ;
  §11.3 : 8 causes, condition « avant la signature » conservée dans les 10 entrées (la correction de l'auto-contrôle tient) ; §11.5 : table et 3 mesures d'outillage complètes (A4, A5) ;
  §12.2 : 6 lignes du tableau, 4 cas de déconnexion, atomicité (A1, M3, M4) ; §12.4 : 300/10 s, borne « au plus tôt depuis le commit », justification 180/150, scénario attaquant ;
  §12.5 : 4 conséquences, 150 s, 3 tentatives, 11 s, reçu `ml_kem` ; §14 : 25 entrées, aucune omission. Aucune omission d'exigence dans ces sous-sections.
- Étape 3 : échantillon et fenêtres : aucune omission, aucune ancre fausse. `kind: ordering` : 91 entrées, 6 en défaut (A1 : C-12.2-20 ; A2 : C-13-05 ; A3 : C-13-21, C-13-46, C-11.2-05, C-11.2-06).
- Étape 4 (nombres) : 242 occurrences numériques extraites des l. 1509-2621 (hors liens `§`) ; 0 absente d'un `summary` ou d'une `quote` couvrant la ligne
  sauf l. 2089 (M8) et un faux positif (« v4 », l. 2158). Nombres écrits en lettres (deux à onze, trente-deux, trente-cinq, « quelques », « centaines ») : 0 absence.
- Étape 5 : couples (kind, modality) : assumption/is 12 ; definition/is 67 ; error/must 32 ; format/must 34 ; ordering/must 91 ; parameter/is 14 ; parameter/must 6 ;
  prohibition/must-not 54 ; rationale-only/is 44 ; requirement/may 3 ; requirement/must 203 ; security-claim/is 31 ; state/is 46 ; state/must 10. Aucune `requirement` en `is`, aucune `prohibition` en `must`
  (conforme). Renforcement : 0 cas net ; les `must` à citation sans verbe prescriptif (tableaux, puces, « Étape n ») portent un présent normatif ou une liste « dans cet ordre » ; C-11.2-26, C-12.3-14, C-12.1-03 sont
  signalés par le producteur. Affaiblissement : A6 (8 entrées `is` prescriptives) ; C-11.5-14, -23, -24, C-15.2-89 `is` signalés par le producteur, acceptables.
- Étape 6 (notes) : 30 notes tirées ; 30 ids existants ; 30 notes disent ce que dit la clause citée (fait vérifié contre `clauses-01-10.yaml` pour une quarantaine de renvois vers §4.5, §7, §8, §9, §10 : valeurs 10/5/15/45/50/90 s, 196620, 8 par 60 s, `mode_security_level` 0x01 exacts). Seule erreur : M7.
- Étape 7 (README) : ambiguïtés 1 à 12 et 6 tirées : 18 / 18 exactes contre le contrat (2 s / 11 s, trois tentatives, 19 h 12, 4 h 48, 45/5 = 9, 8,57, 150/300/180/120 s, 80/100 Gio, deux numérotations d'étapes, rang 12 de la consommation, `rejected` / `protocol`, cause « pendant le repos »). Tableau de renvois : 10 lignes sur 11 correctes (M10 pour la onzième). Manquantes : A7 (a) et (b) ; mineures : « jamais deux PSK valides » (l. 1862) face à la fenêtre de désaccord (l. 1949-1951), consignée seulement en note de C-12.2-44.
- Étape 8 (obligations) : catalogue lu, 51 ids ; ceux dont la colonne cite §11 à §15 (ENR-01 à -08, ETAT-01 à -09, VIE-01 à -09, AUT-02, AUT-03, …) sont tous rattachés ; absents de tout l'index : CLE-06, FRA-03, OBS-02 (leur colonne ne cite pas §11-15). Aucun id inconnu. 30 rattachements tirés : 0 absurde, 0 faible ; hors tirage, deux faibles : C-13-05 (OBS-03, préparation côté Orion) et C-13-07 (OBS-04, socket UDP épinglé : OBS-04 vise flux et limites). 25 entrées sans obligation, toutes `rationale-only` ou cadrage, sauf C-12.1-17 et C-12.1-30 (valeurs de keep-alive : VIE-06 serait cohérent).

## 5. Taux d'erreur estimés

| Catégorie | Sous-sections critiques (263 entrées) | Autres sections (384 entrées) | Total / 647 |
|---|---|---|---|
| Omission d'exigence | 0 | 0 | 0 (1 mineure : M8) |
| Ancre fausse | 0 | 0 | 0 |
| Ancre incomplète (sujet hors `lines`) | 9 | 22 | 31 (4,8 %), dont 2 de fond |
| Résumé infidèle (sens) | 1 (A5) | 0 | 1 (0,15 %) |
| Résumé avec glose, perte de condition | 5 (A4, M3, M4, C-11.1-47, C-12.5-25) | 2 (C-15.2-28, C-13-06) | 7 (1,1 %) |
| Ordre (kind `ordering`) | 3 (C-12.2-20, C-11.2-05, C-11.2-06) | 3 (C-13-05, C-13-21, C-13-46) | 6 / 91 entrées `ordering` (6,6 %) |
| Fusion / scission fautive | 0 | 0 | 0 (le défaut de A3 est de rang, non de scission) |
| Classification (modalité) | 4 (C-11.2-19, C-12.4-21, C-12.5-21, C-14-12) | 4 (C-12.1-05/-06/-08, C-15.2-32) | 8 (1,2 %) ; convention format/parameter : 40 (M6) |
| Obligation faible | 0 | 2 | 2 / 32 vues |
| Note erronée | 0 | 1 (M7) | 1 / 30 |

Lecture : les contrôles faits sur 103 entrées par le producteur n'ont pas laissé de défaut majeur dans les 544 autres ; les défauts restants sont des erreurs d'ordre intra-liste,
de portée de condition ou de modalité, concentrées dans les clauses `ordering` et les clauses de description au présent. Extrapolation : ≤ 5 défauts de contenu non vus sur 647 (zones où je n'ai pas rouvert
l'intervalle : listes de §15.2 et table §12.3, relues contre le texte mais sans contrôle de ligne à ligne).

## 6. Limites du script producteur constatées (hors correction)

`check_index.py` contrôle la citation littérale dans l'intervalle, le schéma, les ids, `requirement`/`is` et `prohibition`/`must` ; il ne contrôle pas : le lien `summary` / `lines` (31 entrées M1 passent), l'ordre
intra-liste des rangs (A3 passe), la cohérence summary / note (A2 passe), ni l'absence d'une ambiguïté au README (A7). Aucune de ces limites n'est nouvelle (voir REVIEW-B03 §2).

## 7. Avis : accepté sous corrections listées

Conditions : corriger A1 à A7 (ou consigner un refus motivé) ; M1 à M10 peuvent être portés en réserve, M1 et M6 devant être traités avant tout filtrage mécanique par modalité ou par ancre.
Le contenu est globalement fidèle : 0 omission d'exigence, 0 valeur fausse, 0 ancre fausse ; l'ordre de §11.2, les causes de §11.3, les états de §11.1, le tableau de §12.2 et les rangs de §13 sont exacts.
Réserves à porter par l'aval : ne pas filtrer sur `must` seul (README §1.5, réserves B03) ; lire les `ordering` de §13 (étapes 2 et 4) en tenant compte de A3 ; ne pas prendre la numérotation d'étapes de §13/§12.3 pour celle de §1.

## 8. Ce que la revue n'a PAS couvert

- Lignes du contrat lues : toutes (1509-2621). Lignes 1-1508 et 2622 et suivantes : non lues (renvois §16 à §22, `ROTATION-CERTIFICATS.md`, `TESTING.md`, code Rust, ADR : non lus).
- Entrées non rouvertes une à une contre leur intervalle : environ 390 sur 647 (hors échantillon de 254 et hors sous-sections critiques) ; pour elles : lecture du résumé et de la citation contre le texte déjà lu, plus les contrôles de script (jetons, nombres, couverture). Aucun contrôle d'exhaustivité fin sur les formules de §15.2/15.3 au-delà de l'ordre des champs (relu : conforme au texte pour les trois blocs d'octets signés et le HMAC).
- `refs` non recalculés ; `HYP-*` et `MEN-*` non examinés ; cohérence des 170 notes citant un id : 30 vérifiées en contenu, 170 en existence.
- Pas de test d'altération du script, pas d'outil de preuve, pas de build.

## Contre-revue des corrections (commit e818ef20)

Méthode : fast-forward sur e818ef20 (tête de formal-v5/aud-01-b04a) ; `git diff 904e33c4..e818ef20` rejoué par id (`diff2.py` : 647 ids avant et après, 0 ajoutée, 0 supprimée, 114 entrées modifiées :
changements de `lines` 60 environ, de `summary` 45 environ, de `quote` 0, de kind/modality 51, de `note` 22, d'`obligations` 4, d'`actor` 3). Chaque `summary` / `lines` modifié relu contre les lignes du contrat ;
chaque changement de kind/modality jugé contre le texte ; ambiguïtés 36 à 38 du README contrôlées contre les lignes citées.
Script rejoué : répertoire : 1182 clauses, 0 erreur, 2 avertissements (C-10.1-01, C-15.2-10) ; fichier seul : 647 clauses, 0 erreur, 1 avertissement (C-15.2-10, faux positif), couverture 848/904 = 93,8 %.
Rejouées aussi : ancres (0 jeton non numérique du `summary` hors `lines`, contre 31 avant), nombres (0 absent, hors faux positif « v4 »), mots-nombres (0), ids cités en notes (179, tous existants).

### État de chaque constat

- A1 corrigé : C-12.2-20 « vient après le `release` » (l. 1831-1832 « puis la zéroïsation locale ») ; notes croisées avec C-07.5-31 (l. 1128-1129) sans trancher ; README point 36 exact. A7 corrigé : points 36, 37 (« émission », l. 1516-1517 / 1595 / 1598 / 1581) et 38 exacts, note de C-11-03.
- A2 corrigé (C-13-05 : « puis ouvrir un socket » seul rang, note et obligation alignées). A3 corrigé : C-13-20/-21 et C-13-45/-46 « même rang » ; C-11.2-05 « avant 4b », C-11.2-06 « après 4a », « puis » de l. 1593 rétabli ; 5a/5b gardent leur ordre (« puis », l. 2228).
- A4 corrigé (C-11.5-21 : « décide ensuite », plancher déjà élevé, `lines` [1715,1719]). A5 corrigé (C-11.5-14 : « écarte la solution … à ne persister le plancher qu'à sa réception », `lines` [1693,1696] : sens conforme à l. 1695-1696).
- A6 corrigé pour les 8 entrées : 7 en `prohibition`/`must-not` (C-11.2-19, C-12.1-05/-06/-08, C-12.4-21, C-12.5-21, C-15.2-32), C-14-12 en `state`/`must` ; tous justes contre le texte (« ne fait donc plus confiance », « Disparaissent », « n'introduit pas », « n'est pas celui de deux secondes », « Aucun processus ne veille »). Réserve N2.
- M1 corrigé : 31/31 (sujet ou jeton dans `lines` ; C-15.1-09 et C-15.2-29 réglés au fond). M2, M3, M4, M5, M7, M8, M9, M10, obligations (OBS-03/OBS-04 retirés, VIE-06 ajouté) : corrigés, vérifiés. M6 : appliqué (voir ci-dessous), règle consignée README §1.4.
- Les 12 « défauts nouveaux » du producteur (§12.3, §15.2) : corrections justes. C-12.3-59 « il n'y a aucune raison qu'un handshake survienne » (l. 1963) ; C-12.3-95 parenthèse retirée ; C-15.2-56 « cette opération » (l. 2495) ; C-15.2-83 et -41 sujet et glose retirés (l. 2462 « la clé est épinglée ») ; C-15.2-72 note ; C-15.2-32/-33 resserrés ([2453,2454], [2454,2455]) ; C-12.3-85/-97/-98/-99 resserrés (réserve N1).

### Changements de kind / modality (51), un par un

- 7 `prohibition`/`must-not` et C-14-12 : ci-dessus. Aucun renforcement : chaque énoncé est un présent normatif négatif ou une disparition prescrite.
- C-12.5-02 et -03 (`requirement`/`must` vers `definition`/`is`, initiative du producteur) : « Un redémarrage de `heliosd` relit `network.toml`, qui n'en contient aucun, et resynchronise la table des pairs » (l. 2122-2124) décrit le mécanisme ; l'effet prescrit est porté par C-12.5-04 et C-11.1-06 (`must`). Affaiblissement défendable, non faux : réserve R3.
- 34 `format` en `is` : « La demande contient … », valeurs, tailles, ordres d'octets : constats de format ; C-15.2-25 en `requirement`/`must` (« vrai seulement sur choix opérateur explicite », l. 2443) juste. Cas à surveiller : C-15.3-11 (« contient **obligatoirement** », l. 2577), C-15.2-17 (« non nuls »), C-15.2-23 (« au plus »), C-15.3-03/-04 (« borné ») restent `is` alors que le texte prescrit : réserve R2 (N3).
- 6 `parameter` en `requirement`/`must` (C-11.4-07, C-12.2-21, C-12.3-40, C-12.5-17, C-12.5-22, C-13-86) : chacun prescrit un comportement ou un calendrier (« tente », « bornée », « retente », « interroge ») ; aucun renforcement.

### Nouveaux constats

Bloquant : aucun. À corriger : aucun.

| # | Id / lignes | Constat |
|---|---|---|
| N1 | C-12.3-98 [2035,2036] ; C-12.3-85 [2005,2007] | resserrement excessif : « par le vieillissement du / handshake » (2036-2037) : le mot « handshake » est l. 2037, hors intervalle ; « avec trafic / actif » (2007-2008) : « actif » hors intervalle. Élargir à [2035,2037] et [2005,2008] |
| N2 | C-12.4-21 `prohibition`/`must-not` | « Le protocole n'introduit pas de seuil concurrent : il en ajoute un **second, plus long** » (2092-2093) mêle négation et partie positive : à scinder selon README §1.5 |
| N3 | C-15.3-11, C-15.2-17, C-15.2-23, C-15.3-03, -04 | `format`/`is` pour des énoncés à bornes ou obligation explicite (« obligatoirement ») ; cohérent avec la nouvelle règle, mais un filtre `must` ne les voit pas |
| N4 | C-11.2-05 | le résumé de 4a recopie 4b (« puis (4b) persister et synchroniser ») : doublon de C-11.2-06, sans faute de sens |
| N5 | C-12.3-84 (échantillon) | « (renouvellement et plan de données) » ajouté à « Tout ce qui précède » (l. 2004) : glose de portée |

### Échantillon d'entrées non modifiées (étape 4)

`random.seed(20261202)`, `random.sample` de 60 parmi les 142 entrées de §12.3 et §15.2 non modifiées par le producteur ; `lines` rouvertes dans le contrat une à une (C-12.3-04 à -96 : 40 entrées ; C-15.2-02 à -89 : 20).
Résultat : 0 omission, 0 ancre fausse, 0 résumé qui change le sens, 0 modalité fautive, 0 ordre faux ; 1 glose mineure (N5). Taux résiduel : 1/60 mineur (1,7 %) ; 0/60 à corriger ou bloquant (borne haute à 95 % pour un défaut substantiel : environ 5 %).

### Taux d'erreur mis à jour (647 entrées)

| Catégorie | Avant | Après |
|---|---|---|
| Omission d'exigence | 0 | 0 |
| Ancre fausse | 0 | 0 |
| Ancre incomplète | 31 (4,8 %) | 2 mineures (N1) |
| Résumé infidèle | 1 | 0 |
| Gloses, conditions perdues | 7 | 2 (N4, N5) |
| Ordre (`ordering`, 91) | 6 | 0 |
| Classification | 8 (+40 de convention) | 1 (N2) ; convention : règle unique appliquée, N3 documenté |

### Périmètre encore non couvert

Lignes du contrat : 1509-2621 lues en entier à la revue initiale ; hors de cette plage rien. Entrées rouvertes une à une contre leurs `lines` après correction : les 114 modifiées + 60 tirées (174 sur 647) ; les ~470 autres n'ont que la lecture initiale et les contrôles de script ; hors §12.3 et §15.2, aucun tirage de contrôle sur entrées non modifiées. `refs`, `HYP-*`, `MEN-*` toujours non examinés ; script producteur non testé par altération ; ROTATION-CERTIFICATS.md, TESTING.md, §16 et suivants, Rust non lus.

### Réserves que l'aval doit porter

- R1 : ne jamais filtrer sur `must` seul : `format`/`is`, `parameter`/`is`, `state`/`is`, `definition`/`is` portent des valeurs ou obligations contractuelles (N3) ; filtrer aussi sur `kind`.
- R2 : C-15.3-11 (champs obligatoires du `.orion`), C-15.2-17, C-15.2-23, C-15.3-03/-04 sont des contraintes de format, non des constats.
- R3 : C-12.5-02/-03 sont `is` : l'effet prescrit du redémarrage est en C-12.5-04 et C-11.1-06 ; ETAT-08 doit s'appuyer sur celles-ci.
- R4 : l'ordre démontage / zéroïsation (README point 36), le sens de « émission » du commit (point 37) et « valide » dans « jamais deux PSK valides » (point 38) ne sont pas tranchés par le contrat ; ne pas les figer dans un modèle.
- R5 : les numérotations d'étapes de §1, §11.2 et §13/§12.3/§11.5 diffèrent (point 15) ; les rangs « étape n » de C-12.3-50, -51, -57 et C-11.5-03 suivent §13.
- R6 : C-12.4-21 mêle une négation et un ajout (N2) ; lire aussi C-12.4-22 et -23 ; C-11.2-05 répète 4b (N4).
- R7 : les obligations restent des propositions ; la revue de la première moitié (clauses-01-10) n'est pas rejouée ici.

### AVIS FINAL : accepté avec réserves listées

Aucune correction exigée : N1 à N5 et R1 à R7 sont des réserves ; N1 et N2 sont à reprendre à la prochaine passe.
