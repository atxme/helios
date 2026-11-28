---
task: AUD-03
batch: B05
role: relecture indépendante de la matrice clause-obligation (artefact producteur 74bcdb8a)
repo_sha: 74bcdb8a (branche formal-v5/aud-03-review) ; sources inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
verdict: accepté sous corrections listées
---

# Revue de AUD-03 : couverture du §17 par les 51 obligations

Citations : « cat. » = `VERIFICATION-FORMELLE-NEGOCIATION-V5.md`, « ctr. » = `NEGOCIATION-DE-CLE-V5.md`, lignes de la baseline. Toute citation vient d'une lecture effective (catalogue lu en entier, 376 lignes ; contrat relu aux lignes 1-2730 et 2730-2890, §16 à §19 inclus ; `coverage.yaml` lu pour les 56 revendications, les 51 obligations et 120 clauses non couvertes).

## 1. Méthode et graines

- Pour chaque obligation : énoncé complet (ligne du tableau, sections, natures) ; contrat relu aux lignes ; comparaison sur les quatre axes faite avant de lire celle du producteur ; puis classement de chacun de ses champs `exact`, `discutable`, `faux`.
- Contrôle mécanique supplémentaire : `statement`, `sections_cited` et `natures` des 51 entrées comparés au texte du catalogue (0 écart) ; les 13 obligations de nature Cible recomputées (identiques).
- Échantillons : `random.Random(20261209).sample` sur la liste dans l'ordre du fichier. 30 des 75 clauses non « à instruire » ; 60 des 143 clauses `requirement`/`prohibition`/`ordering`/`state` de `clauses-01-10.yaml` et `clauses-11-15.yaml` ni dans `obligations[].clauses` ni dans `uncovered_requirements` (population : 628 exigences, 425 rattachées, 80 examinées, 143 restantes). Scripts jetables dans le scratchpad `review-aud03/`.
- Non fait : toute relecture de ROTATION-CERTIFICATS.md, du Rust, des modèles ; les 425 clauses rattachées n'ont été sondées que par 18 clauses `security-claim` (voir §8).

## 2. Script `check_coverage.py`

- Reproduction : sortie identique à celle du §10 de AUD-03.md, `errors: 0`, code de sortie 0 (56 revendications, 51 obligations, 17 fidèle / 28 à préciser / 6 écart, 21 complète / 11 partielle).
- Il lit le catalogue et le contrat à la baseline (`git show`), vérifie ids, énumérations, bornes de lignes, présence de l'id sur `catalogue_lines`, présence des 56 clauses §17 de l'index, `overclaim_risk` sur §17.3, et deux règles : « fidèle » exige des champs identiques ou non comparables ; « complète » exige une obligation principale et `residual: none`.
- Altération A (ETAT-03 passé à `fidèle` en gardant « plus forte ») : détectée (`errors: 1`). Altération B (AUT-01 passé à `fidèle` avec quatre champs `identique` et `issue: none` ; obligation principale de C-17.1-24 remplacée par OBS-04, sans rapport) : **non détectée**, `errors: 0`.
- Il prouve une cohérence interne et la fidélité des énoncés recopiés. Il ne prouve ni la justesse d'une comparaison, ni celle d'un `coverage`, ni qu'une obligation rattachée traite la revendication, ni l'exactitude des numéros de lignes cités dans les `why`. Il ne détecte pas qu'une « complète » porte un `gap` non vide sur son obligation principale (cas de 17.1-07, -19, -21, -26, -27).

## 3. Les 51 obligations

Lignes relues : cat. = ligne du tableau ; ctr. = lignes principales. Accord = verdict. Les champs jugés `faux` ou `discutable` sont détaillés en §7.

| Obligation | Mon verdict | Producteur | Accord | Lignes relues et remarque |
| --- | --- | --- | --- | --- |
| AUT-01 | écart | écart | oui | cat. 257 ; ctr. 1277-1298, 2665 : `client_nonce` et `timestamp_unix` signés (1286-1287), absents de la liste. Champ rangé « quantificateur » : c'est un contenu omis |
| AUT-02 | à préciser | à préciser | verdict oui, « plus forte » non | cat. 258 ; ctr. 1295-1333 : « ces garanties » = même transaction et challenge, déjà liés aux messages précédents par `transaction_id` (1306-1307) |
| AUT-03 | fidèle (réserve) | fidèle | oui | cat. 259 ; ctr. 1050-1051, 1064, 2324-2333 : côté Orion la preuve est aussi une progression de séquence (2325) : même frontière que ETAT-03 |
| CLE-01 | fidèle | fidèle | oui | cat. 269 ; ctr. 1423-1431, 1442-1504 |
| CLE-02 | à préciser | à préciser | oui | cat. 270 ; ctr. 414-415, 987-993, 1415-1419. Limitation à `ml_kem` conforme à B01 N7 (aucune revendication PQ en `static_psk`) |
| CLE-03 | à préciser | à préciser | oui | cat. 271 ; ctr. 1384-1419 |
| CLE-04 | fidèle ou à préciser | à préciser | discutable | cat. 272 ; ctr. 633-704 : « documentent les hypothèses » est une consigne de documentation, pas une revendication |
| CLE-05 | à préciser | à préciser | oui | cat. 273 ; ctr. 1366-1367, 2624-2649 : la règle 3 (tampon JSON effacé) relève de « étapes spécifiées », l'omission réelle est le PSK statique |
| CLE-06 | fidèle ou à préciser | à préciser | discutable | cat. 274 ; ctr. 679-686 contre 71-98 : le préambule décrit l'état d'implémentation (« limite connue »), non une exception du contrat |
| ENR-01 | fidèle | fidèle | oui | cat. 237 ; ctr. 2459-2463, 2585-2600 |
| ENR-02 | à préciser | à préciser | oui | cat. 238 ; ctr. 2504-2505, 2534-2547 |
| ENR-03 | à préciser | à préciser | oui | cat. 239 ; ctr. 2477-2500 : seul Orion refuse `Z` nul (2495-2496) ; l'opérateur recalcule `Z` sans refus écrit |
| ENR-04 | fidèle ou à préciser | à préciser | discutable | cat. 240 ; ctr. 2506-2510, 2686 : §17.1 écrit « consommée atomiquement », « synchronise » = durable (HYP-05) |
| ENR-05 | fidèle ou à préciser | à préciser | discutable | cat. 241 ; ctr. 1548, 1563-1565, 2509-2510, 2381, 2805-2807 : `peer remove` conduit à `revoked` ; pas de conflit réel (admission = plancher `ml_kem`, `static_psk` par édition locale, 2360-2362) |
| ENR-06 | à préciser | à préciser | oui | cat. 242 ; ctr. 2524-2530, 2583-2595 contre 153-154 |
| ENR-07 | fidèle | fidèle | oui | cat. 243 ; ctr. 2395-2396, 2450-2457, 2612-2614 |
| ENR-08 | fidèle | fidèle | oui | cat. 244 ; ctr. 2604-2614 |
| ETAT-01 | fidèle | fidèle | oui | cat. 280 ; ctr. 1521-1559, 2265-2269 |
| ETAT-02 | à préciser | à préciser | oui | cat. 281 ; ctr. 2286-2296 |
| ETAT-03 | à préciser (nature à requalifier) | écart | **non** | cat. 282, 195-200 ; ctr. 1590-1612, 2288-2290, 2326-2333 : voir K-05 |
| ETAT-04 | fidèle | fidèle | oui | cat. 283 ; ctr. 1593-1595, 1622-1628. Voir L-01 |
| ETAT-05 | écart | écart | oui | cat. 284 ; ctr. 1636-1651, 1994-2000 |
| ETAT-06 | écart | écart | oui | cat. 285 ; ctr. 1516-1517, 1580-1582, 1616-1620 |
| ETAT-07 | fidèle (réserve) | fidèle | oui | cat. 286 ; ctr. 1527-1578. Le contrat ne donne pas les points de réévaluation (MEN-06), hypothèses étiquetées « identique » |
| ETAT-08 | fidèle | fidèle | oui | cat. 287 ; ctr. 1523-1525, 2122-2127, 2359-2362 |
| ETAT-09 | à préciser | à préciser | oui | cat. 288 ; ctr. 2342-2384, 2790-2807. « Conversion implicite » est plus étroit que les trois cas 2367-2370 (dont le remplacement explicite du discriminant) |
| FIL-01 | fidèle (réserve) | fidèle | oui | cat. 254 ; ctr. 856, 2251-2252 : l'ordre « `protocol` avant toute authentification » (856) n'est pas dans « avant mutation du slot » |
| FIL-02 | fidèle | fidèle | oui | cat. 255 ; ctr. 1208-1251, 1268-1272 |
| FIL-03 | fidèle | fidèle | oui | cat. 256 ; ctr. 995-1000, 1024-1035, 2304-2306 |
| FRA-01 | fidèle | fidèle | oui | cat. 265 ; ctr. 906-937, 1739-1740 |
| FRA-02 | fidèle | fidèle | oui | cat. 266 ; ctr. 917-920, 930-932, 939-947 |
| FRA-03 | fidèle ou à préciser | à préciser | discutable | cat. 267 ; ctr. 1064-1065, 2300-2301, 2337 ; §17.1 l. 2663 « vérifiés des deux côtés » est explicite (voir K-10) |
| FRA-04 | à préciser | à préciser | oui | cat. 268 ; ctr. 2694-2704. Le lien à la dérivation est porté par CLE-01 (« octets prescrits », ctr. 1473) |
| IDE-01 | écart | écart | oui | cat. 250 ; ctr. 551, 563-565 |
| IDE-02 | à préciser | à préciser | oui | cat. 251 ; ctr. 480-484, 876-880 |
| IDE-03 | à préciser | à préciser | oui | cat. 252 ; ctr. 479-481, 516-517 ; rotation non lue |
| IDE-04 | à préciser | à préciser | oui | cat. 253 ; ctr. 519-534 : la borne de 825 jours est un élément de vérification omis, pas une « hypothèse non comparable » |
| OBS-01 | à préciser | à préciser | verdict oui, « plus faible » non | cat. 308 ; ctr. 860-880, 2725-2727 |
| OBS-02 | à préciser | à préciser | oui (« plus faible » discutable) | cat. 309 ; ctr. 1132-1142 : « la convention prévue » renvoie au tableau entier |
| OBS-03 | à préciser | à préciser | oui | cat. 310 ; ctr. 741, 782-790, 2222-2234 |
| OBS-04 | fidèle | fidèle | oui | cat. 311 ; ctr. 567-575, 599-604 |
| OBS-05 | à préciser | à préciser | oui | cat. 312 ; ctr. 2684, 2604-2606 |
| VIE-01 | fidèle | fidèle | oui | cat. 294 ; ctr. 1166-1179 |
| VIE-02 | fidèle (réserve) | fidèle | oui | cat. 295 ; ctr. 1922-1932, 1988-1992 : « règles de reprise » renvoie aux bornes contradictoires (Q-02) |
| VIE-03 | **fidèle** | à préciser | **non** | cat. 296 ; ctr. 1879-1881, 1893-1907, 1909-1925 : voir K-17 |
| VIE-04 | à préciser | à préciser | oui | cat. 297 ; ctr. 1105-1121. Voir L-02 |
| VIE-05 | à préciser | à préciser | oui | cat. 298 ; ctr. 1819-1829 |
| VIE-06 | à préciser | à préciser | oui | cat. 299 ; ctr. 2063-2067, 1778-1802 : champ hypothèses mal étiqueté (§7) |
| VIE-07 | à préciser | à préciser | oui | cat. 300 ; ctr. 1660, 1929-1931, 2144-2167 |
| VIE-08 | fidèle ou à préciser | à préciser | discutable | cat. 301 ; ctr. 1843-1844 : les conditions de progression sont celles de HYP-06 et HYP-16, la trace nominale est une exigence de modèle (cat. 327) |
| VIE-09 | à préciser | écart | **non** | cat. 302 ; ctr. 1655-1664 : voir K-06 |

## 4. Écarts K-01 à K-19

| K | Verdict | Motif (textes et lignes) |
| --- | --- | --- |
| K-01 IDE-01 | confirmé | cat. 250 « Ni reprise ni 0-RTT ne réintroduisent une identité ancienne » contre ctr. 563 « sont interdits ». Le contrat motive lui-même l'interdiction par ce risque (564-565) et §17.1 n'a pas de ligne dédiée : écart réel, de portée limitée (paramètre vérifiable, nature Audit) |
| K-02 AUT-01 | confirmé | cat. 257 contre ctr. 1286-1287. `timestamp_unix` est revendiqué (2665, 2694-2695) ; `client_nonce` ne l'est par aucune ligne §17 : à resserrer |
| K-03 ETAT-06 | confirmé | cat. 285 énumère trois événements ; ctr. 1617 « un échec après la signature ne retombe jamais sur le slot ». Les trois sont les pertes de §11.5 ; l'écart est de quantificateur, pas de population visée |
| K-04 ETAT-05 | confirmé | ctr. 1636-1637 « si, et seulement si » absent de cat. 284 ; « responsabilité de nettoyage » sans clause de corps (seul `nettoyé`, ctr. 383, hors sujet) ; HYP-06 et MEN-16 la présupposent. Exact |
| K-05 ETAT-03 | **nature à requalifier (bloquant)** | voir §7-B1 |
| K-06 VIE-09 | à resserrer | cat. 302 « la protection de routage **annoncée** » : le producteur omet ce mot. Le contrat l'annonce pour l'échec après pose (1655-1658) ; déconnexion explicite et échec du `release` (1075-1087, 1831-1833) ne sont pas des échecs de négociation. Avant la pose le contrat est muet, il n'est pas plus faible |
| K-07 CLE-02 | à resserrer | le défaut est dans le contrat (414-415, 2657-2660 sans condition de mode, 1437-1440). L'obligation limitée à `ml_kem` suit B01 N7 ; AUD-03.md §7 la présente à tort comme manque |
| K-08 VIE-05/06/07 | confirmé | exclusivité 1819-1820 ; retrait à 300 s 2063-2065 ; 150 s 2144-2147 ; bornes 1660/1929/2155 incompatibles |
| K-09 AUT-02 | à resserrer | « plus forte » repose sur une lecture non charitable (voir §3) ; l'énoncé est compatible avec la liaison par `transaction_id` et challenge |
| K-10 FRA-03/ETAT-06 | à resserrer | corps muet sur la comparaison du commit (1064-1065, 2337) mais §17.1 l. 2663 la revendique « des deux côtés » : l'obligation n'est pas plus forte que le contrat. Le renvoi de 17.1-07 « voir K-11 » est faux (K-10) |
| K-11 OBS-02 | à resserrer | l'incohérence est dans le contrat (1132 « jamais » contre 500 en 1142) ; cat. 309 se réfère à la convention entière |
| K-12 OBS-03 | confirmé | ctr. 741 (`/64`), 782-784 (quatre événements) |
| K-13 ENR-02/04/05 | à resserrer | liste des champs (2534-2547) confirmée ; « atomique et durable » et « révoquée » : lectures non charitables (ENR-04, ENR-05 discutables) |
| K-14 ENR-03/06 | confirmé | 2495-2498 ; 2592-2594 contre 153-154 ; 2526-2528 contre 2587 |
| K-15 IDE-02/03/04 | à resserrer | confirmé pour IDE-02 et IDE-03 ; pour IDE-04 la borne de 825 jours (528-529) est « plus faible », pas « hypothèses non comparable » |
| K-16 CLE-03 à CLE-06 | à resserrer | CLE-03 et CLE-05 confirmés ; CLE-04 consigne de documentation ; CLE-06 : le préambule est un état d'implémentation |
| K-17 VIE-03/04/08 | VIE-03 **faux** ; VIE-04 confirmé ; VIE-08 à resserrer | « premier seuil » = « le premier atteint » (1879-1881) ; les valeurs 80 % et 100 % sont des paramètres ; les autres déclencheurs (1909-1925) n'infirment rien (l'énoncé ne dit pas « seulement ») |
| K-18 ETAT-02/09, FRA-04, OBS-01 | à resserrer | ETAT-02, ETAT-09 (1ʳᵉ partie) et FRA-04 confirmés ; OBS-01 : direction fausse (§7) |
| K-19 | à resserrer | quatre objets hétérogènes : OBS-05 et C-17.2-04/-08 confirmés ; retrait d'OBS-02 de 17.1-24 confirmé ; retrait d'ETAT-03 de 17.1-01 contesté (§6) |

## 5. Écarts manqués

| Id | Obligations | Textes et lignes | Gravité |
| --- | --- | --- | --- |
| L-01 | ETAT-03, ETAT-04 | ctr. 2332-2333 (C-13-93) « ne peut jamais committer **ni relever le plancher** » ; ordre 1590-1594 (observation avant élévation). cat. 282 ne parle que du commit, cat. 283 que de la durabilité ; C-13-93 n'est rattachée qu'à ETAT-03 comme `précise`, sans que le producteur relève l'absence de la moitié « plancher ». Un modèle où une identité sans clé WireGuard relève le plancher (verrouillage d'un pair `static_psk`) satisfait ETAT-03 et ETAT-04 | **bloquant** |
| L-02 | VIE-04, IDE-04 | §17.1 l. 2680 « certificat et signature du **même** pair » ; ctr. 1107-1112 compare la clé du corps à la source. cat. 297 « vérifie le pair issu de la source, le certificat PQ et la signature » ne les égale pas ; cat. 91 attribue pourtant à VIE-04 « une signature valide ne suffit pas depuis une source distincte ». La ligne est classée « complète, gap none » | **bloquant** (couverture) |
| L-03 | AUT-03, ETAT-03 | ctr. 1601-1608 : le contrat conclut « handshake apparu après la pose » d'une séquence d'**observation** supérieure à celle mémorisée « immédiatement avant la pose » (2288-2290). Une observation tardive d'un handshake antérieur à la pose franchit ce test. cat. 282 « Distinguer moment du handshake, instant de pose et instant d'observation » vise exactement cela. Non relevé | à corriger (fait partie de K-05) |
| L-04 | ETAT-03 | ctr. 1605-1606 (C-11.2-17) « une correction d'horloge ne peut pas fabriquer une preuve » : aucune obligation ne l'énonce | mineur |
| L-05 | VIE-05 | ctr. 1845-1847 (C-12.2-33/-36) : aucun `release` envoyé sans commit vérifié et sans tunnel établi : ni obligation ni clause non couverte | mineur |
| L-06 | matrice | contradictions internes : C-17.3-11 attache CLE-03 « temps constant (C-09.1-16) » alors que C-09.1-16 est dite sans obligation ; C-07.5-17 et C-12.2-11 rattachées « fonde » à VIE-04 et VIE-05 alors qu'elles sont dites non portées ; C-13-93 (L-01) | à corriger |
| L-07 | ETAT-07 | ctr. 1527-1578 : le contrat ne dit pas à quels points la révocation est réévaluée (MEN-06, cat. 124) ; champ hypothèses étiqueté « identique » | mineur |

## 6. Lignes du §17.1 dont la couverture est contestée

Sur 32 lignes : 11 « partielle » confirmées (2657, 2662, 2665, 2666, 2667, 2668, 2671, 2678, 2679, 2676, 2684). Sur les 21 « complète » : 15 admises sans réserve (2658, 2659, 2660, 2661, 2663, 2664, 2669, 2672, 2673, 2674, 2681, 2685, 2686, 2687, 2688), 6 contestées.

| Ligne | Producteur | Mon jugement |
| --- | --- | --- |
| 2680 (17.1-24) | complète | **partielle** : L-02 |
| 2675 (17.1-19) | complète | **partielle** : le `gap` de l'obligation principale dit qu'ETAT-03 « énonce le résultat recherché, pas le mécanisme » (progression de séquence) ; la ligne revendique le mécanisme (« progression du handshake vérifiée sur le backend »). Si ETAT-03, plus forte, est contredite (DEC-11 l'attend sous IFC-04 permissif), aucun énoncé ne porte la ligne |
| 2670 (17.1-14) | complète | à corriger : cat. 310 « opérations protégées par validation d'adresse » ne nomme pas TLS ; « Retry avant TLS » dépend du choix du modélisateur |
| 2677 (17.1-21) | complète | traitement non homogène : valeur « 24 h » absente de VIE-03 tolérée ici, alors que 2678 et 2679 sont partielles faute du seuil |
| 2682 (17.1-26) | complète | à corriger : portée par une obligation jugée « plus forte » ; si celle-ci est réfutée hors de la revendication, le résidu n'a pas d'énoncé |
| 2683 (17.1-27) | complète | à corriger : `gap` « tension `static_psk` » non vide sur l'obligation principale |

Candidats : « à retirer » OBS-02 pour 2680 : **juste** (statuts 401/403, ctr. 1138-1139). « à retirer » ETAT-03 pour 2657 : **contesté** : le résidu que le producteur inscrit lui-même (« ni que le premier handshake emploie le PSK négocié ») est ce qu'énonce ETAT-03 (cat. 282) ; support partiel à conserver, la ligne reste partielle. Neuf ajouts : IDE-03, CLE-03, AUT-01 (2661), CLE-01, VIE-01, OBS-02 (2668) et IDE-04, FIL-03, FRA-01 justes ; aucun ajout faux. Les 65 attaches initiales de NORMATIVE-COVERAGE.md sont bien dénombrées (59 + 4 + 2).

## 7. Comparaisons du producteur : champs contestés

- **B1 · K-05, ETAT-03 (bloquant).** Le producteur range `quantifier` et `hypotheses` en « plus forte » et conclut qu'un contre-exemple sous le contrat de backend le plus permissif « ne contredit pas le mécanisme du contrat ». Or ctr. 1608-1612 et 2330-2333 affirment la conclusion (« a nécessairement utilisé le candidat », « l'observation locale prouve que le pair détient la clé WireGuard et le candidat ») : l'obligation reprend la revendication du contrat. Sur `hypotheses` le sens est inversé : si le contrat affirme sans condition ce que cat. 282 demande de « justifier » par le contrat du backend, l'obligation est conditionnelle, donc plus faible. La note cat. 195-200 garde le verdict ouvert et B01 DEC-11 prévoit de rapporter « contredite dans le modèle » : qualifier l'attendu de « faux positif relatif au contrat » contredit cet arbitrage. L'écart exact : le contrat est sous-spécifié (L-03) et ne sépare ni fraîcheur ni appartenance ni les modes (ctr. 1596-1597 : un seul chemin) ; cat. 282 sépare déjà fraîcheur (trois instants) et appartenance (« justifier la relation »). Verdict à ramener à `à préciser`, nature « contrat ambigu ». AUD-03.md §7 (« DEC-12 absent ») est exact ; sa formule « plus forte » ne l'est pas.
- **OBS-01, population** : le contrat limite la non-révélation de `internal` aux observateurs non admis (866-867). Une obligation muette sur l'observateur est au plus plus forte ou non comparable, pas « plus faible ».
- **VIE-09, exceptions** : démontage à la déconnexion et à l'échec du `release` ne sont pas des échecs de négociation ; mot « annoncée » omis. Trois champs « plus forte » sur quatre sont discutables ou faux.
- **VIE-06, hypothèses** : « contrat muet » est faux, le contrat pose le keep-alive (1778-1779, 1798-1802) ; l'obligation est plus conditionnelle.
- **VIE-03, hypothèses** : « contrat muet » faux (voir K-17). **FRA-03, exceptions** et **ETAT-06, hypothèses** : corps muet, §17.1 explicite (K-10).
- **IDE-04, hypothèses** : à reclasser « plus faible » (825 jours). **ENR-05** population/exceptions, **CLE-06** exceptions, **ENR-04** hypothèses : lectures non charitables.

## 8. Non-revendications §17.3 et exigences non couvertes

**§17.3.** Aucune non-revendication n'est sur-revendiquée à un niveau supérieur à celui du producteur. Deux risques `faible` manquants : C-17.3-01, cat. 160-161 « cette liste couvre … le déni de service sur les ressources et la progression » (une couverture d'angle, non une résistance) ; C-17.3-04 et -05, VIE-07 « le client peut rétablir l'accord » et MEN-18 « maîtrise de la divergence » (cat. 136), à lire sous ctr. 2716-2718. C-17.3-07 « moyen » confirmé (cat. 32, 101). Les 10 « hors vérification formelle » et les « complète » -08 et -12 sont corrects.

**45 « non couverte : à instruire ».** Ré-ouvertes une à une : 41 confirmées. Faux positifs : C-16-16 (la propriété « pas de secret dans un `Debug` » est dans « diagnostics », cat. 273 ; seul le moyen manque) ; discutables : C-07.5-09 (cat. 297 « utilise le tunnel »), C-04.3-15 (cat. 274 « séparément de sa validation »), C-04.3-16. Taux : 1/45 faux, 4/45 avec les discutables. Environ 17 entrées sont des sous-phrases d'une clause sœur (« même sous-ensemble ») : le nombre de lacunes distinctes est d'environ 28, non 45.

**30 des 75 autres.** 22 motifs justes. 8 discutables : les clauses de frontière `classic` (C-01-13, C-01-14, C-19-06, C-19-08, C-19-09) classées « hors périmètre » alors que cat. 13-14 dit que `classic` intervient « comme frontière de version et de profil » et que ETAT-09 en porte la conversion ; C-11.4-10 (« IHM » : c'est l'état après trois échecs, VIE-07) ; C-18-02 (couvert par IDE-01, non par un « détail d'encodage ») ; C-13-05 (englobe l'ordre C-13-08 non couvert). Aucune exigence de sécurité de §17 n'y est cachée, hors la frontière.

**60 des 143 non listées.** Non portées par un énoncé : 6 (10 %) : C-12.2-33, C-12.1-23, C-15.2-28 (état initial `active`/`epoch = 1`), C-07.5-10, C-13-60 (« temps constant »), C-07.6-21 (idle timeout de 50 s) ; 3 sont des doublons de clauses déjà signalées. Portées partiellement : 5 (C-12.2-19, C-12.2-03, C-04.3-14, C-07.6-06, C-12.2-36). Les 49 autres se rattachent. Estimation : environ 14 exigences non couvertes manquées sur 143 (intervalle large, 3 à 26), dont environ 7 distinctes. En outre 25 des 65 `security-claim` des §1-15 ne figurent ni dans les rattachées ni dans les examinées (C-02.1-02 à -08, C-11.2-17, C-12.4-14 à -30, C-13-29, C-13-91, C-15.3-21…) ; les 18 `security-claim` rattachées sondées sont portées, sauf C-13-93 (L-01) et C-07.5-17.

**Arbitrage B01.** Les 13 obligations Cible sont exactement identifiées (AUT-03, ETAT-02, ETAT-03, ETAT-08, VIE-01, VIE-03, VIE-04, VIE-06, VIE-09, OBS-01, OBS-03, OBS-04, OBS-05), et la distinction sept/six du §7 est exacte. Traitement d'ETAT-03 : constat DEC-12 exact, qualification « plus forte » contestée (B1). Grille post-quantique : l'absence de grille objet × mode est exacte ; faire du manque de `static_psk` un défaut contredit N7 (aucune revendication PQ en `static_psk`).

## 9. Constats classés

**Bloquants (4)**
1. B1 : K-05 mal orienté et conclusion « faux positif » en tension avec DEC-11 (ETAT-03).
2. L-01 : « ne relève pas le plancher » (ctr. 2332-2333) non porté par ETAT-03 ni ETAT-04.
3. Ligne 2680 « complète » fausse (L-02).
4. Ligne 2675 « complète » incohérente avec le `gap` du producteur sur ETAT-03.

**À corriger (13)** : VIE-03 faussement `à préciser` et K-17 ; OBS-01 direction ; VIE-09 trois champs et verdict `écart` ; VIE-06 et FRA-03 étiquettes « contrat muet » ; IDE-04 champ ; retrait d'ETAT-03 de 17.1-01 ; lignes 2670, 2677, 2682, 2683 ; motif « hors périmètre » de la frontière `classic` ; contradictions internes L-06 ; renvoi « voir K-11 » ; AUD-03.md §7 sur N7 ; L-03.

**Mineurs (7)** : L-04, L-05, L-07 ; réserves AUT-03, FIL-01, VIE-02, ETAT-07 ; doublons gonflant le décompte de 45 ; risques `faible` manquants du §17.3 ; 25 `security-claim` non examinées.

## 10. Taux d'erreur par catégorie

| Catégorie | Effectif | exact | discutable | faux |
| --- | --- | --- | --- | --- |
| Champs « plus faible » | 16 | 13 | 2 | 1 |
| Champs « plus forte » | 7 | 1 | 4 | 2 |
| Champs « contrat muet » | 7 | 3 | 2 | 2 |
| Champs « non comparable » | 23 | 17 | 6 | 0 |
| Champs « identique » (échantillon de lecture) | 151 | environ 147 | 0 | environ 4 manqués (ETAT-07, FIL-01, AUT-03, VIE-02) |
| Verdicts obligation | 51 | 41 | 7 | 3 (ETAT-03, VIE-09, VIE-03) |
| Verdicts `fidèle` | 17 | 17 (4 avec réserve) | 0 | 0 |
| Lignes §17.1 « complète » | 21 | 15 | 4 | 2 |
| Écarts K | 19 | 7 confirmés | 10 à resserrer | 1 requalifié (K-05) et 1 en partie faux (K-17) |
| Non couvertes « à instruire » | 45 | 41 | 3 | 1 |

Aucun verdict `fidèle` n'est faux ; aucune obligation n'a été dite plus faible ou plus forte à rebours sans contrepartie dans le catalogue, sauf ETAT-03 hypothèses, OBS-01 population et VIE-09 exceptions.

## 11. Avis

**Accepté sous corrections listées.** La matrice est sérieuse : les énoncés sont recopiés fidèlement, les lignes citées exactes à l'échantillon (une vingtaine vérifiées), les 17 « fidèle » tiennent, et 7 écarts K sont confirmés tels quels, 10 le sont sur le fond après resserrement. Elle ne doit toutefois pas être consommée par AUD-04 à AUD-06 ni par `PROP-ETAT` avant levée des quatre bloquants : sans eux, ETAT-03 serait réécrit à tort en propriété plus faible, le commit/plancher perdrait un énoncé, et deux lignes seraient tenues pour couvertes.

## 12. Périmètre non couvert

- ROTATION-CERTIFICATS.md, ADR, TESTING.md, Rust, modèles : non lus (IDE-03, IDE-04 et ENR-06 dépendent de la rotation).
- Contrat §20 à §22 non relu (hors 2730-2890) ; HYP et MEN non rapprochées clause par clause.
- 425 clauses rattachées par l'index non vérifiées une à une (18 sondées) ; 143 clauses non listées examinées à 60 ; clauses `format`, `parameter`, `error`, `definition` non tirées.
- Aucune obligation instruite ; aucune vérification de la correspondance au Rust ; le comptage de couverture reste un décompte d'énoncés (B01 N9).

## Contre-revue des corrections (commit 93663798)

Méthode : fast-forward sur 93663798, `git diff 5e4a5d85..93663798`, relecture des champs modifiés de `coverage.yaml` contre cat. et ctr. ; les 23 `fidèle` ré-examinés texte contre texte ; 30 rattachements tirés (`random.Random(20261211)`, 131 clauses nouvellement rattachées) ; script relancé (`errors: 0`, exit 0 : 15 complète, 17 partielle ; 23 fidèle, 24 à préciser, 4 écart ; 23 lacunes distinctes).

### État de chaque constat

- **B1 (K-05, ETAT-03) : corrigé.** Quantificateur `identique` (ctr. 1608-1612, 2330-2333), population `non comparable` (ctr. 1596-1597, 1415), hypothèses `plus faible` (cat. 282 « justifier la relation… contrat du backend »), verdict `à préciser`, nature « contrat sous-spécifié » avec L-03 (ctr. 1601-1604, 2288-2290). « Faux positif » n'apparaît plus que dans la négation (« non comme faux positif »). Renvoi à DEC-11 (verdict « contredite dans le modèle » attendu sous IFC-04 permissif, B01 l. 32) et à DEC-12 (fraîcheur et appartenance par mode, B01 l. 34) exact.
- **B2 (L-01) : corrigé pour les lignes, partiel pour l'obligation.** Lacune `plancher-sans-preuve` (C-13-93), lignes 2675 et 2683 partielles. Mais ETAT-04 reste `fidèle` tous champs `identique` alors que l'index rattache C-13-93 à ETAT-04 et que L-01 dit qu'un modèle conforme à ETAT-04 relève le plancher sans preuve : `fidèle` doit se lire « sur ce qu'il énonce ».
- **B3, B4 (2680, 2675) : corrigés.** Partielles, résidus exacts (« même pair » ; mécanisme de séquence). Règle « principale `gap` = none » ajoutée au script.
- **À corriger (13)** : 11 corrigés (VIE-03 `fidèle`, OBS-01 `non comparable`, VIE-09 trois champs et `à préciser`, VIE-06 et IDE-04 `plus faible`, FRA-03/ETAT-06/VIE-03 sans « contrat muet », ETAT-03 retiré puis conservé en support de 2657 (ctr. 414-415 ; cat. 282 énonce l'usage du candidat), lignes 2670/2677/2682/2683 partielles, frontière `classic` reclassée en lacune, renvoi « voir K-11 » supprimé, §7 sur N7 exact, L-03 intégré). 2 partiels : contradictions internes L-06 (C-13-93, C-07.5-17, C-12.2-11, C-09.1-16 résolues) mais d'autres subsistent (nouveaux constats ci-dessous) ; le motif de C-12.4-27 (« détail d'encodage » pour une `security-claim`) est à revoir.
- **Mineurs (7)** : L-04 et L-05 (lacunes `observation-clock`, `release-non-envoye`) corrigés ; L-07 (ETAT-07 `non comparable`) corrigé ; réserves AUT-03, FIL-01, VIE-02 notées `non comparable` (fidèle conservé, admis) ; doublons : 69 clauses en 23 groupes, regroupements justes pour l'essentiel ; §17.3 : deux `faible` ajoutés ; 25 `security-claim` : examinées en partie (C-02.1-06, C-11.5-23, C-12.4-14, C-13-29, C-15.3-21 rattachées).

### Sur-correction : les 23 `fidèle`

Texte contre texte, aucun écart actif trouvé qui ferait repasser un verdict. Les six nouveaux : **VIE-03** (« premier seuil » = « le premier atteint », ctr. 1879-1881 ; l'énoncé ne dit pas « seulement ») ; **FRA-03** (§17.1 l. 2663 « des deux côtés » ; ctr. 1064-1065 muet mais la ligne suffit) ; **ENR-04** (« consommée atomiquement » l. 2686, « synchronise » l. 2507 = durable sous HYP-05) ; **ENR-05** (`peer remove` → `revoked`, ctr. 1548, 1563-1565, 2509 ; `static_psk` par édition locale, 2360-2362) ; **CLE-04** (consigne de documentation, `non comparable` conservé) ; **CLE-06**. Pour CLE-06 : l'index n'a pas laissé le statut en suspens. Après B04b, `clauses-00.yaml` (C-P-47, -54, -55) les classe `rationale-only / is`, « état d'implémentation déclaré », avec la note « exigence `must` du corps déclarée non satisfaite par l'implémentation », et README-16-22 §8 range ces phrases en déclarations d'état. Le préambule ne crée donc pas d'exception au contrat ; `identique` est cohérent, mais le défaut de conformité (reseed avant clé privée, prédiction par appel, ctr. 683-686) relève de la correspondance Rust, pas de la modélisation. Champs passés à `identique` ou `non comparable` : tous fondés sur un texte cité ; seul VIE-08 exceptions (« pas d'exception divergente ») est charitable (le contrat ne conditionne pas la sortie de `preparing`, ctr. 1843-1844 ; cat. 301 ajoute la condition) sans effet sur le verdict `à préciser`. Verdicts `fidèle` contestés : aucun ; réservés : ETAT-04 (L-01), AUT-03, ETAT-07, FIL-01, VIE-02, CLE-06 (conformité Rust).

### Lignes du §17.1

15 « complète » confirmées une à une (2658, 2659, 2660, 2661, 2663, 2664, 2669, 2672, 2673, 2674, 2681, 2685, 2686, 2687, 2688). 17 « partielle » : le `residual` dit ce qui manque (2657 : static_psk, ordre Orion, HYP-17 ; support partiel ETAT-03 admis). Réserve : la ligne 2657 ne mentionne pas que le support d'ETAT-03 ne couvre que l'emploi du candidat.

### K et L, version finale

Confirmés : K-01, K-02, K-03, K-04, K-05 (requalifié), K-08, K-12, K-14, K-17 (VIE-04), L-01 à L-05. À resserrer encore : K-13 (ENR-04/05 retirés, ENR-02 seul), K-16 (CLE-04/06 retirés). Retiré à bon droit : K-10 (corps muet, mais §17.1 l. 2663 revendique la comparaison ; FRA-03 `fidèle`). Faux : aucun. L-06 : partiellement résolu ; L-07 : confirmé.

### Nouveaux constats

**Bloquant : aucun.**

**À corriger (4)**
1. Rattachements de complaisance (30 tirés : 1 net, 2 faibles) : C-15.2-28 `précise` IDE-03 (cat. 252 n'énonce pas l'état initial `active`/`epoch = 1`/slot suivant absent, ctr. 2446-2448) ; C-12.3-42 `précise` VIE-03 (calendrier 1, 2, 4, 8, 15 min, ctr. 1929-1931 : VIE-07) ; C-03.3-08 `précise` IDE-01 (énoncé descriptif).
2. Clauses ni rattachées ni examinées : C-07.6-21 (idle timeout 50 s, ctr. 1187-1188) est citée comme lacune dans AUD-03.md l. 224 mais absente de `coverage.yaml` ; C-07.5-10, C-07.6-06, C-13-05, C-18-02 retirées des lacunes sans rattachement.
3. C-13-60 `précise` CLE-01 : la ligne `static_psk` « en temps constant » (ctr. 2280) n'entre pas dans CLE-01, limité à `ml_kem`.
4. Script : le champ `group` n'est pas validé (renommer un groupe : exit 0) ; rattacher une lacune avec le rôle `condition` ou `exception` contourne le contrôle « fonde/précise » (exit 0) ; aucun contrôle de complétude des clauses. Les deux autres contrôles sont efficaces (altérations testées : « complète » sans `gap` none → erreur ; lacune rattachée `précise` → erreur).

**Mineurs (4)** : `frontiere-classic` et `declencheurs-orion` (C-12.4-22, acteur gateway) regroupent des acteurs différents ; réserve AUT-03/FIL-01 non portée dans `issue` ; ETAT-04 `fidèle` sans note L-01 dans son `issue` ; VIE-08 exceptions.

### Taux d'erreur mis à jour

Champs « plus forte » 1 exact sur 1 ; « contrat muet » 2 sur 2 exacts ; « plus faible » 17 : 16 exacts, 1 discutable (AUT-01, axe) ; verdicts 51 : 50 exacts, 1 réservé (ETAT-04) ; `fidèle` 23 : 0 faux, 6 réservés ; « complète » 15 sur 15 ; rattachements nouveaux 30 tirés : 27 portés, 3 de complaisance (10 %, intervalle large) ; exigences encore manquées : environ 13 sur 131 rattachements de complaisance probables (3 à 30 %) plus 5 clauses non comptabilisées.

### Périmètre encore non couvert

ROTATION-CERTIFICATS.md, Rust, modèles, contrat §20-§22 hors lignes citées ; HYP et MEN non rapprochées ; 425 clauses d'origine non rouvertes une à une ; clauses `format`, `parameter`, `error`, `definition` non tirées.

### Réserves pour l'aval

- `coverage: complète` = énoncé d'une obligation principale portant toute la revendication, `gap` none ; ce n'est pas une preuve (N9). Les 17 partielles listent dans `residual` ce que l'aval doit instruire.
- `verdict: fidèle` = fidèle sur ce qu'il énonce ; il ne vaut ni couverture de la revendication (ETAT-04 et L-01 ; ligne 2683) ni conformité de l'implémentation (CLE-06). AUD-04 à AUD-06 doivent partir des 69 clauses « à instruire » regroupées en 23 lacunes.
- PROP-ETAT (B16) : ETAT-03 s'écrit en deux énoncés par mode (DEC-12), sous hypothèse `H-ETAT03-<backend>-<mode>` (DEC-12/N2), le contre-exemple sous IFC-04 permissif étant rapporté (DEC-11) ; ajouter la lacune « plancher sans preuve » (L-01).
- PROP-SCHEMA, AUD-09 : relire le `group` et le motif de chaque lacune avant tout comptage ; les 59 clauses d'exploitation ne sont pas des propriétés.

### AVIS FINAL : accepté avec réserves listées

Corrections encore requises, sans bloquer l'aval : (1) note L-01 dans l'`issue` d'ETAT-04 ; (2) retirer ou réexaminer les rattachements C-15.2-28, C-12.3-42, C-03.3-08, C-13-60 ; (3) rendre compte de C-07.6-21, C-07.5-10, C-07.6-06, C-13-05, C-18-02 ; (4) durcir le script (groupes, rôles `condition`/`exception`).
