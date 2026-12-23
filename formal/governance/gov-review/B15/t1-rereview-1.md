# B15 tâche 1, PROP-FRA : re-relecture ciblée, ronde 1

Objet : `c169f911` (base `fad50345`). Lecture seule. Lignes citées : `formal/properties/prop-fra/prop-fra.yaml`, sauf mention.

## Verdict
**Conformité ❌. Qualité : refusée (1 Critique). Une ronde 2 est nécessaire.**
- Constats de la ronde 0 : I, 5 traités et 2 non traités (I-2, I-3) ; mineurs, 6 traités et 2 non traités (5, 8).
- Casse nouvelle : Critique 1, Important 3, Mineur 2.
- Total ouvert : **Critique 1, Important 5, Mineur 4**.

## 1. Constats de la ronde 0

| Constat | Verdict | Preuve |
| --- | --- | --- |
| I-1 `c` indéfini | **ADDRESSED** | R-02 (l. 3089-3091) sépare `c` (connexion) et `chal(req)`. `FRA-02-P08` (l. 2267-2304) voit la requête jamais acceptée présentée ailleurs, sans antécédent `RequestSent` ; portée par `TAM-FRA-02` ; couverture C03. |
| I-2 capacités de rejeu | **NOT ADDRESSED** | voir ci-dessous. |
| I-3 MUT-02 | **NOT ADDRESSED** (partiel) | voir ci-dessous. |
| I-4 `RequestChecksPassed` | **ADDRESSED** | `FRA-04-P02` (l. 1954) : plus d'équivalence, sens unique ; R-07 (a). Défaut nouveau sur le second conjoint (N-3). |
| I-5 consommation avant tout contrôle | **ADDRESSED** | `FRA-02-P09` (l. 2347-2419), mutation « rang 12 », `E05`, couverture C02. Défaut nouveau (N-2). |
| I-6 atteignabilités mal formées | **ADDRESSED** | origine en 3e argument ; `FRA-02-E02` (l. 1296) lie `RequestReceived(s',t)` puis le refus ; injection de `FRA-01-E02` (l. 601) datée après `o`. |
| I-7 test vacuel | **ADDRESSED** | plus aucune fiche ne le cite dans `tests` (vérifié par script) ; raison en `limits`, `FIX-01`. |
| Mineur 1 variables libres | **ADDRESSED** | script : aucune variable non quantifiée hors `m`, déclaré l. 3. |
| Mineur 2 R-02 inexact | **ADDRESSED** | table `event_additions`, contrôlée par X-17. |
| Mineur 3 génération | **ADDRESSED** | réfutation de `FRA-03-P03` (l. 1500-1562) ramenée à ce que dit l'énoncé. |
| Mineur 4 citations | **ADDRESSED** | 26 « paraphrase : » ; les autres clauses sont toutes retrouvées mot à mot (vérifié). |
| Mineur 5 non-vacuité faible | **NOT ADDRESSED** | la limite de `E05` est déclarée, mais la nouvelle `FRA-01-E03` est inatteignable (C-1). |
| Mineur 6 AMB-92 | **ADDRESSED** | l. 3110 : l'écart à R-G2 est dit. Il renvoie à `TIM-01`, absent de `transmitted`. |
| Mineur 7 RPL-17 | **ADDRESSED** | RPL-17 et RPL-22. |
| Mineur 8 validateur | **NOT ADDRESSED** (partiel) | arité : X-17. Citations contractuelles : `check_props.py` n'a aucune règle (ni « paraphrase » ni comparaison au document) ; la comparaison « mécanique » annoncée n'est pas reproductible. |

### I-2, ce qui reste (Important)
Fait : chaque fiche et chaque RPL porte un profil ; `MUT-01` (P01/P02) n'est plus masquée ; P03 et P05/P06 de FRA-03 sont corrects.

1. **`FRA-02-P07` (l. 1172-1209) et `FRA-02-E02` sous `ADV-PEER`.** L'antécédent contient `RequestSent`, événement d'acteur Orion. Le rejeu décrit est celui de la requête « qu'il signe » le pair malveillant. Rien ne dit que ce que signe un pair corrompu émet `RequestSent`. S'il ne l'émet pas : P07 est vraie à vide sur le rejeu, sa mutation est masquée (le client honnête n'a aucune capacité `ADV-C-TLS` au profil) et `E02` est inatteignable. P07 est portée par `TAM-FRA-02`.
2. **`FRA-03-P01` (l. 1398-1428), `FRA-03-P04` (l. 1596-1628), RPL-13, RPL-16, RPL-17 sous `ADV-G-TLS` seul.** La clé TLS de la gateway ne déchiffre rien passivement. En terminant la connexion d'Orion, l'adversaire ne voit aucune réponse ni aucun commit signés par la gateway : il lui faut relayer vers elle, donc `ADV-C-TLS` (ou un pair malveillant qui obtient un objet pour sa propre transaction, puis le présente à Orion). L'« obtient » est impossible et les mutations de P01/P04 sont masquées.

**Correction** : une convention unique (« les événements d'Orion sont ou ne sont pas émis pour les objets qu'un profil fait signer »), et `ADV-C-TLS` + `ADV-G-TLS` pour tout rejeu d'un objet d'un client honnête.

### I-3, ce qui reste (Important)
L'affirmation est corrigée (R-03, réfutation de P04, note RPL-08). Les trois traces contredisent bien P04 sous MUT-02 :
- pair malveillant : requête désignant g1 sur le challenge de g2, acceptée, `tgt ≠ ident(g2)` ;
- rotation : Orion honnête visant une feuille PQ non servie, acceptée (suppose la rotation modélisée ; aucune `-Enn` ne l'atteint) ;
- relais `ADV-G-TLS` + `ADV-C-TLS` : valide.

P03 et P08 restent établies dans les trois. Mais l'atteignabilité demandée, **`FRA-02-E04` (l. 2459), n'atteint pas le relais** : `g2` n'apparaît que dans `g1 ≠ g2`, lié à aucun événement, et `s2` n'est pas distinct de `s0`. Une requête honnête vers g1 refusée pour n'importe quel motif, avec une injection quelconque, la satisfait. **Correction** : `ChallengeIssued(g2,s2,c2,b,p)`, `s0 ≠ s2`, étage du refus nommé.

## 2. Casse nouvelle dans le diff

### C-1. Critique : deux atteignabilités sont impossibles dans un modèle fidèle
`RequestRejected` (events.yaml) : « la connexion est fermée et le challenge détruit ».
- **`FRA-04-E02` (l. 2200)** : `RequestRejected(s')@l`, puis `RequestSent(s',t';c')@h` et `RequestAccepted(…,s',c',t')@o`, avec `l < h < o`. Cela contredit frontalement `FRA-01-P06`. C'est la **seule** atteignabilité de `FRA-04-P04`, qui n'a donc plus de non-vacuité.
- **`FRA-01-E03` (l. 651)** : `RequestRejected(s,protocol)@j`, puis `RequestReceived(s,t)@r` avec `j < r`, sur la connexion fermée. Seule atteignabilité de `FRA-01-P03` et `P06`.

**Correction** : E02 : l'ancienne requête est refusée sur `s'`, la nouvelle est envoyée et acceptée sur une troisième connexion `s''`. E03 : s'arrêter à l'injection après le refus (sans `RequestReceived`), ou le prendre comme trame déjà en vol et le dire.

### N-1. Important : `FRA-04-P04` et `FRA-03-P02` sont fausses sous leur profil déclaré
- `FRA-04-P04` (l. 2079-2113) exige `RequestSent` pour **toute** acceptation, profil `ADV-PEER`.
- `FRA-03-P02` (l. 1462-1495) exige `ConfirmationSent` pour **toute** `ConfirmationAccepted`, profil `ADV-PEER`.

Un pair admis malveillant signe avec ses propres clés et négocie sans aucun Orion honnête. `HYP-02` (« clé ML-DSA du client non divulguée ») ne l'exclut pas : c'est sa clé. Contre-exemple immédiat dans le modèle fidèle. Même racine que I-2 point 1, mais ici la propriété est fausse et non vide.
**Correction** : garder `p` honnête (prédicat explicite) dans les énoncés qui exigent un événement d'Orion.
Ce défaut était latent à la ronde 0 ; je l'avais manqué en approuvant R-05. La déclaration des profils le rend explicite.

### N-2. Important : `FRA-02-P09` est fausse dès qu'une seconde requête arrive, et son vocabulaire d'étage contredit `FRA-01-E02`
- `∀ r < i` (l. 2382) : seconde copie reçue en `r2` sur la même connexion (RPL-01/02, portée de P01), refusée à l'attente de confirmation (étage ≠ `challenge`) : aucune consommation dans `[r2, i)`. La portée « une requête reçue » n'est pas dans la formule, et le modèle de `TAM-FRA-02` en a deux.
- P09 dit que le refus d'un challenge expiré porte `challenge` ; `FRA-01-E02` (l. 601) lui donne `timeout`. Sous `timeout`, P09 exige une consommation qui n'a pas lieu ; sous `challenge`, E02 est inatteignable.

**Correction** : quantifier sur la première `RequestReceived` de `s` ; fixer une liste d'étages unique.

### N-3. Important : second conjoint de `FRA-04-P02` faux avec un délai non nul (l. 1954)
`RequestChecksPassed ⇒ fresh(ts(t), wall(r))` compare à l'heure de **réception**, alors que le contrôle lit l'horloge après. Avec `ts = wall(r) + 31` et une seconde de délai, le contrôle réussit et `fresh(ts, wall(r))` est faux. `FRA-04-P03` suppose « pas de saut », pas « délai nul ». De plus `ts(t)` n'est pas une fonction : `t` est choisi par l'émetteur et peut porter deux horodatages.
**Correction** : `ClockRead(gateway,wall,now,freshness_of_t)` et `ts` pris dans `req`.

### Mineurs
- `FRA-02-P03` : la mutation « table partagée » annonce P03 **et** P08 contredites (l. 887-949). Selon que le `c` du fait muté est le challenge de `s` ou celui consommé, une seule des deux tombe. Fixer `c`.
- `FRA-03-E02` : la trace dit que la confirmation de t1 « est refusée dans la transaction t2 », puis t2 est acceptée ; un refus annule la transaction et l'énoncé ne porte aucun refus. Dire sur quelle connexion l'injection tombe.

## 3. Décisions SG-7

| Révision | Décision |
| --- | --- |
| R-01 (étendue) | **Approuvée**. |
| R-02 (réécrite) | **Approuvée** : `c`/`chal(req)` et table des arguments conformes. La convention d'émission des événements d'Orion reste à ajouter (I-2, N-1). |
| R-03 (réécrite) | **Approuvée** : observable et condition de compromission exacts. L'atteignabilité relais reste à corriger (I-3). |
| R-04 | **Approuvée** (inchangée). |
| R-05 (modifiée) | **Refusée** : P04 fausse sous `ADV-PEER` (N-1). |
| R-06 | **Approuvée** (inchangée). |
| R-07 (nouvelle) | **Refusée en partie** : (a) approuvé ; (b) approuvé ; (c) refusé, étages `challenge`/`timeout` incohérents (N-2) ; (d) `ident`, `chal`, `fresh`, `wall`, `τ` approuvés, `ts(t)` refusé (N-3) ; (e) forme fonction approuvée, second conjoint refusé (N-3). |
| RPL-09 en limite de FRA-02 | **Approuvée**. |

## 4. Atteignabilités sous le profil nommé

| Fiche | Résultat |
| --- | --- |
| E01 (FRA-01, 02, 03) | atteignables, adversaire inactif |
| FRA-01-E02 | atteignable si l'étage du refus est un nom libre ; conflit avec P09 |
| FRA-01-E03 | **inatteignable** (C-1) |
| FRA-01-E04, E05 | atteignables |
| FRA-02-E02 | dépend de la convention `RequestSent` (I-2) |
| FRA-02-E03, E05 | atteignables |
| FRA-02-E04 | atteignable, mais sans atteindre le relais (I-3) |
| FRA-03-E02 | atteignable si l'injection ne tombe pas dans la transaction t2 |
| FRA-04-E01, E03 | atteignables |
| FRA-04-E02 | **inatteignable** (C-1) |

## 5. Lemmes `TAM-FRA-02`
- **P01** : `All … ChallengeConsumed(s,c,t)@i & ChallengeConsumed(s,c,t2)@j ==> #i=#j & t=t2`. Écrivable, aucune question.
- **P02** : unicité sur `(g,c)`, `c` = challenge de la connexion. Écrivable, aucune question.
- **P03** : `RequestAccepted(g,p,s,c,…)@i ==> Ex b #j. ChallengeIssued(g,s,c,b,p)@j & j<i`. Écrivable, aucune question.
- **P08** : avec `req` terme apparié, `RequestAccepted(…,c,…,req)@i ==> chal(req)=c`. Écrivable ; non-vacuité sous mutation obtenue par un pair malveillant.
- **Questions encore ouvertes** pour le pilote : l'envoi d'un pair corrompu émet-il `RequestSent` (P07, E02) ; quel étage porte chaque refus et comment P09 traite une seconde trame (N-2) ; comment l'adversaire obtient la requête d'un client honnête pour P07.

## 6. Observations hors périmètre
- Les règles X-17 et X-18 sont optionnelles (actives seulement si le registre déclare les champs) : un autre lot PROP passe sans elles. Le producteur le dit.
- `events.yaml` n'énumère pas les valeurs de `stage` de `RequestRejected` : chaque lot PROP inventera les siennes.

## Contrôles et non vérifié
- `check_props.py` : `elementary=27 reachability=15 replay_cases=23`, 67 cas invalides, `errors: 0`. Arbre propre.
- Non rejoués : les 75 mutants, `check-all.sh`, aucun modèle ni test Rust.
- Diff de `check_props.py` et `invalid-cases.yaml` : non relu ligne à ligne.
- `prop-ide/` ignoré.
