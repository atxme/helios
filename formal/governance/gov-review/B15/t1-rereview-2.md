# B15 tâche 1, PROP-FRA : re-relecture ciblée, ronde 2

Objet : `7581be56` (base `c169f911`). Lecture seule. Lignes citées : `formal/properties/prop-fra/prop-fra.yaml` (registre), sauf mention. Le diff contient aussi `prop-ide/` : ignoré.

## Verdict
**Conformité ✅. Qualité : approuvé avec réserves.** Plus de Critique ni d'Important ouvert.
Total ouvert : **Critique 0, Important 0, Mineur 5** (3 hérités déclarés acceptables, 2 nouveaux).

## 1. Constats ouverts de la ronde 1
| Constat | Verdict | Preuve |
| --- | --- | --- |
| C-1 `FRA-04-E02` | ADDRESSED | la requête retenue est refusée sur `s'` (étage `challenge`), la nouvelle est acceptée sur `s''` (`ChallengeIssued(g,s'',c'',b,p)`, `s' ≠ s''`). La trace compte 3 connexions, aucune acceptation après refus sur la même. Contrôlé : P06 vraie sur la trace ; `s3→s2` (faute de la ronde 1) rend P06 **fausse**. |
| C-1 `FRA-01-E03` | ADDRESSED | s'arrête à l'injection après le refus (`protocol`), sans `RequestReceived` ; l'antécédent de P06 (refus puis acceptation) est porté par la nouvelle `FRA-01-E06` (refus sur `s` après acceptation), dont la trace est vérifiée. |
| N-1 | ADDRESSED | `FRA-04-P04` : `… ∧ honnete(p) ⇒ …` ; `FRA-03-P02` : `honnete(p) ⇒ ∃ ConfirmationSent`. Recalcul : P02 sans `ConfirmationSent` est fausse avec `p1` honnête, vraie sans honnête ; P04 de même gardée. X-19 contrôle la garde. |
| N-2 | ADDRESSED | `FRA-02-P09` : première `RequestReceived` de `s` (`∄ … r' < r`), étage `challenge` exempté ; liste fermée de 16 étages, citations contrôlées mot à mot (X-20). Recalcul : seconde requête refusée (étage `confirmation`) dans `FRA-01-E06` : P09 vraie ; consommation déplacée en fin de trace : P09 **fausse**. `FRA-01-E02` utilise `challenge` pour le challenge expiré, cohérent. |
| N-3 | ADDRESSED | `FRA-04-P02`/`P03` lisent `ClockRead(gateway,wall,now,freshness(s))` entre réception et contrôle, `ts_of(req)` ; `RequestReceived` gagne `req` (R-02). Recalcul : horloge à 1100 pour `ts` 1000 : P01, P02 et P03 sont toutes **fausses** sur la trace d'acceptation périmée. |
| I-2 reste (P07, E02 sans `RequestSent`) | ADDRESSED | `FRA-02-P07` : « même `req` accepté deux fois ⇒ même instant », sans `RequestSent` ; `FRA-02-E02` sans `RequestSent`, accessible à `ADV-PEER`. Le cas du client honnête est porté par P08 et `FRA-04-P04`. |
| I-2 reste (rejeu d'objets de client honnête) | ADDRESSED | `FRA-03-P01`/`P04` : `ADV-G-TLS` + `ADV-C-TLS` (relais) ; `PT-RELAY-03` les cible (X-25). |
| I-3 reste (`FRA-02-E04`) | ADDRESSED | `ChallengeIssued(g2,s2,c2,…)`, `g1 ≠ g2`, `s0 ≠ s2`, `tgt = ident(g1)`, `ChallengeConsumed`, refus à l'étage `target`. L'énoncé atteint bien le relais (INV-70 : l'évaluateur le montre). |
| Mineur MUT P03 | ADDRESSED | la mutation « table partagée » annonce P03 seule ; `c` d'un fait gateway = challenge consommé = `chal(req)`, donc P08 reste établie. |
| Mineur `FRA-03-E02` | ADDRESSED | l'injection tombe sur une 3e connexion (refus `protocol`), `t2` aboutit avec `RequestAccepted`, `SlotReserved`, `ConfirmationReceived` ; INV-69 le contrôle. |
| Mineur 5 | ADDRESSED | `FRA-01-E03` impose la seconde demande (ligne 3 de sa trace) ; limite 7 pour `E05`. |
| Mineur 8 | ADDRESSED | X-22 (citations marquées « paraphrase : » ou retrouvées mot à mot) et X-17 ; INV-75, INV-90. Rejoué : `check_props.py` → `errors: 0`, 94 cas invalides. |

## 2. Casse nouvelle dans le diff
Aucun Critique, aucun Important.

**Mineur M-1** : le rapport signale la rotation de feuille PQ sans `-Enn`, la restriction de `honnete(p)` et le caractère facultatif des règles dans les « limites de cette ronde » du **rapport** seulement. `limits` du registre (l. 0 à 12) ne les dit pas, alors que le `.md` est ce que les consommateurs lisent. À ajouter (4 phrases).

**Mineur M-2** : l'évaluateur retire le premier conjoint de `FRA-04-P02` (`eval_text`, `(∀ ts,now ∈ u64 …) ∧`) et n'évalue que le second. Le premier relève de `RUST-02` (Fonctions), mais la matrice « aucune case fausse » ne couvre pas la partie arithmétique. À dire dans la limite 10.

Aussi relevé, sans gravité : l'étage `confirmation` est utilisé pour une seconde trame de requête en attente de confirmation (`FRA-01-E06`), alors que sa citation (« la signature de confirmation échoue », §11.3) décrit un autre refus. Le code repli (`server.rs`, branche `_ =>` après lecture) justifie le nom, pas la citation.

## 3. L'évaluateur fini (X-23 à X-25)
- **Sémantique** : le texte du `statement` est tokenisé, analysé en arbre, évalué sur la trace (instants = rang dans la liste, `τ` = attribut `tau=` ou rang, `wall` = base + `τ`). L'évaluateur lit **le même texte** que le `.md` : aucune seconde copie. Priorité des opérateurs vérifiée (`∃ j. A ∧ B` dans une parenthèse ; `A ⇒ (honnete(p) ⇒ ∃…) ∧ (…)`), égalité de n-uplets d'événements, `∄` par parcours.
- **Cases recalculées à la main** : FRA-01-P06 × FRA-04-E02 : le seul refus est sur `s2`, la seule acceptation sur `s3` : vrai (vide). FRA-04-P04 : `chal(r3)=c3`, `ChallengeIssued(g1,s3,c3)` avant `RequestSent(o3,…;c3)` avant l'acceptation : vrai ; non honnête : vrai. FRA-03-P02 sous `ADV-PEER` : vrai sans honnête, faux sans `ConfirmationSent` si honnête. FRA-02-P09 avec seconde requête : la seconde `RequestReceived` n'est pas une antécédente (`∄ r' < r`), la première a sa consommation avant le refus : vrai. Toutes concordent avec la matrice.
- **Fautes de la ronde 1 redonnées** : acceptation sur la connexion refusée → P06 fausse ; confirmation sans émission avec honnête → P02 fausse ; consommation après les contrôles → P09 fausse ; horloge périmée → P01, P02, P03 fausses. Elles sont toutes détectées.
- **Limite de portée** : l'évaluateur détecte une contradiction sur une trace d'exemple, pas dans l'ensemble des traces permises. La non-vacuité d'une case « o » n'est pas exigée par X-25 (il suffit qu'une trace cible le couple). C'est cohérent avec le texte du rapport, qui le dit.

## 4. Les quatre points du rédacteur
- **(a) FRA-01-P07, FRA-02-P04, FRA-02-P05 sans trace de profil atteignant l'antécédent : acceptable en limite déclarée.** Leur antécédent n'est atteint que dans le modèle muté (acceptation après redémarrage d'un ancien challenge, `tgt ≠ ident(g)`, consommation après fermeture) ; le modèle non muté refuse. La non-vacuité est portée par `FRA-02-E01`, `E03`, `FRA-01-E04`. À inscrire dans `limits` (M-1).
- **(b) Rotation de feuille PQ sans `-Enn` : acceptable en limite**, à la condition que la réfutation reste conditionnelle (elle l'est : « avec la rotation modélisée »). La trace 2 ne doit pas être comptée pour la sensibilité de MUT-02. M-1.
- **(c) `honnete(p)` sous `ADV-PEER` : acceptable.** `meaning` (conventions) dit qu'un pair corrompu n'émet aucun événement d'Orion ; les énoncés sont quantifiés sur `p`, donc un autre pair honnête reste couvert. Seul le choix du pair contrôlé par fait de trace (`trace_facts.honest`) est libre : à dire en M-1.
- **(d) X-19 à X-25 facultatives : acceptable pour ce lot** (le registre déclare `conventions`, donc elles s'appliquent à lui ; PROP-IDE n'est pas casse). L'hôte doit décider s'il les rend obligatoires avant B16. Transmis à PROP-IDE (`transmitted`, dernier élément).

## 5. Observations hors diff (sans effet sur le verdict)
- `FRA-01-E02` : un challenge expiré est refusé sans `ChallengeConsumed` ; le code retire l'`Option` avant de comparer l'échéance (`server.rs:703-722`). Question de modèle pour `TAM-FRA-02`/`TIM-01`, non tranchée par le contrat.
- `events.yaml` n'énumère pas les étages de `RequestRejected` : la liste fermée du registre est locale à PROP-FRA (déjà transmise).
- Le test du client (`client.rs:258-262`) reste cité par le catalogue et PROP-SCHEMA (hors périmètre).

## Contrôles
`check_props.py` : `elementary=27 reachability=16 replay_cases=23`, 94 cas invalides, `errors: 0`. 6 évaluations ad hoc (copie sous `review-mut/`, supprimée). Arbre inchangé. Non rejoués : les 104 mutants, `check-all.sh`, le diff de `.md` ligne à ligne.
