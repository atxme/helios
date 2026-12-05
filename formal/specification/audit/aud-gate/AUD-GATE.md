---
task: AUD-GATE
batch: B10
repo_sha: 2ae1f28a   # tête de campagne à l'ouverture de B10 ; sources normatives inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - {path: formal/specification/audit/aud-09/AUD-09.md, git_blob_or_sha256: produit par ce batch}
  - {path: formal/specification/audit/aud-09/balance.yaml, git_blob_or_sha256: produit par ce batch}
  - {path: formal/specification/audit/aud-03/AUD-03.md, git_blob_or_sha256: d5ad4a290bc19fb7d9698d85a8b9f5a92e7b6f05}
  - {path: formal/specification/audit/aud-04/conflicts.yaml, git_blob_or_sha256: 94054e002a946748de42767f1285fec05076e031}
  - {path: formal/specification/audit/aud-05/ambiguities.yaml, git_blob_or_sha256: 5b04d5c2cf1d707c4ddf4f2e7849c88b3484fd9c}
  - {path: formal/specification/audit/aud-06/implicit.yaml, git_blob_or_sha256: 704ce0077821fe532441c4fab07bf5e19853b3b1}
  - {path: formal/specification/audit/aud-07/AUD-07.md, git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d}
  - {path: formal/specification/audit/aud-08/AUD-08-gateway.md, git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2}
  - {path: formal/specification/audit/aud-08/AUD-08-orion.md, git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871}
  - {path: formal/governance/gov-review/ARBITRAGE-B01.md, git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01}
  - {path: formal/governance/DECISIONS.md, git_blob_or_sha256: d868d6ec1fa65be263d2b5721d3f7e5a6f41f7e7}
  - {path: formal/governance/OPEN-QUESTIONS.md, git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf}
tool:
  name: python3 + PyYAML
  version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-gate/check_gate.py
bounds: n/a (arbitrage par lecture ; aucun outil de preuve, aucun build)
verdict: ouverte
limits: >-
  Arbitrage du coordinateur sur les registres acceptés, sans relecture du contrat, de l'ADR-005, de
  ROTATION-CERTIFICATS.md ni du Rust : chaque décision s'appuie sur la justification, les options et les
  lectures écrites par les producteurs d'AUD-04 à AUD-08. Les 38 contradictions apparentes, les 96
  ambiguïtés non bloquantes et les écarts du code ne sont pas arbitrés un à un. Le contrôle mécanique
  garantit la complétude et les références, pas la justesse d'une décision. Aucune obligation n'est instruite.
reviewer: relecteur Sonnet indépendant de B10 (REVIEW-B10.md)
artifacts: n/a (aucun artefact hors Git)
---

# AUD-GATE / B10 : arbitrage du référentiel audité

Ce jalon fixe, pour la suite de la campagne, comment lire les points que
l'audit a laissés sans arbitrage : 20 contradictions réelles ou incertaines,
5 ambiguïtés bloquantes, 9 questions proposées, 33 exigences implicites et
le profil d'adversaire d'`IMP-04`. Il publie un statut du référentiel par
bloc. Il ne rend **aucun verdict** sur une obligation du protocole et ne
modifie aucune source normative.

Fichiers : ce document, [`gate.yaml`](gate.yaml) (décisions, lisible par
machine, fait foi en cas d'écart) et [`check_gate.py`](check_gate.py). Le
bilan qui précède est [AUD-09](../aud-09/AUD-09.md).

## 1. Règles d'arbitrage

| Règle | Énoncé |
| --- | --- |
| R-G1 | Une lecture de travail sert à modéliser. Elle ne corrige pas le texte et reste nommée dans tout résultat qui en dépend. La lecture écartée reste visible. |
| R-G2 | Quand deux lectures diffèrent par ce qu'elles accordent à l'adversaire ou au backend, la plus permissive est instruite d'abord. Un contre-exemple obtenu sous elle se rapporte « contredite dans le modèle » avec sa portée (`DEC-11`). Les lectures restreintes sont ensuite des contrats nommés. |
| R-G3 | Un choix qui se réduit à un paramètre ou à un ordre est laissé libre dans le modèle. |
| R-G4 | Entre amendements de l'ADR-005, le plus récent fait foi ; une disposition du corps v4 n'est en vigueur que si un amendement la nomme (AUD-02). Entre un amendement daté du préambule du contrat et son corps, aucune règle n'est écrite : la date seule ne tranche pas. |
| R-G5 | Le Rust renseigne, il ne tranche pas une lecture normative. Un écart qui change un événement ou un ordre est porté par une variante « implémentation ». |
| R-G6 | Une hypothèse ne peut pas imposer le résultat recherché. Aucune exigence implicite n'est déchargée par ce jalon. |

Ces règles sont enregistrées comme `DEC-16` au
[journal](../../../governance/DECISIONS.md).

## 2. Contradictions

Modes : `retenue` (une lecture de travail), `variantes` (plusieurs lectures
instruites et nommées), `sans-effet` (aucune propriété n'en dépend). Les
lettres renvoient aux options de `conflicts.yaml`. Le motif de chaque
décision est dans `gate.yaml`.

| ID | Statut | Mode | Lecture(s) | Instruite d’abord | Questions laissées ouvertes |
| --- | --- | --- | --- | --- | --- |
| `CT-01` | réelle | retenue | A | A | `Q-02` |
| `CT-02` | incertaine | variantes | A, B | A | `Q-02` |
| `CT-04` | réelle | retenue | A | A | `Q-06`, `Q-09` |
| `CT-12` | incertaine | variantes | A, B | A | `Q-08`, `Q-13` |
| `CT-18` | incertaine | retenue | A | A | `Q-08` |
| `CT-19` | incertaine | variantes | C, A | C | `Q-03`, `Q-08`, `Q-12` |
| `CT-21` | réelle | retenue | C | C | `Q-08` |
| `CT-22` | incertaine | variantes | C | C | `Q-07`, `Q-15` |
| `CT-26` | incertaine | retenue | A | A | `Q-07` |
| `CT-27` | incertaine | retenue | A | A | `Q-07` |
| `CT-33` | incertaine | variantes | A, B | A | `Q-02` |
| `CT-36` | réelle | variantes | C | C | `Q-04` |
| `CT-37` | incertaine | variantes | B, A | B | `Q-04` |
| `CT-40` | incertaine | sans-effet | B | B | aucune |
| `CT-41` | réelle | sans-effet | A | A | `Q-09` |
| `CT-42` | réelle | retenue | A | A | `Q-17` |
| `CT-44` | incertaine | retenue | A | A | `Q-03`, `Q-15` |
| `CT-52` | incertaine | retenue | A | A | `Q-06` |
| `CT-55` | incertaine | variantes | A, B | A | `Q-07`, `Q-08` |
| `CT-56` | incertaine | variantes | C | C | `Q-04` |

Points saillants.

- **Reprises et budgets (`CT-01`, `CT-02`, `CT-33`).** Onze secondes
  remplacent deux secondes : le §12.5 le dit lui-même et le repos de dix
  secondes rend l'autre valeur inapplicable. La répartition entre « trois
  tentatives » et le calendrier 1-2-4-8-15 minutes n'est écrite nulle part :
  la partition par événement est instruite d'abord, la politique unique en
  variante. Pour la réparation après redémarrage, la lecture B rend la
  réparation non satisfaisable ; ce résultat est à rapporter s'il est obtenu.
- **Observables (`CT-36`, `CT-37`, `CT-56`).** Le contrat donne deux codes
  pour un même refus. `OBS-01` et `OBS-02` sont instruites sous chaque
  affectation. Pour le `500` du `release`, la lecture où il distingue un
  retrait effectif d'un no-op passe d'abord.
- **Rollback (`CT-12`).** Le « si, et seulement si » est scindé : suffisance
  et nécessité sont deux propriétés élémentaires.
- **`static_psk` (`CT-19`).** Le plancher par pair est un paramètre. Le seul
  chemin écrit vers ce mode pour un pair v5 est l'abaissement local du
  plancher, hors protocole : c'est une précondition nommée des exécutions
  `static_psk`, et la part admission de ce mode reste ouverte.
- **Révocation (`CT-55`) et redémarrage (`CT-27`).** Le modèle porte
  l'intervalle entre le retrait du plan de données et le passage du slot en
  `revoked`, et un redémarrage à instant libre.

## 3. Ambiguïtés bloquantes

Pour chacune, les lectures de `ambiguities.yaml` sont réparties : la lecture
permissive est instruite d'abord, le référent est ce que les énoncés de
propriété visent, la lecture d'implémentation est ce qu'AUD-08 lit dans le
Rust. Aucune lecture n'est supprimée.

| ID | Permissive | Référent des énoncés | Implémentation lue | Autres variantes | Question |
| --- | --- | --- | --- | --- | --- |
| `AMB-01` | L1, L5 | L2 | L3 | L4, L6 | `Q-01` |
| `AMB-02` | L1, L5 | L2 | L1 | L3, L4 | `Q-01` |
| `AMB-03` | L3 | L2 | L3 | L1 | `Q-01` |
| `AMB-30` | L2 | L2 | L1 | L3 | `Q-08` |
| `AMB-41` | L2 | L1 | n/a | L3, L4 | `Q-03` |

Conséquences pour `SPEC-EVENTS` (B11) et `SPEC-INTERFACES` (B13).

- **Cinq événements côté gateway** autour de la pose : lecture de référence,
  appel de pose, effet réel sur le plan de données, acquittement, et, côté
  Orion, pose du profil, sans ordre supposé entre les deux bouts.
- **Quatre événements par handshake** : début, achèvement, publication par
  le backend, lecture par Helios.
- **Trois contrats d'observation nommés pour `IFC-04`** : permissif (toute
  publication d'une valeur non nulle différente fait progresser la
  séquence, retard de publication non borné, réinscription comprise),
  strict (seule une valeur brute strictement supérieure compte, handshake
  commencé après l'effet réel), implémentation (comparaison de deux valeurs
  lues à la demande).
- **`ETAT-03` reste une propriété à établir.** Un contre-exemple est attendu
  sous le contrat permissif et doit être rapporté. Le contenu candidat de
  `H-ETAT03-<backend>-<mode>` vient d'`IMP-01`, `IMP-02` et `HYP-09` ; sa
  non-équivalence avec `ETAT-03` reste à contrôler à B15 et B16 (`DEC-12`).
- **Durabilité** : l'événement est l'appel de synchronisation, la durabilité
  réelle une hypothèse de stockage. Trois classes de panne : arrêt du
  processus, coupure de courant, restauration d'un instantané.
- **Revendication post-quantique** : grille par objet et par mode. Le secret
  du PSK `ml_kem` s'énonce en symbolique ; clés de transport et trafic
  capturé relèvent de la composition et restent ouverts sans relecteur
  spécialisé. Aucune revendication post-quantique en `static_psk`.

Les 96 autres ambiguïtés ne sont pas arbitrées une à une. Chaque lot aval lit
celles de son périmètre (champ `lots` du registre) et applique R-G2 et R-G3.

## 4. Questions

`Q-10` à `Q-18`, proposées par AUD-05, sont **ouvertes**. `Q-13`, jugée
hétérogène par la revue, est gardée sous un seul identifiant et découpée en
trois parts : (a) rollback et commit, (b) sérialisation et ordre, (c)
numérotation et vocabulaire. Une question nouvelle est ouverte :

- **`Q-19`** : où se trouve la liste des clés retirées que consulte la
  réadmission (`IMP-36`). C'est une décision d'architecture du produit, hors
  délégation du coordinateur. `ENR-05` est instruite avec et sans
  l'hypothèse que le composant d'admission connaît ces clés.

`Q-01` à `Q-09` restent ouvertes. Ce jalon en réduit la portée sans en clore
aucune : `Q-01` par les événements et contrats du §3, `Q-02` par `CT-01`,
`CT-02`, `CT-33`, `Q-03` par la grille d'`AMB-41`, `Q-04` par `CT-36`,
`CT-37`, `CT-56`, `Q-05` par la séparation de `ChallengeConsumed` et
`RequestAccepted` (`D-10`), `Q-07` par `CT-26`, `CT-27`, `CT-55`, `Q-08`
par `AMB-30`.

## 5. Profil d'adversaire

- **`IMP-04` : admis.** Le profil « clés TLS et ML-DSA du client et PSK
  statique divulgués, clé privée WireGuard non divulguée » entre dans
  `SPEC-ADVERSARY` : les divulgations sont indépendantes. En `static_psk`,
  `ETAT-03` n'énonce que la fraîcheur de l'observation, pas l'appartenance
  (`DEC-12`). La phrase « ni la committer ni relever le plancher »
  (C-13-93) est instruite par mode ; un contre-exemple en `static_psk` est
  attendu et se rapporte comme limite de portée de la revendication.
- **`REN-27` : proposition.** La disponibilité du tunnel existant face aux
  poses candidates d'une identité sans clé WireGuard n'est pas revendiquée
  par le contrat (C-17.3-01). Elle devient la proposition P-07 d'AUD-09.

## 6. Exigences implicites

Dispositions : `ifc` (candidat de clause pour `SPEC-INTERFACES`),
`hypothese` (candidat pour `SPEC-HYPOTHESES`), `propriete` (candidat pour
`PROP-*`), `limite`, `variante` (laissé libre dans les modèles), `question`.
Un candidat n'est pas adopté : le lot destinataire le formule, son relecteur
l'approuve (`DEC-13`).

| ID | Disposition | Vers | Note |
| --- | --- | --- | --- |
| `IMP-01` | ifc | `SPEC-INTERFACES`, `PROP-ETAT` | Contenu candidat de H-ETAT03, clause IFC-04. Jamais déchargée sans cible ; son retrait doit donner le contre-exemple. |
| `IMP-02` | ifc | `SPEC-INTERFACES`, `PROP-ETAT` | Même traitement qu'IMP-01 : provenance et monotonie de l'observation. |
| `IMP-03` | hypothese | `SPEC-HYPOTHESES` | Hypothèse de non-vacuité par backend ; mesure requise sur cible. |
| `IMP-04` | limite | `SPEC-ADVERSARY`, `PROP-ETAT` | Voir ADV-IMP-04. |
| `IMP-05` | propriete | `PROP-ETAT`, `SPEC-INTERFACES` | Non-interférence entre pairs prouvée dans le modèle ; la part backend est une clause d'interface. |
| `IMP-06` | hypothese | `SPEC-HYPOTHESES` | Cadence de rekey par backend ; marge peut-être nulle (réserve de revue). |
| `IMP-08` | ifc | `SPEC-INTERFACES` | Plan de données et routage en échec partiel. |
| `IMP-09` | hypothese | `SPEC-HYPOTHESES` | Portée par CMP-03 ; revue spécialisée requise (DEC-13). |
| `IMP-10` | hypothese | `SPEC-HYPOTHESES` | Liaison ML-KEM précisée par CMP-02. |
| `IMP-11` | ifc | `SPEC-INTERFACES` | Épinglage du socket par plateforme ; reçoit aussi le renvoi REN-26 (règle de pare-feu). |
| `IMP-12` | variante | `SPEC-STATE` | Le PSK du noyau survit ou non à l'arrêt du processus : les deux cas dans TLA-07. |
| `IMP-13` | propriete | `PROP-ETAT` | À prouver avec plusieurs écrivains ; ne devient pas une hypothèse, elle imposerait ETAT-09. |
| `IMP-14` | ifc | `SPEC-INTERFACES` | Ordre de livraison des écritures backend ; son retrait doit donner le contre-exemple (AUD-08 D-27). |
| `IMP-15` | ifc | `SPEC-INTERFACES` | Atomicité de sync_peers et signalement de l'échec de restauration (AUD-08 D-26). |
| `IMP-16` | variante | `SPEC-INTERFACES` | Instant de lecture libre sous l'IFC-02 permissif (AUD-07 ND-07) ; Q-07 reste ouverte. |
| `IMP-17` | variante | `SPEC-INTERFACES` | État du profil lu par Orion laissé libre (AUD-07 ND-16) ; le Rust lit un instantané (D-12, D-42). |
| `IMP-19` | propriete | `SPEC-STATE`, `PROP-VIE` | Invariant d'état d'Orion. |
| `IMP-20` | hypothese | `SPEC-HYPOTHESES` | Durabilité du magasin de profils d'Orion. |
| `IMP-21` | propriete | `PROP-CLE` | Non-dégradation au rechargement. |
| `IMP-23` | hypothese | `SPEC-HYPOTHESES` | Contrainte de paramètres vérifiable par TIM-02. |
| `IMP-24` | limite | `SPEC-HYPOTHESES` | Limite d'exploitation documentée. |
| `IMP-25` | variante | `PROP-VIE` | Comptage ou non d'un refus tombé dans le repos : paramètre de TIM-08. |
| `IMP-26` | hypothese | `SPEC-HYPOTHESES` | HYP-19 précisée par clé ; audit RUST-09. |
| `IMP-27` | ifc | `SPEC-INTERFACES` | Interface TPM. |
| `IMP-28` | ifc | `SPEC-INTERFACES` | Interface de stockage protégé de l'OS. |
| `IMP-29` | propriete | `PROP-CLE` | Propriété d'audit sur les secrets non listés au §16. |
| `IMP-30` | hypothese | `SPEC-HYPOTHESES` | Écrivain unique : hypothèse d'exploitation nommée ; TLA-02 avec et sans. |
| `IMP-31` | ifc | `SPEC-INTERFACES` | Clause IFC-05 de durabilité du plancher. |
| `IMP-32` | ifc | `SPEC-INTERFACES` | Sémantique de remplacement de sync_peers au démarrage. |
| `IMP-33` | hypothese | `SPEC-HYPOTHESES` | HYP-04 étendue aux duplications d'état, ou limite. |
| `IMP-34` | ifc | `SPEC-INTERFACES` | Effectivité de Retry et des limites QUIC. |
| `IMP-35` | ifc | `SPEC-INTERFACES` | Paramètres effectifs de la pile TLS. |
| `IMP-36` | question | `PROP-ENR` | Question Q-19. |

Les quatre exigences « nécessaires » : `IMP-01` et `IMP-02` sont le contenu
candidat de `H-ETAT03`, jamais déchargé sans mesure sur cible ; `IMP-13`
reste une propriété à prouver, car en faire une hypothèse imposerait
`ETAT-09` ; `IMP-14` est une clause d'interface dont le retrait doit donner
un contre-exemple.

## 7. Écarts du code

Les 54 écarts d'AUD-08 restent des constats de lecture. Aucun n'est arbitré
comme défaut et aucune correction n'est proposée ici. `gate.yaml`
(`rust_divergences`) liste ceux qui changent un événement ou un ordre et
les lots qui portent la variante « implémentation » : preuve de handshake
(`D-01`, `D-03`, `D-21`, `D-33`, `D-34`), génération au commit (`D-05`),
consommation du challenge (`D-10`), annulation après signature (`D-06`,
`D-25`), restauration échouée et génération tardive (`D-26`, `D-27`),
révocation paresseuse (`D-17`), fermeture et réinscription côté Orion
(`D-32`, `D-39`), absences côté Orion (`D-36`, `D-37`), feuille gateway
unique (`D-42`), unicité des empreintes (`D-44`, `D-49`), chemin hérité
(`D-48`, `D-54`), clé ML-KEM tenue (`D-50`).

## 8. Statut du référentiel par bloc

Le statut porte sur le référentiel audité, pas sur les obligations. Les
décomptes viennent de `balance.yaml`.

| Bloc | Utilisable | Conditionnel | Ouvert |
| --- | --- | --- | --- |
| `AUT` | Liaisons signées de la requête et de la réponse, sous réserve de K-02. | `AUT-02`, selon la lecture de « relier aux messages précédents ». | `AUT-03`, pour la part liée à la preuve de handshake. |
| `CLE` | Dérivation et séparation des domaines, pour le secret symbolique. | `CLE-03`, selon la portée de `static_psk`. | Objet protégé par la revendication post-quantique ; composition. |
| `ENR` | `ENR-07` ; liaisons de l'invitation et du document. | Geste d'admission abstrait ; transition de rotation, deux profils. | `ENR-04`, pour le modèle de panne. |
| `ETAT` | Concurrence par pair et priorité de `peer remove`, lecture à deux niveaux. | Rollback, point de non-retour, épuisement de génération. | `ETAT-02`, `ETAT-03` (pose, observation) ; `ETAT-04`, `ETAT-08`, `ETAT-09` (durabilité). |
| `FIL` | Formats, contrôles d'entrée, délais signés. | Code public des refus de forme ; ordre de l'horodatage. | Rien. |
| `FRA` | Challenge, anti-rejeu, liaison à la transaction. | Points de trace du challenge ; horloges de référence. | Rien. |
| `IDE` | Résolution de l'identité par mTLS, sous réserve de K-01. | Points de réévaluation de la confiance ; unicité des empreintes ; rotation lue en partie. | Rien au sens des ambiguïtés bloquantes. |
| `OBS` | Bornes d'admission, pour leur part de modèle. | Observables des rejets et du `release`. | Composantes de nature Cible. |
| `VIE` | Causes de retrait du PSK selon le §12.2. | Reprises et budgets ; seuils et retrait effectif ; délais de phase. | `VIE-06`, pour la part liée à l'observation de handshake. |

Frontière Astra (AUD-07) : conditionnelle à la lecture complète de
ROTATION-CERTIFICATS.md par les lots qui la consomment. Composition
(`CMP-01`) : ouverte tant que la revue spécialisée manque. Carte du code
(AUD-08) : utilisable comme carte de lecture, jamais comme conformité.

**Effet sur les batches suivants.** B11 à B13 peuvent s'ouvrir : ils
consomment les événements et contrats du §3, les dispositions du §6 et les
variantes du §2. Aucun verdict n'est possible sur un périmètre ouvert avant
`PROP-SCHEMA` (B14), comme le fixe l'arbitrage B01.

## 9. Suites

- Les corrections du champ `obligations` de l'index proposées par AUD-03 §8
  ne sont pas appliquées à l'index. `coverage.yaml` fait foi pour le
  rattachement clause-obligation ; `NORMATIVE-COVERAGE.md` reçoit les
  rattachements retenus du §17.1.
- Les réserves ouvertes des revues B05 à B09 ne sont pas levées.
- Les liens `ct_links` d'AUD-05 sont à régénérer si `conflicts.yaml` change.
- Le résidu de renvois entre AUD-05 et AUD-06 est consigné (`REN-26` vers
  `IMP-11` et `EXP-09`, `REN-27` vers P-07).

## 10. Ce qui n'a pas été fait

- Aucune relecture des sources normatives ni du Rust pour arbitrer.
- Les 38 contradictions apparentes ne sont pas rouvertes.
- Les ambiguïtés structurantes ne reçoivent pas de lecture de travail.
- Aucune proposition de correction du contrat ou du code n'est rédigée.
- Aucune obligation n'est instruite.

## 11. Commande

```text
$ python3 formal/specification/audit/aud-gate/check_gate.py
contradictions decided: 20 {'retenue': 9, 'sans-effet': 2, 'variantes': 9}
blocking ambiguities decided: 5
questions opened: 10
implicit dispositions: 33 {'hypothese': 9, 'ifc': 12, 'limite': 2, 'propriete': 5, 'question': 1, 'variante': 4}
rust divergence groups: 12; blocks: 9
errors: 0
```
