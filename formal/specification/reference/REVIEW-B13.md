---
task: [SPEC-STATE corrections, SPEC-INTERFACES, SPEC-SEMANTICS]
batch: B13
reviewed_commit: d2c0fb1b
method: >-
  Relecteur distinct du producteur, lecture seule. Reproduction des six scripts check_*.py ; mutations sur un clone local
  hors dépôt (git clone --shared, jamais le worktree) ; relecture des clauses d'IFC-04 et d'IFC-02 en entier et d'au moins
  trois clauses de chaque autre contrat contre le contrat v5 à fced071d (§7.4, §11.2, §11.3, §12.1 à 12.5, §13 lus),
  contre AUD-08, AUD-07 §4 à §6, implicit.yaml, gate.yaml et hypotheses.yaml ; recalculs par script (transitions,
  écrivains, cases de la table). Aucun build, aucun outil de preuve, aucun réseau.
verdict: accepté avec réserves
verdict_premiere_passe: accepté sous corrections listées
---

# REVIEW-B13

Aucun P0. Six P1. Le verdict ne vaut pas verdict de modèle : les trois livrables restent « ouverte ».

## 1. Commandes et sorties

Les six scripts rendent `errors: 0`, code 0 (sorties relevées, identiques à celles de B11 et B12 pour les trois premiers).

```text
spec-events      events: 156 ... errors: 0
spec-adversary   capacités: 67  profils: 55 ... errors: 0
spec-hypotheses  hypothèses: 20  candidates: 21  fiches H-ETAT03: 4 ... errors: 0
spec-state       variables: 67 ... transitions: 94 by layer {'acquittement': 4, 'confiance': 11, 'effet_backend': 16, 'exogene': 5, 'logique': 50, 'stockage': 8} ... citations: 580  errors: 0
spec-interfaces  contracts: 11 ... clauses: 116 ... refused for circularity: 17 ... IMP directed to SPEC-INTERFACES: 15, carried by a clause: 15 ... citations: 247  errors: 0
spec-semantics   events: 156 of 156; tools: 5; cells: 780 of 780 ... transfer rules: 7  errors: 0
```

Les blocs « Sortie exacte du script » des trois `.md` sont identiques ligne à ligne à ces sorties. Les chiffres du `.md` concordent avec les YAML (780 cases = 373 + 338 + 69 ; 116 clauses = 50 + 31 + 16 + 11 + 8).

En-têtes : blobs d'`inputs` de SPEC-INTERFACES (31) et SPEC-SEMANTICS (22) conformes à `git rev-parse HEAD:<path>`. SPEC-STATE : 4 blobs périmés (DECISIONS, TASK-REGISTRY, OPEN-QUESTIONS, BATCHES), en-tête resté `batch: B11`, `repo_sha: cec8e22e` (voir P2-12).

`INTERFACE-CONTRACTS.md` et `MODEL-SEMANTICS.md` : `git diff --stat HEAD~3 HEAD` vide. Les propositions ne les modifient pas.

## 2. Mutations (copies hors dépôt ; chaque ligne = une mutation, détectée ou non)

### check_state.py (nouveaux contrôles N-01, N-02, N-03)

| Mutation | Résultat |
| --- | --- |
| `orion.receipt` ajouté à `TR-A04` (déclencheur non écrivain) | détectée |
| `orion.attempt_budget` + `orion.receipt` dans `TR-A04` | détectée (2) |
| effet de `TR-A12` copié mot pour mot dans `TR-A05b` | détectée |
| même copie + espace final | détectée (`strip`) |
| même copie, un mot changé (« Écrit » devient « Modifie ») | **non détectée** (égalité exacte) |
| `OrionDeclaredUp` ajouté aux `writers` de `orion.lifetime_clock`, variable écrite dans `TR-A04` | **non détectée** : le contrôle lit la liste `writers`, pas l'effet |
| `TR-A04` rattachée à `LIN-01` (atomicité affirmée, sans lien avec l'événement) | **non détectée** |
| `TR-D08` : garde + « La consommation est durable avant l'admission. » | **non détectée** (la phrase « n'est pas une garde » reste dans la garde) |
| `TR-D08` : garde réécrite « écrit sur disque et relu avant l'admission » | **non détectée** (limite lexicale, dite en §13) |
| `TR-D08` : garde nommant `InvitationConsumeDurable` | détectée |
| `TR-D08` : déclencheur `InvitationConsumeDurable` | détectée |
| `TR-D08` : événement lié `InvitationConsumeDurable` | détectée |
| événement lié inexistant ; LIN inexistant ; citation altérée | détectées |
| variable inexistante dans `variables_written` | détectée, puis **plantage** `KeyError` (code 1, pas de ligne `errors:`) |

### check_interfaces.py

| Mutation | Résultat |
| --- | --- |
| citation du contrat altérée ; citation AUD-07 altérée | détectées |
| événement, variable, HYP, lot, IMP inexistants | détectés (5/5) |
| test de circularité vide / effet du retrait vide | détectés |
| test de circularité ou effet du retrait « long mais creux » | **non détectés** (seuil de longueur) |
| clause « mesure sur cible requise » marquée satisfaite ; clause « écrite » marquée satisfaite | détectées |
| `IFC-04-permissive` rendu non premier (`order`/`first` échangés) | détectée |
| mêmes variantes permutées dans la liste, `order`/`first` inchangés | **non détectée** (sans importance : ordre porté par `order`) |
| énoncé circulaire : phrase exacte de C-11.2-18 ; r1 recopiée | détectés (regex) |
| énoncé circulaire reformulé (« provient d'un handshake mêlant le PSK du candidat… », « atteste que le pair a négocié avec la clé de la transaction courante… », « a nécessairement été fait avec le PSK candidat ») | **non détectés** |
| justification, mode, nature hors énumération ; énoncé vide | détectés |
| appartenance en `static_psk` avec le mot « appartenance » | détectée |
| appartenance en `static_psk` reformulée (« le handshake observé a été fait avec le PSK du candidat ») sur `IFC-04.c6` (modes `ml_kem`, `static_psk`) | **non détectée** |
| clause relayée d'AUD-07 relabelée « lecture du code » | détectée |
| « écrite dans le texte » sans aucune source | détectée |
| clause AUD-07 seule étiquetée « écrite dans le texte » (état réel du dépôt) | **acceptée** : le contrôle compte `file` comme « texte » (l. 311-313) |
| `IMP-27` retirée de `imp_directed` ; restriction `wgnt` retirée | détectées |

### check_semantics.py

| Mutation | Résultat |
| --- | --- |
| case `abstrait` sans condition ; `hors portée` sans motif ; valeur hors énumération ; case vide (clé absente ou `{}`) | détectées |
| `abstrait` ou `hors portée` là où la règle de portée dit `porté` (HandshakeStarted/tla, SecretDisclosed/tamarin, PowerLost/tla, ProcessStopped/tla, HandshakeCompleted/timed) | détectées (la règle de portée recalcule) |
| ligne d'événement supprimée ; événement inexistant | détectées |
| lot inexistant ; condition `SEM-C99` inconnue | détectés |
| condition d'un autre outil (`SEM-C06` sur une case `tla`) | détectée |
| case `abstrait` légitime, condition existante sans rapport (`SEM-C11` pour l'enrôlement) | **non détectée** |
| `SEM-C01` reformulée en résultat (« Établi : … ETAT-02 est vérifiée ») | **non détectée** |
| `SR-01` vidée (« un résultat peut taire le mode ») | **non détectée** |
| `SR-04`, `SR-01`, une règle NV, interdit de `TR-4` supprimés | détectés |

Le contrôle de portée est mécanique. Il ne dit pas ce qu'une abstraction fait perdre.

## 3. Réserves N-01 à N-03 de REVIEW-B11

| Réserve | État | Motif |
| --- | --- | --- |
| N-01 (P2) | **levée en partie** | Voir P1-5, P1-6, P2-11. Le contrôle ajouté (déclencheur non écrivain) détecte bien les 15 cas de départ. Mais « 0 qui écrivent au nom d'un événement lié » (§13) est faux au sens courant : 7 transitions écrivent une variable dont un événement lié est aussi écrivain (TR-S00, TR-OW01, TR-A08, TR-A11, TR-D09, TR-X01, TR-W09). Les scissions de TR-S10 et TR-S11 laissent une dépendance non écrite. |
| N-02 (P3) | **levée** | `TR-T02a` à `e`, `TR-T04a/b`, `TR-X02a/b/c`, `TR-S10/S11` ont chacune un effet propre (relu). Le contrôle est exact-égalité (mutation « un mot changé » non détectée). |
| N-03 (P3) | **levée en partie** | Le contrôle refuse les noms d'événements de durabilité et exige la phrase « n'est pas une garde ». Il ne refuse pas « toute mention » (mutation S4a passe). La limite lexicale est dite dans le corps (§13) mais pas dans `limits` de l'en-tête (non mis à jour). |

**L'écart 15 contre 16.** Je retrouve 15 transitions avec le critère « événements liés, aucun LIN, déclencheur non écrivain » sur l'ancien `state.yaml` (TR-S00, S00b, S07, S10, S11, OW01, A04, A05, A07, A08, A10, A11, E01, E02, W09). REVIEW-B11 N-01 en nommait 12 : A04, A05, A08, A10, A11, S10, S11, OW01, **D09**, E01, **X01**, W09. `TR-D09` et `TR-X01` ne sont pas dans les 15 : leur déclencheur est lui-même écrivain, mais un événement lié l'est aussi (`TrustRevocationDecided` pour `trust.revocation_epoch`, `ClockRead` pour `time.clocks`). Le critère du producteur les manque. L'union des deux critères donne 17, pas 16 ; je n'ai pas de dénombrement qui donne 16 exactement. Confiance : élevée sur D09 et X01, faible sur l'origine du « 16 ».

## 4. Constats

### P1 (à corriger avant acceptation)

**P1-1. IFC-02 et autres : « écrite dans le texte » sans lecture de la source normative.**
Source : `interfaces.yaml` : 50 clauses « écrite dans le texte », dont 41 sans aucune source `contract` : IFC-02.c2, c4, g01 à g17, n01 à n05, n12 à n17, n19, n20 (32) ; IFC-03.n1 à n3, IFC-05.c5, IFC-08.c2, c4, c6, c7, IFC-10.c3 (9). `check_interfaces.py` l. 311-313 accepte une source `file` (AUD-07) comme « citation de texte ». La note des clauses dit « ROTATION-CERTIFICATS.md non relu par ce lot » ; les `limits` aussi.
Objection. Une clause relayée d'AUD-07 sans relecture de ROTATION-CERTIFICATS.md est une lecture de tiers, pas un fait de texte. AUD-07 §4 dit que les clauses de statut `I` « ne comptent pas comme exigé » : IFC-02.n17 (`I`) et n05 (`L, I`) sont marquées « écrite ». IFC-08.c4 : la note dit « la conséquence sur la vivacité est de ce lot », donc pas écrite. IFC-08.c7, c6 : conséquence du lot sur une règle du dépôt.
Correction. Ajouter un état « relayée d'AUD-07, source non relue » (ou utiliser « source tierce à lire ») pour les 32 clauses d'IFC-02 ; réserver « écrite dans le texte » aux clauses avec citation du contrat ; durcir le contrôle (exiger `kind: contract` pour cet état). Confiance : élevée.

**P1-2. IFC-09.c4 reprend ENR-04.**
Source : `interfaces.yaml` IFC-09.c4 (« retour de la synchronisation… avant l'émission d'un certificat ou la modification de l'admission ; un échec ultérieur à la consommation exige une nouvelle invitation et ne rouvre jamais l'ancienne ») ; catalogue l. 240 : « La consommation est atomique et durable avant émission ou modification de l'admission, et un échec ultérieur ne rouvre pas l'invitation » ; IFC-05.r2 et IFC-09.r1 refusent « la consommation durable précède l'admission ».
Objection. La clause énonce l'ordre (sous la lecture C de CT-21) et la non-réouverture, soit les deux moitiés d'ENR-04. Son test de circularité dit que ENR-04 n'est « pas reprise ». Le producteur refuse l'ordre dans r2 et le pose dans c4. Le contrôle ne le voit pas (lexical).
Correction. Réduire c4 à la définition des événements (retour de synchronisation distinct de la durabilité réelle, renvoi à IFC-05.c1) ou la refuser ; corriger le test de circularité. Confiance : élevée.

**P1-3. IFC-04 : séparation fraîcheur / appartenance par mode non tenue.**
Source : `IFC-04.c6` (IMP-01, « aucun handshake à l'ancien PSK n'aboutit ni n'est publié »), `c14` (HYP-09), modes `[ml_kem, static_psk]` ; `IFC-04.c16` (appartenance non énoncée en `static_psk`) ; `hypotheses.yaml` fiche `H-ETAT03-linux-static_psk` (contenu IMP-02 et HYP-09 seulement, « IMP-01 vide en static_psk ») ; DEC-12, DEC-17 (1).
Objection. Sous `IFC-04-strict` en `static_psk`, c6 (IMP-01, part « appartenance » de la fiche `ml_kem`) s'applique, alors que la fiche `static_psk` l'exclut et que c16 dit l'inverse. c14 est portée en `static_psk` sans la précision de la fiche (« n'attribue aucun handshake au candidat »). Aucune clause ne porte d'étiquette fraîcheur ou appartenance (réserve N-2 de B12). Le contrôle ne cherche que le mot « appartenance » (mutation non détectée).
Correction. Restreindre c6 à `ml_kem`, ajouter la précision de la fiche à c14 en `static_psk`, ajouter un champ `statement_kind: freshness | membership | order | granularity` contrôlé. Confiance : élevée.

**P1-4. `IFC-04-permissive` n'est pas un sur-ensemble de l'implémentation côté Orion.**
Source : `IFC-04.c4` (D-33 : âge dérivé de l'horloge murale comparé à une durée monotone ; AUD-08 orion §3 point 4 : un recul de l'horloge murale peut faire passer un handshake antérieur à `prepared_at`) ; `IFC-04.c2` (variable `wg_gw.published_observation` seule ; événements `HandshakePublished`, `WallClockStepped` ; énoncé sur une « publication » de valeur brute).
Objection. Le comportement « une observation d'Orion progresse sans qu'aucune valeur ne soit publiée, par recul de l'horloge locale » n'est admis que par la variante implémentation. Le permissif ne parle ni de l'âge ni d'Orion. R-G2 (DEC-16) veut le permissif d'abord. Les AMB-01 L1 et L5, AMB-02 L1 et L5, AMB-03 L3 de `gate.yaml` sont bien repris (c2, c8, c10, c5) ; ce comportement-là n'en relève pas. D-53 (erreur de lecture ≡ `None`) : même remarque, effet de disponibilité.
Correction. Ajouter une clause permissive côté Orion (âge calculé, horloge locale libre, erreur de lecture libre) ou dire que le permissif est limité à la gateway et nommer le contrat Orion. Confiance : moyenne (j'ai lu l'énoncé de c2 ; si « valeur brute » couvre l'âge, il faudrait le dire).

**P1-5. TR-S10 / TR-S11 / TR-S10b / TR-S11b : une dépendance non écrite remplace l'atomicité.**
Source : `state.yaml` ; contrat §12.2 (tableau : « slot vidé » comme effet unique ; « Toutes les causes du tableau empruntent le sérialiseur de §11.1 ») ; §12.4 (« retiré et zéroïsé »).
Objection. `TR-S10` et `TR-S11` n'écrivent aucune variable. `TR-S10b` et `TR-S11b` ont le même déclencheur (`SlotClearedLogically`), les mêmes états de départ et d'arrivée, les mêmes variables écrites ; seule la garde en prose (« cause constatée par TR-S10 ») les distingue. Aucune variable ne porte la cause : un modèle ne peut pas choisir laquelle tirer, ou tire l'une sans décision préalable. C'est un ordre implicite (S10 avant S10b) sans variable, et le lien au sérialiseur du §12.2 disparaît. `SlotClearCallIssued` n'est plus déclencheur d'aucune transition (liée seulement).
Correction. Écrire une variable `gw.pending_removal_cause` (ou rattacher décision et effacement à un LIN-xx « à vérifier »), ou revenir à une transition unique avec LIN. Confiance : élevée sur le fait, moyenne sur la gravité.

**P1-6. N-01 déclarée close : affirmation et résidus.**
Source : SPEC-STATE.md §13 (« dont 0 qui écrivent au nom d'un événement lié ») ; `state.yaml`.
Objection. (a) 7 transitions écrivent une variable dont un événement lié est écrivain (liste en §3). (b) `TR-A08` écrit `orion.candidate_psk` et son effet dit « copie du PSK zéroïsée », alors que la zéroïsation est `TR-A13` (écrite deux fois). (c) 10 événements sont déclarés écrivains de variables sans aucune transition qui les porte ni LIN : `TimerExpired` (`gw.rest_until`), `ChallengeIssued`, `ChallengeDestroyed`, `RequestRejected` (`gw.connection_challenge`), `QuicAddressValidated`, `NegotiationPermitAcquired`, `NegotiationPermitReleased` (`gw.negotiation_budgets`), `OrionInstallCallIssued`, `TrustRevocationDecided` (`trust.client_cert_state` : aucune transition), `ClockRead`. C'est le motif exact de N-01 (écriture d'un événement sans transition propre). `check_state.py` ne contrôle pas la couverture des écrivains.
Correction. Remplacer l'affirmation par le critère réellement contrôlé ; ajouter un contrôle « chaque écrivain déclaré d'une variable est déclencheur d'une transition qui l'écrit, ou dans un LIN » ; traiter A08, D09, X01. Confiance : élevée (script de recalcul).

### P2

**P2-1. IFC-04-strict contient r1 par conjonction ; non dit.**
Source : c3 + c6 + c11 + c14 (modes `ml_kem`) ; `IFC-04.r1` ; fiche `exact_claim` (« Toute valeur publiée postérieure à la référence provient d'un handshake postérieur à la prise d'effet de la pose, donc fait avec le PSK candidat ») ; `implicit.yaml` IMP-01 `non_circularity` (« presque directement la clause… »).
Objection. r1 est refusée comme « ETAT-03 elle-même », alors que la fiche approuvée la pose telle quelle et que le contrat strict la fournit en quatre morceaux. Le test de circularité par clause ne voit pas la conjonction. Sous strict, ETAT-03 se réduit à la garde de la gateway sur l'observation (TR-C01, TR-W06) et à la liaison au pair et à la transaction (r4). Le contrat n'est pas équivalent à l'obligation (la non-équivalence de `hypotheses.yaml` tient : H-ETAT03 sans garde ne donne rien), mais ETAT-03 y devient un corollaire de deux éléments du modèle. `etat03_expected` dit seulement « n'implique pas qu'aucun contre-exemple ne subsiste ».
Correction. Dire que strict ⊨ r1, que ETAT-03 sous strict ne teste que garde et liaison, et que le résultat s'écrit « établie sous H-ETAT03 » ; reformuler le motif de r1. Confiance : élevée sur l'implication, moyenne sur le niveau de gravité.

**P2-2. Autres états « écrite dans le texte » qui sont des silences ou des lectures du gate.**
`IFC-04.c13` (l'énoncé est une non-garantie déduite de AUD-GATE ; le contrat écrit la phrase opposée) ; `IFC-01.c6` (« QUIC ne garantit pas la livraison » : le contrat dit seulement que le commit peut être perdu, C-11.5-11 ; la partie adversaire vient de SPEC-ADVERSARY) ; `IFC-01.c7` (source C-05.3-13 ne dit pas la non-garantie) ; `IFC-05.c1` (distinction synchronisation/durabilité = AMB-30 L2, lecture du gate) ; `IFC-09.c5`, `c6` (source C-12.1-25 est le keep-alive, étrangère à « la gateway apprend l'admission au rechargement » ; « le contrat ne dit ni comment » est un silence). Correction : relabelliser ou scinder (partie écrite, partie silence). Confiance : élevée pour c13, c5.c1, c5 ; moyenne pour les autres.

**P2-3. IFC-07.c3 contient une règle de la gateway.**
« une connexion de tunnel n'est acceptée que si le pair de cette VIP est celui que mTLS a résolu depuis l'état de confiance » est C-07.6-08, comportement de la v5 (IDE-02, VIE-04), non de WireGuard ni du pare-feu. Le test de circularité ne le voit pas. Correction : retirer cette moitié (liste r) ; garder l'origine par clé WireGuard. Confiance : moyenne.

**P2-4. IFC-02 permissif : 6 points libres sur 17 de AUD-07 §6.**
`c1`, `c2` citent ND-01, 02, 04, 06, 07, 16. Absents : ND-05 (révocation concurrente à toute étape), ND-11 (course commit, purge, révocation), ND-13, ND-14, ND-17 ; ND-08, 09, 10, 12, 15 sont portés ailleurs sans être cités. ND-03 est refusée à bon droit. Correction : table ND → clause ou « porté par ». Confiance : moyenne (certains sont peut-être couverts par IFC-05 et SPEC-ADVERSARY).

**P2-5. IFC-02.g01 à g17 sans les conditions d'AUD-07.**
La colonne « Conditions » d'AUD-07 §5 (ex. G-A01 : « stockage conforme ; pas de restauration d'instantané (N-A12) ») n'est pas dans les énoncés ; le `.md` (§6) écrit « avec leurs conditions et hypothèses ». Les énoncés sont tronqués dans le tableau du `.md` (180 caractères, coupure en pleine phrase). Correction : porter les conditions.

**P2-6. IFC-08 : conditions nécessaires, non suffisantes.**
c1, c3, c5 disent « seulement si » (nécessaire). Aucune condition n'exige un résultat côté Rust (test, harnais Kani, audit) dont la portée couvre la correspondance : les quatre conditions de c1 sont documentaires. Les trois types sont distincts (invariant, temporel, équivalence) et c7 refuse bien « trace = conformité ». TR-4 de SPEC-SEMANTICS dit « conditions c1 à c6 remplies » : c2, c4, c6 sont des non-garanties. La fiche d'import contient les six champs de N6 mais ni outil, ni bornes, ni configuration, ni statut des hypothèses importées ; l'absence de décharge croisée repose sur une règle (REV-COMP), pas sur un champ. Correction : ajouter une condition « résultat Rust nommé » par type ; corriger TR-4 (c1, c3, c5) ; ajouter `tool`, `bounds`, `hypotheses_status`. Confiance : moyenne.

**P2-7. SPEC-SEMANTICS : « porté » ne signifie pas la même chose partout.**
§1 : « porté = l'outil a une construction pour l'événement ». Recalcul : 40 événements `porté` en `tla`, 13 en `timed`, 19 en `tamarin` ne sont déclencheur d'aucune transition de state.yaml et ne figurent pas dans `events_without_state_effect` (exemples TLA : `SlotClearCallIssued`, `QuicConnectionClosed`, `TransactionTaskCancelled`, `RollbackTriggered`, `HandshakeProofEvaluated`). Pour `rust` et `target`, « porté » veut dire « un lot consomme l'événement » (§10 l'admet pour la carte AUD-08). Le lot TLA devra inventer ces transitions. Correction : distinguer « porté par une transition », « porté comme garde ou contexte », « consommé par un lot ». Confiance : élevée sur le recalcul.

**P2-8. SEM-C04 sert de condition fourre-tout.**
22 cases `tla` citent SEM-C04 (« messages, signatures, dérivations → booléens d'authenticité »), dont `RequestRejected`, `InternalErrorEmitted`, `ReleaseResponded` (codes publics), `GatewaySecretZeroized`, `OrionSecretZeroized`, `ChallengeDestroyed`. Or §6 dit que TLA+ porte une variable `publicCode` « écrite par l'action de réponse », et `gate.yaml` CT-37 liste `TLA-10`. La condition ne dit rien de ce que l'abstraction perd pour ces événements. Mutation « condition sans rapport » non détectée. Correction : conditions propres pour les observables et l'effacement ; aligner §6. Confiance : élevée.

**P2-9. Affirmations techniques sur Tamarin trop fortes.**
« Ce que l'outil ne peut pas exprimer » : classes de panne (non portées par choix, pas par incapacité : §10 dit d'ailleurs que `ProcessStopped` est porté), compteurs bornés et épuisement de génération (des termes successeurs ou le type `nat` de Tamarin permettent un compteur ; PRJ-04 en fait un choix). Ces deux lignes devraient être « non portés par ce lot » ou marquées « à vérifier par TAM-00 ». Les autres affirmations (vivacité, temps métrique, `--diff`, `tck-liveness`, Apalache temporel, concurrence sous Kani) sont marquées « à vérifier » et cohérentes avec TOOLS-PIN (versions relues : 1.12.0, 2.19, 0.62.4, 0.8, Kani 0.68.0, rustc 1.100.0). Confiance : moyenne (connaissance générale, pas d'exécution).

**P2-10. TlsFingerprintResolved : consommé par TLA-02 et `abstrait` en `tla`.**
`events.yaml` `consumer_lots` contient `TLA-02` ; la règle de portée devrait donner `porté` ; l'exception vient de `may_abstract_events`. Seul cas sur 156. Dire l'exception ou corriger.

**P2-11. TR-A04 : l'ordre écrit du contrat est retiré de la transition de base.**
Contrat : §7.4 (« vérifie la signature du commit avant de déclarer la négociation terminée, puis ferme »), §12.1 (« Après avoir vérifié le commit, Orion ferme »), §13 étape 9 (« déclare `Up`, puis ferme »). `TR-A04` : « aucun ordre ni atomicité n'est affirmé, et la fermeture peut précéder la vérification (D-32) ». C'est la variante implémentation (D-32) dans la transition normative (SPEC-STATE §1 : le texte reste la définition ; PRJ-13). La garde cite pourtant les deux clauses. De même `TR-A04b` (`from` : « tunnel déclaré monté ») et `TR-A04d` (« après le reçu ») imposent un ordre alors que l'effet dit « non affirmé ». Correction : ordre du texte en base, D-32 en variante. Confiance : moyenne.

**P2-12. En-tête de SPEC-STATE non mis à jour.**
`batch: B11`, `repo_sha: cec8e22e`, `inputs` sans `REVIEW-B11.md`, 4 blobs périmés, `limits` sans la limite lexicale de N-03.

**P2-13. IFC-10.c1 contre IFC-10.c3.**
c1 (garantie) : « ne produisent ni ne chargent aucune clé privée en clair hors mode développement lorsque le TPM est absent ». c3 : « le comportement sans TPM… n'est pas garanti par l'interface » (AMB-89 L1, DEC-17 (3) : le corps v4 de l'ADR-005 ne fonde aucune exigence). La note de c1 le dit elle-même. « Mode développement » n'est pas dans le contrat baseline (aucune occurrence). Correction : retirer la moitié « sans TPM » de c1. Confiance : élevée.

### P3

- P3-1. Restrictions par backend : `IFC-04.c17` et `c18` sont des clauses, pas des contrats nommés (ligne B13 de l'arbitrage : « contrats restreints par backend, chacun nommé »). Elles sont honnêtes (c18 « sans source propre », c17 « bibliothèque tierce non lue »). Proposer `IFC-04-linux` et `IFC-04-wgnt`.
- P3-2. Les clauses permissives de IFC-04 (c2, c5, c8, c10) listent les fiches `H-ETAT03-*` parmi leurs `hypotheses`, alors que le contrat permissif « n'importe pas la fiche ».
- P3-3. Lectures de `gate.yaml` : le permissif cite aussi AMB-03:L1 (variante pour le gate) ; AMB-01:L6, AMB-02:L3 (variantes) non portées par un contrat nommé.
- P3-4. 17 clauses refusées = 16 énoncés distincts (IFC-05.r2 et IFC-09.r1 identiques). Manque : voir P1-2, P2-3.
- P3-5. `IFC-05.c3` : « atomique vis-à-vis d'une panne » est une propriété du système de fichiers, étiquetée « lecture du code » ; seule la partie `fsync`/`sync_all` est lue. Scinder.
- P3-6. `TR-A05b` cite C-12.3-40 (reprises à 1, 2, 4, 8, 15 minutes dans le tunnel) mais l'effet n'en dit rien.
- P3-7. `TR-T02a` à `e` : mêmes quatre clauses citées pour cinq effets distincts ; `TR-T04a/b` écrivent la même variable `trust.negotiation_snapshot` (un seul instantané pour deux acteurs ?). `TR-A13` : l'effet cite la clé privée, la variable écrite est `orion.candidate_psk` seule.
- P3-8. `check_state.py` plante sur variable inconnue (`KeyError`), ne vérifie pas qu'un LIN rattaché contient l'événement. Rappel de N-4 de B12 (scripts qui plantent).
- P3-9. SPEC-SEMANTICS : aucune règle SR n'impose de nommer les résultats de non-vacuité (NV-R1 impose d'écrire `-Enn`, pas de le déclarer dans l'en-tête). `rust` : `HostSuspended`, `WallClockStepped` « hors portée », alors que D-33 (âge dérivé de l'horloge murale) est une lecture du Rust sur ce sujet.
- P3-10. Propositions pour `INTERFACE-CONTRACTS.md` : pas de ligne pour IFC-08 (conditions par type), ni pour IFC-06, IFC-02 (variantes). Les deux fichiers ne sont pas modifiés (conforme).
- P3-11. `IFC-11.c4` : « le compare-and-swap valide la génération à l'émission, non à l'effet » n'est pas dans D-27 (ligne citée) ; inférence à étiqueter.
- P3-12. Un test de circularité ou d'effet du retrait « creux » passe le contrôle ; les 116 tests ont été relus en échantillon seulement (voir §6).

## 5. Points vérifiés sans objection

- Citations : toutes les citations du contrat des clauses relues retrouvent leur ligne ; les lignes d'AUD-08 citées (D-01, D-03, D-21, D-22, D-33, D-34, D-53, D-12, D-42, D-14, D-15, D-35, D-26, D-27) disent ce que les clauses rapportent. `IFC-04-implementation` est fidèle (comparaison `(before, after)` verbatim, référence avant dérivation, une seule lecture, Orion en boucle de 250 ms, référence sans valeur).
- `IFC-04-permissive` est premier (`order: 1`, `first: true`), reprend AMB-01 L1 et L5, AMB-02 L1 et L5, AMB-03 L3 ; le contre-exemple attendu est écrit « attendu à vérifier, jamais un résultat » (permissif, strict, implémentation). `IFC-04.r1` à `r4` refusent ETAT-03 et la phrase de C-11.2-18 ; `c13` consigne le refus.
- Clauses « mesure sur cible requise » : aucune marquée satisfaite ; justification des clauses « source tierce à lire » honnête (IFC-01.c1 à c5 : l'usage est écrit, l'effectivité non).
- IFC-02 `c1` : « neuf points sur 24 » et la liste P03…P24 concordent avec AUD-07 §4 (relu). `c3` : fidèle à D-12 et D-42.
- IMP : les 15 IMP orientées vers SPEC-INTERFACES par `gate.yaml` sont portées ; textes proches d'`implicit.yaml` (IMP-08, 11, 27, 28, 34, 35 quasi verbatim ; IMP-01, 02, 05, 14, 15, 31, 32 vérifiées ; IMP-16, 17 en variantes IFC-02, Q-07 ouverte). IMP-05 : `gate.yaml` la destine d'abord à PROP-ETAT, portée en IFC-11.c1 « source tierce à lire » : acceptable.
- DEC-16 (permissif d'abord, le Rust ne tranche pas, « à vérifier ») et DEC-17 (deux instances `ADV-IMP-04`, NV-01 et NV-02, appartenance non énoncée en `static_psk` : voir P1-3 pour l'exception) : respectées pour SPEC-SEMANTICS (SR-01, SR-02, SR-03). IFC-04 non écrit (réserve B12) : écrit.
- SPEC-SEMANTICS : observables = ceux de `gate.yaml` (CT-36 `{protocol, rejected}` avec deux affectations ; CT-37 `{204, 400, 401, 403, 413, 415, 500}`, lecture B d'abord ; CT-56 `{rejected, internal, fermeture sans code}`), lectures A et B recopiées. Règle de nommage conforme à DEC-02 (`<obligation>-Pnn`, `-Enn`, correspondances par outil). Conditions SEM-C01 à C11 : toutes rédigées « à vérifier », aucune ne conclut. Les règles SR-01 à SR-05 imposent mode, profils du noyau, contrat IFC et variante, lectures de gate, bornes ; la non-vacuité est en NV-R1 à R3 (voir P3-9).
- ETAT-03 : tous les événements de handshake (`HandshakeStarted`, `Completed`, `Published`, `ReadByGateway`, `ReadByOrion`) et `HandshakeProofEvaluated` sont `porté` en `tla` et `timed` ; en Tamarin ils sont abstraits sous PRJ-01/PRJ-06/SEM-C01 avec interdit de conclure. Divulgations (`SecretDisclosed`, `SigningCapabilityGranted`, `LateDecryptionCapabilityGranted`) `porté` en Tamarin. Classes de panne (`ProcessStopped`, `PowerLost`, `SnapshotRestored`) `porté` en `tla`. Aucune perte de propriété trouvée par ce recalcul.

## 6. Échantillons

- **SPEC-STATE** : TR-A04, A05, A08, S10, S11 (ouverts contre le contrat) ; TR-A04b, A04c, A04d, A05b, A07, A10, A11, A12, A13, S07, S08, OW01, E01b, E01c, E02, D08, T02a à e, T04a/b, X02a à c. Transitions fidèles au contrat sur le contenu ; objections P1-5, P1-6, P2-11, P3-6, P3-7.
- **SPEC-INTERFACES** : IFC-04 (19/19), IFC-02 (41/41, contre AUD-07 §4 à §6 ; la source ROTATION-CERTIFICATS non lue par personne), IFC-01 (c1 à c7), IFC-03 (c1 à c4, n1 à n3), IFC-05 (c1 à c7), IFC-06 (c1 à c4), IFC-07 (c1 à c5), IFC-08 (c1 à c7 + registre), IFC-09 (c1 à c6), IFC-10 (c1 à c3), IFC-11 (c1 à c9), 17 clauses refusées.
- **SPEC-SEMANTICS** : table des 156 événements lue en entier ; règle de portée recalculée (1 exception en consommation : P2-10 ; 5 événements `porté` en Tamarin sans lot TAM) ; au moins 40 événements répartis sur les 20 groupes comparés à `events.yaml` (lots consommateurs, `consumer_lots`) ; domaines (8 × 5) ; §6, §7, §8, §9, §11 relus.
- La dérivation par `may_abstract_events` et `must_keep_events` de state.yaml est recalculée par le script ; je ne l'ai pas refaite à la main.

## 7. Ce que les scripts ne couvrent pas

- Adéquation d'une citation à une clause ; contenu des tests de circularité et des effets du retrait (seuil de longueur) ; circularité par reformulation ou par conjonction (P2-1) ; justesse de l'état de justification d'une clause (P1-1, P2-2).
- Couverture des écrivains de variables par des transitions (P1-6) ; effet réel d'une transition (liste `writers` seulement) ; égalité d'effets au mot près.
- Pertinence d'une condition SEM ou PRJ pour une case `abstrait` ; ce que l'abstraction fait perdre ; sens de « porté » (P2-7, P2-8).
- Exactitude technique des descriptions d'outils (seules les versions sont recoupées avec TOOLS-PIN).

## 8. Ce que je n'ai pas relu

ROTATION-CERTIFICATS.md, le Rust et ses bibliothèques tierces, les sources cryptographiques primaires, `code-map-*.yaml`, `aud-01` en dehors des lignes citées ; les 116 tests de circularité et effets du retrait hors IFC-04 en entier (échantillon) ; les 94 transitions hors échantillon ; `events.yaml`, `adversary.yaml`, `hypotheses.yaml` hors passages utilisés ; l'adéquation des profils adverses du noyau (19) citée par SR-02. Aucun outil de preuve, aucune mesure : les constats sont des constats de lecture. Degré de confiance : élevé sur P1-1, P1-2, P1-3, P1-6, P2-7, P2-8, P2-13 ; moyen sur P1-4, P1-5, P2-1, P2-3, P2-4, P2-9, P2-11.


---

# Seconde passe

Version relue : `d317a916` (fusion de `formal-v5/spec-b13` dans cette branche, sans commit de fusion). Je n'ai pas rouvert ROTATION-CERTIFICATS.md ni le Rust. J'ai rouvert le contrat v5 (§7.4, §11.2, §12.1, §12.2, §12.4, §13) pour P1-2 à P1-6 et TR-A04.

## S1. Sorties

Les six scripts rendent `errors: 0`. Décomptes relevés : SPEC-STATE 68 variables, 104 transitions (17 avec LIN), 623 citations ; SPEC-INTERFACES 121 clauses (écrite dans le texte 4, relayée d'un audit 42, non justifiée 39, mesure sur cible requise 17, lecture du code 11, source tierce à lire 8), 19 refus listés pour 18 énoncés distincts ; SPEC-SEMANTICS 780 cases (tla : porté 95, consommé 29, abstrait 32 ; rust et target : porté 0), 16 conditions SEM, 11 règles SR. Ces chiffres concordent avec ceux du producteur.

## S2. Mutations rejouées (clone mis à jour)

| Mutation (première passe) | Maintenant |
| --- | --- |
| effet copié de TR-A12, un mot changé | détectée (« effets quasi identiques ») |
| writers truqués pour cacher l'effet de `OrionReceiptStored` dans TR-A04 | détectée (écrivain lié aussi écrivain) |
| TR-A04 rattachée à LIN-01 | détectée (LIN doit contenir le déclencheur ou un lié) |
| TR-D08 + « durable avant l'admission » | détectée ; la réécriture « écrit sur disque et relu » est refusée aussi (écriture, relecture) |
| écriture au nom d'un événement lié via `writer_exceptions` | détectée ; exception sans motif refusée |
| retrait de TR-C03 (écrivain sans transition) | détecté |
| TR-S10b sans variable de cause | détecté |
| `IFC-02.g01` relabelée « écrite » ; marque I passée en garantie ; ENR-04 remis dans IFC-09.c4 | détectées |
| appartenance en `static_psk` : mot « appartenance », reformulée, `aspect` freshness avec modes both, `aspect` vide | détectées (champs `aspect`, `mode` cohérents avec `modes`) |
| condition SEM sans rapport sur une case `abstrait` | détectée (`applies`) |
| énoncé circulaire reformulé (« atteste que le pair a négocié avec la clé de la transaction courante ») | **non détectée** |
| test de circularité creux | **non détecté** (contesté, voir S4) |
| clause stricte avec `permissive_counterpart: []` | **non détectée**, alors que §14 écrit « clause stricte sans contrepartie permissive » détectée |
| `SEM-C01` reformulée en résultat | **non détectée** |

## S3. Constats un à un

| Constat | État | Motif |
| --- | --- | --- |
| P1-1 | levé | 4 « écrite dans le texte », chacune avec citation du contrat (IFC-01.c6, IFC-05.c6, IFC-09.c2, c5). 42 « relayée d'un audit » avec `audit_ref` et `audit_mark` ; les notes disent « marque L ou I n'est jamais une garantie », n05 et n17 sont des non-garanties ; le contrôle refuse une garantie à marque L ou I. ROTATION-CERTIFICATS non ouvert : dit. Reste une réserve (R-1). |
| P1-2 | levé | IFC-09.c4 réduite à l'événement (retour de synchronisation, durabilité réelle distincte). Ordre et non-réouverture refusés (IFC-09.r1, r2), en accord avec catalogue l. 240 et C-15.2-70, 72 relus. Réintroduction détectée. |
| P1-3 | levé | `aspect` sur chaque clause d'IFC-04 ; c6 (IMP-01) et c13 en `ml_kem` seulement ; c14 porte la précision de la fiche `static_psk` ; aucune clause d'appartenance en `static_psk`. Relu contre la fiche (IMP-02 et HYP-09 en `static_psk`). |
| P1-4 | levé | c20 (âge sur horloge murale, référence sans valeur) et c21 (erreur de lecture ≡ absence) ajoutées ; relues contre AUD-08 orion §3 (D-33, D-34, D-53) et §13 étape 8 du contrat (poll à 250 ms) : fidèles. L'argument d'inclusion est écrit et dit « non vérifié par un modèle ». J'ai cherché de nouveau un comportement du strict ou de l'implémentation hors du permissif : lecture unique côté gateway, `(None, Some)`, comparaison monotone côté Orion, `sync_peers` puis acquittement, tous rattachés à c2, c5, c10, c20, c21. Rien trouvé. Réserve mineure R-3. |
| P1-5 | levé | `gw.pending_removal_cause` écrite par TR-S10 et TR-S11 (`aging`, `lifetime`), lue par la garde de S10b et S11b, remise à `none`. La cause est fondée sur §12.2 (tableau des causes) et §12.3 (« le journal nomme la cause : durée ou volume ») ; la variable est un artefact de modélisation, statut `ouvert`, dit tel. Les quatre transitions sont rattachées à LIN-04, qui cite C-11.1-29 à 32 et C-12.2-45, 46 (sérialiseur), « à vérifier », `atomicity_asserted: false`. |
| P1-6 | levé | TR-A04 : l'effet a l'ordre du contrat (§7.4 « vérifie avant de déclarer », §13 étape 9 « déclare `Up`, puis ferme », §12.1) ; le contrôle refuse une écriture dont un lié est aussi écrivain. 10 transitions nouvelles (TR-C03 à C05, R01 à R03, OW05, T05, X04, X05) : chacune cite des clauses du contrat (C-13-26, C-06.1-11, C-04.5-34, C-11.1-34, C-04.5-02, etc.), statuts `défini par le texte` ou `ouvert`, aucune n'ajoute un comportement absent du texte. TR-A08 n'écrit plus la zéroïsation. Les 24 `writer_exceptions` listent des couples où l'événement est déclaré écrivain mais où aucune transition n'écrit : ce n'est pas une écriture masquée (le contrôle refuse l'inverse). Elles restent des écrivains déclarés à tort (R-2). |
| TR-A04 (ordre) | levé | Effet : vérifier, déclarer `Up`, fermer, comme le contrat ; `CommitVerifiedByOrion` en garde ; la fermeture est du contexte. Les pas TR-A04b à d et A12 disent que l'ordre avec `Up` « n'est pas écrit ». |
| N-01 | levé | Contrôles étendus (déclencheur non écrivain, lié écrivain, couverture des écrivains, LIN contenant l'événement) ; les 7 résidus de la première passe sont traités ou excepts motivés. |
| N-02 | levé | Inchangé et correct ; le contrôle d'égalité couvre aussi les effets quasi identiques. |
| N-03 | levé en partie | Le contrôle refuse maintenant toute mention de durabilité, persistance, écriture ou relecture hors de la phrase admise ; il reste lexical (une autre tournure passe). Dit dans `limits`. |
| P2-1 | levé | Écrit au §4, dans `etat03_expected`, `conjunction_note`, motif de r1, SR-10 : strict contient r1 par conjonction ; ETAT-03 se réduit à garde et liaison ; résultat « établie sous hypothèses » avec la fiche. |
| P2-2, 3, 5, 13 | levés | c13, IFC-01.c7, IFC-05.c1, IFC-09.c6 relayées ; IFC-01.c6 et IFC-09.c5 réduites, silences en c8 et c7 ; IFC-07.c3 réduite, IFC-07.r1 ; conditions G-A recopiées ; IFC-10.c1 sans la moitié « sans TPM ». |
| P2-4 | levé | `nd_map` ND-01 à ND-17 contrôlé. |
| P2-6 | levé | Condition (e) « résultat Rust nommé » ; TR-4 cite c1, c3, c5 ; champs `tool`, `bounds`, `configuration`, `hypotheses_status`. |
| P2-7 | levé en partie | Valeurs `porté` et `consommé` distinctes ; `porté` = déclenche une transition ou est justifié. Reste 3 événements `porté` en `tla` (`HandshakeProofEvaluated`, `RollbackTriggered`, `SlotAdmissionReconciled`), 4 en `timed`, 4 en `tamarin` sans transition déclenchée ni justification (R-4). |
| P2-8, 9, 10 | levés | SEM-C12 à C16 propres aux observables, à l'effacement, à `ChallengeDestroyed`, aux capacités adverses ; lignes Tamarin reformulées « non portés par ce lot, à vérifier par TAM-00 » ; exception `TlsFingerprintResolved` écrite. |
| P2-11, 12 | levés | Voir TR-A04 ; en-tête de SPEC-STATE mis à jour (REVIEW-B11 en entrée, blobs recalculés). |
| P3-1 à P3-11 | levés ou levés en partie | `IFC-04-linux` et `IFC-04-wgnt` nommés ; fiche non citée par le permissif ; `readings_not_carried` ; IFC-05.c3 scindée (c9) ; SR-11 non-vacuité ; plantage de `check_state.py` corrigé. P3-7 en partie (quatre clauses toujours partagées entre TR-T02a à e), dit. |
| P3-12 | contesté, contestation retenue | Voir S4. |

## S4. Contestation de P3-12

Retenue pour le fond. Un script ne juge pas si un test de circularité a un contenu. J'ai moi-même relu les tests et n'en ai trouvé aucun creux ; deux circularités réelles (IFC-09.c4, IFC-04 par conjonction) ont été vues à la lecture, pas par script. Je demande seulement que cette limite soit écrite dans `limits` pour les lots aval (« la qualité d'un test de circularité n'est vérifiée que par relecture ») : elle l'est pour le contenu libre, mais l'énoncé circulaire reformulé reste non détecté (S2).

## S5. Régressions cherchées

- Nouvelles transitions et variable : fondées sur le texte (clauses citées relues), statuts `ouvert` quand le contrat est muet. Pas d'invention de comportement. `gw.pending_removal_cause` est un artefact déclaré.
- `writer_exceptions` : ne masquent aucune écriture au nom d'un événement lié (mutation détectée).
- `relayée d'un audit` : appliquée sans qu'une marque I ou L devienne une garantie ; les G-A restent des garanties relayées, notées « pas un fait de texte ».
- Appartenance en `static_psk` : aucune.
- Formulations de verdict : aucune trouvée ; SR-10 écrit « établie sous hypothèses » avec la fiche nommée, jamais sans.
- IFC-04.c14 est une garantie « all », donc aussi dans le permissif : le permissif n'est pas plus permissif que la fiche HYP-09, ce qui est voulu (non constat).

## S6. Réserves restantes

- R-1 (P2) Limite pour les lots aval non écrite en tête. 81 clauses sur 121 (39 non justifiée, 42 relayée d'un audit) ne sont ni lues dans le contrat ni mesurées ; seules 4 sont « écrite dans le texte ». Le `.md` donne les décomptes (Chiffres) mais les `limits` de l'en-tête de SPEC-INTERFACES ne disent pas que ces clauses ne sont pas des faits de texte ni que 32 des 42 sont des G-A et N-A d'IFC-02 sans relecture de ROTATION-CERTIFICATS.md ; l'en-tête garde « reviewer : non encore intervenu ». Correction : une phrase dans `limits` avec les décomptes et la consigne « importer ces clauses avec le verdict `ouverte` ».
- R-2 (P3) 24 écrivains déclarés dans `writers` sans transition qui écrive : dette de données, dite « à resserrer ».
- R-3 (P3) `permissive_counterpart` : présence contrôlée, non-vacuité non contrôlée (§14 dit l'inverse) ; corriger le contrôle ou la phrase de §14.
- R-4 (P3) Onze cases `porté` sans transition (voir P2-7).
- R-5 (P3) Circularité par reformulation, test creux, `SEM-C01` en résultat : non détectés par script, relecture requise.
- R-6 (P3) TR-A04d : « après le reçu » reste une garde en prose.

## S7. Verdict final

**Accepté avec réserves.** Aucun P0, aucun P1 ouvert. Les six P1 sont levés ; N-01 et N-02 levés, N-03 levé en partie. Réserves : R-1 à corriger avant tout import par un lot aval ; R-2 à R-6 sans bloquer. Aucun verdict de modèle n'est rendu.
