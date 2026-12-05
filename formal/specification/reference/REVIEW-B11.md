---
task: [SPEC-EVENTS, SPEC-STATE]
batch: B11
reviewed_commit: 676eb157
method: >-
  Relecture indépendante. Reproduction des deux contrôles ; mutations sur copies hors dépôt (scripts copiés avec la racine
  fixée au worktree) ; échantillon tiré du contrat (73 événements, environ 40 transitions, §11 l. 1509-1700, §13 l. 2236-2345,
  préambule l. 140-182) ; comparaison à AUD-GATE §1 et §3 et à gate.yaml ; 14 écarts D-xx comparés à AUD-08 ;
  contrôle des blobs d'en-tête par git rev-parse ; comparaison des tableaux .md aux YAML par script. Lecture seule ;
  aucun build, aucun outil de preuve.
verdict: accepté avec réserves
verdict_premiere_passe: accepté sous corrections listées
reviewed_commit_seconde_passe: 2f435862
---

# REVIEW-B11 : SPEC-EVENTS et SPEC-STATE

Verdict : accepté sous corrections listées. Le vocabulaire est riche, les citations sont exactes, les décisions du gate
sont dans l'ensemble respectées. Deux défauts (C-01, C-02) peuvent faire disparaître ou imposer par construction un
contre-exemple attendu ; ils sont à corriger avant que Tamarin et TLA+ ne consomment les transitions. Aucun P0.

Constats : P0 0, P1 2, P2 10, P3 11 (total 23).

## 1. Commandes et sorties (reproduites, worktree `formal-v5/spec-b11-review`)

```
$ python3 formal/specification/reference/spec-events/check_events.py
events: 154 {'défini par le texte': 78, 'lecture de travail (gate)': 49, 'ouvert': 27}
clauses cited: 560 citations on 405 distinct clauses
model-semantics mapped: 20 of 20
ambiguities addressed to SPEC-EVENTS: 6, cited: 6, unhandled: 0
linearization points: 17; VIE-08 statements: 3; nominal paths: 6
errors: 0                                   (code de sortie 0)

$ python3 formal/specification/reference/spec-state/check_state.py
variables: 67 {'adversary': 1, 'durable': 7, 'gateway_app': 20, 'orion_app': 11, 'time': 2, 'trust': 16, 'wg_gateway': 6, 'wg_orion': 4}
transitions: 60 by layer {'acquittement': 2, 'confiance': 5, 'effet_backend': 10, 'exogene': 2, 'logique': 36, 'stockage': 5}
slot states: 5 (contract 5); initial states: 5; imported guarantees: 8
events used by state: 132 of 154
candidate invariants: 4; projection conditions: 14
ambiguities addressed to SPEC-STATE: 3, cited: 3, unhandled: 0
citations: 470
errors: 0                                   (code de sortie 0)
```

Autres contrôles : blobs des 27 entrées d'`inputs` de chaque en-tête identiques à `git rev-parse cec8e22e:<path>` (0 écart) ;
champs de `RESULT-HEADER.md` tous présents ; chiffres des `.md` (154 événements, marques T/G/O/`*`, 60 transitions,
colonnes déclencheurs et couche, 67 variables, statuts) identiques aux YAML (script ad hoc).

## 2. Mutations (copies hors dépôt)

| Mutation | Script | Détectée |
| --- | --- | --- |
| Citation altérée (suffixe ajouté, mot changé) | events, state | oui |
| Lignes décalées de 1, de 30, ou `[1,1]` | events, state | oui (écart à l'index et citation introuvable) |
| Clause inexistante `C-99-99` | events, state | oui |
| Clause permutée vers une autre clause existante | events | oui, seulement parce que les lignes diffèrent de l'index |
| Obligation inexistante | events, state | oui |
| Lot inexistant | events, state | oui |
| Écart `D-99` inexistant | events | oui |
| Identifiant d'événement, de transition, de variable dupliqué | events, state | oui |
| Statut hors énumération | events, state | oui |
| Déclencheur de transition inconnu | state | oui |
| État `revoked` sans transition entrante | state | oui |
| `to` d'une transition modifié, état plus atteint | state | oui |
| Ambiguïtés adressées retirées (une ou toutes) | events, state | oui |
| Événement imposé par le gate supprimé (`ChallengeConsumed`) | events | oui |
| Atomicité affirmée (`atomicity_asserted: true`) | events | oui |
| Invariant candidat déclaré « acquis » ou « prouvé » ; garantie importée « acquise » | state | oui |
| Quatre sens de génération réduits à trois | state | oui |
| Effet backend qui écrit l'état logique | state | oui |
| Paramètre `candidate_psk` sur un événement de handshake | events | oui |
| Instant d'un handshake contenant « prouve que » | events | oui |
| Instant d'un handshake disant « fait avec le PSK candidat, ce qui est établi » | events | **non** |
| Journal fantôme décrit comme portant le PSK candidat (texte) | state | **non** |
| `RequestAccepted` décrit comme atomique avec `ChallengeConsumed` | events | **non** |
| `status_ref` inventé (« gate.yaml : décision inexistante ZZ ») | events | **non** |
| Événement « gate » rétrogradé en « défini par le texte » | events | **non** |
| Garde de `TR-D08` vidée de la condition ENR-04 | state | **non** |
| `TR-C01` réduit à un seul déclencheur | state | **non** |
| `ProcessStopped` rendu non exogène | events | **non** |
| `TR-S05` retiré de `incoming_transitions` de `committed` (TR-S04 reste) | state | **non** |
| Variable ajoutée sans aucun usage | state | **non** |
| Déclencheur de redémarrage remplacé par `ProcessStopped` | state | **non** |

## 3. Constats

### P1

**C-01 (P1) Transitions à déclencheurs multiples : atomicité implicite, sémantique des déclencheurs non définie.**
Source : `state.yaml` `TR-C01`, `TR-S02`, `TR-W06`, `TR-S05`, `TR-A04` ; SPEC-STATE §5 ; AUD-GATE §3 (cinq et quatre événements) ; contrat §11.2 (l. 1586-1599), §13 étape 6 (l. 2288-2292).
Objection. Chaque transition porte une liste de déclencheurs sans dire s'il s'agit d'une disjonction, d'une séquence ou d'un pas atomique.
`TR-C01` réunit `ConfirmationAccepted`, `HandshakeProofEvaluated`, `FloorSyncCallReturned` et `CommitSigned` ; `TR-S02` réunit `ReferenceObservationRead` et
`InstallCallIssued` ; `TR-W06` réunit `HandshakeStarted` et `HandshakeCompleted` avec une garde « PSK sélectionné au début » et un effet unique.
Lu comme un pas, `TR-W06` interdit l'entrelacement que distinguent AMB-03 L1 et L2 (début avant l'effet réel, achèvement après) et
`TR-S02` supprime l'intervalle lecture de référence → appel que décrit D-03 (AMB-02 L5). `TR-C01` affirme implicitement l'atomicité de LIN-08 et LIN-09
alors que `atomicity_asserted` est faux et que PRJ-06 dit de ne pas fusionner ces événements.
La mutation « TR-C01 à un seul déclencheur » passe : rien n'est contrôlé.
Correction. Définir dans `state.yaml` et SPEC-STATE la sémantique de `triggers` (proposé : un seul événement déclencheur par transition, les autres en `observes` ou `precedes`).
Scinder `TR-W06` en début et achèvement, `TR-S02` en lecture et appel, `TR-C01` en gardes évaluées plus un événement de signature. Sinon marquer ces transitions « pas atomique non établi ».
Confiance : élevée sur l'absence de définition ; moyenne sur la lecture « pas atomique » (le texte peut vouloir une disjonction).

**C-02 (P1) `TR-D08` et `PeerAdmitted` posent par définition l'ordre que `ENR-04` doit vérifier, avec une connaissance que l'acteur n'a pas.**
Source : `TR-D08` garde « Invitation consommée de façon durable (CT-21) » ; `PeerAdmitted` instant « Postérieur à la consommation durable » ; `TR-D07` effet « avant toute émission de certificat et toute modification de l'admission » ; catalogue ENR-04 (aud-03) ; MEN-03 (catalogue l. 121 : faire varier la panne avant ou après la persistance) ; R-G6.
Objection. La garde cite la durabilité réelle, événement exogène (`InvitationConsumeDurable`, HYP-05), non observable par l'opérateur. Posée en garde, elle rend ENR-04 vraie par construction et supprime le contre-exemple « admission puis coupure ou instantané qui efface la consommation ».
`TR-C01` fait l'inverse pour le plancher (garde sur `FloorSyncCallReturned`, durabilité en « garde de sûreté candidate, à vérifier, pas à poser ») : les deux transitions sont incohérentes.
AUD-GATE CT-21 dit que `PeerAdmitted` est « postérieur à la consommation durable » ; le gate donne l'ordre, mais pas qu'il soit une garde observable par l'acteur.
Correction. Garde de `TR-D08` : `InvitationConsumeSyncReturned` en succès ; la durabilité reste hors garde (candidat « à vérifier », comme TR-C01) ; l'instant de `PeerAdmitted` dit « après » comme une propriété ENR-04 à vérifier, pas comme une définition. Ajouter la condition de projection correspondante.
Confiance : moyenne (la lettre du gate est ambiguë ; le risque de vacuité est réel).

### P2

**C-03 (P2) `status_ref` de plusieurs éléments « lecture de travail (gate) » : décision absente de `gate.yaml`.**
Source : `RestoreEffectApplied`, `SlotClearEffectApplied` (« gate AMB-02 L2 »), `RestoreAcknowledged` (« AMB-02 L3 ») ; `wg_gw.handshake_log` (« AMB-03 L1 »), `wg_orion.handshake_log` (« AMB-05 L1 ») ; `StaticPskConfigured` (« CT-19 C ») ; `EnrollmentDocumentImported` (« CT-22 ») ; `RequestRejected` (« CT-36 ») ; `RollbackTriggered` (« CT-12 »). Référence : gate.yaml `blocking_ambiguities` AMB-02 (« quatre événements » pour la pose seule), CT-19, CT-22, CT-36, CT-12.
Objection. Le gate découpe la pose d'un candidat ; il ne décide ni la restauration, ni le retrait, ni le journal fantôme (invention légitime du producteur, mais pas du gate), ni un événement « PSK statique configuré ». Étiqueter ces éléments « gate » leur donne une autorité qu'ils n'ont (R-G1).
Aucun contrôle ne vérifie `status_ref` (mutation « décision inexistante » non détectée).
Correction. Statut « extension du producteur d'une décision du gate » (ou `ouvert` avec Q-xx) et phrase d'explication ; faire vérifier par `check_*` que `status_ref` désigne un identifiant présent dans `gate.yaml`.
Confiance : élevée.

**C-04 (P2) `SlotReserved` est « défini par le texte » alors que le contrat le joint à la consommation du challenge.**
Source : `SlotReserved` ; contrat §13 rang 12, l. 2265-2266 (« consommation atomique du challenge et réservation de la génération, sous le même sérialiseur que la décision ») ; gate Q-05 (deux événements seulement).
Objection. Le gate sépare `ChallengeConsumed` de `RequestAccepted`. Séparer en plus `SlotReserved` (trois actions, PRJ-02, LIN-01) est un choix de plus, non étiqueté. `TR-S01` est aussi « texte » avec trois déclencheurs (voir C-01).
Correction. Statut gate étendu ou ouvert pour la séparation de `SlotReserved` ; dire que le texte joint les trois dans un seul rang.
Confiance : moyenne.

**C-05 (P2) `ConfirmationSent` (texte) : l'instant dit le contraire d'une clause qu'il cite.**
Source : `ConfirmationSent` ; contrat §7.3 l. 1050-1051 (C-07.3-02, citée) : « La confirmation est envoyée seulement après un handshake WireGuard réussi avec le slot nouvellement posé » ; §11.5 l. 1677 ; instant : « cette précondition n'est pas une propriété du candidat ».
Objection. Le contrat énonce bien un lien handshake ↔ slot posé ; ce qui manque est le mécanisme qui l'établit (§13 étape 8 : progression d'une séquence). Le producteur a raison de ne pas poser ce lien, mais l'instant doit rapporter ce que dit la clause, puis dire que le mécanisme ne l'établit pas. Même défaut léger dans `TR-A03` (garde).
Correction. Réécrire : « le texte dit après un handshake réussi avec le slot posé (§7.3) ; la garde vérifiable est la progression de la séquence d'Orion (§13 étape 8) ; le lien est ETAT-03. »
Confiance : élevée.

**C-06 (P2) `OrionPoseReferenceTaken` : définition tirée du Rust (R-G5).**
Source : instant « Aucune valeur de handshake n'est lue à cet instant : repère de temps pris avant l'appel de pose locale » ; IMPL D-34 ; AMB-05 L3 et L4 ; contrat l. 2324-2326, 1959-1961.
Objection. « Aucune valeur lue » et « avant l'appel » sont ce que fait le Rust (D-34), non ce que dit le texte. La lecture L4 d'AMB-05 (référence prise à la pose, avec valeur brute et séquence qui peuvent être remises à zéro) est exclue sans le dire. Le cas défavorable (confirmation envoyée sans handshake réel) devient inexprimable.
Correction. Définir l'événement comme « l'instant de référence d'Orion », paramètre `reference_kind ∈ {instant, valeur brute}` ; le Rust (D-34) en variante.
Confiance : moyenne.

**C-07 (P2) `SlotClearCallIssued` (texte) : l'ordre « plan de données d'abord » est généralisé hors de `release`.**
Source : `SlotClearCallIssued` instant (« pour la cause indiquée (release, vieillissement, échéance…). Le plan de données est touché avant l'état logique ») ; contrat l. 1124 (seule occurrence de « plan de données d'abord ») ; `TR-S10` et `TR-S11` sont `ouvert` ; `SlotClearEffectApplied` dit au contraire « peut précéder l'acquittement ou la mise à jour de l'état logique ».
Objection. L'ordre n'est écrit que pour `release` (§7.5). Pour le vieillissement et l'échéance, il vient du Rust (D-27) ou de l'habitude. Les deux événements du même bloc se contredisent sur l'ordre.
Correction. Restreindre l'ordre à `release` ; cause `aging` et `deadline` en statut ouvert ; harmoniser les deux instants.
Confiance : élevée.

**C-08 (P2) `TR-S05` : la garde exige l'acquittement de la restauration backend avant la restauration logique.**
Source : `TR-S05` garde « restauration backend acquittée en succès » ; contrat §11.3 l. 1648-1651 (aucun ordre) ; AUD-08 D-26, D-27 ; gate CT-12 (ne décide pas cet ordre).
Objection. L'ordre est celui du Rust. Pour un rollback le texte n'écrit pas « plan de données d'abord ». `TR-S05` (statut gate CT-12) l'impose en garde et réduit les entrelacements de VIE-08-A.
Correction. Garde : cause avant signature, génération courante. L'ordre acquittement → état logique en variante « implémentation » ou en question (Q-13 a).
Confiance : moyenne.

**C-09 (P2) Révocation paresseuse : texte du préambule présenté comme variante du Rust.**
Source : `SlotRevoked`, `PeerRemovedFromDataPlane`, `TR-S13`, `TR-W05` (variante D-17 uniquement) ; préambule l. 164-168 (C-P-102, C-P-103, absents des citations, 0 occurrence dans les deux YAML) ; AUD-08 D-17 (nature « ambigu », ordre non démontrable).
Objection. L'amendement du 2026-10-19 écrit que le slot apprend le retrait à la section suivante ou au balayage de 10 s. L'intervalle entre retrait du plan de données et passage en `revoked` est donc dans le texte, pas seulement dans le Rust. Il n'existe aucun événement du balayage ou de la confrontation à l'admission.
Correction. Citer C-P-102 et C-P-103 ; dire que D-17 ne porte que l'ordre non démontrable ; ajouter l'événement « slot confronté à l'admission » (section ou balayage) ou un `TimerExpired` typé.
Confiance : élevée.

**C-10 (P2) Chemins nominaux : flèches d'ordre, chemins incomplets ou mêlés.**
Source : SPEC-EVENTS §7 et `vie08.nominal_paths` NP-1 à NP-6.
Objection. NP-1 place `ReferenceObservationRead` après `CandidateDerivedAtGateway`, contre « placée au plus tôt » (§3.1, D-03). NP-2 (`static_psk`) omet lecture de référence, appel de pose, preuve de handshake, `FloorSyncCallReturned` : un modèle peut déclarer la non-vacuité exigée par B01 sans la preuve. NP-5 enchaîne deux causes alternatives (vieillissement puis échéance) et omet `SlotClearEffectApplied`. Les flèches suggèrent un ordre total que le document dit ne pas supposer.
Correction. Dire que les chemins sont des sous-ensembles ordonnés partiellement ; ajouter les événements du contrat §11.2 à NP-2 ; scinder NP-5.
Confiance : élevée.

**C-11 (P2) Vingt-deux événements sans effet d'état, non justifiés dans SPEC-STATE.**
Source : calcul sur `state.yaml` (aucun déclencheur ni écrivain) : `ChannelAuthenticatedAtGateway`, `ChannelAuthenticatedAtOrion`, `TlsFingerprintResolved`, `ChallengeRequested`, `ChallengeVerifiedByOrion`, `RequestSent`, `RequestReceived`, `RequestChecksPassed`, `CandidateDerivedAtGateway`, `GatewaySecretZeroized`, `ResponseSigned`, `ResponseSent`, `HandshakeReadByGateway`, `ConfirmationReceived`, `CommitSignatureFailed`, `CommitSent`, `CommitStreamFinished`, `RestoreCallIssued`, `InternalErrorEmitted`, `ReleaseReceivedByGateway`, `NetworkDeliveryFault`, `AdversaryMessageInjected`. SPEC-STATE ne cite que « events used by state: 132 of 154 » dans la sortie du script.
Objection. Beaucoup sont légitimes (Tamarin les porte par ses règles de messages). Mais `RestoreCallIssued` n'a pas de contrepartie de `gw.preparing_phase` alors que `InstallCallIssued` en a une ; `ResponseSent` n'a pas d'état alors que « ne part qu'après l'acquittement » (C-13-66) est une règle ; `HandshakeReadByGateway` est une lecture sans variable. Le lecteur ne sait pas lesquels sont volontairement hors état.
Correction. Tableau « événements sans transition » avec motif (porté par les messages, lecture pure, hors modèle d'état) ; ajouter l'état de `RestoreCallIssued`.
Confiance : élevée.

**C-12 (P2) Les contrôles ne couvrent pas les points sensibles de l'arbitrage.**
Source : `check_events.py`, `check_state.py`, tableau §2.
Objection. Non contrôlés : `status_ref` contre `gate.yaml` ; garde ou instant qui lie handshake et candidat (seules trois formules figées sont détectées dans `events.yaml`, aucune dans `state.yaml`) ; description du journal fantôme ; fusion d'événements par une transition ; `incoming_transitions` dérivé des `to` (déclaré, jamais recalculé) ; `exogenous` des événements du gate (redémarrage, pannes) ; concordance `.md` / `.yaml` (aucun des deux scripts ne lit le `.md`). Les en-têtes ne le disent pas.
Correction. Ajouter ces contrôles ou les lister dans `limits`.
Confiance : élevée (mesuré par mutation).

### P3

**C-13 (P3)** `ReferenceObservationRead` : l'instant dit « ne porte ni PSK, ni génération, ni transaction » ; `params` contient `transaction_id`.
**C-14 (P3)** `ProcessStarted` : `exogenous: false` alors que le gate retient un redémarrage exogène à instant libre (CT-27 A) ; `ProcessStopped` dit « écriture de fichier subsiste » alors que `TR-D05` laisse l'écriture « conservée ou perdue ».
**C-15 (P3)** `BackendSyncPeersFailed` : `exogenous: false`, mais l'échec du backend n'est pas maîtrisé par le protocole (comparer `InstallEffectApplied`, exogène).
**C-16 (P3)** `ProcessStarted` : « Orion recharge son profil » sans clause citée ; `ConfirmationReceived` : le délai de 45 s n'est dans aucune citation (§4.5 l. 748 existe) ; `StaleHandshakeDetectedByOrion` (texte) inclut dans l'instant « une erreur de lecture peut produire ce constat » (D-53, Rust).
**C-17 (P3)** `ChallengeConsumed` : la variante dit « la consommation n'est pas sous le sérialiseur du pair » ; AUD-08 D-10 écrit que l'absence de verrou par pair « n'est pas un manque » (D-10 resserré à l'ordre). Dire le fait sans le présenter comme défaut.
**C-18 (P3)** Nommage : `active` / `gw.active_transactions` alors que le contrat renomme `active` en `preparing` (l. 1550) ; variables de confiance `gen_client_cert`, `epoch_*`, `act_*` sans préfixe de domaine ; `TR-S06` parle de l'enregistrement « `active` ».
**C-19 (P3)** Writers : `wg_orion.handshake_log` et `wg_orion.published_observation` portent l'acteur « backend WireGuard gateway » ; `TR-W06` et `TR-W07` écrivent les deux côtés dans une seule transition (le paramètre `vantage` n'est pas dans la transition).
**C-20 (P3)** `IS-5` : `IG-08` importe ETAT-03, ETAT-04 et ETAT-06. Correctement déclaré « à instruire », mais le document doit dire qu'un modèle qui vérifie ces obligations ne part pas d'`IS-5`. `IS-1` déclare HYP-10 en précondition nommée sans garantie importée ; `gw.floor_runtime` « volatile » avec survie « conditionnelle » est ambigu (c'est la valeur relue du durable).
**C-21 (P3)** En-têtes : `events.yaml` n'est pas dans les `inputs` de SPEC-STATE alors que `check_state.py` le charge ; les YAML n'ont pas d'en-tête propre ; `limits` ne mentionne ni C-12 ni le statut non contrôlé des `status_ref`.
**C-22 (P3)** Absents : un événement de refus par compare-and-swap (C-11.1-31, 1558-1559 : « une opération devenue obsolète ne touche plus le backend ») — la garde n'existe que sur `RollbackSkippedStale` et `ReleaseNoOp` ; `InstallCallIssued` et `RestoreCallIssued` stales n'ont pas d'issue ; événement du balayage (voir C-09).
**C-23 (P3)** `HandshakeStarted` et `HandshakeCompleted` citent la clause même qui affirme que « un handshake apparu après la pose a nécessairement utilisé le candidat » (C-11.2-18) : utile pour tracer ETAT-03, mais ne fonde pas l'instant du début ou de la fin. À signaler dans `status_ref`.

## 4. Résultat de l'échantillon

Conformes (instant, garde, effet et statut dits ce que la clause dit) : `InstallCallIssued`, `InstallEffectApplied`, `InstallAcknowledged`, `OrionProfileInstalled`, `HandshakeStarted`, `HandshakeCompleted`, `HandshakePublished`, `HandshakeReadByGateway`, `HandshakeProofEvaluated`, `OrionHandshakeProofEvaluated`, `ConfirmationAccepted`, `FloorElevatedInMemory`, `FloorWriteRequested`, `FloorSyncCallReturned`, `FloorDurabilityEffective`, `FloorPersistFailed`, `CommitSignatureFailed`, `CommitSigned`, `RestorationDataDestroyed`, `SlotCommittedLogically`, `CommitSent`, `CommitVerifiedByOrion`, `OrionDeclaredUp`, `RollbackTriggered`, `RollbackSkippedStale`, `RestoreCallIssued`, `SlotRestoredLogically`, `RestPeriodStarted`, `PeerRemoveIssued`, `SlotRevoked`, `GatewaySlotsClearedAtStartup`, `PersistedFloorLoaded`, `ChallengeConsumed`, `RequestAccepted`, `ChallengeIssued`, `RequestChecksPassed`, `ReleaseApplied`, `ReleaseNoOp`, `RemovalDeferredDuringPreparing`, `DeferredRemovalCancelledByCommit`, `OrionPreviousPskReinscribed`, `TunnelConnectionClassified`, `ChallengeDestroyed`, `AttemptBudgetRestored`, `OrionReleaseOutcomeUnknown` (réserves mineures C-13, C-16, C-17 sur certains).
Non conformes ou à corriger : `ConfirmationSent` (C-05), `OrionPoseReferenceTaken` (C-06), `SlotClearCallIssued` et `SlotClearEffectApplied` (C-07), `SlotReserved` (C-04), `PeerAdmitted` (C-02), `PeerRemovedFromDataPlane` et `SlotRevoked` (C-09), `ProcessStarted` et `ProcessStopped` (C-14), `RestoreEffectApplied` et `RestoreAcknowledged` (C-03).
Événements « défini par le texte » reposant sur une interprétation : `SlotReserved`, `ConfirmationSent`, `SlotClearCallIssued`, `ProcessStarted` (partie Orion), `StaleHandshakeDetectedByOrion` (partie lecture en erreur).

Transitions contrôlées (environ 40) : `TR-S00`, `S00b`, `S01`, `S01x`, `S02`, `S03`, `C01`, `C02`, `S04`, `S05`, `S06`, `S07`, `S08`, `S09`, `S10`, `S11`, `S12`, `S13`, `S14`, `S15`, `S16`, `W01`, `W02`, `W05`, `W06`, `W07`, `W08`, `A01`, `A02`, `A03`, `A04`, `A05`, `A09`, `D01`, `D03`, `D05`, `D06`, `D07`, `D08`, `X01`.
Conformes : `S00`, `S00b` (statut ouvert Q-12 juste), `S01x`, `S03`, `C02`, `S06`, `S08`, `S09`, `S12`, `S14`, `S16`, `W01`, `W02`, `W05`, `W08`, `A02`, `A04`, `A05`, `A09`, `D01`, `D03`, `D05`, `D06`, `D07`.
À corriger : `S01`, `S02`, `C01`, `S05`, `W06`, `A04` (C-01) ; `D08` (C-02) ; `S05` (C-08) ; `S10`, `S11` (C-07) ; `S13`, `W05` (C-09) ; `A03` (C-05). `S15` conforme au gate (CT-27) sauf C-14.
Sens manquants cherchés dans §11 et §13 : voir C-09, C-22 ; aucun autre événement du texte absent trouvé dans les passages lus.

## 5. Respect de l'arbitrage

Respecté : cinq événements autour de la pose (lecture de référence, appel, effet, acquittement, pose Orion) sans ordre supposé entre les bouts (hors C-10) ; quatre événements par handshake plus lecture Orion ; `ChallengeConsumed` distinct de `RequestAccepted` ; `PeerAdmitted` abstrait ; révocation en `PeerRemovedFromDataPlane` et `SlotRevoked` (plus `PeerRemoveIssued`) ; redémarrage libre (`ProcessStopped` exogène, voir C-14) ; synchronisation et durabilité en deux événements, trois classes de panne ; trois variables de plancher ; quatre variables de génération et d'activation distinctes. Le producteur dit lui-même que les quatre sens de génération suivent une instruction du coordinateur que le gate ne confirme pas (SPEC-STATE §3) : honnête.
Écarts : C-03 (étiquettes « gate » sans décision), C-04 (séparation de `SlotReserved`), C-01 (fusion en transitions). Le producteur ne tranche pas un point que le gate laisse ouvert, sauf C-02 (ordre posé en garde) et C-04.

## 6. Circularité et verdicts

- Aucun événement ni paramètre du groupe `handshake` ne désigne le candidat. Fraîcheur et appartenance sont séparées (PRJ-01, PRJ-06, `HandshakeProofEvaluated`). Conforme à DEC-12.
- Journal fantôme : `wg_gw.handshake_log` et `wg_orion.handshake_log` ne sont lus par aucune transition ni garde ; ils sont écrits seulement par `TR-W06` et `TR-W07`. Ils ne donnent donc de connaissance à aucun acteur du protocole. Réserves : `TR-W06` écrit le PSK « sélectionné au début » égal au PSK du plan de données (HYP-09, déclarée) ; avec la fusion début/achèvement de C-01, ce journal ne peut pas représenter un handshake commencé avec l'ancien PSK et achevé après la pose. Étiquette « gate » (C-03).
- Invariants candidats `INV-C1` à `INV-C4` : statut « candidat, jamais acquis » (ou « variante laissée libre ») ; garanties importées `IG-01` à `IG-08` : statut « à instruire ». Conforme. `INV-C1` (IMP-05) est hors des destinataires SPEC-STATE de gate.yaml : le dire est honnête.
- Verdict ou atomicité établie : aucun verdict. `TR-C01` et `TR-S02` laissent croire à un pas atomique (C-01). `TR-D08` laisse croire à l'ordre ENR-04 acquis (C-02).

## 7. Rust (AUD-08)

Quatorze écarts comparés à AUD-08 gateway et orion : D-03, D-05, D-10, D-14, D-17, D-19, D-20, D-24, D-26, D-27, D-30, D-32, D-33, D-39. Tous reproduits fidèlement (D-05 : tension l. 1521 / 1596 ; D-10 : consommation avant validation ; D-39 : réinscription sur commit perdu).
Réserves : C-17 (D-10), C-09 (D-17 est « ambigu » dans AUD-08), C-06 et C-08 (définition ou garde tirée du Rust). Hors ces cas, le Rust n'a pas tranché une définition.

## 8. Utilisabilité aval

- VIE-08 en trois énoncés (`VIE-08-S` sûreté, `VIE-08-A` reprise avec HYP-06 et HYP-16, `VIE-08-I` intervention) : énonçables avec les événements fournis (`cleanup_responsibility`, `RestoreFailed`, `TransactionTaskCancelled`, `PeerRemoveIssued`, `ProcessStarted`, `PeerAdmitted`). Réserve : l'entrelacement de `VIE-08-A` dépend de C-01 et C-08.
- Les 14 conditions de projection sont rédigées comme conditions à vérifier, avec risque nommé ; aucune ne se présente comme un résultat. Les cinq états initiaux déclarent leurs garanties importées (sauf C-20 sur `IS-1`).
- `static_psk` côté Orion : le constat du producteur est cohérent avec AUD-08 orion (§6, l. 165 et 199 : l'import de profil refuse tout mode autre que `ml_kem` ; D-46 retiré). AUD-08 (l. 151) lit `settings.minimum_mode` avec défaut `ml_kem` sans dire si `static_psk` est atteignable par configuration : la formulation « configuration Orion posée hors de l'import signé v5 » de `IS-3` est une hypothèse du producteur, non une lecture d'AUD-08. Le contrat (l. 2804-2806) dit que `static_psk` reste un mode v5 explicite. Le point est bien porté comme ouvert (SPEC-STATE l. 525, `IG-04`, `IG-05`, Q-12). À reformuler : « aucune source lue ne montre comment Orion obtient ce mode » (confiance moyenne).

## 9. Cohérence interne

- `.md` ↔ `.yaml` : chiffres, marques T/G/O et exogènes, couche et déclencheurs des 60 transitions, statuts des 67 variables concordent (script ad hoc, aucune divergence).
- Chaque événement déclencheur ou écrivain existe (contrôlé par `check_state.py`).
- MODEL-SEMANTICS : 20 correspondances sur 20.
- En-têtes : champs présents, blobs exacts, `verdict: ouverte`, `limits` globalement honnêtes ; omissions en C-12 et C-21.

## 10. Ce que les scripts ne couvrent pas

Voir C-12 et le tableau §2 (lignes « non »). En outre : l'adéquation d'une citation à l'instant qu'elle fonde (seule la présence de la citation à la ligne est vérifiée) ; la cohérence entre un instant et les `params` ; la justesse du statut texte / gate / ouvert ; le contenu libre des `guard` et `effect`.

## 11. Ce que je n'ai pas relu

- Les événements d'enrôlement, de confiance et de rotation (§15, §18, AUD-07) et la plupart des variables de confiance et d'Orion : lus seulement par leurs statuts et par les tables.
- Les 81 événements hors échantillon : instants lus par recoupement des statuts, pas un par un.
- Les clauses `C-…` hors des lignes ouvertes (je n'ai ouvert que §11, §13 et le préambule ; les citations des autres sections sont validées mécaniquement, non lues).
- `LIN-14` et `LIN-15` (le producteur déclare lui-même qu'ils reposent sur des passages non lus) ; `ROTATION-CERTIFICATS.md` ; `code-map-*.yaml`.
- Aucune exécution, aucun modèle. Degré de confiance global : élevé sur les citations et la fidélité des événements du cœur de §11 et §13 ; moyen sur C-01, C-02, C-04, C-06, C-08 (lectures d'intention) ; non évalué sur la rotation.


## Seconde passe

Commit relu : 2f435862 (fusion de `formal-v5/spec-b11`, corrections du producteur). Méthode : scripts rejoués ; mutations rejouées (scripts copiés avec le `.md`, que les nouveaux contrôles lisent) ; contrat rouvert pour C-01, C-02, C-04, C-05, C-07, C-08, C-09 ; 25 des 27 transitions nouvelles lues ; événements modifiés lus.

### Sorties

```
events: 156 {'défini par le texte': 77, 'lecture de travail (gate)': 44, 'ouvert': 35}
clauses cited: 571 citations on 407 distinct clauses
model-semantics mapped: 20 of 20
ambiguities addressed to SPEC-EVENTS: 6, cited: 6, unhandled: 0
linearization points: 17; VIE-08 statements: 3; nominal paths: 8
errors: 0
---
variables: 67 {...inchangé...}
transitions with a linearization group: 13; related events: 73
transitions: 82 by layer {'acquittement': 4, 'confiance': 11, 'effet_backend': 15, 'exogene': 5, 'logique': 39, 'stockage': 8}
slot states: 5 (contract 5); initial states: 5; imported guarantees: 8
events used by state: 135 of 156; without state effect (justified): 21
candidate invariants: 4; projection conditions: 16
ambiguities addressed to SPEC-STATE: 3, cited: 3, unhandled: 0
citations: 535
errors: 0
```

Blobs d'`inputs` des deux en-têtes : contrôlés de nouveau, voir ci-dessous (`events.yaml` figure maintenant dans SPEC-STATE).

### Mutations rejouées

Détectées comme en première passe : toutes celles du tableau §2 qui l'étaient. Détectées maintenant, non détectées avant : `status_ref` inventé ; événement « gate » rétrogradé en « texte » ; `ProcessStopped` et `ProcessStarted` non exogènes ; `committed` privé de `TR-S05` entrant ; variable sans usage ; journal fantôme décrit avec le PSK candidat ; `TR-C01` à deux déclencheurs ; redémarrage dont le déclencheur est `ProcessStopped` ; `TR-C01` sans événements liés ; formule « fait avec le PSK candidat, ce qui est établi » dans un instant.
Toujours non détectées : durabilité réelle réintroduite dans le texte de la garde de `TR-D08`, ou comme déclencheur (seul `related_events` contenant `InvitationConsumeDurable` est refusé) ; paramètre « durable » sur `PeerAdmitted` ; garde de `TR-W06b` redécrite comme atomique avec le début et liée au candidat ; `RequestAccepted` décrit comme atomique avec `ChallengeConsumed` ; même formule d'appartenance au candidat dans un instant hors des motifs figés (`TR-W06b` : non détectée en garde).

### Les 23 constats

| Constat | Résultat | Motif |
| --- | --- | --- |
| C-01 P1 | levé en partie | Un seul `trigger` par transition (contrôlé) ; `TR-S02`, `TR-W06`, `TR-OW02` scindées en a/b ; `TR-W06b` autorise l'entrelacement début/achèvement ; `TR-C01` : `CommitSigned` seul, les autres événements en gardes liées, ordre du texte (§11.2 étapes 1 à 5). Reste N-01. |
| C-02 P1 | levé | `TR-D08` : déclencheur `PeerAdmitted`, lié `InvitationConsumeSyncReturned`, garde sans durabilité ; instant de `PeerAdmitted` dit que l'ordre est ENR-04 à vérifier ; `TR-D07` scindée en a (écriture), b (appel), c (durabilité, HYP-05). Contrôle partiel (voir mutations). |
| C-03 P2 | levé | Restauration, retrait, journaux fantômes, `StaticPskConfigured`, `HandshakeReadByOrion`, `OrionHandshakeProofEvaluated` passent à `ouvert` avec phrase d'extension ; `status_ref` contrôlé. Contestations jugées ci-dessous. |
| C-04 P2 | levé | `SlotReserved` et `TR-S01` `ouvert` (Q-05) ; instant : le texte joint les trois au rang 12 (§13 l. 2265-2266), la séparation est une extension. |
| C-05 P2 | levé | `ConfirmationSent` et `TR-A03` : §7.3 l. 1050-1051 rapporté, garde = progression de la séquence d'Orion, lien = ETAT-03, statut `ouvert` Q-01. |
| C-06 P2 | levé | `reference_kind` (instant ou valeur brute) ; D-34 en variante. |
| C-07 P2 | levé | Ordre « plan de données d'abord » limité à `release` (§7.5 l. 1124, seule occurrence) ; `SlotClearCallIssued` et `SlotClearEffectApplied` `ouvert` Q-13 ; `TR-S10` et `TR-S11` ne portent aucun ordre. |
| C-08 P2 | levé | Garde de `TR-S05` sans acquittement ; `TR-S05a` (appel) et `TR-S05b` (acquittement) ouvertes Q-13 ; ordre dit non écrit. |
| C-09 P2 | levé | C-P-102 et C-P-103 cités ; `SlotAdmissionReconciled` ajouté (gate CT-55) et lié à `TR-S13` (LIN-03) ; statut du préambule dit non tranché (AMB-99). Lu contre l. 164-168 : fidèle. |
| C-10 P2 | levé | NP en ensembles, NP-2 complété (lecture de référence, appel, acquittement, preuve, plancher), NP-5 scindé en 5a, 5b, 5c ; NP-1 sans ordre contraire à « au plus tôt ». |
| C-11 P2 | levé | 21 événements justifiés par catégorie (contrôlé) ; `RestoreCallIssued` et `RestoreAcknowledged` ont des transitions ; `StaleOperationRefused` justifié. |
| C-12 P2 | levé en partie | Ajoutés : `status_ref` contre gate.yaml, exogénéité du gate, `.md` ↔ `.yaml`, déclencheur unique, entrantes dérivées, variable sans usage, journal fantôme. Restent non couverts (dits dans `limits`) et vérifiés par mutation : durabilité en garde, atomicité écrite en texte libre. |
| C-13 P3 | levé | Transaction dite étiquette de mémorisation. |
| C-14 P3 | levé | `ProcessStarted` exogène ; `ProcessStopped` « conservée ou perdue ». |
| C-15 P3 | levé | `BackendSyncPeersFailed` exogène. |
| C-16 P3 | levé | Phrase Orion retirée ; C-04.5-12 ajoutée à `ConfirmationReceived` ; lecture en erreur déplacée en variante. |
| C-17 P3 | levé | Absence de verrou par pair dite sans la présenter comme défaut. |
| C-18 P3 | levé | `gw.preparing_transactions`, préfixe `trust.` ; `TR-S06` dit `active` dans le Rust. |
| C-19 P3 | levé | Transitions par `vantage` ; acteur par `vantage` sur `HandshakeStarted`. |
| C-20 P3 | levé | `IS-5` interdit de partir de là pour ETAT-03, ETAT-04, ETAT-06 ; `IS-1` : HYP-10 sans garantie importée ; note de survie de `gw.floor_runtime` claire. |
| C-21 P3 | levé | `events.yaml` dans les `inputs` de SPEC-STATE ; `limits` complétée ; contestation sur l'en-tête des YAML jugée fondée. |
| C-22 P3 | levé | `StaleOperationRefused` (C-11.1-31, 32, 46, texte : fidèle à l. 1558-1559) ; `SlotAdmissionReconciled`. |
| C-23 P3 | levé | Instants de `HandshakeStarted` et `HandshakeCompleted` disent que les clauses tracent ETAT-03 sans fonder l'instant. |

Total : 21 levés, 2 levés en partie (C-01, C-12), 0 maintenu.

### Avis sur les contestations

- C-03, `EnrollmentDocumentImported` (CT-22), `RequestRejected` (CT-36), `RollbackTriggered` (CT-12) : contestation fondée. `gate.yaml` contient les trois décisions (deux profils de constante pour la transition consécutive, ensemble de codes publics `{protocol, rejected}`, deux propriétés élémentaires de rollback avec cause hors liste en divergence) et elles portent sur l'objet des événements (import du document ; refus au rang 1 ; déclenchement de la restauration). Mon constat était trop large sur ces trois. Retiré.
- C-21, pas d'en-tête RESULT-HEADER dans les YAML : contestation fondée. `RESULT-HEADER.md` vise « chaque livrable » avec un bloc dans le `.md` ; les YAML sont des données référencées par les `inputs` et portent `task`, `batch`, `baseline_revision`.

### Constats nouveaux

**N-01 (P2) Effets groupés par `related_events` sans groupe LIN : atomicité de fait.**
Source : `state.yaml` `TR-A04`, `TR-A05`, `TR-A08`, `TR-A10`, `TR-A11`, `TR-S10`, `TR-S11`, `TR-OW01`, `TR-D09`, `TR-E01`, `TR-X01`, `TR-W09` ; règle SPEC-STATE §1 (« aucun ordre ni atomicité n'est affirmé ») ; D-32.
Objection. Pour ces transitions, des événements « liés » ont leurs propres écritures de variables dans la même transition (par exemple `TR-A04` : `OrionReceiptStored`, `AttemptBudgetRestored`, `OrionFloorElevationDispatched` avec `OrionDeclaredUp`, fermeture de la connexion comprise). Le pas écrit donc ces effets ensemble, alors que D-32 dit que le Rust ferme avant de vérifier le commit, et que seules 13 transitions déclarent un groupe LIN. La règle affichée et le contenu divergent.
Correction. Soit déclarer un groupe LIN (ou une note « pas de modèle, non atomique dans le contrat ») pour chacune, soit scinder les effets qui ont une écriture propre ; au minimum `TR-A04` (fermeture et déclaration `Up`).
Confiance : moyenne (le texte de la règle peut se lire « effets accompagnants » par commodité).

**N-02 (P3) `TR-T02a` à `TR-T02e` : cinq transitions à garde et effet identiques.**
Chacune dit « Met à jour sa propre variable ; un redémarrage de la gateway vide les slots », y compris pour `OrionGenerationSwitched` et `CaLeafsActivated` où la phrase est sans objet ; seule la variable change. Fondement (C-15.4-14, 15, C-12.3-31, C-03.3-05) partagé et statut `ouvert` Q-07 justes, mais les effets ne disent rien de spécifique. Correction : effet propre à chaque activation ou renvoi explicite à `activation_senses`.
Confiance : élevée.

**N-03 (P3) Contrôle C-02 partiel.** Le producteur écrit « contrôle ajouté » ; il ne refuse que `InvitationConsumeDurable` dans `related_events` de `TR-D08`. Les mutations « garde avec durabilité » et « déclencheur durable » passent. Correction : refuser toute mention de `Durable` dans `guard` et `trigger` de `TR-D08`, ou le dire dans `limits`.
Confiance : élevée (mesuré).

Régressions cherchées et non trouvées : ordre ou atomicité entre pose gateway et pose Orion (aucun lien dans `TR-S02a/b`, `TR-A02a/b`, `TR-OW01`) ; circularité handshake ↔ candidat (`TR-W06a/b`, `TR-OW02a/b`, `TR-OW03` : garde sur le PSK effectif sélectionné au début, HYP-09, journal non lu par une garde, `TR-W06b` avec session dérivée du PSK du début) ; durabilité en garde (corrigée pour l'admission ; `TR-C01` garde sur `FloorSyncCallReturned`, inchangée) ; verdicts (aucune formule de verdict ; invariants « candidat », garanties « à instruire ») ; nouveaux statuts : `ouvert` pour tout ce que le gate ne décide pas, `StaleOperationRefused` « texte » conforme à C-11.1-32, `TR-X02a/b/c` sans clause (sources externes, `ouvert` Q-03) acceptable. Les 27 transitions nouvelles sont des scissions de transitions existantes (mêmes clauses) ou des transitions de confiance et d'adversaire déjà couvertes par des événements ; aucune ne crée un comportement absent du texte ou d'AUD-08.

### Verdict final

Accepté avec réserves. Aucun P0, aucun P1 ouvert. Réserves : N-01 (P2) à corriger avant que TLA+ ne projette `TR-A04` et les transitions du même type ; N-02 et N-03 (P3) ; les limites déjà dites pour les contrôles (adéquation citation/instant, contenu libre) ; rotation, enrôlement et événements hors échantillon toujours non relus.
