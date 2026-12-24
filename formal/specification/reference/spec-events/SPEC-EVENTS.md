---
task: SPEC-EVENTS
batch: B11
repo_sha: cec8e22e   # git rev-parse --short HEAD au départ ; sources normatives inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: formal/AGENTS.md   # entier
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3
  - path: formal/ACCEPTANCE-CRITERIA.md   # entier
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md   # entier
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/governance/DECISIONS.md   # entier (DEC-11, DEC-12, DEC-16 en particulier)
    git_blob_or_sha256: 9ef72f65a93bc85a645e7c8192b85f4cef907136
  - path: formal/specification/MODEL-SEMANTICS.md   # entier
    git_blob_or_sha256: d53dff04f1fab3b69117b25482bd1478a459de1b
  - path: formal/specification/INTERFACE-CONTRACTS.md   # entier
    git_blob_or_sha256: 320259a1fe6679b8e6ffb963a326a6bb0b85825b
  - path: formal/specification/audit/aud-gate/AUD-GATE.md   # entier
    git_blob_or_sha256: 27fd9d9307f05194824e1e93d22bbf149233acd6
  - path: formal/specification/audit/aud-gate/gate.yaml   # entier (par script pour les registres)
    git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d
  - path: formal/specification/audit/aud-09/AUD-09.md   # §5 (propositions P-01 à P-24)
    git_blob_or_sha256: bef63866a0e64102a06e49ce614bb9bf0645c554
  - path: formal/specification/audit/aud-01/README.md   # §0 (règles de lecture)
    git_blob_or_sha256: 005867d9eef00f448f9930106291fb420f7d7bec
  - path: formal/specification/audit/aud-01/clauses-00.yaml   # chargé par script ; clauses C-P-88 et C-P-95 à C-P-110 lues
    git_blob_or_sha256: 73b26661bf8297c678d7857e30501ccb662ad108
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml   # chargé par script ; résumés des §3.3, 4.5, 5.3, 6, 7.1 à 7.6, 8.4 lus
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87
  - path: formal/specification/audit/aud-01/clauses-11-15.yaml   # chargé par script ; résumés des §11 à §15 lus
    git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8
  - path: formal/specification/audit/aud-01/clauses-16-22.yaml   # chargé par script ; résumés des §16, 17.3, 19 lus
    git_blob_or_sha256: 49c9f68efcc2879e4a5db47df6b7d95732f0a744
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md   # lignes 130-180, 733-803, 882-948, 1037-1194, 1509-2385 ; le reste par l'index AUD-01
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed
  - path: formal/specification/audit/aud-08/AUD-08-gateway.md   # lignes 70-337 (§1 à §9, §10 à §12 partiels)
    git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2
  - path: formal/specification/audit/aud-08/AUD-08-orion.md   # lignes 90-207 (§1 à §10)
    git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871
  - path: formal/specification/audit/aud-05/ambiguities.yaml   # par script : 9 ambiguïtés adressées en entier, titres et questions des 101
    git_blob_or_sha256: 5b04d5c2cf1d707c4ddf4f2e7849c88b3484fd9c
  - path: formal/specification/audit/aud-04/conflicts.yaml   # par script : identifiants, CT-12, CT-19, CT-21, CT-27, CT-55
    git_blob_or_sha256: 94054e002a946748de42767f1285fec05076e031
  - path: formal/specification/audit/aud-06/implicit.yaml   # par script : identifiants et titres des 33 entrées
    git_blob_or_sha256: 704ce0077821fe532441c4fab07bf5e19853b3b1
  - path: formal/specification/audit/aud-03/coverage.yaml   # par script : 51 obligations et énoncés
    git_blob_or_sha256: 9aab4769691ed24a6a741287a25324453431cc41
  - path: formal/TASK-REGISTRY.yaml   # par script : identifiants et titres des lots
    git_blob_or_sha256: 53cf2f089b72d1deb11563eefca323cd4dcf790d
  - path: formal/specification/audit/aud-07/AUD-07.md   # §1, §2, §3, §6, §7
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # lignes 23-114 et 163-201 ; VIE-08 et MEN-xx par recherche
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/governance/gov-review/ARBITRAGE-B01.md   # lignes 41 et 81 (conditions B11) par recherche
    git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01
  - path: formal/governance/OPEN-QUESTIONS.md   # identifiants Q-01 à Q-19 par recherche
    git_blob_or_sha256: caafd2d5f45e514384c805cd91214f2996c5b162
  - path: formal/BATCHES.yaml   # entrée B11
    git_blob_or_sha256: 2ecfef2c2fd1d6c17e33b1fbe8d20ee9f60f362e
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/reference/spec-events/check_events.py
bounds: n/a (lecture, définition et contrôle mécanique ; aucun outil de preuve, aucun build, aucun accès réseau)
verdict: ouverte
limits: >-
  Catalogue produit par lecture des clauses citées, d'AUD-08, d'AUD-07 et des registres ; aucun modèle, aucun verdict.
  Les citations sont contrôlées mécaniquement à la baseline fced071d ; les `status_ref` sont contrôlés contre gate.yaml (identifiant et lecture nommée), mais ni l'adéquation d'une citation à l'instant qu'elle fonde, ni le contenu libre des instants, gardes et effets ne le sont ; le choix de la clause qui fonde chaque événement et la fidélité du résumé d'instant restent à relire par échantillon.
  Seuls les passages listés dans inputs ont été lus dans le contrat ; les autres clauses viennent de l'index AUD-01, dont les résumés ne sont pas relus.
  Le Rust n'est connu que par AUD-08 (carte de lecture, aucune exécution) ; code-map-*.yaml n'a pas été ouvert.
  Les événements de confiance (rotation) reposent sur AUD-07 ; ROTATION-CERTIFICATS.md n'a pas été relu.
  Aucune atomicité n'est affirmée ; la liste du §5 est une liste de questions à vérifier.
reviewer: "relecteur Sonnet indépendant de B11, deux passes, accepté avec réserves (REVIEW-B11.md)"
artifacts: n/a (aucun artefact hors Git)
---

# SPEC-EVENTS : catalogue des événements partagés et points de linéarisation à vérifier

Ce lot fixe le vocabulaire d'événements que Tamarin, TLA+ et le modèle temporel projetteront. Il ne modélise rien et ne rend aucun verdict. `events.yaml` (lisible par machine) fait foi ; ce document le résume. Le contrôle est `check_events.py`.

**Chiffres.** 156 événements (77 définis par le texte, 44 en lecture de travail du gate, 35 ouverts ; 22 exogènes), 20 correspondances avec `MODEL-SEMANTICS.md`, 17 points de linéarisation à vérifier, 3 énoncés `VIE-08` préparés, 8 chemins nominaux.

## 1. Règles de lecture

| Règle | Application |
| --- | --- |
| Un événement ne prouve rien | Aucun événement du groupe `handshake` n'a de paramètre qui désigne le candidat ; le contrôle le vérifie. L'appartenance d'un handshake au PSK candidat est l'obligation `ETAT-03`, à établir (DEC-12). Fraîcheur et appartenance restent deux énoncés. |
| Plusieurs instants admis par le texte | Un événement par instant (pose en cinq, handshake en quatre, durabilité en trois, `release` en trois). Aucun choix n'est fait quand un paramètre ou un ordre libre suffit (R-G3). |
| Statut de l'instant | `défini par le texte` (clause citée), `lecture de travail (gate)` (décision de `gate.yaml` nommée dans `status_ref`, sans corriger le texte, R-G1), ou `ouvert` (question Q-xx). Le plus défavorable au protocole est instruit d'abord (R-G2). |
| Variante « implémentation » | Quand AUD-08 lit autre chose que le texte (écart D-xx, `gate.yaml` `rust_divergences`), l'événement porte `implementation_variant`. Le Rust ne tranche jamais la définition (R-G5). |
| Source externe | Les événements d'Astra, d'adversaire, de stockage et d'horloge s'appuient en partie sur le catalogue ou AUD-07 ; ils portent `external_sources` quand le contrat est muet. |
| Exogène | Instant libre, hors de la maîtrise du protocole (effet réel backend, durabilité, redémarrage, horloge, réseau). |

## 2. Vue d'ensemble par groupe

Marques : T défini par le texte, G lecture de travail du gate, O ouvert, `*` exogène.

| Groupe | Événements |
| --- | --- |
| Enrôlement et admission | `EnrollmentInvitationIssued` T, `OperatorAnchorPinned` T, `EnrollmentRequestCreated` T, `EnrollmentRequestChecked` T, `InvitationMarkedConsumed` T, `InvitationConsumeSyncReturned` G, `InvitationConsumeDurable` G*, `CertificatesIssued` T, `PeerAdmitted` G, `EnrollmentDocumentIssued` T, `EnrollmentDocumentImported` G, `GatewayBootstrapRequestProduced` T, `GatewayLeafIssued` T, `TrustDomainInitialized` T, `StaticPskConfigured` O, `FloorLoweredLocally` G |
| Canal, permis et challenge | `QuicAddressValidated` T, `NegotiationPermitAcquired` T, `NegotiationPermitReleased` O, `ChannelAuthenticatedAtGateway` T, `ChannelAuthenticatedAtOrion` T, `TlsFingerprintResolved` T, `ChallengeRequested` T, `ChallengeIssued` T, `ChallengeVerifiedByOrion` T, `ChallengeDestroyed` T |
| Requête, acceptation et refus | `RequestSent` T, `RequestReceived` T, `RequestChecksPassed` T, `RequestRejected` G, `ChallengeConsumed` G, `RequestAccepted` G, `TransactionIdRecorded` T, `InternalErrorEmitted` G |
| Réservation, dérivation, réponse | `SlotReserved` O, `GenerationCounterExhausted` G, `CandidateDerivedAtGateway` T, `CandidateDerivedAtOrion` T, `GatewaySecretZeroized` O, `OrionSecretZeroized` O, `ResponseSigned` T, `ResponseSent` T, `ResponseVerifiedByOrion` T |
| Pose (gateway et Orion) | `ReferenceObservationRead` G, `InstallCallIssued` G, `InstallEffectApplied` G*, `InstallAcknowledged` G, `BackendSyncPeersFailed` G*, `OrionPoseReferenceTaken` G, `OrionInstallCallIssued` G, `OrionProfileInstalled` G*, `OrionInstallReturned` G, `OrionPeerSessionReset` T |
| Handshake WireGuard | `HandshakeStarted` G*, `HandshakeCompleted` G*, `HandshakePublished` G, `HandshakeReadByGateway` G, `HandshakeReadByOrion` O |
| Confirmation et preuve | `ConfirmationSent` T, `ConfirmationReceived` T, `ConfirmationAccepted` T, `HandshakeProofEvaluated` G, `OrionHandshakeProofEvaluated` O |
| Plancher et durabilité | `FloorElevatedInMemory` G, `FloorWriteRequested` G, `FloorSyncCallReturned` G, `FloorDurabilityEffective` G*, `FloorPersistFailed` T |
| Commit, réception, fermeture | `CommitSignatureFailed` T, `CommitSigned` T, `RestorationDataDestroyed` T, `SlotCommittedLogically` O, `CommitSent` T, `CommitStreamFinished` T, `CommitReceivedByOrion` T, `CommitVerifiedByOrion` T, `OrionDeclaredUp` T, `OrionReceiptStored` T, `OrionFloorElevationDispatched` O, `QuicConnectionClosed` O* |
| Négociation côté Orion, reprise | `OrionNegotiationStarted` T, `OrionNegotiationEnded` T, `NegotiationAttemptFailed` T, `RetryScheduled` G, `AttemptBudgetExhausted` G, `AttemptBudgetRestored` T, `RenegotiationTriggered` G, `StaleHandshakeDetectedByOrion` T |
| Rollback et restauration | `TransactionTaskCancelled` T, `RollbackTriggered` G, `RollbackSkippedStale` T, `RestoreCallIssued` T, `RestoreEffectApplied` O*, `RestoreAcknowledged` O, `RestoreFailed` O, `SlotRestoredLogically` T, `RestPeriodStarted` T, `StaleOperationRefused` T |
| Renouvellement et restauration côté Orion | `TunnelConnectionClassified` T, `OrionRollbackTriggered` T, `OrionPreviousPskReinscribed` T*, `OrionRestoreFailed` T |
| `release` et déconnexion | `OrionDisconnectRequested` T, `ReleaseRequestedByOrion` T, `ReleaseReceivedByGateway` T, `ReleaseApplied` T, `ReleaseNoOp` T, `ReleaseResponded` G, `OrionReleaseOutcomeUnknown` T, `OrionAdapterTornDown` O* |
| Vieillissement, échéance et retrait | `SlotClearCallIssued` O, `SlotClearEffectApplied` O*, `SlotClearedLogically` T, `LifetimeClockStarted` O, `LifetimeDeadlineReached` O, `AgingThresholdCrossed` O, `RemovalDeferredDuringPreparing` T, `DeferredRemovalCancelledByCommit` T, `DeferredRemovalAppliedAfterRollback` T, `OrionPskExpired` O |
| Révocation | `PeerRemoveIssued` T, `PeerRemovedFromDataPlane` G*, `SlotRevoked` G, `SlotAdmissionReconciled` G |
| Hot-reload | `NetworkConfigReloaded` T, `NetworkConfigReloadFailed` O, `RuntimeSecretsAdopted` T |
| Redémarrage, panne et restauration d'instantané | `ProcessStopped` G*, `PowerLost` G*, `SnapshotRestored` G*, `ProcessStarted` T*, `GatewaySlotsClearedAtStartup` T, `StartupSyncPeersCalled` O, `StartupSyncPeersEffectApplied` O*, `PersistedFloorLoaded` T |
| Rotation des identités (vue de la négociation) | `TrustTransitionDecided` O, `TrustTransitionPublished` O, `OrionTrustStateUpdated` G, `GatewayIdentityActivated` G, `OrionGenerationSwitched` O, `ClientGenerationCommitted` O, `ClientGenerationAdmissionActivated` O, `CaLeafsActivated` G, `TrustGenerationRetired` O, `TrustRevocationDecided` O, `GatewayTrustStateRead` G, `OrionTrustStateRead` G |
| Adversaire et divulgations | `SecretDisclosed` O, `SigningCapabilityGranted` O, `LateDecryptionCapabilityGranted` O, `NetworkDeliveryFault` T*, `AdversaryMessageInjected` T* |
| Horloge, suspension, échéances | `ClockRead` O, `WallClockStepped` T*, `HostSuspended` T*, `TimerExpired` O |

## 3. Événements dont la définition applique une décision du gate

### 3.1 Pose côté gateway : cinq événements (AUD-GATE §3, `AMB-02`)

Aucun ordre n'est supposé entre les bouts. Le contrat n'en nomme que deux (« immédiatement avant la pose », « acquittement »).

| Événement | Acteur | Instant | Remarque |
| --- | --- | --- | --- |
| `ReferenceObservationRead` | gateway | lecture de la valeur de handshake du backend, mémorisée dans `preparing` | Placée au plus tôt (avant dérivation et signature) dans le contrat permissif. D-03. |
| `InstallCallIssued` | gateway | envoi de l'`InstallPskRequest` au contrôleur | Le backend porte encore l'ancien PSK. |
| `InstallEffectApplied` | backend WireGuard gateway | effet réel sur configuration runtime, pair backend, slot noyau | Peut précéder ou suivre l'acquittement, survivre à l'annulation du demandeur. |
| `InstallAcknowledged` | gateway | résultat reçu par Helios (succès ou erreur) | Une erreur n'exclut pas l'effet. |
| `OrionProfileInstalled` | backend WireGuard Orion | effet réel côté Orion | Précédé de `OrionPoseReferenceTaken` (un repère de temps, aucune valeur lue) et de `OrionInstallCallIssued`, suivi de `OrionInstallReturned`. |

### 3.2 Handshake : quatre événements (`AMB-03`, `AMB-01`, `AMB-05`)

`HandshakeStarted` (début), `HandshakeCompleted` (achèvement), `HandshakePublished` (publication par le backend), `HandshakeReadByGateway` (lecture par Helios). Le paramètre `vantage` distingue le plan de données gateway et celui d'Orion : deux observations indépendantes, sans identifiant commun (AMB-05 L1). `HandshakeReadByOrion` est la lecture d'Orion. `HandshakeProofEvaluated` est le résultat de la comparaison de la gateway ; son contenu dépend du contrat d'observation (permissif, strict, implémentation, `gate.yaml` `AMB-01`) qui relève de `SPEC-INTERFACES`. Les trois contrats sont des restrictions de ce vocabulaire, pas des événements.

### 3.3 Challenge et acceptation (Q-05, D-10)

`ChallengeConsumed` et `RequestAccepted` sont deux événements. Le texte de la baseline les voulait « la même opération » (C-06.1-13) ; depuis D-86, la consommation (rang 1, locale à la connexion) précède l'acceptation (§6.1 règle 5). La lecture de travail les sépare pour que `FRA-02-P06` vérifie leur ordre. `RequestChecksPassed` nomme les rangs 1 à 12 qui précèdent la réservation dans l'ordre normatif ; le Rust consomme d'abord (variante D-10), ce qui est l'ordre normatif depuis D-86 (rang 1).

### 3.4 Durabilité (`AMB-30`)

| Famille | Demande | Appel de synchronisation (événement du protocole) | Durabilité réelle (stockage, HYP-05) |
| --- | --- | --- | --- |
| Plancher | `FloorWriteRequested` | `FloorSyncCallReturned` | `FloorDurabilityEffective` |
| Invitation | `InvitationMarkedConsumed` | `InvitationConsumeSyncReturned` | `InvitationConsumeDurable` |

Trois classes de panne : `ProcessStopped` (arrêt du processus), `PowerLost` (coupure de courant), `SnapshotRestored` (restauration d'un instantané, hors garantie, Q-08). La durabilité réelle n'est jamais déduite de l'appel de synchronisation.

### 3.5 Révocation, redémarrage, admission

- **Révocation (CT-55).** `PeerRemoveIssued`, `PeerRemovedFromDataPlane` et `SlotRevoked` sont trois événements ; l'intervalle entre les deux derniers est porté par le modèle. D-17 : la gateway apprend le retrait paresseusement.
- **Redémarrage (CT-27).** `ProcessStopped` puis `ProcessStarted` sont exogènes à instant libre ; `GatewaySlotsClearedAtStartup`, `StartupSyncPeersCalled` et `StartupSyncPeersEffectApplied` séparent le vidage logique de l'effet backend (IMP-12 : le PSK du noyau survit ou non).
- **Admission (CT-21).** `PeerAdmitted` est abstrait et postérieur à la consommation durable de l'invitation (CT-21 ; événements `InvitationConsumeSyncReturned` et `InvitationConsumeDurable`) ; l'acteur et le canal réels sont rapprochés par `RUST-09`.
- **Plancher `static_psk` (CT-19).** `StaticPskConfigured` et `FloorLoweredLocally` sont des préconditions nommées, hors protocole ; la part admission de ce mode reste ouverte (Q-12).

## 4. Table de correspondance avec `MODEL-SEMANTICS.md`

| Ancien nom | Action | Nouveaux événements | Motif |
| --- | --- | --- | --- |
| `PeerAdmitted` | conservé | `PeerAdmitted` | Reste abstrait et postérieur à la consommation durable de l'invitation (CT-21). Paramètre `readmission` pour la réadmission d'une clé retirée. |
| `ChannelAuthenticated` | scindé | `ChannelAuthenticatedAtGateway`, `ChannelAuthenticatedAtOrion` | Un événement par côté : la gateway accepte l'identité cliente, Orion accepte l'identité de la gateway. |
| `ChallengeIssued` | conservé | `ChallengeIssued` | S'ajoutent ChallengeRequested, ChallengeVerifiedByOrion et ChallengeDestroyed. |
| `ChallengeConsumed` | conservé et séparé | `ChallengeConsumed`, `RequestChecksPassed` | Distinct de RequestAccepted (Q-05, D-10). RequestChecksPassed nomme les rangs 1 à 12 qui précèdent la réservation dans l'ordre normatif. |
| `RequestAccepted` | conservé et séparé | `RequestAccepted` | Décision d'acceptation seule ; ne contient ni consommation, ni réservation. |
| `SlotReserved` | conservé | `SlotReserved`, `GenerationCounterExhausted` | La génération épuisée devient un événement propre (CT-18). |
| `PSKDerived` | renommé et scindé | `CandidateDerivedAtGateway`, `CandidateDerivedAtOrion` | Le nom `PSK` est abandonné : en `static_psk` rien n'est dérivé, un PSK configuré est sélectionné. Le candidat est un identifiant de modèle. |
| `PSKInstalled` | scindé | `ReferenceObservationRead`, `InstallCallIssued`, `InstallEffectApplied`, `InstallAcknowledged`, `OrionProfileInstalled` | AUD-GATE §3 : cinq événements autour de la pose, sans ordre supposé entre les deux bouts. Orion ajoute OrionPoseReferenceTaken, OrionInstallCallIssued, OrionInstallReturned. Le nom ancien ne doit plus être employé seul. |
| `BackendAcknowledged` | renommé et élargi | `InstallAcknowledged`, `RestoreAcknowledged`, `OrionInstallReturned` | Un acquittement par famille d'opération backend (pose, restauration, retrait) ; le retrait n'a pas d'événement d'acquittement séparé dans ce lot (SlotClearCallIssued, SlotClearEffectApplied, SlotClearedLogically). |
| `HandshakeOccurred` | scindé | `HandshakeStarted`, `HandshakeCompleted` | AUD-GATE §3 : début et achèvement distincts. Aucun des deux ne lie le handshake au candidat. |
| `HandshakePublished` | conservé | `HandshakePublished` | Paramètre `vantage` : gateway ou Orion. |
| `HandshakeObserved` | renommé et scindé | `HandshakeReadByGateway`, `HandshakeReadByOrion`, `ReferenceObservationRead` | La lecture par Helios et la lecture par Orion sont deux événements ; la lecture de référence est un cas nommé de la première. |
| `ConfirmationAccepted` | conservé | `ConfirmationAccepted`, `HandshakeProofEvaluated` | La validation de la preuve backend était déjà « représentée séparément » : elle devient HandshakeProofEvaluated. |
| `FloorPersisted` | scindé | `FloorSyncCallReturned`, `FloorDurabilityEffective`, `FloorWriteRequested`, `FloorElevatedInMemory`, `FloorPersistFailed` | AMB-30 L2 : l'événement du protocole est l'appel de synchronisation ; la durabilité réelle est une hypothèse de stockage (stockage, HYP-05). |
| `CommitSigned` | conservé | `CommitSigned` | Point de non-retour (signature). CommitSent et CommitStreamFinished portent les deux autres lectures de « émission » (AMB-25). |
| `CommitReceived` | scindé | `CommitReceivedByOrion`, `CommitVerifiedByOrion` | La vérification est une étape distincte quand l'énoncé porte sur le verdict client. |
| `SlotReleased` | scindé | `SlotClearCallIssued`, `SlotClearEffectApplied`, `SlotClearedLogically`, `ReleaseApplied` | Le retrait du plan de données et la mise à jour de l'état logique sont distincts ; `cause` enregistre la raison (release, vieillissement, échéance). |
| `PeerRevoked` | scindé | `PeerRemoveIssued`, `PeerRemovedFromDataPlane`, `SlotRevoked` | CT-55 : intervalle possible entre le retrait du plan de données et le passage du slot en `revoked`. |
| `SecretRevealed` | renommé et scindé | `SecretDisclosed`, `SigningCapabilityGranted`, `LateDecryptionCapabilityGranted` | Divulgation de valeur, capacité d'utilisation sans export, et déchiffrement classique différé. |
| `ProcessCrashed` | scindé | `ProcessStopped`, `PowerLost`, `SnapshotRestored`, `ProcessStarted` | AMB-30 : trois classes de panne (arrêt du processus, coupure de courant, restauration d'un instantané). Le redémarrage est exogène à instant libre (CT-27). |

## 5. Points de linéarisation à vérifier

Pour chaque groupe que le contrat veut « atomique », « sous le même sérialiseur » ou « la même opération ». **Aucune atomicité n'est affirmée** : chaque ligne est une question, avec ce que le Rust lu fait d'après AUD-08 et le lot qui vérifie.

| Id | Sujet | Clauses | Rust lu (AUD-08) | Écarts | Question à vérifier | Lots |
| --- | --- | --- | --- | --- | --- | --- |
| LIN-01 | Consommation du challenge et décision d'acceptation (baseline « la même opération, sous le même verrou » ; depuis D-86 la consommation précède l'acceptation) | 06.1-12, 06.1-13, 06.1-14, 13-47, 13-48 | AUD-08 gateway §6 : `Option::take` local à la tâche, avant `request.validate()`, sans verrou par pair ; aucune trace `ChallengeConsumed` ou `RequestAccepted` émise. L'atomicité locale est tenue par construction (aucun second consommateur), l'ordre, qui différait du texte de la baseline (D-10), est celui du contrat depuis D-86. | D-10, D-11 | Quelle opération unique, ou quelle paire ordonnée, le modèle doit-il porter pour FRA-02-P06 ; que devient la fin refusée ; depuis D-86 la consommation est au rang 1 et la réservation au rang 13 : la fenêtre d'expiration entre le contrôle 3 et le rang 12 de la baseline (AMB-92) n'existe plus. (questions Q-05) | TAM-FRA-02, TLA-02, RUST-08 |
| LIN-02 | Réservation de la génération, entrée en `preparing`, relecture du mode et des PSK, inscription anti-rejeu (attentes de verrous avant la prise de propriété) | 11.1-02, 11.1-17, 11.1-18, 11.1-19, 11.1-28, 13-48 | AUD-08 gateway §2 T-01 : `prepare` sous le verrou global des transactions, « sans await entre 297 et 326 » ; le candidat est `Preparing` dès la réservation (D-19) ; l'identifiant est enregistré par `replay_set`. | D-19, D-08 | Aucun point d'annulation entre l'incrément de génération et l'entrée en `preparing` ; ETAT-01 (jeton unique, débordement). (questions Q-13) | TLA-01, RUST-04, RUST-03 |
| LIN-03 | Révocation : transition en `revoked` et effacement du cache PSK « une seule étape sans point d'annulation intermédiaire », puis retrait du pair | 11.1-14, 11.1-15, 11.1-34, 11.1-35, P-100, P-101, P-104, P-102, P-103 | AUD-08 gateway §2 T-10 et D-17 : `settle_admission` sous le verrou global et `static_psks.write` ; le retrait arrive comme `network.toml`, le slot l'apprend à la section suivante ou au balayage de 10 s ; l'ordre « incrémente, `revoked`, retire » n'est pas démontrable par lecture ; `install_peer_psk` refuse un pair absent (D-28). | D-17, D-28 | Sous deux niveaux (retrait puis découverte) et sous l'événement unique : aucun retour du pair, aucun PSK orphelin (ETAT-07) ; tolérance à la paresse de la découverte. (questions Q-07, Q-08) | TLA-08, RUST-03, TLA-02 |
| LIN-04 | « Le même sérialiseur par clé WireGuard » pour toutes les opérations qui modifient le pair, avec compare-and-swap sur la génération réservée | 11.1-29, 11.1-30, 11.1-31, 11.1-32, 12.2-45, 12.2-46, 13-49 | AUD-08 gateway §1 et D-18 : un seul `Mutex<TransactionState>` pour tous les pairs, tenu pendant les écritures backend ; écritures backend envoyées par `mpsc` (capacité 8) à une seule tâche d'orchestration. Comparaison de génération tardive à la confirmation (D-04) et absente au rollback (D-08). Redémarrage et commit côté Orion ne sont pas dans la liste du texte (AMB-34). | D-04, D-08, D-18 | Quelles transitions le modèle sérialise-t-il ; le compare-and-swap protège-t-il chaque écriture backend ; effet d'un sérialiseur plus grossier (blocage inter-pairs) sur la vivacité ; IMP-13 : écrivains du plancher. (questions Q-13) | TLA-01, TLA-02, TLA-13, RUST-04 |
| LIN-05 | Remplacement atomique du PSK (« jamais deux PSK valides simultanément pour un même pair ») | 12.2-42, 12.2-43, 12.2-44, 12.2-46, 12.3-52 | AUD-08 gateway §2 : la configuration de tous les pairs est projetée puis `sync_peers` ; AUD-08 orion §5 : `rekey_peer` retire puis réinscrit le pair avec le nouveau PSK, « jamais deux PSK dans la configuration du pair ». « Atomique » vis-à-vis de l'état logique, du backend ou du noyau n'est pas tranché (AMB-100). | D-03 | Sens de « valide » face à la fenêtre de désaccord (AMB-52) ; tout handshake tombé dans la fenêtre ; effet sur la session de transport. (questions Q-13, Q-17) | TLA-03, TLA-09, EXP-03, EXP-05 |
| LIN-06 | Installation et enregistrement du candidat atomiques vis-à-vis d'un `release` | 07.5-23, 07.5-24, 11.1-36, 11.1-37, 11.1-38, P-135 | AUD-08 gateway §2 T-03 : l'acquittement est enregistré dans `active` sous le verrou global, tenu pendant l'attente backend ; une requête déjà envoyée est exécutée même si le demandeur est détruit. | D-18 | Un `release` concurrent à `preparing` est un no-op idempotent dans toutes les entrelacements, y compris pose réussie avant annulation. (questions Q-13) | TLA-02, TLA-10, RUST-04 |
| LIN-07 | Consommation d'invitation « atomique », synchronisée avant émission de certificat et avant modification de l'admission | 15.2-05, 15.2-34, 15.2-69, 15.2-70, 15.2-71, 15.2-72 | AUD-08 orion §7 : état `consumed`, clé de preuve retirée, écriture durable avant l'ouverture du coffre et l'émission des feuilles ; ce qui est atomique, au sens du verrou ou du fichier, n'est pas relu au-delà de ces ancres. | aucun | ENR-04 sous les trois classes de panne ; ordre « consommation durable avant admission » ; réouverture de l'invitation exclue. (questions Q-08) | TLA-06, RUST-09, EXP-06 |
| LIN-08 | Persistance du plancher avant la signature du commit, avec attente de la synchronisation disque | 11.2-05, 11.2-06, 11.2-28, 14-08, 11.2-32 | AUD-08 gateway §8 : élévation mémoire puis `write_private_atomic` (`sync_all` avant `rename`, `fsync` du répertoire sous Unix), sous le verrou d'écriture de `network` et non sous le verrou des transactions ; un échec restaure le plancher mémoire (T-14, sans test). | aucun | ETAT-04 : aucun commit signé sans plancher durable, sous arrêt du processus et coupure de courant ; hors garantie sous restauration d'instantané ; IMP-13 : monotonie sous tout écrivain légitime. (questions Q-08) | TLA-04, TLA-06, RUST-03, EXP-06 |
| LIN-09 | Signature, destruction des données de restauration et passage en `committed` : « un échec après la signature ne retombe jamais sur le slot » | 11.2-07, 11.2-08, 11.2-09, 11.2-24, 11.1-49 | AUD-08 gateway §4 : deux sections sous verrou autour de la signature ; un échec du second bloc laisse un commit signé écarté sans restauration (D-06) ; une destruction de la future dans le second bloc restaure le slot (D-25) ; génération incrémentée au commit (D-05). | D-05, D-06, D-25 | ETAT-06 sous les trois lectures d'« émission » (AMB-25) ; P-22 (aucun rollback après émission) ; candidat de contre-exemple D-25 en portée implémentation. (questions Q-13) | TLA-04, TLA-05, RUST-04 |
| LIN-10 | Rollback conditionnel : exécuté seulement si l'état est encore `preparing` avec la même génération et la même transaction | 11.1-46, 11.1-47, 11.2-23, 11.3-12, 11.3-13 | AUD-08 gateway §3 : le propriétaire est retrouvé par l'identifiant dans le slot, sans comparaison de génération (D-08) ; la génération est incrémentée après l'écriture backend (D-27) ; la restauration échouée laisse `Preparing` et désarme la garde (D-26) ; la garde est lancée dans une tâche détachée au `Drop`. | D-08, D-26, D-27 | ETAT-05 et VIE-08 : responsabilité de nettoyage qui subsiste ; IMP-14 (ordre de livraison des écritures backend), IMP-15 (atomicité de `sync_peers` et signalement de l'échec). (questions Q-13) | TLA-05, RUST-04, EXP-05 |
| LIN-11 | Observation de handshake : mémorisation de la valeur brute avant la pose, séquence monotone attribuée par un watcher, exigence d'une séquence strictement supérieure | 11.2-13, 11.2-14, 11.2-15, 13-63, 13-87, 13-89 | AUD-08 gateway §5 : deux `Option<SystemTime>` lues à la demande, aucun watcher ni séquence (D-01) ; `(None, Some) => vrai` ; lecture unique (D-21) ; la référence est lue avant la dérivation et la signature (D-03). AUD-08 orion §3 : `prepared_at` est un instant, pas une valeur lue ; âge murale comparé à une durée monotone (D-33, D-34). | D-01, D-03, D-21, D-33, D-34 | ETAT-03 sous les trois contrats d'observation (permissif, strict, implémentation) ; ce que l'expérience doit mesurer (résolution de `last_handshake`, effet de `configure_peer`, retard de publication). Aucune atomicité n'est supposée entre lecture, pose et handshake. (questions Q-01) | TLA-03, TLA-04, TIM-06, CMP-05, EXP-01, EXP-02, EXP-04 |
| LIN-12 | `sync_peers` tout-ou-rien pour le pair visé, restauration du backend en cas d'échec | 11.3-13, 13-65, 12.5-03 | AUD-08 gateway §2 : l'orchestrateur met à jour `peer.preshared_key` en mémoire, appelle `sync_peers`, restaure en cas d'échec ; la configuration de tous les pairs est projetée à chaque appel. Atomicité de `sync_peers` pour les autres pairs non lue (IMP-05, IMP-15). | D-26, D-27 | Une pose ne touche ni la session ni le PSK d'un autre pair (P-14, IMP-05, clause d'interface candidate) ; effet d'un échec partiel. (questions Q-13) | TLA-02, TLA-03, SPEC-INTERFACES, RUST-04 |
| LIN-13 | `release` : sérialiseur du pair et ordre « plan de données d'abord, état ensuite » | 07.5-25, 07.5-26, 12.2-45, 07.5-22 | AUD-08 gateway §2 T-08 : `release_owned_slot` sous le verrou global, tenu pendant l'écriture backend ; la génération est incrémentée après l'écriture (D-27). | D-27, D-18 | VIE-04 : un retrait périmé, répété ou concurrent ne touche pas le propriétaire courant ; effet d'une destruction pendant l'attente backend. (questions Q-13) | TLA-10, RUST-04 |
| LIN-14 | Adoption des secrets et du plancher runtime par le hot-reload (priorité 4) | 11.1-44, 11.1-45, 14-09, 14-10, 12.5-05 | AUD-08 gateway §8 : `adopt_runtime_secrets_from` n'est pas dans les fichiers lus (non trouvé) ; le rechargement à chaud n'a pas été relu. | aucun | ETAT-07 et ETAT-09 : le rechargement ne redescend pas le plancher et ne remplace pas un slot ; IMP-13 (écrivains explicites) ; IMP-21 (PSK statique invalide). (questions Q-14) | TLA-06, TLA-08, RUST-03 |
| LIN-15 | Commit client côté Astra « sous le même sérialiseur que la révocation et la purge » | 03.3-05, 03.3-06 | Non lu : la frontière Astra est décrite par AUD-07 §2 et E-01 ; l'identité de ce sérialiseur avec celui des négociations n'est pas écrite. | aucun | Un changement de génération peut-il s'intercaler dans une transaction ; ND-05 (révocation concurrente à toute étape), ND-11. (questions Q-07) | TLA-08, TAM-09 |
| LIN-16 | Orion : tâche de connexion annulable, garde de restauration du PSK précédent qui survit à l'annulation, une négociation à la fois | 12.3-45, 12.3-77, 12.3-78, 12.3-79, 12.2-30 | AUD-08 orion §9 : aucune garde dans le chemin initial (le PSK local reste posé) ; `RestorePrevious` armé avant `rekey_peer`, lancé dans une tâche détachée non arrêtée par `abort_task` et qui saute la restauration si l'époque a changé ; `backend.up` et `rekey_peer` sans `.await`. | D-39, D-41 | IMP-19 : au plus une négociation par profil ; l'état d'Orion après annulation à chaque fenêtre (pre-request, request-sent, posed-unconfirmed, confirm-sent, post-commit, renewal). (questions Q-13) | TLA-09, RUST-04 |
| LIN-17 | Hôte, démarrage : chargement unique de l'identité et vidage des slots au démarrage | 12.5-04, 11.1-06, 15.4-14, 12.5-02 | AUD-08 gateway §8 : slots, générations, transactions, cache anti-rejeu et `installed_at` ne sont qu'en mémoire ; le cache `static_psks` est reconstruit depuis `network` au démarrage ; la synchronisation de démarrage n'efface pas forcément le PSK du noyau (IMP-12, IMP-32). | D-20 | ETAT-08 : le redémarrage à instant libre contient les redémarrages ordonnés ; deux cas du PSK du noyau (écrasé, conservé) dans TLA-07. (questions Q-07, Q-08) | TLA-07, EXP-06 |

## 6. Préparation de `VIE-08` (condition de l'arbitrage B01)

Énoncés candidats pour PROP-VIE, sans verdict. Le catalogue dit : « Une négociation annulée finit par quitter `preparing` si le backend répond et que le nettoyage progresse. Un scénario nominal doit pouvoir aller de l'admission au commit, puis au renouvellement ou au retrait, pour chaque chemin applicable. » Non-vacuité exigée par B01 : configuration `static_psk` compatible, plancher `ml_kem` des nouvelles admissions.

| Énoncé candidat | Nature | Texte | Événements | Variante implémentation |
| --- | --- | --- | --- | --- |
| `VIE-08-S` sûreté de l'état fermé | sûreté | Tant que la restauration d'un candidat a échoué ou est interrompue et que le slot reste `preparing`, aucune pose ni aucun commit n'est accepté pour ce pair et aucun PSK candidat n'est promu ; l'état reste fermé sans condition de progression. | `RollbackTriggered`, `RestoreCallIssued`, `RestoreEffectApplied`, `RestoreFailed`, `TransactionTaskCancelled`, `SlotReserved`, `RequestRejected`, `CommitSigned`, `ReleaseNoOp`, `SlotRevoked` | D-26 : après un échec de restauration le slot reste `Preparing` et le pair réservé ; `prepare` refuse, le récupérateur ignore `Preparing`. |
| `VIE-08-A` reprise automatique | vivacité sous équité | Si le backend répond et que le nettoyage reste exécutable (HYP-06, HYP-16), une négociation annulée finit par quitter `preparing` sans intervention : restauration, repos de 10 s écoulé, pair de nouveau accessible à une nouvelle pose. | `TransactionTaskCancelled`, `RollbackTriggered`, `RestoreCallIssued`, `RestoreAcknowledged`, `SlotRestoredLogically`, `RestPeriodStarted`, `TimerExpired`, `RemovalDeferredDuringPreparing`, `DeferredRemovalAppliedAfterRollback` | D-26 et D-27 : la reprise automatique n'existe pas après un échec de restauration ; une destruction de la future pendant l'attente backend laisse la table à l'ancien état alors que l'écriture est exécutée. |
| `VIE-08-I` rétablissement après intervention | atteignabilité sous intervention | Après un échec de restauration, un geste d'exploitation (retrait du pair puis réadmission, ou redémarrage de la gateway) rend le pair de nouveau négociable, sous une nouvelle génération et sans propriétaire obsolète. | `PeerRemoveIssued`, `NetworkConfigReloaded`, `PeerRemovedFromDataPlane`, `SlotRevoked`, `PeerAdmitted`, `ProcessStopped`, `ProcessStarted`, `GatewaySlotsClearedAtStartup`, `SlotAdmissionReconciled` | D-26 : seuls un retrait du pair ou un redémarrage libèrent le pair ; le préambule le dit (C-P-107). |

Chemins nominaux (population de « chaque chemin applicable », AMB-88, Q-12). Les chemins sont des ensembles d'événements attendus pour la non-vacuité (atteignabilité), partiellement ordonnés par le contrat ; aucun ordre total n'est supposé. La liste est donnée dans l'ordre d'apparition indicatif, sauf ordre écrit et cité au contrat (§11.2, §13).

| Chemin | Description | Événements attendus (ensemble) |
| --- | --- | --- |
| NP-1 | première connexion `ml_kem`, de l'admission au commit (ensemble d'événements ; la lecture de référence n'est pas ordonnée par rapport à la dérivation) | `EnrollmentInvitationIssued`, `OperatorAnchorPinned`, `EnrollmentRequestCreated`, `EnrollmentRequestChecked`, `InvitationMarkedConsumed`, `InvitationConsumeSyncReturned`, `CertificatesIssued`, `PeerAdmitted`, `EnrollmentDocumentIssued`, `EnrollmentDocumentImported`, `ChannelAuthenticatedAtGateway`, `TlsFingerprintResolved`, `ChallengeIssued`, `RequestSent`, `RequestChecksPassed`, `ChallengeConsumed`, `ReferenceObservationRead`, `RequestAccepted`, `SlotReserved`, `CandidateDerivedAtGateway`, `InstallCallIssued`, `InstallEffectApplied`, `InstallAcknowledged`, `ResponseSent`, `ResponseVerifiedByOrion`, `CandidateDerivedAtOrion`, `OrionInstallCallIssued`, `OrionProfileInstalled`, `HandshakeStarted`, `HandshakeCompleted`, `HandshakePublished`, `HandshakeReadByOrion`, `ConfirmationSent`, `ConfirmationAccepted`, `HandshakeReadByGateway`, `HandshakeProofEvaluated`, `FloorSyncCallReturned`, `CommitSigned`, `SlotCommittedLogically`, `CommitSent`, `CommitVerifiedByOrion`, `OrionDeclaredUp` |
| NP-2 | première connexion `static_psk` à plancher compatible (précondition nommée CT-19) | `StaticPskConfigured`, `FloorLoweredLocally`, `PeerAdmitted`, `ChallengeIssued`, `RequestAccepted`, `SlotReserved`, `CandidateDerivedAtGateway`, `ReferenceObservationRead`, `InstallCallIssued`, `InstallEffectApplied`, `InstallAcknowledged`, `CandidateDerivedAtOrion`, `OrionProfileInstalled`, `HandshakeCompleted`, `HandshakePublished`, `HandshakeReadByGateway`, `ConfirmationAccepted`, `HandshakeProofEvaluated`, `FloorSyncCallReturned`, `CommitSigned`, `SlotCommittedLogically` |
| NP-3 | renouvellement dans le tunnel, du déclencheur au commit | `RenegotiationTriggered`, `TunnelConnectionClassified`, `SlotReserved`, `OrionPeerSessionReset`, `HandshakeCompleted`, `CommitSigned`, `SlotCommittedLogically`, `OrionPskExpired` |
| NP-4 | retrait par `release` | `OrionDisconnectRequested`, `ReleaseRequestedByOrion`, `ReleaseReceivedByGateway`, `ReleaseApplied`, `SlotClearCallIssued`, `SlotClearEffectApplied`, `SlotClearedLogically` |
| NP-6 | révocation puis réadmission | `PeerRemoveIssued`, `PeerRemovedFromDataPlane`, `SlotRevoked`, `PeerAdmitted` |
| NP-5a | retrait par vieillissement du handshake (gateway), ensemble | `AgingThresholdCrossed`, `SlotClearCallIssued`, `SlotClearEffectApplied`, `SlotClearedLogically` |
| NP-5b | retrait par échéance de durée ou de volume (gateway), ensemble | `LifetimeDeadlineReached`, `SlotClearCallIssued`, `SlotClearEffectApplied`, `SlotClearedLogically` |
| NP-5c | réparation côté Orion par handshake vieilli, ensemble | `StaleHandshakeDetectedByOrion`, `RenegotiationTriggered` |

## 7. Variantes « implémentation » (écarts du code qui changent un événement ou un ordre)

| Écarts du groupe (gate) | Portés par (gate) | Événements qui portent la variante |
| --- | --- | --- |
| D-01, D-03, D-21, D-33, D-34 | SPEC-INTERFACES, RUST-03, EXP-01, EXP-02, EXP-04 | `ConfirmationSent`, `HandshakeProofEvaluated`, `HandshakePublished`, `HandshakeReadByGateway`, `HandshakeReadByOrion`, `InstallAcknowledged`, `InstallCallIssued`, `InstallEffectApplied`, `OrionHandshakeProofEvaluated`, `OrionInstallCallIssued`, `OrionInstallReturned`, `OrionPeerSessionReset`, `OrionPoseReferenceTaken`, `OrionProfileInstalled`, `ReferenceObservationRead`, `WallClockStepped` |
| D-05 | SPEC-STATE, TLA-01, RUST-04 | `SlotCommittedLogically`, `SlotReserved` |
| D-10 | SPEC-EVENTS, TAM-FRA-02, RUST-08 | `ChallengeConsumed`, `RequestAccepted`, `RequestChecksPassed` |
| D-06, D-25 | PROP-ETAT, TLA-05, RUST-04 | `CommitSigned`, `RollbackTriggered`, `TransactionTaskCancelled` |
| D-26, D-27 | SPEC-INTERFACES, TLA-05, RUST-04 | `BackendSyncPeersFailed`, `InstallEffectApplied`, `RestoreAcknowledged`, `RestoreCallIssued`, `RestoreEffectApplied`, `RestoreFailed`, `SlotClearCallIssued`, `SlotClearEffectApplied`, `SlotClearedLogically`, `SlotRestoredLogically`, `TransactionTaskCancelled` |
| D-17 | SPEC-EVENTS, TLA-08 | `PeerRemovedFromDataPlane`, `SlotAdmissionReconciled`, `SlotRevoked` |
| D-32, D-39 | SPEC-EVENTS, TLA-09, RUST-04 | `CommitReceivedByOrion`, `CommitVerifiedByOrion`, `NegotiationAttemptFailed`, `OrionDeclaredUp`, `OrionPreviousPskReinscribed`, `OrionRollbackTriggered`, `QuicConnectionClosed` |
| D-36, D-37 | PROP-VIE, TLA-10, RUST-03 | `OrionPskExpired`, `OrionSecretZeroized`, `RenegotiationTriggered` |
| D-42 | SPEC-INTERFACES, TLA-08, RUST-09 | `OrionTrustStateRead`, `OrionTrustStateUpdated`, `ResponseVerifiedByOrion` |
| D-44, D-49 | SPEC-HYPOTHESES, PROP-IDE, RUST-09 | `NetworkConfigReloaded`, `TlsFingerprintResolved` |
| D-48, D-54 | RUST-10 | hors de ce lot (voir SPEC-INTERFACES, SPEC-STATE) |
| D-50 | PROP-CLE, RUST-06 | `OrionSecretZeroized` |

Le Rust ne définit aucun événement : le texte de `instant` reste la définition normative.

## 8. Ambiguïtés, conflits et questions adressés à ce lot

| Ambiguïté adressée à `SPEC-EVENTS` | Traitement | Événements |
| --- | --- | --- |
| `AMB-02` Événement « pose » du candidat : plusieurs instants possibles (réserva… | Pose en quatre événements, lecture de référence en cinquième (AUD-GATE §3). | `ReferenceObservationRead`, `InstallCallIssued`, `InstallEffectApplied`, `InstallAcknowledged`, `OrionPoseReferenceTaken`, `OrionInstallCallIssued`, `OrionProfileInstalled` |
| `AMB-03` Handshake « apparu après la pose » : début, fin, publication et lectur… | Handshake en quatre événements (début, achèvement, publication, lecture). | `HandshakeStarted`, `HandshakeCompleted`, `HandshakePublished`, `HandshakeReadByGateway`, `HandshakeReadByOrion`, `HandshakeProofEvaluated` |
| `AMB-05` « La même observation » des deux côtés et référence de la preuve côté … | Deux observations indépendantes (paramètre `vantage`), référence d'Orion = repère de temps. | `ReferenceObservationRead`, `OrionPoseReferenceTaken`, `OrionPeerSessionReset`, `HandshakeStarted`, `HandshakeCompleted`, `HandshakePublished`, `HandshakeReadByOrion`, `ConfirmationSent` … |
| `AMB-25` « Aucun rollback après son émission » : émission du commit = signature… | « Émission » du commit : trois événements distincts (signature, envoi, fin d'écriture) ; Q-13 ouverte. | `CommitSigned`, `RestorationDataDestroyed`, `SlotCommittedLogically`, `CommitSent`, `CommitStreamFinished` |
| `AMB-26` Trois numérotations d'étapes coexistantes (§1, §13/§12.3/§11.5, §11.2)… | Les événements portent des noms, jamais des numéros d'étape ; les lignes citées portent le numéro d'origine. | `ReferenceObservationRead`, `InstallCallIssued`, `OrionPoseReferenceTaken`, `OrionProfileInstalled`, `ConfirmationAccepted`, `CommitSent` |
| `AMB-68` « Activation » : redémarrage gateway, bascule d'Orion, activation des … | Quatre sens d'« activation » : quatre événements distincts, plus l'admission côté gateway (sans événement propre dans le texte). | `TrustTransitionPublished`, `GatewayIdentityActivated`, `OrionGenerationSwitched`, `ClientGenerationCommitted`, `ClientGenerationAdmissionActivated`, `CaLeafsActivated` |

Autres ambiguïtés citées par au moins un événement : AMB-01, AMB-04, AMB-06, AMB-07, AMB-08, AMB-09, AMB-10, AMB-100, AMB-11, AMB-12, AMB-13, AMB-14, AMB-15, AMB-18, AMB-19, AMB-21, AMB-22, AMB-24, AMB-27, AMB-28, AMB-29, AMB-30, AMB-32, AMB-33, AMB-35, AMB-36, AMB-40, AMB-41, AMB-42, AMB-45, AMB-46, AMB-47, AMB-48, AMB-49, AMB-51, AMB-53, AMB-54, AMB-55, AMB-56, AMB-57, AMB-59, AMB-61, AMB-63, AMB-64, AMB-67, AMB-69, AMB-71, AMB-74, AMB-82, AMB-86, AMB-87, AMB-90, AMB-91, AMB-92, AMB-94, AMB-95, AMB-99.

Conflits adressés à `SPEC-EVENTS` : `CT-21` (admission abstraite) et `CT-55` (deux niveaux). Ordre d'instruction : lecture la plus défavorable d'abord (R-G2).

Événements au statut `ouvert`, par question :

| Question | Événements |
| --- | --- |
| Q-01 | `HandshakeReadByOrion`, `OrionHandshakeProofEvaluated` |
| Q-03 | `SecretDisclosed`, `SigningCapabilityGranted`, `LateDecryptionCapabilityGranted` |
| Q-05 | `SlotReserved` |
| Q-06 | `LifetimeClockStarted`, `LifetimeDeadlineReached`, `AgingThresholdCrossed`, `OrionPskExpired` |
| Q-07 | `TrustTransitionDecided`, `TrustTransitionPublished`, `OrionGenerationSwitched`, `ClientGenerationCommitted`, `ClientGenerationAdmissionActivated`, `TrustGenerationRetired`, `TrustRevocationDecided` |
| Q-08 | `OrionFloorElevationDispatched`, `StartupSyncPeersCalled`, `StartupSyncPeersEffectApplied` |
| Q-10 | `ClockRead` |
| Q-11 | `NegotiationPermitReleased`, `TimerExpired` |
| Q-12 | `StaticPskConfigured` |
| Q-13 | `SlotCommittedLogically`, `QuicConnectionClosed`, `RestoreEffectApplied`, `RestoreAcknowledged`, `RestoreFailed`, `SlotClearCallIssued`, `SlotClearEffectApplied` |
| Q-14 | `NetworkConfigReloadFailed` |
| Q-17 | `GatewaySecretZeroized`, `OrionSecretZeroized`, `OrionAdapterTornDown` |

## 9. Désaccords et points ouverts

| Point | Écart ou doute | Motif |
| --- | --- | --- |
| 20 événements de `MODEL-SEMANTICS` portés à plus de 150 | Écart de granularité avec la proposition initiale. | AUD-GATE §3 exige cinq événements de pose et quatre par handshake ; AMB-30 et CT-55 en exigent d'autres. Chaque ancien nom a une correspondance (§4). |
| `FloorPersisted` supprimé | MODEL-SEMANTICS le définit comme « le nouveau plancher remplit la condition de durabilité ». | Écart avec AMB-30 L2 retenue par le gate : l'événement du protocole est l'appel de synchronisation, la durabilité réelle est une hypothèse de stockage. |
| Événements Orion de pose ajoutés | `OrionPoseReferenceTaken`, `OrionInstallCallIssued`, `OrionInstallReturned` vont au-delà des cinq événements d'AUD-GATE §3. | AUD-08 orion §3 et §4 : `prepared_at` est un instant et non une lecture ; un `backend.up` en échec laisse un état indéterminé. Raffinement, sans ordre supposé avec la gateway. |
| Lecture de référence au plus tôt | Le texte dit « immédiatement avant la pose » ; le gate (AMB-02 L5) la place avant dérivation et signature. | Le Rust lit à cet endroit (AUD-08 gateway §5, D-03) ; la lecture de travail vient du gate, pas du Rust. Reste à confirmer par EXP-01, EXP-02, EXP-04. |
| `HandshakeReadByOrion` et `vantage` | AUD-GATE parle de quatre événements par handshake, sans distinguer le côté. | AMB-05 L1 : deux observations indépendantes ; un événement gateway seul ne suffit pas pour AUT-03. |
| `SlotCommittedLogically` ouvert (Q-13) | Génération inchangée à l'étape 6 (C-11.2-09) contre incrément avant toute mutation logique (C-11.1-02). | Aucune décision du gate ne tranche (D-05 y est seulement renvoyé à SPEC-STATE). L'événement est défini, sa règle de génération est ouverte ; SPEC-STATE porte la variable. |
| `QuicConnectionClosed` ouvert (Q-13) | AMB-35 : acteur de la fermeture (gateway après l'écriture, ou Orion après vérification). | Aucune décision du gate. Paramètre `closed_by` libre. |
| Événements d'Astra et de rotation ouverts (Q-07) | Les douze événements du groupe `confiance` reposent sur AUD-07 et non sur le contrat ; les ancres R-xxx n'ont pas été relues. | ROTATION-CERTIFICATS.md n'a pas été lu. Seuls `GatewayIdentityActivated` (CT-27) et `CaLeafsActivated` (CT-26) ont une lecture du gate. |
| `TimerExpired`, `LifetimeClockStarted`, `LifetimeDeadlineReached`, `AgingThresholdCrossed` ouverts | Point de départ, franchissement et retard du balayage (Q-06, Q-11). | AMB-04, 12, 13, 14, 18 ne sont pas arbitrées ; D-14, D-15 marquent l'écart d'implémentation. |
| Événements d'adversaire sans clause | `SecretDisclosed` et voisins s'appuient sur le catalogue, pas sur une clause. | Le contrat ne définit pas les divulgations ; `SPEC-ADVERSARY` (B12) précise capacités et profil ADV-IMP-04 (proposé, non admis). |
| `PeerAdmitted` : acteur Astra/opérateur | Le contrat dit `heliosd peer add` (corps) et l'API d'administration (préambule, C-P-70). | CT-21 retenue : événement abstrait, acteur et canal rapprochés par RUST-09 ; Q-19 (liste des clés retirées) reste ouverte. |

## 10. Ce qui n'a pas été fait

- Aucun modèle, aucune propriété, aucun verdict.
- Pas de relecture du Rust ni de `code-map-*.yaml` : les lectures du code viennent d'AUD-08 et sont des constats de lecture, jamais une conformité.
- Pas de lecture de `ROTATION-CERTIFICATS.md` ni de l'ADR-005 : les événements de confiance sont limités à ce qu'AUD-07 expose à la négociation.
- Le contrat n'est lu que sur les lignes listées dans l'en-tête ; les autres clauses sont prises dans l'index AUD-01 sans relecture de leurs résumés.
- Aucune affirmation d'atomicité : les 17 points de linéarisation attendent TLA+, la lecture Rust et les expériences.
- Les contrats d'observation (permissif, strict, implémentation) et les clauses d'interface (IMP-01, IMP-02, IMP-14, IMP-15) sont laissés à `SPEC-INTERFACES`.
- Pas de modification de `MODEL-SEMANTICS.md` ni d'`INTERFACE-CONTRACTS.md` : leurs changements sont proposés par la table du §4.

## 11. Corrections après revue B11

Le relecteur a rendu « accepté sous corrections listées » (`REVIEW-B11.md`, 0 P0, 2 P1, 10 P2, 11 P3). Chaque constat a été vérifié contre le contrat aux lignes citées avant correction.

Décomptes (avant, après) : événements 154 -> 156 ; définis par le texte 78 -> 77 ; lecture de travail du gate 49 -> 44 ; ouverts 27 -> 35 ; citations 560 -> 571 ; chemins nominaux 6 -> 8 ; points de linéarisation 17 -> 17 ; correspondances 20 -> 20.

| Constat | Verdict | Action |
| --- | --- | --- |
| C-01 (P1) | appliqué | Une transition de SPEC-STATE a un seul événement déclencheur ; les autres événements sont `related_events` sans ordre ni atomicité ; l'atomicité voulue par le contrat renvoie à un `linearization_group` LIN-xx « à vérifier ». Ici : nouvel événement `SlotAdmissionReconciled` ajouté aux points LIN-03. |
| C-02 (P1) | appliqué | `PeerAdmitted` : l'instant ne pose plus la durabilité réelle ; l'acteur n'observe que `InvitationConsumeSyncReturned` ; l'ordre est la propriété ENR-04 à vérifier. |
| C-03 (P2) | appliqué en partie | `RestoreEffectApplied`, `RestoreAcknowledged`, `SlotClearEffectApplied`, `StaticPskConfigured`, `HandshakeReadByOrion`, `OrionHandshakeProofEvaluated` passent à `ouvert` (aucune décision du gate : AMB-05 et la restauration ne sont pas arbitrées). Contesté pour `EnrollmentDocumentImported` (CT-22), `RequestRejected` (CT-36), `RollbackTriggered` (CT-12) : `gate.yaml` contient ces décisions et elles portent sur l'objet de l'événement (transition consécutive signée à l'import, deux affectations du code public, scission du « si, et seulement si »). `check_events.py` vérifie `status_ref` contre `gate.yaml`. |
| C-04 (P2) | appliqué | `SlotReserved` passe à `ouvert` (Q-05) ; l'instant dit que le texte joint consommation, décision et réservation au rang 12 (§13 l. 2265-2266) et que la séparation en trois est une extension du producteur (texte de la baseline ; depuis D-86 : consommation au rang 1, réservation au rang 13). |
| C-05 (P2) | appliqué | `ConfirmationSent` rapporte §7.3 (l. 1050-1051), puis dit que la garde vérifiable est la progression de la séquence d'Orion et que le lien est ETAT-03. |
| C-06 (P2) | appliqué | `OrionPoseReferenceTaken` : paramètre `reference_kind` (instant ou valeur brute) ; le comportement du Rust (D-34) passe en variante. |
| C-07 (P2) | appliqué | L'ordre « plan de données d'abord » est restreint à `release` (§7.5 l. 1124) ; `SlotClearCallIssued` et `SlotClearEffectApplied` passent à `ouvert` (Q-13) pour le vieillissement et l'échéance. |
| C-08 (P2) | appliqué | Voir SPEC-STATE : la garde de TR-S05 n'exige plus l'acquittement de la restauration ; l'ordre est ouvert (Q-13), le Rust en variante. |
| C-09 (P2) | appliqué | `C-P-102` et `C-P-103` cités ; nouvel événement `SlotAdmissionReconciled` (section suivante ou balayage de 10 s) ; le préambule a un statut non tranché (AMB-99, gate.yaml ; CT-55) ; D-17 ne porte que l'ordre non démontrable. |
| C-10 (P2) | appliqué | Les chemins nominaux sont des ensembles d'événements ; NP-1 réordonné, NP-2 complété (lecture de référence, appel de pose, acquittement, preuve, plancher), NP-5 scindé en NP-5a, NP-5b, NP-5c ; contrôle de `nominal_paths_note`. |
| C-11 (P2) | appliqué | Voir SPEC-STATE §5.3 : table des événements sans effet d'état avec motif, `RestoreCallIssued` et `RestoreAcknowledged` reçoivent des transitions ; contrôlé par script. |
| C-12 (P2) | appliqué en partie | Ajoutés : `status_ref` contre `gate.yaml`, exogénéité des événements du gate, concordance `.md` / `.yaml` (chiffres et identifiants), formules d'appartenance au candidat élargies. Restent non contrôlés (dits dans `limits`) : adéquation d'une citation à l'instant, cohérence instant et `params`, justesse du statut, contenu libre. |
| C-13 (P3) | appliqué | `ReferenceObservationRead` : la transaction est dite étiquette de mémorisation. |
| C-14 (P3) | appliqué | `ProcessStarted` exogène ; `ProcessStopped` dit qu'une écriture non synchronisée est conservée ou perdue. |
| C-15 (P3) | appliqué | `BackendSyncPeersFailed` exogène. |
| C-16 (P3) | appliqué | Phrase sur Orion retirée de `ProcessStarted` ; clause C-04.5-12 ajoutée à `ConfirmationReceived` ; lecture en erreur de `StaleHandshakeDetectedByOrion` déplacée en variante. |
| C-17 (P3) | appliqué | `ChallengeConsumed` : l'absence de verrou par pair est dite sans la présenter comme un défaut (AUD-08 D-10). |
| C-18 (P3) | appliqué en partie | Variables renommées (voir SPEC-STATE). Aucune modification dans events.yaml. |
| C-19 (P3) | appliqué | Voir SPEC-STATE ; `HandshakeStarted` précise l'acteur par `vantage`. |
| C-20 (P3) | appliqué | Voir SPEC-STATE. |
| C-21 (P3) | appliqué en partie | `events.yaml` figure dans les `inputs` de SPEC-STATE ; `limits` complétée. Les YAML n'ont pas d'en-tête RESULT-HEADER : contesté, `RESULT-HEADER.md` vise les livrables `.md` ; les YAML portent `task`, `batch`, `baseline_revision`. |
| C-22 (P3) | appliqué | Nouvel événement `StaleOperationRefused` (compare-and-swap) ; balayage : voir C-09. |
| C-23 (P3) | appliqué | Les instants de `HandshakeStarted` et `HandshakeCompleted` disent que les clauses citées tracent ETAT-03 sans fonder l'instant. |

### Révision du 2026-12-24

RequestChecksPassed couvre les rangs 1 à 12 du §13 étape 4 (tout ce qui précède la réservation, numérotation postérieure à D-86) au lieu des rangs 1 à 11. Références à l'ordre des contrôles reprises après D-86 : consommation au rang 1, réservation au rang 13 (variantes de RequestChecksPassed et ChallengeConsumed, instant de SlotReserved, LIN-01). Arbitrage de Fable après D-86 ; les clauses citées restent celles de la baseline.

## 12. Sortie exacte du script

```text
$ python3 formal/specification/reference/spec-events/check_events.py
events: 156 {'défini par le texte': 77, 'lecture de travail (gate)': 44, 'ouvert': 35}
clauses cited: 571 citations on 407 distinct clauses
model-semantics mapped: 20 of 20
ambiguities addressed to SPEC-EVENTS: 6, cited: 6, unhandled: 0
linearization points: 17; VIE-08 statements: 3; nominal paths: 8
errors: 0
```
