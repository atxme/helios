---
task: SPEC-STATE
batch: B11   # corrigé en B13 (réserves N-01 à N-03, revue B13)
repo_sha: ce3315e2   # révision de départ de B13 ; sources normatives inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: formal/specification/reference/REVIEW-B11.md   # section « Seconde passe » (réserves N-01 à N-03)
    git_blob_or_sha256: dca424bb93a9e1bde2121a0367f9835ccff4b239
  - path: formal/specification/reference/REVIEW-B13.md   # P1-5, P1-6, P2-11, P2-12, P3-6 à P3-8
    git_blob_or_sha256: 2c36dbacfa92a849e5e886d9021bec6432ab6d3a
  - path: formal/AGENTS.md   # entier
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3
  - path: formal/ACCEPTANCE-CRITERIA.md   # entier
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md   # entier
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/governance/DECISIONS.md   # entier (DEC-11, DEC-12, DEC-16 en particulier)
    git_blob_or_sha256: 0fd5543ccf26b265a15486b1562a8c10b6971892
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
    git_blob_or_sha256: 50df2ed09725805dd28ff1fc65db4b8057b8e724
  - path: formal/specification/audit/aud-07/AUD-07.md   # §1, §2, §3, §6, §7
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # lignes 23-114 et 163-201 ; VIE-08 et MEN-xx par recherche
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/governance/gov-review/ARBITRAGE-B01.md   # lignes 41 et 81 (conditions B11) par recherche
    git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01
  - path: formal/governance/OPEN-QUESTIONS.md   # identifiants Q-01 à Q-19 par recherche
    git_blob_or_sha256: 68af743e2d719fe2ecca7abb285d1e9b01b237c1
  - path: formal/BATCHES.yaml   # entrée B11
    git_blob_or_sha256: 68d1956042bf9614ccaa2e75a9a0362636f8cb09
  - path: formal/specification/reference/spec-events/events.yaml   # entier (chargé par check_state.py)
    git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/reference/spec-state/check_state.py
bounds: n/a (lecture, définition et contrôle mécanique ; aucun outil de preuve, aucun build, aucun accès réseau)
verdict: ouverte
limits: >-
  Domaines, transitions et projections produits par lecture des clauses citées, d'AUD-08, d'AUD-07 et des registres ; aucun modèle, aucun verdict.
  Les citations sont contrôlées mécaniquement à la baseline fced071d ; les `status_ref` sont contrôlés contre gate.yaml ; ni l'adéquation d'une citation à une garde ou à un effet, ni le contenu libre des gardes et effets ne le sont ; le choix des clauses et la fidélité des gardes et effets restent à relire par échantillon.
  Seuls les passages listés dans inputs ont été lus dans le contrat ; les autres clauses viennent de l'index AUD-01.
  Le Rust n'est connu que par AUD-08 (carte de lecture, aucune exécution) ; code-map-*.yaml n'a pas été ouvert ; les transitions T-xx citées sont celles d'AUD-08.
  L'état de confiance (rotation) repose sur AUD-07 ; ROTATION-CERTIFICATS.md n'a pas été relu.
  Les conditions de projection sont des conditions à vérifier : aucune préservation de propriété n'est établie ici.
  Les invariants (IMP-05, IMP-12, IMP-13, IMP-19) sont des candidats à prouver, jamais des acquis.
  Les contrôles sur les écrivains, la garde de TR-D08 et la similarité des effets sont lexicaux ou statistiques : une durabilité réécrite avec d'autres mots, ou un effet qui dit autre chose avec les mêmes mots, n'est pas détecté ; 24 couples écrivain-variable sont listés en exception avec motif et restent à resserrer.
reviewer: "relecteur Sonnet indépendant de B11 puis B13, deux passes, accepté avec réserves (REVIEW-B11.md, REVIEW-B13.md)"
artifacts: n/a (aucun artefact hors Git)
---

# SPEC-STATE : domaines d'état, états initiaux, transitions et conditions de projection

Ce lot fixe les variables, les états initiaux et les transitions que les modèles projetteront ; il consomme les événements de [`events.yaml`](../spec-events/events.yaml). Il ne modélise rien et ne rend aucun verdict. `state.yaml` fait foi ; ce document le résume. Le contrôle est `check_state.py`.

**Chiffres.** 68 variables d'état dans 8 domaines, 104 transitions (57 logique, 4 acquittement, 17 effet_backend, 12 confiance, 8 stockage, 6 exogene), 5 états de slot, 5 états initiaux, 8 garanties importées à déclarer, 4 invariants candidats, 16 conditions de projection.

## 1. Règles de lecture

| Règle | Application |
| --- | --- |
| État logique, effet backend, acquittement | Trois familles de transitions (colonne couche) : `logique`, `effet_backend`, `acquittement`. Une transition d'effet backend n'écrit aucune variable `gateway_app` ; une transition logique n'écrit aucune variable du plan de données gateway ; le contrôle le vérifie. Le plan de données est un état propre (`wg_gw.*`, `wg_orion.*`). |
| Trois variables de plancher | `gw.floor_runtime`, `durable.floor_file_visible`, `durable.floor_persisted`. Le plancher persisté n'est pas le plancher runtime (AMB-30 L3). |
| Observation et appartenance | `wg_gw.published_observation` (ce que le backend expose) et `wg_gw.handshake_log` (variable fantôme du modèle) sont séparées. Le lien entre elles est l'hypothèse H-ETAT03, non posée par définition (ETAT-03, DEC-12). |
| Un déclencheur par transition | `trigger` est l'unique événement qui déclenche la transition. `related_events` sont des événements de contexte (gardes évaluées, événements voisins) : aucun ordre ni atomicité n'est affirmé. Une transition sans groupe LIN n'écrit que des variables dont son déclencheur est écrivain et dont aucun événement lié n'est écrivain ; l'effet d'un événement lié est porté par sa propre transition ; tout écrivain déclaré d'une variable est déclencheur d'une transition qui l'écrit, ou dans un LIN, ou listé dans `writer_exceptions` avec un motif (contrôle, réserves N-01 de B11 et P1-6 de B13). Une transition qui n'écrit rien porte un `no_write_reason` ; deux transitions de même déclencheur se distinguent par une garde sur des variables d'état. Quand le contrat veut une atomicité, `linearization_group` renvoie à un point LIN-xx de `events.yaml` « à vérifier » ; le contrôle refuse une transition à plusieurs déclencheurs. |
| Variante « implémentation » | Une variante D-xx est portée sur la variable ou la transition ; le texte reste la définition normative (R-G5). |
| Statut | `défini par le texte`, `lecture de travail (gate)` avec la décision citée, ou `ouvert` avec Q-xx. |

## 2. Domaines et variables

Survie : restart = redémarrage ordinaire du processus propriétaire ; crash = arrêt brutal ou coupure (le détail des trois classes est dans `survival_note` et AMB-30) ; reload = hot-reload de la gateway. Valeurs : oui, non, conditionnel, sans objet.

### État applicatif de la gateway (Helios)

| Variable | Persistance | Survie (restart, crash, reload) | Écrite par | Statut |
| --- | --- | --- | --- | --- |
| `gw.slot_state` État du slot PSK par pair | volatile | non, non, oui | `SlotReserved`, `SlotCommittedLogically`, `SlotRestoredLogically`, `SlotClearedLogically` … (gateway) | texte |
| `gw.gen_peer_runtime` Génération runtime du pair (sens 1 de « génération », AUD-07 E-08) : jeton de propriété du slot, incrémenté avant toute … | volatile | non, non, oui | `SlotReserved`, `SlotCommittedLogically`, `SlotRestoredLogically`, `SlotClearedLogically` … (environnement, gateway) | gate |
| `gw.slot_owner_tx` Propriétaire logique du slot : transaction candidate en `preparing`, propriétaire définitif en `committed` | volatile | non, non, oui | `SlotReserved`, `SlotCommittedLogically`, `SlotRestoredLogically`, `SlotClearedLogically` … (gateway) | texte |
| `gw.preparing_phase` Sous-phase de `preparing` : réservation, appel de pose émis, pose acquittée, appel de restauration émis, restauration … | volatile | non, non, oui | `SlotReserved`, `InstallCallIssued`, `InstallAcknowledged`, `RestoreCallIssued` … (gateway) | ouvert Q-13 |
| `gw.restore_data` Données de restauration : état précédent et PSK précédent conservés en mémoire de transaction jusqu'à la signature du … | volatile | non, non, oui | `SlotReserved`, `RestorationDataDestroyed`, `SlotRestoredLogically`, `SlotRevoked` … (gateway) | texte |
| `gw.reference_observation` Observation initiale mémorisée dans `preparing` (lecture de référence) | volatile | non, non, oui | `ReferenceObservationRead`, `SlotRestoredLogically`, `SlotCommittedLogically`, `SlotRevoked` (gateway) | gate |
| `gw.commit_signed` Transactions dont la signature du commit a réussi : point de non-retour (aucun rollback ensuite) | volatile | non, non, oui | `CommitSigned`, `ProcessStarted` (environnement, gateway) | texte |
| `gw.deferred_removal` Échéance ou récupération constatée pendant `preparing` et mémorisée (priorité 3) | volatile | non, non, oui | `RemovalDeferredDuringPreparing`, `DeferredRemovalCancelledByCommit`, `DeferredRemovalAppliedAfterRollback` (gateway) | texte |
| `gw.pending_removal_cause` Cause du retrait décidé et pas encore effacé (vieillissement ou échéance) ; distingue TR-S10b de TR-S11b | volatile | non, non, oui | `AgingThresholdCrossed`, `LifetimeDeadlineReached`, `SlotClearedLogically` (gateway) | ouvert Q-06 |
| `gw.rest_until` Repos de 10 s par pair après un rollback survenu après l'installation du candidat ; une nouvelle pose est refusée … | volatile | non, non, oui | `RestPeriodStarted`, `TimerExpired`, `ProcessStarted` (environnement, gateway) | texte |
| `gw.lifetime_start` Début de la mesure des 24 h : instant de pose du candidat selon le texte (« depuis la pose du candidat »), instant de … | volatile | non, non, oui | `LifetimeClockStarted`, `SlotCommittedLogically`, `ProcessStarted` (environnement, gateway) | ouvert Q-06 |
| `gw.bytes_baseline` Point de départ du compteur d'octets du slot committé ; pris à la valeur courante si le compteur est inférieur (pair … | volatile | non, non, oui | `LifetimeClockStarted`, `SlotCommittedLogically`, `ProcessStarted` (environnement, gateway) | ouvert Q-06 |
| `gw.preparing_transactions` Transactions actives de la gateway : enregistrement de la transaction en cours par pair (au plus une `preparing` par … | volatile | non, non, oui | `SlotReserved`, `InstallAcknowledged`, `SlotCommittedLogically`, `SlotRestoredLogically` … (environnement, gateway) | texte |
| `gw.replay_cache` Cache anti-rejeu de défense en profondeur ; plus une propriété de sécurité ; sa perte au redémarrage n'ouvre aucune … | volatile | non, non, oui | `TransactionIdRecorded`, `ProcessStarted` (environnement, gateway) | texte |
| `gw.connection_challenge` Challenge attaché à l'état de la connexion QUIC : un seul vivant, usage unique, 45 s, jamais dans une table globale | volatile | non, non, oui | `ChallengeIssued`, `ChallengeConsumed`, `ChallengeDestroyed`, `RequestRejected` … (environnement, gateway) | gate |
| `gw.boot_id` Identité du démarrage courant du processus, liée à l'émission du challenge (MODEL-SEMANTICS : « démarrage du processus … | volatile | non, non, sans objet | `ProcessStarted` (environnement) | texte |
| `gw.static_psk_cache` PSK statique retenu en mémoire par pair (cache `static_psks`), reconstruit depuis `network.toml` au démarrage ; détruit … | volatile | conditionnel, non, conditionnel | `SlotRevoked`, `NetworkConfigReloaded`, `RuntimeSecretsAdopted`, `ProcessStarted` … (Astra/opérateur, environnement, gateway) | ouvert Q-12 |
| `gw.floor_runtime` Plancher runtime du pair, distinct du plancher persisté (AMB-30 L3) | volatile | conditionnel, non, oui | `FloorElevatedInMemory`, `FloorPersistFailed`, `RuntimeSecretsAdopted`, `PersistedFloorLoaded` … (Astra/opérateur, gateway) | gate |
| `gw.cleanup_responsibility` Variable candidate : responsabilité de nettoyage qui subsiste après une restauration échouée ou interrompue (ETAT-05) | volatile | non, non, oui | `RestoreFailed`, `SlotRestoredLogically`, `SlotRevoked`, `ProcessStarted` (environnement, gateway) | ouvert Q-13 |
| `gw.negotiation_budgets` Budgets d'admission du travail de négociation : par source, par identité admise, permis global | volatile | non, non, oui | `QuicAddressValidated`, `NegotiationPermitAcquired`, `NegotiationPermitReleased`, `ProcessStarted` (environnement, gateway) | ouvert Q-11 |
| `gw.keepalive` Keep-alive persistant posé par la gateway pour tout pair négocié ; prémisse du retrait à 300 s (AUD-09 P-01) | durable | oui, oui, conditionnel | `PeerAdmitted`, `NetworkConfigReloaded`, `NetworkConfigReloadFailed` (Astra/opérateur, gateway) | ouvert Q-14 |

### État applicatif d'Orion

| Variable | Persistance | Survie (restart, crash, reload) | Écrite par | Statut |
| --- | --- | --- | --- | --- |
| `orion.profile_floor` Plancher d'un profil Helios côté Orion : porté par `HeliosKeyNegotiation`, conservé le plus fort connu ; refus de … | durable | oui, oui, sans objet | `EnrollmentDocumentImported`, `OrionFloorElevationDispatched` (Orion) | ouvert Q-08 |
| `orion.candidate_psk` Candidat local d'Orion (profil temporaire avec `preshared_key_is_negotiated = true`) ; peut rester posé après un échec … | volatile | non, non, sans objet | `CandidateDerivedAtOrion`, `OrionSecretZeroized`, `OrionRollbackTriggered` … (Orion, environnement) | texte |
| `orion.pose_reference` Référence de la preuve côté Orion (« depuis la pose ») : instant ou valeur brute (`reference_kind`, AMB-05 L3 et L4) ; … | volatile | non, non, sans objet | `OrionPoseReferenceTaken`, `ProcessStopped` (Orion, environnement) | gate |
| `orion.receipt` Reçu de commit `ml_kem` : nomme le propriétaire pour un `release` et conditionne le déclencheur de 150 s ; jamais … | volatile | non, non, sans objet | `OrionReceiptStored`, `OrionDisconnectRequested`, `ProcessStopped` (Orion, environnement) | texte |
| `orion.negotiation_state` Variable candidate (IMP-19) : une négociation à la fois par profil | volatile | non, non, sans objet | `OrionNegotiationStarted`, `OrionNegotiationEnded`, `ProcessStopped` (Orion, environnement) | ouvert Q-13 |
| `orion.attempt_budget` Budget de tentatives : trois négociations complètes, trois réparations par handshake vieilli ; rendu par un handshake … | volatile | non, non, sans objet | `NegotiationAttemptFailed`, `AttemptBudgetExhausted`, `AttemptBudgetRestored` (Orion) | gate |
| `orion.retry_state` Prochain délai de reprise : 2 s, 11 s ou repos de 10 s (CT-01) ; calendrier 1, 2, 4, 8, 15 min au renouvellement | volatile | non, non, sans objet | `RetryScheduled`, `ProcessStopped` (Orion, environnement) | gate |
| `orion.tunnel_state` État du tunnel côté Orion : `Up` après vérification du commit, `Failed` après épuisement du budget, `Up` de nouveau si … | volatile | non, non, sans objet | `OrionDeclaredUp`, `AttemptBudgetExhausted`, `OrionDisconnectRequested`, `OrionNegotiationStarted` (Orion) | texte |
| `orion.restore_guard` Garde de restauration de l'ancien PSK au renouvellement ; doit survivre à l'annulation de la tâche | volatile | non, non, sans objet | `OrionRollbackTriggered`, `OrionPreviousPskReinscribed`, `OrionRestoreFailed` (Orion, backend WireGuard Orion) | texte |
| `orion.lifetime_clock` Horloge et point de départ d'octets d'Orion pour la durée de vie ; âge le plus long des temps monotone, mural et, sous Linux … | volatile | non, non, sans objet | `LifetimeClockStarted`, `OrionReceiptStored`, `OrionPskExpired` (Orion, gateway) | ouvert Q-06 |
| `orion.pending_enrollment` Enregistrement de demande en attente, scellé avant le retour du fichier de demande et gardé jusqu'à l'import du document | durable | oui, oui, sans objet | `EnrollmentRequestCreated`, `EnrollmentDocumentImported` (Orion) | texte |

### Plan de données WireGuard côté gateway

| Variable | Persistance | Survie (restart, crash, reload) | Écrite par | Statut |
| --- | --- | --- | --- | --- |
| `wg_gw.peer_present` Le pair est présent dans le plan de données de la gateway (configuration runtime et backend) | externe | conditionnel, conditionnel, oui | `PeerAdmitted`, `PeerRemovedFromDataPlane`, `NetworkConfigReloaded`, `StartupSyncPeersEffectApplied` (Astra/opérateur, backend WireGuard gateway, gateway) | gate |
| `wg_gw.effective_psk` PSK effectivement porté par le plan de données gateway (configuration runtime, pair backend, slot noyau) | externe | conditionnel, conditionnel, oui | `InstallEffectApplied`, `BackendSyncPeersFailed`, `RestoreEffectApplied`, `SlotClearEffectApplied` … (backend WireGuard gateway) | gate |
| `wg_gw.published_observation` Observation que le backend gateway expose pour le pair : valeur brute du dernier handshake, séquence éventuelle | externe | conditionnel, conditionnel, oui | `HandshakePublished`, `PeerRemovedFromDataPlane` (backend WireGuard gateway) | gate |
| `wg_gw.handshake_log` Variable fantôme du modèle : handshakes réels du pair avec leur début, leur achèvement, leur publication et le PSK que … | externe | conditionnel, conditionnel, oui | `HandshakeStarted`, `HandshakeCompleted`, `HandshakePublished` (backend WireGuard gateway) | ouvert Q-01 |
| `wg_gw.transfer_counters` Compteurs d'octets du pair lus pour le plafond de 100 Gio ; un compteur inférieur à la base indique un pair recréé | externe | conditionnel, conditionnel, oui | `PeerRemovedFromDataPlane`, `StartupSyncPeersEffectApplied` (backend WireGuard gateway) | ouvert Q-06 |
| `wg_gw.transport_session` Session de transport WireGuard du pair : les clés déjà dérivées ne dépendent plus du PSK ; une ancienne clé peut … | externe | conditionnel, conditionnel, oui | `HandshakeCompleted`, `PeerRemovedFromDataPlane` (backend WireGuard gateway) | ouvert Q-01 |

### Plan de données WireGuard côté Orion

| Variable | Persistance | Survie (restart, crash, reload) | Écrite par | Statut |
| --- | --- | --- | --- | --- |
| `wg_orion.adapter_mounted` Adaptateur WireGuard monté côté Orion ; conservé lors d'un échec (aucune fuite vers l'interface physique) | externe | conditionnel, conditionnel, sans objet | `OrionInstallCallIssued`, `OrionAdapterTornDown`, `ProcessStopped` (Orion, backend WireGuard Orion, environnement) | ouvert Q-17 |
| `wg_orion.effective_psk` PSK effectivement porté par le backend Orion pour le pair gateway, sans ordre supposé avec `wg_gw.effective_psk` | externe | conditionnel, conditionnel, sans objet | `OrionProfileInstalled`, `OrionPeerSessionReset`, `OrionPreviousPskReinscribed`, `OrionAdapterTornDown` (backend WireGuard Orion) | gate |
| `wg_orion.published_observation` Observation du backend Orion (âge du dernier handshake, `None` pour l'époque Unix ou toute erreur de lecture) | externe | conditionnel, conditionnel, sans objet | `HandshakePublished`, `OrionPeerSessionReset` (backend WireGuard Orion, backend WireGuard gateway) | ouvert Q-01 |
| `wg_orion.handshake_log` Variable fantôme du modèle côté Orion : même statut que `wg_gw.handshake_log` | externe | conditionnel, conditionnel, sans objet | `HandshakeStarted`, `HandshakeCompleted`, `HandshakePublished` (backend WireGuard gateway) | ouvert Q-01 |

### État durable (plancher, invitations, admissions, network.toml)

| Variable | Persistance | Survie (restart, crash, reload) | Écrite par | Statut |
| --- | --- | --- | --- | --- |
| `durable.floor_file_visible` Contenu visible du fichier de plancher après l'écriture demandée et le renommage, avant ou sans garantie de durabilité | durable | oui, conditionnel, conditionnel | `FloorWriteRequested`, `FloorLoweredLocally`, `SnapshotRestored`, `PowerLost` … (Astra/opérateur, environnement, gateway) | gate |
| `durable.floor_persisted` Plancher persisté, durable au sens de HYP-05 : distinct du plancher runtime (`gw.floor_runtime`) et du contenu visible | durable | oui, oui, oui | `FloorDurabilityEffective`, `FloorLoweredLocally`, `SnapshotRestored`, `PeerAdmitted` (Astra/opérateur, environnement, stockage) | gate |
| `durable.network_config` Fichier `network.toml` : admissions, plancher, keep-alive, PSK statique de configuration | durable | oui, oui, oui | `PeerAdmitted`, `PeerRemoveIssued`, `FloorLoweredLocally`, `StaticPskConfigured` … (Astra/opérateur, gateway) | texte |
| `durable.invitation_registry_visible` Registre des invitations de l'opérateur tel qu'écrit (fiche réécrite sous son verrou de consommation), avant la … | durable | oui, conditionnel, sans objet | `EnrollmentInvitationIssued`, `InvitationMarkedConsumed`, `SnapshotRestored`, `PowerLost` … (Astra/opérateur, environnement) | gate |
| `durable.invitation_registry_durable` État durable de la consommation d'invitation ; un échec ultérieur ne la rouvre jamais | durable | oui, oui, sans objet | `InvitationConsumeDurable`, `SnapshotRestored` (environnement, stockage) | gate |
| `durable.admission_registry` Registre d'admission : une empreinte TLS et une empreinte PQ n'appartiennent chacune qu'à un seul pair ; la génération … | durable | oui, oui, oui | `PeerAdmitted`, `PeerRemoveIssued`, `ClientGenerationCommitted` (Astra/opérateur, gateway) | gate |
| `durable.retired_keys` Clés retirées par `peer remove` que consulte la réadmission (IMP-36) | durable | oui, oui, oui | `PeerRemoveIssued` (Astra/opérateur) | ouvert Q-19 |

### État de confiance visible de la négociation (AUD-07 §1)

| Variable | Persistance | Survie (restart, crash, reload) | Écrite par | Statut |
| --- | --- | --- | --- | --- |
| `trust.gateway_served_identity` Identité servie par la gateway (feuilles TLS et PQ, slots actif et suivant, marqueurs `published` et `promoted`), côté … | durable | oui, oui, oui | `TrustTransitionPublished`, `GatewayIdentityActivated`, `TrustGenerationRetired` (Astra/opérateur, gateway) | ouvert Q-07 |
| `trust.gateway_loaded_identity` Identité effectivement chargée par `heliosd` au démarrage et constante jusqu'au suivant | volatile | non, non, oui | `GatewayIdentityActivated`, `ProcessStarted` (environnement, gateway) | gate |
| `trust.client_cert_state` État de génération cliente par clé WireGuard côté gateway : `pending` et `next` jamais simultanés ; `next` naît au … | durable | oui, oui, oui | `ClientGenerationCommitted`, `ClientGenerationAdmissionActivated`, `TrustGenerationRetired`, `TrustRevocationDecided` (Astra/opérateur, gateway) | ouvert Q-07 |
| `trust.gateway_anchors` Ancres de la gateway : CA-PQ courante et suivante, au plus deux CA-TLS pendant un chevauchement ; chargées au démarrage … | durable | oui, oui, non | `CaLeafsActivated`, `TrustTransitionPublished`, `ProcessStarted` (Astra/opérateur, environnement) | gate |
| `trust.revocation_epoch` Compteur de révocation par identité WireGuard et empreintes retirées | durable | oui, oui, oui | `TrustRevocationDecided` (Astra/opérateur) | ouvert Q-07 |
| `trust.orion_gateway_trust_state` État de confiance gateway du profil Orion (`GatewayCertificateState`) : écrit en une seule écriture atomique par import … | durable | oui, oui, sans objet | `OrionTrustStateUpdated`, `EnrollmentDocumentImported`, `OrionGenerationSwitched` (Orion) | gate |
| `trust.orion_anchor` Ancre CA-PQ et identifiant du domaine, confirmés hors bande par l'opérateur et épinglés ; une CA fournie par le seul … | durable | oui, oui, sans objet | `OperatorAnchorPinned` (Orion) | texte |
| `trust.orion_client_generation` Génération cliente d'Orion : candidat `pending_commit`, `next` activable après le succès du commit côté Helios ; … | durable | oui, oui, sans objet | `OrionGenerationSwitched`, `ClientGenerationCommitted` (Orion, gateway) | ouvert Q-07 |
| `trust.gen_client_cert` Sens 2 de « génération » (AUD-07 E-08) : génération cliente TLS/PQ admise, compteur persisté | durable | oui, oui, oui | `ClientGenerationCommitted`, `ClientGenerationAdmissionActivated` (gateway) | ouvert Q-07 |
| `trust.epoch_gateway_decision` Sens 3 de « génération » : époque de décision de la gateway (champ filaire = époque candidate) ; des trous sont … | durable | oui, oui, sans objet | `TrustTransitionDecided`, `OrionTrustStateUpdated` (Astra/opérateur, Orion) | ouvert Q-07 |
| `trust.epoch_ca` Sens 4 de « génération » : époque de CA ; la génération cliente stockée porte `ca_tls_epoch` mais aucune époque CA-PQ … | durable | oui, oui, sans objet | `TrustTransitionDecided`, `CaLeafsActivated` (Astra/opérateur) | ouvert Q-07 |
| `trust.act_gateway_restart` Sens 1 d'« activation » (AUD-07 E-09) : activation côté gateway par redémarrage de `heliosd` après `activation_at`, à … | volatile | non, non, sans objet | `GatewayIdentityActivated` (gateway) | gate |
| `trust.act_orion_switch` Sens 2 d'« activation » : bascule locale d'Orion à `activation_at` sur son horloge | durable | oui, oui, sans objet | `OrionGenerationSwitched` (Orion) | ouvert Q-07 |
| `trust.act_client_admission` Sens 3 d'« activation » : la gateway admet la génération `next_committed` à partir de `activation_at` ; sans événement … | durable | oui, oui, oui | `ClientGenerationAdmissionActivated` (gateway) | ouvert Q-07 |
| `trust.act_ca_leafs` Sens 4 d'« activation » : activation des feuilles sous la nouvelle CA par transition propre ; le commit qui rend la … | durable | oui, oui, oui | `CaLeafsActivated`, `TrustGenerationRetired` (Astra/opérateur) | gate |
| `trust.negotiation_snapshot` Dernier état de confiance lu par la négociation à un point de réévaluation (IMP-16, IMP-17) | volatile | non, non, sans objet | `GatewayTrustStateRead`, `OrionTrustStateRead`, `ProcessStarted` (Orion, environnement, gateway) | gate |

### Horloges et suspension

| Variable | Persistance | Survie (restart, crash, reload) | Écrite par | Statut |
| --- | --- | --- | --- | --- |
| `time.clocks` Horloges de la gateway et d'Orion : monotone (suspension comprise si la plateforme l'offre) et murale ; recul de … | externe | conditionnel, conditionnel, sans objet | `ClockRead`, `WallClockStepped`, `HostSuspended` (environnement) | ouvert Q-10 |
| `time.host_suspension` Suspension de l'hôte : la mesure des 24 h la compte pour la source prescrite | externe | sans objet, sans objet, sans objet | `HostSuspended` (environnement) | ouvert Q-06 |

### Connaissance de l'adversaire

| Variable | Persistance | Survie (restart, crash, reload) | Écrite par | Statut |
| --- | --- | --- | --- | --- |
| `adv.knowledge` Connaissance de l'adversaire : valeurs divulguées, capacités d'utilisation sans export, déchiffrement classique différé | externe | sans objet, sans objet, sans objet | `SecretDisclosed`, `SigningCapabilityGranted`, `LateDecryptionCapabilityGranted` (adversaire) | ouvert Q-03 |

## 3. « Génération » et « activation » : variables distinctes

AUD-07 E-08 relève quatre sens de « génération » ; E-09 quatre sens d'« activation » (AMB-67, AMB-68). Chacun est une variable nommée. La question reste ouverte (Q-07) : le lot suit l'instruction du coordinateur (lecture L1 d'AMB-67, étiquette « fail-closed » du producteur), qu'aucune décision du gate ne confirme.

| Sens | Variable | Événement associé |
| --- | --- | --- |
| génération 1 : compteur runtime du pair | `gw.gen_peer_runtime` | n/a |
| génération 2 : génération cliente TLS/PQ admise | `trust.gen_client_cert` | n/a |
| génération 3 : époque de décision de la gateway | `trust.epoch_gateway_decision` | n/a |
| génération 4 : époque de CA | `trust.epoch_ca` | n/a |
| activation 1 : redémarrage de la gateway après activation_at | `trust.act_gateway_restart` | `GatewayIdentityActivated` |
| activation 2 : bascule locale d'Orion | `trust.act_orion_switch` | `OrionGenerationSwitched` |
| activation 3 : admission de la génération `next_committed` par la gateway | `trust.act_client_admission` | `ClientGenerationAdmissionActivated` |
| activation 4 : activation des feuilles sous la nouvelle CA | `trust.act_ca_leafs` | `CaLeafsActivated` |
| activation 5 : commit rendant la génération utilisable (repère, AMB-68) | `trust.client_cert_state` | `ClientGenerationCommitted` |

## 4. États du slot du contrat (§11.1)

Le tableau du contrat ne liste aucune transition (AMB-33) ; elles sont portées par des phrases dispersées. Chaque état est initial ou a une transition entrante (vérifié).

| État | Données minimales (contrat) | Rust lu (AUD-08) | Initial | Transitions entrantes |
| --- | --- | --- | --- | --- |
| `empty` | `generation` ; slot vide | `SlotState::Empty` ; aussi l'état d'un pair jamais touché (T-00) | oui | TR-S00, TR-S05, TR-S08, TR-S10b, TR-S11b, TR-S14, TR-S15 |
| `configured_static` | `generation` ; PSK statique de configuration, sans propriétaire transactionnel | `ConfiguredStatic`, atteint seulement par commit `static_psk` (D-20) | oui | TR-S00b, TR-S04, TR-S05, TR-S15 |
| `committed` | `generation`, `transaction_id`, instant de pose ; PSK `ml_kem` propriétaire et définitif | `Committed(InstalledPsk)`, `installed_at` posé au commit (D-14) | non | TR-S04, TR-S05 |
| `preparing` | `generation`, transaction candidate, état précédent, observation WireGuard initiale, délai, événement différé éventuel ; candidat posé, précédent conservé pour rollback | `Preparing{transaction_id, previous, address, previous_psk, install_attempted}` dès la réservation (D-19) | non | TR-S01 |
| `revoked` | `generation` ; pair retiré ; terminal jusqu'à une nouvelle admission locale | `Revoked`, entré paresseusement par `settle_admission` (D-17) | non | TR-S13 |

## 5. Transitions

Colonnes : couche, de, vers, événement déclencheur et événements liés (identifiants de `events.yaml`), groupe de linéarisation à vérifier, écarts D-xx portés en variante « implémentation ». Gardes et effets complets dans `state.yaml`.

| Id | Nom | Couche | De | Vers | Déclencheur | Événements liés | Groupe LIN | Écarts |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| TR-S00 | état initial d'un pair non admis ou jamais touché | logique | (aucun) | empty, génération 0 | `GatewaySlotsClearedAtStartup` | - | - | - |
| TR-S00b | état initial d'un pair à PSK statique configuré | logique | (aucun) | configured_static, génération 0 | `GatewaySlotsClearedAtStartup` | `StaticPskConfigured` | - | D-20 |
| TR-S00c | reconstruction du cache des PSK statiques | logique | (aucun) | cache `static_psks` reconstruit | `StaticPskConfigured` | - | - | - |
| TR-S01 | réservation | logique | empty | configured_static | committed | preparing (réservé), génération + 1 | `RequestAccepted` | `SlotReserved`, `TransactionIdRecorded`, `ChallengeConsumed` | LIN-01, LIN-02 | D-19, D-08 |
| TR-S01x | réservation refusée (génération épuisée) | logique | tout état non `revoked` à génération maximale | inchangé, erreur ferme | `GenerationCounterExhausted` | `RequestRejected` | - | - |
| TR-C03 | challenge émis pour la connexion | logique | aucun challenge | challenge lié à la connexion et au démarrage | `ChallengeIssued` | - | - | - |
| TR-C04 | challenge détruit | logique | challenge présent | aucun challenge | `ChallengeDestroyed` | - | - | - |
| TR-C05 | requête rejetée au rang 1 à 12 | logique | tout état du challenge de la connexion | aucun challenge | `RequestRejected` | - | - | D-11, D-29 |
| TR-R01 | adresse source validée par Retry | logique | budget par adresse non entamé | budget par adresse mis à jour | `QuicAddressValidated` | - | - | - |
| TR-R02 | permis de négociation acquis | logique | permis libre | permis détenu | `NegotiationPermitAcquired` | - | - | - |
| TR-R03 | permis de négociation libéré | logique | permis détenu | permis libre | `NegotiationPermitReleased` | - | - | - |
| TR-S02a | lecture de référence | logique | preparing (réservé) | preparing (appel émis) | `ReferenceObservationRead` | - | - | D-03, D-30 |
| TR-S02b | appel de pose | logique | preparing (réservé) | preparing (appel émis) | `InstallCallIssued` | - | - | D-03, D-30 |
| TR-S03 | acquittement de la pose | acquittement | preparing (appel émis) | preparing (pose acquittée) | `InstallAcknowledged` | - | - | D-03 |
| TR-C01 | signature du commit | logique | preparing (pose acquittée) | preparing, commit signé | `CommitSigned` | `ConfirmationAccepted`, `HandshakeProofEvaluated`, `FloorSyncCallReturned` | - | D-04, D-06, D-25 |
| TR-C02 | destruction des données de restauration | logique | preparing, commit signé | preparing, restore_data détruite | `RestorationDataDestroyed` | - | - | - |
| TR-S04 | commit logique | logique | preparing, commit signé | committed (ml_kem) | configured_static (static_psk) | `SlotCommittedLogically` | `LifetimeClockStarted`, `DeferredRemovalCancelledByCommit` | LIN-09 | D-05, D-14, D-15 |
| TR-S05 | rollback conditionnel | logique | preparing (non signé) | état précédent (empty | configured_static | committed), génération + 1 | `SlotRestoredLogically` | `RollbackTriggered`, `RestPeriodStarted`, `DeferredRemovalAppliedAfterRollback`, `CommitSignatureFailed` | LIN-10 | D-19, D-24, D-27, D-30 |
| TR-S05a | appel de restauration | logique | preparing (non signé), rollback déclenché | preparing (restauration appelée) | `RestoreCallIssued` | - | - | D-19, D-27 |
| TR-S05b | acquittement de la restauration | acquittement | preparing (restauration appelée) | preparing (restauration acquittée) | `RestoreAcknowledged` | - | - | D-26 |
| TR-S06 | rollback périmé (no-op) | logique | tout état autre que (preparing, même génération, même transaction) | inchangé | `RollbackSkippedStale` | - | - | D-08, D-09 |
| TR-S07 | restauration échouée ou interrompue | logique | preparing (non signé), restauration demandée | preparing, responsabilité de nettoyage conservée | `RestoreFailed` | `BackendSyncPeersFailed`, `TransactionTaskCancelled` | - | D-26, D-27 |
| TR-S08 | retrait par `release` | logique | committed (propriétaire nommé) | empty, génération + 1 | `ReleaseApplied` | `SlotClearCallIssued`, `SlotClearedLogically` | LIN-13 | D-18, D-27 |
| TR-S09 | `release` sans effet | logique | empty | configured_static | preparing | revoked | committed (autre propriétaire) | inchangé | `ReleaseNoOp` | `ReleaseResponded` | - | - |
| TR-S10 | récupération par vieillissement | logique | committed | décision de vider le slot (le slot passe à `empty` par TR-S10b) | `AgingThresholdCrossed` | `SlotClearCallIssued` | LIN-04 | D-16, D-27 |
| TR-S10b | récupération par vieillissement : effacement logique | logique | committed | empty, génération + 1 | `SlotClearedLogically` | `AgingThresholdCrossed`, `SlotClearCallIssued` | LIN-04 | D-16, D-27 |
| TR-S11 | retrait par échéance de durée ou de volume | logique | committed | décision de vider le slot (le slot passe à `empty` par TR-S11b) | `LifetimeDeadlineReached` | `SlotClearCallIssued` | LIN-04 | D-14, D-15, D-16 |
| TR-S11b | retrait par échéance de durée ou de volume : effacement logique | logique | committed | empty, génération + 1 | `SlotClearedLogically` | `LifetimeDeadlineReached`, `SlotClearCallIssued` | LIN-04 | D-14, D-15, D-16 |
| TR-S12 | échéance ou récupération mémorisée pendant `preparing` | logique | preparing | preparing, deferred_removal posé | `RemovalDeferredDuringPreparing` | - | - | D-16 |
| TR-S13 | révocation | logique | tout état | revoked, génération + 1 (sauf débordement) | `SlotRevoked` | `PeerRemoveIssued`, `NetworkConfigReloaded`, `GenerationCounterExhausted`, `SlotAdmissionReconciled` | LIN-03 | D-17, D-28 |
| TR-S14 | réadmission | logique | revoked | empty, génération + 1 | `PeerAdmitted` | - | - | - |
| TR-S15 | redémarrage de la gateway | logique | tout état | empty | configured_static, génération 0 | `ProcessStarted` | `GatewaySlotsClearedAtStartup`, `PersistedFloorLoaded`, `ProcessStopped`, `PowerLost` | LIN-17 | D-20 |
| TR-S16 | hot-reload | logique | tout état | slot inchangé ; plancher runtime = max(runtime, fichier) | `NetworkConfigReloaded` | `RuntimeSecretsAdopted`, `NetworkConfigReloadFailed` | LIN-14 | D-44, D-49 |
| TR-W01 | effet de la pose sur le plan de données gateway | effet_backend | wg_gw.effective_psk = ancien PSK | wg_gw.effective_psk = candidat | `InstallEffectApplied` | - | - | D-03, D-28 |
| TR-W02 | échec d'écriture backend | effet_backend | wg_gw.effective_psk = X | wg_gw.effective_psk = X (ou état partiel, à déclarer) | `BackendSyncPeersFailed` | - | - | D-26 |
| TR-W03 | effet de la restauration sur le plan de données gateway | effet_backend | wg_gw.effective_psk = candidat | wg_gw.effective_psk = PSK précédent | none | `RestoreEffectApplied` | - | - | D-26, D-27 |
| TR-W04 | effet du retrait du PSK sur le plan de données gateway | effet_backend | wg_gw.effective_psk = PSK committé | wg_gw.effective_psk = none (pair présent) | `SlotClearEffectApplied` | - | - | D-27 |
| TR-W05 | retrait du pair du plan de données | effet_backend | wg_gw.peer_present = vrai | wg_gw.peer_present = faux, PSK et session effacés | `PeerRemovedFromDataPlane` | - | - | D-17, D-28 |
| TR-W06a | début d'un handshake (plan de données gateway) | effet_backend | wg_gw.handshake_log | wg_gw.handshake_log + {début, achèvement} | `HandshakeStarted` | - | - | - |
| TR-W06b | achèvement d'un handshake (plan de données gateway) | effet_backend | wg_gw.handshake_log | wg_gw.handshake_log + {début, achèvement} | `HandshakeCompleted` | - | - | - |
| TR-OW02a | début d'un handshake (plan de données Orion) | effet_backend | wg_gw.handshake_log | wg_gw.handshake_log + {début, achèvement} | `HandshakeStarted` | - | - | - |
| TR-OW02b | achèvement d'un handshake (plan de données Orion) | effet_backend | wg_gw.handshake_log | wg_gw.handshake_log + {début, achèvement} | `HandshakeCompleted` | - | - | - |
| TR-W07 | publication de l'observation (plan de données gateway) | effet_backend | wg_gw.published_observation = v | wg_gw.published_observation = v' (valeur brute, séquence éventuelle) | `HandshakePublished` | - | - | D-01, D-22 |
| TR-OW03 | publication de l'observation (plan de données Orion) | effet_backend | wg_gw.published_observation = v | wg_gw.published_observation = v' (valeur brute, séquence éventuelle) | `HandshakePublished` | - | - | D-33, D-53 |
| TR-W08 | resynchronisation de démarrage | effet_backend | wg_gw.effective_psk = X (peut survivre à l'arrêt) | wg_gw.effective_psk = configuration statique | none | X | `StartupSyncPeersEffectApplied` | `StartupSyncPeersCalled` | - | - |
| TR-A01 | démarrage d'une négociation côté Orion | logique | orion.negotiation_state = idle | in_progress | `OrionNegotiationStarted` | - | - | D-41 |
| TR-A02a | dérivation du candidat côté Orion | logique | orion.candidate_psk = none | orion.candidate_psk = candidat ; référence de preuve prise | `CandidateDerivedAtOrion` | `ResponseVerifiedByOrion` | - | D-34, D-42, D-50 |
| TR-A02b | référence de preuve d'Orion | logique | orion.candidate_psk = none | orion.candidate_psk = candidat ; référence de preuve prise | `OrionPoseReferenceTaken` | - | - | D-34 |
| TR-OW01 | effet de la pose sur le plan de données Orion | effet_backend | wg_orion.effective_psk = ancien PSK | none | wg_orion.effective_psk = candidat | `OrionProfileInstalled` | `OrionInstallCallIssued`, `OrionInstallReturned` | - | D-34 |
| TR-OW05 | appel de pose côté Orion émis | effet_backend | adaptateur à monter ou monté | adaptateur monté (état indéterminé en cas d'échec) | `OrionInstallCallIssued` | - | - | D-34 |
| TR-OW04 | réinitialisation de session au renouvellement | effet_backend | wg_orion.effective_psk = ancien PSK | none | wg_orion.effective_psk = candidat | `OrionPeerSessionReset` | - | - | D-34 |
| TR-A03 | confirmation après observation | logique | orion.pose_reference posée | confirmation envoyée | `ConfirmationSent` | `HandshakeReadByOrion`, `OrionHandshakeProofEvaluated` | - | D-33 |
| TR-A04 | commit vérifié, tunnel déclaré monté | logique | négociation en cours | orion.tunnel_state = Up | `OrionDeclaredUp` | `CommitReceivedByOrion`, `CommitVerifiedByOrion`, `OrionReceiptStored`, `AttemptBudgetRestored`, `QuicConnectionClosed`, `OrionNegotiationEnded`, `OrionFloorElevationDispatched` | - | D-32 |
| TR-A04b | reçu de commit stocké | logique | commit vérifié (ml_kem) | orion.receipt renseigné, horloge de durée créée | `OrionReceiptStored` | - | - | D-35 |
| TR-A04c | budget de tentatives rendu | logique | budget partiellement consommé | budget restauré | `AttemptBudgetRestored` | - | - | - |
| TR-A04d | élévation du plancher dispatchée | logique | reçu de commit stocké | plancher du profil élevé (instant ouvert) | `OrionFloorElevationDispatched` | - | - | - |
| TR-A05 | tentative échouée côté Orion | logique | négociation en cours | échec ; PSK local indéterminé ou posé | `NegotiationAttemptFailed` | `RetryScheduled`, `OrionNegotiationEnded` | - | D-31, D-38 |
| TR-A05b | reprise programmée | logique | tentative échouée | reprise programmée (paramètre libre) | `RetryScheduled` | - | - | D-31 |
| TR-A06 | budget épuisé | logique | négociation en cours ou reprise | orion.tunnel_state = Failed | `AttemptBudgetExhausted` | - | - | - |
| TR-A07 | renégociation déclenchée | logique | tunnel monté, reçu `ml_kem` | négociation à démarrer (TR-A01) | `RenegotiationTriggered` | `StaleHandshakeDetectedByOrion`, `TunnelConnectionClassified` | - | D-37, D-53 |
| TR-A12 | fin de négociation, toute cause | logique | négociation en cours | aucune négociation en cours | `OrionNegotiationEnded` | - | - | - |
| TR-A13 | zéroïsation d'un secret côté Orion | logique | PSK ou clé privée présente | secret effacé | `OrionSecretZeroized` | - | - | D-50, D-36 |
| TR-A08 | déconnexion | logique | tunnel monté ou négociation en cours | adaptateur démonté, PSK local zéroïsé | `OrionDisconnectRequested` | `ReleaseRequestedByOrion`, `OrionReleaseOutcomeUnknown`, `OrionAdapterTornDown`, `OrionSecretZeroized` | - | D-40, D-41, D-51, D-52 |
| TR-A08b | adaptateur WireGuard d'Orion démonté | effet_backend | adaptateur monté | adaptateur démonté, PSK effectif retiré | `OrionAdapterTornDown` | - | - | D-40 |
| TR-A09 | restauration de l'ancien PSK au renouvellement | logique | renouvellement en cours | orion.candidate_psk = ancien PSK | `OrionRollbackTriggered` | `OrionPreviousPskReinscribed`, `OrionRestoreFailed` | LIN-16 | D-39 |
| TR-A10 | échéance côté Orion | logique | tunnel monté, reçu `ml_kem` | PSK zéroïsé (texte) | `OrionPskExpired` | `OrionSecretZeroized` | - | D-35, D-36 |
| TR-A11 | mise à jour de confiance du profil Orion | confiance | orion.gateway_trust_state = S | S' (une écriture atomique) | `OrionTrustStateUpdated` | - | - | D-42 |
| TR-D01 | élévation du plancher en mémoire | logique | gw.floor_runtime = f | gw.floor_runtime = max(f, mode) | `FloorElevatedInMemory` | - | - | - |
| TR-D02 | écriture du plancher demandée | stockage | durable.floor_file_visible = f | durable.floor_file_visible = f' | `FloorWriteRequested` | - | - | - |
| TR-D03 | appel de synchronisation du plancher | acquittement | synchronisation non demandée | synchronisation rendue (succès | erreur) | `FloorSyncCallReturned` | `FloorPersistFailed` | LIN-08 | - |
| TR-D04 | durabilité réelle du plancher | stockage | durable.floor_persisted = f | durable.floor_persisted = f' | `FloorDurabilityEffective` | - | - | - |
| TR-D05a | arrêt du processus | stockage | contenu visible et durable | contenu visible = durable (coupure) | visible conservé ou perdu (arrêt) | durable ancien (instantané) | `ProcessStopped` | - | - | - |
| TR-D05b | coupure de courant | stockage | contenu visible et durable | contenu visible = durable (coupure) | visible conservé ou perdu (arrêt) | durable ancien (instantané) | `PowerLost` | - | - | - |
| TR-D05c | restauration d'un instantané | stockage | contenu visible et durable | contenu visible = durable (coupure) | visible conservé ou perdu (arrêt) | durable ancien (instantané) | `SnapshotRestored` | - | - | - |
| TR-D06 | abaissement local du plancher | stockage | durable.network_config.floor = f | f' < f (effet après redémarrage) | `FloorLoweredLocally` | - | - | - |
| TR-D07a | consommation d'invitation écrite | stockage | invitation `issued` | `consumed`, clé X25519 détruite | `InvitationMarkedConsumed` | `EnrollmentRequestChecked` | LIN-07 | - |
| TR-D07b | appel de synchronisation du registre des invitations | acquittement | invitation `issued` | `consumed`, clé X25519 détruite | `InvitationConsumeSyncReturned` | - | LIN-07 | - |
| TR-D07c | durabilité réelle de la consommation | stockage | invitation `issued` | `consumed`, clé X25519 détruite | `InvitationConsumeDurable` | - | LIN-07 | - |
| TR-D08 | admission du pair | logique | pair non admis | pair admis (plancher `ml_kem`, keep-alive 25 s, génération TLS/PQ) | `PeerAdmitted` | `CertificatesIssued`, `InvitationConsumeSyncReturned` | LIN-07 | D-44, D-49 |
| TR-D09 | retrait de l'admission | logique | pair admis | pair non admis, clé retirée | `PeerRemoveIssued` | - | - | - |
| TR-T01a | décision d'une transition de confiance | confiance | état de confiance courant | transition décidée puis publiée (`published`) | `TrustTransitionDecided` | - | - | - |
| TR-T01b | publication d'une transition de confiance | confiance | état de confiance courant | transition décidée puis publiée (`published`) | `TrustTransitionPublished` | - | - | - |
| TR-T02a | activation : GatewayIdentityActivated | confiance | génération ou identité `next` | active | `GatewayIdentityActivated` | - | - | - |
| TR-T02b | activation : OrionGenerationSwitched | confiance | génération ou identité `next` | active | `OrionGenerationSwitched` | - | - | - |
| TR-T02c | activation : ClientGenerationCommitted | confiance | génération ou identité `next` | active | `ClientGenerationCommitted` | - | - | - |
| TR-T02d | activation : ClientGenerationAdmissionActivated | confiance | génération ou identité `next` | active | `ClientGenerationAdmissionActivated` | - | - | - |
| TR-T02e | activation : CaLeafsActivated | confiance | génération ou identité `next` | active | `CaLeafsActivated` | - | - | - |
| TR-T03 | retrait d'une génération ou d'une ancre | confiance | génération ancienne active ou admise | retirée à `not_after` | `TrustGenerationRetired` | - | - | - |
| TR-T04a | lecture de l'état de confiance par la gateway | confiance | trust.negotiation_snapshot = s | s' (instantané lu à un point de réévaluation) | `GatewayTrustStateRead` | - | - | D-12 |
| TR-T04b | lecture de l'état de confiance par Orion | confiance | trust.negotiation_snapshot = s | s' (instantané lu à un point de réévaluation) | `OrionTrustStateRead` | - | - | D-12 |
| TR-T05 | décision de révocation de confiance | confiance | génération cliente active ou suivante | compteur de révocation incrémenté, génération marquée révoquée | `TrustRevocationDecided` | - | - | - |
| TR-E01 | création et vérification de la demande d'enrôlement | logique | invitation importée | demande en attente scellée côté Orion | `EnrollmentRequestCreated` | `OperatorAnchorPinned`, `EnrollmentInvitationIssued` | - | - |
| TR-E01b | ancre CA-PQ épinglée | logique | empreinte confirmée hors bande | ancre épinglée localement | `OperatorAnchorPinned` | - | - | - |
| TR-E01c | invitation émise | logique | aucune invitation | invitation `issued` visible dans le registre | `EnrollmentInvitationIssued` | - | - | - |
| TR-E02 | bootstrap de la gateway | logique | gateway sans domaine de confiance | domaine initialisé, registre d'époque 1 | `TrustDomainInitialized` | `GatewayBootstrapRequestProduced`, `GatewayLeafIssued` | - | - |
| TR-E03 | import du document d'enrôlement | logique | demande en attente | profil connectable, identité scellée | `EnrollmentDocumentImported` | `EnrollmentDocumentIssued` | - | - |
| TR-X01 | horloge murale corrigée | exogene | horloges cohérentes | recul de l'horloge murale, suspension, saut | `WallClockStepped` | `TimerExpired` | - | D-33, D-14 |
| TR-X04 | expiration d'une minuterie de repos | logique | repos en cours | repos échu | `TimerExpired` | - | - | - |
| TR-X05 | lecture d'horloge | exogene | valeur datée | valeur lue datée | `ClockRead` | - | - | - |
| TR-X03 | suspension de l'hôte | exogene | horloges cohérentes | recul de l'horloge murale, suspension, saut | `HostSuspended` | - | - | D-33, D-14 |
| TR-X02a | divulgation de valeur | exogene | connaissance adverse K | K plus la valeur ou la capacité | `SecretDisclosed` | - | - | - |
| TR-X02b | capacité de signature sans export | exogene | connaissance adverse K | K plus la valeur ou la capacité | `SigningCapabilityGranted` | - | - | - |
| TR-X02c | déchiffrement classique différé | exogene | connaissance adverse K | K plus la valeur ou la capacité | `LateDecryptionCapabilityGranted` | - | - | - |
| TR-W09 | application de l'admission sur le plan de données gateway | effet_backend | wg_gw.peer_present = faux | wg_gw.peer_present = vrai, aucun PSK | `NetworkConfigReloaded` | - | - | - |

Les 9 autres transitions à événements liés sans LIN (TR-S01x, TR-C01, TR-S09, TR-W08, TR-A02a, TR-A03, TR-D09, TR-E03, TR-X01) n'écrivent rien au nom d'un événement lié et gardent ces événements comme gardes ou contexte. Contrôle ajouté : `check_state.py` refuse une transition qui a des événements liés, aucun groupe LIN, et une variable écrite dont le déclencheur n'est pas écrivain. Mutations rejouées sur des copies : `orion.receipt` remis dans `TR-A04` (1 erreur, détectée) ; garde de `TR-D08` nommant `InvitationConsumeDurable` (détectée) ; déclencheur de `TR-D08` durable (détecté) ; effet de `TR-T02a` recopié dans `TR-T02b` (détecté).

**N-02.** `TR-T02a` à `TR-T02e` ont chacune un effet propre (identité chargée au démarrage, bascule locale d'Orion, création de `next_committed`, repère d'admission, feuilles sous la nouvelle CA). Sept autres transitions partageaient aussi un effet recopié (TR-S10 et TR-S11, TR-T04a et b, TR-X02a à c) ; elles ont chacune le leur. Contrôle ajouté : deux transitions n'ont jamais le même texte d'effet.

**N-03.** Le contrôle de la garde de `TR-D08` refuse maintenant : un déclencheur ou un événement lié de durabilité réelle (tout événement dont l'identifiant contient `Durab` ou `Persist`), le nom d'un tel événement dans la garde hors de la phrase qui dit qu'il est distinct, et toute mention de durabilité sans la phrase « n'est pas une garde ». Limite : le contrôle reste lexical ; une durabilité réelle décrite avec d'autres mots n'est pas détectée.

**Non fait.** La rotation, l'enrôlement et les événements hors échantillon de B11 ne sont pas relus. Les transitions à déclencheur unique sans événements liés dont le déclencheur n'est pas écrivain d'une variable écrite (TR-S06, TR-S14, TR-D05a, TR-D05b, TR-T01a, TR-T01b) ne sont pas touchées : aucune atomicité n'y est en jeu, mais la liste `writers` des variables est incomplète pour elles.

## 14. Corrections après revue B13

Revue : `REVIEW-B13.md` (SPEC-STATE : P1-5, P1-6, P2-11, P2-12, P3-6 à P3-8). Décomptes (avant, après) : variables 67 -> 68 ; transitions 94 -> 104 ; transitions avec groupe LIN 13 -> 17 ; transitions à événements liés qui écrivent au nom d'un événement lié 7 -> 0 ; couples écrivain-variable sans transition ni motif 35 -> 0 (10 événements ont désormais une transition, 24 couples restent listés avec motif dans `writer_exceptions`) ; transitions sans écriture sans motif 5 -> 0.

| Constat | Verdict | Action |
| --- | --- | --- |
| P1-5 | appliqué | Variable `gw.pending_removal_cause` ; TR-S10 et TR-S11 l'écrivent, TR-S10b et TR-S11b la lisent en garde (`aging` ou `lifetime`) et la remettent à `none` ; les quatre sont rattachées à LIN-04 (sérialiseur par clé, §11.1 et §12.2) « à vérifier » ; aucune atomicité affirmée. |
| P1-6 (a) | appliqué | TR-S00 (sans `ProcessStarted` lié), TR-OW01 (sans `adapter_mounted`, nouvelle TR-OW05), TR-A08 (sans `orion.candidate_psk`), TR-A11 (sans liés), TR-D09 (sans `trust.revocation_epoch`, TR-T05), TR-X01 (sans `ClockRead`, TR-X05), TR-W09 (sans `PeerAdmitted`). Les listes `writers` de `wg_orion.adapter_mounted`, `orion.candidate_psk` et `trust.revocation_epoch` sont resserrées. |
| P1-6 (b) | appliqué | La zéroïsation est retirée de TR-A08 (variable et effet) ; elle est TR-A13 seule. |
| P1-6 (c) | appliqué | Dix transitions nouvelles : TR-C03 (`ChallengeIssued`), TR-C04 (`ChallengeDestroyed`), TR-C05 (`RequestRejected`), TR-R01 à R03 (`QuicAddressValidated`, `NegotiationPermitAcquired`, `NegotiationPermitReleased`), TR-OW05 (`OrionInstallCallIssued`), TR-T05 (`TrustRevocationDecided`), TR-X04 (`TimerExpired`), TR-X05 (`ClockRead`). 24 autres couples écrivain-variable sont listés avec motif (`writer_exceptions`) : liste `writers` incomplète ou écrivain dont la transition est ailleurs ; à resserrer par les lots TLA. |
| P1-6 (affirmation) | appliqué | L'affirmation du §13 est remplacée par le critère réellement contrôlé (ci-dessus). Le critère de la revue B11 (TR-D09, TR-X01) manquait au producteur : reconnu. |
| Transitions sans écriture | appliqué | TR-S09, TR-A03, TR-D07b portent `no_write_reason` ; TR-S10 et TR-S11 écrivent la cause. |
| Même déclencheur | appliqué | Gardes de TR-S00/S00b, S10b/S11b, S14/D08, S16/W09, W06a/OW02a, W06b/OW02b, W07/OW03 reformulées sur des variables d'état ; le contrôle compare les symboles entre accents graves. |
| P2-11 | appliqué | TR-A04 : ordre du texte en base (vérifier, déclarer `Up`, fermer ; C-07.4-02, C-13-95, C-12.1) ; D-32 en variante « implémentation » seulement. `from` de TR-A04b et TR-A04d rendus neutres. |
| P2-12 | appliqué | En-tête : lot, `repo_sha`, `inputs` (blobs recalculés, `REVIEW-B11.md` ajouté), `limits` (limite lexicale de N-03). |
| N-03 / mutation `TR-D08` | appliqué en partie | Le contrôle retire la phrase admise (de « L'ordre » à « ENR-04 à vérifier. ») et refuse toute mention de durabilité, persistance, écriture ou relecture dans le reste (hors symboles entre accents graves) ; il reste lexical : une durabilité réécrite avec d'autres mots n'est pas détectée. |
| P3-6 | appliqué | Effet de TR-A05b : calendrier C-12.3-40 dit lecture libre de CT-01 et CT-02. |
| P3-7 | appliqué en partie | `trust.negotiation_snapshot` dite indexée par acteur (TR-T04a et b) ; effet de TR-A13 dit que la clé privée n'est pas une variable. Les quatre clauses communes de TR-T02a à e restent partagées : leur citation est identique dans le contrat (C-15.4-14, C-15.4-15, C-12.3-31, C-03.3-05). |
| P3-8 | appliqué | `check_state.py` ne plante plus sur une variable inconnue ; un LIN rattaché doit contenir le déclencheur ou un événement lié. |
| Mutations non détectées (B13 §2) | appliqué | Détectées maintenant : écrivain déclaré dans `writers` d'une variable écrite par la transition d'un autre ; rattachement de TR-A04 à LIN-01 (aucun événement commun) ; effet recopié avec un mot changé (ratio de similarité à 0,9) ; garde de TR-D08 avec « La consommation est durable avant l'admission. ». |

### Révision du 2026-12-24

TR-C05 porte les rangs 1 à 12 du §13 étape 4 (tout ce qui précède la réservation), numérotation postérieure à D-86. La garde, l'état d'arrivée et l'effet sont repris : le challenge est consommé au rang 1. Arbitrage de Fable.

Depuis D-90, la validité de 45 s du challenge court depuis l'acceptation du flux, et non depuis son émission ; aucune variable ni événement ne porte cet instant (ST-R02).

## 15. Sortie exacte du script

```text
$ python3 formal/specification/reference/spec-state/check_state.py
variables: 68 {'adversary': 1, 'durable': 7, 'gateway_app': 21, 'orion_app': 11, 'time': 2, 'trust': 16, 'wg_gateway': 6, 'wg_orion': 4}
transitions with a linearization group: 17; related events: 69
transitions: 104 by layer {'acquittement': 4, 'confiance': 12, 'effet_backend': 17, 'exogene': 6, 'logique': 57, 'stockage': 8}
slot states: 5 (contract 5); initial states: 5; imported guarantees: 8
events used by state: 135 of 156; without state effect (justified): 21
candidate invariants: 4; projection conditions: 16
ambiguities addressed to SPEC-STATE: 3, cited: 3, unhandled: 0
citations: 623
errors: 0
```
