---
task: SPEC-STATE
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
reviewer: relecteur Sonnet indépendant de B11 (à désigner par le coordinateur ; non encore intervenu)
artifacts: n/a (aucun artefact hors Git)
---

# SPEC-STATE : domaines d'état, états initiaux, transitions et conditions de projection

Ce lot fixe les variables, les états initiaux et les transitions que les modèles projetteront ; il consomme les événements de [`events.yaml`](../spec-events/events.yaml). Il ne modélise rien et ne rend aucun verdict. `state.yaml` fait foi ; ce document le résume. Le contrôle est `check_state.py`.

**Chiffres.** 67 variables d'état dans 8 domaines, 94 transitions (50 logique, 4 acquittement, 16 effet_backend, 11 confiance, 8 stockage, 5 exogene), 5 états de slot, 5 états initiaux, 8 garanties importées à déclarer, 4 invariants candidats, 16 conditions de projection.

## 1. Règles de lecture

| Règle | Application |
| --- | --- |
| État logique, effet backend, acquittement | Trois familles de transitions (colonne couche) : `logique`, `effet_backend`, `acquittement`. Une transition d'effet backend n'écrit aucune variable `gateway_app` ; une transition logique n'écrit aucune variable du plan de données gateway ; le contrôle le vérifie. Le plan de données est un état propre (`wg_gw.*`, `wg_orion.*`). |
| Trois variables de plancher | `gw.floor_runtime`, `durable.floor_file_visible`, `durable.floor_persisted`. Le plancher persisté n'est pas le plancher runtime (AMB-30 L3). |
| Observation et appartenance | `wg_gw.published_observation` (ce que le backend expose) et `wg_gw.handshake_log` (variable fantôme du modèle) sont séparées. Le lien entre elles est l'hypothèse H-ETAT03, non posée par définition (ETAT-03, DEC-12). |
| Un déclencheur par transition | `trigger` est l'unique événement qui déclenche la transition. `related_events` sont des événements de contexte (gardes évaluées, événements voisins) : aucun ordre ni atomicité n'est affirmé. Une transition sans groupe LIN n'écrit que des variables dont son déclencheur est écrivain ; l'effet d'un événement lié est porté par sa propre transition (contrôle, réserve N-01 de B11). Quand le contrat veut une atomicité, `linearization_group` renvoie à un point LIN-xx de `events.yaml` « à vérifier » ; le contrôle refuse une transition à plusieurs déclencheurs. |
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
| `orion.candidate_psk` Candidat local d'Orion (profil temporaire avec `preshared_key_is_negotiated = true`) ; peut rester posé après un échec … | volatile | non, non, sans objet | `CandidateDerivedAtOrion`, `OrionSecretZeroized`, `OrionRollbackTriggered`, `OrionDisconnectRequested` … (Orion, environnement) | texte |
| `orion.pose_reference` Référence de la preuve côté Orion (« depuis la pose ») : instant ou valeur brute (`reference_kind`, AMB-05 L3 et L4) ; … | volatile | non, non, sans objet | `OrionPoseReferenceTaken`, `ProcessStopped` (Orion, environnement) | gate |
| `orion.receipt` Reçu de commit `ml_kem` : nomme le propriétaire pour un `release` et conditionne le déclencheur de 150 s ; jamais … | volatile | non, non, sans objet | `OrionReceiptStored`, `OrionDisconnectRequested`, `ProcessStopped` (Orion, environnement) | texte |
| `orion.negotiation_state` Variable candidate (IMP-19) : une négociation à la fois par profil | volatile | non, non, sans objet | `OrionNegotiationStarted`, `OrionNegotiationEnded`, `ProcessStopped` (Orion, environnement) | ouvert Q-13 |
| `orion.attempt_budget` Budget de tentatives : trois négociations complètes, trois réparations par handshake vieilli ; rendu par un handshake … | volatile | non, non, sans objet | `NegotiationAttemptFailed`, `AttemptBudgetExhausted`, `AttemptBudgetRestored` (Orion) | gate |
| `orion.retry_state` Prochain délai de reprise : 2 s, 11 s ou repos de 10 s (CT-01) ; calendrier 1, 2, 4, 8, 15 min au renouvellement | volatile | non, non, sans objet | `RetryScheduled`, `ProcessStopped` (Orion, environnement) | gate |
| `orion.tunnel_state` État du tunnel côté Orion : `Up` après vérification du commit, `Failed` après épuisement du budget, `Up` de nouveau si … | volatile | non, non, sans objet | `OrionDeclaredUp`, `AttemptBudgetExhausted`, `OrionDisconnectRequested`, `OrionNegotiationStarted` (Orion) | texte |
| `orion.restore_guard` Garde de restauration de l'ancien PSK au renouvellement ; doit survivre à l'annulation de la tâche | volatile | non, non, sans objet | `OrionRollbackTriggered`, `OrionPreviousPskReinscribed`, `OrionRestoreFailed` (Orion, backend WireGuard Orion) | texte |
| `orion.lifetime_clock` Horloge et point de départ d'octets d'Orion pour la durée de vie ; échéance la plus proche des horloges monotone et … | volatile | non, non, sans objet | `LifetimeClockStarted`, `OrionReceiptStored`, `OrionPskExpired` (Orion, gateway) | ouvert Q-06 |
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
| `trust.revocation_epoch` Compteur de révocation par identité WireGuard et empreintes retirées | durable | oui, oui, oui | `TrustRevocationDecided`, `PeerRemoveIssued` (Astra/opérateur) | ouvert Q-07 |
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
| TR-S00 | état initial d'un pair non admis ou jamais touché | logique | (aucun) | empty, génération 0 | `GatewaySlotsClearedAtStartup` | `ProcessStarted` | - | - |
| TR-S00b | état initial d'un pair à PSK statique configuré | logique | (aucun) | configured_static, génération 0 | `GatewaySlotsClearedAtStartup` | `StaticPskConfigured` | - | D-20 |
| TR-S00c | reconstruction du cache des PSK statiques | logique | (aucun) | cache `static_psks` reconstruit | `StaticPskConfigured` | - | - | - |
| TR-S01 | réservation | logique | empty | configured_static | committed | preparing (réservé), génération + 1 | `RequestAccepted` | `SlotReserved`, `TransactionIdRecorded`, `ChallengeConsumed` | LIN-01, LIN-02 | D-19, D-08 |
| TR-S01x | réservation refusée (génération épuisée) | logique | tout état non `revoked` à génération maximale | inchangé, erreur ferme | `GenerationCounterExhausted` | `RequestRejected` | - | - |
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
| TR-S10 | récupération par vieillissement | logique | committed | décision de vider le slot (le slot passe à `empty` par TR-S10b) | `AgingThresholdCrossed` | `SlotClearCallIssued` | - | D-16, D-27 |
| TR-S10b | récupération par vieillissement : effacement logique | logique | committed | empty, génération + 1 | `SlotClearedLogically` | - | - | D-16, D-27 |
| TR-S11 | retrait par échéance de durée ou de volume | logique | committed | décision de vider le slot (le slot passe à `empty` par TR-S11b) | `LifetimeDeadlineReached` | `SlotClearCallIssued` | - | D-14, D-15, D-16 |
| TR-S11b | retrait par échéance de durée ou de volume : effacement logique | logique | committed | empty, génération + 1 | `SlotClearedLogically` | - | - | D-14, D-15, D-16 |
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
| TR-OW04 | réinitialisation de session au renouvellement | effet_backend | wg_orion.effective_psk = ancien PSK | none | wg_orion.effective_psk = candidat | `OrionPeerSessionReset` | - | - | D-34 |
| TR-A03 | confirmation après observation | logique | orion.pose_reference posée | confirmation envoyée | `ConfirmationSent` | `HandshakeReadByOrion`, `OrionHandshakeProofEvaluated` | - | D-33 |
| TR-A04 | commit vérifié, tunnel déclaré monté | logique | négociation en cours | orion.tunnel_state = Up | `OrionDeclaredUp` | `CommitReceivedByOrion`, `CommitVerifiedByOrion`, `OrionReceiptStored`, `AttemptBudgetRestored`, `QuicConnectionClosed`, `OrionNegotiationEnded`, `OrionFloorElevationDispatched` | - | D-32 |
| TR-A04b | reçu de commit stocké | logique | tunnel déclaré monté (ml_kem) | orion.receipt renseigné, horloge de durée créée | `OrionReceiptStored` | - | - | D-35 |
| TR-A04c | budget de tentatives rendu | logique | budget partiellement consommé | budget restauré | `AttemptBudgetRestored` | - | - | - |
| TR-A04d | élévation du plancher dispatchée | logique | plancher du profil | plancher du profil élevé (instant ouvert) | `OrionFloorElevationDispatched` | - | - | - |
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
| TR-A11 | mise à jour de confiance du profil Orion | confiance | orion.gateway_trust_state = S | S' (une écriture atomique) | `OrionTrustStateUpdated` | `OrionGenerationSwitched`, `EnrollmentDocumentImported` | - | D-42 |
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
| TR-D09 | retrait de l'admission | logique | pair admis | pair non admis, clé retirée | `PeerRemoveIssued` | `TrustRevocationDecided` | - | - |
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
| TR-E01 | création et vérification de la demande d'enrôlement | logique | invitation importée | demande en attente scellée côté Orion | `EnrollmentRequestCreated` | `OperatorAnchorPinned`, `EnrollmentInvitationIssued` | - | - |
| TR-E01b | ancre CA-PQ épinglée | logique | empreinte confirmée hors bande | ancre épinglée localement | `OperatorAnchorPinned` | - | - | - |
| TR-E01c | invitation émise | logique | aucune invitation | invitation `issued` visible dans le registre | `EnrollmentInvitationIssued` | - | - | - |
| TR-E02 | bootstrap de la gateway | logique | gateway sans domaine de confiance | domaine initialisé, registre d'époque 1 | `TrustDomainInitialized` | `GatewayBootstrapRequestProduced`, `GatewayLeafIssued` | - | - |
| TR-E03 | import du document d'enrôlement | logique | demande en attente | profil connectable, identité scellée | `EnrollmentDocumentImported` | `EnrollmentDocumentIssued` | - | - |
| TR-X01 | horloge murale corrigée | exogene | horloges cohérentes | recul de l'horloge murale, suspension, saut | `WallClockStepped` | `ClockRead`, `TimerExpired` | - | D-33, D-14 |
| TR-X03 | suspension de l'hôte | exogene | horloges cohérentes | recul de l'horloge murale, suspension, saut | `HostSuspended` | - | - | D-33, D-14 |
| TR-X02a | divulgation de valeur | exogene | connaissance adverse K | K plus la valeur ou la capacité | `SecretDisclosed` | - | - | - |
| TR-X02b | capacité de signature sans export | exogene | connaissance adverse K | K plus la valeur ou la capacité | `SigningCapabilityGranted` | - | - | - |
| TR-X02c | déchiffrement classique différé | exogene | connaissance adverse K | K plus la valeur ou la capacité | `LateDecryptionCapabilityGranted` | - | - | - |
| TR-W09 | application de l'admission sur le plan de données gateway | effet_backend | wg_gw.peer_present = faux | wg_gw.peer_present = vrai, aucun PSK | `NetworkConfigReloaded` | `PeerAdmitted` | - | - |

### 5.1 La pose en trois couches

| Couche | Transition | Variable écrite | Événement |
| --- | --- | --- | --- |
| logique | TR-S02 | `gw.preparing_phase` (appel émis) | `InstallCallIssued` |
| effet_backend | TR-W01 | `wg_gw.effective_psk` | `InstallEffectApplied` |
| acquittement | TR-S03 | `gw.preparing_phase`, `gw.preparing_transactions` | `InstallAcknowledged` |
| logique (Orion) | TR-A02 | `orion.candidate_psk`, `orion.pose_reference` | `OrionPoseReferenceTaken`, `OrionInstallCallIssued` |
| effet_backend (Orion) | TR-OW01 | `wg_orion.effective_psk` | `OrionProfileInstalled` |

L'effet peut précéder l'acquittement ou le suivre après annulation : aucune garde de TR-S03 n'exige TR-W01 ni l'inverse.

### 5.2 Variantes « implémentation » demandées

| Écart | Variante | Porté par |
| --- | --- | --- |
| D-05 | Génération incrémentée au commit ; le contrat est en tension avec lui-même (§11.1 contre §11.2 étape 6). | `gw.gen_peer_runtime`, `TR-S04` |
| D-19 | `Preparing` dès la réservation, restauration backend écrite même sans pose commencée. | `gw.preparing_phase`, `gw.restore_data`, `TR-S01`, `TR-S05`, `TR-S05a` |
| D-20 | Un pair à PSK statique configuré est `Empty` jusqu'au premier commit statique. | `gw.slot_state`, `gw.static_psk_cache`, `TR-S00b`, `TR-S00c`, `TR-S15` |
| D-26 | Restauration échouée : slot `Preparing`, garde désarmée, aucune reprise. | `gw.cleanup_responsibility`, `wg_gw.effective_psk`, `TR-S05b`, `TR-S07`, `TR-W02`, `TR-W03` |
| D-27 | Génération incrémentée après l'écriture backend dans `abandon`, `release`, `clear`. | `gw.gen_peer_runtime`, `gw.cleanup_responsibility`, `wg_gw.effective_psk`, `TR-S05`, `TR-S05a`, `TR-S07`, `TR-S08`, `TR-S10b`, `TR-W03`, `TR-W04` |

Autres écarts cités : D-01, D-03, D-04, D-06, D-08, D-09, D-10, D-12, D-14, D-15, D-16, D-17, D-18, D-22, D-24, D-25, D-28, D-30, D-31, D-32, D-33, D-34, D-35, D-36, D-37, D-38, D-39, D-40, D-41, D-42, D-44, D-49, D-50, D-51, D-52, D-53.

### 5.3 Événements sans effet d'état

Événements de `events.yaml` qui ne déclenchent aucune transition, ne sont liés à aucune et n'écrivent aucune variable. Le contrôle exige que cette liste soit exacte.

| Événement | Catégorie | Motif |
| --- | --- | --- |
| `ChannelAuthenticatedAtGateway` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `ChannelAuthenticatedAtOrion` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `ChallengeRequested` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `ChallengeVerifiedByOrion` | observation_pure | observation ou décision pure : lit l'état sans l'écrire ; l'effet est porté par la garde d'une autre transition |
| `RequestSent` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `RequestReceived` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `ResponseSigned` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `ResponseSent` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `CommitSent` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `CommitStreamFinished` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `ConfirmationReceived` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `InternalErrorEmitted` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `ReleaseReceivedByGateway` | message | message du protocole : porté par les règles de messages (Tamarin) ; aucune variable d'état n'est écrite |
| `TlsFingerprintResolved` | observation_pure | observation ou décision pure : lit l'état sans l'écrire ; l'effet est porté par la garde d'une autre transition |
| `RequestChecksPassed` | observation_pure | observation ou décision pure : lit l'état sans l'écrire ; l'effet est porté par la garde d'une autre transition |
| `HandshakeReadByGateway` | observation_pure | observation ou décision pure : lit l'état sans l'écrire ; l'effet est porté par la garde d'une autre transition |
| `CandidateDerivedAtGateway` | calcul_sans_etat | calcul sans variable d'état propre : le candidat est un identifiant de modèle porté par la transaction |
| `GatewaySecretZeroized` | hors_modele_etat | effet matériel hors du modèle d'état (effectivité de l'effacement : RUST-06, EXP-08) |
| `StaleOperationRefused` | refus_sans_ecriture | refus : par définition aucune écriture d'état |
| `NetworkDeliveryFault` | adversaire | événement d'adversaire : agit sur les messages ou sur `adv.knowledge`, pas sur l'état du protocole |
| `AdversaryMessageInjected` | adversaire | événement d'adversaire : agit sur les messages ou sur `adv.knowledge`, pas sur l'état du protocole |

## 6. États initiaux par scénario

### IS-1 bootstrap et enrôlement

Aucun pair admis, aucune invitation, domaine de confiance de la gateway non initialisé. Une propriété d'enrôlement part de cet état (MODEL-SEMANTICS : « compatible avec le bootstrap »). HYP-10 est une précondition nommée sans garantie importée : elle n'est produite par aucun lot et reste une hypothèse (SPEC-HYPOTHESES).

| Variable | Valeur initiale |
| --- | --- |
| `gw.slot_state` | aucun pair |
| `durable.network_config` | aucun pair admis |
| `durable.invitation_registry_visible` | vide |
| `durable.invitation_registry_durable` | vide |
| `durable.admission_registry` | vide |
| `durable.retired_keys` | vide (lieu inconnu, Q-19) |
| `trust.gateway_served_identity` | absente avant `init-trust-domain` |
| `trust.orion_anchor` | aucune (aucune CA n'est fiable avant la confirmation hors bande) |
| `orion.pending_enrollment` | aucune |
| `adv.knowledge` | selon le scénario ; profil ADV-IMP-04 proposé, non admis |

Préconditions nommées : HYP-10 : la confirmation hors bande honnête identifie l'ancre attendue (le protocole doit encore l'exiger au bon moment : ENR-01).

### IS-2 pair déjà admis en `ml_kem`

Pair P admis (plancher `ml_kem`, keep-alive 25 s, génération TLS/PQ G0), slot vide, aucun PSK, profil Orion importé, tunnel monté ou non. Un modèle qui commence ici déclare les garanties importées ci-dessous.

| Variable | Valeur initiale |
| --- | --- |
| `durable.admission_registry` | P admis, génération G0, empreintes TLS et PQ |
| `durable.floor_persisted` | ml_kem |
| `gw.floor_runtime` | ml_kem |
| `gw.slot_state` | empty |
| `gw.gen_peer_runtime` | g0 < maximum (borne d'exploration, CT-18) |
| `wg_gw.peer_present` | vrai |
| `wg_gw.effective_psk` | none |
| `gw.keepalive` | 25 |
| `durable.invitation_registry_durable` | invitation de P `consumed` |
| `orion.profile_floor` | ml_kem |
| `orion.receipt` | none |
| `orion.tunnel_state` | Down |
| `orion.candidate_psk` | none |
| `wg_orion.effective_psk` | none |

Préconditions nommées : Plancher `ml_kem` des nouvelles admissions (CT-19, ARBITRAGE-B01).

Garanties importées à déclarer (statut « à instruire » : aucune n'est acquise) :

| Id | Énoncé | Producteur | Obligations |
| --- | --- | --- | --- |
| IG-01 | L'invitation de P a été consommée de façon durable avant l'admission (ordre de CT-21) | TLA-06, TAM-01 | ENR-04 |
| IG-02 | Les empreintes TLS et PQ de P n'appartiennent qu'à lui (IDE-02) ; le Rust ne le contrôle pas à l'admission ni au chargement (D-44, D-49) : hypothèse ou limite, jamais acquise | PROP-IDE, RUST-09, SPEC-HYPOTHESES | IDE-02 |
| IG-03 | HYP-05 : une écriture durable reconnue comme telle survit à un redémarrage ordinaire | SPEC-HYPOTHESES, EXP-06 | ETAT-04, ETAT-08 |

### IS-3 pair `static_psk` à plancher abaissé

Précondition nommée : le plancher du pair a été abaissé localement hors protocole (FloorLoweredLocally suivi d'un redémarrage) et un PSK statique est configuré des deux côtés. Le contrat ne dit pas comment un pair `static_psk` est admis (CT-19 option A, Q-12).

| Variable | Valeur initiale |
| --- | --- |
| `durable.floor_persisted` | static_psk (abaissé localement) |
| `gw.floor_runtime` | static_psk |
| `gw.slot_state` | configured_static (texte) ou empty (Rust, D-20) |
| `gw.static_psk_cache` | PSK statique du pair |
| `wg_gw.effective_psk` | PSK statique |
| `wg_orion.effective_psk` | PSK statique |
| `orion.profile_floor` | static_psk : précondition nommée non établie. Aucune source lue ne montre comment Orion obtient ce mode : le seul import de profil Helios lu (document signé v5) refuse tout mode autre que `ml_kem` (AUD-08 orion §6) ; le contrat dit seulement que `static_psk` reste un mode v5 explicite (§19) |
| `orion.receipt` | none (jamais stocké en static_psk) |
| `orion.tunnel_state` | Down |

Préconditions nommées : FloorLoweredLocally puis ProcessStarted avant le début ; StaticPskConfigured des deux côtés ; Côté Orion : configuration `static_psk` du profil, précondition nommée NON établie (aucune source lue ne la rend atteignable ; Q-12, non-vacuité B01).

Garanties importées à déclarer (statut « à instruire » : aucune n'est acquise) :

| Id | Énoncé | Producteur | Obligations |
| --- | --- | --- | --- |
| IG-04 | Précondition CT-19 option A : l'abaissement local du plancher est un geste d'exploitation hors protocole ; la part admission du mode `static_psk` reste ouverte | PROP-CLE, PROP-ETAT | ETAT-09, CLE-03 |
| IG-05 | Non-vacuité exigée par B01 : une configuration `static_psk` compatible avec un plancher `ml_kem` des nouvelles admissions doit exister dans le modèle ; sinon les propriétés `static_psk` sont vides | TAM-08, TLA-06 | CLE-03, ETAT-09 |

### IS-4 après redémarrage de la gateway

Slots vidés, générations à zéro, transactions et caches perdus, plancher runtime relu du plancher durable ; Orion n'a pas redémarré et conserve son PSK et son reçu ; le tunnel porte encore ses clés de transport.

| Variable | Valeur initiale |
| --- | --- |
| `gw.slot_state` | empty ou configured_static |
| `gw.gen_peer_runtime` | 0 |
| `gw.preparing_transactions` | vide |
| `gw.replay_cache` | vide |
| `gw.connection_challenge` | vide, nouveau boot_id |
| `gw.floor_runtime` | = durable.floor_persisted (valeur d'avant la panne selon la durabilité) |
| `wg_gw.effective_psk` | deux cas : PSK du noyau écrasé par la configuration, ou conservé (IMP-12, IMP-32) |
| `wg_gw.transport_session` | survit jusqu'au rekey suivant |
| `orion.receipt` | conservé (Orion non redémarré) |
| `orion.candidate_psk` | conservé jusqu'à renégociation |
| `orion.tunnel_state` | Up (affiché) jusqu'au handshake vieilli de 150 s |

Garanties importées à déclarer (statut « à instruire » : aucune n'est acquise) :

| Id | Énoncé | Producteur | Obligations |
| --- | --- | --- | --- |
| IG-06 | Le plancher durable relu est celui écrit avant la signature du dernier commit (ETAT-04) sous HYP-05 ; une restauration d'instantané est hors garantie | TLA-04, TLA-06, SPEC-HYPOTHESES | ETAT-04, ETAT-08 |
| IG-07 | Le redémarrage est à instant libre (CT-27) ; aucun ordre imposé par Astra | SPEC-EVENTS | ETAT-08 |

### IS-5 pair `committed` avant renouvellement

Slot `committed` pour la transaction T0, reçu côté Orion, plan de données des deux côtés portant le PSK de T0, handshake récent. Un modèle de renouvellement part d'ici. Un modèle qui vérifie ETAT-03, ETAT-04 ou ETAT-06 ne part pas d'IS-5 : ces obligations sont importées ici (IG-08), pas vérifiées.

| Variable | Valeur initiale |
| --- | --- |
| `gw.slot_state` | committed |
| `gw.slot_owner_tx` | T0 |
| `wg_gw.effective_psk` | PSK(T0) |
| `wg_orion.effective_psk` | PSK(T0) |
| `orion.receipt` | T0 |
| `orion.tunnel_state` | Up |
| `durable.floor_persisted` | ml_kem |
| `gw.lifetime_start` | instant de pose ou de commit selon la lecture (Q-06) |

Garanties importées à déclarer (statut « à instruire » : aucune n'est acquise) :

| Id | Énoncé | Producteur | Obligations |
| --- | --- | --- | --- |
| IG-08 | L'état est atteint par un chemin qui a satisfait ETAT-03, ETAT-04 et ETAT-06 ; l'égalité des PSK des deux plans n'est pas posée par définition mais importée du chemin NP-1 | TLA-04, CMP-05, TLA-05 | ETAT-03, ETAT-04, ETAT-06 |

## 7. Invariants candidats

Ils reprennent les exigences implicites adressées à `SPEC-STATE` par `gate.yaml` (IMP-12, IMP-13, IMP-19) et IMP-05 (demandée par le coordinateur ; `gate.yaml` l'adresse à `PROP-ETAT` et `SPEC-INTERFACES`). Aucun n'est acquis ni transformé en hypothèse.

| Id | Source | Énoncé | Statut | Condition | Lots |
| --- | --- | --- | --- | --- | --- |
| INV-C1 | IMP-05 | La pose d'un PSK pour un pair ne modifie ni la session ni le PSK d'un autre pair. | candidat, jamais acquis | Clause d'interface backend (une synchronisation ne touche que le pair visé) dont le retrait dans une copie du modèle doit donner un contre-exemple (gate.yaml IMP-05). Hors des destinataires SPEC-STATE de gate.yaml (PROP-ETAT, SPEC-INTERFACES) : reprise demandée par le coordinateur. | TLA-02, SPEC-INTERFACES |
| INV-C2 | IMP-12 | Le PSK négocié du noyau survit ou non à l'arrêt de `heliosd` : les deux cas sont dans le modèle de redémarrage. | variante laissée libre | Les deux valeurs de `kernel_psk_survived` sont explorées ; aucune propriété ne suppose l'une d'elles. | TLA-07, EXP-06 |
| INV-C3 | IMP-13 | Le plancher persisté est monotone sous tout écrivain légitime, hors abaissement local explicite suivi d'un redémarrage. | candidat, jamais acquis | À prouver avec les écrivains représentés explicitement (confirm, hot-reload, admission, édition locale) ; n'est pas une hypothèse : elle imposerait ETAT-09. Une restauration d'instantané est hors garantie. | TLA-06, PROP-ETAT |
| INV-C4 | IMP-19 | Orion mène au plus une négociation à la fois par profil, et sa transaction courante est la seule dont il accepte le commit. | candidat, jamais acquis | Invariant d'état d'Orion à prouver ; le Rust annule la tâche précédente par `abort_task` et n'a aucune garde dans le chemin initial (D-39, D-41) ; ne pas l'imposer par construction du modèle. | TLA-09, PROP-VIE |

## 8. Conditions de projection

Pour chaque outil : ce qui peut être abstrait, ce qui doit être gardé, puis les conditions à vérifier pour qu'une projection préserve une propriété. Rien ici n'établit une préservation.

### Tamarin

| | Variables | Événements |
| --- | --- | --- |
| Peut abstraire | `gw.gen_peer_runtime`, `gw.replay_cache`, `gw.negotiation_budgets`, `gw.keepalive`, `gw.lifetime_start`, `gw.bytes_baseline`, `gw.rest_until`, `orion.retry_state`, `orion.attempt_budget`, `orion.lifetime_clock`, `wg_gw.transfer_counters`, `time.clocks`, `time.host_suspension` | `TimerExpired`, `ClockRead`, `WallClockStepped`, `HostSuspended`, `QuicAddressValidated`, `NegotiationPermitAcquired`, `NegotiationPermitReleased`, `RetryScheduled`, `AttemptBudgetExhausted`, `AttemptBudgetRestored`, `LifetimeClockStarted`, `StartupSyncPeersCalled`, `StartupSyncPeersEffectApplied` |
| Doit garder | `gw.connection_challenge`, `gw.boot_id`, `gw.slot_state`, `gw.slot_owner_tx`, `gw.commit_signed`, `orion.candidate_psk`, `orion.receipt`, `durable.invitation_registry_durable`, `durable.admission_registry`, `trust.orion_anchor`, `trust.orion_gateway_trust_state`, `adv.knowledge` | `ChallengeIssued`, `ChallengeConsumed`, `RequestAccepted`, `RequestChecksPassed`, `SlotReserved`, `CandidateDerivedAtGateway`, `CandidateDerivedAtOrion`, `ConfirmationAccepted`, `HandshakeProofEvaluated`, `CommitSigned`, `InvitationMarkedConsumed`, `InvitationConsumeSyncReturned`, `PeerAdmitted`, `ReleaseApplied`, `SecretDisclosed`, `SigningCapabilityGranted`, `ProcessStopped` |

### TLA+

| | Variables | Événements |
| --- | --- | --- |
| Peut abstraire | `orion.candidate_psk`, `trust.gateway_anchors`, `trust.revocation_epoch`, `trust.negotiation_snapshot`, `gw.keepalive`, `gw.negotiation_budgets`, `adv.knowledge` | `ResponseSigned`, `RequestChecksPassed`, `CandidateDerivedAtGateway`, `CandidateDerivedAtOrion`, `ChannelAuthenticatedAtGateway`, `ChannelAuthenticatedAtOrion`, `TlsFingerprintResolved`, `SecretDisclosed`, `SigningCapabilityGranted`, `LateDecryptionCapabilityGranted` |
| Doit garder | `gw.slot_state`, `gw.gen_peer_runtime`, `gw.slot_owner_tx`, `gw.preparing_phase`, `gw.restore_data`, `gw.commit_signed`, `gw.cleanup_responsibility`, `gw.floor_runtime`, `durable.floor_file_visible`, `durable.floor_persisted`, `wg_gw.effective_psk`, `wg_gw.peer_present`, `wg_gw.published_observation`, `wg_gw.handshake_log`, `wg_orion.effective_psk`, `wg_orion.published_observation`, `orion.negotiation_state`, `orion.receipt`, `orion.restore_guard` | `InstallCallIssued`, `InstallEffectApplied`, `InstallAcknowledged`, `ReferenceObservationRead`, `HandshakeStarted`, `HandshakeCompleted`, `HandshakePublished`, `HandshakeReadByGateway`, `HandshakeProofEvaluated`, `RollbackTriggered`, `RestoreCallIssued`, `RestoreEffectApplied`, `RestoreAcknowledged`, `RestoreFailed`, `CommitSigned`, `FloorSyncCallReturned`, `FloorDurabilityEffective`, `PeerRemoveIssued`, `PeerRemovedFromDataPlane`, `SlotRevoked`, `ProcessStopped`, `PowerLost`, `SnapshotRestored`, `ProcessStarted`, `RestoreCallIssued`, `StaleOperationRefused`, `SlotAdmissionReconciled` |

### Modèle temporel

| | Variables | Événements |
| --- | --- | --- |
| Peut abstraire | `gw.slot_owner_tx`, `gw.restore_data`, `gw.static_psk_cache`, `orion.candidate_psk`, `trust.client_cert_state`, `trust.gateway_anchors`, `durable.admission_registry`, `durable.retired_keys` | `CandidateDerivedAtGateway`, `CandidateDerivedAtOrion`, `ResponseSigned`, `EnrollmentRequestCreated`, `EnrollmentDocumentImported`, `SecretDisclosed`, `TrustTransitionDecided` |
| Doit garder | `gw.lifetime_start`, `gw.bytes_baseline`, `gw.rest_until`, `gw.deferred_removal`, `gw.connection_challenge`, `wg_gw.published_observation`, `wg_gw.handshake_log`, `wg_orion.published_observation`, `orion.attempt_budget`, `orion.retry_state`, `orion.lifetime_clock`, `time.clocks`, `time.host_suspension` | `ClockRead`, `WallClockStepped`, `HostSuspended`, `TimerExpired`, `LifetimeClockStarted`, `LifetimeDeadlineReached`, `AgingThresholdCrossed`, `HandshakeStarted`, `HandshakeCompleted`, `HandshakePublished`, `HandshakeReadByGateway`, `HandshakeReadByOrion`, `RestPeriodStarted`, `RetryScheduled`, `StaleHandshakeDetectedByOrion`, `RenegotiationTriggered` |

| Id | Outil | Objet | Condition à vérifier | Risque si elle est violée | Lots |
| --- | --- | --- | --- | --- | --- |
| PRJ-01 | tamarin | ETAT-03 et handshake | Une règle ou une restriction ne lie jamais un HandshakeProofEvaluated progressé à un HandshakeCompleted du candidat. L'observation et l'appartenance restent deux énoncés (DEC-12). À vérifier : retirer l'hypothèse H-ETAT03 dans une copie doit donner le contre-exemple. | circularité : la propriété est garantie par construction | TAM-03, TAM-04, CMP-05 |
| PRJ-02 | tamarin | FRA-02 et consommation du challenge | ChallengeConsumed, RequestAccepted et SlotReserved restent trois actions distinctes ; l'ordre et l'atomicité de leur transition sont ceux de LIN-01. Le boot_id est conservé pour FRA-02-P05. | FRA-02-P06 non formulable, D-10 invisible | TAM-FRA-02, TAM-05 |
| PRJ-03 | tamarin | durabilité, redémarrage, horloge | Tamarin ne porte ni les trois classes de panne ni les horloges : ETAT-04, ETAT-08 et les délais restent à TLA+ et au modèle temporel. Une règle de perte d'état volatil peut représenter ProcessStopped si les faits volatils sont nommés (gw.connection_challenge, gw.replay_cache). Aucun verdict Tamarin ne couvre ENR-04 sous panne. | propriété énoncée hors de la portée de l'outil | TAM-01, TAM-05, TLA-06, TLA-07 |
| PRJ-04 | tamarin | génération et débordement | Une valeur fraîche préserve l'unicité du jeton (ETAT-01) mais pas l'épuisement du compteur (CT-18) ni l'ordre ; ces points restent à TLA+. Les quatre sens de « génération » sont quatre faits distincts. | confusion entre gen_peer_runtime, trust.gen_client_cert, trust.epoch_gateway_decision, trust.epoch_ca | TAM-09, TLA-01 |
| PRJ-05 | tla | pose en trois événements backend | Appel, effet réel et acquittement restent distincts, avec un effet possible après l'annulation du demandeur ; sans cela les contre-exemples « effet avant annulation » (ETAT-02, ETAT-05, MEN-16) disparaissent. | masquage d'un comportement de D-03, D-26, D-27 | TLA-03, TLA-05, EXP-05 |
| PRJ-06 | tla | preuve de handshake | HandshakeStarted, HandshakeCompleted, HandshakePublished et la lecture ne se fondent en un événement unique « observation fraîche » que si CMP-05 établit l'équivalence par backend et par mode ; sinon ETAT-03 est trivialisé. Le journal fantôme et l'observation publiée restent séparés. | perte du contre-exemple permissif (publication retardée) | TLA-03, TLA-04, CMP-05 |
| PRJ-07 | tla | sérialiseur et compare-and-swap | Un sérialiseur par pair peut remplacer le verrou global du Rust si la différence est documentée (D-18) et si le compare-and-swap sur la génération reste exprimé pour chaque écriture backend (D-04, D-08) ; sinon ETAT-07 et ETAT-01 sont vides. Aucune atomicité hors LIN-xx n'est supposée. | sérialisation par construction | TLA-01, TLA-02, TLA-13 |
| PRJ-08 | tla | plancher : trois variables | gw.floor_runtime, durable.floor_file_visible et durable.floor_persisted restent séparés ; le redémarrage relit le durable ; les écrivains (confirm, hot-reload, admission, édition locale) sont explicites (IMP-13). | ETAT-04 prouvé sans panne, ou ETAT-09 imposé par hypothèse | TLA-04, TLA-06, TLA-07 |
| PRJ-09 | tla | bornes de génération et d'espace | L'espace des générations est borné ; si la borne n'atteint pas l'épuisement, le cas est rapporté comme limite d'exploration (CT-18) ; l'état puits à l'épuisement est atteignable dans une instance au moins. | propriété vide sur un domaine qui n'atteint pas le cas | TLA-01, TLA-13 |
| PRJ-10 | tla | équité et VIE-08 | VIE-08-A suppose HYP-06 et HYP-16 nommées ; VIE-08-S n'en suppose aucune ; VIE-08-I part d'un état « restauration échouée » atteignable. Les trois énoncés ne se mélangent pas. | vivacité obtenue par équité trop forte | TLA-05, TLA-12, PROP-VIE |
| PRJ-11 | timed | seuils, départs et lectures | Les seuils de 10, 45, 90, 150, 300 s, 24 h et 100 Gio, leurs points de départ (pose ou commit) et la période d'observation de 10 s restent des paramètres libres tant que Q-06, Q-11 et CT-01 à CT-02 ne sont pas tranchées ; le résultat cite le domaine exploré. | un résultat de délai présenté comme général | TIM-03, TIM-05, TIM-08, TIM-10 |
| PRJ-12 | timed | horloges indépendantes | Chaque acteur a ses horloges monotone et murale ; aucune horloge globale ; le recul de l'horloge murale et la suspension sont des événements. Le retard de publication de l'observation est borné ou non selon le contrat (TIM-06). | synchronisation implicite des deux bouts | TIM-00, TIM-06, TIM-07, TIM-09 |
| PRJ-13 | all | variante « implémentation » | Une variante D-xx est un second paramétrage du modèle, pas une projection : un résultat sous variante cite l'écart. La projection ne doit pas supprimer un événement porteur d'un écart (D-03, D-05, D-10, D-17, D-26, D-27, D-39) sans le déclarer. | écart du code invisible dans le résultat | TLA-01, TLA-05, RUST-03, RUST-04 |
| PRJ-14 | all | hypothèse H-ETAT03 | L'hypothèse résiduelle H-ETAT03-<backend>-<mode> (IMP-01, IMP-02, HYP-09) n'est jamais déchargée sans mesure sur cible ; tout résultat qui l'importe en hérite (DEC-12). | hypothèse présentée comme acquise | TLA-04, TIM-06, CMP-05 |
| PRJ-15 | all | ENR-04 : consommation durable puis admission | La garde de l'admission porte sur le retour de l'appel de synchronisation de la consommation (InvitationConsumeSyncReturned), jamais sur la durabilité réelle (InvitationConsumeDurable, exogène, HYP-05). L'ordre « consommation durable puis admission » est la propriété ENR-04 ; une copie du modèle où l'admission précède la durabilité réelle (coupure ou restauration entre les deux) doit donner le contre-exemple. | ENR-04 vraie par construction (R-G6, CT-21) | TLA-06, TAM-01, RUST-09 |
| PRJ-16 | all | transitions à un seul événement déclencheur | Chaque transition a un événement déclencheur ; les événements liés (`related_events`) n'affirment ni atomicité ni ordre. Une projection qui fusionne deux événements en un pas déclare le point LIN-xx de `linearization_group` qu'elle suppose, sans l'affirmer. | atomicité implicite (début et achèvement de handshake, lecture de référence et appel de pose) | TLA-03, TLA-05, TAM-03 |

## 9. Ambiguïtés, conflits et exigences adressés à ce lot

| Registre | Entrée | Traitement | Porteurs |
| --- | --- | --- | --- |
| ambiguïté | `AMB-33` « Priorités » de §11.1 : rang d'arbitrage ou numérotation ; … | Les priorités sont lues comme des règles par opération portées par des transitions explicites ; `preparing` est découpé en trois sous-phases (`gw.preparing_phase`), sans trancher entre rang d'arbitrage et confluence. | `gw.slot_state`, `gw.preparing_phase`, `gw.deferred_removal`, `TR-S01`, `TR-S09`, `TR-S12` … |
| ambiguïté | `AMB-67` « Génération » : compteur runtime du pair, génération client… | Quatre variables de génération distinctes (§3). Q-07 ouverte. | `gw.gen_peer_runtime`, `durable.admission_registry`, `trust.client_cert_state`, `trust.revocation_epoch`, `trust.orion_client_generation`, `trust.gen_client_cert` … |
| ambiguïté | `AMB-69` « Persister la génération avant que le client ne la reçoive … | `durable.admission_registry` et `trust.client_cert_state` portent la génération candidate et `next` séparément ; la question « candidate ou `next` » reste ouverte (Q-08). | `durable.admission_registry`, `trust.client_cert_state`, `TR-T02a`, `TR-T02b`, `TR-T02c`, `TR-T02d` … |
| conflit | `CT-19` | Plancher `static_psk` : précondition nommée (IS-3) ; TR-D06, `FloorLoweredLocally`. | TR-D06, TR-D08, IS-3 |
| conflit | `CT-26` | Deux ancres au plus pendant un chevauchement de rotation ; `trust.gateway_anchors`. | `trust.gateway_anchors`, `trust.act_ca_leafs`, TR-T02 |
| exigence | `IMP-12`, `IMP-13`, `IMP-19` | Invariants candidats INV-C2, INV-C3, INV-C4. | §7 |
| exigence | `IMP-05` | INV-C1 (hors destinataires de gate.yaml). | §7 |
| écart | `D-05` | `gw.gen_peer_runtime`, TR-S04 : génération au commit, deux lectures du contrat. | TR-S04, TR-C01 |

## 10. Désaccords et points ouverts

| Point | Écart ou doute | Motif |
| --- | --- | --- |
| `gw.preparing_phase` ajoutée | Absente de `MODEL-SEMANTICS.md` et du tableau §11.1. | D-19 et AMB-33 L3 : `preparing` couvre la réservation et l'installation ; la sous-phase est nécessaire pour porter D-19, D-30 et le repos de 10 s. |
| `gw.commit_signed` séparée de `gw.slot_state` | MODEL-SEMANTICS ne porte pas de variable de signature. | AMB-25 : le point de non-retour est la signature, avant le passage à `committed` (TR-C01 contre TR-S04) ; le rollback est exclu par `commit_signed`, pas par l'état du slot. |
| `gw.cleanup_responsibility` ouverte (Q-13) | Variable absente du contrat. | ETAT-05 exige une responsabilité de nettoyage ; D-26 montre que le Rust garde `Preparing` sans reprise ; le contrat est muet. |
| `wg_gw.handshake_log` : variable fantôme | N'existe ni dans le contrat ni dans le Rust. | Nécessaire pour énoncer le contre-exemple d'ETAT-03 sans lier l'observation au candidat ; ne doit jamais devenir une garantie. |
| Quatre variables de génération sans décision du gate | AMB-67 n'est pas arbitrée par `gate.yaml`. | Instruction du coordinateur et lecture L1 du producteur ; statut `ouvert` (Q-07), jamais « lecture de travail ». |
| `IMP-05` reprise | `gate.yaml` ne l'adresse pas à `SPEC-STATE`. | Demande du coordinateur ; INV-C1 le dit et renvoie à `SPEC-INTERFACES` et à `PROP-ETAT`. |
| `configured_static` initial (TR-S00b) | Le texte lit un état de configuration, le Rust donne `empty` (D-20). | Aucune décision du gate ; statut `ouvert` (Q-12) ; les deux lectures sont des paramètres du modèle. |
| Orion `static_psk` sous IS-3 | Le seul import de profil Helios lu refuse tout mode autre que `ml_kem` (AUD-08 orion §6). | Le scénario `static_psk` exige donc une configuration Orion hors import : à lever par la non-vacuité exigée par B01 ; sinon les propriétés `static_psk` sont vides. |
| Durabilité en trois variables | MODEL-SEMANTICS parle d'« une valeur en mémoire » et d'une valeur durable. | AMB-30 L2 et L3 : contenu visible, durable réel et runtime sont trois états ; la survie d'une écriture non synchronisée à un arrêt du processus est laissée non déterministe (R-G2). |
| Admission atteignant le plan de données (TR-W09) | Le contrat ne décrit pas ce chemin (API ou `network.toml`). | CT-21 : acteur et canal réels sont rapprochés par RUST-09 ; statut `ouvert` (Q-07). |
| Variables de confiance en grande partie ouvertes (Q-07) | Basées sur AUD-07 seulement. | ROTATION-CERTIFICATS.md non relu ; seules `trust.gateway_loaded_identity`, `trust.act_gateway_restart` (CT-27) et `trust.gateway_anchors`, `trust.act_ca_leafs` (CT-26) ont une lecture du gate. |

## 11. Ce qui n'a pas été fait

- Aucun modèle, aucune propriété, aucun verdict ; aucune préservation de propriété n'est établie par les conditions de projection.
- Le Rust n'a pas été relu ; les transitions T-xx et les écarts D-xx viennent d'AUD-08 (constats de lecture, jamais conformité).
- ROTATION-CERTIFICATS.md et l'ADR-005 n'ont pas été lus ; l'état de confiance est limité à ce qu'AUD-07 §1 expose à la négociation.
- Les valeurs initiales des 67 variables ne sont pas toutes données : chaque scénario nomme les variables qui le caractérisent ; les autres sont vides ou à zéro.
- Aucune hypothèse de stockage (HYP-05, HYP-11) n'est justifiée : elle relève de `SPEC-HYPOTHESES`.
- Les invariants candidats ne sont ni prouvés ni mutés ; les contrats d'observation sont laissés à `SPEC-INTERFACES`.
- `MODEL-SEMANTICS.md` et `INTERFACE-CONTRACTS.md` ne sont pas modifiés : leurs changements sont proposés par les tables de SPEC-EVENTS §4 et par ce document.

## 12. Corrections après revue B11

Le relecteur a rendu « accepté sous corrections listées » (`REVIEW-B11.md`, 0 P0, 2 P1, 10 P2, 11 P3). Chaque constat a été vérifié contre le contrat aux lignes citées avant correction.

Décomptes (avant, après) : variables 67 -> 67 ; transitions 60 -> 82 ; transitions à plusieurs déclencheurs 42 -> 0 (avec groupe LIN : 13) ; événements sans effet d'état justifiés 0 -> 21 ; citations 470 -> 535 ; conditions de projection 14 -> 16.

| Constat | Verdict | Action |
| --- | --- | --- |
| C-01 (P1) | appliqué | Un seul `trigger` par transition. Scindées : TR-S02 (a, b), TR-W06 (a, b, plus TR-OW02 a, b pour Orion), TR-W07 (gateway, TR-OW03 Orion), TR-A02 (a, b), TR-OW01 (TR-OW04 pour la réinitialisation), TR-D05 (a, b, c), TR-D07 (a, b, c), TR-T01, TR-T02 (a à e), TR-T04, TR-X02, TR-X03. TR-C01 : déclencheur `CommitSigned`, gardes en événements liés. Les autres transitions gardent leurs événements en `related_events` ; groupes LIN-01, 02, 03, 07, 08, 09, 10, 13, 14, 16, 17 déclarés « à vérifier ». Contrôle ajouté (champ `triggers` refusé, déclencheur unique, LIN connu). |
| C-02 (P1) | appliqué | TR-D08 : déclencheur `PeerAdmitted`, événement lié `InvitationConsumeSyncReturned`, aucune durabilité réelle en garde ; PRJ-15 ajoutée ; contrôle ajouté. |
| C-03 (P2) | appliqué en partie | `wg_gw.handshake_log`, `wg_orion.handshake_log`, `wg_orion.published_observation`, TR-A03, TR-OW03 passent à `ouvert` (Q-01). Contesté pour CT-12, CT-22, CT-36 (décisions présentes dans gate.yaml et applicables). Contrôle de `status_ref` ajouté. |
| C-04 (P2) | appliqué | TR-S01 passe à `ouvert` (Q-05) comme `SlotReserved`. |
| C-05 (P2) | appliqué | TR-A03 : garde réécrite (progression de séquence d'Orion ; lien à ETAT-03 non posé) et statut ouvert Q-01. |
| C-06 (P2) | appliqué | `orion.pose_reference` et TR-A02b portent `reference_kind` ; D-34 en variante. |
| C-07 (P2) | appliqué | TR-S10 et TR-S11 restent ouvertes ; l'ordre « plan de données d'abord » ne vaut que pour TR-S08 (`release`). |
| C-08 (P2) | appliqué | Garde de TR-S05 : sans acquittement de la restauration ; TR-S05a (appel de restauration, phase `restore_called`) et TR-S05b (acquittement, phase `restore_acked`) ; l'ordre est ouvert (Q-13), le Rust en variante. |
| C-09 (P2) | appliqué | TR-S13 : déclencheur `SlotRevoked`, `SlotAdmissionReconciled` lié ; clauses du préambule citées par les événements ; statut non tranché du préambule dit (AMB-99, CT-55). |
| C-10 (P2) | appliqué | Voir SPEC-EVENTS §11 : chemins nominaux en ensembles. |
| C-11 (P2) | appliqué | §5.3 : 21 événements justifiés par catégorie ; transitions ajoutées pour `RestoreCallIssued` et `RestoreAcknowledged` ; contrôle d'exactitude de la liste. |
| C-12 (P2) | appliqué en partie | Ajoutés : `status_ref` contre gate.yaml, déclencheur unique, événements sans transition, transitions entrantes dérivées de « to », variable sans usage, formules d'appartenance au candidat dans state.yaml, journal fantôme, concordance `.md` / `.yaml`. Restent non contrôlés : adéquation d'une citation à une garde, contenu libre. |
| C-13 à C-17 (P3) | appliqué | Portent sur events.yaml (voir SPEC-EVENTS §11). |
| C-18 (P3) | appliqué | `gw.active_transactions` renommée `gw.preparing_transactions` (le contrat renomme `active` en `preparing`) ; variables de confiance préfixées `trust.` ; TR-S03 et TR-S06 disent `active` dans le Rust. |
| C-19 (P3) | appliqué | Transitions par `vantage` : gateway (TR-W06, TR-W07), Orion (TR-OW02, TR-OW03). |
| C-20 (P3) | appliqué | IS-5 dit qu'un modèle qui vérifie ETAT-03, ETAT-04 ou ETAT-06 n'en part pas ; IS-1 dit que HYP-10 reste une hypothèse sans garantie importée ; `gw.floor_runtime` : note de survie précisée. |
| C-21 (P3) | appliqué en partie | `events.yaml` ajouté aux `inputs` ; `limits` complétée. Contesté : pas d'en-tête RESULT-HEADER dans les YAML (exigé pour les `.md`). |
| C-22 (P3) | appliqué | `StaleOperationRefused` ajouté (SPEC-EVENTS) et sans effet d'état justifié ; `SlotAdmissionReconciled` lié à TR-S13. |
| C-23 (P3) | appliqué | Voir SPEC-EVENTS. |
| §8 de la revue (IS-3) | appliqué | IS-3 formule la configuration Orion `static_psk` comme précondition nommée non établie : aucune source lue ne montre comment Orion obtient ce mode. |

## 13. Corrections après la seconde passe B11

Réserves N-01 (P2), N-02 (P3) et N-03 (P3) de `REVIEW-B11.md` (« Seconde passe »). Décomptes (avant, après) : transitions 82 -> 94 ; transitions avec événements liés et sans groupe LIN 24 -> 24, dont 0 qui écrivent au nom d'un événement lié (avant : 15 ; la revue en comptait 16, l'écart n'est pas identifié) ; transitions sans effet propre 5 (TR-T02a à e) + 7 autres identiques deux à deux -> 0 ; contrôles ajoutés 3.

**N-01.** Choix : pour les 15 transitions détectées, restreindre l'effet à celui du déclencheur et donner aux événements liés qui écrivent une variable leur propre transition (douze transitions nouvelles). Aucune n'est rattachée à un LIN-xx : le contrat ne veut pas d'atomicité pour ces effets, ou n'en dit rien.

| Transition | Décision | Détail |
| --- | --- | --- |
| TR-S00 | restreinte | Effet du seul `GatewaySlotsClearedAtStartup` ; `ProcessStarted` est du contexte (TR-S15, LIN-17). |
| TR-S00b | scindée | Slot seul ; reconstruction du cache `static_psks` : TR-S00c (`StaticPskConfigured`). |
| TR-S07 | restreinte | `gw.preparing_phase` écrite au nom de `RestoreFailed`. |
| TR-S10, TR-S11 | scindées | Constat du seuil (aucune écriture) ; passage logique à `empty` : TR-S10b, TR-S11b (`SlotClearedLogically`). Q-06 reste ouverte ; aucun ordre avec l'appel d'effacement. |
| TR-OW01 | restreinte | `wg_orion.adapter_mounted` écrite au nom de `OrionProfileInstalled`. |
| TR-A04 | scindée | `Up` seul (`orion.tunnel_state`). Reçu et horloge : TR-A04b ; budget : TR-A04c ; plancher : TR-A04d ; fin de négociation : TR-A12. La fermeture de la connexion (`QuicConnectionClosed`) reste du contexte sans écriture. Tension avec D-32 levée : la garde cite C-07.4-02 (vérification avant déclaration) et C-13-95 (fermeture après), la variante D-32 dit que le Rust ferme avant de vérifier, et aucun pas n'impose l'ordre. |
| TR-A05 | scindée | Budget seul ; reprise : TR-A05b ; fin de négociation : TR-A12 ; `orion.candidate_psk` n'est plus écrite (le candidat peut rester posé). |
| TR-A07 | restreinte | `orion.negotiation_state` écrite au nom de `RenegotiationTriggered`. |
| TR-A08 | scindée | Reçu, copie du PSK, tunnel ; démontage : TR-A08b (effet backend) ; fin de négociation : TR-A12 ; zéroïsation : TR-A13. |
| TR-A10 | restreinte | Reçu et horloge ; zéroïsation : TR-A13. |
| TR-A11 | restreinte | Confiance du profil et époque de décision ; la bascule de génération est TR-T02b, le plancher TR-E03. |
| TR-E01 | scindée | Demande en attente ; ancre : TR-E01b ; invitation : TR-E01c. |
| TR-E02 | restreinte | Variables de confiance écrites au nom de `TrustDomainInitialized`. |
| TR-W09 | restreinte | `wg_gw.effective_psk` écrite au nom de `NetworkConfigReloaded`. |

Les 9 autres transitions à événements liés sans LIN (TR-S01x, TR-C01, TR-S09, TR-W08, TR-A02a, TR-A03, TR-D09, TR-E03, TR-X01) n'écrivent rien au nom d'un événement lié et gardent ces événements comme gardes ou contexte. Contrôle ajouté : `check_state.py` refuse une transition qui a des événements liés, aucun groupe LIN, et une variable écrite dont le déclencheur n'est pas écrivain. Mutations rejouées sur des copies : `orion.receipt` remis dans `TR-A04` (1 erreur, détectée) ; garde de `TR-D08` nommant `InvitationConsumeDurable` (détectée) ; déclencheur de `TR-D08` durable (détecté) ; effet de `TR-T02a` recopié dans `TR-T02b` (détecté).

**N-02.** `TR-T02a` à `TR-T02e` ont chacune un effet propre (identité chargée au démarrage, bascule locale d'Orion, création de `next_committed`, repère d'admission, feuilles sous la nouvelle CA). Sept autres transitions partageaient aussi un effet recopié (TR-S10 et TR-S11, TR-T04a et b, TR-X02a à c) ; elles ont chacune le leur. Contrôle ajouté : deux transitions n'ont jamais le même texte d'effet.

**N-03.** Le contrôle de la garde de `TR-D08` refuse maintenant : un déclencheur ou un événement lié de durabilité réelle (tout événement dont l'identifiant contient `Durab` ou `Persist`), le nom d'un tel événement dans la garde hors de la phrase qui dit qu'il est distinct, et toute mention de durabilité sans la phrase « n'est pas une garde ». Limite : le contrôle reste lexical ; une durabilité réelle décrite avec d'autres mots n'est pas détectée.

**Non fait.** La rotation, l'enrôlement et les événements hors échantillon de B11 ne sont pas relus. Les transitions à déclencheur unique sans événements liés dont le déclencheur n'est pas écrivain d'une variable écrite (TR-S06, TR-S14, TR-D05a, TR-D05b, TR-T01a, TR-T01b) ne sont pas touchées : aucune atomicité n'y est en jeu, mais la liste `writers` des variables est incomplète pour elles.

## 14. Sortie exacte du script

```text
$ python3 formal/specification/reference/spec-state/check_state.py
variables: 67 {'adversary': 1, 'durable': 7, 'gateway_app': 20, 'orion_app': 11, 'time': 2, 'trust': 16, 'wg_gateway': 6, 'wg_orion': 4}
transitions with a linearization group: 13; related events: 71
transitions: 94 by layer {'acquittement': 4, 'confiance': 11, 'effet_backend': 16, 'exogene': 5, 'logique': 50, 'stockage': 8}
slot states: 5 (contract 5); initial states: 5; imported guarantees: 8
events used by state: 135 of 156; without state effect (justified): 21
candidate invariants: 4; projection conditions: 16
ambiguities addressed to SPEC-STATE: 3, cited: 3, unhandled: 0
citations: 580
errors: 0
```
