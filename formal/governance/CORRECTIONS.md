# Corrections appliquées après les audits

Ce document recense les corrections du code et du contrat fusionnées sur `main` à partir des écarts relevés par les audits (`AUD-08`, `ETAT-03`), et leurs impacts sur les livrables déjà produits. Les premières ont été faites **hors de la campagne** ([`DEC-18`](DECISIONS.md)) ; les suivantes sont faites par ses batches `FIX` ([`DEC-19`](DECISIONS.md), [méthode](corrections/METHODE.md)). L'état de chaque écart est tenu dans le registre [`corrections/fixes.yaml`](corrections/fixes.yaml). Ce document ne rend aucun verdict sur une obligation.

Règle suivie, fixée par le responsable le 2026-12-05 : un écart se résout. Si le contrat est mal formulé, on corrige le contrat ; sinon on corrige le code. Aucun écart ne reste un simple constat.

## 1. Nouvelle base

- Révision : fusion de `main` dans `docs/verification-formelle-v5`, commit `de8aa32c`. Versions : Helios 6.4.4, Orion 7.4.3 (lots 1 et 2 d'AUD-08).
- Base précédente : `fced071d` (sources normatives inchangées depuis `6b33d2c6`, Helios 6.1.2 / Orion 7.1.2, base commune avec `main`).
- Les livrables produits à `fced071d` restent valides **comme constats sur le code et le contrat de cette révision**. Leurs ancres (`AUD-07`, `AUD-08`) sont épinglées et ne bougent pas.

### Sources normatives modifiées depuis `6b33d2c6`

| Source | Commits | Origine |
| --- | --- | --- |
| `NEGOCIATION-DE-CLE-V5.md` §11.2 étape 3 | `d083b544` | correction ETAT-03 (ce document) |
| `NEGOCIATION-DE-CLE-V5.md` §19 (ligne `/api/provision`) | `d1d6a3c5` | correction D-48, D-54 (ce document) |
| `ROTATION-CERTIFICATS.md` (+28 −1) | `f93bc39f`, `2c597290` | autres travaux : installation tardive de rotation de CA, recette F14-a |
| `ADR-008` (+16 −2) | `f93bc39f` | autres travaux : rotation tardive de CA |
| `ADR-006` (+46 −1) | `6195b1a6`, `9e062777` | autres travaux : Orion headless pour les campagnes Python |
| `ADR-004` (+6 −4), `ADRESSAGE-IPV6.md` (+1 −1) | `6cb7042e` | assainissement du dépôt public |

L'ADR-005 n'a pas changé. Les changements « autres travaux » n'ont pas été lus pour leurs effets sur la campagne : à instruire par le batch qui lit ces sources.

## 2. Corrections

| Écarts | Nature | Commits | Version | Ce qui change | Preuve (tests) |
| --- | --- | --- | --- | --- | --- |
| D-01, D-03 | code + contrat | `dc997386`, `2e005336`, `d083b544` | Helios 6.4.2 | ETAT-03 : la référence de handshake est relevée après la prise d'effet de la pose du candidat, sous le verrou de l'installation, avant la réponse au client (`handshake_at_pose`). Un handshake fait avec le PSK précédent n'est plus une preuve. Une lecture impossible après la pose annule le candidat. Le §11.2 étape 3 dit désormais « dès la prise d'effet de la pose ». Reste de D-01 : la séquence monotone attribuée par un *watcher* n'existe toujours pas (voir §5). Fichiers : `crates/heliosd/src/key_negotiation/{protocol,transaction}.rs`, `docs/specification/NEGOCIATION-DE-CLE-V5.md` §11.2. | `a_handshake_with_the_previous_psk_before_the_pose_is_not_proof`, `an_unreadable_data_plane_after_the_pose_rolls_the_candidate_back` |
| D-25, D-06 | code | `9b34e6eb` | Helios 6.4.3 | La signature du commit est produite sous le verrou qui enregistre la transition, après le dernier contrôle faillible, sans `await` entre les deux : une destruction de la tâche ne peut plus restaurer le slot derrière un commit signé. D-06 (rollback superflu après signature) devient sans objet. Fichiers : `crates/heliosd/src/key_negotiation/protocol.rs`. | tests `transaction.rs` existants, régression complète |
| D-44, D-49 | code | `8e559d2e` | Helios 6.4.3 | Une empreinte TLS ou PQ de négociation déjà portée par un autre pair est refusée à l'admission (`IdentityTaken`, HTTP 409), au chargement initial et au rechargement à chaud (§3.3). Le registre le faisait déjà quand il existe. Fichiers : `crates/helios-provisioning/src/admission.rs`, `crates/aether/src/config.rs`, `crates/helios-api/src/routes/peers.rs`. | `a_certificate_already_admitted_for_another_key_is_refused`, `identities_require_unique_negotiation_certificates` |
| D-50 | code | `5e6a0dfb` | Orion 7.4.2 | La clé privée ML-KEM est effacée juste après la décapsulation, avant la dérivation du PSK (§9.2, §16). Fichiers : `crates/orion-core/src/key_negotiation.rs`. | régression complète |
| D-48, D-54 | code + contrat | `d1d6a3c5` | Helios 6.4.3 | `POST /api/provision` est refusé (409) pour tout pair qui négocie en v5 (empreinte TLS, empreinte PQ ou plancher renseignés). La route reste pour les pairs WireGuard classiques et les campagnes ; sa suppression complète est un lot à part. Ligne ajoutée au tableau du §19. Fichiers : `crates/helios-api/src/provision.rs`, contrat §19, `docs/ARCHITECTURE.md`. | `a_peer_negotiating_with_v5_is_refused_and_nothing_is_installed` |
| D-33, D-34, D-53 | code | `4c649dda` | Orion 7.4.2 | `VpnBackend::last_handshake()` rend la valeur brute, une erreur de lecture distincte de « aucun ». La négociation et le renouvellement relèvent la référence juste avant la pose et attendent une valeur strictement postérieure ; une lecture en échec ne prouve rien (D-33, et D-34 par la même occasion). La surveillance laisse l'état inchangé sur une erreur de lecture au lieu d'annoncer un tunnel mort et de consommer le budget du §12.5 (D-53). Le chemin WireGuard-NT ne compile que sous Windows : non vérifié sur cible. Fichiers : `crates/orion-core/src/backend/{mod,negotiation,slot_renewal,controller,dryrun,wireguard}.rs`. | `only_a_handshake_later_than_the_reference_confirms_negotiation`, `a_recent_handshake_from_before_the_pose_does_not_confirm`, `an_unreadable_data_plane_neither_renegotiates_nor_drops_the_tunnel` |
| D-36 | code | `65d07f8b` | Orion 7.4.2 | À 100 % de la durée de vie ou du plafond d'octets, Orion marque le reçu expiré, efface sa copie du PSK, arrête les relances automatiques et refuse le renouvellement manuel. La copie du pilote reste jusqu'à la renégociation (§12.2, §12.3). Fichiers : `crates/orion-core/src/backend/{renewal,controller}.rs`. | `at_one_hundred_percent_the_psk_is_erased_and_renewals_stop` |
| D-38 | code | `582bc7f5` | Orion 7.4.2 | Le journal ne prétend plus que la gateway a restauré son slot quand l'échec survient après l'envoi de la confirmation (contexte typé `ConfirmationSent`). Fichiers : `crates/orion-core/src/backend/negotiation.rs`. | `only_a_failure_before_the_confirmation_claims_the_gateway_kept_its_slot` |
| D-27 | code | `d4bb5b74` | Helios 6.4.3 | `abandon`, `release_owned_slot` et `clear_slot` décident sous le verrou puis confient l'écriture backend et sa trace dans la table à une tâche qui garde ce verrou jusqu'à l'accusé : l'annulation de l'appelant ne sépare plus les deux. Le comportement « slot laissé `preparing`/`committed` après annulation, rejoué ensuite » disparaît. Fichiers : `crates/heliosd/src/key_negotiation/{transaction,server}.rs`. | `a_cancelled_rollback_still_completes_once_the_backend_acknowledges`, `a_cancelled_release_still_records_the_released_slot`, `cancellation_after_backend_clear_still_records_the_empty_slot` |
| D-09 | code | `b99ad5cc`, `328ebb95` | Helios 6.4.4 | Le rollback porte le challenge de la connexion appelante ; le slot `preparing` retient celui de la connexion qui l'a réservé. Un rejeu refusé du même `transaction_id` ne défait plus le candidat ni l'enregistrement de la première connexion, qui commit encore. Fichiers : `crates/aether-key-negotiation/src/{server,transaction}.rs`, `crates/heliosd/src/key_negotiation/{protocol,transaction}.rs`. | `a_refused_replay_cannot_roll_back_the_reservation_it_replayed` |
| D-04 | code | `efb8ef02` | Helios 6.4.4 | §11.2 étape 1 : la génération et la propriété du slot sont contrôlées en tête de `confirm`, avant toute lecture du plan de données, et de nouveau sous le verrou qui signe. Fichiers : `crates/heliosd/src/key_negotiation/protocol.rs`. | `a_confirmation_for_a_moved_slot_is_refused_before_reading_the_data_plane` |
| D-11, D-29 | code | `41f68272` | Helios 6.4.4 | Après un challenge refusé, et après une confirmation absente, expirée ou étrangère, la gateway répond `rejected` puis ferme explicitement (`drain_then_close`, raisons « challenge rejected » et « confirmation rejected »), comme le §5.3 le veut après tout `rejected`. Fichiers : `crates/aether-key-negotiation/src/server.rs`. | `a_wrong_challenge_is_refused_then_the_connection_is_closed`, `a_mismatched_confirmation_is_refused_then_the_connection_is_closed` |
| D-14, D-15 | code | `acee4a81` | Helios 6.4.4 | La durée de vie gateway se compte depuis la pose, sur l'horloge monotone et l'horloge murale, la plus grande des deux l'emporte (`Instant` s'arrête pendant une suspension Linux). La base d'octets est lue au commit par la même lecture que la preuve (`aether::PeerObservation`), au lieu du premier relevé du récupérateur. Fichiers : `crates/aether/src/events.rs`, `crates/heliosd/src/orchestrator/observation.rs`, `crates/heliosd/src/key_negotiation/{protocol,transaction}.rs`. | `the_lifetime_counts_from_the_pose_and_through_a_suspension`, `the_byte_baseline_is_read_at_the_commit` |
| D-21 | code | `82d20b4e` | Helios 6.4.4 | La gateway relit le handshake toutes les 200 ms jusqu'à la fin du délai de confirmation compté depuis la pose (§11.3 « dans le délai »), au lieu d'une lecture unique : en répondeur WireGuard elle peut enregistrer le handshake un instant après le client. Fichiers : `crates/heliosd/src/key_negotiation/{protocol,mod}.rs`. | `a_handshake_the_gateway_records_after_the_confirmation_still_proves` |
| D-39 | code | `95823c30` | Orion 7.4.3 | En renouvellement, la restauration de l'ancien PSK est désarmée dès que le handshake prouve le nouveau. Une confirmation en échec garde le nouveau PSK (§11.5), le reçu nomme sa transaction et un nouveau renouvellement est planifié. Sans handshake ou annulé avant la preuve, l'ancien PSK revient (§12.3). Fichiers : `crates/orion-core/src/backend/slot_renewal.rs`. | `a_failed_confirmation_after_the_proof_keeps_the_renewed_psk`, `a_renewal_without_a_handshake_puts_the_previous_psk_back`, `a_renewal_cancelled_while_confirming_keeps_the_proven_psk` |
| D-32 | code | `3768f5d9` | Orion 7.4.3 | `ClientSession::confirm` vérifie la signature du commit avant de fermer la connexion (§7.4, §12.1, §13). L'annonce de `Up` reste après la fermeture : le §13 sera aligné par une correction du contrat (voir §5). Fichiers : `crates/aether-key-negotiation/src/client.rs`, `crates/orion-core/src/key_negotiation.rs`. | `a_commit_that_does_not_verify_is_refused_before_the_hang_up` |
| D-35 | code | `8a33d3f5` | Orion 7.4.3 | Orion compte la durée de vie depuis sa propre pose (deux horloges), la base d'octets restant lue au commit (§12.3). Fichiers : `crates/orion-core/src/backend/{controller,negotiation,slot_renewal,renewal}.rs`. | `a_receipt_counts_its_lifetime_from_the_pose` |

Validation : les corrections livrées jusqu'à Helios 6.4.3 / Orion 7.4.2 sont passées par la régression complète du dépôt (`scripts/regression.sh`) avant leur fusion. Celles de Helios 6.4.4 / Orion 7.4.3 ont passé leurs tests ciblés, `clippy` et `fmt` par crate, mais ont été fusionnées **sans régression complète**, sur demande du responsable pour relancer la campagne ; la régression complète est à repasser. Aucune correction n'a été validée sur cible (noyau Linux réel, WireGuard-NT) : ce sont des preuves par tests, pas des expériences.
| D-52 | code | `13161e98`, `41c22e26`, `3e8e04a8` | aucune (DEC-21, fusion `1a353976`) | B60a. La libération du PSK (§12.2, §7.5) est bornée à deux secondes en entier : chargement de l’identité, décodage, signature, résolution d’adresse et requête dans une seule enveloppe. La lecture du magasin protégé passe sur le pool bloquant pour que l’enveloppe puisse l’interrompre. Fichiers : `crates/orion-core/src/{key_negotiation,identity_store}.rs`, `crates/orion-core/src/backend/controller.rs`. | `a_release_whose_identity_load_hangs_gives_up_after_two_seconds` |
| D-47 | code + contrat | `3473b931`, `bde7cfbf`, `eea921f8` | aucune (DEC-21, fusion `1a353976`) | B60a. L’attente du commit par Orion devient la constante `COMMIT_TIMEOUT`, distincte de `COMMIT_DELIVERY_TIMEOUT` (gateway) ; valeurs inchangées (5 s). Le §4.5 liste les deux : l’attente d’Orion renvoie au §11.5 (le PSK posé reste en place), le délai gateway est informatif. Fichiers : `crates/aether-key-negotiation/src/{client,endpoint}.rs`, contrat §4.5. | `commit_delays_match_the_specification_table` |
| D-41 | code | `5ecc1af6`, `e44a18cc` | aucune (DEC-21, fusion `1a353976`) | B60a. Une connexion qui ne garde pas le reçu installé (autre profil, ou même nom passé en classique) le libère d’abord, borné, dans l’ancien tunnel encore monté, avant toute négociation ou pose du nouveau profil (décision du responsable, §12.2). `connect` reste non bloquant ; `disconnect` et `connect` partagent la même libération. Fichiers : `crates/orion-core/src/backend/controller.rs`. | `connecting_another_profile_releases_the_previous_receipt_first`, `reconnecting_a_profile_turned_classic_releases_its_receipt_first` |
| D-55 | code + contrat | `c343dfa7`, `31b3bf19`, `16dddec7` | aucune (DEC-21, fusion `23da95b2`) | B60b. Les racines TLS de QUIC sont les feuilles TLS gateway active et suivante autorisées à l’instant par l’état de confiance du profil, et non plus le seul DER d’enrôlement : une rotation de la feuille TLS gateway ne coupe plus les clients. Échec fermé : jamais d’union avec les épingles des réglages quand un état existe ; un refus de certificat n’est relancé que dans la fenêtre de rotation (30 s). Contrat : §3.3. Fichiers : `crates/orion-core/src/key_negotiation.rs`, `crates/orion-core/src/certificate_renewal/`, `crates/aether/src/`. | `the_pins_come_from_the_state_when_there_is_one`, `the_settings_pin_is_never_unioned_with_the_state`, `the_next_pair_is_trusted_from_activation_at_and_not_before`, `a_certificate_refusal_is_retried_only_inside_the_rotation_window` |
| D-42 | code + contrat | `43d64369`, `95c1a78e`, `c8f553db`, `bce93a2b`, `13967cd1` | aucune (DEC-21, fusion `23da95b2`) | B60b. Orion vise dans sa requête l’empreinte PQ de la paire dont il a observé la feuille TLS ; si les deux paires partagent cette feuille, la dernière acceptée puis l’autre sur `rejected`. La réponse doit porter la feuille PQ visée, appariée à la feuille TLS de la connexion dans une même paire autorisée, signée sous une ancre `CA-PQ` en vigueur. Aucun changement sur le fil. Contrat : §13 étape 7. Fichiers : `crates/orion-core/src/key_negotiation*`, `crates/aether/src/key_negotiation*`, `crates/aether-key-negotiation/src/`. | `a_tls_leaf_of_another_pair_is_refused`, `a_response_leaf_other_than_the_targeted_one_is_refused`, `only_a_rejected_switches_the_target`, `a_leaf_issued_by_the_next_ca_verifies_only_when_that_anchor_is_in_force` |
| D-37 | code + contrat | `a278e5d5`, `739ff020`, `e688a8b2`, `6e77fdbe` | aucune (DEC-21, fusion `23da95b2`) | B60b. Orion renégocie dans le tunnel quand l’empreinte PQ cliente qu’il présenterait diffère de celle du reçu : activation d’une identité renouvelée, ou retour du service à l’identité précédente (un seul renouvellement). Lecture du magasin au plus une fois par minute, jamais par la libération. Contrat : §12.3 (changement de réseau et incident opérateur retirés des déclencheurs). Fichiers : `crates/orion-core/src/backend/`, `crates/orion-core/src/certificate_renewal/`. | `an_identity_committed_after_the_receipt_triggers_one_renewal_at_activation`, `a_rollback_selected_during_the_overlap_predicts_the_outgoing_identity`, `the_prediction_and_the_recorded_receipt_fingerprint_a_leaf_alike`, `on_a_narrow_link_the_activation_renewal_uses_the_public_port` |

## 3. Écarts examinés sans changement de code

| Écart | Conclusion |
| --- | --- |
| D-06 | Sans objet depuis D-25 : le rollback après signature ne peut plus survenir. |
| D-28 | Pas un écart (porteur identifié par `AUD-08`). |
| D-34 | Résolu par la correction de D-33 (référence juste avant la pose). |
| D-46 | Retiré par la revue B08. |

## 4. Impacts sur les livrables de la campagne

Les entrées ci-dessous citent un écart corrigé. Elles décrivent le comportement de `fced071d` ; à la nouvelle base, ce comportement n'existe plus. Elles sont **à réexaminer** (`DEC-16`, clause « À réexaminer » ; `DEC-18`). Une variante « implémentation » (`AUD-GATE` R-G5) qui ne porte qu'un écart corrigé ne décrit plus le Rust : elle reste un témoin historique et n'est plus instruite comme comportement du code. Liste produite mécaniquement depuis les YAML à la nouvelle base.

### D-01, D-03

- `AMB-01` : la lecture « implémentation » L3 décrit la comparaison telle qu'elle était avant ETAT-03 ; `rust_divergences[D-01,D-03,D-21,D-33,D-34]` porte un code qui n'existe plus.
- `gate.yaml` (2) : `AMB-01`, `rust_divergences[D-01,D-03,D-21,D-33,D-34]`
- `events.yaml` (9) : `HandshakeProofEvaluated`, `HandshakePublished`, `HandshakeReadByGateway`, `InstallAcknowledged`, `InstallCallIssued`, `InstallEffectApplied`, `LIN-05`, `LIN-11`, `ReferenceObservationRead`
- `state.yaml` (10) : `PRJ-05`, `PRJ-13`, `TR-S02a`, `TR-S02b`, `TR-S03`, `TR-W01`, `TR-W07`, `gw.reference_observation`, `wg_gw.effective_psk`, `wg_gw.published_observation`
- `interfaces.yaml` (6) : `IFC-04`, `IFC-04.c1`, `IFC-04.c12`, `IFC-04.c4`, `IFC-04.c6`, `IFC-04.c7`
- `hypotheses.yaml` (6) : `H-ETAT03-linux-ml_kem`, `H-ETAT03-linux-static_psk`, `H-ETAT03-wgnt-ml_kem`, `H-ETAT03-wgnt-static_psk`, `HYP-09`, `HYP-18`

### D-25, D-06

- `rust_divergences[D-06,D-25]` : plus de candidat de contre-exemple à `ETAT-06` par ce chemin.
- `gate.yaml` (1) : `rust_divergences[D-06,D-25]`
- `events.yaml` (4) : `CommitSigned`, `LIN-09`, `RollbackTriggered`, `TransactionTaskCancelled`
- `state.yaml` (2) : `TR-C01`, `gw.commit_signed`
- `hypotheses.yaml` (1) : `AMB-89`

### D-44, D-49

- `rust_divergences[D-44,D-49]` et le bloc `IDE` : l'unicité des empreintes est contrôlée ; `IDE-02` peut la supposer à la nouvelle base.
- `gate.yaml` (2) : `IDE`, `rust_divergences[D-44,D-49]`
- `events.yaml` (2) : `NetworkConfigReloaded`, `TlsFingerprintResolved`
- `state.yaml` (5) : `IS-2`, `TR-D08`, `TR-S16`, `durable.admission_registry`, `durable.network_config`
- `hypotheses.yaml` (1) : `HC-11`

### D-50

- `rust_divergences[D-50]` : clé effacée avant la dérivation.
- `gate.yaml` (1) : `rust_divergences[D-50]`
- `events.yaml` (1) : `OrionSecretZeroized`
- `state.yaml` (2) : `TR-A02a`, `TR-A13`
- `adversary.yaml` (2) : `CAP-DISC-07`, `DEV-08`

### D-48, D-54

- `rust_divergences[D-48,D-54]` : surface réduite aux pairs non v5.
- `gate.yaml` (1) : `rust_divergences[D-48,D-54]`
- `hypotheses.yaml` (1) : `AMB-89`

### D-33, D-34, D-53

- `gate.yaml` (2) : `AMB-01`, `rust_divergences[D-01,D-03,D-21,D-33,D-34]`
- `events.yaml` (11) : `ConfirmationSent`, `HandshakeReadByOrion`, `LIN-11`, `OrionHandshakeProofEvaluated`, `OrionInstallCallIssued`, `OrionInstallReturned`, `OrionPeerSessionReset`, `OrionPoseReferenceTaken`, `OrionProfileInstalled`, `StaleHandshakeDetectedByOrion`, `WallClockStepped`
- `state.yaml` (14) : `TR-A02a`, `TR-A02b`, `TR-A03`, `TR-A07`, `TR-OW01`, `TR-OW03`, `TR-OW04`, `TR-OW05`, `TR-X01`, `TR-X03`, `orion.candidate_psk`, `orion.pose_reference`, `wg_orion.effective_psk`, `wg_orion.published_observation`
- `interfaces.yaml` (9) : `IFC-04`, `IFC-04.c1`, `IFC-04.c12`, `IFC-04.c20`, `IFC-04.c21`, `IFC-04.c4`, `IFC-04.c7`, `IFC-06`, `IFC-06.c3`
- `hypotheses.yaml` (3) : `HYP-09`, `HYP-15`, `HYP-18`
- `semantics.yaml` (1) : `SEM-C16`

### D-36

- `rust_divergences[D-36,D-37]` : D-36 corrigé, D-37 en cours (lot 3).
- `gate.yaml` (1) : `rust_divergences[D-36,D-37]`
- `events.yaml` (3) : `OrionPskExpired`, `OrionSecretZeroized`, `RenegotiationTriggered`
- `state.yaml` (2) : `TR-A10`, `TR-A13`

### D-38

- `events.yaml` (2) : `CommitVerifiedByOrion`, `NegotiationAttemptFailed`
- `state.yaml` (1) : `TR-A05`

### D-27

- `IMP-14` et `rust_divergences[D-26,D-27]` : l'ordre des écritures backend est désormais tenu par le code ; D-26 reste un choix prudent à écrire au contrat.
- `gate.yaml` (2) : `IMP-14`, `rust_divergences[D-26,D-27]`
- `events.yaml` (12) : `InstallEffectApplied`, `LIN-10`, `LIN-12`, `LIN-13`, `RestoreCallIssued`, `RestoreEffectApplied`, `RestoreFailed`, `SlotClearCallIssued`, `SlotClearEffectApplied`, `SlotClearedLogically`, `SlotRestoredLogically`, `VIE-08-A`
- `state.yaml` (13) : `PRJ-05`, `PRJ-13`, `TR-S05`, `TR-S05a`, `TR-S07`, `TR-S08`, `TR-S10`, `TR-S10b`, `TR-W03`, `TR-W04`, `gw.cleanup_responsibility`, `gw.gen_peer_runtime`, `wg_gw.effective_psk`
- `interfaces.yaml` (2) : `IFC-11`, `IFC-11.c4`

### D-09

- `events.yaml` (2) : `RollbackSkippedStale`, `TransactionIdRecorded`
- `state.yaml` (2) : `TR-S06`, `gw.replay_cache`

### D-04

- `events.yaml` (2) : `ConfirmationAccepted`, `LIN-04`
- `state.yaml` (3) : `PRJ-07`, `TR-C01`, `gw.preparing_transactions`

### D-11, D-29

- `CT-56` : l'observable « fermeture sans code » ne vient plus de D-11 ni de D-29.
- `gate.yaml` (1) : `CT-56`
- `events.yaml` (3) : `LIN-01`, `QuicConnectionClosed`, `RequestRejected`
- `state.yaml` (1) : `TR-C05`
- `interfaces.yaml` (1) : `IFC-08.c5`

### D-14, D-15

- `events.yaml` (3) : `HostSuspended`, `LifetimeClockStarted`, `LifetimeDeadlineReached`
- `state.yaml` (8) : `TR-S04`, `TR-S11`, `TR-S11b`, `TR-X01`, `TR-X03`, `gw.bytes_baseline`, `gw.lifetime_start`, `time.host_suspension`
- `interfaces.yaml` (3) : `IFC-06`, `IFC-06.c1`, `IFC-06.c3`
- `hypotheses.yaml` (1) : `HYP-15`
- `semantics.yaml` (2) : `SEM-C16`, `timed`

### D-21

- `gate.yaml` (1) : `rust_divergences[D-01,D-03,D-21,D-33,D-34]`
- `events.yaml` (3) : `HandshakeProofEvaluated`, `HandshakeReadByGateway`, `LIN-11`
- `interfaces.yaml` (2) : `IFC-04`, `IFC-04.c7`

### D-39

- `gate.yaml` (1) : `rust_divergences[D-32,D-39]`
- `events.yaml` (4) : `LIN-16`, `NegotiationAttemptFailed`, `OrionPreviousPskReinscribed`, `OrionRollbackTriggered`
- `state.yaml` (5) : `INV-C4`, `PRJ-13`, `TR-A09`, `orion.candidate_psk`, `orion.restore_guard`
- `hypotheses.yaml` (1) : `AMB-89`

### D-32

- `rust_divergences[D-32,D-39]` : les deux comportements décrits sont corrigés.
- `gate.yaml` (1) : `rust_divergences[D-32,D-39]`
- `events.yaml` (4) : `CommitReceivedByOrion`, `CommitVerifiedByOrion`, `OrionDeclaredUp`, `QuicConnectionClosed`
- `state.yaml` (2) : `TR-A04`, `orion.tunnel_state`

### D-35

- `events.yaml` (1) : `OrionPskExpired`
- `state.yaml` (3) : `TR-A04b`, `TR-A10`, `orion.lifetime_clock`
- `interfaces.yaml` (2) : `IFC-06`, `IFC-06.c3`
- `semantics.yaml` (2) : `SEM-C16`, `timed`

### D-41, D-47, D-52 (B60a, `DEC-21`)

Intégrées à la branche dédiée par la fusion `1a353976`, sans passer par `main`.

- D-41 : `events.yaml` `LIN-16`, `OrionDisconnectRequested` ; `state.yaml`
  `INV-C4`, `TR-A01`, `TR-A08`, `orion.negotiation_state`, `orion.receipt`.
  À réexaminer par B16.
- D-47 : `hypotheses.yaml` `AMB-89`. À réexaminer par B61 ou B15.
- D-52 : `events.yaml` `ReleaseRequestedByOrion` ; `state.yaml` `TR-A08`.
  À réexaminer par B16.

### D-37, D-42, D-55 (B60b, `DEC-21`)

Intégrées à la branche dédiée par la fusion `23da95b2`, sans passer par `main`.

- D-37 : `gate.yaml` `rust_divergences[D-36,D-37]` (D-37 corrigé) ;
  `events.yaml` `RenegotiationTriggered` ; `state.yaml` `TR-A07`. `AMB-24`
  devient sans objet. À réexaminer par B16.
- D-42 : `gate.yaml` `IMP-17`, `rust_divergences[D-42]` ; `events.yaml`
  `OrionTrustStateRead`, `OrionTrustStateUpdated`, `ResponseVerifiedByOrion` ;
  `state.yaml` `TR-A02a`, `TR-A11`, `trust.orion_gateway_trust_state` ;
  `interfaces.yaml` `IFC-02`, `IFC-02.c3`. À réexaminer par B15 et B16.
- D-55 : aucune entrée ne la cite ; mêmes entrées de vérification que D-42.
  À réexaminer par B15.
- Contrat, pour B61 : paire visée quand aucune n’a été acceptée (§13
  étape 7) ; profil sans état de confiance (§3.3) ; « `CA-PQ` épinglée » au
  singulier ; renégociation à l’activation dans `ROTATION-CERTIFICATS` §11.2
  étape 9.

### Textes de gouvernance

- `ETAT.md`, « Résultats à connaître avant de modéliser » : la ligne sur `ETAT-03` décrivait le code de `fced071d` ; mise à jour avec ce document.
- `AUD-08-gateway.md`, `AUD-08-orion.md`, `code-map-*.yaml` : constats à `fced071d`, conservés tels quels.
- `B46` (`EXP-01`, `EXP-02`, en cours) conçoit les protocoles de mesure du handshake : il part de la nouvelle base (référence prise après la pose côté gateway, valeurs brutes côté Orion, relecture dans le délai).

## 5. Restant à traiter

L'état à jour est dans [`corrections/fixes.yaml`](corrections/fixes.yaml) (`check_corrections.py` en donne le décompte). Au 2026-12-05 :

- **B60** (`FIX-01`, code) : D-37, D-41, D-42, décidés par le responsable (fiches `classe`) ; D-45, D-47, D-52, à classer.
- **B61** (`FIX-02`, contrat) : D-01 résiduel, D-05, D-08, D-10, D-12, D-16 à D-20, D-22, D-24, D-26, D-30, D-31, D-40, D-43, D-51, et les suites de contrat de D-32 (§13) et D-39 (§12.3), à classer.

Les propositions notées depuis l'hôte dans le registre (« Proposition (hôte, non relue) ») ne valent pas classement.

Chaque lot fusionné ajoute ses lignes au §2 et ses entrées au §4 (`python3 -I formal/governance/corrections/check_corrections.py --impacts D-xx`).
