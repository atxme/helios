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

**Portées sur `main` le 2026-12-23**, à la demande du responsable : toutes les
lignes « aucune (DEC-21) » de B60a, B60b et B61 ci-dessous sont livrées dans
Helios 6.8.0 / Orion 7.8.0 (`d3afc814`). Les commits sont repris par
`cherry-pick -x` ; les SHA cités sont ceux de la branche dédiée.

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
| D-01 (résiduel) | contrat | `2731f505`, `e7ba85a8` | aucune (DEC-21, fusion `42ab5f0e`) | B61. La séquence monotone attribuée par un *watcher* est remplacée par la comparaison de valeurs brutes : valeur strictement postérieure à une référence relevée à la pose, côté gateway (après l’acquittement) et côté Orion (voir D-56), le cas « référence absente » étant réglé par D-56. §11.2 étapes 3 et 6, §13 étapes 6 et 8, ligne du §22. Fichier : `docs/specification/NEGOCIATION-DE-CLE-V5.md`. | contrat : §11.2, §13, §22 |
| D-05, D-19, D-20, D-24 | contrat | `d970c571`, `14366832`, `2c55c227`, `f54e1f0a`, `e7ba85a8` | aucune (DEC-21, fusion `42ab5f0e`) | B61. D-05 : le commit incrémente la génération (§11.2 étape 6, aligné sur §11.1). D-19 : `preparing` commence à la réservation ; la restauration réécrit le PSK précédent que la pose ait eu lieu ou non. D-20 : état initial réel d’un pair à PSK statique (slot vide, PSK statique en cache) et fermeture par retour à l’état précédent. D-24 : rollback sur tout échec avant la signature, liste du §11.3 indicative. Fichier : `docs/specification/NEGOCIATION-DE-CLE-V5.md`. | contrat : §11.1, §11.2, §11.3, §12.2 |
| D-08 | code | `7bd34cb9`, `5e921481` | aucune (DEC-21, fusion `42ab5f0e`) | B61. La garde de rollback porte la génération réservée (retournée par `prepare`) et `abandon` ne rollbacke que si le slot porte encore cette génération et cette transaction ; fenêtre « génération non encore connue » : rollback limité à la transaction, argument d’unicité écrit dans le code. Le trait `NegotiationHandler::rollback` reçoit la génération. Fichiers : `crates/aether-key-negotiation/src/`, `crates/heliosd/src/key_negotiation/`. | `a_rollback_naming_another_generation_is_a_no_op`, `closing_an_unconfirmed_session_requests_rollback`, `a_rollback_given_the_generation_prepare_returned_restores_the_slot` |
| D-10 | contrat | `6f1abed3`, `ad81de57` | aucune (DEC-21, fusion `42ab5f0e`) | B61. Le challenge est consommé à la lecture de la première requête applicative, avant tout contrôle ; succès comme refus le détruisent. Règle 5 du §6.1, étape 4 du §13 réordonnée, ligne du §1. L’ADR-005 l. 816-819 (« à l’acceptation ») n’est pas modifié : signalé au responsable. | contrat : §1, §6.1, §13 |
| D-12 | code + contrat | `2d65138f`, `71dccb0d`, `95f92d19`, `7706a897` | aucune (DEC-21, fusion `42ab5f0e`) | B61. Décision du responsable (2026-12-18). La gateway relit la confiance du client (validité du certificat, révocation, épingles, ancres) au commit, juste avant les effets du commit et après l’attente de la preuve, et refuse si elle a changé ; rollback avec la génération réservée. La règle de confiance est partagée avec la vérification de la requête (`verify_client_certificate_trust`). Contrat : §3.3, §3.4, §11.2, §11.3. Limite : la révocation relue au commit n’est pas testée (aucun registre signé dans le banc). Fichiers : `crates/aether/src/`, `crates/heliosd/src/key_negotiation/`. | `a_client_certificate_that_expires_while_preparing_does_not_commit`, `a_client_whose_pinned_identity_changes_while_preparing_does_not_commit` |
| D-16 | code + contrat | `9cdf766b`, `5a524dce`, `ae1ad8ff` | aucune (DEC-21, fusion `42ab5f0e`) | B61. Après un rollback qui restaure un slot, l’échéance et la récupération dues sont appliquées tout de suite (règle `InstalledPsk::due_reclamation` partagée avec le sondage) ; un rollback dépassé par un nouveau commit ne change rien. Contrat : colonne « données » du §11.1 ramenée aux champs observables. Fichiers : `crates/heliosd/src/key_negotiation/`. | `a_rollback_restoring_an_expired_psk_clears_it_at_once`, `a_rollback_restoring_a_silent_peers_psk_reclaims_it_at_once`, `a_reclamation_check_for_a_superseded_restore_changes_nothing` |
| D-17 | code + contrat | `5eb23560`, `5547b146`, `17d91b10`, `8ec8657f`, `6ab5518f`, `82a9d2da`, `4b8bd098` | aucune (DEC-21, fusion `42ab5f0e`) | B61. Le slot d’un pair retiré par une publication de configuration est révoqué et son cache effacé avant que le pair réadmis soit servi (marque de retrait enregistrée à la publication, consommée par le règlement d’admission, conservée jusqu’à la fin de la révocation). Contrat : §11.1, garantie observable. Résidu : le plan de données peut recevoir un PSK d’une ancienne admission (écriture en attente d’accusé), voir D-57. Fichiers : `crates/heliosd/src/key_negotiation/`, `crates/heliosd/src/orchestrator/commands.rs`. | `a_readmission_after_a_published_removal_reuses_no_baseline`, `a_cancelled_revocation_keeps_its_retirement`, `the_sweep_settles_the_retirement_of_a_readmitted_peer`, `a_publication_retires_only_the_peers_it_drops` |
| D-18 | contrat | `8cb7b018` | aucune (DEC-21, fusion `42ab5f0e`) | B61. Sérialiseur couvrant au moins la clé du pair authentifié par TLS, au lieu de « par clé WireGuard ». §11.1, §13. | contrat : §11.1, §13 |
| D-26, D-30, D-31 | contrat | `26d4a78b`, `285554a6`, `e0447cfd`, `667b021d`, `68a8aa6a`, `e7ba85a8` | aucune (DEC-21, fusion `42ab5f0e`) | B61. D-26 : état fermé d’un rollback dont la restauration échoue (slot `preparing`, pair réservé, sortie par retrait, réadmission ou redémarrage), sans reprise automatique. D-30 : le repos est armé dès que l’installation est tentée. D-31 : délai de reprise de onze secondes au §11.4 (aligné sur §12.5). L’ADR-005 l. 377-378 (« deux secondes ») n’est pas modifié : signalé au responsable. | contrat : §4.5, §11.3, §11.4, préambule |
| D-40, D-51 | contrat | `26b80d6d`, `6ddfbfd6` | aucune (DEC-21, fusion `42ab5f0e`) | B61. D-40 : la copie du PSK est zéroïsée avant le démontage (§12.2, §20.1). D-51 : la libération d’un tunnel mort est une tentative bornée à deux secondes, sans repli vers le port public (§7.5, §12.2). | contrat : §7.5, §12.2, §20.1 |
| D-32 (suite), D-39 (suite), D-43 | contrat | `add0dbfa`, `d730fa0d`, `99ec6ce0`, `e7ba85a8` | aucune (DEC-21, fusion `42ab5f0e`) | B61. §13 : `Up` est annoncé après la fermeture QUIC. §12.3 : confirmation en échec après la preuve pendant un renouvellement (renvoi au §11.5, restauration désarmée à la preuve). §12.3 : la promotion d’identité échue est appliquée avant toute négociation, pré-WireGuard ou dans le tunnel (aussi dans `ROTATION-CERTIFICATS`). | contrat : §12.3, §13 (`ROTATION-CERTIFICATS` §12.3 pour D-43) |
| D-55 (suite), D-42 (suites) | contrat | `ed815262`, `9de3f1b7`, `42d0087a`, `e7ba85a8` | aucune (DEC-21, fusion `42ab5f0e`) | B61. D-55-contrat : exception écrite (décision du responsable, 2026-12-18) : le « jamais » du §3.3 vaut pour tout profil qui a un état de confiance ; un profil sans bloc de confiance est vérifié contre son épingle d’enrôlement et ne pivote pas. D-42-contrat : paire visée quand aucune n’a été acceptée (la suivante d’abord). D-42-contrat-ancres : « une ancre `CA-PQ` en vigueur (courante ou suivante) », avec sa provenance. | contrat : §3.3, §3.4, §13 |
| D-56 | code + contrat | `9b3593e0`, `208e772b`, `19c7dca0`, `b12dcbca`, `27e6b594`, `1d6371b0`, `22808aa7`, `fcd55d2f` | aucune (DEC-21, fusion `42ab5f0e`) | B61. Décision du responsable (2026-12-18). Orion distingue une référence inconnue d’un pair sans handshake : la référence est établie à la pose (`up` et `rekey_peer` enregistrent `Never` en recréant le pair avec le candidat, l’appelant la prend une fois), une référence inconnue fait échouer la preuve. La gateway ne change pas. Contrat : règle de l’état initial des deux côtés (§11.2, §13 étape 8). Chemins WireGuard-NT et noyau non exécutés sur cible. Fichiers : `crates/orion-core/src/backend/`. | `a_prior_handshake_on_an_up_interface_does_not_prove_the_pose`, `an_unknown_reference_fails_the_proof`, `the_wait_refuses_an_unknown_reference_whatever_the_handshake`, `a_first_connection_commits_on_the_candidate_handshake`, `a_dry_run_negotiation_confirms_its_pose`, `a_re_registration_records_a_never_reference` |
| D-62 | code + contrat | `1814ac45` (`main`), `ca553795` (branche dédiée) | Helios 6.7.17 | Un certificat client révoqué, retiré ou expiré au registre n’est plus admis par les épingles d’admission de `network.toml` : dès que le registre a une fiche pour la clé WireGuard, lui seul décide, à la résolution, à la préparation et au `release`. La fusion étend la règle à la relecture au commit (`client_trust_holds`, propre à la branche dédiée). Contrat : §3.3, `ROTATION-CERTIFICATS` §10.2. Fichiers : `crates/heliosd/src/key_negotiation/`. | huit tests de `tests/registry.rs`, dont `revocation_during_the_proof_wait_stops_the_commit_despite_admission_pins` |
| D-60 | contrat | `1c2d9f09`, `71548d0d` (`main`) | aucune (documentation seule) | Décision du responsable (2026-12-23). Le contrat décrit les octets réellement signés : clés WireGuard et empreintes en texte canonique préfixé par sa longueur dans le certificat PQ, la requête, la réponse, l’engagement statique et l’`info` HKDF ; en 32 octets décodés dans le `release` et l’enrôlement. Aucun octet servi ne change. ADR-005 l. 913-914 dit encore l’inverse : correction confiée à Fable par le responsable (2026-12-23). | contrat : §8, §9.1, §10 ; octets rejoués par [un essai jetable](corrections/reviews/D-60/vecteurs-octets.rs) |
| D-59 | contrat | `82ac3988`, `2da0fe65` (`main` `475c033c`) | aucune (contrat seul) | B62, `DEC-22`. §11.3 : après l’échec de l’écriture du PSK d’un candidat, l’orchestrateur remet le PSK de sa configuration en mémoire à la valeur d’avant la pose, puis la transaction réécrit le PSK précédent ; si cette restauration échoue aussi, la sortie de la connexion peut la redemander, et il n’y a pas de reprise automatique au-delà. `release`, échéance et récupération : le slot reste `committed`, nouvelle tentative à la période d’observation suivante. |
| D-67 | code | `4a56c2e4`, `c7ec4c60`, `01c2e05f` (`main` `475c033c`) | Helios 6.8.1 / Orion 7.8.1 | B62, `DEC-22`. La négociation refuse toute clé WireGuard qui n’est pas égale à son réencodage canonique (certificat PQ à l’émission, à la vérification et à l’empreinte, requête, réponse, `release`, engagement du PSK statique), avant de produire ou de vérifier les octets signés. `validate_key` reste tolérante hors négociation. Deux tests de vecteurs figent les octets signés (§8) et l’`info` du HKDF (§10.2) : le format sur le fil ne change pas. |
| D-75 | code (tests) | `cea2caf4` (`main` `475c033c`) | Orion 7.8.2 | B62, `DEC-22`. Six tests d’interaction longs du frontend Orion reçoivent un délai explicite de 20 s ; aucune assertion ni fichier de production modifié. Rend `scripts/regression.sh` utilisable comme porte sur une machine chargée. |
| D-57 (cas 1), D-72 (3) | code + contrat | `8bd6eb5b`, `ed6dc345`, `d06e255c`, `d2581933`, `b5b6fdf0`, `86434363` (`main` `475c033c`) | Helios 6.8.2 / Orion 7.8.3 | B62, `DEC-22`. Une demande de pose de PSK porte l’époque d’admission du pair, lue à la réservation du slot ou à la vérification d’admission du provisionnement ; l’orchestrateur avance l’époque à chaque retrait publié et refuse une pose d’époque périmée (échec fermé). §11.1 dit la règle. **La fiche D-57 reste `classe`** : le cas 2 (adoption des secrets d’exécution) et la publication unique qui retire et réadmet sont chez le responsable. D-72 (3) : le test de réadmission vérifie le PSK précédent, `retire_removed` est couvert. |
| D-57 (cas 2, identité) | code + contrat | `1c97a72b`, `a7a72924`, `e0eaacfc`, `63098536`, `ebdb295b`, `f9f075bb`, `e0424c91` (`main` `4d06395d`) | Helios 6.8.3 / Orion 7.8.4 | B62, `DEC-23` (2)(3). Chaque publication de configuration porte la copie des époques d’admission lue avec elle : les PSK qu’elle porte pour un pair retiré depuis sont écartés. Un changement d’épingle TLS ou PQ d’un pair vaut retrait puis réadmission (PSK, slot et génération remis à zéro). Une réservation dont l’identité a été résolue avant un retrait est refusée. §11.1 amendé. |
| D-65 (émission) | code + contrat | `5d791f90`, `15f639d1`, `d1508390`, `4d868bd8`, `3926e51d`, `2ffe891a`, `e0123651` (`main` `70b815b1`) | Helios 6.8.4 / Orion 7.8.5 | B62, `DEC-23` (4). Aucune feuille PQ n’est plus émise pour plus de 825 jours, antidatage de 300 s compris (moteur, `helios key-negotiation issue-client`, interface). Un renouvellement de gateway dont préparation et recouvrement atteignent la validité est refusé avant toute clé. La vérification est bornée depuis Helios 6.11.20 (ligne D-65 plus bas). |
| D-74 | code + documentation | `0ce905b2`, `e49ff2e7`, `c4a03909`, `9f6c66ef`, `b53f0c00`, `b78bef8f`, `d7e97c6f`, `8fa384bb`, `3df8175f`, `33d20f2d` (`main` `aedf2671`) | Helios 6.8.5 / Orion 7.8.6 | B62, `DEC-23` (1). Le kill-switch est posé avant toute étape de démarrage qui peut échouer ; un démarrage en échec laisse l’hôte fermé, interface WireGuard retirée. Le repli sur un `network.toml` refusé n’ouvre que ce que la validation normale accepte. Un verrou d’instance refuse un second `heliosd run` sans toucher au plan de données. |
| D-63 | code + contrat | `ee381c59`, `7af94dfb`, `af6f5fa2`, `259bcb2e`, `437d43ad`, `cd71bc11`, `e1cbbffc`, `de4b58f8`, `d0aa2af8` (`main` `aedf2671`) | Helios 6.8.6 | B62, `DEC-22`, après D-74. Un registre de certificats présent mais illisible arrête le démarrage au lieu de retomber sur les épingles de `network.toml` ; seul un chemin absent vaut registre absent. ROTATION-CERTIFICATS amendé. |
| D-58 | code + contrat | `28a7057f`, `7dd242fb`, `e75756a9`, `f6073b6c` (`main` `a254446c`) | Helios 6.8.8 | B62, `DEC-22`. Le silence d’un pair est le minimum de l’âge mural de son handshake et du temps monotone depuis le dernier changement observé : un saut d’horloge ne récupère plus le PSK d’un pair qui parle. §12.4 précisé. |
| D-68, D-69 | code + contrat | `96972efc`, `d3b68eaa`, `bc5a40fa`, `ae04f702`, `3f0ec9fd`, `cf3484be` (`main` `a254446c`) | Orion 7.8.7 | B62, `DEC-22`. Le reçu du PSK précédent n’est plus perdu si un changement de profil est annulé ; la libération est bornée à deux secondes, préparation comprise, et une tentative abandonnée ne poste jamais. §12.2 précisé. |
| D-79, D-80, D-82 | documentation + script de banc | `779073b4`, `cc8e1883`, `4c966d8e`, `e6b44bbd`, `82bcea1f`, `9c180008` (`main` `a254446c`) | aucune | B62. Le guide de déploiement dit que l’arrêt du service laisse le kill-switch ; `TESTING.md` interdit le répertoire cible partagé pour les tests de binaire ; la campagne sur cible refuse de tourner à côté d’un service `heliosd` qui n’est pas lu comme arrêté. |
| D-64, D-61 | code + contrat | `721191cb`, `be9cb72a`, `0ca1de8f`, `97be18d7`, `60a9dd8c`, `a244de72`, `67265102`, `4870cc90` (`main` `536a5687`) | Helios 6.8.9 / Orion 7.8.8 | B62, `DEC-22`. Après l’authentification, la gateway répond un `rejected` unique à tout refus qui répond par une trame, sans nommer la cause ; ses pannes internes sont journalisées. Le test de rejeu atteint la gateway. §5.3 et §13 mis d’accord. |
| D-72 (1) | code + contrat | `9d4718ab`, `601f5aa5`, `88ab3b67`, `86c274b0`, `1b845a5b` (`main` `536a5687`) | Helios 6.8.11 | B62, `DEC-22`. L’expiration d’un PSK restauré par rollback est appliquée dans la tâche d’écriture, même si le client coupe. §11.1 précisé. |
| D-71 (tests) | tests | `ecd9e68a`, `2f59752b`, `c724d845` (`main` `536a5687`) | Orion 7.8.9 | B62. Tests d’équivalence sur le magasin d’identité réel ; fiche ouverte jusqu’au premier passage de la CI Windows. |
| D-85, D-86 | script de banc + contrat | `84d3823f`, `cc5fb751`, `51900b76`, `e2469a00`, `0bba9c85` (`main` `9b32a15a`) | aucune | B62, `DEC-22`. La campagne sur cible sonde le service installé avant tout `pkill` et tout retrait de table. §13 étape 4 dit l’ordre réel des quinze contrôles ; §5.3, §6.2 et le diagramme alignés. |
| D-76 | code + contrat | `96eac8b7`, `f5309e89`, `d1eb9ce1`, `ab50c1fb`, `f10c5cb0`, `f0cbcc16`, `ec926881`, `a6db675a`, `a3b791db` (`main` `9b32a15a`) | Helios 6.8.12 | B62, `DEC-22`. La table scellée des PSK statiques est purgée d’un pair retiré à chaud ou dont une épingle existante est modifiée ; le démarrage ne purge rien. Reste chez le responsable : D-93. |
| D-87, D-84, D-83 | code + contrat | `e22482b5`, `925f4473`, `c411f425`, `20154c4c`, `8622bbb2`, `19b5e006`, `c45c5664`, `1c13f2d5`, `b1b46931` (`main` `9b32a15a`) | Helios 6.8.13 | B62, `DEC-22`. Durée de vie de 24 heures comptée à travers la veille (`CLOCK_BOOTTIME`, maximum avec l’horloge murale) ; un pair qui parle reste frais après un saut d’horloge ; une expiration n’est comptée qu’après effacement. |
| D-73, D-77 | code + contrat | `664d33f8`, `eab7f9ea`, `75018021`, `2c7fc829`, `e09160d5`, `faba8ba1`, `42d709f4`, `fe4549c9`, `78adca85`, `b3bb0b95`, `52d61dd8` (`main` `9b32a15a`) | Helios 6.8.14 / Orion 7.8.10 | B62, `DEC-22`. Après une restauration refusée la mémoire garde le PSK précédent ; un retour du fichier à la configuration en cours est publié derrière une publication en file, sans abaisser plancher ni épingles. |
| D-90 | contrat | `dd91f438` (`main` `2695fb53`) | aucune | B62, `DEC-22`. La validité du challenge court depuis l’acceptation du flux ; `expires_in_secs` est une borne haute. |
| D-94, D-95 | code + contrat | `a203a2ec`, `8b23076e`, `23f94bc3`, `f860151c`, `20e4c3ae`, `c2076509`, `d214d518`, `469865d0` (`main` `2695fb53`) | Helios 6.8.15 / Orion 7.8.11 | B62, `DEC-22`. Le commit qui relève un plancher n’écrit plus que ce plancher dans `network.toml` ; l’API réadopte et écrit sous une garde qui exclut ce commit. Un pair retiré ne revient plus par ce chemin. |
| D-91, D-93 (2) | code + contrat | `5b80073e`, `a72da599`, `a9bb4c36`, `88b709b2`, `04bd3e3e`, `e1ca188b`, `2d674b00`, `bb3ba4d7`, `8227c6b7`, `421a2185` (`main` `2695fb53`) | Helios 6.8.16 / Orion 7.8.12 | B62, `DEC-22`. Une publication périmée ne réécrit plus un PSK ; un PSK statique déjà tenu par le pair n’est pas reposé ; `409` de l’API pour un PSK plus ancien que le dernier fourni. **La fiche D-93 reste `escalade`** pour ses points (1) et (3). |
| D-92, D-97 | code | `95e93139`, `3c844e4e`, `cc1d0fe8`, `b3ba100a`, `391b964b`, `a677648a` (`main` `2695fb53`) | Helios 6.8.17 / Orion 7.8.13 | B62, `DEC-22`. `heliosd peer remove` ne peut plus être bloqué ; les erreurs de chargement TOML ne citent plus le fichier. |
| D-89 | code + contrat | `751ab589`, `dcc2e845`, `88c1e086`, `e4863861`, `1c1615d8`, `ac31078c` (`main` `6a45cdee`) | Helios 6.8.18 | B62, `DEC-22`. La console et l’outil lisent le verdict de fraîcheur du démon ; l’âge de slot affiché compte la veille. |
| D-88 | code + contrat | `d15624d5`, `b0815086`, `e837ba93`, `e7e50eb8`, `6a45cdee` (`main` `6a45cdee`) | Orion 7.8.14 | B62, `DEC-22`. L’âge du PSK côté Orion compte la veille sous Linux et Windows. |
| D-96, D-98, D-103, D-102, D-106 | code + contrat | `df8475b1`, `aa9d5848`, `499bbc90`, `d5f57678`, `b385cb34`, `6a15d56d`, `711c8dc9`, `7e5375f8`, `57b99d5d`, `75196168`, `6a98a3b0`, `646b1d6a`, `5c9139b5`, `608fbf4c`, `88a1b922`, `5ccbab0d`, `ec9a095b` (`main` `6a45cdee`) | Helios 6.8.20 / Orion 7.8.15 | B62, `DEC-22`. Verrous de fichier entre processus sur `network.toml` et la table scellée ; rotation d’identité qui garde la table lisible ; aucun pair posé sous clé nulle quand la table n’est pas lue ; §11.3 aligné. |
| D-100, D-101 | code | `f8b45c9d`, `e9b0a93c`, `3387fe7d`, `92dfe52e`, `e0de2f92`, `634dde73`, `aef34031`, `050fb8e3`, `842c969c`, `eab8714f`, `e2dc0a00`, `eb8348a5`, `33df2ce2`, `fb36fae0`, `57e0165e` (`main` `fdbebd87`) | Helios 6.8.23 / Orion 7.8.18 | B62, `DEC-22`. Plus aucune valeur refusée dans un message d’erreur ; `peer remove` échoue quand le démon refuse le fichier. |
| D-104, D-105, D-109 | code + contrat | `5afbbd40`, `4c3855ce`, `510a290b`, `c6464425`, `61a5078a`, `b0195b13`, `2741b859` (`main` `fdbebd87`) | Orion 7.8.18 | B62, `DEC-22`. Échéance du PSK appliquée par Orion dans tous les états ; avance d’un handshake bornée à 150 secondes ; §12.2 et §12.4 complétés. |
| D-71 | code (tests) | `ecd9e68a`, `2f59752b`, `c724d845` (`main` `536a5687`) | Orion 7.8.9 | B62. Tests du magasin d’identité exécutés sous Windows par la CI, d’après `docs/engineering/VTR.md` (VTR-22). |
| D-108 | code | `0ce9b633`, `e6d5d540`, `1bdd65be`, `1af1f8b9`, `f71348b2`, `bf7ff2d4`, `8f2ea97a`, `c4f3c785`, `5d29ad84`, `8cf57bc9`, `67a24137`, `95f304a4` (`main` `95f304a4`) | Helios 6.8.24 / Orion 7.8.19 | B62, `DEC-22`. Clés, adresse de tunnel et PSK statique mal formés refusés à la lecture ; le démon ne sort plus au rechargement ; `400` au lieu de `500`. |
| D-110, D-114 | code + contrat | `93c80f89`, `ae48d3fa`, `36b4a171`, `9da888e6`, `9d4fee91`, `106241fa`, `9ef7c7fb` (`main` `4c150d5d`) | Orion 7.8.20 | B62, `DEC-22`. Le PSK échu est retiré du pilote WireGuard d’Orion ; `up` n’est annoncé qu’après un commit vérifié ; §12.2 réécrit. |
| D-66, D-78, D-81 | code + contrat (responsable) | `402ad53f`, `2330d5d9`, `d400685e`, `beedd175` (`main` `e6029956`) | Helios 6.8.26 / Orion 7.8.21 | Corrigés par le responsable hors de la campagne le 2026-12-24. Feuille de gateway auto-signée refusée sous une ancre ; épingles contredites par le registre refusées ; modification de l’API refusée (`409`) après un autre changement. Relecture distincte à faire. |
| D-107 | code + contrat | `4d38e33d`, `5b3dc410`, `7d32de0e`, `3a9714e7`, `317168b1`, `a3321618`, `b761477f`, `8cc2eaa7`, `48b65406`, `8a6fc524`, `4e0dcdc2`, `1816fb8e`, `69d7611a`, `ddcf3b4b`, `5f487ed7`, `ed0277db` (`main` `a7041291`) | Helios 6.8.30 | B62, `DEC-22`. État « pair bloqué » publié ; un PSK de pair retiré au démarrage n’est plus scellé ; scripts sous verrou ; la clé du fichier ne remplace plus l’identité en service. |
| D-115, D-116 | code + contrat | `ec328956`, `d889bf1d`, `5798cced`, `78599db0`, `4faecc48`, `a74f80ee`, `f8f0bd52` (`main` `a7041291`) | Helios 6.8.30 / Orion 7.8.25 | B62, `DEC-22`. Orion accepte sans effet le rejeu d’une révocation identique ; Astra n’offre une révocation de poste qu’à ce poste. Côté gateway de D-115 : fiche D-123. |
| D-70 | code + contrat (responsable) | `0ca7f46c`, `6fe8c246` (`main` `2e326001`) | Helios 6.8.27 / Orion 7.8.22 | Corrigé par le responsable hors de la campagne le 2026-12-24. V5 §13 ne promet plus de cadence côté Orion ; 32 négociations par minute et 32 simultanées par adresse. Non relu par un relecteur distinct. |
| D-113 | code + contrat | `8c883c07`, `21529b84`, `ac3105af`, `9b5c01b7`, `88509010`, `c36ffdde` (`main` `ad203b51`) | Helios 6.8.31 | B62, `DEC-22`. Le commit qui relève le plancher exige dans `network.toml` les épingles sous lesquelles le pair a été authentifié ; §11.2 précisé. |
| D-120, D-121 | code + contrat | `95d89e74`, `702cb1b9`, `21a2a224`, `211f13dd`, `a79b9b5f`, `6d62b522`, `4c1e196a`, `5c75f05d`, `52a1a0f2`, `ad0fcf4a`, `892dd0b3`, `d4283cc8` (`main` `ad203b51`) | Orion 7.8.27 | B62, `DEC-22`. Orion n’annonce plus `up` sans commit vérifié après un échec et répare de lui-même un tunnel laissé sur un PSK non prouvé ; §11.4, §12.2, §12.5 réécrits. |
| D-124, D-128 | code + contrat | `fcecaef0`, `7d3db744`, `3474fdf2`, `f3eee021`, `b8a07bf1`, `328d00cf`, `7019a52d`, `d6e52f4f`, `7e6bd9d6` (`main` `66072580`) | Helios 6.8.33 / Orion 7.8.28 | B62, `DEC-22`. Une révocation déjà appliquée et resservie ne rejette plus le lot ; Astra n’offre plus une révocation invérifiable ; la gateway relaie une révocation de gateway aux postes à jour ; ROTATION §4.2, §8.1.1, §10.2 complétés. |
| D-117, D-118 | code + contrat | `cf8d607a`, `76d099c7`, `ef4cc855`, `d4a81836`, `40f09ba2`, `5f773a8a`, `c1b5bb51`, `14fbc3d2`, `3a027250`, `0f538a06`, `10432936`, `530aed13` (`main` `513f58f6`) | Helios 6.8.36 | B62, `DEC-22`. Les clés WireGuard sont comparées par leurs octets ; `POST /api/network` refuse une autre identité que celle en service ; §11.1 complété. |
| D-122, D-129 | code + contrat | `e72ea4b5`, `ef061aa3`, `923234c0`, `a45a74f0` (`main` `513f58f6`) | Helios 6.8.35 / Orion 7.8.30 | B62, `DEC-22`. Le journal netlink de la bibliothèque WireGuard, qui cite les clés à `trace`, est plafonné à `debug` ; essai et limite de démarrage pour le PSK statique. |
| D-135, D-137 | code + contrat | `2b54727c`, `054c344e`, `ba443b1d`, `894814f8`, `64fb8725`, `9292366f`, `df368d3b`, `28a0afd8`, `d6869ca2`, `9c901794`, `291008a2`, `34f149a1`, `318f8f1b` (`main` `01ce5f1f`) | Helios 6.8.37 / Orion 7.8.31 | B62, `DEC-22`. Une rotation d’autorité en préparation parvient aux postes à jour ; le relais vers Astra est borné à trois par poste et par minute ; ROTATION §8.1.1, §9.2, §9.4 complétés. |
| D-134, D-133, D-132 | code + contrat | `b54223d4`, `42e7603b`, `95073ac9`, `27c3450c`, `ca4eb845`, `63c61ae2`, `e6e856a5`, `f18c02b7`, `908537dc`, `88de48d1`, `0940905a`, `a2a3fed4`, `6be2a598`, `31081c45`, `a745bf6d` (`main` `5815a2ae`) | Orion 7.8.32 | B62, `DEC-22`. Un geste de l’utilisateur l’emporte sur la réparation automatique ; essais de réparation espacés ; PSK sans reçu retiré à échéance, y compris avec un certificat expiré ; §12.2 et §12.5 complétés. |
| D-140, D-141 | code + contrat | `2ddce229`, `cc31c510`, `8dbf2fee`, `a79d1f24`, `797a4848`, `76cc8627`, `e426e17c`, `bc0c735e` (`main` `803d82e2`) | Helios 6.8.39 | B62, `DEC-22`. Les mutations de l’API n’effacent plus du fichier une identité non scellée ; un pair bloqué par un PSK scellé hors forme est visible par l’API. |
| D-142, D-144 | code + contrat | `342974f3`, `19eea079`, `01ca54cb`, `f7e32775`, `a5b55fa0`, `ec556a17`, `fb3790c6`, `2a744e15`, `ce25adf5`, `759b055c`, `d3cea4f3`, `4d78cf57` (`main` `89185feb`) | Orion 7.8.34 | B62, `DEC-22`. Orion interroge sa gateway sur la confiance toutes les 6 heures pendant une session ; magasin de confiance sérialisé ; avis d’installation tardive à l’écran ; ROTATION §8.1.1 complété. |
| D-112, D-149 | code + contrat | `49f2cb70`, `5ed58dd4`, `18ff903e`, `c3fa1ba6`, `e01fa8b0`, `2fb36b44`, `2e178069`, `c096a74c`, `833537fc`, `fe52c7da`, `0e9ea077`, `1ab990ed` (`main` `45941063`) | Helios 6.9.0 | B62, `DEC-22`, décision du responsable du 2026-12-24 (ECA-39). Plafond strict du PSK `ml_kem` à 25 h et 120 Gio par le pare-feu ; restauration refusée reprise par la boucle ; §11.3 et §12.3 complétés. |
| D-145 | code + contrat | `4994c678`, `39f1f478` (`main` `c14a0e47`) | Orion 7.9.1 | B62, `DEC-22`. Un `up` qui échoue avant toute écriture dans le pilote laisse retirer l’ancien PSK échu ; §12.2 précisé. |
| D-150, D-151 | code + contrat | `2570a495`, `0174397c`, `c1e02fd9`, `5a77f7da`, `a3f03b36`, `de0dd806` (`main` `45fda8a3`) | Helios 6.9.2, Orion 7.9.2 | B62, `DEC-22`. Pendant une rotation de la feuille PQ de la gateway, le reçu de renouvellement nomme la feuille qui le signe et la suivante est acceptée à partir de `activation_at` ; ROTATION §3.2 et §7.3 précisés. |
| D-147, D-148 | code + contrat | `4e1584db`, `b846e4a1`, `b368a82f`, `e5814545`, `637f8a01`, `496f8fba`, `f2f209a7` (`main` `4df0f0bf`) | Helios 6.9.3 | B62, `DEC-22`. Deux révocations concurrentes par l’API ne remettent plus un pair retiré ; message de démarrage sans identité corrigé ; §11.2 complété. |
| D-154, D-155 | code + contrat | `62b23a61`, `59ecc40f`, `e7dd9c2c`, `df2ceb07`, `4901b5fe`, `69131f23`, `c55314d9`, `04bcca04`, `59ce3498`, `052dbf60` (`main` `b3cba032`) | Orion 7.9.3 | B62, `DEC-22`. Une déconnexion dont la suppression de l’interface échoue ne laisse plus le PSK sans suivi ; pas de réparation inutile après un `up` qui n’a rien posé ; §12.2 précisé. |
| D-156, D-157 | code + contrat | `14c4be84`, `84317239`, `20b57820`, `93132c77`, `81c5ccdd`, `60e16fa4`, `e0ecec5c`, `a5ce7e5d`, `7c303f12`, `bf5b3903` (`main` `a8f2e585`) | Helios 6.9.6 / Orion 7.9.5 | B62, `DEC-22`. Un renouvellement de certificat n’est plus bloqué par un candidat dont le bail est échu ; une validation renvoyée après une réponse perdue l’est à l’identique ; ROTATION §7.3 précisé. |
| D-158 | code + contrat | `df10da6c`, `cf10305c`, `2911849b`, `bc92fbb9`, `3b5de1de`, `ac186bb5`, `6cc64be3`, `edac9c69` (`main` `8fc557c5`) | Helios 6.9.8 / Orion 7.9.6 | B62, `DEC-22`. L’alerte de redémarrage ne disparaît plus après la promotion d’une feuille de gateway ; plus de fausse alerte de retour arrière ; ROTATION précisé. |
| D-123, D-126, D-130, D-138, D-143 | code + contrat (responsable) | `5b618f6f`, `b5a23019`, `0a09ed5c`, `7e8b2105` (`main` `c95cd7f2`) | Helios 6.10.1 / Orion 7.10.1 | Corrigés par le responsable hors de la campagne le 2026-12-25. Révocation répétée sans effet côté gateway ; version exigée par `POST /api/network` ; révocation dont l’époque saute suivie par Orion. Relecture distincte à faire. |
| D-136, D-139 | code + contrat | `734114a7`, `96e794b4`, `29fe8b15`, `6e3f16fb`, `d71ba0c3`, `b3a7658f`, `15cbdedb`, `13750640`, `d2945d1b`, `0051943e`, `44160905`, `665bd523`, `79ac4327` (`main` `9d92bcc0`) | Helios 6.10.2 / Orion 7.10.2 | B62, `DEC-22`, `DEC-25`. L’abandon d’une rotation de gateway consomme son époque, est gardé par Astra, servi aux postes et accepté par Orion sans la transition annulée ; ROTATION §6.3 précisé. |
| D-166, D-171 | code (essais pour D-171) | `a57535d5`, `af539f5e` (`main` `91e01a86`) | Helios 6.11.1 / Orion 7.11.0 | B62, `DEC-22`. La passe d’entretien de la gateway tente toutes ses étapes et remonte la première erreur ; essai instable de `xtask` stabilisé. Aucun effet pour un déploiement. |
| D-165, D-167 | code + contrat | `2ffd2c18`, `e091cd8a`, `225f7e77`, `27d2b48f`, `51e30c49` (`main` `6ba2eff1`) | Helios 6.11.2 / Orion 7.11.1 | B62, `DEC-22`. La gateway répond par un succès sans effet au rejeu identique d’un commit de certificat déjà pris (validation du poste après promotion ; relais de récupération dont la réponse s’est perdue) ; ROTATION §7.3 et §7.5 précisés. Aucun format ne change. |
| D-163, D-164 | code + contrat | `fc0c4646`, `829a6979`, `733a2d87`, `c4a30163`, `84a5d4ec`, `5b42adc5`, `2ec81af2`, `0291df41`, `1841ae2d`, `d08ecec6`, `ef18dc29`, `66ab7e8a`, `be31bb72`, `16924177`, `1c3f0d15`, `ab39accb` (`main` `167316bf`) | Helios 6.11.3 / Orion 7.11.2 | B62, `DEC-22`, `DEC-25`. Une récupération en échec définitif est retirée ; Orion garde sur disque la validation signée et la renvoie à l’identique après un redémarrage ; ROTATION §7.3 et §7.5 précisés. |
| D-168, D-169 | code + contrat | `157eb4fc`, `dc8c2916`, `994cae55`, `b5d63b25`, `d4678dd3`, `9f0ef5cc`, `8f3679c0`, `b5fbc1eb`, `dd2d93a4`, `461fab9a` (`main` `985f6c56`) | Helios 6.11.4 / Orion 7.11.3 | B62, `DEC-22`. Astra sert deux abandons à tour de rôle ; l’outil de l’opérateur ne dépose plus chez Astra un abandon que la gateway ne peut pas appliquer ; ROTATION §4.2, §6.3 précisés. Aucun format ne change. |
| D-159, D-160 | code | `c16c31d4`, `796a8a12`, `1966530d`, `9e482e3d` (`main` `78936e80`) | Helios 6.11.5 / Orion 7.11.4 | B62, `DEC-22`. Orion annonce une interface disparue sous un tunnel (« Exposé ») et la découvre sans attendre un rekey sous Linux ; le message d’une déconnexion en échec dit que le DNS peut être resté. Aucun format ne change. |
| D-172, D-173 | essais | `416c4cd2`, `4342c4cd` (`main` `d0417bb2`) | Helios 6.11.6 / Orion 7.11.4 | B62, `DEC-22`. Essai du chargement de l’identité candidate de la gateway ; scripts d’essai de `xtask` écrits par un processus fils. Aucun comportement livré ne change. Relectures : `corrections/reviews/B62-vague-30.md`. |
| D-174, D-175, D-176, D-177 | code + contrat | `8f385b20`, `8f57f7a5`, `cbb199c1`, `594f3e48`, `0fcd43c1`, `03ec6094`, `abbd009d`, `8f2e3657` (`main` `bd94c140`) | Helios 6.11.7 / Orion 7.11.5 | B62, `DEC-22`. Orion renvoie périodiquement un commit de renouvellement sans réponse ; Astra ne rend plus une panne locale en refus ; ROTATION §7.3 (seule sortie d’un renouvellement jamais confirmé) et §6.3 (phrase fausse de la vague 28 corrigée). Aucun format ne change. Relectures : `corrections/reviews/B62-vague-31.md`. |
| D-179 | code + contrat | `eb41a61d`, `8b1fcb72`, `13cdd9e8`, `4bd7e87b`, `bc43dabd` (`main` `d5829591`) | Helios 6.11.8 / Orion 7.11.5 | B62, `DEC-22`. Astra sert la révocation de l’identité de gateway avant son remplaçant, seul au tour suivant, et écarte une transition échue sans retenir le reste ; ROTATION §10.2 dit que la sortie d’urgence n’est pas prouvée de bout en bout. Aucun format ne change. À signaler au responsable : exigence manquante près de SRS-PKI-062 (`SRS.md` l. 389, `RTM.md` l. 393). Relectures : `corrections/reviews/B62-vague-32.md`. |
| D-180, D-181 | code + contrat | `498b209c`, `fabccc51`, `a5eaad96`, `6fab0619`, `d36fb678` (`main` `34322811`) | Helios 6.11.9 / Orion 7.11.6 | B62, `DEC-22`. Orion réessaie trois fois le remontage d’un tunnel dont l’interface a disparu puis invite à se reconnecter ; la zone de notification dit « poste exposé » ; NEGOCIATION §12.5 précisé, limite Windows écrite. Aucun format ne change. Relectures : `corrections/reviews/B62-vague-33.md`. |
| D-183, D-184 | code + contrat | `dd02cdef`, `8f27a310`, `41f09742`, `689d0c83` (`main` `2cd9aee2`) | Helios 6.11.10 / Orion 7.11.7 | B62, `DEC-22`. Orion redemande les mises à jour de confiance tout de suite après un lot appliqué (quatre fois au plus) ; ROTATION §8.1.1, §10.2, §7.3 précisés. Aucun format ne change. Relectures : `corrections/reviews/B62-vague-34.md`. |
| D-170 | code + contrat | `dd02cdef`, `44160905` (`main` `2cd9aee2`) | Helios 6.11.10 / Orion 7.11.7 | B62, `DEC-22`. Rien de nouveau : constaté le 28 décembre 2026 par lecture. La redemande immédiate vient de D-184, la limite d'un abandon signé sous une ancienne `CA-PQ` est écrite dans ROTATION §6.3 depuis D-139. |
| D-185 (part) | code + contrat | `96d3285b`, `c0f6685d`, `0f4e051a`, `6e596c87`, `0e372d96`, `f936aa51` (`main` `0caecfde`) | Helios 6.11.11 / Orion 7.11.7 | B62, `DEC-22`. Procédure d’urgence après révocation de l’identité de la gateway écrite au §10.2 ; message de `astra gateway-identity publish` ; essais côté gateway, dont deux qui fixent qu’une gateway non redémarrée négocie encore sous l’identité révoquée (D-189, question 32). La fiche reste ouverte : questions 31 et 32. Relectures : `corrections/reviews/B62-vague-35.md`. |
| D-152, D-153 | code + contrat | `663ce45d`, `2f43db9e`, `0e3cf0db`, `bb844b0a`, `eb12e73d` (`main` `3abb2ed1`) | Helios 6.11.13 / Orion 7.11.9 | B62, `DEC-22`. Gateway : un candidat `ml_kem` posé et non restauré est jugé au plafond du PSK en service ; un renouvellement non restauré est marqué dès 100 Gio. Orion : écritures d’identité sérialisées. NEGOCIATION §12.3 précisé. Aucun format ne change. Relectures : `corrections/reviews/B62-vague-36.md`. |
| D-178 | code + contrat | `d807d3b2`, `afc4bf02`, `675eee1b`, `044b881a`, `37cbe448`, `1f4d1dd0`, `75a63d4c`, `82f088ea`, `6d330bfe` (`main` `727defe8`) | Helios 6.11.14 / Orion 7.11.10 | B62, `DEC-22`. L’outil de l’opérateur rejoue aux mêmes octets un abandon, un renouvellement, un remplaçant ou une révocation de gateway qu’Astra détient déjà ; ROTATION §6.3 précisé (démon arrêté pour l’abandon à la main). Aucun format ne change. Relectures : `corrections/reviews/B62-vague-38.md`. |
| D-190 | code + contrat | `ff69dee4`, `50550e89`, `5e29a10a`, `70e16435`, `00d1fa77`, `1de33d8d` (`main` `586892bf`) | Helios 6.11.15 / Orion 7.11.11 | B62, `DEC-22`. Orion, Linux : pendant une pose sur l’adaptateur déjà monté, les préfixes du tunnel ne sortent plus par l’interface physique (seul le pair change, ou routes de garde). NEGOCIATION §11.4 écrit. Question 33 au responsable. Aucun format ne change. Relectures : `corrections/reviews/B62-vague-39.md`. |
| D-125, D-127, D-131, D-186 | code + contrat | 25 commits de `fix/formal-D-125`, de `a193be8c` à `9fa36cd8` (`main` `c831e1e0`) | Helios 6.11.16 / Orion 7.11.11 | B62, `DEC-22`, `DEC-26` (réponses 27 a, b, c). Gateway : demande périmée refusée après un changement d’uplink ; retrait appliqué malgré un refus du pare-feu ; pair contredit par le registre non admis, refus maintenu après redémarrage. **Format** : champ `pins_refused` de `certificates.json`, accepté par le responsable ; une version antérieure ne démarre pas sur un registre marqué. NEGOCIATION §11.1, §11.2 et ROTATION §7.3 écrits. Relectures : `corrections/reviews/B62-vague-40.md`. |
| D-182 | code + contrat | `e3498334`, `8b1b9ad7`, `1ffc5149` (`main` `bae8f009`) | Helios 6.11.17 / Orion 7.11.12 | B62, `DEC-22`, `DEC-26` (réponse 30). La gateway accepte après `activation_at` l’abandon d’une transition d’identité jamais publiée, et d’elle seule ; la mise en file pose `published`. ROTATION §6.3 changé. Aucun format ne change. Reste : D-195, question 34. Relectures : `corrections/reviews/B62-vague-41.md`. |
| D-187, D-188, D-191, D-192 | code + contrat | 11 commits de `fix/formal-D-188`, de `f2552212` à `ddf56618` (`main` `17b8f631`) | Helios 6.11.18 / Orion 7.11.13 | B62, `DEC-22`. Orion : redemande de confiance toutes les cinq minutes quand la gateway est révoquée sans remplaçant ; remontage depuis `Failed` ; tunnel complet écrit sans `/0` routé comme `/0` sous Linux ; essai d’annulation pendant la retenue. ROTATION §10.2 et NEGOCIATION §11.4 précisés. Aucun format ne change. Relectures : `corrections/reviews/B62-vague-42.md`. |
| D-193, D-194 | code + contrat | `8492cb2e`, `6a20eec9`, `a67e53f0`, `b0dd5288`, `947a2e6a`, `f8c8f452` (`main` `df5e812d`) | Helios 6.11.19 / Orion 7.11.14 | B62, `DEC-22`, `DEC-26` (27 b). Outil de l’opérateur : une décision de gateway échue n’est plus jetée à la lecture. Gateway : marque `pins_refused` posée au retrait d’un pair contredit par sa fiche ; rejeu d’un abandon qui nettoie le candidat. ROTATION §6.3 et NEGOCIATION §11.1 précisés. Aucun format nouveau (champ de D-127). Relectures : `corrections/reviews/B62-vague-43.md`. |
| D-196 (part), D-197 (part) | code + contrat | `51d51768`, `e8b644f9`, `8f3c021d` de `fix/formal-D-196` ; `dd64c136` à `cbe62961`, fusion `d2e54328`, réparation `f5bd6071` de `fix/formal-D-197` (`main` `2df45657`) | Helios 6.11.22 / Orion 7.11.16 | B62, `DEC-22`. Astra ne sert que la première des révocations de gateway de même effet. Orion : une famille couverte sans `/0` reçoit les résolveurs du tunnel et l’alerte IPv6. Réparation d’une erreur `clippy` du `main` `46f21d6f`. ROTATION §10.2 et NEGOCIATION §11.4 précisés. Aucun format ne change. Restes : question 35 ; partage couvrant la gateway. Relectures : `corrections/reviews/B62-vague-45.md`. |
| D-198 | code + contrat | `fdba3efb`, `247c694f`, `f5599520`, `a47b4d90` (`main`, ECA-63) | Helios 6.11.23 / Orion 7.11.17 | B62, `DEC-22`, `DEC-26` (réponse 32). Faite par la session hôte : confirmation avant la publication irréversible, ordre et délai de 24 heures dits, refus d’un opérateur non admis distingué de celui d’Astra. Le `network.toml` amputé reste un comportement voulu. ROTATION §10.2 et NEGOCIATION §11.1 précisés. De bout en bout à partir d’Helios 6.11.28 (ECA-67). Aucun format ne change. Classement : `corrections/reviews/B62-classement-24.md`. |
| D-199 | code | `8c3c57ad`, `7b637123` (commits directs, ECA-58, ECA-62) ; `04f04884`, `7cece268` (`fix/formal-D-199`, ECA-74) | Helios 6.11.30 / Orion 7.11.24 | B62, `DEC-22`. Constat F-01 de PROP-OBS (B17), fait par la session hôte : chaque refus de négociation nomme sa cause au journal, à la confirmation une ligne par cause, sans rien recopier de ce que le poste envoie. VTR-42. |
| D-200, D-201 | code (D-200 : code + contrat) | `7b637123`, commit direct sur `main` (ECA-62) | Helios 6.11.20 / Orion 7.11.15 | B62, `DEC-22`. Constats F-02 et F-03 de PROP-OBS (B17), faits par la session hôte : le budget de négociations est celui du pair ; un pair retiré juste avant la signature reçoit `rejected`. Seul NEGOCIATION §4.5 est précisé. Aucun format ne change. D-199 (F-01) reste `classe` : le cas (2). Classement : `corrections/reviews/B62-classement-24.md`. |
| D-202, D-203 | D-202 : code + contrat ; D-203 : contrat | `b4bc2474`, `d4303fd4` (`fix/formal-D-202`, ECA-76) | Helios 6.11.32 / Orion 7.11.26 | B62, `DEC-25`. Constats F-04 et F-05 de PROP-OBS (B17), faits par la session hôte : la réponse à un `release` ne dépend plus du slot ; le §7.5 décrit la gateway sans service. VTR-44. |
| D-204 | code + contrat | `573b1a38`, `8f6beb24` (`fix/formal-D-204`, ECA-77) | Helios 6.11.34 / Orion 7.11.28 | B62, `DEC-25`. Constat F-06 de PROP-OBS (B17), fait par la session hôte : la fermeture de la connexion rend la place dès la préparation et l'attente du handshake. VTR-45. |
| D-111, D-119 | code + contrat (D-119 : code) | `2c37d35b` (`fix/orion-traffic-during-connection`, `main` `4f446fe8`, ECA-37, ECA-43) | Helios 6.11.12 / Orion 7.11.8 | B62, décision du responsable du 2026-12-24, faites par lui sur `main` ; consignées `fusionne` le 2026-12-28. Orion retient le trafic avant la négociation et rend l'accès si la connexion demandée échoue ; la négociation sort hors du tunnel. Relecture : `corrections/reviews/B62-vague-37.md`, restes D-190 à D-192 fusionnés ; D-192 laisse D-197, encore `classe`. |
| D-65 (vérification), D-189, D-195 | code + contrat | `50d57866`, `7e918a00` (D-65, ECA-04) ; `d451d7b0`, `5e6cb7da` (D-189, ECA-57) ; `d451d7b0`, `49ef00b9`, `87a76d27` (D-195, ECA-55) | Helios 6.11.20 / Orion 7.11.15 | B62, `DEC-23`, réponses 32 et 34 du responsable, faites par lui sur `main` ; consignées `fusionne` le 2026-12-28. Relecture : `corrections/reviews/B62-vague-44.md`. |
| D-196 (fin) | code + contrat | `ce581f0c`, `cf247051`, `16f01c50`, `045edb8d` (ECA-67) | Helios 6.11.28 / Orion 7.11.22 | B62, réponse 35 du responsable, faite par lui sur `main` : Astra numérote la révocation de la gateway d'après le compteur de celle-ci, garde la première et la relaie. Relecture : `corrections/reviews/B62-vague-46.md` ; restes : D-205. |
| D-205, D-206 | D-205 : code + contrat ; D-206 : contrat | `65802628`, `c4acab60`, `1078d6df`, `f1be2d09`, `f0e8b021` (`fix/formal-D-205`, `main` `00b1b014`, ECA-80) | Helios 6.11.37 / Orion 7.11.29 | B62, `DEC-25`, faites par la session hôte. Astra signale un compteur de révocations inattendu avant la signature et ouvre, refuse la valeur maximale, ne dit appliquée qu'une révocation qui nomme la feuille TLS active, ne sert que la première à un numéro et ne cite plus un message illisible. D-206 : le responsable a accepté le 2026-12-29 de retirer de ROTATION §4.2 la promesse qu'Astra refuse toujours un saut, pour la seule révocation de la gateway. Aucun format ne change. Relecture : `corrections/reviews/B62-vague-47.md`. |
| D-197 (fin) | code + contrat | `4c9adc26`, `edd25265`, `918092f6` (`fix/orion-covered-gateway`, `main` `e4f34694`, ECA-81) | Helios 6.11.38 / Orion 7.11.30 | B62, faite par la session hôte. Sous Linux, une gateway dont l'adresse est prise dans le tunnel partagé n'est plus interrogée à travers lui : seules ses adresses restées dehors le sont, et sans aucune la connexion échoue en nommant le réseau. Aucun format ne change. Relecture : `corrections/reviews/B62-vague-48.md`. |
| D-185 (fin) | code + contrat | `4f6c2712`, `1b017c59`, `f95c6663`, `9d29aab5` (`test/gateway-emergency-exit`, `main` `ed22fc8d`, ECA-82, ECA-83) | Helios 6.11.40 / Orion 7.11.32 | B62, faite par la session hôte. La sortie d’urgence de la gateway est jouée de bout en bout (`scripts/emergency_exit_trial.py`, puce TPM et clés de sécurité simulées). `heliosd peer add` tire les empreintes des deux feuilles ; l’écran d’Orion montre l’identité active de l’état de confiance. Aucun format ne change. Relecture : `corrections/reviews/B62-vague-49.md`. |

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

### D-01, D-05, D-08, D-10, D-12, D-16 à D-20, D-24, D-26, D-30, D-31, D-40, D-43, D-51, D-56 (B61, `DEC-21`)

Intégrées à la branche dédiée par la fusion `42ab5f0e`, sans passer par `main`. Liste produite par `check_corrections.py --impacts` ; D-32-contrat, D-39-contrat, D-42-contrat, D-42-contrat-ancres et D-55-contrat reprennent les entrées de D-32, D-39, D-42 et D-55 (déjà listées plus haut) ; D-43 et D-56 n’ont aucune entrée qui les cite.

- D-01 : `gate.yaml` `AMB-01`, `rust_divergences[D-01,D-03,D-21,D-33,D-34]` ; `events.yaml` `HandshakeProofEvaluated`, `HandshakePublished`, `HandshakeReadByGateway`, `LIN-11` ; `state.yaml` `TR-W07`, `wg_gw.published_observation` ; `interfaces.yaml` `IFC-04`, `IFC-04.c1`, `IFC-04.c4` ; `hypotheses.yaml` `H-ETAT03-linux-ml_kem`, `H-ETAT03-linux-static_psk`, `HYP-18`.
- D-05 : `gate.yaml` `rust_divergences[D-05]` ; `events.yaml` `LIN-09`, `SlotCommittedLogically`, `SlotReserved` ; `state.yaml` `PRJ-13`, `TR-S04`, `gw.gen_peer_runtime`.
- D-08 : `events.yaml` `LIN-02`, `LIN-04`, `LIN-10`, `RollbackSkippedStale`, `StaleOperationRefused`, `TransactionIdRecorded` ; `state.yaml` `PRJ-07`, `TR-S01`, `TR-S06`, `gw.replay_cache`, `gw.slot_owner_tx`.
- D-10 : `gate.yaml` `FRA`, `rust_divergences[D-10]` ; `events.yaml` `ChallengeConsumed`, `LIN-01`, `RequestAccepted`, `RequestChecksPassed` ; `state.yaml` `PRJ-02`, `PRJ-13`, `TR-C05`, `gw.connection_challenge`.
- D-12 : `gate.yaml` `IMP-17` ; `events.yaml` `GatewayTrustStateRead`, `OrionTrustStateRead` ; `state.yaml` `TR-T04a`, `TR-T04b`, `trust.negotiation_snapshot`, `trust.orion_gateway_trust_state` ; `interfaces.yaml` `IFC-02`, `IFC-02.c3`.
- D-16 : `events.yaml` `DeferredRemovalAppliedAfterRollback`, `DeferredRemovalCancelledByCommit`, `LifetimeDeadlineReached`, `RemovalDeferredDuringPreparing`, `RuntimeSecretsAdopted` ; `state.yaml` `TR-S10`, `TR-S10b`, `TR-S11`, `TR-S11b`, `TR-S12`, `gw.deferred_removal`.
- D-17 : `gate.yaml` `CT-55`, `rust_divergences[D-17]` ; `events.yaml` `LIN-03`, `PeerRemovedFromDataPlane`, `SlotAdmissionReconciled`, `SlotRevoked` ; `state.yaml` `PRJ-13`, `TR-S13`, `TR-W05`, `wg_gw.peer_present`.
- D-18 : `events.yaml` `LIN-04`, `LIN-06`, `LIN-13`, `ReleaseApplied` ; `state.yaml` `PRJ-07`, `TR-S08` ; `interfaces.yaml` `IFC-11.c1`.
- D-19 : `events.yaml` `InstallCallIssued`, `LIN-02`, `RestoreCallIssued`, `SlotReserved` ; `state.yaml` `TR-S01`, `TR-S05`, `TR-S05a`, `gw.preparing_phase`, `gw.restore_data`.
- D-20 : `events.yaml` `GatewaySlotsClearedAtStartup`, `LIN-17` ; `state.yaml` `IS-3`, `TR-S00b`, `TR-S15`, `gw.slot_state`, `gw.static_psk_cache` ; `adversary.yaml` `ADV-IMP-04`, `ETAT-05`.
- D-24 : `gate.yaml` `CT-12` ; `events.yaml` `FloorPersistFailed`, `RollbackTriggered`, `TransactionTaskCancelled` ; `state.yaml` `TR-S05`.
- D-26 : `gate.yaml` `IMP-15`, `rust_divergences[D-26,D-27]` ; `events.yaml` `BackendSyncPeersFailed`, `InstallEffectApplied`, `LIN-10`, `LIN-12`, `RestoreAcknowledged`, `RestoreEffectApplied`, `RestoreFailed`, `TransactionTaskCancelled`, `VIE-08-A`, `VIE-08-I`, `VIE-08-S` ; `state.yaml` `PRJ-05`, `PRJ-13`, `TR-S05`, `TR-S05b`, `TR-S07`, `TR-W02`, `TR-W03`, `gw.cleanup_responsibility`, `wg_gw.effective_psk` ; `interfaces.yaml` `IFC-11`, `IFC-11.c7` ; `hypotheses.yaml` `HYP-06`.
- D-30 : `events.yaml` `RestPeriodStarted` ; `state.yaml` `TR-S02a`, `TR-S02b`, `TR-S05`, `gw.preparing_phase`, `gw.rest_until`.
- D-31 : `events.yaml` `NegotiationAttemptFailed`, `RetryScheduled` ; `state.yaml` `TR-A05`, `TR-A05b`, `orion.retry_state`.
- D-40 : `events.yaml` `OrionAdapterTornDown` ; `state.yaml` `TR-A08`, `TR-A08b`, `wg_orion.effective_psk`.
- D-51 : `events.yaml` `ReleaseRequestedByOrion` ; `state.yaml` `TR-A08`.
- D-12 : la confiance du client est relue au commit, en plus de la requête ; les entrées `IMP-17` et `IFC-02.c3` (vérification de la confiance) sont à relire sous cette règle. À réexaminer par B15.
- D-56 : aucune entrée ne la cite ; voir les entrées de la preuve de handshake de D-01 et de D-33 (`IFC-04`, `OrionPoseReferenceTaken`, `orion.pose_reference`). À réexaminer par B47, B48 et B15.
- À réexaminer par Fable : toutes les entrées ci-dessus, selon le batch qui les lit (B15, B16, B47, B48).

### D-62 (Codex sur `main`, `DEC-22`)

Aucune entrée du référentiel ne cite D-62. Sont à relire celles de D-12, qui portent la même lecture de confiance : `gate.yaml` `IMP-17` ; `events.yaml` `GatewayTrustStateRead` ; `state.yaml` `trust.negotiation_snapshot` ; `interfaces.yaml` `IFC-02`, `IFC-02.c3`. À réexaminer par B15.

### D-59, D-67, D-75, D-57 cas 1 (B62 sur `main`, `DEC-22`)

Aucune entrée du référentiel ne cite ces fiches (`check_corrections.py --impacts`). À recaler ou relire : `interfaces.yaml` `IFC-11.c6` (source du §11.3, D-59) ; les ancres Rust des lots `EXP-01` à `EXP-05` (déplacées par D-57 et D-67, recalage en cours) ; `PROP-IDE` `FIL-02`, `AUT-01-P20`, `AUT-01-P21` (le refus d’une clé non canonique existe maintenant, D-67) ; `EXP-03` et `EXP-05`, qui décrivent D-57 comme ouverte : le cas 1 est corrigé, le cas 2 ne l’est pas ; `state.yaml` et `events.yaml` pour l’époque d’admission portée par la demande de pose (nouvel argument à transmettre à `SPEC-EVENTS`).

Recalage des lots `EXP` fait le 2026-12-23 (`36470018`, `904b8cb9`) : ancres déplacées, six jugées à la main (l’appel `self.install(` porte maintenant l’époque d’admission ; `write_then_record` écrit dans une tâche détachée). **Prose restée fausse ou incomplète, à réviser par le batch qui reprend ces lots (B48), non réécrite** : `exp-05.yaml` `open_corrections` (« `install_peer_psk` n’a pas d’époque d’admission ») ; les mentions « un PSK d’une ancienne admission peut atteindre le pair réadmis » d’`exp-01` à `exp-05` (seuls le cas 2 et la publication unique restent) ; `gen_md_05.py`, qui cite une phrase du §11.3 supprimée par D-59 et « sans reprise automatique » ; les limites des générateurs qui disent le code identique à un ancien commit ; le refus d’une pose d’admission retirée (`install_peer_psk`), nouveau point de contrôle qu’aucun `code_path` ne cite ; les ancres d’`EXP-PLAN.md` et d’`exp-plan.yaml`, non contrôlées et non recalées. Les six résultats `EXP` sont `périmé`.

### D-57 cas 2 et identité, D-65 émission (B62 sur `main`, `DEC-23`)

Effets pour un déploiement : modifier à la main une épingle TLS ou PQ d’un pair dans
`network.toml` coupe désormais ce pair jusqu’à une nouvelle négociation ; la rotation par le
registre de certificats ne passe pas par les épingles et ne coupe pas. À l’enrôlement et à
l’amorçage, toute feuille est plus courte de 300 s que la durée saisie. Une durée saisie au-delà
de 825 jours est refusée. Aucune feuille déjà émise n’est refusée. À recaler : `EXP-05` (D-57
n’est plus ouverte), ancres Rust des lots EXP, propriétés d’identité de B15 qui citent le §3.4.

### D-74, D-63 (B62 sur `main`, `DEC-23`)

Effets pour un déploiement : `sudo heliosd run` à côté du service est refusé ; un démarrage en
échec laisse la table `inet helios` en place et l’accès d’administration réduit à ce qu’un
fichier valide aurait ouvert ; un registre de certificats corrompu empêche le démarrage (le
restaurer ou le retirer explicitement). À recaler : ancres Rust des lots EXP (`daemon.rs`,
orchestrateur), hypothèses et événements de démarrage du référentiel.

Recalage des lots EXP du 2026-12-23 (`48de7576`, `f069fc4a`) : ancres mécaniques seulement ;
`EXP-05` cite maintenant D-73 comme correction ouverte (règle E-27), à reprendre quand D-73
changera de statut. Prose laissée fausse, pour B48 : `exp-05/gen_md_05.py` l. 55-61 (« D-57
reste ouverte », « le backend restaure aussi son état ») ; « D-57 est ouverte » dans
`exp-01.yaml` et `exp-02.yaml` (PC-08), `exp-03.yaml` (MD-05, PC-07, S-07), `exp-04.yaml`
(PC-07), `exp-05.yaml` (G-09, PC-06, CR-08) ; les limites des générateurs qui nomment d’anciens
SHA ; aucun `code_path` ne cite le refus d’une pose à admission retirée ni
`orchestrator/startup.rs` ; ancres d’`EXP-PLAN` non contrôlées.

### D-58, D-68, D-69, D-79, D-80, D-82 (B62 sur `main`)

Effets pour un déploiement : un pair réellement parti peut être récupéré une vingtaine de
secondes plus tard qu’avant, et après une veille de la gateway au plus 300 s de marche plus tard.
Côté Orion, aucun changement de format ni d’API. La campagne sur cible exige un service arrêté.
`main` a aussi reçu du responsable l’outillage de livraison (`2a0afbfd`, `aef81fb4`), hors
campagne. À recaler : ancres Rust des lots EXP (`transaction.rs`, `protocol.rs`), `EXP-04` et
`EXP-12` (silence et horloge).

Recalage des lots EXP après D-58, D-68, D-69 (`28176bd6`, `56d8e495`) : ancres seulement ;
CP-07 d’`EXP-04` vise maintenant `.duration_since(last_handshake)` (mesure murale du silence).
Prose laissée fausse, pour B48 : `exp-04.yaml` CP-07 (`role`), BO-03, CI-01, CI-05 et S-06, qui
attendent qu’un saut d’horloge franchisse seul le seuil de récupération, ce que D-58 interdit ;
renvois « seuils : EXP-12 » et lignes d’`EXP-PLAN.md` sur la suspension et le recul d’horloge ;
prose de la libération côté Orion (D-68, D-69) non relue.

### D-64, D-61, D-72, D-71 (B62 sur `main`)

Effets pour un déploiement : un client Orion affiche « request was rejected » là où il affichait
« protocol message is invalid » ; même nombre d’essais, aucune bascule de gateway. Le motif réel
d’une panne se lit dans le journal de la gateway. À recaler : ancres Rust des lots EXP
(`server.rs`, `protocol.rs`, `transaction.rs`) et les propriétés de B15 qui citent `protocol`
après authentification (`PROP-FRA`).

### D-73, D-76, D-77, D-83 à D-87 (B62 sur `main`)

Effets pour un déploiement : aucun format sur le fil ni sur disque ne change. Un pair retiré
gateway en marche perd son entrée dans la table scellée des PSK statiques ; `heliosd peer remove`
annonce qu’il ne purge pas gateway arrêtée. Après une veille, un PSK de plus de 24 heures est
retiré même si l’horloge murale n’a pas suivi. `target_campaign.py run --dev` refuse de tourner à
côté d’un service `heliosd` actif. À recaler : ancres Rust des lots EXP (`transaction.rs`,
`observation.rs`, `commands.rs`, `reload.rs`, `data_plane.rs`) et la prose des lots EXP qui
décrit la fraîcheur du handshake sur l’horloge murale seule (D-83) ou l’ordre des contrôles du
§13 (D-86). Relectures : [`corrections/reviews/B62-vague-3.md`](corrections/reviews/B62-vague-3.md).

### D-90 à D-95, D-97 (B62 sur `main`)

Effets pour un déploiement : aucun format sur le fil ni sur disque ne change. L’API
d’administration répond `409` à un PSK statique que le pair a déjà tenu et qui n’est pas le
dernier fourni ; `heliosd peer add` et `peer remove` fonctionnent avec une identité en clair
héritée ; les erreurs de chargement d’un fichier TOML donnent la position et la clé, plus
l’extrait ; le commit qui relève un plancher et `peer remove` resérialisent `network.toml`.
À recaler : ancres Rust des lots EXP (`transaction.rs`, `commands.rs`, `data_plane.rs`,
`reload.rs`, `config.rs`), et les lots qui citent le §6.1 (`prop-fra`, `spec-state`,
`spec-events`), le §11.1, le §11.2 ou le §11.3. Relectures :
[`corrections/reviews/B62-vague-4.md`](corrections/reviews/B62-vague-4.md).

### D-88, D-89, D-96, D-98, D-102, D-103, D-106 (B62 sur `main`)

Effets pour un déploiement : aucun format sur le fil ne change, ni celui de la table scellée
ou de `network.toml`. Fichiers nouveaux à côté d’eux : `network.toml.lock`,
`static-psk.hvlt.lock` (jamais supprimés) et, le temps d’une rotation, `static-psk.hvlt.next`.
Une écriture attend le verrou 2 secondes au plus puis échoue, sauf la révocation, qui retire
le pair sans verrou et le signale (champ additif `warning` de l’API). Avec une table scellée
présente mais illisible, les pairs sans PSK sont posés sous une clé aléatoire : ils sont
coupés jusqu’à réparation ou jusqu’à ce qu’ils négocient. Un `preshared_key` resté dans le
fichier n’est plus retiré par l’API et l’emporte au redémarrage. `init-identity` refuse de
remplacer une identité quand une table existe qu’aucune identité n’ouvre. `/api/status`
gagne le champ facultatif `handshake_fresh`. À recaler : ancres Rust des lots EXP et les lots
qui citent les §11.1 à §11.3, §12.3 ou §12.4. Relectures :
[`corrections/reviews/B62-vague-5.md`](corrections/reviews/B62-vague-5.md).

### D-100, D-101, D-104, D-105, D-109 (B62 sur `main`)

Effets pour un déploiement : aucun format sur le fil ni sur disque ne change. Les messages
d’erreur de la configuration, de l’API d’administration, du pare-feu, des backends WireGuard
et de l’import de profil d’Orion donnent la position et le champ, plus la valeur refusée ;
codes HTTP inchangés. `heliosd peer remove` sort en erreur quand le démon en marche refuse le
fichier. Côté Orion, un PSK négocié expire à 24 heures ou au volume dans tous les états du
tunnel, et un handshake daté de plus de 150 secondes après l’horloge du poste n’est plus tenu
pour frais. `main` porte aussi, depuis le 2026-12-24, la documentation d’ingénierie du
responsable (`docs/engineering/`), dont `FORMAL-MAPPING.md` §8 transmet à la campagne les
écarts ECA-37 à ECA-43 (fiches D-111 à D-115) et deux corrections du catalogue (VIE-01,
VIE-09). À recaler : ancres Rust des lots EXP et les lots qui citent les §12.2 et §12.4.
Relectures : [`corrections/reviews/B62-vague-6.md`](corrections/reviews/B62-vague-6.md).

### D-108 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change. Un `network.toml` dont une clé publique de
pair, le `wg_address` ou un PSK statique n’a pas la forme que le plan de données accepte
(base64 de 32 octets ou 64 hexadécimaux pour les clés) est refusé à la lecture : au démarrage
il est traité par la reprise après démarrage refusé, à chaud la configuration en cours est
gardée et le démon ne sort plus. `POST /api/network` répond `400` au lieu de `500` à un corps
refusé. `heliosd peer remove` retire toujours l’entrée fautive ; tant qu’une autre reste, le
retrait n’est pas appliqué à chaud et la commande le dit. Deux cas qui tournaient avec un PSK
mal formé sont refusés : `--dev` et une passerelle sans identité ou sans `wg_address`.
`helios-wireguard` dépend désormais d’`aether`. Relectures :
[`corrections/reviews/B62-vague-7.md`](corrections/reviews/B62-vague-7.md).

### D-110, D-114 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; Orion seul. À l’échéance d’un PSK
négocié (24 heures ou volume), le tunnel tombe aussitôt au lieu du handshake suivant, puis
Orion renégocie ; l’adaptateur et les routes restent. Sous Linux en tunnel complet, la
renégociation ne sort pas du tunnel mort : il faut déconnecter puis reconnecter (limite
écrite au §12.2, fiche D-119 ; ce défaut existait après toute perte du tunnel). Pendant une
négociation, l’état reste `connecting` jusqu’au commit vérifié, même si un handshake est
déjà passé. À recaler : ancres Rust des lots EXP et les lots qui citent le §12.2 ou le
passage à `up` (§13). Relectures :
[`corrections/reviews/B62-vague-8.md`](corrections/reviews/B62-vague-8.md).

### D-113 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; gateway seule. Si `network.toml`
porte pour un pair d’autres épingles que celles en service (publication refusée, retrait
puis réadmission pas encore appliqués), le premier commit qui relèverait le plancher de ce
pair est refusé jusqu’à ce que le fichier et la configuration en service concordent ; les
renouvellements d’un pair déjà à son plancher ne lisent pas le fichier et ne sont pas
touchés. À recaler : ancres Rust des lots EXP et les lots qui citent le §11.2. Relectures :
[`corrections/reviews/B62-vague-10.md`](corrections/reviews/B62-vague-10.md).

### D-120, D-121 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; Orion seul. Après un échec qui laisse
dans le pilote un PSK que le reçu ne prouve plus, Orion affiche `connecting` et renégocie
de lui-même, dans la limite de trois essais ; budget épuisé, il reste en erreur jusqu’à une
reconnexion manuelle (fiche D-133). Une confirmation perdue ne rend plus `up` sans commit
vérifié. Sous Linux en tunnel complet, la réparation part dans le tunnel mort (fiche
D-119). À recaler : ancres Rust des lots EXP et les lots qui citent §11.4, §12.2, §12.5 ou
le passage à `up`. Relectures :
[`corrections/reviews/B62-vague-10.md`](corrections/reviews/B62-vague-10.md).

### D-124, D-128 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change sur le fil ni sur disque ; Orion,
Astra et gateway. Après une révocation de gateway, chaque connexion d’un poste à jour
provoque un relais vers Astra, au plus une fois par poste et par minute, et cela sans fin
(l’époque de révocation ne revient pas à zéro) ; si Astra ne répond pas, le poste reçoit
`503` et n’écrit qu’un avertissement, tunnel intact. Un poste qui n’a jamais vu la première
époque de révocation reçoit désormais la seconde et la refuse, sans écriture (D-130, en
attente du responsable). À recaler : ancres Rust des lots EXP et les lots qui citent
ROTATION §4.2, §8.1.1 ou §10.2. Relectures :
[`corrections/reviews/B62-vague-11.md`](corrections/reviews/B62-vague-11.md).

### D-117, D-118 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; gateway et outil `helios`. Trois
avertissements. (1) Avant la mise à jour, chercher dans `network.toml` des `public_key` en
hexadécimal ; pour chaque pair concerné, la récrire en base64, redonner son `preshared_key`
s’il en a un, redémarrer l’ancien démon (il scelle sous la forme base64), puis mettre à
jour : sans cela, un retour à un binaire antérieur peut poser le pair sans PSK. (2) Un même
pair déclaré sous deux écritures fait refuser le fichier : n’en garder qu’une avant la mise
à jour. (3) Un `preshared_key` blanc déjà scellé bloque désormais le pair : fournir un PSK
ou retirer puis réadmettre le pair. `POST /api/network` rend `409` quand le corps porte une
autre `wg_private_key` que l’identité en service ; la rotation passe par
`POST /api/gateway/wireguard-key`, ou sans TPM par le fichier puis un redémarrage. À
recaler : ancres Rust des lots EXP et les lots qui citent §11.1 ou la forme des clés.
Relectures : [`corrections/reviews/B62-vague-12.md`](corrections/reviews/B62-vague-12.md).

### D-122, D-129 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; gateway et Orion. `RUST_LOG=trace`
ne montre plus les lignes `trace` du seul module netlink de la bibliothèque WireGuard.
Relectures : [`corrections/reviews/B62-vague-12.md`](corrections/reviews/B62-vague-12.md).

### D-135, D-137 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; gateway seule pour le code. Pendant
la préparation d’une rotation d’autorité, chaque connexion d’un poste provoque un relais
vers Astra, au plus trois par poste et par minute ; au-delà, le poste reçoit la dernière
issue (`503` si Astra n’a pas répondu). Restent hors d’atteinte de la rotation : un poste
resté connecté pendant toute la préparation (D-142), un poste absent pendant toute la
préparation, le parc entier si la gateway installe la candidate à `activation_at` ou après,
et un poste dont le lot est rejeté par un saut d’époque de révocation (D-130). À recaler :
ancres Rust des lots EXP et les lots qui citent ROTATION §8.1.1, §9.2 ou §9.4. Relectures :
[`corrections/reviews/B62-vague-13.md`](corrections/reviews/B62-vague-13.md).

### D-134, D-133, D-132 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; Orion seul. Après un échec qui laisse
un PSK non prouvé, la réparation automatique tente aussitôt, puis après 1 minute, puis
après 2 minutes ; elle annonce le dernier essai, puis demande de se reconnecter. Une
connexion ou une déconnexion demandée par l’utilisateur annule la réparation en cours. Un
PSK arrivé à échéance est retiré du pilote même si le certificat épinglé du profil a
expiré ; se connecter et renouveler exigent toujours un certificat valide. À recaler :
ancres Rust des lots EXP et les lots qui citent §12.2 ou §12.5. Relectures :
[`corrections/reviews/B62-vague-14.md`](corrections/reviews/B62-vague-14.md).

### D-140, D-141 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; gateway seule. Avertissement : une
gateway sans coffre dont `network.toml` porte déjà `wg_private_key = ""` (mutation de l’API
faite avec une version antérieure) perdra son identité au prochain redémarrage, **y compris
celui de la mise à jour** ; cette version ne réécrit pas la clé. Avant de redémarrer,
vérifier que le journal de démarrage indique un chargement ou un scellement de l’identité
dans le coffre, ou que `network.toml` porte la clé ; sinon la remettre depuis une
sauvegarde. Un pair dont le PSK scellé n’a pas la forme d’un PSK apparaît `psk_blocked` et
n’est plus compté `post_quantum`. Relectures :
[`corrections/reviews/B62-vague-15.md`](corrections/reviews/B62-vague-15.md).

### D-142, D-144 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change, rien ne change sur le fil ; Orion seul.
Un poste resté connecté pendant la préparation d’une rotation la reçoit sans se reconnecter :
Orion interroge sa gateway à la connexion, puis environ toutes les 6 heures, avec des
reprises à 5, 15 et 60 minutes après une erreur. Chaque gateway reçoit donc une requête de
plus par poste connecté toutes les 6 heures. Restent hors d’atteinte : un poste absent ou
sans réponse pendant toute la préparation, une gateway qui installe à `activation_at` ou
après, un lot rejeté par un saut d’époque. À recaler : ancres Rust des lots EXP et les lots
qui citent ROTATION §8.1.1. Relectures :
[`corrections/reviews/B62-vague-16.md`](corrections/reviews/B62-vague-16.md).

### D-112, D-149 (B62 sur `main`)

Effets pour un déploiement : aucun format ni fichier de configuration ne change ; gateway
Linux seule ; version mineure (Helios 6.9.0). Un pair dont le PSK `ml_kem` atteint 25 heures
ou 120 Gio sans avoir pu être retiré voit tout son trafic de tunnel jeté par le pare-feu,
flux établis compris ; il apparaît `psk_blocked` et n’est plus compté `post_quantum` ; la
console et le journal le nomment. Le blocage cesse au retrait du PSK ou au commit d’un
nouveau ; la négociation par le port public reste ouverte. `/api/firewall` rend ces règles
en plus. Le blocage n’est pas persisté et ne tient que tant que `heliosd` fonctionne. Rien
n’a été vérifié sur un noyau réel : à essayer sur une gateway (VTP-SYS-04) avant de s’y
fier. Une restauration refusée par le plan de données est maintenant redemandée à chaque
période. Relectures :
[`corrections/reviews/B62-vague-17.md`](corrections/reviews/B62-vague-17.md).

### D-145 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; Orion seul ; rien de visible pour
l’utilisateur hors le retrait, à son échéance, d’un ancien PSK qui restait sans échéance
quand la connexion suivante échouait avant de toucher au pilote. Relecture :
[`corrections/reviews/B62-vague-18.md`](corrections/reviews/B62-vague-18.md).

### D-150, D-151 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; Astra inchangé. Avertissement : avant
la date `activation_at` d’une rotation de la feuille PQ d’une gateway, mettre à jour la
gateway ET les clients ; un Orion antérieur ne renouvelle pas son certificat tant qu’une
gateway redémarrée dans la fenêtre signe avec la feuille suivante. Après le `not_after` de
l’ancienne feuille, redémarrer `heliosd` (D-158) : une gateway non redémarrée signe encore
avec elle et ses reçus sont maintenant refusés. Relectures :
[`corrections/reviews/B62-vague-19.md`](corrections/reviews/B62-vague-19.md).

### D-147, D-148 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; gateway seule. Une révocation par
l’API n’est toujours ni refusée ni retardée au-delà de 2 secondes. Effet nouveau : quand
`network.toml` ne peut pas être appliqué à chaud, un pair ôté ou re-clé à la main dans le
fichier est coupé dès la première révocation passée par l’API. Les écritures faites par la
CLI, des scripts ou à la main restent hors de cette exclusion. Relectures :
[`corrections/reviews/B62-vague-20.md`](corrections/reviews/B62-vague-20.md).

### D-159, D-160 (B62 sur `main`)

Effets pour un déploiement : Orion seul. Quand l’interface du tunnel disparaît, l’écran
passe à « Exposé » au lieu de garder « Protégé », puis le tunnel est remonté ; un profil
classique reste « Exposé ». Sous Windows la disparition n’est pas découverte (D-181), et le
code propre à Windows n’a été ni compilé ni essayé. Lignes de `docs/engineering/` à relire
par le responsable : SRS-ORI-024 / SYS-12 et ECA-37 (trafic en clair entre la disparition et
le remontage), SyRS lignes 55 à 59 (« bloqué »), SDD-LIM-11. Relectures :
[`corrections/reviews/B62-vague-29.md`](corrections/reviews/B62-vague-29.md).

### D-168, D-169 (B62 sur `main`)

Effets pour un déploiement : l’abandon d’une rotation d’identité de gateway est refusé par
l’outil de l’opérateur quand la gateway ne répond pas ou à moins de 60 s de `activation_at`
(horloge de la gateway) ; le message dit que la transition n’est pas annulée. Consigne :
appliquer l’abandon bien avant `activation_at`. Rectification : la gateway ne promeut PAS une transition non publiée ; la phrase du §6.3
qui le dit, écrite par ce lot, est fausse et sera corrigée (D-177). Question 30 au
responsable : abandon tardif d’une transition jamais publiée. Lignes de `docs/engineering/` à relire par le responsable :
SRS-PKI-015 ; `ECARTS.md` et `FORMAL-MAPPING.md`, lignes ECA-45. Relectures :
[`corrections/reviews/B62-vague-28.md`](corrections/reviews/B62-vague-28.md).

### D-163, D-164 (B62 sur `main`)

Effets pour un déploiement : Orion écrit un fichier nouveau,
`trust-<domaine>-<empreinte>.commit.json`, à côté de `profiles.toml`
(`%ProgramData%\helios\orion\<SID>\` sous Windows, `~/.config/orion/` sous Linux), le temps
d’un renouvellement ou d’une récupération ; un Orion antérieur l’ignore. Orion n’adopte plus
un renouvellement que sur la réponse `204` de la gateway. Après une coupure pendant le
dépannage d’un certificat expiré, la reprise est automatique si Orion est rouvert dans les
5 minutes suivant la demande ; passé ce délai le poste peut rester à réinscrire. Le code
propre à Windows n’a été ni compilé ni essayé. Lignes de `docs/engineering/` à mettre à jour
par le responsable : `ECARTS.md` 33 et 73 (ECA-44), `FORMAL-MAPPING.md` 243 et 307,
`RTM.md` 343 (SRS-PKI-012). Relectures :
[`corrections/reviews/B62-vague-27.md`](corrections/reviews/B62-vague-27.md).

### D-136, D-139 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change. Mettre à jour Astra ET les postes
avant d’abandonner une rotation de gateway : un Orion antérieur refuse l’abandon (une
requête de confiance sur deux échoue chez lui tant que l’abandon est en attente, tunnel et
renouvellement intacts) et ne suit pas la rotation suivante. Appliquer toujours l’abandon
aussi sur la gateway, avant `activation_at` : sinon la rotation d’identité reste bloquée.
Revenir à un Astra antérieur fait oublier les abandons gardés. Lignes de `docs/engineering/`
à mettre à jour par le responsable : `ECARTS.md` 36 et 84 (ECA-45), `FORMAL-MAPPING.md`
240 et 303, `VTR.md` 120 et 131, `RTM.md` 371. Relectures :
[`corrections/reviews/B62-vague-24.md`](corrections/reviews/B62-vague-24.md).

### D-123, D-126, D-130, D-138, D-143 (responsable, sur `main`)

Corrigés par le responsable le 2026-12-25 (`main` `c95cd7f2`, Helios 6.10.1 / Orion 7.10.1),
hors de la campagne, avec ECA-53 et ECA-54. Effets pour un déploiement, d’après ses commits
et `docs/engineering/` : un script qui modifie le réseau par l’API doit lire avant d’écrire
(`POST /api/network` exige la version rendue par `GET`) ; la gateway refuse de démarrer si
un registre de certificats a déjà existé et a disparu. Relecture par un relecteur distinct
de la campagne : à faire. Résumé du responsable :
[`MISES-A-JOUR-MAIN-2026-12-25.md`](MISES-A-JOUR-MAIN-2026-12-25.md).

### D-158 (B62 sur `main`)

Effets pour un déploiement : aucun format ni champ ne change. Après une rotation de feuille
de gateway, une gateway non redémarrée affiche l’alerte `gateway_restart_due` (journal
toutes les 60 secondes, console web, écran gateway d’Orion) tant qu’elle sert une feuille
retirée : il faut redémarrer `heliosd`. Les consoles ne conseillent plus de redémarrer quand
le motif dit qu’un redémarrage serait refusé. Rien n’a tourné avec un TPM réel. Ligne de
`docs/engineering/` à mettre à jour par le responsable : `RTM.md` 515 (SRS-OPS-008).
Relectures : [`corrections/reviews/B62-vague-23.md`](corrections/reviews/B62-vague-23.md).

### D-156, D-157 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; Orion seul. Un poste dont les
renouvellements étaient bloqués par un candidat échu se débloque au renouvellement suivant,
sans intervention. Un poste dont la gateway a confirmé une génération à son insu (réponse
perdue puis redémarrage d’Orion) n’est pas réparé : fiche D-164. Rien n’a tourné de bout en
bout avec un Astra et une gateway réels. Relectures :
[`corrections/reviews/B62-vague-22.md`](corrections/reviews/B62-vague-22.md).

### D-154, D-155 (B62 sur `main`)

Effets pour un déploiement : aucun format ne change ; Orion seul. Quand la suppression de
l’interface échoue à la déconnexion, Orion n’annonce plus « déconnecté » : l’état est un
échec, l’écran affiche « Trafic bloqué » et offre de démonter l’adaptateur ou de se
reconnecter ; le PSK resté dans l’interface est remplacé par une clé aléatoire, avec reprise
toutes les 5 secondes. Le code propre à Windows et à macOS de ce lot n’a été ni compilé ni
essayé : à compiler et à essayer sur ces plateformes avant livraison. Relectures :
[`corrections/reviews/B62-vague-21.md`](corrections/reviews/B62-vague-21.md).

### D-93 (responsable, sur `main`)

Corrigé par le responsable le 2026-12-24 (`acb20d14`, `main` `b11ca307`, Helios 6.9.5),
hors de la campagne. Effets pour un déploiement, d’après son commit : `network.toml` porte
désormais un identifiant par admission, et la table scellée des PSK statiques lie chaque
entrée à son admission ; les tables de l’ancien format sont lues et liées au premier
démarrage ; un PSK scellé pour une autre admission n’est plus rendu au pair, qui est posé
sous une clé que personne ne détient. Format changé par décision du responsable. Relecture
par un relecteur distinct de la campagne : à faire.

### D-66, D-78, D-81 (responsable, sur `main`)

Corrections décidées et écrites par le responsable le 2026-12-24, reçues par la fusion de
`main` `e6029956`. Effets pour un déploiement, d’après ses commits et `docs/engineering/` :
`POST /api/network` et `POST /api/peers` peuvent répondre `409` (configuration ou fichier
changé depuis la construction de la requête ; épingles que le registre contredit) ;
`POST /api/peers/revoke` n’est jamais refusé pour cela ; un Orion qui tient une ancre `CA-PQ`
refuse une gateway dont le certificat est auto-signé. V5 §3.4, §11.1 et §11.2 et
ROTATION-CERTIFICATS ont changé. Les questions 13 et 14 de `PASSE.md` et sa question sur
D-66 sont closes par ces décisions. À recaler : les lots qui citent ces paragraphes, les cas
EXP-05 qui supposaient D-81 `escalade`, et les ancres Rust. Relecture par un relecteur
distinct : à faire.

### D-107, D-115, D-116, D-70 (B62 et responsable, sur `main`)

Effets pour un déploiement : aucun format ne change. `/api/status` gagne les champs
facultatifs `static_psk_table_unread` et `psk_blocked`. Sans identité scellée, une
`wg_private_key` changée à la main dans `network.toml` n’est plus prise à chaud : il faut
redémarrer, et le journal le dit. `scripts/network-bootstrap.sh` et
`scripts/key-negotiation-setup.sh` demandent `flock(1)` et échouent sans rien écrire si le
verrou reste pris deux secondes. Un poste ne reçoit plus la révocation d’un autre poste ; il
accepte sans effet une révocation qu’il a déjà appliquée. Par décision du responsable, une
adresse source peut ouvrir 32 négociations par minute (8 avant) et en tenir 32 à la fois ;
V5 §4.5 et §13 ont changé. À recaler : ancres Rust des lots EXP, l’hypothèse HC-07 et les
bornes qui en découlent, les lots qui citent les §11.1, §11.2 et §13. Relectures :
[`corrections/reviews/B62-vague-8.md`](corrections/reviews/B62-vague-8.md).

### D-199

- Aucune entrée du référentiel ne cite D-199 (`check_corrections.py --impacts`).
- `PROP-OBS` : F-01 corrigé en entier ; les cartes qui le citent décrivent le code de `4e66feec` et sont à réexaminer à `b18c185c`.

### D-196

- Un modèle où la gateway accepte un numéro de révocation tiré du compteur de décisions est faux : elle n'accepte que le suivant de son compteur de révocations.
- Astra tient ce compteur de la gateway elle-même : une gateway compromise peut mentir (D-205).

### D-205, D-206

- Aucune entrée du référentiel ne cite ces fiches (`check_corrections.py --impacts`).
- Un modèle où Astra refuse tout saut de révocation est faux pour la gateway : elle suit le compteur annoncé, le signale, et n'en refuse que la valeur maximale. Une gateway compromise peut donc faire signer un numéro trop haut, ou bloquer l'ouverture en annonçant trop bas ou rien (ROTATION §10.2).
- Pour une révocation de client, Astra et la gateway refusent toujours le saut.

### D-185

- Aucune entrée du référentiel ne cite cette fiche (`check_corrections.py --impacts`).
- L'essai est une observation sur une exécution, pas une preuve : il ne couvre ni les attentes de cinq minutes et de six heures, ni la reprise d'un parcours interrompu, ni une vraie puce TPM (ROTATION §10.2).
- `EXP-05` : cinq cas invalides citaient cette fiche comme fiche ouverte. Ils posent maintenant une fiche fictive, le temps du cas ; ce qu'ils vérifient ne change pas.

### D-197

- Aucune entrée du référentiel ne cite cette fiche (`check_corrections.py --impacts`).
- Sous Linux, un modèle où la négociation d'un tunnel partagé peut passer par ce tunnel est faux : seules les adresses de la gateway restées dehors sont interrogées (V5 §11.4).
- `EXP-01` à `EXP-04` : ancres recalées sur les lignes déplacées ; les étapes citées ne changent pas.

### D-170

- Aucun changement de code ni de contrat : les entrées recalées pour D-139 et D-184 suffisent.

### D-65, D-189, D-195

- `PROP-IDE`, écart (b) : la vérification borne maintenant la durée à 825 jours ; la carte décrit l'ancien code et est à réexaminer.
- Un modèle où une gateway révoquée cesse d'office de négocier serait faux : elle négocie jusqu'à son redémarrage ou jusqu'à la coupure par l'opérateur (réponse 32).

### D-111, D-119

- `EXP-01`, `EXP-02`, `EXP-03` : la retenue du trafic (`hold_traffic`) est portée dans les rôles, les étapes et les contre-épreuves (B63).
- La sortie hors tunnel de la négociation (D-119) n'est exercée que par un essai ignoré par défaut, joué à part sur le pilote du noyau (VTR-34) ; la régression ordinaire ne la couvre pas.
- La capture sous Windows reste à faire (VTP-SYS-12).

### D-204

- Aucune entrée du référentiel ne cite cette fiche (`check_corrections.py --impacts`).
- `PROP-OBS` : OBS-03-P08 réexaminée à `e53942de`.
- `EXP-05` : CP-06 réécrit ; le client d'essai garde sa connexion ouverte pendant les injections.

### D-202, D-203

- Aucune entrée du référentiel ne cite ces fiches (`check_corrections.py --impacts`).
- `PROP-OBS` : OBS-02-P03 et OBS-02-P04 réexaminées à `ce55dac4` ; la portée d'OBS-01-P06 est à restreindre à une gateway qui a un service de négociation.

### D-198, D-200, D-201

- Aucune entrée du référentiel ne cite ces fiches (`check_corrections.py --impacts`).
- `PROP-OBS` : OBS-03-P06 réexaminée à `0d737402` ; les cartes qui citent F-01 (D-199, part faite) ou F-03 décrivent le code de `4e66feec` et sont à réexaminer à la nouvelle révision.

### D-209

- `POST /api/network` et le fichier continuent de rétablir une clé retirée,
  voie de réparation de l'administrateur ; le §15.2 le dit.

### D-210

- `heliosd peer add` et `POST /api/peers` refusent une clé retirée sans
  réadmission demandée par son nom ; Orion ne la demande que si l'invitation
  l'autorise.
- Restent : `POST /api/network` et le fichier rétablissent la clé (D-209) ; une
  admission interrompue entre les deux écritures laisse une fiche.

### D-211

- La réponse signée ne lie pas toute la requête ; le §17.3 le dit et nomme les
  trois clés dont la fuite ensemble fait cesser la garantie.
- `AUT-01-P22` ne revendique plus `ADV-C-TLS-MLDSA`.

### D-212

- Un nonce entièrement nul est refusé à la réception (requête et réponse), comme
  l'identifiant et le challenge.
- Reste hors de cette fiche : les nonces de `POST /api/provision`.

### D-213

- `POST /api/provision` refuse aussi un nonce nul, à la réception côté gateway
  et côté Orion.

### D-214

- Une adresse IP n'est jamais un nom de gateway : refusée à la création d'une
  identité, et à une rotation qui change de nom. Une rotation qui garde le nom
  actuel reste admise. La réception est inchangée.

### Textes de gouvernance

- `ETAT.md`, « Résultats à connaître avant de modéliser » : la ligne sur `ETAT-03` décrivait le code de `fced071d` ; mise à jour avec ce document.
- `AUD-08-gateway.md`, `AUD-08-orion.md`, `code-map-*.yaml` : constats à `fced071d`, conservés tels quels.
- `B46` (`EXP-01`, `EXP-02`, en cours) conçoit les protocoles de mesure du handshake : il part de la nouvelle base (référence prise après la pose côté gateway, valeurs brutes côté Orion, relecture dans le délai).

## 5. Restant à traiter

L'état à jour est dans [`corrections/fixes.yaml`](corrections/fixes.yaml) (`check_corrections.py` en donne le décompte). Au 2026-12-19, après la clôture de B61 (complété le 2026-12-21 à la clôture de B47) :

- **B60** et **B61** sont faits : toutes les fiches de leurs batches sont `fusionne` (ou `clos` pour D-22, pas un écart), sauf celles de la liste ci-dessous. Aucun écart d'`AUD-08` ne reste à classer.
- **D-57** (`a_classer`, source [`checkpoints/B61.md`](checkpoints/B61.md)) : un PSK d'une ancienne admission peut rester posé au plan de données d'un pair retiré puis réadmis (résidu de D-17, relevé par la revue d'ensemble de B61). Fable le classe et le range dans un batch `FIX`.
- **D-58** (`a_classer`, source [`checkpoints/B47.md`](checkpoints/B47.md)) : un saut avant de l'horloge murale de la gateway fait retirer le PSK `ml_kem` d'un pair vivant dès que silence + saut ≥ 300 s (`due_reclamation`, par le récupérateur et par la restauration de D-16) ; Orion et la gateway lisent différemment un handshake daté dans le futur. Disponibilité seule. Fable le classe et le range dans un batch `FIX` ; cas d'essai `EXP-04` BO-03 / S-06, puis `EXP-12`.
- **D-59** (`a_classer`, source [`checkpoints/B47.md`](checkpoints/B47.md)) : le §11.3 (l. 1781-1782) et `IFC-11.c6` ne disent pas quel état le backend restaure quand l'écriture échoue ; le code ne rétablit que le PSK en mémoire, sans réécrire le plan de données (échec fermé). Correction proposée : contrat seul.
- **D-60** : réglée (contrat, §2). `formal-v5/B19` la porte encore `a_classer` : à sa fusion, garder la version de la branche dédiée.
- **D-67** (`a_classer`, source [revue de D-60](corrections/reviews/D-60/revue.md)) : clé WireGuard entourée d’espaces acceptée par `validate_key`, contre le §4.1.
- **D-61, D-63 à D-66** (`a_classer`, source [`checkpoints/B15.md`](checkpoints/B15.md)) : test de rejeu sans effet côté gateway ; registre illisible et repli sur `network.toml` ; réponse `protocol` après authentification ; 825 jours non vérifiés ; feuille auto-signée acceptée par Orion. L’option la plus sûre est proposée dans chaque fiche (`DEC-22`).
- **Dérives du référentiel sur `IFC-04.c7` et `IFC-04.c12`** (relevées par B46, confirmées par B47) : les clauses citent encore `sync_peers` alors que la pose et la restauration n'écrivent que le pair concerné (`configure_peer`, `320e328e`). Aucune fiche ne porte ce changement ; à corriger dans le référentiel formel au réexamen d'`IFC-04` (les deux clauses figurent déjà au §4 sous D-01, D-03 et D-33).
- **Mineurs reportés de B61** (listés dans [`checkpoints/B61.md`](checkpoints/B61.md), §5) : D-08 M-2 et M-4 ; D-17 M-3 ; D-16 M1, M2 et le reste de M3 ; D-12 M3 et M4 ; contrat : une ligne de 81 colonnes, « et pas plus tard » à lire « ni avant ni après » ; revue d'ensemble M-1 à M-3.
- **Signalé au responsable, non modifié** : ADR-005 l. 377-378 (« deux secondes », D-31) ; ADR-005 l. 816-819 (« à l'acceptation », D-10) ; la lecture de « touche un invariant » comme « modifie ou relâche » (arbitrage de méthode, pas de fiche).

Les propositions notées depuis l'hôte dans le registre (« Proposition (hôte, non relue) ») ne valent pas classement.

Chaque lot fusionné ajoute ses lignes au §2 et ses entrées au §4 (`python3 -I formal/governance/corrections/check_corrections.py --impacts D-xx`).
