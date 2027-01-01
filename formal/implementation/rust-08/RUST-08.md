---
task: RUST-08
batch: B40
repo_sha: 323e59cb
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 2e5d836a83e3c894145c2338956b8567b4633412}
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3ea7634f4e0cb48e5617b6421431aeffda1d4504}
  - {path: formal/specification/reference/spec-state/state.yaml, git_blob_or_sha256: 0227e8204060286d1f4e12cda267ee7be2467a8e}
  - {path: formal/specification/reference/spec-gate/spec-gate.yaml, git_blob_or_sha256: 65a6a932c5647198e0881002705f7a655187e000}
  - {path: formal/specification/audit/aud-08/code-map-gateway.yaml, git_blob_or_sha256: 4086c7d9184dc9702c2afeabf6bd43fb0ac0bf8a}
  - {path: formal/specification/audit/aud-08/code-map-orion.yaml, git_blob_or_sha256: d186dcae60e3d65a7be97898d24b7af4635850ad}
  - {path: crates/aether-key-negotiation/src/client.rs, git_blob_or_sha256: 014a93a5ca2491c50809b3633ff5b6cfe08a7deb}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: 8c363a7ddb661dba57bbb6935e58f8a99b35e845}
  - {path: crates/aether-key-negotiation/src/tests/connection_lifecycle.rs, git_blob_or_sha256: 9077e9c04ca055cfd66af723f7663508e47bf0c8}
  - {path: crates/aether-key-negotiation/src/tests/limits.rs, git_blob_or_sha256: d39b0c2107361dd75568d9585a6a69ceb5a4a206}
  - {path: crates/aether-key-negotiation/src/tests/rollback.rs, git_blob_or_sha256: b7a98fbebec84f9e521a13cb1f82c75bd0be4070}
  - {path: crates/aether-key-negotiation/src/tests/session_rules.rs, git_blob_or_sha256: efe08a94a30819185c8345eeab9cfb4a7ba0b386}
  - {path: crates/aether-key-negotiation/src/tests/transport.rs, git_blob_or_sha256: 5744405ab34de01cbb5be7dc830f5b31566c5746}
  - {path: crates/aether-key-negotiation/src/transaction.rs, git_blob_or_sha256: 04789cd3058a54f32e6658758b653779ae6edfcf}
  - {path: crates/aether/src/config.rs, git_blob_or_sha256: 352e6113bc3c79cf52bb42b08e5b3e62c0728db6}
  - {path: crates/aether/src/private_file.rs, git_blob_or_sha256: 86d282780917a002461f9640a994af45fcbbcf85}
  - {path: crates/aether/src/secret.rs, git_blob_or_sha256: 96025a30f35f6780acf7b81eb3efac0d072ccd06}
  - {path: crates/astra-operator/src/enrollment.rs, git_blob_or_sha256: e93ee54cf3038834f52f468cd8ba1b3fbd75b06c}
  - {path: crates/astra-operator/src/signing/enrollment.rs, git_blob_or_sha256: 0e986b960b82a3300dc7412433968ed207adbaf3}
  - {path: crates/astra-operator/src/signing/gateway.rs, git_blob_or_sha256: 4e6aaeadf8d27030e046cd3d838ee090afb03f59}
  - {path: crates/astra-operator/tests/enrollment.rs, git_blob_or_sha256: 2cdbe80b39b2256f856ae6213437a9f4c4a6c05b}
  - {path: crates/astra/src/registry/transitions.rs, git_blob_or_sha256: bc112c0f7b893f15ee81bc573ff706b9f66fe918}
  - {path: crates/helios-api/src/key_negotiation.rs, git_blob_or_sha256: 54e280f1687ab926b8a07678c6da8b61ea834c74}
  - {path: crates/helios-provisioning/src/admission.rs, git_blob_or_sha256: c53fdd0f180bb506dac7aeb98223563017ebdd2a}
  - {path: crates/helios-provisioning/src/certificates.rs, git_blob_or_sha256: c77cdf51e1876685c4bc6ab687ab55c8ee0d3035}
  - {path: crates/helios-provisioning/src/certificates/staging.rs, git_blob_or_sha256: f1f720714c882105e461600f60fb567eb877d3d6}
  - {path: crates/helios-provisioning/src/certificates/transitions.rs, git_blob_or_sha256: e0a79b061b5dd7571129b8e4b1dacfd61cc64f12}
  - {path: crates/helios-provisioning/src/certificates/trust.rs, git_blob_or_sha256: 097aab4210d71e220c3e5889b2b0eb8cb520ea72}
  - {path: crates/heliosd/src/commands/peer.rs, git_blob_or_sha256: 3677c2636aab5cdbe6dac874afe6264460142398}
  - {path: crates/heliosd/src/commands/trust.rs, git_blob_or_sha256: 23265319b1c1826eeb3d5d503015d1ca9dff9885}
  - {path: crates/heliosd/src/daemon.rs, git_blob_or_sha256: 1260902d80badd6072f54d44f0233db51672d23d}
  - {path: crates/heliosd/src/key_negotiation/identity.rs, git_blob_or_sha256: 45eaa2c92f3bae316eb7054ec49250191423a659}
  - {path: crates/heliosd/src/key_negotiation/mod.rs, git_blob_or_sha256: 32ddaed43c2f06393a695373d64640ca00941c75}
  - {path: crates/heliosd/src/key_negotiation/origin.rs, git_blob_or_sha256: 7dac9a4d025a7a3567b39f2faf410deec56f74e8}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: crates/heliosd/src/key_negotiation/server.rs, git_blob_or_sha256: e7caa792d400ee568bad8b2e2df249248ff2ccf6}
  - {path: crates/heliosd/src/key_negotiation/tests/admission_generation.rs, git_blob_or_sha256: 59ebd01f8107cd4dedda1c7d750668b7b4c2bfd5}
  - {path: crates/heliosd/src/key_negotiation/tests/generation_limits.rs, git_blob_or_sha256: 197426085aebf28d185569dccdb25bbfc37c884f}
  - {path: crates/heliosd/src/key_negotiation/tests/journal.rs, git_blob_or_sha256: 4463d5c693d16e1916b5ed8ae753fac10767b3a1}
  - {path: crates/heliosd/src/key_negotiation/tests/reclaimer.rs, git_blob_or_sha256: c1261d00df80a69220ed889025c39917bf15265d}
  - {path: crates/heliosd/src/key_negotiation/tests/renewal.rs, git_blob_or_sha256: 1662b0defbcbc3d16403ba88a3d0dcdab53532dd}
  - {path: crates/heliosd/src/key_negotiation/tests/transaction.rs, git_blob_or_sha256: 5b4a204bd1cb82e8ea26119e4e147ab97b9b82e2}
  - {path: crates/heliosd/src/key_negotiation/tests/transaction_cancellation.rs, git_blob_or_sha256: 0b151b1236a10306cd62bc7e23d8374e7e5ae9be}
  - {path: crates/heliosd/src/key_negotiation/tests/wiring.rs, git_blob_or_sha256: cfb51e9d8163d6f54fdb15016a9086df1fcb24a1}
  - {path: crates/heliosd/src/key_negotiation/transaction.rs, git_blob_or_sha256: eb4cdd7689395b48445a0c505cae32d41b9137a3}
  - {path: crates/heliosd/src/main.rs, git_blob_or_sha256: bed05119eaae3e0b17443e7d39617124e182f75a}
  - {path: crates/heliosd/src/orchestrator/commands.rs, git_blob_or_sha256: 94b2e450928af843c98371190fdd141cd9642052}
  - {path: crates/heliosd/src/orchestrator/data_plane.rs, git_blob_or_sha256: 6a8dd7022db80629272f29a61ec3060854c96b88}
  - {path: crates/heliosd/src/orchestrator/observation.rs, git_blob_or_sha256: fb6b2c86fdadbf0e875c5196f2e78e505e9c8767}
  - {path: crates/heliosd/src/orchestrator/reload.rs, git_blob_or_sha256: fb3d440766e754e64620eda719ac92d428758687}
  - {path: crates/heliosd/src/orchestrator/tests.rs, git_blob_or_sha256: 9986489687d5ba70aca625f9673f0aa93263c1a9}
  - {path: crates/heliosd/src/orchestrator/tests/lifecycle.rs, git_blob_or_sha256: 6026e38d256c13e4d4daecd0434f6834dc78a5dc}
  - {path: crates/heliosd/src/orchestrator/tests/publication.rs, git_blob_or_sha256: 53a6eb32ec23172098f810c2be6462385602973e}
  - {path: crates/orion-core/src/backend/controller.rs, git_blob_or_sha256: bb1fd4e9dfe1a7f37ec60cbf76d8cd2c49031718}
  - {path: crates/orion-core/src/backend/negotiation.rs, git_blob_or_sha256: 41b16a101c7fbc578d9d69c6a8896a3ad94cce8a}
  - {path: crates/orion-core/src/backend/negotiation/tests.rs, git_blob_or_sha256: 7d2bafa69112f5c0c8b5a7ece18fc9acccfc0184}
  - {path: crates/orion-core/src/backend/renewal.rs, git_blob_or_sha256: fbf4091080bd2c3850b46dbc8c2afb804a647dd4}
  - {path: crates/orion-core/src/backend/slot_renewal.rs, git_blob_or_sha256: c8018e5e12ddbfe743214848709f30eab9fc07a6}
  - {path: crates/orion-core/src/backend/tests.rs, git_blob_or_sha256: 018cf6739f72cb4c94a5d081d6a93f1ebba78e9d}
  - {path: crates/orion-core/src/backend/tests/failed_disconnect.rs, git_blob_or_sha256: 9bf61090f81f7f6e280d3a31cf1cc2f8e2172eff}
  - {path: crates/orion-core/src/backend/tests/failed_repair.rs, git_blob_or_sha256: 8bdff2260e6f55605373c83648ac7f96990ad3b3}
  - {path: crates/orion-core/src/backend/tests/orphaned_psk.rs, git_blob_or_sha256: 7e6a4b274bb8ccd07f9d950f6ee73674df04709c}
  - {path: crates/orion-core/src/backend/tests/promotion.rs, git_blob_or_sha256: 21f3766ce0bfadc2ab8e94055b301fa05d1da012}
  - {path: crates/orion-core/src/backend/tests/unproven_receipt.rs, git_blob_or_sha256: 20e6cb7ce4b3687dfd2cbda236c1887dfbbd15cd}
  - {path: crates/orion-core/src/backend/wireguard.rs, git_blob_or_sha256: 7b7123aef3185420408590c665bdee948de72f14}
  - {path: crates/orion-core/src/certificate_renewal/promotion.rs, git_blob_or_sha256: fc8ef500919207f823ba868f7c710f199e7fa743}
  - {path: crates/orion-core/src/enrollment.rs, git_blob_or_sha256: 5997467f4848095b836be01b2d9dad7d5cfa41e2}
  - {path: crates/orion-core/src/enrollment/tests.rs, git_blob_or_sha256: 692c0a770fd6c3c0393de831b5cfe520fa32a17d}
  - {path: crates/orion-core/src/key_negotiation.rs, git_blob_or_sha256: a86d4597f46863905c05157ffebb8960f2c379c4}
  - {path: crates/orion-core/src/key_negotiation/tests.rs, git_blob_or_sha256: 0f28b50b6613f18d9e203563ee5910e3907ea1bf}
  - {path: crates/orion-core/src/trust_update.rs, git_blob_or_sha256: 40254ff0dfec4b5fad98061afc6adfd87ab534e9}
  - {path: crates/orion-engine/src/service/connection.rs, git_blob_or_sha256: 564e1493bc8e3086530b2499f46e67911d57f9d3}
  - {path: crates/orion-engine/src/service/connection/tests.rs, git_blob_or_sha256: 4ac8bb05b9e398cc28eb93d4df8347b2c49cbd61}
  - {path: formal/implementation/rust-08/replay.py, git_blob_or_sha256: 6cf3daa4d556630ad67925dec6e2d91874ccf311}
tool:
  name: python3 + PyYAML ; cargo test
  version: "cargo 1.100.0"
command: python3 -B -I formal/implementation/rust-08/replay.py
bounds: tests nommés sur hôte WSL2, sans noyau WireGuard réel, TPM ni WireGuard-NT ; aucune trace d'exécution confrontée à un modèle
verdict: ouverte
limits: correspondance établie par lecture du code et par le nom des tests, dont le corps n'a été relu que pour les lignes « testée », souvent sur une doublure du plan de données ; les états sont un jugement du producteur, le rejeu n'en contrôle que la forme ; événements hors code non observés ; les tests réservés à Windows (création et import d'enrôlement) ne sont ni cités ni exécutés
reviewer: relecteur indépendant de B40, sur 3c03389f, un point bloquant sur les tests cités, corrigé ensuite ; contre-relecture de 323e59cb faite, sans point bloquant
artifacts: journaux non conservés ; la commande les régénère
---
# RUST-08 : correspondance des événements

Auteur : producteur de B40 (Claude Sonnet 5.6).

## Portée

La fiche rapproche chaque événement de `SPEC-EVENTS` (`events.yaml`) et chaque
transition de `SPEC-STATE` (`state.yaml`) du code à `repo_sha`, avec son point
d'observation et les tests rapprochés. Les cartes d'`AUD-08`, prises à une
révision antérieure, ont servi de point de départ ; les fonctions citées ici
sont celles du code actuel.

Chiffres : 156 événements, 104 transitions ; 89 « testée », 36 « lue », 4 « écart », 2 « absente », 25 « hors code » ; 111 sans ligne de journal citée.

## Verdict

Ouverte. Rien ne permet de rejouer une exécution du code comme une trace du
catalogue :

- le code n'émet aucun événement nommé. Le seul point d'observation est du texte
  libre de journal, que de nombreux événements n'ont pas, dont
  `RequestAccepted`, `SlotReserved`, `ChallengeIssued`, `CommitSigned` et
  `CommitSent` réussi ;
- une ligne de journal citée ne porte pas forcément l'identifiant de
  transaction ou la génération, et une même ligne sert à plusieurs événements ;
- le journal et le compteur de rollback ne distinguent pas une restauration
  faite d'un appel sans effet (`E3`) ;
- les événements du noyau, du stockage, de l'environnement et de l'adversaire
  n'ont pas de point de code ;
- le catalogue est écrit contre une version antérieure du contrat (`E1`, `E2`) ;
- `SPEC-EVENTS` est lui-même au verdict « ouverte ».

La correspondance n'établit ni la conformité du Rust ni un ordre entre
événements.

## Lire le tableau

Chemins : `A/` vaut `crates/aether/src/`, `AS/` vaut `crates/astra-operator/src/`, `API/` vaut `crates/helios-api/src/`, `D/` vaut `crates/heliosd/src/`, `E/` vaut `crates/orion-engine/src/`, `H/` vaut `crates/heliosd/src/key_negotiation/`, `N/` vaut `crates/aether-key-negotiation/src/`, `O/` vaut `crates/orion-core/src/`, `P/` vaut `crates/helios-provisioning/src/`, `R/` vaut `crates/astra/src/`. Un point
de code est `fichier:fonction`. La colonne « Journal » cite un fragment présent
dans l'un des fichiers cités ; « aucun » veut dire qu'aucune ligne de journal
n'est retenue comme observation de l'événement. Plusieurs fragments ne sont émis
que sur l'échec (`CommitSent`, `CommitStreamFinished`) : ils n'observent pas le
cas nominal. États :

| État | Sens |
| --- | --- |
| testée | point de code et au moins un test nommé qui passe |
| lue | point de code établi par lecture ; un test cité, s'il y en a, ne suffit pas à l'exercer |
| écart | le code, la définition du catalogue ou l'observation divergent ; voir « Écarts » |
| absente | le catalogue attend un point que le code n'a pas |
| hors code | l'événement se produit hors du dépôt (noyau, stockage, environnement, adversaire) ; le code cité est le plus proche |

## Événements

| Événement | Code | Journal | Tests | État | Écart |
| --- | --- | --- | --- | --- | --- |
| `EnrollmentInvitationIssued` | `AS/enrollment.rs:issue` | aucun | `an_invitation_is_recorded_before_it_is_returned` | testée | - |
| `OperatorAnchorPinned` | `O/enrollment.rs:prepare_request` | aucun | `an_invitation_signed_by_another_key_than_its_ca_is_refused` | lue | - |
| `EnrollmentRequestCreated` | `O/enrollment.rs:prepare_request`, `O/enrollment.rs:begin_enrollment` | aucun | aucun | lue | - |
| `EnrollmentRequestChecked` | `AS/enrollment.rs:consume`, `AS/signing/enrollment.rs:accept_request` | aucun | `accept_consumes_before_issuing` | testée | - |
| `InvitationMarkedConsumed` | `AS/enrollment.rs:consume` | aucun | `accept_consumes_before_issuing` | testée | - |
| `InvitationConsumeSyncReturned` | `AS/enrollment.rs:write`, `A/private_file.rs:write_private_atomic` | aucun | aucun | lue | - |
| `InvitationConsumeDurable` | aucun | aucun | aucun | hors code | - |
| `CertificatesIssued` | `AS/signing/enrollment.rs:accept_request`, `AS/enrollment.rs:record_issued` | aucun | `accepted_leaves_certify_the_request_keys` | testée | - |
| `PeerAdmitted` | `P/admission.rs:admit_with_key_negotiation` | aucun | `admission_binds_both_canonical_certificate_fingerprints` | testée | - |
| `EnrollmentDocumentIssued` | `AS/signing/enrollment.rs:sign_document` | aucun | `a_signed_document_verifies_under_ca_pq` | testée | - |
| `EnrollmentDocumentImported` | `O/enrollment.rs:complete_enrollment`, `O/enrollment.rs:match_document` | aucun | `a_v5_document_without_pending_request_is_an_unmatched_draft` | lue | - |
| `GatewayBootstrapRequestProduced` | `H/identity.rs:gateway_bootstrap_request` | aucun | aucun | lue | - |
| `GatewayLeafIssued` | `AS/signing/gateway.rs:issue_gateway_bootstrap_certificate` | aucun | aucun | lue | - |
| `TrustDomainInitialized` | `D/commands/trust.rs:init_trust_domain` | aucun | aucun | lue | - |
| `StaticPskConfigured` | `H/server.rs:start` | aucun | `a_committed_static_psk_is_configuration_not_an_owned_slot` | lue | - |
| `FloorLoweredLocally` | aucun | aucun | aucun | hors code | - |
| `QuicAddressValidated` | `N/server.rs:serve_with_source_limit` | «quic: retry refused for an already-validated peer» | `a_single_source_cannot_buy_unlimited_handshakes` | lue | - |
| `NegotiationPermitAcquired` | `N/server.rs:serve_with_source_limit` | aucun | `a_full_service_refuses_a_connection_until_one_ends` | testée | - |
| `NegotiationPermitReleased` | `N/server.rs:handle_connection` | aucun | `a_full_service_refuses_a_connection_until_one_ends` | testée | - |
| `ChannelAuthenticatedAtGateway` | `N/server.rs:handle_connection` | «quic: client handshake accepted» | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `ChannelAuthenticatedAtOrion` | `N/client.rs:open_with_challenge` | «quic: handshake complete, gateway certificate accepted» | `every_listed_gateway_root_can_authenticate_the_server_and_no_other` | testée | - |
| `TlsFingerprintResolved` | `N/server.rs:handle_connection`, `H/transaction.rs:registered_identity`, `H/protocol.rs:resolve_admitted_peer` | «quic: certificate signed by the client CA but not admitted for any peer» | `a_vip_belonging_to_another_peer_is_not_admitted` | testée | - |
| `ChallengeRequested` | `N/client.rs:open_with_challenge`, `N/server.rs:handle_connection` | aucun | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `ChallengeIssued` | `N/server.rs:handle_connection` | aucun | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `ChallengeVerifiedByOrion` | `N/client.rs:request_challenge` | «quic: the gateway announces an identity the profile does not pin» | `a_negotiation_ends_with_a_commit_and_a_closed_connection`, `a_gateway_announcing_another_identity_is_refused_before_signing` | testée | - |
| `ChallengeDestroyed` | `N/server.rs:handle_connection` | aucun | `a_challenge_used_too_late_is_refused` | lue | - |
| `RequestSent` | `N/client.rs:negotiate`, `O/key_negotiation.rs:send_request` | «key negotiation: dialing the gateway» | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `RequestReceived` | `N/server.rs:handle_connection` | aucun | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `RequestChecksPassed` | `H/protocol.rs:prepare` | aucun | `a_client_still_valid_at_the_commit_commits` | testée | - |
| `RequestRejected` | `N/server.rs:refuse`, `H/protocol.rs:prepare` | «key negotiation refused by the gateway» | `each_refused_preparation_names_the_peer_and_its_cause` | testée | - |
| `ChallengeConsumed` | `N/server.rs:consume_challenge` | aucun | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `RequestAccepted` | `H/protocol.rs:prepare` | aucun | `queued_preparation_obeys_the_latest_security_floor_before_reserving` | lue | - |
| `TransactionIdRecorded` | `H/protocol.rs:prepare` | aucun | `a_refused_replay_cannot_roll_back_the_reservation_it_replayed` | testée | - |
| `SlotReserved` | `H/protocol.rs:prepare` | aucun | `a_refused_replay_cannot_roll_back_the_reservation_it_replayed` | testée | - |
| `GenerationCounterExhausted` | `H/protocol.rs:prepare` | «key negotiation refused: peer generation is exhausted» | `prepare_at_max_minus_one_refuses_before_reserving_or_writing` | testée | - |
| `CandidateDerivedAtGateway` | `N/server.rs:prepare_key_material` | aucun | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | lue | - |
| `CandidateDerivedAtOrion` | `O/key_negotiation.rs:prepare_at` | aucun | `a_first_connection_commits_on_the_candidate_handshake` | lue | - |
| `GatewaySecretZeroized` | `A/secret.rs:drop` | aucun | aucun | lue | - |
| `OrionSecretZeroized` | `O/key_negotiation.rs:prepare_at`, `O/backend/controller.rs:poll_renewal` | aucun | `at_one_hundred_percent_the_psk_is_erased_and_renewals_stop` | lue | - |
| `ResponseSigned` | `H/protocol.rs:prepare` | aucun | `the_signed_response_keeps_the_requested_mode` | testée | - |
| `ResponseSent` | `N/server.rs:handle_connection` | aucun | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `ResponseVerifiedByOrion` | `O/key_negotiation.rs:prepare_at` | «key negotiation: gateway answered» | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | lue | - |
| `ReferenceObservationRead` | `H/transaction.rs:install_candidate` | «the data plane could not be read after posing the candidate PSK, so no commit could be proven» | `a_handshake_with_the_previous_psk_before_the_pose_is_not_proof`, `an_unreadable_data_plane_after_the_pose_rolls_the_candidate_back` | écart | E1 |
| `InstallCallIssued` | `H/transaction.rs:install` | aucun | `a_refused_replay_cannot_roll_back_the_reservation_it_replayed` | testée | - |
| `InstallEffectApplied` | `D/orchestrator/data_plane.rs:install_peer_psk` | aucun | `psk_installation_and_clearing_write_only_the_concerned_peer` | hors code | - |
| `InstallAcknowledged` | `H/transaction.rs:install`, `D/orchestrator/data_plane.rs:install_peer_psk` | «peer PSK slot {action}» | `provisioned_psk_is_applied_to_the_data_plane` | testée | - |
| `BackendSyncPeersFailed` | `D/orchestrator/data_plane.rs:install_peer_psk` | «could not install the PSK: {e}» | `data_plane_failure_rolls_back_the_in_memory_psk` | écart | E2 |
| `OrionPoseReferenceTaken` | `O/backend/negotiation.rs:pose_and_await_proof`, `O/backend/wireguard.rs:rekey_peer` | aucun | `a_re_registration_records_a_never_reference`, `an_unknown_reference_fails_the_proof` | testée | - |
| `OrionInstallCallIssued` | `O/backend/negotiation.rs:pose_and_await_proof` | aucun | `a_mount_cancelled_during_up_does_not_bring_the_previous_peer_back` | testée | - |
| `OrionProfileInstalled` | `O/backend/wireguard.rs:up` | aucun | `a_pose_made_in_part_still_asks_for_a_repair` | hors code | - |
| `OrionInstallReturned` | `O/backend/negotiation.rs:pose_and_await_proof` | aucun | `a_refused_pose_keeps_the_previous_psk_tracked` | testée | - |
| `OrionPeerSessionReset` | `O/backend/wireguard.rs:rekey_peer` | «pair réinscrit — session WireGuard réinitialisée» | `a_re_registered_peer_proves_only_a_handshake_after_the_rekey` | testée | - |
| `HandshakeStarted` | aucun | aucun | aucun | hors code | - |
| `HandshakeCompleted` | aucun | aucun | aucun | hors code | - |
| `HandshakePublished` | `D/orchestrator/observation.rs:spawn_handshake_poller` | aucun | aucun | hors code | - |
| `HandshakeReadByGateway` | `H/transaction.rs:observe_peer`, `H/protocol.rs:confirm_unless_departed` | «handshake proof read from the data plane» | `a_handshake_recorded_one_round_trip_late_is_proven_without_a_full_tick` | testée | - |
| `HandshakeReadByOrion` | `O/backend/negotiation.rs:wait_for_new_handshake`, `O/backend/wireguard.rs:last_handshake` | aucun | `only_a_handshake_later_than_the_reference_confirms_negotiation` | testée | - |
| `ConfirmationSent` | `O/key_negotiation.rs:confirm`, `N/client.rs:confirm` | «key negotiation: sending the confirmation over the QUIC session» | `a_negotiation_ends_with_a_commit_and_a_closed_connection`, `a_lost_confirmation_is_repaired_up_to_a_verified_commit` | testée | - |
| `ConfirmationReceived` | `N/server.rs:handle_connection` | aucun | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `ConfirmationAccepted` | `H/protocol.rs:confirm_unless_departed` | «confirmation refused: its signature is not the client's» | `a_commit_names_the_peer_the_mode_and_the_generation` | testée | - |
| `HandshakeProofEvaluated` | `H/protocol.rs:confirm_unless_departed` | «handshake proof read from the data plane» | `same_or_older_handshake_cannot_confirm_but_a_newer_one_can`, `a_confirmation_without_a_fresh_handshake_is_refused` | testée | - |
| `OrionHandshakeProofEvaluated` | `O/backend/negotiation.rs:wait_for_new_handshake` | aucun | `only_a_handshake_later_than_the_reference_confirms_negotiation`, `a_recent_handshake_from_before_the_pose_does_not_confirm` | testée | - |
| `FloorElevatedInMemory` | `H/transaction.rs:elevate_security_floor` | aucun | `committed_modes_only_raise_the_persistent_floor` | testée | - |
| `FloorWriteRequested` | `H/transaction.rs:raise_security_floor`, `A/config.rs:raise_peer_floor` | aucun | `a_raised_floor_edits_only_that_peer_in_the_file` | testée | - |
| `FloorSyncCallReturned` | `A/config.rs:write_document`, `A/private_file.rs:write_private_atomic` | aucun | aucun | lue | - |
| `FloorDurabilityEffective` | aucun | aucun | aucun | hors code | - |
| `FloorPersistFailed` | `H/transaction.rs:raise_security_floor` | «confirmation failed: the security floor cannot be persisted» | `a_floor_that_cannot_be_persisted_refuses_the_commit` | testée | - |
| `CommitSignatureFailed` | `H/protocol.rs:confirm_unless_departed` | «confirmation failed: the commit cannot be signed» | aucun | lue | - |
| `CommitSigned` | `H/protocol.rs:confirm_unless_departed` | aucun | `a_commit_names_the_peer_the_mode_and_the_generation` | testée | - |
| `RestorationDataDestroyed` | `H/protocol.rs:confirm_unless_departed` | aucun | `a_rollback_after_the_commit_leaves_the_slot_alone` | testée | - |
| `SlotCommittedLogically` | `H/protocol.rs:confirm_unless_departed` | «key negotiation committed: the floor is persisted and the slot is final» | `a_commit_names_the_peer_the_mode_and_the_generation` | testée | - |
| `CommitSent` | `N/server.rs:handle_connection` | «commit could not be sent; the slot stays armed and the client will renegotiate — this is not a rollback» | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | testée | - |
| `CommitStreamFinished` | `N/server.rs:drain_then_close` | «peer never acknowledged the final frame» | aucun | lue | - |
| `CommitReceivedByOrion` | `N/client.rs:confirm` | aucun | `a_signed_commit_for_another_transaction_or_challenge_is_refused` | testée | - |
| `CommitVerifiedByOrion` | `N/client.rs:confirm` | aucun | `a_negotiation_ends_with_a_commit_and_a_closed_connection`, `a_commit_that_does_not_verify_is_refused_before_the_hang_up` | testée | - |
| `OrionDeclaredUp` | `O/backend/negotiation.rs:negotiate_and_mount` | «négociation confirmée ({mode:?}) — un handshake WireGuard a réussi » | `a_lost_confirmation_is_repaired_up_to_a_verified_commit` | testée | - |
| `OrionReceiptStored` | `O/backend/controller.rs:posed`, `O/backend/negotiation.rs:negotiate_and_mount` | aucun | `a_lost_confirmation_is_repaired_up_to_a_verified_commit` | testée | - |
| `OrionFloorElevationDispatched` | `E/service/connection.rs:raise_key_negotiation_floor` | «unable to persist the raised key-negotiation floor» | `mlkem_observation_raises_a_static_floor_in_memory_and_in_the_vault` | testée | - |
| `QuicConnectionClosed` | `N/server.rs:drain_then_close`, `N/client.rs:confirm`, `N/server.rs:refuse` | aucun | `a_wrong_challenge_is_refused_then_the_connection_is_closed` (le test ne couvre que la fermeture après un refus, pas celle qui suit un commit) | testée | - |
| `OrionNegotiationStarted` | `O/backend/negotiation.rs:negotiate_and_mount` | «: ouverture vers {endpoint}» | `temporary_identity_failures_reach_every_attempt` | testée | - |
| `OrionNegotiationEnded` | `O/backend/negotiation.rs:negotiate_and_mount` | aucun | `a_failed_negotiation_releases_the_promotion` | testée | - |
| `NegotiationAttemptFailed` | `O/backend/negotiation.rs:negotiate_and_mount` | «key negotiation: attempt failed, nothing installed on the data plane» | `transient_identity_failures_use_the_bounded_negotiation_retries` | testée | - |
| `RetryScheduled` | `O/backend/negotiation.rs:negotiate_and_mount` | aucun | `temporary_identity_failures_reach_every_attempt` | testée | - |
| `AttemptBudgetExhausted` | `O/backend/controller.rs:renegotiate` | «renégociations n'ont pas rétabli le » | `the_repair_gives_up_after_its_budget_instead_of_looping` | testée | - |
| `AttemptBudgetRestored` | `O/backend/controller.rs:poll_handshake` | aucun | `a_successful_handshake_restores_the_repair_budget` | testée | - |
| `RenegotiationTriggered` | `O/backend/controller.rs:renegotiate`, `O/backend/controller.rs:poll_renewal` | «renégociation {attempt}/{STALE_RENEGOTIATIONS_ALLOWED} : {}{last}» | `a_stale_handshake_on_a_negotiated_tunnel_renegotiates_by_itself` | testée | - |
| `StaleHandshakeDetectedByOrion` | `O/backend/controller.rs:poll_handshake` | «aucun handshake WireGuard de moins de {} s : le tunnel ne transporte plus » | `a_stale_handshake_on_a_negotiated_tunnel_renegotiates_by_itself` | testée | - |
| `TransactionTaskCancelled` | `N/transaction.rs:drop` | «connection destroyed with a candidate PSK posed; rolling back out of band» | `a_destroyed_connection_still_rolls_its_candidate_back` | testée | - |
| `RollbackTriggered` | `N/transaction.rs:roll_back`, `H/protocol.rs:rollback` | «key negotiation rolled back: the peer's previous PSK slot is restored» | `unconfirmed_transaction_restores_the_previous_slot` | écart | E3 |
| `RollbackSkippedStale` | `H/transaction.rs:abandon` | «rollback ignored: the slot no longer holds the reserved generation» | `a_rollback_naming_another_generation_is_a_no_op`, `stale_rollback_cannot_undo_a_newer_preparation` | testée | E3 |
| `RestoreCallIssued` | `H/transaction.rs:abandon`, `H/transaction.rs:write_slot` | aucun | `a_cancelled_rollback_still_completes_once_the_backend_acknowledges` | testée | - |
| `RestoreEffectApplied` | `D/orchestrator/data_plane.rs:install_peer_psk` | aucun | `a_refused_restore_leaves_the_previous_psk_for_later_writes` | hors code | - |
| `RestoreAcknowledged` | `H/transaction.rs:write_slot` | aucun | `a_cancelled_rollback_still_completes_once_the_backend_acknowledges` | testée | - |
| `RestoreFailed` | `H/transaction.rs:abandon`, `H/transaction.rs:resume_refused_restores` | «key-negotiation rollback failed; peer remains fail-closed, the restore is asked again at the next poll» | `failed_restore_keeps_preparing_ownership_and_can_be_retried`, `a_refused_restore_is_resumed_once_the_data_plane_accepts_writes` | testée | - |
| `SlotRestoredLogically` | `H/transaction.rs:abandon` | aucun | `rolling_back_renewal_restores_the_committed_ml_kem_psk_and_owner` | testée | E3 |
| `RestPeriodStarted` | `H/transaction.rs:abandon` | aucun | `a_rolled_back_candidate_rests_the_peer` | testée | - |
| `InternalErrorEmitted` | `N/server.rs:handle_connection`, `N/server.rs:refuse` | «key negotiation failed in the gateway» | `an_internal_error_from_preparation_stays_internal` | testée | - |
| `TunnelConnectionClassified` | `H/origin.rs:classify`, `H/origin.rs:tunnel_renewal_allowed`, `H/protocol.rs:prepare` | «through the tunnel, only a committed ml_kem slot » | `an_in_tunnel_negotiation_cannot_post_a_first_psk`, `a_vip_belonging_to_another_peer_is_not_admitted` | testée | - |
| `OrionRollbackTriggered` | `O/backend/slot_renewal.rs:drop` | aucun | `a_renewal_without_a_handshake_puts_the_previous_psk_back` | testée | - |
| `OrionPreviousPskReinscribed` | `O/backend/slot_renewal.rs:drop` | «renouvellement non abouti : l'ancienne clé post-quantique est » | `a_renewal_cancelled_before_its_proof_puts_the_previous_psk_back` | hors code | - |
| `OrionRestoreFailed` | `O/backend/slot_renewal.rs:drop` | «renouvellement non abouti, et remise en place de l'ancienne clé » | `a_refused_restore_keeps_the_tunnel_from_being_announced_up` | testée | - |
| `OrionDisconnectRequested` | `O/backend/controller.rs:disconnect` | aucun | `a_disconnection_unmounts` | testée | - |
| `ReleaseRequestedByOrion` | `O/key_negotiation.rs:attempt_release`, `O/key_negotiation.rs:post_release` | aucun | `release_signs_the_installed_transaction_with_the_profile_identity` | testée | - |
| `ReleaseReceivedByGateway` | `API/key_negotiation.rs:release`, `H/protocol.rs:release` | aucun | `a_release_after_commit_clears_the_same_transaction` | testée | - |
| `ReleaseApplied` | `H/transaction.rs:release_owned_slot`, `H/protocol.rs:release` | «signed release accepted: clearing the PSK slot» | `a_release_after_commit_clears_the_same_transaction` | testée | - |
| `ReleaseNoOp` | `H/protocol.rs:release` | «release does not name the committed transaction that owns this peer's » | `a_release_arriving_during_preparation_touches_nothing` | testée | - |
| `ReleaseResponded` | `API/key_negotiation.rs:release` | aucun | `a_release_that_fails_to_clear_answers_as_a_no_op` | lue | - |
| `OrionReleaseOutcomeUnknown` | `O/backend/controller.rs:release_receipt` | «PSK release requested without confirmation (» | `a_failed_disconnection_withdraws_the_psk_of_its_receipt` | lue | - |
| `OrionAdapterTornDown` | `O/backend/wireguard.rs:down` | «interface {} démontée» | `a_disconnection_unmounts` | hors code | - |
| `SlotClearCallIssued` | `H/transaction.rs:clear_slot`, `H/transaction.rs:write_slot` | aucun | `a_failed_clear_leaves_the_slot_owned_rather_than_orphaned` | testée | - |
| `SlotClearEffectApplied` | `D/orchestrator/data_plane.rs:install_peer_psk` | aucun | `psk_installation_and_clearing_write_only_the_concerned_peer` | hors code | - |
| `SlotClearedLogically` | `H/transaction.rs:empty_slot`, `H/transaction.rs:journal_reclamation` | «reclaimed a negotiated PSK» | `cancellation_after_backend_clear_still_records_the_empty_slot` | testée | - |
| `LifetimeClockStarted` | `H/transaction.rs:install_candidate`, `H/protocol.rs:prepare` | aucun | `the_lifetime_counts_from_the_pose_and_through_a_suspension` | testée | - |
| `LifetimeDeadlineReached` | `H/transaction.rs:due_reclamation`, `H/transaction.rs:reclaimable` | aucun | `periodic_reclaimer_clears_a_committed_psk_at_the_volume_ceiling`, `the_wall_clock_alone_still_ends_the_lifetime` | testée | - |
| `AgingThresholdCrossed` | `H/transaction.rs:due_reclamation` | aucun | `real_silence_is_reclaimed_at_the_threshold` | testée | - |
| `RemovalDeferredDuringPreparing` | `H/transaction.rs:reclaimable` | aucun | `a_candidate_being_prepared_is_not_reclaimable` | absente | E4 |
| `DeferredRemovalCancelledByCommit` | aucun | aucun | aucun | absente | E4 |
| `DeferredRemovalAppliedAfterRollback` | `H/transaction.rs:apply` | aucun | `a_rollback_restoring_an_expired_psk_clears_it_at_once` | testée | E4 |
| `OrionPskExpired` | `O/backend/renewal.rs:expired`, `O/backend/controller.rs:poll_renewal` | aucun | `at_one_hundred_percent_the_psk_is_erased_and_renewals_stop` | testée | - |
| `PeerRemoveIssued` | `D/commands/peer.rs:peer_remove`, `P/admission.rs:revoke` | aucun | `revocation_removes_the_named_peer` | testée | - |
| `NetworkConfigReloaded` | `D/orchestrator/reload.rs:spawn_network_config_watcher` | aucun | `a_disk_reload_updates_the_live_peer_list_and_keeps_runtime_credentials` | testée | - |
| `NetworkConfigReloadFailed` | `D/orchestrator/reload.rs:spawn_network_config_watcher` | «network.toml changed but is unusable; keeping the running configuration» | `a_reload_rejected_by_wireguard_keeps_the_previous_config_and_takes_the_tunnel_down` | lue | - |
| `RuntimeSecretsAdopted` | `A/config.rs:adopt_runtime_secrets_from` | aucun | `a_disk_reload_updates_the_live_peer_list_and_keeps_runtime_credentials` | testée | - |
| `PeerRemovedFromDataPlane` | `D/orchestrator/commands.rs:handle_external_cmd` | aucun | `a_removal_is_applied_when_the_firewall_refuses_the_publication` | hors code | - |
| `SlotRevoked` | `H/transaction.rs:settle_admission`, `H/transaction.rs:settle_slot` | «peer no longer admitted or is being readmitted: its cached PSK baseline was discarded» | `the_sweep_revokes_a_committed_slot_and_its_static_baseline` | testée | - |
| `ProcessStopped` | aucun | aucun | aucun | hors code | - |
| `PowerLost` | aucun | aucun | aucun | hors code | - |
| `SnapshotRestored` | aucun | aucun | aucun | hors code | - |
| `ProcessStarted` | `D/daemon.rs:run` | aucun | `startup_waits_for_a_handshake_and_closing_commands_takes_the_tunnel_down` | hors code | - |
| `GatewaySlotsClearedAtStartup` | `H/server.rs:start` | aucun | aucun | lue | - |
| `StartupSyncPeersCalled` | `D/orchestrator/data_plane.rs:connect_with_ipv6` | aucun | `startup_records_the_static_psks_it_starts_with` | écart | E2 |
| `StartupSyncPeersEffectApplied` | aucun | aucun | aucun | hors code | - |
| `PersistedFloorLoaded` | `D/main.rs:main` | aucun | `a_floor_raise_does_not_bring_a_removed_peer_back_at_restart` | lue | - |
| `TrustTransitionDecided` | `R/registry/transitions.rs:publish_gateway_transition` | aucun | aucun | lue | E5 |
| `TrustTransitionPublished` | `P/certificates/transitions.rs:publish_gateway_transition` | aucun | aucun | lue | E5 |
| `OrionTrustStateUpdated` | `O/trust_update.rs:accept` | aucun | aucun | lue | E5 |
| `GatewayIdentityActivated` | `H/identity.rs:select_served_identity_slot`, `P/certificates/transitions.rs:promote_gateway_if_due` | aucun | `a_start_past_the_activation_of_an_unpublished_transition_keeps_the_identity` | lue | E5 |
| `OrionGenerationSwitched` | `O/certificate_renewal/promotion.rs:promote_local_identity_if_due` | aucun | aucun | lue | E5 |
| `ClientGenerationCommitted` | `P/certificates/staging.rs:commit` | aucun | aucun | lue | E5 |
| `ClientGenerationAdmissionActivated` | `P/certificates.rs:resolve_negotiation_identity` | aucun | aucun | lue | E5 |
| `CaLeafsActivated` | `P/certificates/trust.rs:install_client_tls_ca_transition` | aucun | aucun | lue | E5 |
| `TrustGenerationRetired` | `P/certificates/staging.rs:purge_expired` | aucun | aucun | lue | E5 |
| `TrustRevocationDecided` | `P/certificates/transitions.rs:revoke_gateway`, `P/certificates/staging.rs:revoke` | aucun | aucun | lue | E5 |
| `GatewayTrustStateRead` | `H/transaction.rs:registered_identity`, `H/protocol.rs:client_trust_holds` | aucun | `a_client_certificate_that_expires_while_preparing_does_not_commit` | testée | E5 |
| `OrionTrustStateRead` | `O/key_negotiation.rs:gateway_trust` | aucun | aucun | lue | E5 |
| `SecretDisclosed` | aucun | aucun | aucun | hors code | - |
| `SigningCapabilityGranted` | aucun | aucun | aucun | hors code | - |
| `LateDecryptionCapabilityGranted` | aucun | aucun | aucun | hors code | - |
| `NetworkDeliveryFault` | aucun | aucun | aucun | hors code | - |
| `AdversaryMessageInjected` | aucun | aucun | aucun | hors code | - |
| `ClockRead` | `H/mod.rs:unix_time_now` | aucun | `an_unreadable_clock_at_the_commit_is_an_internal_failure` | lue | - |
| `WallClockStepped` | aucun | aucun | `a_backward_wall_clock_jump_does_not_reclaim` | hors code | - |
| `HostSuspended` | aucun | aucun | `a_suspend_counts_toward_the_lifetime_without_the_wall_clock` | hors code | - |
| `TimerExpired` | `N/server.rs:handle_connection`, `N/transaction.rs:clamp` | aucun | `each_unusable_confirmation_names_its_cause` (délai de confirmation seul ; ni la durée absolue de la connexion ni la validité du challenge) | testée | - |
| `SlotAdmissionReconciled` | `H/transaction.rs:settle_admission`, `H/transaction.rs:revoke_unadmitted` | aucun | `periodic_reclaimer_revokes_a_peer_removed_from_admission` | testée | - |
| `StaleOperationRefused` | `H/transaction.rs:install_candidate`, `D/orchestrator/data_plane.rs:install_peer_psk` | «PSK request refused: the peer's admission was retired since it was decided» | `a_candidate_of_a_retired_admission_is_refused`, `a_rolled_back_preparation_cannot_install_its_candidate_late` | testée | - |

## Transitions

Chaque transition hérite de l'état de son événement déclencheur. Cela ne dit pas
que la garde et l'effet décrits par `SPEC-STATE` sont ceux du code.

| Transition | Événement | État |
| --- | --- | --- |
| TR-S00 | GatewaySlotsClearedAtStartup | lue |
| TR-S00b | GatewaySlotsClearedAtStartup | lue |
| TR-S00c | StaticPskConfigured | lue |
| TR-S01 | RequestAccepted | lue |
| TR-S01x | GenerationCounterExhausted | testée |
| TR-C03 | ChallengeIssued | testée |
| TR-C04 | ChallengeDestroyed | lue |
| TR-C05 | RequestRejected | testée |
| TR-R01 | QuicAddressValidated | lue |
| TR-R02 | NegotiationPermitAcquired | testée |
| TR-R03 | NegotiationPermitReleased | testée |
| TR-S02a | ReferenceObservationRead | écart |
| TR-S02b | InstallCallIssued | testée |
| TR-S03 | InstallAcknowledged | testée |
| TR-C01 | CommitSigned | testée |
| TR-C02 | RestorationDataDestroyed | testée |
| TR-S04 | SlotCommittedLogically | testée |
| TR-S05 | SlotRestoredLogically | testée |
| TR-S05a | RestoreCallIssued | testée |
| TR-S05b | RestoreAcknowledged | testée |
| TR-S06 | RollbackSkippedStale | testée |
| TR-S07 | RestoreFailed | testée |
| TR-S08 | ReleaseApplied | testée |
| TR-S09 | ReleaseNoOp | testée |
| TR-S10 | AgingThresholdCrossed | testée |
| TR-S10b | SlotClearedLogically | testée |
| TR-S11 | LifetimeDeadlineReached | testée |
| TR-S11b | SlotClearedLogically | testée |
| TR-S12 | RemovalDeferredDuringPreparing | absente |
| TR-S13 | SlotRevoked | testée |
| TR-S14 | PeerAdmitted | testée |
| TR-S15 | ProcessStarted | hors code |
| TR-S16 | NetworkConfigReloaded | testée |
| TR-W01 | InstallEffectApplied | hors code |
| TR-W02 | BackendSyncPeersFailed | écart |
| TR-W03 | RestoreEffectApplied | hors code |
| TR-W04 | SlotClearEffectApplied | hors code |
| TR-W05 | PeerRemovedFromDataPlane | hors code |
| TR-W06a | HandshakeStarted | hors code |
| TR-W06b | HandshakeCompleted | hors code |
| TR-OW02a | HandshakeStarted | hors code |
| TR-OW02b | HandshakeCompleted | hors code |
| TR-W07 | HandshakePublished | hors code |
| TR-OW03 | HandshakePublished | hors code |
| TR-W08 | StartupSyncPeersEffectApplied | hors code |
| TR-A01 | OrionNegotiationStarted | testée |
| TR-A02a | CandidateDerivedAtOrion | lue |
| TR-A02b | OrionPoseReferenceTaken | testée |
| TR-OW01 | OrionProfileInstalled | hors code |
| TR-OW05 | OrionInstallCallIssued | testée |
| TR-OW04 | OrionPeerSessionReset | testée |
| TR-A03 | ConfirmationSent | testée |
| TR-A04 | OrionDeclaredUp | testée |
| TR-A04b | OrionReceiptStored | testée |
| TR-A04c | AttemptBudgetRestored | testée |
| TR-A04d | OrionFloorElevationDispatched | testée |
| TR-A05 | NegotiationAttemptFailed | testée |
| TR-A05b | RetryScheduled | testée |
| TR-A06 | AttemptBudgetExhausted | testée |
| TR-A07 | RenegotiationTriggered | testée |
| TR-A12 | OrionNegotiationEnded | testée |
| TR-A13 | OrionSecretZeroized | lue |
| TR-A08 | OrionDisconnectRequested | testée |
| TR-A08b | OrionAdapterTornDown | hors code |
| TR-A09 | OrionRollbackTriggered | testée |
| TR-A10 | OrionPskExpired | testée |
| TR-A11 | OrionTrustStateUpdated | lue |
| TR-D01 | FloorElevatedInMemory | testée |
| TR-D02 | FloorWriteRequested | testée |
| TR-D03 | FloorSyncCallReturned | lue |
| TR-D04 | FloorDurabilityEffective | hors code |
| TR-D05a | ProcessStopped | hors code |
| TR-D05b | PowerLost | hors code |
| TR-D05c | SnapshotRestored | hors code |
| TR-D06 | FloorLoweredLocally | hors code |
| TR-D07a | InvitationMarkedConsumed | testée |
| TR-D07b | InvitationConsumeSyncReturned | lue |
| TR-D07c | InvitationConsumeDurable | hors code |
| TR-D08 | PeerAdmitted | testée |
| TR-D09 | PeerRemoveIssued | testée |
| TR-T01a | TrustTransitionDecided | lue |
| TR-T01b | TrustTransitionPublished | lue |
| TR-T02a | GatewayIdentityActivated | lue |
| TR-T02b | OrionGenerationSwitched | lue |
| TR-T02c | ClientGenerationCommitted | lue |
| TR-T02d | ClientGenerationAdmissionActivated | lue |
| TR-T02e | CaLeafsActivated | lue |
| TR-T03 | TrustGenerationRetired | lue |
| TR-T04a | GatewayTrustStateRead | testée |
| TR-T04b | OrionTrustStateRead | lue |
| TR-T05 | TrustRevocationDecided | lue |
| TR-E01 | EnrollmentRequestCreated | lue |
| TR-E01b | OperatorAnchorPinned | lue |
| TR-E01c | EnrollmentInvitationIssued | testée |
| TR-E02 | TrustDomainInitialized | lue |
| TR-E03 | EnrollmentDocumentImported | lue |
| TR-X01 | WallClockStepped | hors code |
| TR-X04 | TimerExpired | testée |
| TR-X05 | ClockRead | lue |
| TR-X03 | HostSuspended | hors code |
| TR-X02a | SecretDisclosed | hors code |
| TR-X02b | SigningCapabilityGranted | hors code |
| TR-X02c | LateDecryptionCapabilityGranted | hors code |
| TR-W09 | NetworkConfigReloaded | testée |

## Écarts

Aucun n'est corrigé ici ; aucun code ni contrat n'est modifié.

- `E1`, catalogue contre contrat. `ReferenceObservationRead` est placée par
  `SPEC-EVENTS` avant la dérivation et la signature. Le contrat actuel (§11.2
  et §13 étape 6) exige la lecture après l'acquittement de la pose ; le code
  suit le contrat (`H/transaction.rs`, `install_candidate`). Le catalogue a été
  établi sur un blob du contrat différent de celui épinglé ici. Les autres
  définitions d'instant n'ont pas été comparées une à une au contrat actuel.
- `E2`, catalogue contre contrat et code. Le catalogue nomme `sync_peers` pour
  l'échec d'écriture et pour le démarrage. La pose, la restauration et le retrait
  écrivent par `configure_peer`, comme le dit le §11.3 ; le démarrage passe par
  `up`. `BackendSyncPeersFailed` n'a donc pas de correspondant littéral pour une
  pose ou une restauration.
- `E3`, observation contre comportement, établi par lecture seule. `rollback`
  (`H/protocol.rs`) journalise « the peer's previous PSK slot is restored »
  avant d'appeler `abandon`, puis compte un `RolledBack` après, sans condition.
  La garde de connexion l'appelle aussi quand `prepare` a refusé avant toute
  réservation (`N/server.rs`, `handle_connection`). Quand `prepare` échoue
  après avoir réservé, il appelle lui-même `abandon` (`H/protocol.rs`,
  `prepare`) : la garde journalise alors une restauration que son propre appel
  n'a pas faite. Dans `abandon` (`H/transaction.rs`), la ligne « rollback
  ignored » ne couvre que l'écart de génération ; la branche sans effet, où le
  slot n'est plus `preparing` pour cette transaction et ce challenge, ne
  journalise rien. Le message du `Drop` de la garde (`N/transaction.rs`),
  « with a candidate PSK posed », a le même défaut : la garde est armée avant
  `prepare`. La ligne et le compteur de la console annoncent donc une
  restauration qui peut ne pas avoir eu lieu, y compris après une écriture
  refusée. `RollbackTriggered` et `SlotRestoredLogically` ne peuvent pas être
  distingués d'un appel sans effet. Aucun effet sur le slot n'est allégué.
- `E4`, catalogue contre contrat et code. Le catalogue décrit une échéance
  constatée pendant `preparing`, mémorisée comme événement différé. Aucun
  événement différé n'est mémorisé : `reclaimable` ignore le slot, et
  `RestoredSlotCheck` (`H/transaction.rs`) réévalue la règle après la
  restauration. `DeferredRemovalAppliedAfterRollback` est testée sous cette
  forme réévaluée ; `DeferredRemovalCancelledByCommit` n'a pas de point de
  code. L'équivalence des deux formes n'est pas établie.
- `E5`, réserve. Les événements de confiance sont rattachés à une fonction par
  son nom et sa signature, sans lecture complète de la rotation ; le catalogue
  les dit eux-mêmes ouverts (Q-07). Ils restent « lue » au plus, sauf
  `GatewayTrustStateRead`.

## Rejouer

`python3 -B -I formal/implementation/rust-08/replay.py` refuse une entrée qui a
changé, un événement sans ligne unique, une transition absente, une fonction ou
un fragment de journal introuvable, un test cité qui n'a pas tourné ou pas
réussi, et des chiffres différents du recalcul. `--static` ne lance aucun test.
