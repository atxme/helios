---
task: TAM-FRA-02
batch: B21
repo_sha: fc6a4ffc
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-fra/prop-fra.yaml, git_blob_or_sha256: 4cdc8bf6c008f587a1baecf1525b8df7dcb24f0a}
  - {path: formal/models/tamarin/tam-fra-02/challenge.spthy, git_blob_or_sha256: 9c46354323fb432ab62dd5fb2421ada9eb672396}
  - {path: formal/models/tamarin/tam-fra-02/check_challenge.py, git_blob_or_sha256: 72c36c6a50d2d7e3bcb11e16bdfb900be8192608}
  - {path: formal/models/tamarin/replay_strict.py, git_blob_or_sha256: 781fbb97fc59bcc723e565997f501f96bd304896}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: 8c363a7ddb661dba57bbb6935e58f8a99b35e845}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: crates/aether/src/key_negotiation/messages.rs, git_blob_or_sha256: 31ae347a9418d34f8ca9dcb48b6366e8d00b2c1f}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-fra-02/check_challenge.py
bounds: 200 s par variante, +RTS -N2 -M4G -RTS, sans borne de sessions ; hôte WSL2
verdict: établie sous hypothèses
limits: Challenge et connexion seulement. Correspondance Rust par lecture et sept tests, sans preuve de raffinement.
reviewer: relecteur distinct, une passe ; retouches non relues
artifacts: journaux non conservés ; la commande les régénère
---

# TAM-FRA-02 : traçabilité du challenge

Auteur : session hôte (Claude Sonnet 5.6).

## Adversaire

Il lit et injecte sur toutes les connexions : les clés TLS sont supposées
perdues. Seules les signatures et l'état de la connexion protègent. Il peut
obtenir la clé ML-DSA d'un client.

## Ce qui est vérifié

| Lemme | Ce qu'il dit | Contredit par |
| --- | --- | --- |
| `fra_02_p01_consumed_once` | un challenge est consommé au plus une fois | `KEEPS_CHALLENGE` |
| `fra_02_p02_accepted_once` | au plus une acceptation par challenge | `KEEPS_CHALLENGE`, `NO_CHALLENGE_CHECK` |
| `fra_02_p03_issued_before` | une acceptation suit l'émission de ce challenge par cette gateway sur cette connexion | `NO_CHALLENGE_CHECK` |
| `fra_02_p04_target` | la gateway qui accepte est celle que la requête désigne | `NO_TARGET_CHECK` |
| `fra_02_p05_issued_since_restart` | après un redémarrage, le challenge accepté a été émis depuis | `SURVIVES_RESTART`, `NO_CHALLENGE_CHECK` |
| `fra_02_p06_issue_consume_accept` | émission, puis consommation, puis acceptation | `LATE_CONSUME`, `NO_CHALLENGE_CHECK` |
| `fra_02_p07_request_once` | une requête signée donnée est acceptée au plus une fois | `KEEPS_CHALLENGE`, `NO_CHALLENGE_CHECK` |
| `fra_02_p08_connections_challenge` | la requête acceptée porte le challenge de la connexion | `NO_CHALLENGE_CHECK` |

`P04` et `P08` sont des contrôles directs : le lemme reformule la comparaison que
la mutation retire. `P05` l'est presque autant : il découle de la restriction
`only_the_last_process_acts`. `LATE_CONSUME` ne reproduit pas le second effet de
la mutation de `P06` (deux requêtes concurrentes acceptées). Ces huit résultats valent même avec la clé du client
divulguée.

Quatre traces : `E01` (nominal), `E02` (requête acceptée rejouée sur une
connexion ouverte ensuite, refusée au challenge), `E03` (acceptation après redémarrage), `E04`
(challenge d'une autre gateway relayé, refusé sur la cible).

`FRA-02-P09` (aucun contrôle avant la consommation) est tenu par la forme des
règles et n'a pas de lemme ; `E05` n'est pas modélisée.

## Correspondance Rust (`480a5f84`)

| Règle ou restriction | Code | Test qui l'exerce |
| --- | --- | --- |
| `Issue` : un challenge par connexion, pair nommé par mTLS d'abord | `server.rs`, `handle_connection` : `resolve_admitted_peer`, puis `issued_challenge`, variable de la tâche ; la seconde demande de challenge est refusée | `a_second_challenge_request_is_refused_as_rejected` (la seconde demande seulement) |
| `Consume` puis comparaison | `server.rs`, `consume_challenge` : `issued.take()` avant toute comparaison, échéance, égalité ; la boucle sort à la première requête | `a_wrong_challenge_is_refused_then_the_connection_is_closed`, `a_challenge_used_too_late_is_refused` |
| `target_is_this_gateway` | `protocol.rs`, `prepare` : `assert_addressed_to` avant la table des pairs ; `messages.rs` compare clé WireGuard, nom et empreinte | `a_request_naming_another_gateway_is_refused` (la fonction seule) ; `the_server_name_a_peer_asks_for_is_not_repeated` (par `prepare`, champ nom). Aucun test de l'ordre « avant la table des pairs » |
| signature de la requête, liée au pair de la connexion | `server.rs` : `client_wg_public_key` égale au pair admis ; `protocol.rs`, `prepare` : identité enregistrée du pair, puis `verify_against` | `retargeting_a_request_to_another_gateway_breaks_its_signature` (option `key-negotiation-signing`) |
| `E02` | | `the_gateway_refuses_a_request_replayed_on_another_connection`, `the_client_does_not_send_a_request_carrying_another_connections_challenge` |
| `only_the_last_process_acts` | `issued_challenge` n'est écrit nulle part : il meurt avec la tâche (lecture du code) | aucun |

## Abstractions et limites

- La consommation est atomique par le fait linéaire `Issued`. En Rust, elle
  tient à ce que la variable appartient à une seule tâche (lecture du code, aucun
  test de concurrence).
- Ni mode (`ml_kem`, `static_psk`), ni clé KEM, nonce, horodatage ou certificat
  dans la requête signée ; la cible est une seule valeur pour la clé WireGuard,
  le nom et l'empreinte.
- Tout client est admis ; ni admission ni révocation.
- `RequestAccepted` signifie « contrôles réussis ». En Rust, l'acceptation est la
  réservation sous verrou, après d'autres refus : le modèle accepte davantage.
- La fermeture après un refus et une requête envoyée avant tout challenge ne
  sont pas modélisées (le code refuse la seconde).
- L'unicité du challenge est une valeur fraîche : le tirage (`random_challenge`,
  DRBG) est supposé (HYP-04).
- L'échéance du challenge et l'horodatage ne sont pas modélisés.
- Le cache d'identifiants de transaction (`replay_set`, `protocol.rs`) n'est pas
  modélisé : les lemmes tiennent sans lui.
- Une identité de gateway par processus ; pas de rotation.
- La correspondance est une lecture du code et l'exécution des tests nommés ;
  elle ne prouve pas que le code raffine le modèle. Aucun test ne redémarre la
  gateway entre l'émission et la requête.
