---
task: TAM-03
batch: B20
repo_sha: cc936e25
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: dec0681ad59e4d22bbed5e60218f5ce0701fd872}
  - {path: formal/models/tamarin/tam-00/primitives.inc, git_blob_or_sha256: 0fa819431931d12b0a56fb2e3aff184bb84fc4a4}
  - {path: formal/models/tamarin/tam-03/negotiation.spthy, git_blob_or_sha256: 56da476af50e36734090854c47c848654b1e2260}
  - {path: formal/models/tamarin/tam-03/check_negotiation.py, git_blob_or_sha256: 00a909cbeb4ddafa57199e974a5c25a0c7603274}
  - {path: formal/models/tamarin/replay_strict.py, git_blob_or_sha256: 98beb83195d36d1987802523f9ac892e456e1948}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-03/check_negotiation.py
bounds: 200 s par variante, +RTS -N2 -M4G -RTS, sans borne de sessions ; hôte WSL2
verdict: établie sous hypothèses
limits: Négociation nominale ML-KEM jusqu’à la réponse vérifiée ; ni commit, ni secret du PSK. Aucune correspondance Rust.
reviewer: à désigner
artifacts: journaux non conservés ; la commande les régénère
---

# TAM-03 : négociation nominale ML-KEM

Auteur : session hôte (Claude Sonnet 5.6).

## Adversaire

Il contrôle tout le réseau, TLS compris : il lit, retient, modifie et invente
les messages, et choisit le pair de chaque connexion. Seules les signatures
ML-DSA protègent. Il peut obtenir la clé ML-DSA d'un client ou d'une gateway.
C'est plus fort que les fiches, qui admettent aussi l'authentification du canal.

## Ce qui est vérifié

| Lemme | Fiches | Sous quelle condition | Contredit par |
| --- | --- | --- | --- |
| `aut_01_request_fields` | `AUT-01-P01` à `P07`, moins le mode, la clé WireGuard cliente et la cible | clé du client non divulguée avant | `NO_CHAL_SIG`, `NO_KEM_SIG` |
| `aut_01_p09_chosen_gateway` | la gateway qui accepte est celle choisie | idem | `NO_TARGET_SIG`, `NO_TARGET_CHECK` |
| `aut_01_p08_accepted_once` | une requête acceptée au plus une fois | clé du client jamais divulguée | `NO_CHAL_SIG`, `REUSE_CHALLENGE` |
| `aut_01_response_fields` | `AUT-01-P10`, `P13`, `P17`, `P23` | clé de la gateway non divulguée avant | `NO_CT_SIG`, `NO_RESPONSE_SIG` |
| `aut_01_p18_one_response` | au plus une réponse acceptée par requête | aucune | `KEEPS_TRANSACTION` |
| `cle_01_p01_same_psk` | les deux bouts dérivent le même PSK | aucune divulgation | `NO_CHAL_SIG`, `NO_KEM_SIG`, `NO_CT_SIG`, `NO_RESPONSE_SIG`, `REUSE_CHALLENGE` |

Deux traces : un accord sans divulgation, et une réponse forgée acceptée après
divulgation de la clé de la gateway.

`NO_TARGET_SIG` et `NO_TARGET_CHECK` contredisent chacune la cible : il faut à
la fois la signer et la comparer.

## Abstractions

- Primitives et dérivation de TAM-00 : signatures parfaites, KEM symbolique du
  cas bien formé, extraction et expansion libres.
- Identités données : ni certificat, ni admission, ni TLS (TAM-02).
- Mode `ml_kem` seul ; ni mode signé, ni délais, ni version. L'horodatage est
  une valeur fraîche, sans horloge.
- Les clés WireGuard sont des valeurs publiques ; la clé cliente signée est
  celle de l'admission.

## Limites

- Confirmation émise mais non vérifiée ici, commit absent : `AUT-02`, `AUT-03`
  et `AUT-01-P22` restent à TAM-04.
- Aucune confidentialité du PSK n'est énoncée (TAM-06).
- `CLE-01-P02` à `P04` non couvertes : contexte, injectivité de l'entrée et
  octets de la KDF tiennent ici à des constructeurs libres.
- `AUT-01-P11`, `P12`, `P14` à `P16`, `P19` non couvertes par un lemme propre.
