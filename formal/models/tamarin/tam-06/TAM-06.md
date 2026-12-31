---
task: TAM-06
batch: B24
repo_sha: f754c569
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-cle/prop-cle.yaml, git_blob_or_sha256: 1efd1e097fa739772d6765d14abd868764d5013e}
  - {path: formal/models/tamarin/tam-00/primitives.inc, git_blob_or_sha256: 0fa819431931d12b0a56fb2e3aff184bb84fc4a4}
  - {path: formal/models/tamarin/tam-06/secrecy.spthy, git_blob_or_sha256: 275db253ee4334fc9d4c79f4f55d1cc413eec46a}
  - {path: formal/models/tamarin/tam-06/check_secrecy.py, git_blob_or_sha256: 7a0f23107a02d7b1d0451882149077609b8ed489}
  - {path: formal/models/tamarin/replay_strict.py, git_blob_or_sha256: 781fbb97fc59bcc723e565997f501f96bd304896}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-06/check_secrecy.py
bounds: 200 s par variante, +RTS -N2 -M4G -RTS, sans borne de sessions ; hôte WSL2
verdict: établie sous hypothèses
limits: Secret du PSK négocié en ml_kem, primitives parfaites. Ni handshake WireGuard, ni mode statique, ni lien avec le code Rust.
reviewer: relecteur distinct, une passe ; retouches non relues
artifacts: journaux non conservés ; la commande les régénère
---

# TAM-06 : secret du PSK négocié

Auteur : session hôte (Claude Sonnet 5.6).

## Adversaire

Il lit et écrit tous les messages : TLS est supposé perdu, la transcription est
donc déjà entre ses mains. Il peut obtenir la clé ML-DSA d'un client ou d'une
gateway, les clés privées WireGuard des deux côtés, et, transaction par
transaction, la clé ML-KEM éphémère, le secret partagé ou le PSK. Une
transaction est désignée par son identifiant et le challenge de la connexion.

## Ce qui est vérifié

| Lemme | Ce qu'il dit | Sous quelle condition | Contredit par |
| --- | --- | --- | --- |
| `cle_02_orion_psk_secret` | le PSK qu'Orion dérive reste inconnu de l'adversaire | aucun secret de cette transaction obtenu ; clé ML-DSA de la gateway intacte jusqu'à la dérivation | `SEND_SHARED`, `NONCE_ONLY`, `REUSE_KEM`, `NO_CT_SIG`, `PREDICTABLE_REJECTION` |
| `orion_psk_secret_client_intact` | le même, sans compter sur le rejet implicite | de plus, clé ML-DSA du client intacte jusque-là | `SEND_SHARED`, `NONCE_ONLY`, `REUSE_KEM`, `NO_CT_SIG` |
| `gateway_psk_secret` | le PSK que la gateway dérive reste inconnu | aucun secret de cette transaction obtenu ; clé ML-DSA du client intacte jusque-là | `SEND_SHARED`, `NONCE_ONLY`, `REUSE_KEM`, `NO_KEM_SIG` |

**Ce dont dépend le premier lemme.** Avec la clé ML-DSA du client, l'adversaire
peut faire signer à la gateway un chiffré destiné à une autre clé (D-211).
Orion le décapsule quand même : ML-KEM rend alors un secret différent, que
l'adversaire ne connaît pas (rejet implicite ; le modèle le représente par un
terme que personne ne sait calculer). Si ce secret était prévisible, le premier
lemme tomberait (`PREDICTABLE_REJECTION`) ; le second tient. Les fiches supposent
Orion, la gateway et le pair honnêtes : le second lemme les couvre sans cette
propriété de ML-KEM.

Couverture des fiches :

- `CLE-02-P01` : le secret, par les deux premiers lemmes.
- `CLE-02-P02` : la condition ne porte que sur la transaction visée ;
  `REUSE_KEM` est la mutation de la fiche.
- `CLE-02-P03` : impliquée, sans événement de capacité tardive ni primitive
  classique à casser (HYP-17 non représentée) : l'adversaire lit tout dès le
  départ. `NONCE_ONLY` est la mutation de la fiche.
- `CLE-02-E01` non couverte (preuve de handshake) ; `E02` en partie seulement.

Le lemme `gateway_psk_secret` n'est pas une fiche. `CLE-01` est traitée par
`TAM-03` (même PSK des deux côtés) ; `CLE-05` n'est pas traitée. Les fiches
nomment `TAM-04` comme porteur.

Trois traces : un même PSK des deux côtés, les secrets d'une autre transaction
obtenus ensuite, la clé de la gateway obtenue ensuite ; les deux dernières
respectent les conditions des lemmes.

## Abstractions et limites

- Primitives parfaites : KEM, signatures, dérivation (HYP-02, HYP-03, HYP-14).
  Aucune cryptanalyse ; un adversaire quantique n'est représenté que par ce qu'il
  détient déjà (la transcription).
- Une gateway compromise au moment de la dérivation est exclue, comme dans les
  fiches ; l'hôte, les CA et le DRBG ne sont pas modélisés comme divulguables.
- Ni certificat, ni admission, ni TLS ; horodatage, nom et les deux nonces
  constants ; ni délais (voir `TAM-03`).
- `CLE-02-P04` (composition avec le handshake WireGuard) non couverte ; le mode
  `static_psk` relève de `TAM-08`.
- Aucune correspondance Rust.
