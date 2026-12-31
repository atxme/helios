---
task: TAM-03
batch: B20
repo_sha: cc936e25
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: dec0681ad59e4d22bbed5e60218f5ce0701fd872}
  - {path: formal/models/tamarin/tam-00/primitives.inc, git_blob_or_sha256: 0fa819431931d12b0a56fb2e3aff184bb84fc4a4}
  - {path: formal/models/tamarin/tam-03/negotiation.spthy, git_blob_or_sha256: 6c46837bcf99eab6190be5c6961dd57b2bb874b2}
  - {path: formal/models/tamarin/tam-03/check_negotiation.py, git_blob_or_sha256: d299b65aba4416d3b723421c78d573e0c31927a1}
  - {path: formal/models/tamarin/replay_strict.py, git_blob_or_sha256: 781fbb97fc59bcc723e565997f501f96bd304896}
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 263ab1218b8a011016538ccfeb1614181f6c168a}
  - {path: formal/properties/prop-cle/prop-cle.yaml, git_blob_or_sha256: 1efd1e097fa739772d6765d14abd868764d5013e}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-03/check_negotiation.py
bounds: 200 s par variante, +RTS -N2 -M4G -RTS, sans borne de sessions ; hôte WSL2
verdict: établie sous hypothèses
limits: Négociation nominale ML-KEM jusqu’à la réponse vérifiée ; ni commit, ni secret du PSK. Aucune correspondance Rust.
reviewer: relecteur distinct, une passe ; corrections non relues
artifacts: journaux non conservés ; la commande les régénère
---

# TAM-03 : négociation nominale ML-KEM

Auteur : session hôte (Claude Sonnet 5.6).

## Adversaire

Il contrôle tout le réseau, TLS compris : il lit, retient, modifie et invente
les messages, et choisit le pair de chaque connexion. Seules les signatures
ML-DSA protègent. Il peut obtenir la clé ML-DSA d'un client ou d'une gateway.

Seule la moitié « clé ML-DSA intacte » des fiches est couverte. La moitié « TLS
intact, clé ML-DSA divulguée », que les fiches `AUT-01` revendiquent aussi, ne
l'est pas.

## Ce qui est vérifié

| Lemme | Fiches | Sous quelle condition | Contredit par |
| --- | --- | --- | --- |
| `aut_01_request_fields` | `AUT-01-P01` à `P05` et `P07`, moins le mode, la clé WireGuard cliente, la cible et le certificat (`P06`) | clé du client non divulguée avant | `NO_CHAL_SIG`, `NO_KEM_SIG`, `NO_TS_SIG` |
| `aut_01_p09_chosen_gateway` | la gateway qui accepte est celle choisie | idem | `NO_TARGET_SIG`, `NO_TARGET_CHECK` |
| `aut_01_p08_accepted_once` | une requête acceptée au plus une fois | clé du client jamais divulguée | `NO_CHAL_SIG`, `REUSE_CHALLENGE` |
| `aut_01_response_fields` | `AUT-01-P10`, `P13`, `P23` | clé de la gateway non divulguée avant | `NO_CT_SIG`, `NO_NG_SIG`, `NO_RESPONSE_SIG` |
| `aut_01_p18_one_response` | au plus une réponse acceptée par requête ; tient à ce que l'attente d'Orion est consommée | aucune | `KEEPS_TRANSACTION` |
| `aut_01_p22_accepted_before` | `AUT-01-P22`, sous la condition de poste honnête : clé client intacte | clés du client et de la gateway non divulguées avant | `NO_KEM_SIG`, `NO_TS_SIG`, `NO_RESPONSE_SIG` |
| `cle_01_p01_same_psk` | les deux bouts d'une transaction dérivent le même PSK | aucune divulgation | `NO_CHAL_SIG`, `NO_KEM_SIG`, `NO_CT_SIG`, `NO_TS_SIG`, `NO_NG_SIG`, `NO_RESPONSE_SIG`, `REUSE_CHALLENGE` |

`aut_01_p17_targeted_signer` (`AUT-01-P17`) est tenu par construction : un
client n'a qu'un profil. Aucune mutation ne l'atteint ; ce n'est pas un résultat.

`NO_TARGET_SIG` et `NO_TARGET_CHECK` contredisent chacune la cible : il faut à
la fois la signer et la comparer.

Trois traces : un accord sans divulgation, une réponse forgée acceptée après
divulgation de la clé de la gateway, et le constat ci-dessous.

## Limite de `AUT-01-P22` (D-211)

`reach_response_for_a_request_never_accepted` : avec la clé ML-DSA du client et
le contrôle du réseau, clé de la gateway intacte, Orion vérifie une réponse à une
requête que la gateway n'a jamais acceptée. La réponse signée (§8.3) couvre la
transaction et le challenge, ni la clé ML-KEM ni le nonce du client.

Le modèle donne tout le réseau à l'adversaire. Dans le protocole, le challenge
est propre à la connexion : il faut s'interposer, donc tenir aussi la clé TLS du
client et celle de la gateway. C'est un raisonnement, pas un résultat du modèle,
qui n'a pas de canal. La convention `honnete` de `PROP-IDE`
restreint déjà la fiche à un poste dont la clé ML-DSA n'est pas divulguée ; elle
ne revendique plus le profil `ADV-C-TLS-MLDSA`. Décision du responsable : la
limite est écrite (§17.3), le protocole ne change pas. Le lemme
`aut_01_p22_accepted_before` suppose la clé du client intacte, ce qui est la
condition de la fiche.

## Abstractions

- Primitives et dérivation de TAM-00 : signatures parfaites, KEM symbolique du
  cas bien formé, extraction et expansion libres.
- Identités données : ni certificat, ni admission, ni TLS (TAM-02).
- Mode `ml_kem` seul ; ni mode signé, ni délais, ni version. L'horodatage est
  une valeur fraîche, sans horloge.
- Les clés WireGuard sont des valeurs publiques ; la clé cliente signée est
  celle de l'admission.
- La comparaison par Orion de la transaction, du challenge et des deux clés
  WireGuard est dans la forme de la règle : aucune mutation ne la retire.
- La confirmation est émise sans le handshake que le §7.3 exige, et n'est pas
  vérifiée.

## Limites

- Commit absent : `AUT-02` et `AUT-03` restent à TAM-04.
- Aucune confidentialité du PSK n'est énoncée (TAM-06).
- `CLE-01-P02` à `P04` non couvertes : contexte, injectivité de l'entrée et
  octets de la KDF tiennent ici à des constructeurs libres.
- `AUT-01-P06`, `P11`, `P12`, `P14` à `P16`, `P19` sans lemme.
