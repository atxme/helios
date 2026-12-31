---
task: TAM-03
batch: B20
repo_sha: f934f2fb
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/models/tamarin/tam-00/primitives.inc, git_blob_or_sha256: 0fa819431931d12b0a56fb2e3aff184bb84fc4a4}
  - {path: formal/models/tamarin/tam-03/negotiation.spthy, git_blob_or_sha256: 9018f5834a56993d8223822f52d26ac4687ba019}
  - {path: formal/models/tamarin/tam-03/check_negotiation.py, git_blob_or_sha256: e33f3c6b410e726ecae2baa6cd25f0e15b4047c7}
  - {path: formal/models/tamarin/replay_strict.py, git_blob_or_sha256: 781fbb97fc59bcc723e565997f501f96bd304896}
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 0c87eb35264ed230a14c348466da4531b4241ceb}
  - {path: formal/properties/prop-cle/prop-cle.yaml, git_blob_or_sha256: 1efd1e097fa739772d6765d14abd868764d5013e}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-03/check_negotiation.py
bounds: 200 s par variante, +RTS -N2 -M4G -RTS, sans borne de sessions ; hôte WSL2
verdict: établie sous hypothèses
limits: Négociation nominale ML-KEM jusqu’au commit vérifié, sans preuve de handshake ; ni secret du PSK. Aucune correspondance Rust.
reviewer: relecteur distinct, une passe sur la première tranche ; corrections et ajouts non relus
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
| `aut_01_request_fields` | `AUT-01-P01` à `P03`, `P06`, `P07` | clé du client non divulguée avant | `NO_CHAL_SIG`, `NO_KEM_SIG`, `NO_TS_SIG`, `NO_MODE_SIG`, `NO_CERT_SIG` |
| `aut_01_p09_chosen_gateway` | `AUT-01-P05` et `P09` : la gateway qui accepte est celle choisie | idem | `NO_TARGET_SIG`, `NO_TARGET_CHECK` |
| `aut_01_p08_accepted_once` | `AUT-01-P08` | clé du client jamais divulguée | `NO_CHAL_SIG`, `REUSE_CHALLENGE` |
| `aut_01_response_fields` | `AUT-01-P10` à `P14`, `P23` | clé de la gateway non divulguée avant | `NO_CT_SIG`, `NO_NG_SIG`, `NO_RMODE_SIG`, `NO_WG_SIG`, `NO_TIMEOUTS_SIG`, `NO_RESPONSE_SIG` |
| `aut_01_response_mode_requested` | la réponse vérifiée a le mode demandé (§13, étape 7) | clé de la gateway non divulguée avant ; clé du client quelconque | `NO_MODE_CHECK` |
| `ide_01_p11_commit_signed` | `IDE-01-P11`, en plus fort : le commit vérifié a été fait par la gateway du profil, pour ce même pair (la fiche n'exige qu'un pair) ; part du commit vérifié, sans montrer qu'Orion ne se déclare connecté qu'après lui ; le challenge n'est pas dans les événements | clé ML-DSA de la gateway non divulguée avant | `NO_COMMIT_SIG`, `NO_RESPONSE_SIG`, `NO_WG_SIG` |
| `aut_01_p18_one_response` | `AUT-01-P18` ; tient à ce que l'attente d'Orion est consommée | aucune | `KEEPS_TRANSACTION` |
| `aut_01_p22_accepted_before` | `AUT-01-P22`, mode compris | clés du client et de la gateway non divulguées avant | `NO_KEM_SIG`, `NO_TS_SIG`, `NO_CERT_SIG`, `NO_WG_SIG`, `NO_RESPONSE_SIG`, `NO_RMODE_SIG` avec `NO_MODE_CHECK` |
| `cle_01_p01_same_psk` | les deux bouts d'une transaction dérivent le même PSK | aucune divulgation | `NO_CHAL_SIG`, `NO_KEM_SIG`, `NO_CT_SIG`, `NO_TS_SIG`, `NO_NG_SIG`, `NO_RESPONSE_SIG`, `REUSE_CHALLENGE` |

Tenus par construction, donc sans résultat : `AUT-01-P04` (le client n'a qu'une
clé WireGuard), `P15`, `P16` (comparaisons dans la forme de la règle) et `P17`
(un seul profil ; lemme `aut_01_p17_targeted_signer`).

La cible doit être à la fois signée et comparée : `NO_TARGET_SIG` et
`NO_TARGET_CHECK` la contredisent chacune. Pour le mode de la réponse, la
signature suffit tant que la clé du client est intacte ; avec elle divulguée,
seule la comparaison d'Orion le protège (le cas de D-211).

Quatre traces : un accord sans divulgation, un commit vérifié par Orion après cet
accord, une réponse forgée acceptée après divulgation de la clé de la gateway, et
la limite ci-dessous.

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
ne revendique plus les profils `ADV-C-MLDSA` et `ADV-C-TLS-MLDSA`. Décision du responsable : la
limite est écrite (§17.3), le protocole ne change pas. Le lemme
`aut_01_p22_accepted_before` suppose la clé du client intacte, ce qui est la
condition de la fiche.

## Abstractions

- Chaque champ signé passe par une fonction libre qui lui est propre ; une
  mutation ajoute l'équation qui l'efface. Des macros imbriquées, essayées
  d'abord, n'étaient pas substituées correctement par Tamarin 1.12 (la variante
  de base a alors échoué).
- Primitives et dérivation de TAM-00 : signatures parfaites, KEM symbolique du
  cas bien formé, extraction et expansion libres.
- Identités données : ni chaîne de certificats, ni admission, ni TLS (TAM-02).
  Un client a des certificats PQ qui sont des noms admis.
- Dérivation du mode `ml_kem` seul. Le mode signé et les délais sont des valeurs
  opaques et fraîches à chaque requête ou réponse, alors qu'il n'existe que deux
  modes ; pas de version. Les deux délais sont une seule valeur, sans les bornes
  qu'Orion applique. L'horodatage est une valeur fraîche, sans horloge.
- Les clés WireGuard sont des valeurs publiques ; la clé cliente signée est
  celle de l'admission.
- La comparaison par Orion de la transaction, du challenge et des deux clés
  WireGuard est dans la forme de la règle : aucune mutation ne la retire.
- Ni handshake WireGuard ni preuve de handshake : Orion confirme dès la réponse
  vérifiée, et la gateway committe sur la seule signature. La gateway du modèle
  committe donc plus tôt que la vraie. La trace `reach_commit_verified` ne montre
  pas que le protocole réel atteint le commit.
- Ni génération, ni slot, ni plancher.

## Limites

- Le commit n'est qu'atteint : les accords sur la confirmation et le commit
  (`AUT-02`, `AUT-03`, `ETAT-03`) restent à TAM-04.
- Aucune confidentialité du PSK n'est énoncée (TAM-06).
- `static_psk` absent : `AUT-01-P03` et `P13` ne sont couvertes que pour
  `ml_kem` (TAM-08 pour le mode statique).
- `CLE-01-P02` à `P04` non couvertes : contexte, injectivité de l'entrée et
  octets de la KDF tiennent ici à des constructeurs libres.
- `AUT-01-P19` et `E02` (relais) sans lemme : le modèle ne distingue pas la
  connexion d'Orion des autres.
