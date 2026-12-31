---
task: TAM-08
batch: B24
repo_sha: 6dde3e5e
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-cle/prop-cle.yaml, git_blob_or_sha256: 1efd1e097fa739772d6765d14abd868764d5013e}
  - {path: formal/models/tamarin/tam-08/static.spthy, git_blob_or_sha256: a216bb055e89fbbc3199074491619ef8837ed9f1}
  - {path: formal/models/tamarin/tam-08/unlinkable.spthy, git_blob_or_sha256: bb66f9899cd315991f27c6ca3432b531daa5bfbf}
  - {path: formal/models/tamarin/tam-08/check_static.py, git_blob_or_sha256: 87eade5d425933a6527ef969c86abcb07e0b9352}
  - {path: formal/models/tamarin/replay_strict.py, git_blob_or_sha256: 781fbb97fc59bcc723e565997f501f96bd304896}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-08/check_static.py
bounds: 200 s par variante (300 s pour l'équivalence), +RTS -N2 -M4G -RTS ; hôte WSL2
verdict: établie sous hypothèses
limits: MAC et signature parfaits, PSK tirés au hasard. Pas de lien Rust vérifié par cette fiche.
reviewer: relecteur distinct, une passe ; retouches non relues
artifacts: journaux non conservés ; la commande les régénère
---

# TAM-08 : mode static_psk

Auteur : session hôte (Claude Sonnet 5.6).

L'adversaire lit et écrit tous les messages, et peut obtenir la clé de signature
du client ou un PSK configuré. Un PSK peut servir à plusieurs pairs, un pair en
avoir plusieurs, et un client être configuré auprès de plusieurs gateways.

## Ce qui est vérifié

| Fiche | Ce qu'elle dit | Lemme | Contredit par |
| --- | --- | --- | --- |
| `CLE-03-E01` | une négociation statique aboutit | `reach_static_negotiation` | (trace) |
| `CLE-03-P01` | le candidat de la gateway est un PSK configuré, celui dont l'engagement a été vérifié, sans dérivation | `cle_03_p01_candidate_is_configured`, `cle_03_p01_candidate_is_the_committed_psk` | `DERIVE_STATIC` |
| `CLE-03-P02` | sans divulgation, les messages ne livrent pas le PSK | `cle_03_p02_psk_secret` | `PLAIN_FINGERPRINT` |
| `CLE-03-P03` | deux requêtes du même PSK ne se distinguent pas de deux requêtes de PSK différents | équivalence observationnelle (`unlinkable.spthy`) | `STABLE_FINGERPRINT` |
| `CLE-03-P05` | la gateway n'accepte que si un détenteur du PSK s'est engagé sur exactement cette transaction, ce nonce, ce challenge et ces deux clés tunnel, clé de signature volée comprise | `cle_03_p05_commitment_binds_context` | un drapeau par champ retiré : `NO_T`, `NO_N`, `NO_CHALLENGE_IN_MAC`, `NO_CWG`, `NO_GWG` ; et `PLAIN_FINGERPRINT` |

**Ce que `P02` doit à l'entropie.** `PLAIN_FINGERPRINT` envoie l'empreinte du PSK
et ajoute à l'adversaire la recherche de sa valeur. La même recherche appliquée
à l'engagement HMAC le casserait aussi, puisque tout le reste de son entrée est
public : `P02` tient parce que le PSK fait 32 octets tirés au hasard (`P04`,
`CLE-04`), pas parce que l'engagement est un HMAC. Ce que le HMAC apporte est
`P03` et `P05`.

## Abstractions et limites

- Ni réponse, ni confirmation, ni certificat, ni admission, ni emplacement, ni
  plancher anti-repli, ni champ de mode. « Accepté » veut dire : contrôles
  passés.
- Les préconditions `NV-01` et `NV-02` des fiches ne sont pas établies (`NV-02`
  est notée probablement inatteignable par import) : la population visée peut
  être vide.
- L'équivalence porte sur les engagements seuls : pas de gateway, donc pas de
  réponse d'acceptation ou de refus, et aucun PSK divulgué. Requêtes en nombre
  non borné, clé de signature du client connue. Rien sur les métadonnées réseau
  (adresses, tailles, instants).
- `CLE-03-P04` (longueur de 32 octets) et `CLE-04` (aléa) relèvent des
  vérifications Rust.
- Correspondance Rust non établie. Lecture du relecteur, non exécutée : le
  premier PSK comparé par le code est celui du pair, que `ml_kem` remplace ; ce
  qui empêche d'accepter une requête statique sous un PSK négocié est le
  plancher anti-repli. La version Rust de `P01` en dépend.
