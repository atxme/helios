---
task: RUST-06
batch: B44
repo_sha: ba211097
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 2e5d836a83e3c894145c2338956b8567b4633412}
  - {path: formal/properties/prop-cle/prop-cle.yaml, git_blob_or_sha256: 1efd1e097fa739772d6765d14abd868764d5013e}
  - {path: formal/properties/prop-obs/prop-obs.yaml, git_blob_or_sha256: f9a5cbc34ef6c49c6e74241fd94e377caeedda23}
  - {path: formal/properties/prop-vie/prop-vie.yaml, git_blob_or_sha256: 70e3767c71c06cbfacd9075903e40d4df096fac8}
  - {path: crates/aether/src/secret.rs, git_blob_or_sha256: 96025a30f35f6780acf7b81eb3efac0d072ccd06}
  - {path: crates/aether-key-negotiation/src/identity.rs, git_blob_or_sha256: e8b3edab7a5b1354431f16ee93d086f3ec907ad4}
  - {path: crates/orion-core/src/key_negotiation.rs, git_blob_or_sha256: a86d4597f46863905c05157ffebb8960f2c379c4}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: 8c363a7ddb661dba57bbb6935e58f8a99b35e845}
  - {path: crates/aether/src/key_negotiation/derivation.rs, git_blob_or_sha256: 9cbd73dc75af0842f3268286d495722a031f830d}
  - {path: crates/aether-key-negotiation/src/framing.rs, git_blob_or_sha256: 4bfca4e20df3f8326400d94476e14ed1da3b4c25}
  - {path: crates/helios-wireguard/src/kernel.rs, git_blob_or_sha256: 62695b9b4651aa2dd97f2c7a8d028d60b27f6fc8}
  - {path: crates/orion-core/src/backend/wireguard.rs, git_blob_or_sha256: 7b7123aef3185420408590c665bdee948de72f14}
  - {path: Cargo.lock, git_blob_or_sha256: 5a47e33f1a0ed466b8c7efee2f5161c462af1f34}
  - {path: crates/orion-engine/src/service/profiles.rs, git_blob_or_sha256: 70fa4554c1d9611e3f986c6cae75754d2de21448}
  - {path: crates/astra-operator/src/vault.rs, git_blob_or_sha256: e522b36fe4bb580be489badef126ccc9ee946ff3}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: crates/orion-core/src/backend/negotiation.rs, git_blob_or_sha256: 41b16a101c7fbc578d9d69c6a8896a3ad94cce8a}
  - {path: crates/aether/src/config.rs, git_blob_or_sha256: 352e6113bc3c79cf52bb42b08e5b3e62c0728db6}
  - {path: crates/aether/src/random.rs, git_blob_or_sha256: 35dc5b9cd4e0dadf4ec76c1760d4aa05c1b6e790}
  - {path: crates/heliosd/src/static_psk.rs, git_blob_or_sha256: 06485d55e7b1b633071491db50348e095108cbfe}
  - {path: crates/heliosd/src/main.rs, git_blob_or_sha256: bed05119eaae3e0b17443e7d39617124e182f75a}
  - {path: apps/orion/src-tauri/src/main.rs, git_blob_or_sha256: db477a9ba8a3dc158d6eeabd2cc8d25e5992f264}
  - {path: crates/heliosd/src/key_negotiation/identity.rs, git_blob_or_sha256: 45eaa2c92f3bae316eb7054ec49250191423a659}
  - {path: crates/heliosd/src/key_negotiation/candidate.rs, git_blob_or_sha256: 431bbaa09ba693f366692edf0978e98096fe9f59}
  - {path: crates/orion-core/src/enrollment.rs, git_blob_or_sha256: 5997467f4848095b836be01b2d9dad7d5cfa41e2}
  - {path: crates/orion-core/src/identity_store.rs, git_blob_or_sha256: b29ecb71462f5f60b43f1bfbda6737040c5e839d}
  - {path: crates/aether/src/key_negotiation/tests.rs, git_blob_or_sha256: f230b118c6de06b7e9aa20475b6be1b477402406}
  - {path: crates/aether/src/config/tests/wg_shape.rs, git_blob_or_sha256: e94aefa8c8f54ab8dd4b3f50b8743ede4425b660}
  - {path: crates/aether/src/key_negotiation/tests/rust01.rs, git_blob_or_sha256: 5305e045bccd69279e4f9b396724e6b32676ad2f}
  - {path: crates/aether/src/config/tests.rs, git_blob_or_sha256: b7352c202a29b4129d47de62cd403b72506b3e8b}
  - {path: crates/aether/src/pq.rs, git_blob_or_sha256: 4a4d3da273ab9b9b4793f516acdd9f7f4f07f519}
  - {path: crates/aether-key-negotiation/src/tests/connection_lifecycle.rs, git_blob_or_sha256: 9077e9c04ca055cfd66af723f7663508e47bf0c8}
  - {path: crates/helios-provisioning/src/admission.rs, git_blob_or_sha256: c53fdd0f180bb506dac7aeb98223563017ebdd2a}
  - {path: crates/helios-api/src/key_negotiation.rs, git_blob_or_sha256: 54e280f1687ab926b8a07678c6da8b61ea834c74}
  - {path: crates/heliosd/src/key_negotiation/tests/renewal.rs, git_blob_or_sha256: 1662b0defbcbc3d16403ba88a3d0dcdab53532dd}
  - {path: crates/heliosd/src/key_negotiation/tests/reclaimer.rs, git_blob_or_sha256: c1261d00df80a69220ed889025c39917bf15265d}
  - {path: crates/heliosd/src/key_negotiation/tests/transaction.rs, git_blob_or_sha256: 5b4a204bd1cb82e8ea26119e4e147ab97b9b82e2}
  - {path: crates/heliosd/src/key_negotiation/tests/ceiling.rs, git_blob_or_sha256: 0006373342a42e8fd5d17dd5672c4af2ef0733ea}
  - {path: crates/heliosd/src/key_negotiation/tests/transaction_cancellation.rs, git_blob_or_sha256: 0b151b1236a10306cd62bc7e23d8374e7e5ae9be}
  - {path: crates/heliosd/src/key_negotiation/tests/identity.rs, git_blob_or_sha256: 3a34fb5c5f7b15af32d074261cf093e369a69928}
  - {path: crates/orion-core/src/backend/tests.rs, git_blob_or_sha256: 018cf6739f72cb4c94a5d081d6a93f1ebba78e9d}
  - {path: crates/orion-core/src/backend/tests/expiry.rs, git_blob_or_sha256: b2a99d4680a81a8520d60d71546f66deee2190d2}
  - {path: crates/orion-core/src/backend/renewal.rs, git_blob_or_sha256: fbf4091080bd2c3850b46dbc8c2afb804a647dd4}
  - {path: crates/orion-core/src/key_negotiation/tests.rs, git_blob_or_sha256: 0f28b50b6613f18d9e203563ee5910e3907ea1bf}
  - {path: crates/orion-core/src/backend/tests/failed_repair.rs, git_blob_or_sha256: 8bdff2260e6f55605373c83648ac7f96990ad3b3}
  - {path: crates/orion-core/src/backend/tests/access.rs, git_blob_or_sha256: 909de435c126e86236e06625a4a1d0098d631a24}
  - {path: crates/orion-core/src/identity_store/tests.rs, git_blob_or_sha256: 7a135b547ec7b898829ef2da0dade558acb0cb65}
  - {path: crates/orion-core/src/enrollment/tests.rs, git_blob_or_sha256: 692c0a770fd6c3c0393de831b5cfe520fa32a17d}
  - {path: formal/implementation/rust-06/replay.py, git_blob_or_sha256: 269d2802523765362ad0697bc9363b89104c4463}
tool:
  name: cargo test
  version: "cargo 1.100.0"
command: python3 -B -I formal/implementation/rust-06/replay.py
bounds: tests unitaires nommés, sans image mémoire ni lecture de disque ; plan de données simulé ; hôte WSL2
verdict: ouverte
limits: aucune image mémoire ni lecture de disque n'a été faite ; les effacements internes d'aws-lc-rs, la source d'entropie et le reseed après fork sont des propriétés de bibliothèque non vérifiées ; DPAPI, TPM, pilote WireGuard et pare-feu réels ne sont pas exercés ; aucune épreuve de mutation
reviewer: une relecture indépendante de 72aeade7, sans point bloquant, verdict « ouverte » confirmé ; les retouches qui la suivent ne sont pas relues
artifacts: journaux non conservés ; la commande les régénère
---

# RUST-06 : zéroïsation et secrets

Auteur : producteur de B44 (Claude Sonnet 5.6).

Audit du cycle de vie des secrets, du chemin du PSK statique et des limites de
ce que la lecture du code et les tests peuvent établir. Le verdict est
« ouverte » : cinq écarts entre la spécification et le code restent à trancher,
et plusieurs cartes ne sont que partiellement couvertes. La solidité des
primitives n'est pas évaluée.

## Lire le tableau

« Établie » : un test nommé, rejoué par `replay.py`, exerce la clause.
« Établie (lecture) » : un fait du code, contrôlé par `replay.py`, la porte, sans
test qui l'observe. « Partielle » : une partie de la clause n'est pas exercée.
« Écart » : le code ne fait pas ce que la spécification demande. « Non
couverte » : rien ici ne l'établit. Tout est entendu sous les hypothèses de la
dernière section.

| Carte | Clause du contrat, en bref | Code | Contrôle | État |
| --- | --- | --- | --- | --- |
| `CLE-01-P04` | entrée de la KDF et domaine prescrits | `derivation.rs` | info HKDF et valeurs figées | établie |
| `CLE-03-P04` | PSK statique d'une autre longueur refusé au chargement | `config.rs` `check_static_psk_shape` | tests de longueur et de chargement (forme hexadécimale de 32 octets admise) | établie |
| `CLE-03-P05` | engagement lié à la transaction | `static_psk_commitment` | engagement différent d'une transaction à l'autre | établie |
| `CLE-04-P01` | identifiant, nonce ou challenge nul refusé | `messages.rs` | refus à la réception | établie |
| `CLE-04-P02` | aléa tiré du pipeline source d'entropie puis DRBG | `random.rs` | profil du fournisseur livré | partielle : la source d'entropie est une hypothèse, le PSK statique est produit hors de Helios |
| `CLE-04-P03` | échec d'aléa ferme | `random.rs`, `server.rs` | fournisseur refusant, challenge refusé | établie |
| `CLE-05-P02` | PSK négocié jamais écrit sur disque | profil éphémère d'Orion, slots de la gateway | lecture ; table scellée sans PSK en clair | partielle : aucun disque observé |
| `CLE-05-P03` | clé privée ML-KEM effacée avant la dérivation | `orion-core/key_negotiation.rs` | `drop(secret_key)` avant la dérivation | établie (lecture) |
| `CLE-05-P04` | données de restauration détruites au commit ou après restauration | `protocol.rs` confirmation, `transaction.rs` | remplacement du slot avant la réponse ; tests de restauration | établie |
| `CLE-05-P05` | PSK d'un slot retiré ou remplacé effacé côté gateway | `data_plane.rs` | tests de retrait et de révocation | partielle : copie du pilote (E3) |
| `CLE-06-P01` | mécanisme admis, annoncé au démarrage, sans repli | `random.rs`, points d'entrée | profil du fournisseur, annonce au démarrage | établie |
| `CLE-06-P02` | aucune sortie avant instanciation et entropie réussies | `random::configure` | sonde de démarrage en échec | partielle : l'instanciation interne est celle de la bibliothèque |
| `CLE-06-P03` | reseed borné et après tout fork | `random.rs` | intervalle du profil | partielle : le comportement après fork n'est pas vérifié |
| `CLE-06-P05` | pipeline non présenté comme validé | `ProviderDescription` | aucune mention dans l'annonce | établie (lecture) |
| `CLE-06-P04` | entrée additionnelle pour les secrets tirés par le projet | `fill_secret` | tirage avec résistance à la prédiction | établie (lecture) |
| `OBS-05-P01` | aucun secret du tableau §16 dans un journal, une erreur, un `Debug`, un JSON de diagnostic | types secrets, journaux | `Debug` et corps refusé journalisé sans valeurs | partielle : pas d'examen exhaustif des journaux ; voir E2 et E5 |
| `OBS-05-P02` | chaque copie dans un conteneur à effacement, effacée au moment indiqué | voir « Écarts » | faits des écarts | écart : E1, E3 |
| `OBS-05-P04` | clés privées de la gateway écrites scellées au TPM seulement | `identity.rs`, `candidate.rs` | scellement avant les fichiers publics | établie (lecture) |
| `OBS-05-P07` | clés privées du client Windows sous DPAPI | `identity_store.rs`, `enrollment.rs` | refus hors Windows, scellement avant écriture | partielle : DPAPI non exercé ; un profil `nomade` scelle la clé WireGuard par TPM et passphrase |
| `OBS-05-E01` | slot précédent lu en mémoire, disques lus | | | non couverte |
| `OBS-05-E02` | la gateway et un poste créent et écrivent leurs clés | chemins de scellement | tests d'installation et d'enrôlement en attente | partielle : ni TPM ni DPAPI réels |
| `VIE-01-P03` | renouvellement en échec retenté dans le tunnel | `backend/controller.rs` | lien large et lien étroit | établie |
| `VIE-02-P01` | renouvellement : transaction complète, contexte et secret neufs | `protocol.rs` | renouvellement accepté | partielle : la fraîcheur des valeurs d'un renouvellement à l'autre n'a pas de test direct |
| `VIE-02-P02` | après la preuve, Orion garde le nouveau PSK | `controller.rs` | confirmation en échec ou annulée | établie |
| `VIE-02-P03` | avant la preuve, l'ancien PSK revient, sauf échéance | `controller.rs` | retour arrière et échéance | établie |
| `VIE-02-P04` | reprises après 1, 2, 4, 8 puis 15 minutes | `backend/renewal.rs` | barème et limite | établie |
| `VIE-03-P01` | renouvellement à 80 % de la durée ou du volume | `backend/renewal.rs` | 19 h 12 et 80 Gio | établie |
| `VIE-03-P02` | retrait à 100 %, sans grâce | `heliosd` | plafonds de durée et de volume | établie |
| `VIE-03-P03` | un recul d'horloge ne prolonge pas un slot | `heliosd` | recul d'horloge, veille | établie |
| `VIE-03-P04` | compteur reparti de zéro | `heliosd` | rebasage | établie |
| `VIE-03-P05` | retrait non confirmé à 25 h ou 120 Gio : coupure du seul pair | `heliosd` | blocage demandé | partielle : pare-feu réel non exercé |
| `VIE-03-P06` | Orion retient le plus long des temps | `backend/renewal.rs` | veille et horloge murale | établie |
| `VIE-04-P03` | plan de données d'abord, état ensuite | `release_owned_slot` | retrait refusé : slot toujours possédé | établie |
| `VIE-05-P01` | déconnexion sans attendre le release plus de deux secondes | `release_for_profile` | chargement pendu ou bloqué | établie |
| `VIE-05-P02` | la fermeture après commit ne touche pas le slot | `transaction.rs` | retour arrière après commit sans effet | établie |
| `VIE-06-P01` | 300 secondes sans handshake : PSK retiré | `heliosd` | seuil de silence | établie |
| `VIE-06-P02` | silence compté depuis le commit | `heliosd` | handshake lu au commit | établie |
| `VIE-06-P03` | pas de pair négocié sans keep-alive | `config.rs`, `admission.rs` | pose et refus de zéro | établie |
| `VIE-06-P04` | un saut d'horloge ne fabrique aucun silence | `heliosd` | sauts avant et arrière | établie |
| `VIE-07-P01` | commit perdu : PSK égaux, Orion renégocie | `controller.rs` | confirmation perdue réparée | établie |
| `VIE-07-P02` | après redémarrage de la gateway, Orion renégocie seul | `controller.rs` | handshake périmé | partielle : le redémarrage n'est pas joué |
| `VIE-07-P03` | réparation bornée à trois | `controller.rs` | budget épuisé puis rétabli | établie |
| `VIE-07-P04` | reçu précédent détenu jusqu'au commit du suivant | `controller.rs` | reçu conservé | établie |
| `VIE-09-P02` | connexion en échec : adaptateur retiré, accès rendu | `controller.rs` | accès rendu | partielle : adaptateur simulé |
| `VIE-09-P03` | à l'échéance, pas de tunnel sans PSK | `controller.rs` | retrait et reprise du retrait | partielle : plan de données simulé |

## Chemin du PSK statique

Le PSK statique est produit hors de Helios. Il entre dans la configuration de la
gateway ou dans un profil d'Orion, sa forme est jugée au chargement, la gateway
le déplace vers une table scellée (`static_psk.rs`), le tient en mémoire dans un
`SecretString` jusqu'à l'arrêt, n'en transmet qu'un engagement lié à la
transaction et le pose sur le plan de données. La clé de blocage d'un pair dont
la valeur scellée est illisible est un tirage secret.

## Écarts

Aucun n'est corrigé ici.

- **E1. Secret partagé ML-KEM effacé trop tard.** §16 demande l'effacement après
  `HKDF-Extract`, avant l'expansion. `derive_negotiated_psk` l'emprunte et fait
  les deux étapes ; chez Orion comme à la gateway, il n'est effacé qu'à la
  sortie de la portée appelante. Confirmé par la relecture :
  `derive_negotiated_psk` (`derivation.rs`, lignes 25 à 87) fait `Extract` et
  `Expand` sur un secret emprunté, effacé à la fin de la branche appelante,
  après l'encodage du PSK (`orion-core/src/key_negotiation.rs`, ligne 871 ;
  `aether-key-negotiation/src/server.rs`, ligne 121). Le type s'efface de
  lui-même (`aether/src/pq.rs`, ligne 36) : seul le moment est en défaut.
- **E2. Tampons JSON non effacés.** §16, règle 3 : le tampon d'un message qui a
  porté un engagement ou du matériel de mode est effacé après envoi.
  `write_frame` et `read_frame` utilisent un `Vec<u8>` ordinaire ;
  `send_request` sérialise en plus la requête pour n'en journaliser que la
  longueur. La relecture confirme les `Vec<u8>` ordinaires (`framing.rs`,
  lignes 53-54 et 93) ; elle n'a pas contrôlé la sérialisation supplémentaire
  de `send_request`.
- **E3. Type de clé du pilote.** Le PSK est copié dans
  `defguard_wireguard_rs::key::Key` (0.12.6), qui dérive `Clone` et ne
  s'efface pas, côté gateway (`helios-wireguard/src/kernel.rs`) et côté client
  (`orion-core/src/backend/wireguard.rs`). Contraire au tableau de §16 et à sa
  règle 1. Confirmé par la relecture : `Key` dérive `Clone` sans `Drop` ni
  `zeroize` ; les copies sont en `kernel.rs`, lignes 136 à 144, et
  `backend/wireguard.rs`, lignes 465 à 467. Sous Windows, la ligne 735 de ce
  dernier fichier en fait une copie de plus, en tableau ordinaire, pour
  `wireguard_nt`.
- **E4. Saisie libre d'un PSK statique.** §9.1 dit que l'exigence de génération
  est portée par l'outillage qui produit le PSK, jamais par une saisie libre
  dans une interface. `adopt_preshared_key` accepte une valeur collée et n'en
  juge que la forme (`orion-engine/src/service/profiles.rs`, ligne 498). Le
  commentaire de `validate_static_psk` (`derivation.rs`) affirme qu'aucune
  interface n'offre de saisie libre pour ce champ : il est faux.
- **E5. Secrets de l'opérateur en `Debug` et `Clone` dérivés.**
  `AuthoritySecrets` (`astra-operator/src/vault.rs`) porte des clés privées en
  `String` et dérive `Debug`, `Clone` et `Serialize` (`vault.rs`, lignes 269
  à 272). Il s'efface à la destruction, mais §16, règle 2, demande un `Debug` écrit à la main qui
  masque. Ces clés ne figurent pas dans le tableau de §16 : la portée de la
  règle pour elles est à trancher.

Observation hors tableau de §16 : les clés privées que `KeyNegotiationClient`
tient en `Vec<u8>` ne sont pas effacées sur les chemins d'erreur.

## Portée de la relecture

La relecture de 72aeade7 a porté sur les points des écarts, pas sur les autres
lignes du tableau. Trois lignes touchent ces écarts, `CLE-05-P05` (E3),
`OBS-05-P01` (E2, E5) et `OBS-05-P02` (E1, E3), et n'ont été relues que sur ces
points. Les 42 autres lignes du tableau n'ont pas été auditées par elle.

## Hypothèses

- `aws-lc-rs` efface à la destruction ses `PRK`, clés HMAC, secrets partagés et
  chiffrés, comme son code l'annonce ; la mémoire n'est pas relue.
- `zeroize` et `Zeroizing` effacent le tampon final. Une réallocation de
  `String` ou de `Vec` peut laisser des copies antérieures.
- La source d'entropie, le reseed après fork et la validation FIPS ne sont pas
  établis ici.
- La désinstallation d'Orion n'a pas été examinée.
- WSL2 ne vaut ni TPM, ni DPAPI, ni pilote ni pare-feu réels.

## Épreuve des contrôles

Aucune épreuve de mutation n'a été faite. `replay.py` échoue si une entrée
épinglée change, si la liste des cartes portées diffère du tableau, si un fait
du code (écarts compris) ne tient plus ou si un test nommé ne passe pas.

## Rejouer

```bash
python3 -B -I formal/implementation/rust-06/replay.py
```
