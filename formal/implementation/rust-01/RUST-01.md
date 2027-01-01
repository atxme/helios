---
task: RUST-01
batch: B41
repo_sha: 0dffcb27
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 0c87eb35264ed230a14c348466da4531b4241ceb}
  - {path: crates/aether/src/key_negotiation/mod.rs, git_blob_or_sha256: ab83e785165850895eb02f44e7bb8dbdb88e335a}
  - {path: crates/aether/src/key_negotiation/messages.rs, git_blob_or_sha256: d83486d9d8708c72798b4492fa8313a7bcc1c7c4}
  - {path: crates/aether/src/key_negotiation/tests.rs, git_blob_or_sha256: f230b118c6de06b7e9aa20475b6be1b477402406}
  - {path: crates/aether/src/key_negotiation/tests/rust01.rs, git_blob_or_sha256: 5305e045bccd69279e4f9b396724e6b32676ad2f}
  - {path: crates/aether/src/key_negotiation/kani_proofs.rs, git_blob_or_sha256: 9c52b45a1eacdd2d8239d1d71aae748f5fa7dbed}
  - {path: crates/aether/build.rs, git_blob_or_sha256: af884a741c49b1b919ebd79368c9a22f8a4f7eeb}
  - {path: crates/aether/src/key_negotiation/authentication.rs, git_blob_or_sha256: 8556e09e3137dfb04de3926453e64e6d5971447d}
  - {path: crates/aether/src/key_negotiation/derivation.rs, git_blob_or_sha256: 9cbd73dc75af0842f3268286d495722a031f830d}
  - {path: crates/aether/src/ml_dsa.rs, git_blob_or_sha256: 34196a415d0246d522c4c08c974090dec36412e1}
  - {path: crates/aether/src/pq.rs, git_blob_or_sha256: 4a4d3da273ab9b9b4793f516acdd9f7f4f07f519}
  - {path: crates/aether/src/wg.rs, git_blob_or_sha256: 0ef23750a0dfdf7c1d7100d58380ce11889b6e50}
  - {path: crates/aether/src/certificates/encoding.rs, git_blob_or_sha256: 3ead685b9dd70c2f6f81fc0085e78879096d0100}
  - {path: crates/aether-key-negotiation/src/framing.rs, git_blob_or_sha256: 4bfca4e20df3f8326400d94476e14ed1da3b4c25}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: 8c363a7ddb661dba57bbb6935e58f8a99b35e845}
  - {path: crates/aether-key-negotiation/src/client.rs, git_blob_or_sha256: 014a93a5ca2491c50809b3633ff5b6cfe08a7deb}
  - {path: crates/aether-key-negotiation/src/tests/framing_bound.rs, git_blob_or_sha256: 2a4d6ce3b53b588f0d1fa995645b7b9406fd4521}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: crates/orion-core/src/config.rs, git_blob_or_sha256: 7afcec0e501ace072e5678b4f935205ca9c36fd8}
  - {path: formal/implementation/rust-01/replay.py, git_blob_or_sha256: 736725e847eca079e0b4a8635e09024d6ffc49bb}
tool:
  name: kani
  version: "0.68.0 (CBMC 6.11.0), toolchain nightly-2026-08-21 ; tests cargo 1.100.0"
command: python3 -B formal/implementation/rust-01/replay.py
bounds: champs préfixés de 0 à 4 octets et suffixe de 0 à 4 octets ; unwind 16 à 100 selon le harnais ; Kani sous prlimit 8 Gio pour la production ; hôte WSL2
verdict: ouverte
limits: Détail du verdict : établie sous hypothèses pour les cartes marquées « établie » ; FIL-01-P02 et P08 en écart ; les autres partielles ou non couvertes. ML-DSA, ML-KEM, SHA-256, HKDF et HMAC ne sont pas traversés par Kani ; l'injectivité des encodages est un argument appuyé sur les tests et les harnais des préfixes, pas une preuve sur la fonction entière
reviewer: une relecture indépendante de 12d8efca ; les retouches qui la suivent ne sont pas relues
artifacts: journaux non conservés ; la commande les régénère
---

# RUST-01 : encodages, octets signés, dérivation et contrôles de certificat

Auteur : producteur de B41 (Claude Sonnet 5.6).

## Lire le tableau

Chemins : `A/` vaut `crates/aether/src/key_negotiation/`, `N/` vaut
`crates/aether-key-negotiation/src/`, `H/` vaut
`crates/heliosd/src/key_negotiation/`. Les lignes sont celles de `repo_sha`.
Les tests nommés `rust01_*` sont ajoutés par ce lot ; les autres existaient et
ont été lus puis exécutés. « K » renvoie à un harnais Kani de
`A/kani_proofs.rs`.

| Carte | Clause du contrat, en bref | Code | Contrôle | État |
| --- | --- | --- | --- | --- |
| `IDE-04-P01` | version 2 (§3.4) | `A/messages.rs:78` | `a_version_one_certificate_is_refused`, `rust01_each_certificate_check_refuses_alone`, K `certificate_failing_a_field_check` | établie |
| `IDE-04-P02` | rôle attendu (§3.4) | `A/messages.rs:82` | `rust01_each_…`, K `certificate_failing_a_field_check` (rôle client attendu) | établie |
| `IDE-04-P03` | série de 16 octets non nulle (§3.4) | `A/messages.rs:79`, type `[u8; 16]` | `rust01_each_…`, `rust01_fixed_length_arrays_…`, K `certificate_failing_a_field_check` | établie |
| `IDE-04-P04` | signé par une CA-PQ en vigueur ; leaf gateway auto-signée refusée sous ancre (§3.4) | `A/messages.rs:105`, `verify` de la réponse `A/messages.rs:354`, `crates/orion-core/src/config.rs:360` | `rust01_each_…` (autre autorité), `a_certificate_signed_outside_its_context_is_refused`, les tests `*_gateway_leaf_*` d'`aether` et d'`orion-core` | **partielle** : signature sous l'ancre fournie et refus de la leaf auto-signée sous ancre établis ; `issuer ≠ subject`, exigé par la carte, n'est jamais comparé par `PqCertificate::verify` (E1). Quelles ancres sont en vigueur n'est pas vérifié |
| `IDE-04-P05` | clé WireGuard, sujet, empreinte admise (§3.4) | `A/messages.rs:83`, `:84`, `:572` ; `H/protocol.rs:113` | `rust01_each_…`, `rust01_a_certificate_of_another_wireguard_key_is_refused`, `a_fingerprint_that_is_not_admitted_…`, `empty_issuer_and_fingerprint_sets_…` | établie dans `aether` ; l'égalité de la clé de la requête avec celle du pair admis (`H/protocol.rs:113`) est lue, non testée par ce lot |
| `IDE-04-P06` | début avant fin, 825 jours au plus (§3.4) | `A/messages.rs:87`, `:90`, `:124` | `verification_refuses_…825_days`, `issuance_refuses_…825_days`, K `lifetime_bound_is_exact`, K `longer_than_825_days` | établie |
| `IDE-04-P07` | valide à l'instant, bornes incluses (§3.4) | `A/messages.rs:85` | `rust01_each_…` (bornes acceptées, une seconde au-delà refusée), K `certificate_failing_a_field_check` | établie |
| `IDE-04-P08` | clés ML-DSA-87 de longueur et de forme valides (§3.4, §4.2) | `A/messages.rs:97`, `crates/aether/src/ml_dsa.rs:211` | `rust01_each_…` (2 591 octets), `a_key_or_signature_of_the_wrong_length_…`, clés WireGuard non canoniques | établie pour la longueur ; la forme FIPS 204 est confiée à AWS-LC, aucun contrôle distinct n'est mis à l'épreuve |
| `IDE-04-P09` | une seule empreinte (§8.1) | `A/messages.rs:157` | `certificate_request_and_response_signed_bytes_…`, `the_negotiation_values_are_pinned`, `rust01_every_certificate_field_…` | établie |
| `IDE-04-P10` | le commit revérifie le certificat (§11.2) | `H/protocol.rs:765`, `:1063` | `a_client_certificate_that_expires_while_preparing_…`, `a_client_whose_pinned_identity_changes_…`, `a_client_still_valid_at_the_commit_commits` | partielle : expiration et changement d'épingle testés ; changement d'ancre ou de délégation au commit lu seulement |
| `IDE-04-E01` | négociation nominale avec les deux certificats | `H/protocol.rs`, `A/messages.rs:354` | `a_client_still_valid_at_the_commit_commits`, `a_ca_issued_gateway_leaf_verifies_under_the_domain_anchor` | partielle : les deux côtés séparément, aucun essai Orion et gateway ensemble dans ce lot |
| `IDE-04-E02` | leaf auto-signée refusée par Orion | `A/messages.rs:354`, `config.rs:360` | `a_self_signed_gateway_leaf_is_refused_with_an_anchor`, `…_with_a_trust_block` | établie |
| `FIL-01-P01` | 65 536 octets au plus, jugés avant allocation (§4.1) | `N/framing.rs:90` avant `:93` | `rust01_the_frame_length_is_judged_before_the_payload`, `the_worst_case_frame_fits_the_bound` (requête seule) | borne établie par essai côté lecture gateway (refus sans attendre le contenu) ; « avant allocation » est établi par lecture seule (`N/framing.rs:90` avant `:93`) ; le client partage `read_frame` sans être piloté |
| `FIL-01-P02` | champs autorisés seulement (§4.1, §8) | `deny_unknown_fields` de `A/messages.rs` et `N/framing.rs:20`, `:34` ; matériaux `A/messages.rs:468`, `:646` | `rust01_every_wire_object_…` (inconnu et doublon), `rust01_the_envelope_…`, `rust01_mode_material_…`, `unknown_fields_are_rejected`, `rust01_the_public_error_currently_accepts_…` | **écart** sur `PublicError` (E4) ; établie pour les autres objets |
| `FIL-01-P03` | représentations canoniques (§4.1) | `A/mod.rs:152`, `:178` ; `crates/aether/src/wg.rs:101` | les quatre `*_with_a_non_canonical_key_…`, `an_uppercase_gateway_fingerprint_…`, `rust01_a_non_canonical_signature_text_…`, `rust01_mode_material_…` (engagement en majuscules), K `only_lowercase_sha256_text` | établie pour clés, hexadécimal et signatures ; le base64 est jugé à la vérification et non au décodage ; `server_name` : voir `P08` |
| `FIL-01-P04` | longueurs du protocole (§4.1) | types de tableaux ; `A/messages.rs:468`, `:646` ; `ml_dsa.rs` | `rust01_fixed_length_arrays_…`, `rust01_mode_material_…`, `a_key_or_signature_of_the_wrong_length_…` | établie |
| `FIL-01-P05` | formes et longueurs des entrées cryptographiques (§13, rang 2) | idem, `crates/aether/src/pq.rs:111` | tests de `P04`, `malformed_public_key_is_rejected`, `malformed_ciphertext_is_rejected` | établie pour les longueurs ; formes FIPS : voir `P10` à `P12` |
| `FIL-01-P06` | version 5 et mode connu (§4.1) | `A/messages.rs:194`, `:468`, `:646` ; `N/server.rs:491` | `rust01_every_object_refuses_another_version`, `classic_mode_is_refused_at_decoding` | établie pour les objets d'`aether` ; la version du `challenge_request` (`N/server.rs:491`) est lue seulement |
| `FIL-01-P07` | identifiants et horodatage non nuls (§4.1) | `A/messages.rs:468` | `rust01_all_zero_identifiers_are_refused`, `an_all_zero_nonce_…`, `a_request_outside_the_clock_window_…`, `a_signed_commit_for_another_transaction_…` | établie pour requête, challenge, réponse, libération ; confirmation et commit ne testent pas la nullité au décodage, ils exigent l'égalité avec la transaction en cours (`N/server.rs:686`, `N/client.rs:65`) |
| `FIL-01-P08` | `server_name` DNS ASCII minuscule sans point final, 1 à 253 ; noms des certificats NFC, 255 au plus (§4.1) | `A/messages.rs:468`, `:70` ; `crates/aether/src/certificates/encoding.rs:424` | `rust01_names_outside_the_canonical_form_are_currently_accepted` (fige le comportement actuel) | **écart**, gravité basse (E2) |
| `FIL-01-P10` | ML-DSA vérifié après les contrôles d'entrée (§4.2) | `ml_dsa.rs:199`, `:211` | `a_key_or_signature_of_the_wrong_length_…`, `a_transcript_that_does_not_open_…` | établie pour la longueur et le chargement par AWS-LC |
| `FIL-01-P11` | contrôle de modulus FIPS 203 avant encapsulation (§4.2) | `pq.rs:111` ; `N/server.rs:119` | `rust01_an_unreduced_ml_kem_key_is_refused` | établie par essai ; le contrôle est dans AWS-LC, sans mutation possible |
| `FIL-01-P12` | décapsulation sur entrées validées (§9.2) | `pq.rs:125` | `malformed_ciphertext_is_rejected` | établie pour la longueur ; la clé de décapsulation est produite localement par Orion |
| `FIL-01-E01` | les cinq types de trame acceptés | `N/server.rs`, `N/client.rs` | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | établie contre un gestionnaire de test |
| `FIL-01-E02` | requête mal formée refusée avant réservation | `H/protocol.rs:56` | lecture seule | non couverte par un test de ce lot |
| `FIL-02-P01` | contexte et préfixe de domaine par type (§8) | `A/authentication.rs:152`, `ml_dsa.rs:76` | `a_certificate_signed_outside_its_context_…`, `another_types_context_refuses_…`, `rust01_no_signing_domain_…` | établie |
| `FIL-02-P02` | confirmation et commit diffèrent (§8.4) | `A/authentication.rs:129` | K `transaction_signed_bytes_are_injective` (toutes valeurs), `rust01_transaction_objects_…` | établie |
| `FIL-02-P03` | la version est signée (§8) | `A/authentication.rs:6`, `:31`, `:64`, `:93`, `:129` | les quatre `rust01_…is_signed…`, K `transaction_signed_bytes` | établie pour confirmation et commit ; une perturbation par type pour les autres |
| `FIL-02-P04` | requête injective (§8.2) | `A/authentication.rs:31` | vecteur d'octets §8, K préfixes, `rust01_every_request_field_is_signed` | établie sous hypothèses (H1, H2) |
| `FIL-02-P05` | réponse injective (§8.3) | `A/authentication.rs:64` | vecteur, K préfixes, `rust01_every_response_field_is_signed` | établie sous hypothèses (H1, H2) |
| `FIL-02-P06` | certificat client et empreinte injectifs (§8.1) | `A/authentication.rs:6`, `A/messages.rs:157` | vecteur, K préfixes, `rust01_every_certificate_field_…` (dont un octet déplacé entre sujet et émetteur) | établie sous hypothèses (H1, H2) |
| `FIL-02-P07` | aucun domaine préfixe d'un autre (§8) | `A/mod.rs:53`, `ml_dsa.rs:76` | `rust01_no_signing_domain_is_a_prefix_of_another` (les douze domaines du §8) | établie |
| `FIL-02-P08` | confirmation injective | `A/authentication.rs:129` | K `transaction_signed_bytes` | établie |
| `FIL-02-P09` | commit injectif | `A/authentication.rs:129` | K `transaction_signed_bytes` (deux commits comparés sous leur domaine), `rust01_transaction_objects_…` | établie |
| `FIL-02-P10` | libération injective, valeurs sur 32 octets (§8.4) | `A/authentication.rs:93` | `the_in_tunnel_release_signs_decoded_…`, `rust01_transaction_objects_…` | établie sous hypothèse H2 : tous les champs sont de taille fixe |
| `FIL-02-P11` | certificat gateway injectif (§8.1) | `A/authentication.rs:6` | comme `P06`, le rôle est un octet du même encodage | établie sous hypothèses (H1, H2) |
| `FIL-02-E01` | les quatre objets vérifiés dans une négociation | `N/server.rs`, `N/client.rs` | `a_negotiation_ends_with_a_commit_…` | établie contre un gestionnaire de test |
| `AUT-01-P20` | tout champ engagé de la requête modifie les octets (§8.2) | `A/authentication.rs:31` | `rust01_every_request_field_is_signed` (13 champs de la carte) | établie par une perturbation par champ ; au-delà, repose sur `H2` |
| `AUT-01-P21` | idem pour la réponse (§8.3) | `A/authentication.rs:64` | `rust01_every_response_field_is_signed` (11 champs de la carte) | établie par une perturbation par champ ; au-delà, repose sur `H2` |
| `AUT-01-E01` | accord nominal | `H/protocol.rs`, `N/` | `a_negotiation_ends_with_a_commit_…`, `a_client_still_valid_at_the_commit_commits` | partielle : pas d'Orion contre la gateway |
| `AUT-01-E02` | relais sur une autre connexion | `N/server.rs` | aucun | non couverte : atteignabilité de modèle |

## Entrées de dérivation

Aucune carte `CLE-01` ne nomme `RUST-01` (la seule carte Rust, `CLE-01-P04`,
nomme `RUST-06`), alors que le registre des tâches range `CLE-01` dans les
obligations de `RUST-01` et que son livrable cite les entrées de dérivation.
Constaté pour elles : `the_derived_psk_matches_the_specified_hkdf_info` écrit
le sel et l'`info` du §10 depuis le texte et retrouve le même PSK
(`A/derivation.rs:25`, `:35`, `:60`), et `the_negotiation_values_are_pinned`
fige le résultat. `CLE-01-P04` reste à `RUST-06`.

## Hypothèses

- `H1` : SHA-256 est sans collision. La requête et la réponse engagent le
  certificat par son empreinte.
- `H2` : la suite des champs est fixe pour un domaine, chaque champ est de
  taille fixe ou préfixé par sa longueur `u32`, et un optionnel par `0` ou `1`.
  L'encodage se relit donc d'une seule façon. K montre le pas élémentaire sur
  des champs de 0 à 4 octets ; le reste est une lecture des cinq encodeurs,
  confrontée aux vecteurs d'octets écrits depuis le §8.

## Harnais Kani

| Harnais (`rust01_…`) | Portée |
| --- | --- |
| `length_prefixed_fields_are_unambiguous` | champ et suffixe de 0 à 4 octets quelconques |
| `optional_fields_are_unambiguous` | idem, avec l'absence |
| `transaction_signed_bytes_are_injective` | toutes versions, tous challenges et identifiants ; les deux domaines |
| `the_lifetime_bound_is_exact_over_u64` | tout couple d'instants |
| `a_certificate_failing_a_field_check_is_refused` | version, série, rôle, instants quelconques ; sujet, émetteur et clé fixes ; rôle attendu client |
| `a_certificate_longer_than_825_days_is_refused` | tout couple d'instants et instant courant dans la fenêtre |
| `only_lowercase_sha256_text_is_accepted` | toute chaîne de 64 caractères ASCII |

Les deux harnais de certificat remplacent par `-Z stubbing` le premier contrôle
qui suit (`validate_canonical_key`) par une panique : la preuve montre que le
refus a lieu avant tout décodage et toute cryptographie. Le harnais de texte
passe par `from_utf8_unchecked` après avoir supposé l'ASCII.

## Écarts

- `E1`, carte contre contrat, confiance haute. `IDE-04-P04` exige pour toute
  leaf gateway acceptée `issuer ≠ subject`. Le §3.4 garde la leaf auto-signée
  épinglée d'un profil sans ancre, et le code aussi (`A/messages.rs:354`,
  `config.rs:360`). Sous ancre, le code s'appuie sur la signature et ne compare
  pas les noms.
- `E2`, code contre contrat, **gravité basse**. `PqCertificate::verify`
  accepte un certificat signé par l'autorité dont le sujet est en NFD, long de
  300 octets ou vaut `Gateway.Example.` ; `KeyNegotiationRequest::validate`
  accepte les `server_name` `Gateway.Example.`, `a` répété 300 fois et `é`.
  Le §4.1 exige le refus de ces formes. Le test permanent cité au tableau fige
  ce comportement. Gravité basse : la gateway exige l'égalité exacte avec le
  nom servi (`A/messages.rs:533`) ; Orion exige que le sujet égale le nom du
  profil ; les noms sont préfixés par leur longueur dans les octets signés ;
  l'admission repose sur l'empreinte et la clé WireGuard ; l'enrôlement v5
  impose déjà NFC et 255 octets aux noms de clients
  (`A/enrollment.rs`, `validate_requested_name`). À savoir avant de corriger :
  les scripts de provisionnement admettent une adresse IP comme nom de serveur
  (`scripts/key-negotiation-setup.sh:63`), et resserrer
  `validate_server_name`, qui admet majuscules, point final et `_`
  (`crates/aether/src/certificates/encoding.rs:424`), toucherait aussi les
  transitions, les révocations, les objets de récupération et l'identifiant
  WebAuthn.
- `E3`, pas un défaut. Le matériau de l'autre mode est écrit `null` par les
  versions actuelles ; `null` et l'absence se décodent et se signent à
  l'identique. Les §7.1 et §7.2 devraient dire « absent ou `null` ».
- `E4`, code contre contrat. `PublicError`
  (`crates/aether-key-negotiation/src/error.rs`) n'a pas
  `deny_unknown_fields`, contre le §4.1 : un membre inconnu dans l'objet
  `error` d'une réponse est accepté. Aucun effet de sécurité constaté.

## Épreuve des contrôles

Chaque mutation a été appliquée au code de production, le test lancé, puis le
fichier restauré. Toutes ont fait échouer le test visé.

| Mutation | Contrôle qui échoue |
| --- | --- |
| série nulle non contrôlée ; borne haute rendue exclusive | `rust01_each_certificate_check_refuses_alone` |
| clé WireGuard du certificat non comparée | `rust01_a_certificate_of_another_wireguard_key_is_refused` |
| `deny_unknown_fields` retiré de `PskRelease` ; de `ClientMessage` | `rust01_every_wire_object_…` ; `rust01_the_envelope_…` |
| version du commit non contrôlée | `rust01_every_object_refuses_another_version` |
| challenge nul accepté | `rust01_all_zero_identifiers_are_refused` |
| longueur du chiffré non contrôlée | `rust01_mode_material_…` |
| décodage qui rogne les blancs | `rust01_a_non_canonical_signature_text_is_refused` |
| domaine du commit changé | `rust01_no_signing_domain_…` |
| `server_name`, durée du PSK, émetteur, transaction retirés des octets signés | les quatre `rust01_…is_signed…`, chacun pour son objet |
| borne de longueur de trame retirée | `rust01_the_frame_length_…` |
| préfixe de longueur retiré ; marque d'optionnel retirée | K `length_prefixed_…` ; K `optional_fields_…` |
| transaction retirée ; majuscule `A` acceptée | K `transaction_signed_bytes_…` ; K `only_lowercase_…` |
| série nulle non contrôlée ; borne de 825 jours décalée d'une seconde | K `failing_a_field_check` ; K `longer_than_825_days` et `lifetime_bound_is_exact` |

Sans mutation : `rust01_fixed_length_arrays_…` (la longueur vient du type) et
`rust01_an_unreduced_ml_kem_key_is_refused` (le contrôle est dans AWS-LC ;
l'essai garde pour témoin la même clé, acceptée avant altération).

## Rejouer

`python3 -B formal/implementation/rust-01/replay.py` refuse une entrée qui a
changé, une carte du registre absente du tableau, un test nommé qui n'a pas
tourné ou pas réussi, et une exécution Kani qui ne vérifie pas exactement les
harnais nommés. `--static` ne construit rien et ne rend aucun verdict.
