---
task: RUST-05
batch: B43
repo_sha: 3868e594
inputs:
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 0c87eb35264ed230a14c348466da4531b4241ceb}
  - {path: formal/properties/prop-obs/prop-obs.yaml, git_blob_or_sha256: f9a5cbc34ef6c49c6e74241fd94e377caeedda23}
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 2e5d836a83e3c894145c2338956b8567b4633412}
  - {path: Cargo.toml, git_blob_or_sha256: 030f171b25794d0a77972dbe9709b9bc6045e586}
  - {path: crates/aether-key-negotiation/src/framing.rs, git_blob_or_sha256: 4bfca4e20df3f8326400d94476e14ed1da3b4c25}
  - {path: crates/aether-key-negotiation/src/endpoint.rs, git_blob_or_sha256: 53959970d977a5bf6aa647201b3a9ceec69b14fd}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: 8c363a7ddb661dba57bbb6935e58f8a99b35e845}
  - {path: crates/aether-key-negotiation/src/client.rs, git_blob_or_sha256: 014a93a5ca2491c50809b3633ff5b6cfe08a7deb}
  - {path: crates/aether-key-negotiation/src/error.rs, git_blob_or_sha256: af0a38ab6d7d53fd26e99ad1698444e6caf681f4}
  - {path: crates/aether-key-negotiation/src/lib.rs, git_blob_or_sha256: 565487bd78544bf1f3caacfa30eb8378cefc7793}
  - {path: crates/aether-key-negotiation/src/door.rs, git_blob_or_sha256: 7d7e20ccb28975da6ed5d8bf4259a38194c886ac}
  - {path: crates/aether-key-negotiation/src/tests/framing_bound.rs, git_blob_or_sha256: 2a4d6ce3b53b588f0d1fa995645b7b9406fd4521}
  - {path: crates/aether-key-negotiation/src/tests/transport.rs, git_blob_or_sha256: 5744405ab34de01cbb5be7dc830f5b31566c5746}
  - {path: crates/aether/src/key_negotiation/messages.rs, git_blob_or_sha256: d83486d9d8708c72798b4492fa8313a7bcc1c7c4}
  - {path: crates/aether/src/key_negotiation/mod.rs, git_blob_or_sha256: ab83e785165850895eb02f44e7bb8dbdb88e335a}
  - {path: crates/aether/src/key_negotiation/tests.rs, git_blob_or_sha256: f230b118c6de06b7e9aa20475b6be1b477402406}
  - {path: crates/aether/src/key_negotiation/tests/rust01.rs, git_blob_or_sha256: 5305e045bccd69279e4f9b396724e6b32676ad2f}
  - {path: crates/aether/src/pq.rs, git_blob_or_sha256: 4a4d3da273ab9b9b4793f516acdd9f7f4f07f519}
  - {path: crates/aether/src/ml_dsa.rs, git_blob_or_sha256: 34196a415d0246d522c4c08c974090dec36412e1}
  - {path: crates/aether/src/wg.rs, git_blob_or_sha256: 0ef23750a0dfdf7c1d7100d58380ce11889b6e50}
  - {path: crates/helios-api/src/key_negotiation.rs, git_blob_or_sha256: 54e280f1687ab926b8a07678c6da8b61ea834c74}
  - {path: crates/helios-api/src/lib.rs, git_blob_or_sha256: d33f484d6e3432653196804ee995276eaa0072f6}
  - {path: crates/helios-api/src/speedtest/udp.rs, git_blob_or_sha256: 7db47e9ccaedc3dde623373b9f5005507f718a87}
  - {path: crates/orion-core/src/certificate_http.rs, git_blob_or_sha256: 5939c7e3e2512a81aa3695bad012c6c9b0c9ba3d}
  - {path: crates/orion-core/src/gateway_admin.rs, git_blob_or_sha256: c6d79999a30e61cecb67a7a89907541df09c8b57}
  - {path: crates/orion-core/src/operator_rotations.rs, git_blob_or_sha256: 073e29f12e45a3241d9a3378ae19644916fdd5dc}
  - {path: crates/astra-operator/src/origin.rs, git_blob_or_sha256: a83911d13d6342e35456428090b1848391ada94f}
  - {path: crates/astra-operator/src/tunnel.rs, git_blob_or_sha256: 870dea4dffa687c2af2627ee4f1cdeec03755eae}
  - {path: fuzz/Cargo.toml, git_blob_or_sha256: f644e2686ed7b77e4845572b15c1b2b46bdb32fa}
  - {path: fuzz/README.md, git_blob_or_sha256: 47e7db4e3a1c8f8a53fbe41f2f34e80ebd15444a}
  - {path: .github/workflows/fuzz.yml, git_blob_or_sha256: 48a468a14b3330bc6f468b8c42e7fffa25c73432}
  - {path: formal/implementation/rust-05/replay.py, git_blob_or_sha256: 76f1bbc6a166675c55ed9266477ff10adfe9b4e0}
  - {path: tools/helios/src/api.rs, git_blob_or_sha256: b21ef6148ff510c1ba8e80d78f8a4c05f826f417}
  - {path: tools/helios/src/app_update.rs, git_blob_or_sha256: 45deea164303312b69262628211f697d77121cbb}
  - {path: tools/helios/src/campaign.rs, git_blob_or_sha256: 469b994d60a5d1013bf723497f5ed38b2978a294}
tool:
  name: tests cargo ciblés et contrôles de lecture
  version: "cargo 1.100.0"
command: python3 -B -I formal/implementation/rust-05/replay.py
bounds: tests nommés sur l'hôte WSL2 ; aucune exécution de fuzzing, de Kani ni de Miri dans ce lot
verdict: ouverte
limits: aucune campagne libFuzzer ni AddressSanitizer exécutée par ce lot ; Miri n'est pas retenu par TOOLS-PIN ; harnais Kani de RUST-01 non rejoués ; deux surfaces de négociation sans cible de fuzzing (corps du release, lecture de trame et transport QUIC) ; paramètres QUIC lus et non observés ; écarts E2 et E4 de RUST-01 toujours présents ; lints de panique et d'unsafe non rejoués (clippy non lancé)
reviewer: une relecture indépendante de 3dc84440, sans point bloquant ; les retouches qui la suivent ne sont pas relues
artifacts: journaux non conservés ; la commande les régénère
---

# RUST-05 : comportements indéfinis et entrées

Auteur : producteur de B43 (Claude Sonnet 5.6).

## Lire les tableaux

`repo_sha` fixe les numéros de ligne. « Établie » vaut pour le périmètre dit sur
la ligne, sous les hypothèses H1 à H3. Les ancres `A…` sont vérifiées une à une
par le rejeu.

## Cartes

| Carte | Clause, en bref | Contrôle | État |
| --- | --- | --- | --- |
| `FIL-01-P01` | 65 536 octets au plus, jugés avant allocation (§4.1) | A1, A2 ; `rust01_the_frame_length_is_judged_before_the_payload` | établie côté lecture gateway ; le client partage `read_frame` sans être piloté ; « avant allocation » vient de la lecture A1 puis A2 |
| `FIL-01-P02` | champs autorisés seulement | A4, A5 ; `rust01_every_wire_object_…`, `rust01_the_envelope_…`, `unknown_fields_are_rejected`, `rust01_the_public_error_currently_accepts_…` | **écart** : `PublicError` (A6) accepte un membre inconnu (E4 de RUST-01, toujours présent) |
| `FIL-01-P03` | représentations canoniques | `rust01_a_non_canonical_signature_text_is_refused`, `a_request_with_a_non_canonical_key_is_refused` | établie pour les clés de la requête et le texte de signature ; les autres objets sont couverts par la fiche RUST-01 |
| `FIL-01-P04` | longueurs du protocole | `rust01_fixed_length_arrays_…`, `rust01_mode_material_…`, `a_key_or_signature_of_the_wrong_length_…` | établie |
| `FIL-01-P05` | formes et longueurs des entrées cryptographiques | `malformed_public_key_is_rejected`, `malformed_ciphertext_is_rejected` | établie pour les longueurs ; contrôles FIPS : RUST-07 |
| `FIL-01-P06` | version 5 et mode connu | `rust01_every_object_refuses_another_version`, `classic_mode_is_refused_at_decoding` | établie pour les objets d'`aether` |
| `FIL-01-P07` | identifiants et horodatage non nuls | `rust01_all_zero_identifiers_are_refused` | partielle : requête, challenge, réponse, libération ; confirmation et commit exigent l'égalité avec la transaction (fiche RUST-01) |
| `FIL-01-P08` | noms canoniques | `rust01_names_outside_the_canonical_form_are_currently_accepted` | **écart** (E2 de RUST-01, toujours présent) |
| `FIL-01-P10` | ML-DSA vérifié après les contrôles d'entrée | `a_key_or_signature_of_the_wrong_length_…` ; RUST-07 | établie pour la longueur |
| `FIL-01-P11` | contrôle de modulus FIPS 203 avant encapsulation | `rust01_an_unreduced_ml_kem_key_is_refused` ; RUST-07 | établie par essai |
| `FIL-01-P12` | décapsulation sur entrées validées | `malformed_ciphertext_is_rejected` ; RUST-07 | établie pour la longueur du chiffré ; clé de décapsulation produite localement |
| `FIL-01-E01` | les cinq types de trame acceptés | `a_negotiation_ends_with_a_commit_and_a_closed_connection` | établie contre un gestionnaire de test |
| `FIL-01-E02` | requête mal formée refusée avant réservation | aucun | non couverte par un test |
| `OBS-04-P01` | longueur jugée avant allocation, 0 et plus de 65 536 refusés | A1, A2 ; `rust01_the_frame_length_…` | établie côté lecture gateway |
| `OBS-04-P02` | corps du release borné à 32 Kio avant désérialisation | A7, A8, A9 ; `a_body_the_api_cannot_use_never_reaches_the_state_machine` | établie pour le gestionnaire (413 sans appel) ; la borne de route A7 est lue |
| `OBS-04-P03` | un flux bidirectionnel, aucun unidirectionnel, fenêtres de 196 620, datagrammes de 1 200 | A10 à A15, A22, A23 | **partielle** : configuration lue aux deux bouts, aucun test ne l'observe |
| `OBS-04-P05` | pire message valide sous les bornes | `the_worst_case_frame_fits_the_bound` | **partielle** : la requête seule, avec un nom court ; ni la réponse ni le corps du release |
| `OBS-04-E01` | déroulement au pire cas | `a_negotiation_ends_with_a_commit_…` | non couverte au pire cas : atteignabilité de modèle ou de mesure |

## Ancres

| Ancre | Fichier et ligne | Texte attendu |
| --- | --- | --- |
| A1 | `crates/aether-key-negotiation/src/framing.rs:90` | `if length == 0 \|\| length > MAX_KEY_NEGOTIATION_MESSAGE_BYTES` |
| A2 | `crates/aether-key-negotiation/src/framing.rs:93` | `vec![0u8; length]` |
| A3 | `crates/aether-key-negotiation/src/framing.rs:103` | `serde_json::from_slice(&bytes)` |
| A4 | `crates/aether-key-negotiation/src/framing.rs:20` | `deny_unknown_fields` |
| A5 | `crates/aether-key-negotiation/src/framing.rs:34` | `deny_unknown_fields` |
| A6 | `crates/aether-key-negotiation/src/error.rs:20` | `#[serde(tag = "code", content = "message", rename_all = "snake_case")]` |
| A7 | `crates/helios-api/src/lib.rs:927` | `key_negotiation::MAX_RELEASE_BODY_BYTES` |
| A8 | `crates/helios-api/src/key_negotiation.rs:204` | `if body.len() > MAX_RELEASE_BODY_BYTES` |
| A9 | `crates/helios-api/src/key_negotiation.rs:207` | `serde_json::from_slice(&body)` |
| A10 | `crates/aether-key-negotiation/src/endpoint.rs:63` | `max_concurrent_uni_streams(0u32.into())` |
| A11 | `crates/aether-key-negotiation/src/endpoint.rs:355` | `max_concurrent_bidi_streams(1u32.into())` |
| A12 | `crates/aether-key-negotiation/src/endpoint.rs:461` | `max_concurrent_bidi_streams(0u32.into())` |
| A13 | `crates/aether-key-negotiation/src/endpoint.rs:67` | `receive_window(RECEIVE_WINDOW.into())` |
| A14 | `crates/aether-key-negotiation/src/endpoint.rs:35` | `mtu_discovery_config(None)` |
| A15 | `crates/aether-key-negotiation/src/endpoint.rs:36` | `initial_mtu(SAFE_UDP_PAYLOAD)` |
| A16 | `crates/orion-core/src/certificate_http.rs:26` | `body.len().saturating_add(chunk.len()) > limit` |
| A17 | `crates/orion-core/src/gateway_admin.rs:200` | `body.len().saturating_add(chunk.len()) > MAX_BODY_BYTES` |
| A18 | `crates/orion-core/src/operator_rotations.rs:416` | `body.len().saturating_add(chunk.len()) > max_bytes` |
| A19 | `crates/helios-api/src/speedtest/udp.rs:51` | `socket.recv_from(&mut buffer)` |
| A20 | `crates/astra-operator/src/origin.rs:403` | `response.bytes()` |
| A21 | `crates/astra-operator/src/tunnel.rs:349` | `response.bytes()` |
| A22 | `crates/aether-key-negotiation/src/endpoint.rs:66` | `stream_receive_window(RECEIVE_WINDOW.into())` |
| A23 | `crates/aether-key-negotiation/src/endpoint.rs:37` | `min_mtu(SAFE_UDP_PAYLOAD)` |
| A24 | `crates/astra-operator/src/origin.rs:251` | `response.bytes()` |
| A25 | `crates/astra-operator/src/tunnel.rs:484` | `response.bytes()` |
| A26 | `crates/astra-operator/src/tunnel.rs:956` | `response.bytes()` |
| A27 | `tools/helios/src/api.rs:102` | `response.text()` |
| A28 | `tools/helios/src/app_update.rs:221` | `response.text()` |
| A29 | `tools/helios/src/campaign.rs:428` | `r.json().await` |

## Surfaces d'entrée

Une ligne par famille d'entrées venant d'un autre processus, du réseau ou d'un
fichier. La colonne des cibles nomme des fichiers de `fuzz/fuzz_targets/` ; le
rejeu exige que les 24 cibles présentes y soient toutes, et aucune autre. La
correspondance cible vers surface vient du tableau de `fuzz/README.md` et des
appels de chaque cible ; la couverture atteinte n'est pas mesurée ici.

| Surface | Entrée et borne | Cibles de fuzzing | Constat |
| --- | --- | --- | --- |
| S1 | messages de négociation QUIC, `crates/aether-key-negotiation/src/framing.rs` (A1 à A3) | `negotiation_messages`, `negotiation_material` | les types JSON et la préparation du matériel sont visés ; `read_frame`, le préfixe de longueur et le transport ne le sont pas |
| S2 | corps du release dans le tunnel, `crates/helios-api/src/key_negotiation.rs` (A7 à A9) | aucune | aucune source de `fuzz/` ne nomme `PskRelease` |
| S3 | API d'administration, `crates/helios-api/src/lib.rs` | `gateway_api` | le README de `fuzz/` limite le corps joué à deux routes |
| S4 | configuration TOML et pare-feu | `gateway_config` | |
| S5 | état persisté, transactions de confiance, objets signés, certificats DER, adresses | `gateway_state_machine`, `trust_transaction`, `signed_object`, `x509_documents`, `tunnel_addresses` | |
| S6 | fichiers, code d'appareil et guichet d'enrôlement | `enrollment_files`, `enrolment_code`, `enrolment_door`, `enrolment_admission` | |
| S7 | canal Astra–Helios, portes d'Astra | `astra_channel`, `astra_public`, `astra_private`, `astra_door` | |
| S8 | campagne de rotation et clé de sécurité | `operator_campaign`, `campaign_approval`, `security_key` | |
| S9 | IPC et profil d'Orion | `orion_ipc`, `orion_profile` | |
| S10 | manifestes de mise à jour et coffres | `publisher_manifests`, `vault_container` | |
| S11 | réponses HTTP lues par Orion, `crates/orion-core/src/certificate_http.rs`, `crates/orion-core/src/gateway_admin.rs`, `crates/orion-core/src/operator_rotations.rs` | aucune | bornées au fil de la réception (A16 à A18) ; ces trois lectures seulement ont été relevées |
| S12 | datagrammes du test de débit, `crates/helios-api/src/speedtest/udp.rs` | aucune | tampon de réception fixe (A19) ; analyse des trames non relue |
| S13 | réponses HTTP lues par l'outil opérateur, `crates/astra-operator/src/origin.rs`, `crates/astra-operator/src/tunnel.rs` | aucune | constat O1 |
| S14 | réponses HTTP de la gateway lues par la CLI `helios`, `tools/helios/src/api.rs`, `tools/helios/src/app_update.rs`, `tools/helios/src/campaign.rs` | aucune | constat O2 |

Ne sont pas inventoriées : les interfaces web (cibles `fuzz/frontend/`), les
sorties de commandes et d'API système lues par Orion et heliosd, les variables
d'environnement, le pilote WireGuard-NT et le noyau.

## Code `unsafe`

Blocs et déclarations `unsafe` par paquet, hors fichiers de test nommés ; les
modules `#[cfg(test)]` internes sont comptés.

| Marque | Paquet | Occurrences |
| --- | --- | --- |
| U | `apps/orion/src-tauri` | 43 |
| U | `crates/aether-fido` | 33 |
| U | `crates/aether` | 10 |
| U | `crates/helios-api` | 3 |
| U | `crates/heliosd` | 7 |
| U | `crates/orion-core` | 134 |
| U | `crates/orion-engine` | 44 |
| U | `tools/helios` | 6 |

Aucun décodeur de négociation (`aether-key-negotiation`, `aether` pour
`key_negotiation`, `pq` et `ml_dsa`, `heliosd` et `helios-api` pour la
négociation) ne contient de code `unsafe`, hors le harnais Kani.
`aether-key-negotiation` porte `#![forbid(unsafe_code)]`. Les occurrences
ailleurs sont des appels au système ou à AWS-LC ; leur absence de comportement
indéfini n'est vérifiée par aucun outil de ce lot. L'espace de travail interdit
un bloc `unsafe` non commenté (`undocumented_unsafe_blocks = "deny"`), règle de
clippy non rejouée ici.

## Outillage retenu et exécuté

| Outil | Dans ce lot |
| --- | --- |
| tests cargo | exécutés, noms dans `replay.py` |
| cargo-fuzz (libFuzzer, ASan) | **non exécuté** ; la campagne planifiée (`.github/workflows/fuzz.yml`) n'est pas consultée, aucun résultat n'en est importé |
| Kani | non rejoué ; les harnais sont ceux de RUST-01 et RUST-02 |
| Miri | non retenu par TOOLS-PIN, non exécuté |

## Hypothèses

- `H1` : la pile QUIC et TLS (`quinn`, `rustls`) applique les limites de flux,
  de fenêtre et de datagramme qu'on lui configure.
- `H2` : `serde_json` et `serde` refusent ce que les attributs des types
  déclarent refuser, sans comportement indéfini.
- `H3` : AWS-LC traite sans comportement indéfini les entrées de longueur
  contrôlée.

## Écarts et constats

- `E2` et `E4` de la fiche RUST-01 (noms non canoniques acceptés ; `PublicError`
  sans `deny_unknown_fields`) sont toujours dans le code. Ce lot ne les corrige
  pas.
- `O1`, constat, pas un écart de carte : l'outil opérateur lit la réponse
  entière (`response.bytes()`) puis compare sa taille, en cinq endroits :
  `origin.rs:251` (A24) et `:403` (A20), `tunnel.rs:349` (A21), `:484` (A25) et
  `:956` (A26). La borne ne précède pas l'allocation. Aucune clause de FIL-01
  ni d'OBS-04 ne couvre ces lectures ; le pair est l'autorité ou la gateway.
- `O2`, constat, pas un écart de carte : la CLI `helios` lit les réponses de la
  gateway sans aucune borne de taille, par `response.text()`
  (`tools/helios/src/api.rs:102` et suivantes, A27 ; `app_update.rs:221`, A28)
  et par `r.json()` (`campaign.rs:428`, A29). Aucune clause de FIL-01 ni
  d'OBS-04 ne les couvre.

## Verdict

**Ouverte.** Deux écarts subsistent (`FIL-01-P02`, `FIL-01-P08`), des cartes
restent partielles ou non couvertes, et aucun résultat de fuzzing ni d'analyse
de comportement indéfini n'est produit par ce lot.

## Rejouer

`python3 -B -I formal/implementation/rust-05/replay.py` refuse une entrée qui a
changé, une carte absente du tableau, une ancre déplacée, une cible de fuzzing
oubliée, un décompte `unsafe` différent et un test nommé qui n'a pas réussi.
`--static` ne construit rien et ne rend aucun verdict. Tout autre argument est
refusé avant toute action.
