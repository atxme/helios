---
task: RUST-07
batch: B43
repo_sha: 3868e594
inputs:
  - {path: formal/properties/prop-obs/prop-obs.yaml, git_blob_or_sha256: f9a5cbc34ef6c49c6e74241fd94e377caeedda23}
  - {path: formal/properties/prop-cle/prop-cle.yaml, git_blob_or_sha256: 1efd1e097fa739772d6765d14abd868764d5013e}
  - {path: Cargo.toml, git_blob_or_sha256: 030f171b25794d0a77972dbe9709b9bc6045e586}
  - {path: Cargo.lock, git_blob_or_sha256: 5a47e33f1a0ed466b8c7efee2f5161c462af1f34}
  - {path: deny.toml, git_blob_or_sha256: f91a37291258a3fe0b0782b11a89afebb9cc9643}
  - {path: .cargo/audit.toml, git_blob_or_sha256: 272a2f294afe804494565167416b69f045799310}
  - {path: docs/adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md, git_blob_or_sha256: 36869a2ff9b607d4abcec9942b894a53c2854e70}
  - {path: tools/xtask/src/orion_deps.rs, git_blob_or_sha256: ccb6f3c1f0028dadf3938db0ac6faaec11887dc8}
  - {path: crates/aether/src/pq.rs, git_blob_or_sha256: 4a4d3da273ab9b9b4793f516acdd9f7f4f07f519}
  - {path: crates/aether/src/ml_dsa.rs, git_blob_or_sha256: 34196a415d0246d522c4c08c974090dec36412e1}
  - {path: crates/aether/src/sig.rs, git_blob_or_sha256: 78920ddb3cbae79a2186c8cb6e1a3777f1bce597}
  - {path: crates/aether/src/random.rs, git_blob_or_sha256: 35dc5b9cd4e0dadf4ec76c1760d4aa05c1b6e790}
  - {path: crates/aether/src/x25519.rs, git_blob_or_sha256: c5389d89cfaa1f2b77d282c9d6f6808dfa8a112f}
  - {path: crates/aether/src/wg.rs, git_blob_or_sha256: 0ef23750a0dfdf7c1d7100d58380ce11889b6e50}
  - {path: crates/aether/src/key_negotiation/tests/rust01.rs, git_blob_or_sha256: 5305e045bccd69279e4f9b396724e6b32676ad2f}
  - {path: crates/orion-core/src/backend/wireguard.rs, git_blob_or_sha256: 7b7123aef3185420408590c665bdee948de72f14}
  - {path: crates/heliosd/src/key_negotiation/tests/interop.rs, git_blob_or_sha256: c46de510fe5e3e907ed4d11dd11354c1a2e3eb1f}
  - {path: formal/implementation/rust-07/replay.py, git_blob_or_sha256: 19cdb32c204088a2378e219d390800253eb0142e}
external_inputs:
  - {crate_file: aws-lc-sys-0.48.0/aws-lc/include/openssl/base.h, git_blob_or_sha256: 143f9e5c3094291e0ecd037125a25e62d12f95bc3037301786cb2335fb19e9f9}
  - {crate_file: aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_kem/mlkem/kem.c, git_blob_or_sha256: 3922156826521429eb250ccb3d54d7beacce14adce26bb3be6d1ef7864342dd3}
  - {crate_file: aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_kem/ml_kem.c, git_blob_or_sha256: 1f337efafea404d319900a043ffb2cb33ebd2e8998e99d15e6018ee7847c66ec}
  - {crate_file: aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_dsa/mldsa/sign.c, git_blob_or_sha256: b4fddbdd7c0e6acb50683dc96319ef9a77c34d7fc6ea24c7ec40bf1a567afe66}
  - {crate_file: aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/rand/internal.h, git_blob_or_sha256: 99156b5182e59aa67a33315060dbc901756d11672697f42c2e3f34978fe970a5}
  - {crate_file: aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/rand/rand.c, git_blob_or_sha256: 252351e5bf9e9f93aaf7e0d0ddf4a6a6393aa6429ea3591abf9bf408af843f6b}
  - {crate_file: defguard_wireguard_rs-0.12.6/src/key.rs, git_blob_or_sha256: 2852f471d89415b282aedd59eda3f98d1b6b916fa0dc7f2d83c64b5e61980c30}
tool:
  name: cargo deny, cargo audit, cargo tree et tests cargo ciblés
  version: "cargo 1.100.0, cargo-deny 0.22.3, cargo-audit 0.22.2 ; base d'avis 34fdd88a (2027-01-01)"
command: python3 -B -I formal/implementation/rust-07/replay.py
bounds: Cargo.lock de l'espace de travail ; graphe pour Windows x86-64, Linux x86-64 et toutes les cibles ; tests nommés sur l'hôte WSL2
verdict: ouverte
limits: écart E1 (X25519 d'Orion hors d'AWS-LC) ; aucune preuve externe ni validation FIPS importée ; ce que FIPS 203 et 204 exigent n'est pas vérifiable dans le dépôt ; cryptographie du noyau Linux, de WireGuard-NT, du TPM et de Windows non inventoriée au-delà de sa version ; fuzz/Cargo.lock et dépendances npm hors inventaire ; aucune évaluation des primitives
reviewer: une relecture indépendante de 3dc84440, sans point bloquant ; les retouches qui la suivent ne sont pas relues
artifacts: journaux non conservés ; la commande les régénère
---

# RUST-07 : dépendances cryptographiques

Auteur : producteur de B43 (Claude Sonnet 5.6).

Ce lot inventorie les bibliothèques, leurs versions et les contrats sur lesquels
le code s'appuie. Il n'évalue la solidité d'aucune primitive.

## Cartes

| Carte | Clause, en bref | Contrôle | État |
| --- | --- | --- | --- |
| `OBS-05-P05` | chaque Encaps, Decaps et Verify est précédé des contrôles d'entrée FIPS, par le code ou la bibliothèque, avec la source (§4.2) | A1 à A11 ; `malformed_public_key_is_rejected`, `malformed_ciphertext_is_rejected`, `rust01_an_unreduced_ml_kem_key_is_refused`, `a_key_or_signature_of_the_wrong_length_…` | établie sous hypothèses H1 et H2 pour ML-KEM-1024 et ML-DSA-87 ; ML-DSA-65 : longueurs lues (A12, A13), sans essai dans ce lot |
| `OBS-05-E03` | déroulement nominal `ml_kem` | `the_gateway_and_orion_derive_the_same_psk` | établie par essai, sans plan de données réel |
| `OBS-05-E04` | déroulement nominal `static_psk` | aucun | non couverte par ce lot |

## Contrôles d'entrée et source

| Opération | Contrôle | Fait par | Ancres |
| --- | --- | --- | --- |
| Encaps ML-KEM-1024 | longueur de la clé | code | A1 |
| Encaps ML-KEM-1024 | contrôle de modulus | bibliothèque, dans l'encapsulation | A3, A4 |
| Decaps ML-KEM-1024 | longueur du chiffré | code | A2 |
| Decaps ML-KEM-1024 | empreinte contenue dans la clé de décapsulation | bibliothèque | A5 |
| Verify ML-DSA-87 | longueurs de la clé et de la signature | code | A6, A7 |
| Verify ML-DSA-87 | encodage des indices et norme de `z` | bibliothèque, dans la vérification | A10, A11 |
| Verify ML-DSA-65 | longueurs de la clé et de la signature | code | A12, A13 |

Le chemin d'appel entre `aws-lc-rs` et les lignes citées de la bibliothèque est
établi par lecture ; seul l'essai du modulus l'exerce de bout en bout.

## Inventaire des dépendances

Versions verrouillées par `Cargo.lock`, empreinte de paquet tronquée à 16
caractères, dépendants directs dans le verrou (dépendances de développement et
cibles comprises).

| Marque | Caisse | Version | Empreinte | Dépendants directs |
| --- | --- | --- | --- | --- |
| D | `aws-lc-rs` | `1.20.0` | `2dbbdc8722ddc7f6` | `aether`, `aether-fido`, `aether-key-negotiation`, `aether-vault`, `astra-operator`, `ctap-hid-fido2`, `helios-escrow`, `helios-tpm`, `helios-update`, `heliosd`, `orion`, `orion-core`, `quinn-proto`, `rcgen`, `rustls`, `rustls-webpki`, `x509-parser` |
| D | `aws-lc-sys` | `0.48.0` | `82ec955e13eec806` | `aether`, `aws-lc-rs` |
| D | `rustls` | `0.23.46` | `48e13bd8c0e9365c` | `aether-key-negotiation`, `astra`, `astra-channel`, `helios`, `heliosd`, `hyper-rustls`, `quinn`, `quinn-proto`, `reqwest`, `rustls-platform-verifier`, `tokio-rustls` |
| D | `rustls-webpki` | `0.103.17` | `e3a0760a887c1482` | `rustls`, `rustls-platform-verifier` |
| D | `rustls-platform-verifier` | `0.7.1` | `1167586491e2b18b` | `reqwest` |
| D | `tokio-rustls` | `0.26.6` | `c9cc2678c2cdd569` | `astra`, `astra-channel`, `hyper-rustls`, `reqwest` |
| D | `quinn` | `0.11.12` | `4051e23e9185c255` | `aether-key-negotiation`, `orion`, `orion-core`, `reqwest` |
| D | `quinn-proto` | `0.11.19` | `0e750cca55fe4f04` | `quinn` |
| D | `rcgen` | `0.14.10` | `8774e05a7d0de114` | `aether`, `aether-key-negotiation`, `astra`, `astra-channel`, `astra-operator`, `helios`, `heliosd`, `orion`, `orion-core` |
| D | `x509-parser` | `0.18.1` | `d43b0f71ce057da0` | `aether`, `astra-operator`, `ctap-hid-fido2`, `rcgen` |
| D | `zeroize` | `1.9.2` | `85ccff8a4805aba1` | `aether`, `aether-key-negotiation`, `aether-vault`, `astra`, `astra-operator`, `aws-lc-rs`, `curve25519-dalek`, `helios`, `helios-escrow`, `helios-provisioning`, `helios-tpm`, `helios-wireguard`, `heliosd`, `orion`, `orion-core`, `orion-engine`, `rustls`, `rustls-pki-types`, `tss-esapi`, `x25519-dalek` |
| D | `subtle` | `2.6.1` | `13c2bddecc57b384` | `curve25519-dalek`, `rustls` |
| D | `defguard_wireguard_rs` | `0.12.6` | `9327282d7f25049e` | `helios-wireguard`, `orion-core` |
| D | `defguard_boringtun` | `0.7.2` | `2d7d1fd27a0f1fda` | `defguard_wireguard_rs` |
| D | `x25519-dalek` | `3.0.0` | `e7e8131a03190127` | `defguard_boringtun`, `defguard_wireguard_rs` |
| D | `curve25519-dalek` | `5.1.0` | `94c1aa5a9b7626ed` | `x25519-dalek` |
| D | `chacha20poly1305` | `0.11.0` | `9b89e1c441e926b9` | `defguard_boringtun` |
| D | `blake2` | `0.11.0` | `5b5d4d889834ee8e` | `defguard_boringtun` |
| D | `hmac` | `0.13.0` | `6303bc9732ae41b0` | `defguard_boringtun` |
| D | `ring` | `0.17.14` | `a4689e6c2294d81e` | `defguard_boringtun`, `quinn-proto`, `rustls-webpki` |
| D | `blake3` | `1.8.7` | `6d9e454fc11f7697` | `helios-provisioning` |
| D | `aes` | `0.9.4` | `fc0fc36d7440d015` | `ctap-hid-fido2` |
| D | `cbc` | `0.2.1` | `ce2dc9ee5f88d11e` | `ctap-hid-fido2` |
| D | `ctap-hid-fido2` | `3.6.1` | `fe0d3f8b069ea5c3` | `aether-fido` |
| D | `sha1` | `0.10.7` | `a978451301f4db1d` | `axum`, `tungstenite` |
| D | `sha1` | `0.11.0` | `aacc4cc499359472` | `tungstenite` |
| D | `sha2` | `0.10.9` | `a7507d819769d01a` | `wry` |
| D | `sha2` | `0.11.3` | `820083d430c52864` | `rust-embed-utils`, `tauri-codegen` |
| D | `tss-esapi` | `7.7.0` | `3f10b25a84912b89` | `helios-tpm` |
| D | `wireguard-nt` | `0.5.0` | `22b4dbcc6c93786c` | `defguard_wireguard_rs`, `orion-core` |

## Contrats attendus et preuves externes

| Caisses | Contrat dont le dépôt dépend | Appui | Preuve externe utilisée |
| --- | --- | --- | --- |
| `aws-lc-rs`, `aws-lc-sys` (AWS-LC 5.16.0, A8) | fournisseur unique (ADR-009) : ML-KEM, ML-DSA, Ed25519, X25519, AEAD, HKDF, HMAC, SHA, aléa ; refus des entrées malformées ; `unstable` pour le contexte ML-DSA | tests ciblés et lecture | aucune |
| `aws-lc-sys`, aléa | CTR-DRBG-AES-256, reseed toutes les 4 096 générations (A14), arrêt du processus sur échec d'entropie (A15) | `random.rs`, tests `random::tests` ; détection de fork non relue (`CLE-06-P03`, fiche RUST-06) | aucune |
| `rustls`, `rustls-webpki`, `tokio-rustls`, `quinn`, `quinn-proto` | TLS 1.3 mutuel, validation de chaîne, limites de transport ; fournisseur `aws_lc_rs` nommé | configuration (RUST-10, RUST-05) | aucune |
| `rustls-platform-verifier` | magasin de confiance du système pour `reqwest` | manifeste | aucune |
| `rcgen`, `x509-parser` | émission et lecture X.509 avec AWS-LC (`aws_lc_rs`, `verify-aws`) | manifestes | aucune |
| `zeroize`, `subtle` | effacement et comparaison en temps constant | fiche RUST-06 | aucune |
| `defguard_wireguard_rs` | pose des clés et du PSK au noyau ou au pilote ; dérive la clé publique d'Orion, voir E1 | A16, A17 | aucune |
| `defguard_boringtun`, `ring`, `chacha20poly1305`, `blake2`, `hmac`, `curve25519-dalek` | présents par `defguard` ; WireGuard en espace utilisateur non construit sur Linux ni Windows comme chemin de données (`WGApi<Kernel>`) | ADR-009, graphe | aucune |
| `x25519-dalek` | appelé par Orion, contre ADR-009 (E1) | A16, A17 | aucune |
| `blake3` | dérivation d'adresses, sans secret | ADR-009 | aucune |
| `aes`, `cbc`, `ctap-hid-fido2` | protocole du PIN FIDO2 | ADR-009 | aucune |
| `sha1`, `sha2` | WebSocket, empreintes de compilation | ADR-009 | aucune |
| `tss-esapi` | TPM de la gateway ; la cryptographie est celle du TPM | manifeste | aucune |
| `wireguard-nt` et `wireguard.dll` 1.1 (A18, A19) | chiffrement WireGuard sous Windows par le pilote ; archive épinglée par SHA-256 | `orion_deps.rs` | aucune |

Hors `Cargo.lock` : le noyau Linux (WireGuard), le pilote WireGuard-NT, le TPM,
les services cryptographiques de Windows et les bibliothèques TSS2 du système
chiffrent ou gardent des clés ; leurs versions ne sont pas épinglées par le
dépôt, sauf le pilote WireGuard-NT.

La variante `aws-lc-fips-sys` est refusée par `deny.toml` : aucun certificat
CAVP ou CMVP ne couvre le binaire. Le dépôt n'importe aucune preuve formelle
d'une bibliothèque comme hypothèse vérifiée.

## Politique et avis

`cargo deny check` rend `advisories ok, bans ok, licenses ok, sources ok` ;
l'exception `RUSTSEC-2026-0724` ne correspond plus à aucune caisse. `cargo audit`
ne signale aucune vulnérabilité et six avertissements, dont aucun ne porte sur
une caisse de l'inventaire ci-dessus.

| Marque | Avis | Caisse |
| --- | --- | --- |
| W | `RUSTSEC-2024-0370` | `proc-macro-error`, non maintenue |
| W | `RUSTSEC-2024-0429` | `glib`, défaut de sûreté signalé |
| W | `RUSTSEC-2026-0370` | `zvariant`, non maintenue |
| W | `RUSTSEC-2026-0371` | `zbus_names`, non maintenue |
| W | `RUSTSEC-2026-0372` | `zvariant_derive`, non maintenue |
| W | `RUSTSEC-2026-0543` | `chrono`, non maintenue |

## Ancres

Les chemins en `-x.y.z/` désignent les sources du registre Cargo, épinglées en
tête de fiche.

| Ancre | Fichier et ligne | Texte attendu |
| --- | --- | --- |
| A1 | `crates/aether/src/pq.rs:111` | `public_key.len() != PUBLIC_KEY_LEN` |
| A2 | `crates/aether/src/pq.rs:125` | `ciphertext.len() != CIPHERTEXT_LEN` |
| A3 | `aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_kem/mlkem/kem.c:332` | `mlk_kem_check_pk(pk, context)` |
| A4 | `aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_kem/mlkem/kem.c:387` | `mlk_kem_enc_derand(ct, ss, pk, coins, context)` |
| A5 | `aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_kem/mlkem/kem.c:423` | `mlk_kem_check_sk(sk, context)` |
| A6 | `crates/aether/src/ml_dsa.rs:212` | `public_key.len() != PUBLIC_KEY_LEN` |
| A7 | `crates/aether/src/ml_dsa.rs:199` | `signature.len() != SIGNATURE_LEN` |
| A8 | `aws-lc-sys-0.48.0/aws-lc/include/openssl/base.h:68` | `"5.16.0"` |
| A9 | `aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_kem/ml_kem.c:346` | `ml_kem_common_encapsulate(mlkem1024_enc` |
| A10 | `aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_dsa/mldsa/sign.c:1231` | `mld_polyvecl_chknorm(z` |
| A11 | `aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/ml_dsa/mldsa/sign.c:1289` | `mld_sig_unpack_hints(tmp, sig, i) != 0` |
| A12 | `crates/aether/src/sig.rs:205` | `public_key.len() == ML_DSA_65_PUBLIC_KEY_LEN` |
| A13 | `crates/aether/src/sig.rs:206` | `signature.len() == ML_DSA_65_SIGNATURE_LEN` |
| A14 | `aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/rand/internal.h:20` | `kCtrDrbgReseedInterval = 4096` |
| A15 | `aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/rand/rand.c:370` | `abort();` |
| A16 | `crates/orion-core/src/backend/wireguard.rs:192` | `.public_key(),` |
| A17 | `defguard_wireguard_rs-0.12.6/src/key.rs:101` | `StaticSecret::from(self.0)` |
| A18 | `tools/xtask/src/orion_deps.rs:13` | `WIREGUARD_NT_VERSION: &str = "1.1"` |
| A19 | `tools/xtask/src/orion_deps.rs:18` | `WIREGUARD_NT_SHA256` |
| A20 | `docs/adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md:50` | `Nous ne l'appelons pas` |
| A21 | `docs/adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md:30` | `Tout y passe` |
| A22 | `docs/adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md:42` | `X25519 a sa porte` |
| A23 | `docs/adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md:43` | `unique, ` |
| A24 | `deny.toml:75` | `jamais appelé` |

## Hypothèses

- `H1` : les contrôles d'entrée que FIPS 204 exige avant vérification sont ceux
  des longueurs, du décodage des indices et de la norme faits ci-dessus ; le
  texte du standard n'est pas dans le dépôt.
- `H2` : la bibliothèque compilée est celle des sources épinglées, et son chemin
  d'appel est celui lu ici.

## Écarts

- `E1`, code contre contrat (ADR-009). `Mounted::of`
  (`crates/orion-core/src/backend/wireguard.rs:192`) appelle `Key::public_key`
  de `defguard_wireguard_rs` sur la clé privée WireGuard du profil ; cette
  méthode calcule avec `x25519-dalek` (A16, A17). ADR-009 dit que tout X25519
  passe par AWS-LC (`:30`, A21), que `aether::x25519` en est la seule porte
  (`:42-43`, A22 et A23), et que ces caisses ne sont pas appelées (`:50`,
  A20) ; le commentaire de `deny.toml:75` (A24) et la documentation de
  `x25519.rs` le répètent. `cargo deny` ne peut pas voir un appel : il ne contrôle que qui
  dépend de qui. Le type `Key` ne s'efface pas à la libération (`derive(Clone,
  Default)`, sans `Drop`), ce qui relève aussi de l'effacement suivi par
  RUST-06. Classement proposé : `code`. Aucune correction dans ce lot, et le
  texte d'ADR-009 n'est pas ajusté.

## Verdict

**Ouverte.** Le fournisseur unique affirmé par ADR-009 n'est pas tenu pour une
dérivation X25519 d'Orion (E1), `OBS-05-E04` n'est pas couverte, et les
contrôles d'entrée reposent sur H1 et H2.

## Rejouer

`python3 -B -I formal/implementation/rust-07/replay.py` vérifie les entrées et
les sources de dépendances, les lignes du verrou, les ancres, les portes ML-KEM
et ML-DSA, l'unique appel de `Key::public_key` (E1), le graphe de `ring`, `cargo deny`, `cargo audit` et les tests nommés.
`--static` ne lance pas cargo et ne rend aucun verdict. Tout autre argument est
refusé avant toute action.
