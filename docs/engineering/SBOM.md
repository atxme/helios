# SBOM — Inventaire des dépendances logicielles

Statut : non normatif, voir [README §1](README.md#1-statut). Relevé fait sur le
commit `aef81fb4`.

**La liste exacte et complète est dans les fichiers de verrouillage**, pas ici.
Ce document dit où elle est, ce qui compte pour la sécurité, et comment produire
un inventaire dans un format standard. Recopier 700 lignes les rendrait fausses
à la première mise à jour.

## 1. Sources

| Périmètre | Fichier | Paquets |
| --- | --- | --- |
| Rust, tous produits et plateformes | `Cargo.lock` | 716, dont 23 du dépôt |
| console de la gateway | `web/package-lock.json` | 216, dont 85 hors développement |
| interface d'Orion | `apps/orion/package-lock.json` | 235, dont 84 hors développement |
| fuzzing, jamais livré | `fuzz/Cargo.lock` | 338 |
| copie dans le dépôt | `vendor/rustables` | 1 |

## 2. Dépendances par livrable

Paquets Rust externes, Linux x86-64, toutes les options activées. C'est une
borne haute : un livrable peut en activer moins.

| Livrable | Version | Paquets externes |
| --- | --- | --- |
| `heliosd` | 6.8.6 | 246 |
| `helios` | 6.8.6 | 268 |
| `helios-installer` | 1.6.3 | 104 |
| `helios-publisher` | 2.1.3 | 104 |
| Astra | 1.9.5 | 167 |
| Orion | 7.8.6 | 440 |

La version Windows d'Orion ajoute `wireguard.dll`, binaire signé par son éditeur,
et utilise WebView2, fourni par le système.

## 3. Dépendances critiques

Un défaut dans l'une d'elles touche directement une exigence de sécurité.

| Paquet | Version | Rôle | Licence |
| --- | --- | --- | --- |
| `aws-lc-rs` | 1.19.0 | AES-GCM, HKDF, HMAC, ML-KEM, Ed25519, aléa | ISC et Apache-2.0 |
| `aws-lc-sys` | 0.47.0 | bibliothèque C sous `aws-lc-rs` | ISC, Apache-2.0, MIT, BSD |
| `aws-lc-sys` | 0.45.0 | seconde copie, appelée par `aether` pour l'aléa secret (ECA-18) | idem |
| `fips204` | 0.5.2 | ML-DSA-65 et ML-DSA-87, version épinglée | MIT ou Apache-2.0 |
| `curve25519-dalek` | 5.1.0 | contrôles stricts d'Ed25519 | BSD-3-Clause |
| `x25519-dalek` | 3.0.0 | clés WireGuard, séquestre, preuve d'enrôlement | BSD-3-Clause |
| `ring` | 0.17.14 | TLS du port de négociation | Apache-2.0 et ISC |
| `rustls` | 0.23.46 | TLS 1.3 | Apache-2.0, ISC ou MIT |
| `quinn` | 0.11.12 | QUIC | MIT ou Apache-2.0 |
| `rcgen` | 0.14.10 | certificats X.509 | MIT ou Apache-2.0 |
| `x509-parser` | 0.18.1 | lecture de certificats | MIT ou Apache-2.0 |
| `blake3` | 1.8.7 | dérivation d'adresses | CC0-1.0 ou Apache-2.0 |
| `zeroize` | 1.9.2 | effacement mémoire | Apache-2.0 ou MIT |
| `tss-esapi` | 7.7.0 | TPM 2.0 | Apache-2.0 |
| `ctap-hid-fido2` | 3.6.1 | clés FIDO2 sous Linux | MIT |
| `defguard_wireguard_rs` | 0.12.6 | WireGuard noyau et Windows | Apache-2.0 |
| `rustables` | 0.9.0 | nftables par Netlink, copie du dépôt | GPL-3.0-or-later |
| `axum`, `hyper` | 0.8.9, 1.13.0 | serveur HTTP | MIT |
| `tauri` | 2.12.7 | application Orion | Apache-2.0 ou MIT |

## 4. Licences

`deny.toml` n'admet que des licences permissives et la MPL-2.0. Seule exception
livrée : `rustables` et `rustables-macros`, sous GPL-3.0-or-later, confinées à
`helios-firewall` et donc à `heliosd`. Conséquence en cas de distribution de
`heliosd` à un tiers : voir [SECURITY](../security/SECURITY.md), « Licences ».

## 5. Contrôles

| Contrôle | Commande | Bloque |
| --- | --- | --- |
| vulnérabilités Rust | `cargo audit` | toute vulnérabilité |
| licences, sources, versions retirées | `cargo deny check` | tout écart à `deny.toml` |
| vulnérabilités npm | `npm audit --audit-level=moderate` | à partir de « modéré » |
| versions figées | `--locked`, `npm ci` | un verrou qui ne correspond pas |

Seul le registre crates.io est admis ; aucune source Git.

## 6. Produire un SBOM standard

Aucun SBOM CycloneDX ou SPDX n'est produit ni joint aux livraisons aujourd'hui.
Les deux commandes npm ont été essayées le 23 décembre 2026 et rendent un
document CycloneDX 1.5. La commande Rust ne l'a pas été : elle demande
`cargo-cyclonedx`, qui n'est pas installé.

```sh
cargo cyclonedx --format json --all-features
npm sbom --prefix web --sbom-format cyclonedx --omit dev
npm sbom --prefix apps/orion --sbom-format cyclonedx --omit dev
```

Le fichier produit est un artefact de livraison : il accompagne le lot et ne se
commite pas.

**À automatiser à chaque livraison** : produire les trois fichiers sur le commit
livré, les joindre au lot, et vérifier que leurs versions sont celles de
`Cargo.lock` et des deux `package-lock.json`. Le rendre obligatoire est une décision
à consigner dans un ADR. Tant qu'elle manque, les tableaux du §3 sont un relevé daté,
pas l'inventaire d'une livraison.
