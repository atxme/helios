# Règles Clippy de l'espace de travail

Statut : **en vigueur** depuis le 12 décembre 2026.

Les niveaux sont dans `[workspace.lints]` du `Cargo.toml` racine ; chaque crate
les hérite par `[lints] workspace = true`. Les options de Clippy sont dans
`clippy.toml`. Tous les lints listés ici sont **bloquants** : `scripts/check.sh`,
`scripts/audit-rust.sh` et la CI lancent Clippy avec `-D warnings`.

| Repère | Accès direct |
| --- | --- |
| Périmètre | [Vérification](#vérification) · [Sources](#sources) · [Crates sans unsafe](#crates-sans-unsafe) · [Code de test](#code-de-test) |
| Diagnostic | [Corriger un défaut](#corriger-un-défaut) · [Macros d’attribut](#code-généré-par-une-macro-dattribut) · [Limites connues](#limites-connues) |

## Vérification

Les scripts locaux lancent Clippy dans **deux configurations** :

- `cargo clippy --workspace --all-targets --all-features -- -D warnings`, qui
  couvre le code derrière une feature ;
- `cargo clippy --workspace --all-targets -- -D warnings`, avec les features par
  défaut, qui couvre le code que l'unification des features masque (un code
  actif seulement quand une feature est **absente**).

## Sources

Aucun organisme ne publie une liste de lints toute faite. Les règles reprennent :

- le [guide Rust de l'ANSSI](https://anssi-fr.github.io/rust-guide), dont les
  règles se traduisent en lints (tableau ci-dessous) ;
- Google : la configuration Rust d'Android (Soong, `rust/config/lints.go`) et
  celle de Chromium (`build/config/compiler/BUILD.gn`,
  `default_clippy_lints`) ;
- AWS : `[workspace.lints.clippy]` de Firecracker et `clippy.toml` de s2n-quic.

L'OWASP ne publie rien de propre à Rust.

| Lint | Origine | Raison |
| --- | --- | --- |
| `unsafe_op_in_unsafe_fn` (rustc) | Android | chaque opération dangereuse dans son propre bloc `unsafe` |
| `undocumented_unsafe_blocks` | ANSSI LANG-UNSAFE, Android, Chromium, Firecracker | chaque bloc `unsafe` porte un commentaire `// SAFETY:` |
| `multiple_unsafe_ops_per_block` | ANSSI LANG-UNSAFE | un bloc, une opération, une justification |
| `missing_safety_doc` | Chromium | une fonction `unsafe` publique documente ses préconditions |
| `ptr_as_ptr` | Firecracker | conversion de pointeur typée (`cast`) plutôt que `as` |
| `unwrap_used`, `expect_used`, `unwrap_in_result`, `panic`, `todo`, `unimplemented`, `unreachable` | ANSSI LANG-LIMIT-PANIC, LANG-DROP-NO-PANIC ; s2n-quic | un panic dans un démon est un déni de service |
| `exit` | Firecracker | une sortie brutale saute les destructeurs (effacement des secrets) |
| `cast_possible_truncation`, `cast_possible_wrap`, `cast_sign_loss` | Firecracker ; Chromium `prevent_unsafe_narrowing` | une longueur réseau tronquée devient une mauvaise taille |
| `arithmetic_side_effects` | ANSSI LANG-ARITH | un dépassement panique en debug et boucle en release |
| `indexing_slicing`, `string_slice` | ANSSI LANG-ARRINDEXING | un indice non vérifié panique |
| `mem_forget` ; `Box::leak` et `mem::forget` dans `disallowed-methods` | ANSSI MEM-FORGET-LINT, MEM-LEAK | le destructeur doit s'exécuter |
| `allow_attributes_without_reason` | s2n-quic | toute exception dit pourquoi |
| `dbg_macro`, `let_underscore_future` | hygiène | |

## Crates sans `unsafe`

Les crates qui n'ont aucun bloc `unsafe` portent `#![forbid(unsafe_code)]` à
leur racine (bibliothèque, binaire et `build.rs`) : aether-key-negotiation,
aether-vault, astra, astra-channel, astra-operator, helios-escrow,
helios-firewall, helios-provisioning, helios-tpm, helios-update,
helios-wireguard, helios-installer, helios-publisher et xtask. `forbid` ne se
lève pas par un `#[allow]` ou un `#[expect]` : introduire du code `unsafe` dans
l'une d'elles demande de retirer l'attribut, donc une revue visible.

## Code de test

Un panic dans un test fait échouer le test : c'est son rôle. Les lints de
panic, d'arithmétique et de conversion sont donc tolérés **dans les seules
compilations de test** :

- chaque racine de crate porte `#![cfg_attr(test, allow(…, reason = …))]`, et
  chaque crate de tests d'intégration (`tests/*.rs`) un `#![allow(…)]`
  équivalent ;
- `clippy.toml` tolère `unwrap`, `expect`, `panic` et l'indexation dans
  `#[test]` et `#[cfg(test)]` ;
- les modules de support de test compilés par une feature (`fuzzing`,
  `test-fixtures`) portent la même tolérance, avec la feature dans la raison ;
- les `build.rs` tolèrent `expect`, `unwrap` et `panic` : c'est ainsi qu'un
  script de build signale un échec à Cargo.

Le code livré reste contrôlé sans exception : `--all-targets` vérifie aussi la
compilation normale de chaque bibliothèque et binaire.

Un module de test se déclare `#[cfg(test)]`, suivi si besoin d'un second
attribut (`#[cfg(feature = "…")]`). Clippy ne reconnaît pas
`#[cfg(all(test, …))]` comme du code de test.

## Corriger un défaut

Par ordre de préférence :

1. **Réécrire avec une API qui ne panique pas.** Itérateurs, `get`, motifs de
   tranches (`[a, b, rest @ ..]`), `split_first`, `split_at_checked`,
   `chunks_exact`, `first`/`last`, `<[u8; N]>::try_from`, `u16::try_from`.
   Arithmétique : `checked_*` quand un dépassement est une erreur (longueurs,
   offsets, tailles venues de l'extérieur), `saturating_*` quand borner est le
   bon comportement (compteurs, métriques, durées), `wrapping_*` seulement
   quand le débordement est le comportement spécifié (numéros de séquence).
2. **Propager une erreur** avec le type d'erreur existant du crate. Transformer
   un panic en erreur sur une entrée externe est voulu ; ajouter un test qui
   l'exerce quand l'entrée vient du réseau, d'un fichier ou de l'opérateur.
3. **Exception justifiée**, quand l'invariant est réel et local :
   `#[expect(clippy::lint, reason = "<l'invariant qui rend l'échec impossible>")]`
   sur la plus petite portée possible (instruction, expression, fonction),
   jamais sur un module ou un crate (sauf la classe d'exception ci-dessous). La raison énonce l'invariant
   (« longueur vérifiée égale à 32 ci-dessus »), pas une généralité. `expect`
   échoue quand le lint ne se déclenche plus, ce qui retire les exceptions
   devenues inutiles ; `allow` reste réservé aux lints qui ne se déclenchent
   que sur une plateforme ou une feature.

Les lints de style et de complexité qui ne font pas partie de ces règles
(`too_many_arguments`, `large_enum_variant`…) gardent les exceptions qui
existaient avant elles ; leur raison énonce le choix de conception, puisqu'il
n'y a pas d'invariant d'exécution à citer. Les supprimer en refaisant les
signatures sort du périmètre de ces règles.

À ne jamais changer en corrigeant : un format sur le fil ou sur disque, un
calcul cryptographique, le comportement en temps constant (pas de sortie
anticipée dans une comparaison de secrets : préférer l'exception justifiée),
la sémantique d'une API publique au-delà du panic devenu erreur.

Un verrou empoisonné (`lock().expect(…)`) ne l'est que si un autre fil a
paniqué en le tenant. Le `expect` est permis là où le code propage ce panic,
avec une exception justifiée. La récupération par `into_inner` reste là où elle
est voulue (`helios-api` : `status.rs`, `supervision.rs` ; `heliosd` :
`telemetry.rs`, `orchestrator/mod.rs`, `main.rs`) : l'état protégé y reste
exploitable, et propager le panic serait un déni de service.

## Code généré par une macro d'attribut

Une exception de portée module est tolérée quand le lint se déclenche dans du
code que seule une macro d'attribut produit, hors de portée d'un `#[expect]`
posé sur l'élément annoté (l'expansion crée un élément frère). Sites :

- `apps/orion/src-tauri/src/commands/mod.rs` : `#[tauri::command]` génère, pour
  chaque commande `async`, une expansion qui contient `unreachable!`. Essayé et
  écarté : un `#[expect(clippy::unreachable)]` sur chaque fonction ne l'atteint
  pas. Les commandes elles-mêmes n'appellent pas `unreachable!`.

## Limites connues

Le code propre à Windows (`cfg(windows)` : FFI, TPM, BitLocker, tubes nommés)
ne se compile pas depuis WSL : ses défauts ne sont mesurés que par le job
Windows de GitHub Actions, lancé avec `--all-features` (la configuration par
défaut n'est pas prise en charge sous Windows : `compile_error!` dans le
`main.rs` d'Orion), ou par un Clippy lancé sur le poste Windows. Le code
inactif quand une feature est activée est couvert par la ligne Clippy aux
features par défaut (voir « Vérification »).
