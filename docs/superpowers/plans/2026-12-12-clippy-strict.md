# Plan : règles Clippy strictes sur tout l'espace de travail

Spécification : `docs/security/CLIPPY.md` (règles, politique de test, façon de
corriger un défaut). Elle fait autorité sur ce plan.

Branche `quality/clippy-strict`, worktree `~/helios-wt/clippy-strict`. Les
règles sont déjà posées (`Cargo.toml` `[workspace.lints]`, `clippy.toml`) et la
politique de test appliquée. Il reste **766 défauts dans le code livré**,
mesurés sous Linux le 12 décembre 2026. Ce plan les corrige crate par crate,
des feuilles du graphe de dépendances vers les binaires, pour qu'un crate
corrigé ne soit plus touché par les tâches suivantes.

## Contraintes globales

- Suivre `docs/security/CLIPPY.md`, section « Corriger un défaut », dans son
  ordre de préférence : réécrire, sinon propager une erreur, sinon
  `#[expect(clippy::…, reason = "…")]` sur la plus petite portée, la raison
  énonçant l'invariant. Jamais d'`allow`/`expect` au niveau d'un module ou d'un
  crate. Ne pas toucher aux tolérances de test déjà posées.
- Ne jamais changer un format sur le fil ou sur disque, un calcul
  cryptographique, un comportement en temps constant, ni la sémantique d'une
  API publique au-delà d'un panic devenu erreur.
- Si une signature publique change, corriger tous ses appelants dans
  l'espace de travail, dans la même tâche.
- Ne pas modifier le code `cfg(windows)` : il ne se compile pas ici.
- Ne pas modifier `Cargo.toml` (racine ou crates), `clippy.toml`, ni
  `docs/security/CLIPPY.md`. Ne pas changer de version (`scripts/version.py`
  s'en charge à la fusion).
- Code et commentaires en anglais. Messages de commit en anglais, terminés par
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Compiler uniquement par `scripts/wsl-cargo` (jamais `cargo` directement),
  depuis `/home/christophe/helios-wt/clippy-strict`.

Vérification de chaque tâche, toutes obligatoires, sorties à joindre au
rapport :

1. `scripts/wsl-cargo clippy <-p de chaque crate de la tâche> --all-targets --all-features -- -D warnings`
   ne signale **aucune** erreur pour les crates de la tâche ;
2. `scripts/wsl-cargo check --workspace --all-targets --all-features` passe ;
3. `scripts/wsl-cargo test <-p de chaque crate de la tâche> --all-features` passe ;
4. `scripts/wsl-cargo fmt --all -- --check` passe.

Un commit par tâche (ou quelques-uns), préfixé `fix(lint):` ou
`refactor(lint):`.

## Task 1: aether

Crate `aether` : 150 défauts (`arithmetic_side_effects` 43, `indexing_slicing`
28, `allow_attributes_without_reason` 26, `expect_used` 23,
`cast_possible_truncation` 22, `unwrap_in_result` 5, `panic` et autres).
`aether` est la base de tout l'espace de travail : contrats partagés,
certificats, chiffrement. Les autres crates en dépendent ; l'étape 2 de la
vérification est donc essentielle.

## Task 2: petits crates sans dépendance interne autre qu'aether

Crates `helios-wireguard` (11 : `unwrap_used` 10), `aether-key-negotiation`
(9), `astra-channel` (1), `helios-firewall` (4, dont un `unreachable`),
`helios-provisioning` (7), `helios-update` (4).

## Task 3: coffres et séquestre

Crates `aether-fido` (21), `aether-vault` (25), `helios-escrow` (24) :
surtout de l'indexation et de l'arithmétique sur des formats binaires.

## Task 4: TPM et Astra

Crates `helios-tpm` (32, surtout de l'indexation), `astra` (36).

## Task 5: opérateur et outils de publication

Crates `astra-operator` (41), `helios-publisher` (2), `xtask` (3),
`helios-installer` (1).

## Task 6: orion-core

Crate `orion-core` (144 : `arithmetic_side_effects` 69, `indexing_slicing`
44, `allow_attributes_without_reason` 12, `cast_possible_truncation` 7,
`expect_used` 4, `unwrap_used` 2).

## Task 7: helios-api

Crate `helios-api` (49 : indexation 22, arithmétique 19, conversions 3, un
bloc `unsafe` sans `// SAFETY:`, un `unreachable`). Le speedtest
(`src/speedtest*`) lit des paquets venus du réseau : un panic devient une
erreur, avec un test.

## Task 8: heliosd

Crate `heliosd` (50 : arithmétique 19, indexation 16,
`allow_attributes_without_reason` 11, conversions 3, un bloc `unsafe` sans
`// SAFETY:`).

## Task 9: outil helios

Crate `helios` (`tools/helios`, 121 : arithmétique 69, indexation 33,
`expect_used` 7, `string_slice` 6, `undocumented_unsafe_blocks` 4,
`multiple_unsafe_ops_per_block` 1).

## Task 10: Orion

Crates `orion-engine` (4) et `orion` (`apps/orion/src-tauri`, 27 :
`allow_attributes_without_reason` 13, arithmétique 6, `expect_used` 4,
`unwrap_used` 2, `exit` 1, `disallowed_methods` 1). Pour `exit` et
`Box::leak`/`mem::forget` : comprendre pourquoi l'appel existe avant de le
remplacer ; une exception justifiée est acceptable si l'appel est voulu.
