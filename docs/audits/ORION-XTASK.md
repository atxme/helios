# Orion — dépendances de préparation de WireGuard-NT

Référence `b18c185c`. La bibliothèque `xtask` sépare la préparation de WireGuard-NT des dépendances de ses commandes de livraison. La feature `cli` est active pour `cargo xtask`. Orion sélectionne le helper seul quand `wireguard` est activé. Les profils de diagnostic sans cette feature ne construisent plus `xtask`. [Unification par rôle dans le résolveur Cargo](https://doc.rust-lang.org/cargo/reference/resolver.html#feature-resolver-version-2).

La préparation Windows continue d’appeler le même helper depuis `build.rs`. Elle garde l’archive officielle, l’empreinte épinglée, le téléchargement borné, la vérification du cache et l’extraction sélective. Le calcul de l’empreinte de fichier passe par la fonction AWS-LC déplacée vers `aether::digest` et réexportée par `helios-update` pour ses consommateurs existants. [ADR-004](../adr/ADR-004-CHAINE-DE-LIVRAISON.md), [ADR-009](../adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md).

| Plan | Paquets externes avant → après | Unités totales avant → après | Unités hôte avant → après |
| --- | ---: | ---: | ---: |
| MSI Windows x64 | 380 → 369 | 687 → 673 | 370 → 356 |
| MSI Windows ARM64 | 379 → 368 | 686 → 672 | 369 → 355 |
| Orion headless Linux x64 | 415 → 399 | 775 → 684 | 419 → 328 |
| MSI x64, avec l’alignement indépendant de `windows` 0.62 | 380 → 360 | 687 → 664 | 370 → 356 |

Les plans Windows utilisent `wireguard,tauri/custom-protocol`, celui du diagnostic utilise `headless`. Les chiffres hôte et cible viennent de graphes calculés avec `--target`. Les 11 paquets retirés du build Cargo Orion x64 appartiennent à Clap et à ses dépendances. `cargo xtask orion-msi` compile toujours la CLI pour orchestrer la fabrication de l’installateur. Les chiffres caractérisent le graphe du build Cargo d’Orion, à l’intérieur de cette recette. Les travaux encore nécessaires au helper et à l’interface expliquent la différence avec les 83 paquets hôte attribués à `xtask` lors de l’audit d’origine.

## Validation

La variante légère réussit les douze tests de `scripts/wsl-cargo test --locked --offline -p xtask --no-default-features --lib`, notamment le rejet d’une archive dont l’empreinte est incorrecte, la réutilisation du cache vérifié et la présence des trois fichiers attendus. Les variantes CLI et sans CLI sont exercées séparément. La CLI reste le point d’entrée pour orchestrer le MSI.

Le premier passage FULL a réussi les tests et la campagne en simulation. Son dernier contrôle `cargo deny` a signalé le retrait de `field-offset` 0.3.6, dépendance de GTK également présente sur `main`. Le correctif indépendant verrouille 0.3.8, dans la plage demandée par GTK. Il a fait repasser `cargo deny` à lui seul. Le plan MSI x64 ne contient pas `field-offset` et donne les mêmes chiffres après ce correctif. [Entrée du registre Cargo](https://index.crates.io/fi/el/field-offset).
