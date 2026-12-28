# Orion — alignement des bindings COM/WMI

Référence `b18c185c`. `orion-core` emploie la série `windows` 0.62 déjà utilisée par Tauri, WebView2 et Defguard. Le lot conserve la sélection des API Win32 du module BitLocker. Le verrou principal perd les neuf identités de l’ancienne famille 0.61, et le verrou de fuzzing remplace cette famille par la 0.62. Aucune autre famille n’a été mise à jour.

| Plan Orion de livraison | Paquets externes avant → après | Unités Cargo avant → après |
| --- | ---: | ---: |
| Windows x64, `wireguard,tauri/custom-protocol` | 380 → 371 | 687 → 678 |
| Windows ARM64, mêmes features | 379 → 370 | 686 → 677 |

Ces chiffres viennent des plans Cargo résolus depuis WSL. Les neuf retraits concernent le graphe cible. Le graphe des unités hôte x64 reste à 370 unités. [Bindings Microsoft windows 0.62.2](https://microsoft.github.io/windows-docs-rs/).

La vérification croisée `scripts/wsl-cargo +stable check --locked --offline --target x86_64-pc-windows-msvc -p orion-core --all-targets --features wireguard` passe avec Clang, les outils LLVM et les en-têtes du SDK Windows installés. Elle type-vérifie notamment le chemin COM/WMI et les cibles de tests d’`orion-core`. La mesure native de référence Orion a été interrompue en amont d’Orion par le contrôle d’applications de Windows, qui a refusé le lancement du binaire de build de `proc-macro2` avec le code 4551. Le temps et la taille Windows, le MSI et la posture BitLocker sur un volume chiffré restent à qualifier sur une machine de build Windows autorisée.
