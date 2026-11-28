# Conteneur de la campagne de vérification formelle v5

Environnement d’exécution de la campagne décrite dans [`formal/`](../../formal/README.md).
Tous les outils sont épinglés par version et empreinte SHA-256 dans le
[`Dockerfile`](Dockerfile). `TOOLS-PIN` enregistre l’empreinte de l’image et
la sortie de `verify-tools`.

## Lancement

Prérequis : Docker (Docker Desktop avec WSL2 ou Docker Engine dans WSL) et
VS Code avec l’extension Dev Containers, ou la CLI `devcontainer`.

1. Cloner `atxme/helios` et extraire `docs/verification-formelle-v5`.
2. Ouvrir le dépôt dans VS Code, puis *Reopen in Container* et choisir
   « Helios formal v5 ». La CLI équivalente est
   `devcontainer up --workspace-folder . --config .devcontainer/formal-v5/devcontainer.json`.
3. Le premier démarrage construit l’image puis exécute `verify-tools`. Chaque
   outil doit afficher une version.
4. Dans le terminal du conteneur, lancer `claude`, se connecter une fois,
   puis démarrer une session par batch avec `formal/CLAUDE-PROMPT.md`.

VS Code transmet l’agent SSH et les identifiants Git de l’hôte : le push vers
la branche dédiée fonctionne depuis le conteneur. Avec la CLI seule,
configurer `gh auth login` ou un agent SSH dans le conteneur.

## Ressources

Le conteneur est limité à 24 Gio de mémoire et 16 cœurs, ce qui laisse une
marge à une VM WSL de 30 Go. Ajuster `runArgs` dans
[`devcontainer.json`](devcontainer.json) si la machine diffère : sous WSL2,
une saturation de la mémoire arrête la VM entière.

Trois volumes Docker survivent à une reconstruction de l’image : la session
Claude (`~/.claude`), les artefacts hors Git (`~/.cache/helios-formal`) et
le cache Cargo (`~/.cache/helios-target`).

## Outils et licences

| Outil | Version | Licence |
| --- | --- | --- |
| Tamarin | 1.12.0 | GPL-3.0 |
| Maude | 3.5.1 | GPL-2.0 |
| ProVerif | 2.05 | GPL-2.0 ou ultérieure |
| TLA+ (TLC) | 1.7.4 | MIT |
| Apalache | 0.62.4 | Apache-2.0 |
| TChecker | 0.8 | MIT |
| Kani | 0.68.0 | Apache-2.0 ou MIT |
| Rust | 1.100.0 | Apache-2.0 ou MIT |
| OpenJDK | 21 | GPL-2.0 avec exception de liaison |

Ces outils sont utilisés, pas redistribués avec Helios. Les modèles et
résultats de la campagne ne relèvent pas de leurs licences. Ne pas versionner
l’image ni les binaires. UPPAAL n’est pas inclus : il exige une licence.
