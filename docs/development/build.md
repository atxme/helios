# Construire le projet

## Prérequis

Le workspace déclare Rust 1.100 comme version minimale. Les interfaces demandent
Node.js `>=26.0.0`. Sous Debian/Ubuntu, le script existant installe
les dépendances de développement :

```sh
./scripts/setup-dev.sh
./scripts/setup-dev.sh --build
```

`--target` ajoute les dépendances nftables, WireGuard et TPM pour une machine
cible. WSL2 ne valide pas le fonctionnement matériel.

La construction des artefacts livrables demande en plus Docker et son greffon
Buildx, que ce script n'installe pas : voir
[Prérequis Docker](../MAINTENANCE.md#prérequis-docker).

## Builds courants

```sh
cargo build
cargo build -p heliosd
npm run build --prefix web
npm run build --prefix apps/orion
cargo build -p heliosd --features netlink,wireguard,tpm,embed-ui
```

Le dernier build nécessite les dépendances de la cible et un trousseau éditeur
public fourni par `HELIOS_PUBLISHER_KEYRING_PATH` pour un build release :

```sh
HELIOS_PUBLISHER_KEYRING_PATH=/chemin/publisher-keyring.json \
  cargo build --release -p heliosd --features netlink,wireguard,tpm,embed-ui
```

Le build du shell Tauri Orion sous Linux dépend de WebKitGTK et GTK3. Sous
Windows, la production d'installateurs passe par la commande existante :

```sh
cargo xtask orion-msi
```

Les commandes de bundling et de signature sont décrites dans les guides de
sécurité et de déploiement existants ; la CI ne signe pas les artefacts.

## Builds manuels sur GitHub Actions

Dans **Actions**, ouvrir le workflow du produit, cliquer sur **Run workflow** et
choisir la branche à construire. Les deux workflows utilisent la variable de
dépôt `HELIOS_PUBLISHER_KEYRING`, qui contient uniquement le trousseau public
de l'éditeur.

- **Build Orion** produit un MSI Windows x64 non signé pour les essais. Le MSI
  est disponible dans l'artefact `orion-windows-x64-non-signe`.
- **Build Helios** assemble le bundle de la passerelle. Le bundle non signé et
  ses empreintes sont disponibles dans l'artefact `bundle-gateway`.

Pour la distribution, suivre la [procédure de release](git-workflow.md).
