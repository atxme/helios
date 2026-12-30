# Workflow Git

## Branche de travail

Partir de `main` et travailler sur une branche dédiée. Les noms existants et
recommandés utilisent un préfixe court (`feat/`, `fix/`, `docs/`, `test/`,
`chore/`) suivi d'un sujet en kebab-case. Garder une branche limitée à un
objectif cohérent.

```sh
git switch main
git pull --ff-only
git switch -c docs/contributing-guide
```

Avant une pull request, vérifier l'état et le diff :

```sh
git status --short
git diff --check
git diff --stat
git diff --name-only
```

## Commits et pull requests

Les commits suivent le style Conventional Commits observé dans l'historique :
`type(scope): message`. Les types courants sont `feat`, `fix`, `docs`, `test`,
`refactor` et `chore`. Les commits doivent rester atomiques et ne contenir ni
artefacts générés ni secrets.

Une pull request cible `main`, décrit son périmètre et indique les vérifications
exécutées. Les changements de sécurité, protocole, release ou plusieurs crates
doivent passer `bash scripts/regression.sh` lorsque l'environnement le permet.

Les pushes et tags de release sont opérés selon les workflows GitHub existants.
La CI de release produit des artefacts non signés ; la signature reste une
opération hors CI décrite dans la documentation de sécurité.

## Publier une release sur GitHub

Le build et la signature se font sur le poste éditeur, sous WSL ; GitHub ne
reçoit que les artefacts finis. Depuis `main`, versions montées et poussées :

```sh
scripts/release.py build            # les deux produits, ou : build orion
scripts/release.py publish          # ou : publish orion --draft
```

`build` part d'un arbre propre et range les artefacts sous
`target/releases/<tag>`, avec leurs empreintes :

| Produit | Tag | Artefacts |
| --- | --- | --- |
| Helios | `helios-vX.Y.Z` | bundle d'installation signé, `heliosd` et son manifeste signé |
| Orion | `orion-vX.Y.Z` | MSI signé Authenticode et horodaté |

`publish` envoie ces fichiers sans rien reconstruire. Il refuse un fichier
modifié depuis le build, un commit absent de `origin/main` et un tag déjà
publié. `--channel testing` au build marque la release comme préversion.

Prérequis, contrôlés avant la compilation :

- **Helios** : Docker et son greffon Buildx accessibles au compte, et l'époque éditeur dans
  `~/.helios/publisher-epoch-1` (ou `--epoch-dir`) ;
- **Orion** : sous Windows, Rust et Node aux versions du dépôt, les Build Tools
  MSVC et le certificat installé par
  [`setup-orion-signing.ps1`](../security/ORION-DISTRIBUTION.md). Le script
  compile dans `%LOCALAPPDATA%\helios-release`, conservé d'un build à l'autre.
