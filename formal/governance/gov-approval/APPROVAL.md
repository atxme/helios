# Autorisation initiale `GOV-APPROVAL`

**Statut : en vigueur.** Le responsable humain a arrêté ces décisions le
2026-11-28 et a renoncé à une signature séparée : la version de ce document
présente sur la branche dédiée fait foi. C’est l’autorisation unique de la
campagne. Fable l’applique sans nouvelle sollicitation jusqu’à `IND-04`.
Toute modification de ce document passe par le responsable humain.

## Délégation

- Coordinateur scientifique : Fable, selon [les règles](../../AGENTS.md)
  et [le prompt de mission](../../CLAUDE-PROMPT.md).
- Branche de coordination : `docs/verification-formelle-v5` sur
  `atxme/helios`. Tout le travail de la campagne reste sur cette branche.
  Chaque agent d’écriture travaille sur une branche `formal-v5/<lot>` issue
  de celle-ci, dans un worktree isolé.
- Publication sur la branche de coordination : **autorisée**. Fable y pousse
  ses intégrations et ses points de reprise.
- Exclus du mandat : code produit, mécanismes cryptographiques, sources
  normatives, fusion vers `main`, étiquettes `v*` et déclencheurs de CI
  supplémentaires.

## Environnement d’exécution

La campagne s’exécute sur la **machine d’un collaborateur du responsable
humain**, sous WSL2, avec le compte Claude de ce collaborateur. C’est
l’environnement prévu. État annoncé au lancement : 20 cœurs, 30 Go de RAM,
813 Go libres. La campagne tourne dans le conteneur
[`.devcontainer/formal-v5`](../../../.devcontainer/formal-v5/README.md), qui
épingle tous les outils. `TOOLS-PIN` relève et enregistre l’état exact et
l’empreinte de l’image.

Sous WSL2, la VM entière peut s’arrêter sans trace OOM si la mémoire
engagée dépasse sa limite. Le conteneur est donc limité à 24 Gio et
16 cœurs, et chaque exécution lourde reçoit en plus son propre plafond.

| Ressource | Plafond |
| --- | --- |
| Mémoire du conteneur | 24 Gio et 16 cœurs (`runArgs` du devcontainer). |
| Mémoire par exécution lourde | 8 Gio : Tamarin `+RTS -M8G -RTS`, TLC et Apalache `-Xmx8g` (JVM), ProVerif, TChecker et Kani `prlimit --as=8589934592`. Pas de `prlimit --as` pour Tamarin, dont le runtime GHC réserve un grand espace d’adressage. |
| Exécutions lourdes simultanées | 2. |
| Fils par exécution | 8. |
| Durée d’une exécution notée | 4 h, avec point de réévaluation à 1 h. |
| Builds Cargo | Règles de validation du dépôt ([`AGENTS.md`](../../../AGENTS.md)), avec `CARGO_BUILD_JOBS=2`. |
| Budget du cache Cargo | Autorisé par le responsable humain le 2026-11-28 : si `scripts/wsl-cargo` refuse un build pour dépassement des 65 Gio, vider le cache du conteneur sans nouvelle sollicitation (`cargo clean --target-dir "$HOME/.cache/helios-target"`), relancer le build et le noter dans le point de reprise. Limité au volume `helios-formal-cargo-target` du conteneur ; le budget n’est pas relevé (`HELIOS_WSL_BUILD_OVER_BUDGET` reste interdit). |
| Artefacts volumineux | Hors Git, avec empreinte citée dans les résultats. |

## Outils

- Tamarin, Maude, ProVerif, TLC, Apalache, TChecker et Kani sont fournis
  par l’image du conteneur, épinglés par version et empreinte. Une mise à
  jour de l’image est **autorisée** si `TOOLS-PIN` la justifie, avec la
  nouvelle empreinte et les résultats à réexaminer.
- UPPAAL : **non disponible**, aucune licence. `TIM-00` choisit par propriété
  entre le temps discret en TLA+, vérifié avec TLC ou Apalache, et les
  automates temporisés libres de TChecker. Le choix et ses limites de
  résolution figurent dans le verdict de chaque lot temporel.

## Cibles de validation

**Aucune cible réelle.** [`TESTING.md`](../../../docs/testing/TESTING.md)
exclut toute conclusion sur le noyau, WireGuard-NT ou le matériel depuis
WSL2. `EXP-PLAN` à `EXP-12` produisent les protocoles de mesure, les
sources de backend examinées et des limites documentées. `ETAT-03` et les
autres conclusions qui dépendent d’une cible restent conditionnelles ou
ouvertes, avec les mesures nécessaires pour les lever.

Données : matériel de test uniquement, aucune identité ni PSK de production.

## Agents et coût

- Agents actifs simultanés : 6 au plus, dont 2 exécutions lourdes.
- Budget global : **limite d’usage du compte Claude** de l’environnement
  d’exécution. Fable priorise selon le registre et enregistre un point de
  reprise avant chaque arrêt prévisible. À l’épuisement, Fable prépare
  `IND-03` et `IND-04` avec les éléments disponibles. Une reprise après
  rechargement du quota repart du dernier point de reprise.
