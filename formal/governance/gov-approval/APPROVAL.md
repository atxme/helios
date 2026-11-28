# Autorisation initiale `GOV-APPROVAL`

**Statut : décisions arrêtées, signature à apposer par le responsable
humain.** Tant que la section *Signature* est vide, aucun lot ne démarre.
Une fois signé, ce document est l’autorisation unique de la campagne et
Fable l’applique sans nouvelle sollicitation jusqu’à `IND-04`.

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
813 Go libres. `TOOLS-PIN` relève et enregistre l’état exact.

Sous WSL2, la VM entière peut s’arrêter sans trace OOM si la mémoire
engagée dépasse sa limite. Les plafonds sont donc appliqués par l’OS et
non laissés aux outils.

| Ressource | Plafond |
| --- | --- |
| Mémoire par exécution lourde (Tamarin, Maude, ProVerif, TLC, Apalache, TChecker, Kani) | 8 Gio, par `systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=1G` ou, sans systemd, `prlimit --as`. |
| Exécutions lourdes simultanées | 2. |
| Fils par exécution | 8. |
| Durée d’une exécution notée | 4 h, avec point de réévaluation à 1 h. |
| Builds Cargo | Règles de validation du dépôt ([`AGENTS.md`](../../../AGENTS.md)), avec `CARGO_BUILD_JOBS=2`. |
| Artefacts volumineux | Hors Git, avec empreinte citée dans les résultats. |

## Outils

- Installation en espace utilisateur, versions épinglées par `TOOLS-PIN` :
  **autorisée** pour Tamarin, Maude, ProVerif, TLC, Apalache, TChecker et
  Kani. Leur absence au lancement est attendue.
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

## Signature

| Champ | Valeur |
| --- | --- |
| Responsable humain | |
| Date | |
| Révision autorisée | |
| Réserves | |
