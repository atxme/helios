# B46 tâche 1 : EXP-PLAN — protocoles de mesure sur cible (cadre commun)

Campagne de vérification formelle de la négociation v5 Helios/Orion. Batch B46
(« Protocoles de mesure et handshake », sans cible). Tu es le **producteur** de
`EXP-PLAN`. Un relecteur distinct te relira ensuite.

## Cadre

- Worktree : `~/helios-wt/formal-b46`, branche `formal-v5/B46`. Tu commites sur
  cette branche (messages en anglais, style conventionnel `docs(formal): … (EXP-PLAN)`,
  terminés par la ligne `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`).
- **Périmètre d'écriture : `formal/validation/exp-plan/` uniquement.** Ne touche à
  aucun autre fichier. Si un autre fichier te semble à corriger, dis-le dans ton rapport.
- Pas de sous-agent. Pas de cargo, aucun build, aucune exécution sur cible, **aucun
  réseau**. Python seulement en `python3 -I`.
- Livrables en **français** ; aucun `TODO` ; aucun chemin personnel (`/home/<nom>`) :
  écrire `~`.
- Tout ce que tu ne peux pas vérifier dans le dépôt est dit tel quel (« à vérifier »,
  « source tierce non lue »). Aucune connaissance générale présentée comme lue.

## Ce que dit le registre

`EXP-PLAN` (phase 09) : « Définir les protocoles de mesure sur cible ».
Livrable attendu : **plateformes, instrumentation, hypothèses, accès et conditions
de validation**. Dépend de `SPEC-INTERFACES` et `TOOLS-PIN`. Il sert de cadre commun
aux lots `EXP-01` à `EXP-12` (liste et obligations dans `formal/TASK-REGISTRY.yaml`)
et à `EXP-RESULTS`.

Règles qui s'imposent :

- **Aucune cible réelle** (`formal/governance/gov-approval/APPROVAL.md`, `defaults.target`
  de `formal/TASK-REGISTRY.yaml`) : tout livrable `EXP-*` est un **protocole**, étiqueté
  `protocole`, verdict `ouverte` avec la mesure requise (arbitrage B01 N11 et ligne
  « B46 à B49 » de `formal/governance/gov-review/ARBITRAGE-B01.md` ; `PROP-SCHEMA` §7,
  règle `P-01`).
- Format des résultats : `formal/properties/prop-schema/PROP-SCHEMA.md` (accepté en B14).
  Exemple de résultat protocole : `formal/properties/prop-schema/examples/result-protocol.yaml`.
  Ton en-tête de livrable suit l'en-tête étendu (`PROP-SCHEMA` §2, `RESULT-HEADER.md`).
- Phase 09 du `formal/MASTER-PLAN.md` : protocoles, plateformes, versions, limites et
  traces archivés ; la relation de l'observation au candidat est instruite pour `ETAT-03`.
- Le contrat a changé depuis les audits (base `fced071d`) : lire
  `formal/governance/CORRECTIONS.md` §2 et §4 (notamment la ligne B46 : référence prise
  après la pose côté gateway, valeurs brutes côté Orion, relecture dans le délai) et
  partir du **code et du contrat actuels**, pas des constats d'audit seuls.

## Lectures

Bornées : `formal/governance/checkpoints/ETAT.md` (état et consignes),
`formal/governance/checkpoints/B14.md`, puis :

- `IFC-04` et voisins : `formal/specification/reference/spec-interfaces/SPEC-INTERFACES.md`
  et `interfaces.yaml` (trois contrats nommés : permissif, strict, implémentation ;
  `IFC-04-linux`, `IFC-04-wgnt`) ; hypothèses `HYP-09`, `HYP-18`, `H-ETAT03` dans
  `formal/specification/reference/spec-hypotheses/hypotheses.yaml` ; observables de
  `SPEC-SEMANTICS` (`CT-36`, `CT-37`, `CT-56`).
- Catalogue : `docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md` (obligations
  des lots EXP, frontière d'`ETAT-03` l. 195-200, scénarios `MEN-15`, `MEN-30`).
- `docs/testing/TESTING.md` : sections « Banc netns », « Campagne matérielle
  automatisée », « Orion headless », « Orion sous Windows », « Ce que cette campagne ne
  couvre pas », « Renouvellement du PSK à chaud ». Ce qui existe déjà comme banc ou
  campagne est un **instrument possible**, pas une cible autorisée.
- `formal/governance/tools-pin/TOOLS-PIN.md` (versions, plafonds, §11 hôte).
- Carte du code : `formal/specification/audit/aud-08/code-map-*.yaml` (à `fced071d`,
  à recouper avec le code actuel pour les points d'observation).
- Sources WireGuard **locales seulement** (registre Cargo sous `~/.cargo/registry/src/`) :
  `defguard_wireguard_rs-0.12.6`, `netlink-packet-wireguard-0.5.1`,
  `wireguard-nt-0.5.0` (liaison Rust vers `wireguard.dll`). Le module noyau WireGuard et
  le pilote WireGuard-NT ne sont **pas** disponibles : les nommer comme sources tierces à
  lire.

## Ce que tu produis (`formal/validation/exp-plan/`)

1. `EXP-PLAN.md`, avec en-tête étendu (`task: EXP-PLAN`, `batch: B46`, `label: protocole`
   si le format le prévoit pour l'en-tête, `verdict: ouverte`, `reviewer: à désigner`,
   `limits` honnêtes). Contenu minimal :
   - **Plateformes** : Linux (module noyau, via `defguard_wireguard_rs`/netlink) et
     Windows (WireGuard-NT) ; ce que chaque lot EXP exige comme plateforme, versions à
     épingler (noyau, pilote, `wireguard.dll`, crates), et ce qui manque à `TOOLS-PIN`.
   - **Instrumentation** : quelles grandeurs on observe (horodatage de dernier handshake,
     compteurs, PSK posé, instants de pose, de handshake et d'observation distingués
     comme l'exige `ETAT-03`), par quelle interface (netlink, `wg show`, API NT,
     journaux heliosd/Orion), à quelle résolution, et ce que l'instrument perturbe.
   - **Hypothèses** : celles que chaque mesure suppose (horloges, résolution du
     compteur de handshake, ordre de publication), rattachées aux identifiants existants
     (`HYP-*`, `H-*`, clauses `IFC-*`) ; aucune hypothèse qui impose le résultat cherché.
   - **Accès** : ce qu'il faudrait pour une cible autorisée (APPROVAL), ce que le banc
     netns ou la campagne matérielle couvrent ou non, et pourquoi ce n'est pas une cible.
   - **Conditions de validation** : ce qu'une trace doit contenir pour qu'un lot EXP
     puisse un jour passer d'un protocole à une mesure (critères écrits **avant**
     l'exécution, attendu, observé, mutation ou contre-épreuve, reproduction par un tiers),
     en reliant `PROP-SCHEMA` §8 et la règle Cible `T-01`.
   - **Table par lot** `EXP-01` à `EXP-12` : obligations, contrat `IFC` visé, grandeur
     mesurée, plateforme, hypothèses, ce qui reste ouvert. Une ligne par lot, sans
     concevoir en détail les protocoles des autres lots (ils ont leurs propres batches).
   - **Limites**.
2. Un fichier machine `exp-plan.yaml` (plateformes, instruments, table par lot) et un
   validateur `check_exp_plan.py` (rc 0, dernière ligne `errors: 0`) qui contrôle au moins :
   chaque lot EXP du registre a une ligne ; chaque identifiant cité (`HYP-*`, `H-*`, `IFC-*`,
   obligation) existe dans les registres du référentiel ; aucun lot n'est sans étiquette
   `protocole` ; aucune grandeur ne mélange instant de pose, de handshake et d'observation.
   Tests négatifs : quelques fichiers invalides sous `formal/validation/exp-plan/invalid/`
   que le validateur doit refuser, plus une suite de mutations du validateur (copie hors
   dépôt) dont tu consignes le score.
3. Si `PROP-SCHEMA` prévoit un résultat pour ce livrable, un `result-EXP-PLAN.yaml`
   valide (`check_prop_schema.py` doit l'accepter : `label: protocole`, `verdict: ouverte`).
   Sinon dis pourquoi dans ton rapport.

Après ton commit, régénère le suivi IND-01 si tu as ajouté un `formal/**/*.md` :
`python3 -I formal/results/ind-01/import_results.py` — **mais** ce suivi est hors de ton
périmètre : ne commite pas `tracking.yaml`/`SUIVI.md`, signale seulement si
`check_ind01.py` échoue à cause de ton ajout (le coordinateur régénère).

## Contrôles avant de rendre

```sh
for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f | tail -1; done
```

Tous `errors: 0` (sauf `check_ind01.py`, voir ci-dessus).

## Rapport

Écris ton rapport complet dans `~/.cache/helios-formal/b46/t1-report.md` (fichiers,
choix, sources lues et non lues, validateurs, mutations, limites, points pour le
coordinateur). Réponse finale courte : statut (DONE, DONE_WITH_CONCERNS, BLOCKED,
NEEDS_CONTEXT), commits, une ligne de contrôles, préoccupations.
