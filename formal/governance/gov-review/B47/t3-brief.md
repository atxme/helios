# B47 tâche 3 : EXP-05 (annulation après effet backend)

Campagne de vérification formelle Helios, phase 09. Tu es le producteur du lot
`EXP-05`.

## Cadre

- Worktree : `~/helios-wt/formal-b47`, branche `formal-v5/B47`. Tu commites sur
  cette branche uniquement ; pas de push, pas de merge.
- **Périmètre d'écriture : `formal/validation/exp-05/` uniquement.**
  `exp-plan/` et les autres lots sont des entrées : tu les lis, tu ne les
  modifies pas ; tout écart que tu y trouves va dans ton rapport.
- Pas de sous-agent. Pas de cargo, aucun build, aucune exécution sur cible,
  **aucun réseau**. Sources WireGuard : crates locales du registre Cargo
  (`~/.cargo/registry/src/*/` : `defguard_wireguard_rs-0.12.6`,
  `netlink-packet-wireguard-0.5.1`) ; module noyau non lu, ce qu'il dirait reste
  « à vérifier ».
- Livrables en **français** ; aucun `TODO` ; aucun chemin personnel
  (`/home/<nom>`) : écrire `~`. Commits en anglais, terminés par
  `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Ce que tu ne peux pas vérifier dans le dépôt est dit tel quel.

## Ce que dit le registre

- `formal/TASK-REGISTRY.yaml` : `EXP-05` « Annulation après effet backend »,
  livrable « Traces d'interruption et d'acquittement », obligations `ETAT-02`,
  `ETAT-05`. Dépendance : `EXP-PLAN`.
- `formal/validation/exp-plan/EXP-PLAN.md`, table par lot (ligne `EXP-05`) et
  `exp-plan.yaml` (entrée `EXP-05`) : `IFC-04`, `IFC-11` ; `IFC-04.c11`,
  `IFC-11.c6` ; grandeurs : ordre appel, effet réel, acquittement, annulation de
  la tâche, restauration ; effet de la pose après l'échec ou l'annulation de
  l'appel ; plateforme `PLT-LINUX` seule (états et fichiers de la gateway) ;
  `HYP-18` ; « injection d'interruption à concevoir par le lot ; Q-01 à Q-03
  fournissent le jeu d'instants de pose ». **Ton lot reprend ces
  identifiants** ; ce qui manque est défini localement et déclaré comme manque
  d'EXP-PLAN.
- **Aucune cible réelle** (`formal/governance/gov-approval/APPROVAL.md`) :
  **protocole**, `label: protocole`, `verdict: ouverte` (PROP-SCHEMA P-01 ;
  ARBITRAGE-B01 N11). Aucune trace mesurée présentée comme observée.
- Format des résultats : `formal/properties/prop-schema/PROP-SCHEMA.md` ;
  exemple `formal/properties/prop-schema/examples/result-protocol.yaml`.

## Lectures

- **Modèle à suivre** : `formal/validation/exp-01/` (au SHA courant de la
  branche), son validateur `check_exp_0102.py` et ses règles `E-01` à `E-19`, et
  la revue archivée dans `formal/governance/gov-review/B46/`. Si la tâche 2 de
  B47 a déjà commité `formal/validation/exp-03/` et `exp-04/`, lis-les aussi pour
  rester cohérent (mêmes conventions). Ton lot en reprend la forme, sans
  recopier ce qui ne s'applique pas (pas de symétrie Windows ici : `PLT-LINUX`
  seul, dis pourquoi).
- Obligations `ETAT-02`, `ETAT-05` :
  `docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md` (dont `MEN-16`,
  ordonnancement réserve / pose / confirmation / rollback, opération backend qui
  agit avant que son retour soit reçu, échec pendant la restauration) et les
  registres du référentiel (`formal/specification/reference/**` :
  `interfaces.yaml` pour `IFC-04.c11`, `IFC-11.c6` ; `spec-hypotheses/` pour
  `HYP-18`).
- Contrat : `docs/specification/NEGOCIATION-DE-CLE-V5.md` (réserve, pose,
  commit, rollback, restauration conditionnelle, propriété du slot, §11.1,
  §11.2, §13).
- Corrections récentes qui touchent ton lot : `formal/governance/checkpoints/B61.md`
  et les fiches **D-08** (garde de génération au rollback :
  `PreparedNegotiation.reserved_generation`, `rollback(…, Option<u64>)`, `abandon`
  sans effet si la génération ne correspond pas), **D-16** (expiration appliquée
  après rollback, `reclaim_restored`), **D-17** (révocation paresseuse des pairs
  retirés), **D-12** (confiance relue au commit, rollback par la garde en cas
  d'échec) et **D-57** (ouverte) dans `formal/governance/corrections/fixes.yaml` ;
  `formal/governance/CORRECTIONS.md` §2 et §4 (D-05, D-24, D-25, D-32, D-39).
- Code au SHA courant : `crates/heliosd/src/key_negotiation/` (transaction,
  protocole, rollback, garde), `crates/aether/` (gestionnaire de négociation),
  backend WireGuard de la gateway ; là où une tâche peut être annulée
  (abandon de future, délai, arrêt) après que l'appel au backend a pris effet,
  et ce qui restaure ou non.

## Ce que tu produis

1. `EXP-05.md`, en-tête étendu comme EXP-01 (`task`, `batch: B47`,
   `label: protocole`, `verdict: ouverte`, `reviewer: à désigner`, `limits`
   honnêtes, sources épinglées). Sections : contrat d'observation, chemin dans
   le code, protocole, trace attendue, ce qui reste ouvert, limites. Contenu :
   l'ordre appel → effet réel → acquittement → annulation → restauration ; ce
   qu'une observation de l'état du pair (PSK posée, génération) permet ou non
   de conclure ; l'injection d'interruption que tu proposes (où, comment, sans
   modifier le code ; si elle exige un changement de code, dis-le et propose
   l'alternative) ; ce que le code corrigé par D-08 et D-16 doit produire
   (attendu écrit avant exécution) ; au moins une contre-épreuve qui ferait
   échouer l'attendu si la restauration se trompait de génération.
2. `exp-05.yaml` (contrat d'observation, étapes, schéma de trace, rattachement
   aux identifiants d'EXP-PLAN et aux obligations).
3. `result-EXP-05.yaml` accepté par `check_prop_schema.py` (`label: protocole`,
   `verdict: ouverte`). Les sources sous `~/.cargo` ne vont pas dans `inputs`.
   Relève la vraie version de Python et PyYAML ; une ligne dans les limites
   sur l'écart avec TOOLS-PIN (`DEC-20`), sans toucher TOOLS-PIN.
4. Un validateur `check_exp_05.py` (ou la réutilisation d'un validateur
   existant si son périmètre d'écriture le permet — il ne le permet pas hors de
   `exp-05/`, donc un validateur propre), rc 0, dernière ligne `errors: 0`, au
   moins aussi exigeant que `check_exp_0102.py` sur ce qui s'applique, plus les
   règles propres au lot (ordre appel/effet/acquittement/annulation/restauration,
   génération portée par chaque événement de restauration). Chaque règle a au
   moins un cas invalide sous `invalid/`, plus des cas d'auto-contrôle. Mutation
   du validateur (copie **hors dépôt**, sous `~/.cache/helios-formal/b47/mut-t3/`)
   avec score consigné.

Après ton commit, lance `python3 -I formal/results/ind-01/import_results.py`
seulement pour voir si `check_ind01.py` passe ; **ne commite pas**
`tracking.yaml` ni `SUIVI.md` (`git checkout -- formal/results/ind-01/` après
lecture).

## Contrôles avant de rendre

```sh
for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f | tail -1; done
```

Tous `errors: 0` (sauf `check_ind01.py`). Supprime tout `__pycache__`.

## Rapport

Rapport complet dans `~/.cache/helios-formal/b47/t3-report.md` (fichiers,
choix, sources lues et non lues, validateur, mutations, limites, manques
d'EXP-PLAN, écarts hors périmètre : contrat, code). Réponse finale courte :
statut (DONE, DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), commits, une ligne
de contrôles, préoccupations.
