# B47 tâche 2 : EXP-03 (effet du changement de PSK) et EXP-04 (observations anciennes ou retardées)

Campagne de vérification formelle Helios, phase 09. Tu es le producteur des deux
lots, traités ensemble : ils dépendent tous deux d'`EXP-01` et `EXP-02`
(instruments, horloges, grandeurs de handshake) et couvrent les deux plateformes.

## Cadre

- Worktree : `~/helios-wt/formal-b47`, branche `formal-v5/B47`. Tu commites sur
  cette branche uniquement ; pas de push, pas de merge.
- **Périmètre d'écriture : `formal/validation/exp-03/` et
  `formal/validation/exp-04/` uniquement.** `exp-plan/`, `exp-01/`, `exp-02/`
  sont des entrées : tu les lis, tu ne les modifies pas ; tout écart que tu y
  trouves va dans ton rapport.
- Pas de sous-agent. Pas de cargo, aucun build, aucune exécution sur cible,
  **aucun réseau**. Sources WireGuard : crates locales du registre Cargo
  (`~/.cargo/registry/src/*/` : `defguard_wireguard_rs-0.12.6`,
  `netlink-packet-wireguard-0.5.1`, `wireguard-nt-0.5.0`). Module noyau, pilote
  WireGuard-NT, `wireguard.dll`, `wireguard-tools` : non lus, ce qu'ils diraient
  reste « à vérifier ».
- Livrables en **français** ; aucun `TODO` ; aucun chemin personnel
  (`/home/<nom>`) : écrire `~`. Commits en anglais, terminés par
  `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Ce que tu ne peux pas vérifier dans le dépôt est dit tel quel (« à
  vérifier », « non lu »).

## Ce que dit le registre

- `formal/TASK-REGISTRY.yaml` : `EXP-03` « Effet du changement de PSK »,
  livrable « Mesures sur les clés de transport et la transition », obligations
  `ETAT-03`, `VIE-09` ; `EXP-04` « Observations anciennes ou retardées »,
  livrable « Provenance et délais de publication », obligations `ETAT-03`,
  `VIE-06`. Dépendances : `EXP-01`, `EXP-02`.
- `formal/BATCHES.yaml` B47 : lectures « Livrables B46 ».
- `formal/validation/exp-plan/EXP-PLAN.md`, table par lot (lignes `EXP-03` et
  `EXP-04`) et `exp-plan.yaml` (entrées `EXP-03`, `EXP-04`) : interfaces et
  clauses (`IFC-04.c9`, `c14`, `IFC-11.c1`, `c6` pour EXP-03 ; `IFC-04.c3`,
  `c15`, `c20` pour EXP-04), plateformes `PLT-LINUX` et `PLT-WGNT`, hypothèses,
  instrument de saut d'horloge `INS-11` à choisir, `Q-15`, `CK-DRV-LINUX` (domaine
  temporel de la valeur publiée par le noyau, « à déterminer par EXP-04 »),
  restauration de l'horloge `AC-06`. **Tes lots reprennent ces identifiants** ;
  s'il te faut une grandeur, un genre ou un instrument absent, définis-le
  localement et déclare-le comme manque d'EXP-PLAN.
- **Aucune cible réelle** (`formal/governance/gov-approval/APPROVAL.md`) : les
  deux lots sont des **protocoles**, `label: protocole`, `verdict: ouverte`
  (PROP-SCHEMA P-01 ; ARBITRAGE-B01 N11). Aucune trace mesurée présentée comme
  observée.
- Format des résultats : `formal/properties/prop-schema/PROP-SCHEMA.md` ;
  exemple `formal/properties/prop-schema/examples/result-protocol.yaml`.

## Lectures

- **Modèle à suivre** : `formal/validation/exp-01/` et `exp-02/` (tels que
  réexaminés par la tâche 1 de B47 : lis-les au SHA courant de la branche),
  leur validateur `check_exp_0102.py` et ses règles `E-01` à `E-19`, et leur
  revue archivée dans `formal/governance/gov-review/B46/`. Tes lots en
  reprennent la forme (en-tête étendu, sections, fichier machine, schéma de
  trace, symétrie Linux / Windows, conventions d'empreinte), sans recopier ce
  qui ne s'applique pas.
- Obligations `ETAT-03`, `VIE-06`, `VIE-09` :
  `docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md` et les registres
  du référentiel (`formal/specification/reference/**`, notamment
  `spec-interfaces/interfaces.yaml` pour `IFC-04` et `IFC-11`,
  `spec-hypotheses/` pour `HYP-*`, `HC-01`, `H-ETAT03-*`).
- Contrat : `docs/specification/NEGOCIATION-DE-CLE-V5.md` (pose, preuve de
  handshake, renouvellement, retrait et réinscription, seuils et vivacité).
- Corrections récentes qui touchent tes lots : `formal/governance/checkpoints/B61.md`
  et les fiches **D-56** (référence de handshake d'Orion établie à la pose,
  `Never` à chaque recréation du pair, échec fermé sur référence inconnue),
  **D-16** (expiration appliquée après rollback), **D-17** (révocation des
  pairs retirés) et **D-57** (ouverte : PSK d'une ancienne admission possiblement
  resté posé au plan de données d'un pair retiré puis réadmis) dans
  `formal/governance/corrections/fixes.yaml` ; `formal/governance/CORRECTIONS.md`
  §2 et §4.
- Code au SHA courant : backend WireGuard d'Orion (`crates/orion-core/src/backend/`)
  et de la gateway (`crates/heliosd/src/key_negotiation/`, `wg` ou équivalent),
  là où la PSK change (sur place ou par retrait et réinscription), où la
  valeur `last_handshake` est lue et publiée, et le commentaire gateway qui
  affirme que le nouveau PSK ne sert qu'au prochain handshake.

## Ce que tu produis

Pour chaque lot dans {`exp-03`, `exp-04`} :

1. `EXP-0N.md`, en-tête étendu comme EXP-01 (`task`, `batch: B47`,
   `label: protocole`, `verdict: ouverte`, `reviewer: à désigner`, `limits`
   honnêtes, sources épinglées). Sections : contrat d'observation, chemin dans le
   code, protocole, trace attendue, ce qui reste ouvert, limites.
   - **EXP-03** : ce que devient la session de transport quand la PSK change,
     sur place et par retrait puis réinscription du pair ; valeur publiée avant
     et après ; interruption applicative ; ce qu'une observation permet ou non
     de conclure sur les clés de transport (qu'on ne lit pas directement).
   - **EXP-04** : délai de publication de la valeur de handshake ; valeur
     publiée après un saut d'horloge murale (outil `INS-11` à proposer, avec
     restauration `AC-06`) ; remise à zéro ; provenance d'une valeur ancienne
     (dont un handshake antérieur à la pose, en lien avec D-56) ; domaine
     temporel `CK-DRV-LINUX` et son homologue WireGuard-NT, d'après les
     sources locales, sinon « à vérifier ».
   - Contre-épreuves : au moins une par lot qui ferait échouer l'attendu si le
     code se comportait mal ; attendu écrit avant exécution.
2. Un fichier machine `exp-0N.yaml` (contrat d'observation, étapes, schéma de
   trace, rattachement aux identifiants d'EXP-PLAN et aux obligations).
3. Un `result-EXP-0N.yaml` accepté par `check_prop_schema.py`
   (`label: protocole`, `verdict: ouverte`). Les sources de crates sous
   `~/.cargo` ne vont pas dans `inputs` : cite-les dans le texte avec version et
   sha256. Relève la vraie version de Python et PyYAML ; le suivi IND-01 classera
   le résultat « périmé » pour l'écart avec TOOLS-PIN (réserve connue, `DEC-20`) :
   une ligne dans les limites, ne touche pas TOOLS-PIN.
4. Un validateur (un pour les deux lots, ou un par lot ; justifie) sous ton
   périmètre, rc 0, dernière ligne `errors: 0`, au moins aussi exigeant que
   `check_exp_0102.py` sur ce qui s'applique (identifiants cités existants,
   chemin du code relu avec symbole à la ligne, sources tierces non lues jamais
   citées comme lues, familles et horloges non mélangées, exemple de trace
   synthétique, aucun secret, aucun chemin personnel), plus les règles propres à
   tes lots. Chaque règle a au moins un cas invalide sous `invalid/` refusé pour
   la raison qu'il teste, plus des cas d'auto-contrôle. Mutation du validateur
   (copie **hors dépôt**, sous `~/.cache/helios-formal/b47/mut-t2/`) avec score
   consigné.

Après ton commit, lance `python3 -I formal/results/ind-01/import_results.py`
seulement pour voir si `check_ind01.py` passe ; **ne commite pas**
`tracking.yaml` ni `SUIVI.md` (`git checkout -- formal/results/ind-01/` après
lecture) ; le coordinateur régénère.

## Contrôles avant de rendre

```sh
for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f | tail -1; done
```

Tous `errors: 0` (sauf `check_ind01.py`, voir ci-dessus). Supprime tout
`__pycache__`.

## Rapport

Rapport complet dans `~/.cache/helios-formal/b47/t2-report.md` (fichiers,
choix, sources lues et non lues avec version et sha256, validateurs,
mutations, limites, manques d'EXP-PLAN, écarts trouvés hors de ton périmètre :
contrat, code, EXP-01/02). Réponse finale courte : statut (DONE,
DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), commits, une ligne de contrôles,
préoccupations.
