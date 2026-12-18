# B46 tâche 2 : EXP-01 (handshake Linux) et EXP-02 (handshake WireGuard-NT)

Campagne de vérification formelle Helios, phase 09. Tu es le producteur des deux lots,
traités ensemble pour garder la symétrie Linux / Windows.

## Cadre

- Worktree : `~/helios-wt/formal-b46`, branche `formal-v5/B46`. Tu commites sur
  cette branche uniquement ; pas de push, pas de merge.
- **Périmètre d'écriture : `formal/validation/exp-01/` et `formal/validation/exp-02/`
  uniquement.** `formal/validation/exp-plan/` est le cadre commun livré par T1 : tu le
  lis, tu ne le modifies pas ; tout écart que tu y trouves va dans ton rapport.
- Pas de sous-agent. Pas de cargo, aucun build, aucune exécution sur cible, **aucun
  réseau**. Sources WireGuard locales seulement (registre Cargo sous
  `~/.cargo/registry/src/*/` : `defguard_wireguard_rs-0.12.6`,
  `netlink-packet-wireguard-0.5.1`, `wireguard-nt-0.5.0`). Les sources du module noyau et
  du pilote WireGuard-NT ne sont pas disponibles : ce qu'elles diraient reste « à vérifier ».
- Livrables en **français** ; aucun `TODO` ; aucun chemin personnel (`/home/<nom>`) :
  écrire `~`. Commits en anglais.
- Tout ce que tu ne peux pas vérifier dans le dépôt est dit tel quel (« à vérifier »,
  « non lu »).

## Ce que dit le registre

- `formal/TASK-REGISTRY.yaml` : `EXP-01` « Handshake WireGuard Linux », `EXP-02`
  « Handshake WireGuard-NT ». Livrable : « Trace et contrat d'observation [Linux|Windows],
  ordre pose–handshake–confirmation côté Orion ». Obligations : `AUT-03`, `ETAT-03`.
  Dépendance : `EXP-PLAN`.
- `formal/BATCHES.yaml` B46 : lectures « IFC-04, `TESTING.md`, sources du backend
  WireGuard Linux et WireGuard-NT utiles à l'observation ».
- **Aucune cible réelle** (`formal/governance/gov-approval/APPROVAL.md`). Les deux lots
  sont donc des **protocoles** : `label: protocole`, `verdict: ouverte` (PROP-SCHEMA P-01 ;
  ARBITRAGE-B01 N11). Aucune trace mesurée ne doit être présentée comme observée.
- Format des résultats : `formal/properties/prop-schema/PROP-SCHEMA.md` ; exemple
  `formal/properties/prop-schema/examples/result-protocol.yaml`.

## Lectures

- `formal/validation/exp-plan/EXP-PLAN.md` et `exp-plan.yaml` : plateformes
  (`PLT-LINUX`, `PLT-WGNT`), grandeurs, instruments, hypothèses, conditions de validation,
  ligne de ton lot dans la table par lot. Tes lots **reprennent ces identifiants** ; ils
  n'en inventent pas de concurrents. S'il te faut une grandeur ou un instrument absent,
  définis-le localement et signale-le comme manque d'EXP-PLAN.
- Obligations `AUT-03`, `ETAT-03` : `docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md`
  et les registres du référentiel (`formal/specification/reference/**`).
- `IFC-04` et voisins : `formal/specification/reference/spec-interfaces/SPEC-INTERFACES.md`
  et `interfaces.yaml`.
- `docs/testing/TESTING.md` (banc netns, campagne matérielle, headless).
- Code actuel du backend et d'Orion autour de la pose de PSK, du handshake et de la
  confirmation (carte : `formal/specification/audit/aud-08/code-map-*.yaml`, puis le
  code au SHA courant ; signale tout écart entre la carte et le code).

## Ce que tu produis

Pour chaque lot `X` dans {`exp-01`, `exp-02`} :

1. `EXP-0N.md`, en-tête étendu comme EXP-PLAN (`task`, `batch: B46`, `label: protocole`,
   `verdict: ouverte`, `reviewer: à désigner`, `limits` honnêtes, sources épinglées). Contenu :
   - **Contrat d'observation** : quelles grandeurs d'EXP-PLAN on relève, par quel
     instrument, à quelle résolution, et ce que chacune permet ou non de conclure sur
     l'ordre pose → handshake → confirmation côté Orion. Les instants de pose, de
     handshake et d'observation restent distincts (`ETAT-03`).
   - **Chemin dans le code** : où Helios/Orion posent la PSK, déclenchent ou attendent
     le handshake, et confirment ; ce que l'API du backend (netlink pour Linux,
     `wireguard-nt` pour Windows) expose réellement de l'état du pair, d'après les
     sources locales lues (fichier, ligne, version).
   - **Protocole** : préconditions, étapes, attendu écrit **avant** exécution, critères
     de réussite et d'échec, contre-épreuve ou mutation (ex. : PSK différente des deux
     côtés), reproduction par un tiers.
   - **Trace attendue** : schéma de la trace (champs, unités, horloge de référence) que
     la future exécution devra produire ; un exemple **synthétique** clairement marqué
     comme tel, jamais présenté comme mesuré.
   - **Ce qui reste ouvert**, **Limites**.
2. Un fichier machine (`exp-0N.yaml`) : contrat d'observation, étapes, schéma de trace,
   rattachement aux identifiants d'EXP-PLAN et aux obligations.
3. Un `result-EXP-0N.yaml` accepté par `check_prop_schema.py` (`label: protocole`,
   `verdict: ouverte`).
4. Un validateur (un seul pour les deux lots, ou un par lot ; à toi de justifier) rc 0,
   dernière ligne `errors: 0`, qui contrôle au moins : chaque identifiant cité existe
   (EXP-PLAN, `HYP-*`, `H-*`, `IFC-*`, obligations) ; aucune grandeur ne mélange les trois
   instants ; la trace attendue couvre pose, handshake et confirmation ; aucun exemple de
   trace n'est marqué comme mesuré. Fichiers invalides sous `invalid/` refusés chacun pour
   la raison qu'ils testent, plus une suite de mutations du validateur (copie hors dépôt)
   dont tu consignes le score.

Après ton commit, `python3 -I formal/results/ind-01/import_results.py` seulement pour
voir si `check_ind01.py` échoue à cause de tes `.md` ; **ne commite pas** `tracking.yaml`
ni `SUIVI.md` (`git checkout -- formal/results/ind-01/` après lecture) ; le coordinateur
régénère.

## Contrôles avant de rendre

```sh
for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f | tail -1; done
```

Tous `errors: 0` (sauf `check_ind01.py`, voir ci-dessus). Supprime tout `__pycache__`.

## Rapport

Écris ton rapport complet dans `~/.cache/helios-formal/b46/t2-report.md` (fichiers,
choix, sources lues et non lues avec version, validateurs, mutations, limites, manques
d'EXP-PLAN, points pour le coordinateur). Réponse finale courte : statut (DONE,
DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), commits, une ligne de contrôles,
préoccupations.

## Points hérités de la relecture d'EXP-PLAN

- La relecture de T1 a relevé qu'EXP-PLAN ne définit **aucune grandeur de handshake sur
  WireGuard-NT** pour EXP-02. Définis-la localement dans `exp-02/` à partir de ce que
  `wireguard-nt-0.5.0` expose (LastHandshake, unité et conversion lues dans les sources
  locales), et signale-la comme manque d'EXP-PLAN dans ton rapport.
- Le suivi IND-01 classe tout résultat produit sur l'hôte « périmé » tant que TOOLS-PIN
  n'épingle pas Python/PyYAML de l'hôte (DEC-20) : relève la vraie version, mets une
  ligne dans les limites, ne touche pas TOOLS-PIN.
- Les entrées (`inputs`) d'un résultat sont des chemins du dépôt : les sources de crates
  sous `~/.cargo` n'y vont pas ; cite-les dans le texte avec version et sha256.
