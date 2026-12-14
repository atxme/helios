# Méthode de correction des écarts

Décision : [`DEC-19`](../DECISIONS.md), qui étend `DEC-18`. Registre :
[`fixes.yaml`](fixes.yaml). Contrôle : `check_corrections.py`. Bilan des
corrections fusionnées et de leurs impacts :
[`CORRECTIONS.md`](../CORRECTIONS.md).

## Principe

Chaque écart relevé par la campagne (écarts `D-xx` d’`AUD-08`, et tout
contre-exemple ou constat ultérieur qui met en cause le contrat ou le code)
se résout. **Si le contrat est mal formulé, on corrige le contrat ; sinon on
corrige le code.** Aucun écart ne reste un simple constat.

La campagne fait elle-même la correction, mais sous trois rôles séparés :

| Rôle | Agent | Ce qu’il fait |
| --- | --- | --- |
| Classement | Fable | Remplit la fiche de l’écart dans `fixes.yaml` : décision, justification, clauses, ADR, code. |
| Correction | Implémenteur : Haiku pour le code, Sonnet pour le contrat ; Sonnet pour le code si le relecteur refuse deux fois | Écrit la correction sur une branche `fix/formal-<lot>`. |
| Relecture | Relecteur Sonnet distinct | Valide le classement **avant** la correction, puis la correction. Reçoit la fiche, le diff et les critères, pas le raisonnement du producteur. |

Le risque à neutraliser : l’auditeur qui corrige a intérêt à réécrire le
contrat pour qu’il colle au code, ce qui rendrait les preuves triviales.
Toute la méthode est construite contre ce biais.

## Règle de classement

| Décision (`disposition`) | Quand |
| --- | --- |
| `contrat` | Le texte se contredit (contradiction réelle d’`AUD-04`), il est périmé par un amendement (exemple : D-31), il exige une chose inobservable par l’implémentation (exemple : la séquence de *watcher* de D-01), ou il est ambigu et l’ADR tranche dans le sens du code. |
| `code` | Le contrat est clair, cohérent avec l’ADR, et le code s’en écarte. |
| `code+contrat` | Le code doit changer et le texte doit être précisé pour le dire (exemple : D-37). |
| `escalade` | Voir ci-dessous. La décision revient au responsable humain. |
| `sans_objet`, `pas_un_ecart`, `retire` | Écart rendu caduc par une autre correction, requalifié ou retiré par une revue. |

**Escalade obligatoire** si la correction :

- affaiblit une garantie de sécurité ou une propriété du §17 ;
- touche un invariant de l’ADR-005, de ses amendements, ou des sections
  « Key negotiation » et « Identity, trust and crypto » de l’`AGENTS.md`
  racine ;
- change le format sur le fil, la compatibilité entre versions ou exige un
  `!` (rupture) ;
- ou laisse deux lectures plausibles avec un impact sur la sécurité.

**Règle dure** : une correction de contrat ne peut jamais affaiblir une
propriété sans l’accord du responsable (`weakens_guarantee: true` impose
`disposition: escalade` ou `decided_by: responsable`). Elle peut seulement
clarifier, lever une contradiction, retirer une exigence inobservable en la
remplaçant par une exigence vérifiable au moins aussi forte, ou s’aligner
sur l’ADR. Les invariants normatifs de l’ADR priment sur ce que le code
laisse faire.

Une décision déjà prise par le responsable (`decided_by: responsable`) ne se
rediscute pas : elle s’applique.

## Déroulé d’un lot

1. **Batch de correction** (`FIX-xx` dans `TASK-REGISTRY.yaml`, batch dans
   `BATCHES.yaml`). Il regroupe des écarts d’une même zone, dans la limite
   d’une fenêtre de 5 heures. Les batches qui consomment ces zones
   (`PROP-*`, `TLA-*`, `RUST-*`, `EXP-*`) le déclarent dans `after`. Fable
   peut créer de nouveaux batches `FIX` pour les écarts découverts plus tard.
2. **Fiches.** Fable passe chaque écart du lot de `a_classer` à `classe`
   dans `fixes.yaml`. Le relecteur valide le classement ; son rapport est
   cité dans `classification_review`. Un écart escaladé passe en
   `escalade` et le lot continue sans lui.
3. **Branche.** `fix/formal-<lot>` part de la tête locale de **`main`**,
   jamais de la branche dédiée : une correction de code ou de contrat ne
   transite pas par les livrables de la campagne. Noter le SHA de départ.
   Worktree sous `/workspaces/helios-worktrees/fix-<lot>`.
4. **Correction.**
   - Code : d’abord un test qui reproduit l’écart et échoue, puis le
     correctif, puis `fmt` et `clippy -D warnings`. Les règles de l’`AGENTS.md`
     racine s’appliquent : code, commentaires et journaux en anglais, pas de
     marqueur `TODO`, messages de commit conventionnels en anglais, aucune
     version modifiée à la main.
   - Contrat : diff de `docs/specification/NEGOCIATION-DE-CLE-V5.md` (ou de
     la source concernée), rédigé en français, avec la justification dans le
     message de commit. Le contrat suit la [charte du dépôt](../../../AGENTS.md).
5. **Relecture** de la correction par le relecteur distinct.
6. **Régression complète** du dépôt dans le conteneur :
   `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 bash scripts/regression.sh`
   (section *Particularités* du conteneur). Une correction non régressée ne
   passe pas en `corrige`.
7. **Remise.** Les fiches passent en `corrige` avec `branch`, `commits` et
   `tests`. Le point de reprise et `ETAT.md` (« Actions en attente côté
   responsable ») demandent la fusion de la branche. **La campagne ne
   fusionne jamais vers `main`** : le responsable le fait depuis l’hôte par
   `python3 scripts/version.py merge fix/formal-<lot>`.
8. **Retour dans la campagne**, à la session qui suit la fusion :
   - fusionner `main` dans `docs/verification-formelle-v5` (**fusion, jamais
     rebase**) ;
   - passer les fiches en `fusionne` avec `version` et `merged_in` (SHA de la
     fusion de `main` dans la branche dédiée) ;
   - ajouter à `CORRECTIONS.md` une ligne au §2 et la liste des entrées
     touchées au §4 (`check_corrections.py --impacts D-xx` la produit) ;
   - réexaminer ces entrées (`DEC-16`, « À réexaminer ») ou nommer le batch
     qui le fera, dans le champ `reexamen` de la fiche.

## Fiche (`fixes.yaml`)

```yaml
- id: D-42
  source: AUD-08-orion.md
  nature: écart                 # nature notée par l'audit
  status: classe                # a_classer | classe | escalade | corrige | fusionne | clos
  disposition: code             # code | contrat | code+contrat | escalade | sans_objet | pas_un_ecart | retire
  decided_by: responsable       # responsable | Fable | hote (session de l’hôte, DEC-20)
  rationale: >-
    Le §13 nomme l'état actif et suivant du profil ; Orion compare à la seule
    feuille du profil. Le contrat est clair : on corrige le code.
  proposition: null             # piste non contraignante (ex. notée depuis l'hôte) ; ne vaut pas classement
  clauses: ['§13:2300-2302']
  adr: []
  weakens_guarantee: false
  classification_review: null   # rapport du relecteur, obligatoire dès `classe` si decided_by: Fable
  batch: B60
  branch: null                  # fix/formal-<lot>, dès `corrige`
  commits: []                   # dès `corrige`
  tests: []                     # noms de tests (code) ou section modifiée (contrat), dès `corrige`
  version: null                 # « Helios x.y.z » ou « Orion x.y.z », dès `fusionne`
  merged_in: null               # SHA de la fusion de main dans la branche dédiée, dès `fusionne`
  reexamen: null                # entrées réexaminées ou batch désigné, dès `fusionne`
```

`check_corrections.py` vérifie que chaque écart d’`AUD-08` a une fiche, que
les champs requis par chaque état sont remplis, que les commits existent,
que la règle dure est respectée et que tout écart `fusionne` figure dans
`CORRECTIONS.md`. Il est lancé avec les autres validateurs avant chaque
commit de la branche dédiée.
