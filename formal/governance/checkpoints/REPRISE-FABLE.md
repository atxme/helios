# Reprise par Fable (2026-12-23)

Point d’entrée de la session Fable. La dernière session Fable s’est arrêtée à
`4e3ccae4` (2026-12-05). Depuis, les sessions de l’hôte ont avancé seules
(`DEC-20`). Ce fichier dit ce qui a été fait, ce qu’il faut vérifier et où
reprendre.

## 1. En bref

- **Fait** : B60a, B60b, B14, B46, B61 et B47 sont clos et intégrés.
- **En cours** : B15. `PROP-FRA` est approuvée ; `PROP-IDE` attend sa quatrième
  correction. Détail : [B15.md](B15.md).
- **À intégrer** : B19 (`TAM-00`), remis par Codex sur `formal-v5/B19`.
- **Résultats** : aucune obligation du protocole n’est prouvée à ce jour. Les
  lots clos posent le cadre, les propriétés et les protocoles d’essai.
- **Ordre conseillé** : vérification (§3), puis B19, puis B15, puis les fiches
  ouvertes (§5).

## 2. Règle du responsable (`DEC-22`, 2026-12-23)

Quand le contrat n’est pas respecté :

1. **choisir l’option la plus sécurisée** ;
2. lancer un agent sur une branche `fix/formal-<lot>` partie de **`main`** ;
3. corriger, faire relire par un agent distinct, passer la régression ;
4. fusionner **sur `main`** par `python3 scripts/version.py merge <branche>` ;
5. **ensuite seulement**, fusionner `main` dans
   `docs/verification-formelle-v5`, et corriger le même défaut dans le code
   propre à cette branche.

Modèles, propriétés et gouvernance ne partent toujours pas vers `main`
(`DEC-21`). `formal/AGENTS.md` dit encore que la campagne ne fusionne jamais
vers `main` : `DEC-22` prime pour les corrections. Méthode complète :
[METHODE.md](../corrections/METHODE.md).

## 3. À vérifier par les agents de Fable

Le détail de chaque ligne est dans la file de
[RELECTURE-HEBDO.md](../gov-review/RELECTURE-HEBDO.md), §4. Une vérification
courte suffit : diff, points fragiles, validateurs. Les lignes sont
indépendantes ; quatre agents au plus en parallèle.

| Priorité | Lot | Commits de la branche dédiée | Point à contrôler d’abord |
| --- | --- | --- | --- |
| 1 | B61, contrat et cinq corrections de code | fusion `42ab5f0e` | fusion faite avec D-57 ouverte ; D-12, D-17 et D-56 touchent la preuve et la révocation |
| 1 | D-62 et fusion de `main` 6.7.17 | `ca553795`, `712fcaed`, `0c5d6c77` | correction de `client_trust_holds` faite **dans** la fusion par la session hôte, sans relecteur distinct |
| 2 | B60b : D-37, D-42, D-55 | fusion `23da95b2` | appariement des certificats, échec fermé, CI Windows non lancée |
| 2 | B60a : D-41, D-45, D-47, D-52 | fusion `1a353976` | D-45 requalifiée « pas un écart » |
| 3 | B14 : `PROP-SCHEMA`, `IND-01` | fusion `cc97e930` | §13 de `PROP-SCHEMA.md` jamais relu |
| 3 | B47 : `EXP-03` à `EXP-05` | fusion `0f8cbc2f` | D-58 et D-59 à classer |
| 3 | B46 : `EXP-PLAN`, `EXP-01`, `EXP-02` | fusion `f2b1cc78` | attendu de `CE-01`, module noyau non lu |
| 4 | Passage du conteneur à l’hôte | `4e3ccae4..19798e11` | versions d’outils, ProVerif construit avec un autre OCaml |
| 4 | Règle `DEC-22` et fiches D-61 à D-66 | commit qui ajoute ce fichier | lecture de la règle ; option la plus sûre de chaque fiche |

Contrôles rapides, depuis `~/helios-wt/formal-host` :

```sh
find formal -name 'check_*.py' | xargs -P4 -I{} sh -c 'python3 -B -I {} | tail -1 | sed "s#^#{} : #"'
python3 -I formal/governance/tools-pin/validate_registry.py | tail -3
CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p heliosd
```

Dernier relevé, au 2026-12-22 sur `0c5d6c77` : validateurs à 0 erreur ; tests
`heliosd` 544, 14 et 2, tous réussis ; clippy strict conforme avec et sans
`--all-features`. La régression complète du dépôt n’a pas été relancée sur la
branche dédiée depuis `26ed00d1` (B61). Les six résultats `EXP` sont `périmé`,
ce qui est attendu : ce sont des protocoles, sans mesure.

## 4. Branches

| Branche | Tête | Contenu | À faire |
| --- | --- | --- | --- |
| `main` | `fa44c55f` | Helios 6.7.17 / Orion 7.7.12, poussée | base des corrections |
| `docs/verification-formelle-v5` | commit qui ajoute ce fichier | la campagne | partir d’ici (`~/helios-wt/formal-host`) |
| `formal-v5/B15` | `482fdda0` | `PROP-FRA` approuvée, `PROP-IDE` après la ronde 3 | finir B15, puis fusionner |
| `formal-v5/B15-ronde4-wip` | `85e7c7bd` | brouillon de la ronde 4, 15 erreurs, non relu | reprendre ou jeter |
| `formal-v5/B19` | `dae41472` | `TAM-00`, noyau Tamarin de Codex | relire, puis fusionner |

`docs/verification-formelle-v5` et les branches `formal-v5/*` sont **locales** :
le remote en est resté à `4e3ccae4` pour la première. À la fusion de B19,
`fixes.yaml`, `CORRECTIONS.md`, `ETAT.md` et `RELECTURE-HEBDO.md` peuvent entrer
en conflit : garder les deux côtés, D-60 avant D-61.

## 5. Fiches à traiter

| Fiche | Sujet | Option la plus sûre proposée |
| --- | --- | --- |
| **D-63** | registre des certificats illisible : la gateway retombe sur `network.toml`, postes révoqués compris | refuser toute négociation tant que le registre est illisible |
| **D-57** | PSK d’une ancienne admission qui reste posé après retrait et réadmission | lier la pose à l’époque d’admission et refuser une pose périmée |
| **D-66** | Orion accepte une feuille de gateway auto-signée | la refuser dès qu’une ancre `CA-PQ` existe |
| **D-65** | durée maximale de 825 jours non vérifiée à la réception | la vérifier, après contrôle des certificats déployés |
| **D-64** | réponse `protocol` après authentification | répondre `rejected` |
| D-58 | saut d’horloge de la gateway qui retire un PSK vivant | à classer (disponibilité) |
| D-59 | état restauré par le backend mal décrit | contrat seul |
| D-60 (B19) | clés signées en texte au lieu de 32 octets bruts | change les octets sur le fil : **décision du responsable** |
| D-61 | test de rejeu sans effet côté gateway | corriger le test |

D-63 à D-66 ne reposent que sur la lecture du code : écrire d’abord le test qui
reproduit l’écart.

## 6. Décisions attendues du responsable

- **D-60** : garder le format déployé et corriger le contrat, ou changer le
  format et casser la compatibilité.
- **Corrections de B60a, B60b et B61** (dont D-08, D-12, D-17, D-41, D-42 et
  D-56) : elles sont seulement sur la branche dédiée, d’après `DEC-21`. `main`,
  donc les gateways déployées, ne les a pas. Faut-il les porter sur `main`
  maintenant, puisque `DEC-22` y envoie les nouvelles ?
- **Push** de la branche dédiée et des branches `formal-v5/*`.

## 7. Suite après B15

- **B17, B16, B18** : lots de propriétés. La consigne de B16 doit reprendre la
  clause C05 de FIL-01 ([B15.md](B15.md), §3).
- **Tamarin (Codex)** : les preuves de rejeu peuvent partir de `PROP-FRA` ;
  celles d’identité et d’authentification attendent `PROP-IDE`. B20 attend B15
  et B17.
- **B48** (`EXP-06` à `EXP-09`) : éligible.

## 8. Pièges connus

- Une seule compilation à la fois, par `scripts/wsl-cargo` avec
  `CARGO_BUILD_JOBS=2` : la machine a 15 Gio de mémoire, partagés avec Codex.
- Tout changement de `protocol.rs` ou de `transaction.rs` déplace les ancres de
  ligne des lots `EXP` et `PROP` : les validateurs passent au rouge sans défaut
  de fond. Recaler les lignes, puis régénérer `IND-01`.
- `IND-01` se régénère après chaque fusion et chaque ajout de `.md`, en
  dernier : `python3 -I formal/results/ind-01/import_results.py`.
- Un test de mutation ne vaut que sur un arbre déjà à 0 erreur.
- Écrire `~`, jamais le chemin personnel, dans un fichier commité.
