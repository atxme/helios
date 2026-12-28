# Reprise par Fable (2026-12-23)

Point d’entrée de la session Fable. La dernière session Fable s’est arrêtée à
`4e3ccae4` (2026-12-05). Depuis, les sessions de l’hôte ont avancé seules
(`DEC-20`). Ce fichier dit ce qui a été fait, ce qu’il faut vérifier et où
reprendre.

## 0. Installer le poste

Fable travaille sur **une autre machine** que les sessions de l’hôte. Tout ce
qu’il faut est sur GitHub ; les worktrees de l’hôte ont été supprimés.

```sh
git fetch origin
git switch docs/verification-formelle-v5
git worktree add <dossier-b15> formal-v5/B15
bash formal/governance/tools-pin/install-host.sh   # outils de preuve, sans sudo
```

Partout dans les documents, `~/helios-wt/formal-host` désigne le dossier où
cette branche est extraite. Les limites de mémoire et `scripts/wsl-cargo` valent
pour l’hôte WSL2 : les adapter à la machine, et noter dans les en-têtes de
résultat celle qui a servi. Les gros paquets de diff des relectures n’ont pas été
archivés ; `git diff` sur les commits cités les redonne.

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
| 1 | D-62 et fusion de `main` 6.7.17 | `ca553795`, `712fcaed`, `0c5d6c77` | correction de `client_trust_holds` faite **dans** la fusion par la session hôte ; relue depuis par un agent distinct, sans objection |
| 2 | B60b : D-37, D-42, D-55 | fusion `23da95b2` | appariement des certificats, échec fermé, CI Windows non lancée |
| 2 | B60a : D-41, D-45, D-47, D-52 | fusion `1a353976` | D-45 requalifiée « pas un écart » |
| 3 | B14 : `PROP-SCHEMA`, `IND-01` | fusion `cc97e930` | §13 de `PROP-SCHEMA.md` jamais relu |
| 3 | B47 : `EXP-03` à `EXP-05` | fusion `0f8cbc2f` | D-58 et D-59 à classer |
| 3 | B46 : `EXP-PLAN`, `EXP-01`, `EXP-02` | fusion `f2b1cc78` | attendu de `CE-01`, module noyau non lu |
| 4 | Passage du conteneur à l’hôte | `4e3ccae4..19798e11` | versions d’outils, ProVerif construit avec un autre OCaml |
| 4 | Règle `DEC-22` et fiches D-61 à D-66 | commit qui ajoute ce fichier | lecture de la règle ; option la plus sûre de chaque fiche |

Contrôles rapides, depuis la racine de la branche dédiée :

```sh
bash formal/governance/gov-review/B15/outils/check-all.sh "$PWD"   # tous à rc=0
cargo test -p heliosd   # sur l’hôte WSL2 : CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p heliosd
```

Dernier relevé, au 2026-12-22 sur `0c5d6c77` : validateurs à 0 erreur ; tests
`heliosd` 544, 14 et 2, tous réussis ; clippy strict conforme avec et sans
`--all-features`. La régression complète du dépôt n’a pas été relancée sur la
branche dédiée depuis `26ed00d1` (B61). Les six résultats `EXP` sont `périmé`,
ce qui est attendu : ce sont des protocoles, sans mesure.

## 4. Branches

| Branche | Tête | Contenu | À faire |
| --- | --- | --- | --- |
| `main` | `d3afc814` | Helios 6.8.0 / Orion 7.8.0, avec les corrections de B60a, B60b, B61 et D-60 | base des corrections |
| `docs/verification-formelle-v5` | commit qui ajoute ce fichier | la campagne | partir d’ici |
| `formal-v5/B15` | `482fdda0` | `PROP-FRA` approuvée, `PROP-IDE` après la ronde 3 | finir B15, puis fusionner |
| `formal-v5/B15-ronde4-wip` | `85e7c7bd` | brouillon de la ronde 4, 15 erreurs, non relu | reprendre ou jeter |
| `formal-v5/B19` | `dae41472` | `TAM-00`, noyau Tamarin de Codex | relire, puis fusionner |

Ces branches sont poussées sur `origin` depuis le 2026-12-23. À la fusion de
B19, `CORRECTIONS.md`, `ETAT.md` et `fixes.yaml` entrent en conflit (essai à
blanc) : garder les deux côtés, **sauf
pour D-60** : la version `fusionne` de la branche dédiée remplace la version
`a_classer` de B19. La fusion de `formal-v5/B15`
ne donne aucun conflit.

## 5. Fiches à traiter

| Fiche | Sujet | Option la plus sûre proposée |
| --- | --- | --- |
| **ADR-005** (suite de D-60) | l. 913-914 : « Clés WireGuard et empreintes entrent sous leur forme binaire de 32 octets dans les signatures et le HKDF » est faux pour le certificat PQ, la requête, la réponse et le HKDF | **à corriger, accord du responsable donné le 2026-12-23** : aligner cette phrase sur le §8 et le §10 du contrat, sans toucher au reste de l’ADR ; branche partie de `main`, relecture, fusion sur `main`, puis `main` ici (`DEC-22`) |
| **D-63** | registre des certificats illisible : la gateway retombe sur `network.toml`, postes révoqués compris | refuser toute négociation tant que le registre est illisible |
| **D-57** | PSK d’une ancienne admission qui reste posé après retrait et réadmission | lier la pose à l’époque d’admission et refuser une pose périmée |
| **D-66** | Orion accepte une feuille de gateway auto-signée | la refuser dès qu’une ancre `CA-PQ` existe |
| **D-65** | durée maximale de 825 jours non vérifiée à la réception | la vérifier, après contrôle des certificats déployés |
| **D-64** | réponse `protocol` après authentification | répondre `rejected` |
| D-58 | saut d’horloge de la gateway qui retire un PSK vivant | à classer (disponibilité) |
| D-59 | état restauré par le backend mal décrit | contrat seul |
| **D-67** | clé WireGuard entourée d’espaces acceptée avant signature | refuser toute clé non canonique ; ajouter le test de vecteurs d’octets |
| D-61 | test de rejeu sans effet côté gateway | corriger le test |

D-63 à D-67 ne reposent que sur la lecture du code : écrire d’abord le test qui
reproduit l’écart.

## 6. Décisions attendues du responsable

- ~~**D-60**~~ : **décidé le 2026-12-23**, le contrat est corrigé sur `main`
  (`1c2d9f09`, `71548d0d`) et le format des messages ne change pas.
- ~~**ADR-005 l. 913-914**~~ : **décidé le 2026-12-23**, Fable corrige la phrase
  (§5, première ligne).
- ~~**Corrections de B60a, B60b et B61**~~ : **portées sur `main` le
  2026-12-23** (`d3afc814`), puis `main` ramenée ici (`4fd50da1`). Hors `formal/`,
  les deux branches ne diffèrent plus que par les documents de la campagne.

### À vérifier après le portage

- **Régression complète non terminée** : fusion faite sur demande du responsable
  avant la fin. Le deuxième passage (`4c3fbe21`) a réussi jusqu’à `cargo audit`,
  arrêté par RUSTSEC-2026-0707 ; `fips204` est passé à 0.5.2 depuis (tests
  d’`aether`, `cargo audit` et `cargo deny` réussis). Le troisième passage a été
  interrompu sans échec. À relancer sur `main` :
  `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 bash scripts/regression.sh`.
- **Avant de déployer Orion 7.8.0** : l’état de confiance local
  (`trust-<domaine>-<clé>.json`) prime désormais sur le profil. Si l’identité de
  la gateway a été recréée hors transition (`init-key-negotiation --rotate`) puis
  le `.orion` réimporté, un état périmé fait refuser la connexion. Conforme au
  §3.3, relevé par lecture (`resolve_gateway_pins`), non essayé.
- **Windows** : la référence de handshake `Never` à la pose suppose que
  WireGuard-NT recrée vraiment le pair. À essayer sur un poste.
- **Fenêtre résiduelle** : une révocation arrivant entre la relecture au commit et
  la signature passe encore (`protocol.rs`, `raise_security_floor`).

## 7. Suite après B15

- **B17, B16, B18** : lots de propriétés. La consigne de B16 doit reprendre la
  clause C05 de FIL-01 ([B15.md](B15.md), §3).
- **Tamarin (Codex)** : les preuves de rejeu peuvent partir de `PROP-FRA` ;
  celles d’identité et d’authentification attendent `PROP-IDE`. B20 attend B15
  et B17.
- **B48** (`EXP-06` à `EXP-09`) : éligible.

## 8. Pièges connus

- Sur l’hôte WSL2 : une seule compilation à la fois, par `scripts/wsl-cargo` avec
  `CARGO_BUILD_JOBS=2` : la machine a 15 Gio de mémoire, partagés avec Codex.
- Tout changement de `protocol.rs` ou de `transaction.rs` déplace les ancres de
  ligne des lots `EXP` et `PROP` : les validateurs passent au rouge sans défaut
  de fond. Recaler les lignes
  ([outils/reanchor.py](../gov-review/B15/outils/reanchor.py)), puis régénérer
  `IND-01`.
- `IND-01` se régénère après chaque fusion et chaque ajout de `.md`, en
  dernier : `python3 -I formal/results/ind-01/import_results.py`.
- Un test de mutation ne vaut que sur un arbre déjà à 0 erreur.
- Écrire `~`, jamais le chemin personnel, dans un fichier commité.

## Arrêt du 2026-12-26 (soir), à la demande de l’utilisateur du poste

État : `main` `2df45657` (Helios 6.11.22 / Orion 7.11.16), régression complète
32 étapes, code de retour 0. Registre : 201 fiches, 180 fusionnées, 11 closes,
9 classées, 1 à classer. Aucun agent ni régression en cours ; aucun worktree de
correction ouvert.

Le responsable corrige aussi sur `main`, en parallèle (54 commits le 26
décembre, relus par lecture : `corrections/reviews/B62-vague-44.md`). **Avant de
lancer un lot, lire `git log` de `origin/main` et
`docs/engineering/FORMAL-MAPPING.md` §8** : D-185, D-189 et la suite de D-182
ont été faits par lui pendant que la campagne les écrivait ; le lot
`fix/formal-D-189` (poussé, non fusionné) n’est plus qu’une référence.

À reprendre, dans l’ordre :

1. D-198 (à classer) : restes des corrections du responsable pour D-185 et
   D-189. Ne pas lancer avant qu’il dise qui la prend.
2. Questions ouvertes au responsable (`gov-review/HEBDO-2026-12-23/PASSE.md`
   §3) : 33 (routes de garde laissées si Orion meurt ; `ADR-001` règle 4 ;
   plantage sous Linux, ECA-60), 35 (D-196, seconde révocation d’effet
   différent). La question 34 n’a plus d’objet (il a fait l’abandon tardif).
3. Fiches classées restantes : D-185, D-189, D-65 (faites par le responsable :
   à solder après relecture avec exécution), D-195 (sans objet à confirmer),
   D-196 et D-197 (parts restantes), D-111 et D-119 (corrigées par lui, relues
   par lecture, vague 37).
4. ECA-61 (P0, Windows) : le mécanisme écrit ne correspond pas au code
   (vague 44) ; rien de compilable ici.
5. Non relu : `f5bd6071`, la fusion `d2e54328`, `7b637123`, `5e6cb7da`.
6. Puis le plan d’avant : réancrage des lots EXP, 28 validateurs et IND-01,
   réalignement des modèles sur les paragraphes du contrat changés, batches
   B16, B17, B18, B48 et lots Tamarin.

## Reprise par la session hôte, 2026-12-27

Fable s'est arrêtée ; le responsable demande à la session hôte de reprendre,
sans cryptanalyse : `PROP-CLE` et la composition cryptographique (`CMP-*`)
restent à Fable.

Fait :

- `main` `0d737402` (Helios 6.11.29 / Orion 7.11.23) fusionnée ici, puis
  `formal-v5/B17` (`PROP-OBS`) ; aucun conflit.
- D-198 : faite sur `main` par la session hôte sous ECA-63 ; fiche `fusionne`.
- D-199 à D-204 ouvertes pour F-01 à F-06 de `PROP-OBS`. D-200 et D-201 sont
  corrigées sur `main` par `7b637123` ; D-199 l'est en partie, reste son cas (2).
  Classement relu par un agent distinct : `B62-classement-24.md`.
- `IND-01` régénéré.

Contrôles en échec, déjà en échec avant cette reprise : `check_exp_0102`,
`check_exp_0304`, `check_exp_05` (ancres Rust à recaler) ; `check_core` et
`check_challenge` de `tam-00` (Tamarin absent de ce poste).

Ancres des lots `EXP` recalées sur `0d737402` (branche `formal-v5/reancrage`) :
52 suivies par le diff depuis la dernière révision où elles étaient justes,
4 d'après le symbole resté unique, 2 symboles réécrits à la forme actuelle du
même appel. D-125 et D-126, fusionnées, passent aux corrections closes
d'EXP-05 ; les cas invalides qui prenaient D-93 pour une fiche ouverte prennent
D-170. Les empreintes d'entrée des résultats ne changent pas : ils restent
`périmé`. Les rôles, les attendus et les renvois « l. N » du texte **ne sont pas
réexaminés** : la relecture distincte (`gov-review/reancrage-2026-12-27.md`) en a
trouvé une quinzaine de faux à `0d737402`, listés dans la `baseline` de chaque
lot. Ce réexamen est le batch B63 (`EXP-REEX`) ; aucun lot ne s'appuie sur ces
rôles, ces attendus ni sur SC-06 avant lui. D-170 est classée avec une disposition
code : sa fusion fera échouer les cinq cas invalides, comme celle de D-93, et il
faudra leur donner une autre fiche ouverte. Restent hors de ce lot : la relecture
distincte de D-126, encore à faire d'après sa fiche. D-111 et D-119, corrigées par
`2c37d35b`, sont consignées `fusionne` depuis le 2026-12-28.

D-199 est fusionnée (cas 2 par `04f04884` et `7cece268`, Helios 6.11.30, VTR-42) ;
`main` `b18c185c` est fusionnée ici. Ce changement de `server.rs` a déplacé
l'ancre CP-06 d'EXP-05 (`handler.confirm(message)`, l. 686 → 705), recalée par
le même suivi ; son rôle reste à B63. Sur `main` aussi : ECA-75 (RUSTSEC-2026-0724
accepté en suivi par le responsable) et ECA-73.

D-202 et D-203 sont fusionnées (Helios 6.11.32, VTR-44) et `main` `ce55dac4`
l'est ici. Reste de ces fiches : restreindre la portée d'OBS-01-P06 à une gateway
qui a un service de négociation, avec CT-OBS-29. D-204 est fusionnée (Helios
6.11.34, VTR-45), et `main` `e53942de` l'est ici : douze ancres d'EXP suivies par le
diff, CP-06 d'EXP-05 réécrite. Le journal de la négociation ne reprend plus de texte
du pair (ECA-78), ni celui d'Orion de texte de la gateway (ECA-79) ; `main` `5e1f968b`
(Helios 6.11.35, Orion 7.11.29) est fusionnée ici.

B63 est écrit : rôles, attendus et contre-épreuves d'EXP-01 à EXP-05 réexaminés à
`e53942de`. Une première relecture distincte (`gov-review/exp-reex-2026-12-28.md`) a
rendu « à corriger » en seize points, la seconde en trois points courts : tous sont
suivis. Le relecteur n'a pas demandé d'autre passe ; ces derniers changements n'ont donc
pas été relus.
Le remplacement du pair par la retenue du trafic et la fermeture de connexion pendant
`prepare` (D-204) changent la façon de jouer EXP-01, EXP-02 et EXP-05.

D-65, D-189 et D-195, corrigées dans Helios 6.11.20 et relues (vague 44), sont
consignées `fusionne`, ainsi que D-170, déjà faite par D-184 et D-139. Restent `classe` : D-185 (essai de bout en bout),
D-197 (partage couvrant la gateway sous Linux) et D-205 (restes de D-196 : compteur
annoncé par la gateway). D-206 attend le responsable : ROTATION §4.2 promet qu'Astra refuse
toujours un saut, ce qu'elle ne peut pas pour la révocation de la gateway. D-196 est `fusionne` après relecture (vague 46), qui a aussi
relu `5e6cb7da`, `f5bd6071` et `d2e54328` : tenus.

Suite : ces trois fiches et la réponse sur D-206, puis B16, B48,
B36 et B40, qui ne dépendent d'aucun lot cryptographique.
