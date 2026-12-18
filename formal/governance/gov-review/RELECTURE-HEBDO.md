# Relecture hebdomadaire de Fable

Décision : [`DEC-20`](../DECISIONS.md). Depuis la reprise sur l’hôte, les
sessions de l’hôte avancent sans attendre Fable. **Une fois par semaine**,
Fable relit tout ce qui a été fait depuis sa passe précédente, corrige ce qui
doit l’être et consigne son verdict ici.

## 1. Principe

- **Les sessions de l’hôte ne s’arrêtent pas pour Fable.** Chaque tâche garde
  sa relecture Sonnet distincte (`formal/AGENTS.md`, *Agents* ;
  [corrections/METHODE.md](../corrections/METHODE.md)) ; un batch peut passer
  `done` et les batches suivants peuvent consommer ses livrables.
- **Fable est le second regard, a posteriori.** Il relit les batches clos,
  les fiches classées et les corrections remises depuis la passe précédente.
  Il ne reçoit pas le raisonnement du producteur : le diff, les livrables,
  les sorties brutes des outils, les critères d’acceptation et les
  conditions de l’[arbitrage B01](ARBITRAGE-B01.md).
- **Ce qui ne passe pas par Fable** : une escalade (`METHODE.md`, *Escalade
  obligatoire*) va directement au responsable, sans attendre la passe.
  Depuis `DEC-21`, rien ne fusionne vers `main` avant la fin de la campagne :
  les branches `fix/formal-*` reviennent dans la branche dédiée, et Fable peut
  rouvrir une correction déjà intégrée.

## 2. Côté hôte : remplir la file

À chaque clôture de batch, **et** à chaque remise d’une branche
`fix/formal-<lot>`, ajouter une ligne au tableau du §4 dans le même commit
que le point de reprise :

- **Entrée** : batch, fiches ou branche ;
- **Commits** : plage `<base>..<tête>` sur la branche dédiée, ou sur la
  branche `fix/formal-<lot>` ;
- **À regarder** : ce que la session juge fragile. Par exemple un classement
  `contrat` qui touche une propriété du §17, une hypothèse importée, un
  résultat obtenu sous plafond réduit (15 Gio, `TOOLS-PIN` §11), ou une
  relecture Sonnet passée de justesse ;
- **Consommé par** : batches déjà ouverts qui s’appuient sur l’entrée. Ce
  sont eux qu’un verdict « à corriger » obligera à reprendre.

## 3. Côté Fable : conduire une passe

À lancer une fois par semaine, dans une session sur l’hôte (worktree de la
branche dédiée, `~/helios-wt/formal-host`). Consigne à donner à la session :

> Tu es Fable. Fais la passe hebdomadaire décrite dans
> `formal/governance/gov-review/RELECTURE-HEBDO.md`.

Déroulé :

1. Lire [`checkpoints/ETAT.md`](../checkpoints/ETAT.md), puis ce fichier.
   Repère : le **dernier SHA relu** (§5). Le périmètre est
   `git log --first-parent <dernier SHA relu>..HEAD` sur la branche dédiée,
   plus les branches `fix/formal-*` listées au §4.
2. Pour chaque ligne `en attente` du §4 : relire les livrables et le diff,
   rejouer les validateurs (`check_*.py`, `validate_registry.py`), et
   relancer les vérifications annoncées quand le coût le permet (sinon le
   dire).
3. Rendre un verdict par ligne :
   - `validé` ;
   - `validé avec réserves` : réserves écrites, sans reprise ;
   - `à corriger` : Fable corrige lui-même s’il s’agit d’un livrable de la
     campagne, sur la branche dédiée, en commit séparé. S’il s’agit de code ou
     du contrat, il ouvre une fiche `a_classer` dans
     [corrections/fixes.yaml](../corrections/fixes.yaml). Les batches de la
     colonne « Consommé par » repassent `partial`, avec la suite exacte ;
   - `escalade` : la décision revient au responsable ; inscrite dans
     « Actions en attente côté responsable » d’`ETAT.md`.
4. Trancher les arbitrages qui lui sont réservés et inscrits au §6.
5. Clore la passe : déplacer les lignes traitées au §5 avec leur verdict,
   avancer le **dernier SHA relu**, relancer les validateurs, commiter.

Une passe qui ne finit pas laisse les lignes restantes `en attente` et note
le SHA effectivement atteint.

## 4. File d’attente

| Entrée | Commits | À regarder | Consommé par | État |
| --- | --- | --- | --- | --- |
| Reprise sur l’hôte (`DEC-20`) et fusion de `main` | `4e3ccae4..` jusqu’au commit qui ajoute ce fichier | Épingles d’`install-host.sh` contre le `Dockerfile` ; Java 21 forcé ; ProVerif construit avec OCaml 5.4.0 au lieu de l’OCaml d’Ubuntu 24.04 ; plafonds réduits (`TOOLS-PIN` §11.3) ; B14 et B46 repassés `partial` ; contrat modifié depuis `de8aa32c` (renouvellement sur lien étroit, §12) | B14, B46, B60a | en attente |
| B60a : D-41, D-45, D-47, D-52 ([B60a.md](../checkpoints/B60a.md)) | `fix/formal-lot3` : `03897935..e44a18cc`, fusionnée en `1a353976` ; branche dédiée : `19798e11..` jusqu’au commit qui consigne `DEC-21` | Classement de D-45 refusé puis requalifié `pas_un_ecart` (biais « contrat taillé sur le code » évité ?) ; nouvelles lignes du §4.5 et renvoi au §11.5 ; enveloppe de 2 s de D-52 réellement non coopérative ? ; ordre et concurrence de D-41 ; valeur `hote` ajoutée à `decided_by` | B60b | en attente |
| B60b : D-37, D-42, D-55 ([B60b.md](../checkpoints/B60b.md)) | `fix/formal-lot4` : `728e3c9f..6e77fdbe`, fusionnée en `23da95b2` ; branche dédiée : `e1bf6b7f..` jusqu’au commit qui ajoute B60b.md | D-55 ajoutée en cours de lot (classement `code+contrat` par le responsable) ; appariement TLS/PQ de la paire visée et échec fermé sans union avec les réglages ; textes du §3.3, du §13 étape 7 et du §12.3 ; arbitrage « un changement de paire par tentative » (budget de 8 connexions par minute) ; prédiction de l’identité présentée après retour arrière (`6e77fdbe`) et test du contrôleur qui ne peut pas échouer ; CI Windows non lancée | B15, B16, B61 | en attente |
| B14 : `PROP-SCHEMA`, `IND-01` ([B14.md](../checkpoints/B14.md)) | `formal-v5/B14` : `33759479..` jusqu’au commit qui ajoute B14.md ; branche dédiée : la fusion de `formal-v5/B14` | Héritage des hypothèses par clause ; imports « source tierce » ouverts ; numérotation `FRA-02` prise du dépôt ; amendement `status.review` et `S-03` fait après la revue de `PROP-SCHEMA` (relu en seconde passe d’`IND-01`) ; lien par `reviewed_commit` ; **§13 de `PROP-SCHEMA.md` (`ef049d71`) non relu** ; réserves P3-5 à P3-7 d’`IND-01` reportées ; second relecteur pour la seconde passe d’`IND-01` ; même session que B60b | B15, B46, `IND-02` | en attente |
| B46 : `EXP-PLAN`, `EXP-01`, `EXP-02` ([B46.md](../checkpoints/B46.md)) | `formal-v5/B46` : `c35dc041..` jusqu’au commit qui ajoute B46.md ; branche dédiée : la fusion de `formal-v5/B46` | Brouillon d’`EXP-PLAN` d’un producteur arrêté, repris et audité par un second ; attendu de `CE-01` sous Noise IKpsk2 (répondeur qui répond malgré l’écart de PSK, comportement du dernier handshake non lu dans le module noyau) ; variante « processus neuf sur interface montée » et `CE-04` (référence absente prise pour preuve, constat transmis à B61) ; manques d’`EXP-PLAN` définis localement par `EXP-01`/`EXP-02` ; mineurs intégrés aux rondes de correction par arbitrage ; `reviewer: à désigner` laissé dans les en-têtes ; résultats `périmé` par l’écart Python/`TOOLS-PIN` ; même session que B14 ; producteur repris depuis son transcript après la fin de session | B47, B48, B61 | en attente |

## 5. Passes

**Dernier SHA relu : `4e3ccae4`** (DEC-19, dernier commit de la campagne dans
le conteneur ; tout ce qui précède a été relu sous l’ancien régime).

| Date | Plage relue | Entrées | Verdicts | Corrections |
| --- | --- | --- | --- | --- |
| | | | | |

## 6. Arbitrages réservés à Fable

| Objet | Origine | État |
| --- | --- | --- |
| Passage des livrables à venir à la nouvelle base (les livrables clos restent à `fced071d`) | `DEC-18` (3), `ETAT.md` | en attente |
