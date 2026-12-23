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
  Depuis `DEC-22`, une correction part de `main`, y est fusionnée, puis `main`
  revient dans la branche dédiée ; le reste de la campagne ne part pas vers
  `main` (`DEC-21`). Fable peut rouvrir une correction déjà intégrée.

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

À lancer une fois par semaine, sur la branche dédiée
(`docs/verification-formelle-v5`), quelle que soit la machine. Consigne à donner à la session :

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
| Fusion de `main` `59179d43` (correctif `vite` 8.3.8, GHSA-p4f5-76q4-ffq7) dans la branche dédiée | `main` : `f848379b`, `59179d43` (Helios 6.7.16 / Orion 7.7.12, non poussé) ; branche dédiée : `3be02901` ; reportée dans `fix/formal-lot5` en `26ed00d1` | Correctif posé sur `main` par la session hôte sur décision du responsable (2026-12-19), puis fusion dans la branche dédiée et jamais l’inverse ; seul changement de `main` repris ; régression complète verte sur `26ed00d1` (journal hors Git, SHA-256 dans B61.md §7) | B61, B47, B48 | en attente |
| Portage de B60a, B60b, B61 sur `main` (Helios 6.8.0 / Orion 7.8.0) | `main` : `71548d0d..d3afc814` ; branche dédiée : `4fd50da1` | Relecteur Sonnet distinct : approuvé avec réserves, 0 critique ; `client_trust_holds` relu ; régression complète verte sur `main` `0069071f` le 2026-12-23 (deux passages, cache de fuzz absent du conteneur au premier) ; **régression complète non terminée** ; réserves dans [REPRISE-FABLE.md](../checkpoints/REPRISE-FABLE.md), §6 | tous les lots `PROP`, `EXP` | en attente |

## 5. Passes

**Dernier SHA relu : `09297a10`** pour les entrées de la passe du 2026-12-23.
Passe incomplète : les lignes restées au §4 (fusion de `main` `59179d43`, sondes
Tamarin, portage sur `main`) ne sont pas relues ou pas closes.

| Date | Plage relue | Entrées | Verdicts | Corrections |
| --- | --- | --- | --- | --- |
| 2026-12-23 | `4e3ccae4..09297a10` | Reprise sur l’hôte ; B60a ; B60b ; B14 ; B46 ; B61 ; B47 ; D-62 et fusion de `main` 6.7.17 ; `DEC-22` et fiches D-61 à D-67 ; D-60 | Aucun constat critique. **B14 : à corriger** avant le premier résultat « établie ». Les neuf autres : **validé avec réserves**. Détail, preuves et réserves : [PASSE.md](HEBDO-2026-12-23/PASSE.md) et les quatre rapports du même dossier | Fiches D-68 à D-72 ouvertes ; fiche D-59 rectifiée ; classement de D-57 proposé ; escalades inscrites dans `ETAT.md` |
| 2026-12-23 | `formal-v5/B19` : `0c5d6c77..dae41472` ; sondes `f3d99c3a`, `4fa21a9d`, `1c416385` | B19 (`TAM-00`) et sondes Tamarin de Codex | **validé avec réserves** : résultats reproduits dans le conteneur de référence, modèle sain, aucune obligation revendiquée ; [R5-B19.md](HEBDO-2026-12-23/R5-B19.md) | B19 intégré ; réserves I1 et I2 inscrites dans [B19.md](../checkpoints/B19.md) pour `TAM-01` et B20 |
| 2026-12-23 | `formal-v5/B15` : `f9555c87..7d884dab`, fusion `7bb73680` | B15 (`PROP-FRA`, `PROP-IDE`), repris et clos par Fable | approuvé avec réserves par la revue d’ensemble d’un agent distinct ([revue-ensemble.md](B15/revue-ensemble.md)) : 0 critique, 0 important | ronde 4 refaite, vague finale, vague de correction (AUT-03-P08) |
| 2026-12-23 | `formal-v5/HEBDO-fix` : `609c20dc..b4428571`, fusion de ce jour | corrections du verdict « à corriger » de B14 (validateur du schéma, installateur hôte, cas `EXP` liés au message d’une version de Python) | relecteur distinct : approuvé avec réserves sur trois rondes ; les trois derniers commits (`edf1ac18`, `9b34b865`, `b4428571`) appliquent ses corrections et n’ont pas été relus par un tiers ; `check-all.sh` dans le conteneur : tout à 0 sauf `EXP-05` (statut de D-57 à réaligner) | 121 cas invalides, 52 règles ; mutation M22 du harnais `ind-01` survivante, antérieure à la branche |

## 6. Arbitrages réservés à Fable

| Objet | Origine | État |
| --- | --- | --- |
| Passage des livrables à venir à la nouvelle base (les livrables clos restent à `fced071d`) | `DEC-18` (3), `ETAT.md` | en attente |
