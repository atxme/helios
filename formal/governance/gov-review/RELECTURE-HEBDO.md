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
| Reprise sur l’hôte (`DEC-20`) et fusion de `main` | `4e3ccae4..` jusqu’au commit qui ajoute ce fichier | Épingles d’`install-host.sh` contre le `Dockerfile` ; Java 21 forcé ; ProVerif construit avec OCaml 5.4.0 au lieu de l’OCaml d’Ubuntu 24.04 ; plafonds réduits (`TOOLS-PIN` §11.3) ; B14 et B46 repassés `partial` ; contrat modifié depuis `de8aa32c` (renouvellement sur lien étroit, §12) | B14, B46, B60a | en attente |
| B60a : D-41, D-45, D-47, D-52 ([B60a.md](../checkpoints/B60a.md)) | `fix/formal-lot3` : `03897935..e44a18cc`, fusionnée en `1a353976` ; branche dédiée : `19798e11..` jusqu’au commit qui consigne `DEC-21` | Classement de D-45 refusé puis requalifié `pas_un_ecart` (biais « contrat taillé sur le code » évité ?) ; nouvelles lignes du §4.5 et renvoi au §11.5 ; enveloppe de 2 s de D-52 réellement non coopérative ? ; ordre et concurrence de D-41 ; valeur `hote` ajoutée à `decided_by` | B60b | en attente |
| B60b : D-37, D-42, D-55 ([B60b.md](../checkpoints/B60b.md)) | `fix/formal-lot4` : `728e3c9f..6e77fdbe`, fusionnée en `23da95b2` ; branche dédiée : `e1bf6b7f..` jusqu’au commit qui ajoute B60b.md | D-55 ajoutée en cours de lot (classement `code+contrat` par le responsable) ; appariement TLS/PQ de la paire visée et échec fermé sans union avec les réglages ; textes du §3.3, du §13 étape 7 et du §12.3 ; arbitrage « un changement de paire par tentative » (budget de 8 connexions par minute) ; prédiction de l’identité présentée après retour arrière (`6e77fdbe`) et test du contrôleur qui ne peut pas échouer ; CI Windows non lancée | B15, B16, B61 | en attente |
| B14 : `PROP-SCHEMA`, `IND-01` ([B14.md](../checkpoints/B14.md)) | `formal-v5/B14` : `33759479..` jusqu’au commit qui ajoute B14.md ; branche dédiée : la fusion de `formal-v5/B14` | Héritage des hypothèses par clause ; imports « source tierce » ouverts ; numérotation `FRA-02` prise du dépôt ; amendement `status.review` et `S-03` fait après la revue de `PROP-SCHEMA` (relu en seconde passe d’`IND-01`) ; lien par `reviewed_commit` ; **§13 de `PROP-SCHEMA.md` (`ef049d71`) non relu** ; réserves P3-5 à P3-7 d’`IND-01` reportées ; second relecteur pour la seconde passe d’`IND-01` ; même session que B60b | B15, B46, `IND-02` | en attente |
| B46 : `EXP-PLAN`, `EXP-01`, `EXP-02` ([B46.md](../checkpoints/B46.md)) | `formal-v5/B46` : `c35dc041..` jusqu’au commit qui ajoute B46.md ; branche dédiée : la fusion de `formal-v5/B46` | Brouillon d’`EXP-PLAN` d’un producteur arrêté, repris et audité par un second ; attendu de `CE-01` sous Noise IKpsk2 (répondeur qui répond malgré l’écart de PSK, comportement du dernier handshake non lu dans le module noyau) ; variante « processus neuf sur interface montée » et `CE-04` (référence absente prise pour preuve, constat transmis à B61) ; manques d’`EXP-PLAN` définis localement par `EXP-01`/`EXP-02` ; mineurs intégrés aux rondes de correction par arbitrage ; `reviewer: à désigner` laissé dans les en-têtes ; résultats `périmé` par l’écart Python/`TOOLS-PIN` ; même session que B14 ; producteur repris depuis son transcript après la fin de session | B47, B48, B61 | en attente |
| B61 : `FIX-02`, 23 fiches fusionnées, D-57 ouverte ([B61.md](../checkpoints/B61.md)) | `fix/formal-lot5` : `bdb4778e..fcd55d2f` (classement `befa0f27`, contrat jusqu’à `e7ba85a8`, code et suites jusqu’à `fcd55d2f`), fusionnée en `42ab5f0e` ; branche dédiée : `bdb4778e..` jusqu’au commit qui clôt B61 | **D-57 et la fusion avec un Important ouvert** : la revue d’ensemble (Opus) a conclu « à corriger » (un PSK d’une ancienne admission peut rester sur le plan de données d’un pair retiré puis réadmis) ; la session hôte a fusionné (aucune régression, régression verte) et ouvert D-57 `a_classer` pour que Fable la classe, la range dans un batch `FIX` et dise si elle appelle une escalade (invariant « Key negotiation ») ; **D-56**, règle « référence établie à la pose » (`up` et `rekey_peer` enregistrent `Never`), jugée sans escalade, et texte du contrat ; **D-17**, révocation paresseuse (marque enregistrée à la publication, consommée avant qu’un pair réadmis soit servi) et réécriture du contrat de §11.1 ; **D-12**, relecture de la confiance au commit, révocation non testée (aucun registre signé dans le banc) ; D-55-contrat (exception écrite, `weakens_guarantee: true`, décision du responsable) ; classement D-08 `code` (contrat clair) et D-10 `contrat` sans escalade ; lecture de « touche un invariant » comme « modifie ou relâche » ; validateur EXP-01/EXP-02 rouge depuis la fusion (E-08 ×20), à recaler ; mineurs reportés (B61.md §5) ; ADR-005 l. 377-378 et l. 816-819 non modifiés, signalés au responsable ; chemins WireGuard-NT et noyau, CI Windows non exécutés ; un lot de code et de contrat conduit dans la session de B46 (exception demandée par le responsable) | B47, B48, B15, B16 | en attente |
| B47 : `EXP-03`, `EXP-04`, `EXP-05`, réexamen d’`EXP-01`/`EXP-02` ([B47.md](../checkpoints/B47.md)) | `formal-v5/B47` : `66eac551..` jusqu’au commit qui ajoute B47.md ; branche dédiée : la fusion de `formal-v5/B47` | **D-58** (saut avant de l’horloge murale de la gateway, raisonnement vérifié sur le code, horloge du noyau non lue) et **D-59** (état restauré par le backend, contrat seul) ouvertes `a_classer` ; ordre W2 corrigé en ronde (restauration avant la décision de rollback) ; `CE-01` réduit au sens « trop strict » ; mise en place de `SC-09` (PSK qui devient dû pendant `preparing`) ; `IFC-11.c6` côté Orion laissé sans lot (G-09) ; `gen_exp04_yaml.py` supprimé ; journal « rolled back » avant `abandon` sans fiche ; T2 et T3 en parallèle (chemins de commit explicites) ; trailer Opus sur un commit de producteur Sonnet (`d48b495e`) ; producteurs repris trois fois depuis leur transcript ; résultats `périmé` par l’écart d’outil | B48, B49, B15 | en attente |
| Fusion de `main` `59179d43` (correctif `vite` 8.3.8, GHSA-p4f5-76q4-ffq7) dans la branche dédiée | `main` : `f848379b`, `59179d43` (Helios 6.7.16 / Orion 7.7.12, non poussé) ; branche dédiée : `3be02901` ; reportée dans `fix/formal-lot5` en `26ed00d1` | Correctif posé sur `main` par la session hôte sur décision du responsable (2026-12-19), puis fusion dans la branche dédiée et jamais l’inverse ; seul changement de `main` repris ; régression complète verte sur `26ed00d1` (journal hors Git, SHA-256 dans B61.md §7) | B61, B47, B48 | en attente |
| Sondes Tamarin de Codex avant B19 | branche dédiée : `f3d99c3a`, `4fa21a9d`, `1c416385` | Exploratoires, commitées sans relecture consignée ; reprises et relues par B19 sur `formal-v5/B19` | B19 | en attente |
| D-62 et fusion de `main` 6.7.17 | `main` : `1814ac45`, `fa44c55f` (Codex) ; branche dédiée : `ca553795`, `712fcaed`, `0c5d6c77` | Correctif de Codex relu par la session hôte ; **`client_trust_holds` corrigé dans la fusion et test ajouté par la session hôte, sans relecteur distinct** ; ordre des verrous réseau puis registre ; ancres `EXP` recalées par script (numéros de ligne seulement) | B15, B48 | en attente |
| B15, `partial` ([B15.md](../checkpoints/B15.md)) | `formal-v5/B15` : `f9555c87..482fdda0` ; brouillon `formal-v5/B15-ronde4-wip` : `85e7c7bd` | `PROP-IDE` refusée à la ronde 3 ; deux consignes fausses de la session hôte, retirées ; définitions et traces écrites par le même producteur ; ronde 4 non relue | B17, B20, B21 | en attente, batch non clos |
| `DEC-22`, fiches D-61 à D-66, reprise ([REPRISE-FABLE.md](../checkpoints/REPRISE-FABLE.md)) | commit qui ajoute cette ligne | Lecture de la règle par la session hôte (escalade conservée pour le format sur le fil) ; D-63 à D-66 établies par lecture, sans essai | batches `FIX` à créer | en attente |
| D-60, contrat ([revue](../corrections/reviews/D-60/revue.md)) | `main` : `1c2d9f09`, `71548d0d` ; branche dédiée : `41d1ab3b` | Décision du responsable ; fusionnée avant le retour du relecteur ; ADR-005 l. 913-914 encore contraire ; D-67 ouverte | B15, B19 | en attente |
| Portage de B60a, B60b, B61 sur `main` (Helios 6.8.0 / Orion 7.8.0) | `main` : `71548d0d..d3afc814` ; branche dédiée : `4fd50da1` | Relecteur Sonnet distinct : approuvé avec réserves, 0 critique ; `client_trust_holds` relu ; **régression complète non terminée** ; réserves dans [REPRISE-FABLE.md](../checkpoints/REPRISE-FABLE.md), §6 | tous les lots `PROP`, `EXP` | en attente |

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
