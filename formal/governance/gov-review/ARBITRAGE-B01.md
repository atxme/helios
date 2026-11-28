# Arbitrage de `GOV-REVIEW` · batch B01

Arbitre : Fable, 2026-11-28. Révision examinée par les deux relecteurs :
`4c442fa72ee5df3c5c57586ca093b07afbf75a8e`. Rapports intégrés tels que remis :
[revue scientifique](REVIEW-SCIENTIFIC-B01.md) (relecteur A, commit `74e04c94`)
et [revue opérationnelle](REVIEW-OPERATIONS-B01.md) (relecteur B, commits
`113c5a61` et `5b388b76`). Les rapports à `922c782b` restent les références
historiques.

## Déroulement et limites de la revue

- Deux sous-agents Sonnet distincts, lancés en parallèle sur la même révision,
  chacun dans son worktree, avec interdiction de lire l’autre rapport. Le
  registre nomme « Deux Opus indépendants » : c’est un rôle
  (`formal/AGENTS.md`), le batch prescrit Sonnet. Écart consigné.
- Lecture croisée après remise : faite par B (section finale de son rapport).
  **Non faite par A** : le système de permissions de la session a refusé à A
  la lecture du worktree de B. Le refus n’a pas été contourné. L’avis de A est
  donc son seul rapport indépendant.
- Vérifié par Fable avant arbitrage : échec du push à blanc et absence
  d’identité Git (commandes au [point de reprise](../checkpoints/B01.md)),
  texte d’`IFC-04`, de `HYP-09` et `HYP-18`, livrables de `CMP-05`, `EXP-01`,
  `EXP-03`, et le fait que seul `TAM-05` dépendait de `TAM-FRA-02`. Non
  revérifié par Fable : les lectures cgroup de B et les numéros de ligne cités.
- Cette revue porte sur le plan et ses règles. Elle ne rend aucun verdict sur
  une obligation du protocole.

## Arbitrage des constats scientifiques (A)

| Constat | Décision | Suite |
| --- | --- | --- |
| N1 · « conditionnelle » n’est pas un verdict ; contradiction écartée d’avance pour `ETAT-03` | **Retenu** (`DEC-11`). « Conditionnel » s’écrit « établie sous hypothèses » avec l’hypothèse nommée et son état. Une composante de nature Cible sans trace exécutée sur cible est ouverte, donc l’agrégat des 13 obligations concernées est **ouvert** pour cette campagne ; les composantes de modèle sont rapportées à part. Le verdict « contredite dans le modèle » sous le contrat `IFC-04` le plus permissif est attendu et doit être rapporté s’il est obtenu. | `ACCEPTANCE-CRITERIA.md` modifié. `APPROVAL.md` (« conditionnelles ou ouvertes ») n’est pas modifiable par Fable : lu selon `DEC-11`, signalé au responsable humain. |
| N2 · circularité par le contrat d’interface retenu | **Retenu** (`DEC-12`). Une hypothèse résiduelle identifiée par backend et par mode (`H-ETAT03-<backend>-<mode>`) porte ce que le backend doit garantir. Elle ne peut pas être équivalente à `ETAT-03`, est héritée telle quelle par `TLA-04`, `TIM-06` et `CMP-05`, n’est jamais déchargée sans mesure sur cible, et sa suppression dans une copie du modèle doit produire le contre-exemple. | Conditions B16, B30, B38, B53. |
| N3 · fraîcheur et appartenance confondues, `static_psk` | **Retenu** (`DEC-12`). Deux énoncés élémentaires par mode : fraîcheur de l’observation, appartenance au PSK candidat. En `static_psk`, l’appartenance à une transaction n’est pas revendiquée par l’égalité du PSK. | `PROP-ETAT` (B16). |
| N4 · indépendance de la revue face au coordinateur | **Retenu** (`DEC-13`). Une objection P0 ou P1 non résolue interdit « établie » sur son périmètre. Fable ne la lève pas seul : il faut l’accord écrit du relecteur qui l’a émise ou d’un second relecteur indépendant. Un changement de quantificateur, population, observable ou condition de compromission est approuvé par le relecteur du lot, pas par son auteur. | `ACCEPTANCE-CRITERIA.md` modifié. Second relecteur séquencé dans le batch (deux agents au plus en parallèle) ; à défaut, batch `partial`. Pas de batch ajouté d’avance (nuance de B). |
| N5 · relecteur limité au diff, revue spécialisée facultative, index `AUD-01` point unique | **Retenu**. Le relecteur reçoit le diff, les fichiers complets du modèle, la configuration, la sortie brute et les hypothèses importées, jamais le raisonnement du producteur. Sans relecteur spécialisé effectivement disponible, la revue de `CMP-04`, `CMP-05` et `REV-COMP` reste ouverte. Le relecteur de B04 échantillonne l’index contre le contrat. | `formal/AGENTS.md` modifié. Scission de B28 et B54 décidée à leur ouverture selon la charge. |
| N6 · garanties importées sans registre exécutable | **Retenu**. `PROP-SCHEMA` porte un champ « garanties importées » (producteur, révision, verdict, hypothèses transitives, backend, mode). Tout import d’un résultat sous hypothèse hérite de l’hypothèse. `REV-COMP` contrôle l’absence de décharge croisée. | Condition B14, B54. |
| N7 · revendications post-quantiques par objet | **Retenu**. Grille (PSK, clés de transport, trafic capturé) × mode × (symbolique, computationnel) ; case sans argument revu = ouverte ; aucune revendication post-quantique par la négociation en `static_psk`. | Conditions B50 à B52. |
| N8 · le pilote ne conditionne rien | **Retenu en partie** (`DEC-14`). `TAM-00`, `TAM-02`, `TAM-03` précèdent nécessairement le pilote, qui en a besoin. `TAM-01`, `TAM-04`, `TAM-06`, `TAM-08`, `TAM-09`, `TAM-10` dépendent désormais de `TAM-FRA-02` (B23, B24, B26 après B21) ; `TAM-05`, `TAM-07`, `TAM-11`, `TAM-12` en dépendent par transitivité. Critère de sortie du pilote : non-vacuité, mutation négative, reproduction par le relecteur. Le pilote ne valide pas la méthode pour l’équivalence (`TAM-11`) ni les divulgations différées (`TAM-12`) : chacun refait sa propre validation de méthode. | Registre et `BATCHES.yaml` modifiés. |
| N9 à N12 | **Retenus comme conditions**. Le comptage `DEC-09` n’est pas une couverture de preuve. Table mutation → lot dans `PROP-SCHEMA`. Livrables `EXP-*` étiquetés « protocole ». Affectation réelle consignée à chaque batch ; rapprochement écrit `Option<SystemTime>` / §11.2 dans `AUD-08`. | Conditions B07, B14, B46. |
| Constats antérieurs encore ouverts | `VIE-08` : séparer sûreté de l’état fermé, reprise automatique et rétablissement après intervention. Non-vacuité : configuration `static_psk` compatible, plancher `ml_kem` des nouvelles admissions. `IFC-08` : conditions de transfert par type de propriété. `FRA-02` : portabilité entre connexions, redémarrage, cache secondaire. | Conditions B11, B13, B15, B18, B21. |

## Arbitrage des constats opérationnels (B)

| Constat | Décision | Suite |
| --- | --- | --- |
| P0-1 · push impossible depuis le conteneur | **Confirmé, non résolu** : dépend d’un accès que Fable n’a pas. Mode dégradé (`DEC-15`) : commit local, une seule tentative de push par session, mention « push en attente » au point de reprise. Les commits restent sur le volume local jusqu’à rétablissement. | **Action du responsable de l’environnement** : agent SSH ou identifiants Git dans le conteneur, et identité Git. B02 teste `git ls-remote` et le push à blanc. |
| Identité Git absente | Commits de la campagne faits avec l’identité de l’agent (`Claude … <noreply@anthropic.com>`) par variables d’environnement, sans modifier la configuration. | À confirmer ou réécrire par le responsable humain avant publication. |
| P0-2, P1-3 · statuts et reprise | **Retenu** (`DEC-15`). Statuts et transitions définis dans `formal/AGENTS.md` : `in_progress` posé et commité au début, traité comme `partial` par la session suivante ; `done` clôt un batch même avec verdicts ouverts ; deux sessions `partial` sans livrable nouveau imposent de remettre les tâches restantes ouvertes avec leur limite et de clore. Statuts de tâche : `planned`, `in_progress`, `delivered`, `accepted`, `blocked`, distincts du verdict scientifique. | `formal/AGENTS.md`, registre et `BATCHES.yaml` modifiés. |
| P1-1 · schéma et validateur tardifs | **Retenu**. B02 produit le validateur minimal du registre et des batches (graphe, `after` ↔ `depends_on`), exécuté à chaque clôture. Les livrables de B02 à B13 portent l’en-tête provisoire décrit au §2.e du rapport B, que `PROP-SCHEMA` étend. | `BATCHES.yaml` B02 modifié. Contrôle ad hoc exécuté pour cette clôture (point de reprise). |
| P1-2 · exécution détachée sans récolte | **Retenu**. Un batch dont une tâche consomme une exécution détachée encore en cours reste `partial` ; la session suivante récolte. | `formal/AGENTS.md` modifié. |
| P1-4 · 6 agents ou 2 | 6 est le plafond autorisé, 2 en parallèle la règle de la campagne ; la plus stricte s’applique. | `DEC-15`. |
| P1-5 · livrables exigeant une cible | **Retenu**. Sans cible, un livrable « trace », « mesure » ou « trace sur cible » devient : protocole de mesure, analyse des sources du backend, verdict ouvert avec la mesure requise. Aucune mesure n’est simulée. | Défaut `target` ajouté au registre. |
| P1-6 · mémoire et cœurs sous charge | **Retenu comme règle prudente**, non mesuré : les exécutions détachées comptent parmi les deux lourdes ; une seule exécution lourde pendant un build Cargo ; nombre de fils fixé explicitement (`nproc` rend 20 pour un quota de 16). | `formal/AGENTS.md` modifié ; mesure sous charge en B02. |
| P1-7 · règle racine « main checkout on `main` » | Le conteneur n’a pas de checkout `main` ; `APPROVAL.md` désigne la branche dédiée comme branche de coordination. La règle spécifique de la campagne s’applique dans le conteneur ; Fable n’écrit dans ce checkout que le périmètre de coordination et les intégrations. | Écart signalé au responsable humain. |
| P1-8 · batches à un seul agent, Opus optionnel | Dans B10, B55, B56 le coordinateur produit et le sous-agent relit. Dans B02 et B50 le sous-agent produit et Fable relit, ce qui ne vaut pas revue indépendante : les résultats notés de ces batches sont contrôlés par reproduction des commandes. Opus absent : voir N5. | Consigné ici. |
| P2 | Worktrees des lots scindés nommés `<lot>-<batch>`. Gabarit de point de reprise : `checkpoints/B01.md`. Plafond disque des artefacts : à fixer par `TOOLS-PIN`. | Conditions B02, B03, B07. |

## Désaccords entre relecteurs

- Suspension : A demande de suspendre l’annonce de tout verdict « établi » ou
  « conditionnel » sur `ETAT-03`, les obligations Cible et `CLE-02` tant que
  N1, N2, N6, N7 ne sont pas intégrés ; B ne suspend que la clôture de B53.
  Arbitrage : aucun batch suspendu, mais aucun verdict sur ces périmètres
  avant `PROP-SCHEMA` (B14), et `DEC-11` à `DEC-13` s’appliquent dès maintenant.
- Accès réseau : A le donne « non vérifié », B a mesuré un HTTPS sortant
  fonctionnel. Retenu : mesure de B, valable pour ce conteneur à cette date.
- B conditionne le lancement de B02 à la correction du push. Arbitrage : B02
  et les batches sans push requis avancent en mode dégradé ; le risque est la
  perte du volume local, signalée au responsable humain.

## Conditions par batch

À lire avec les `reads` du batch concerné.

| Batch | Condition issue de cette revue |
| --- | --- |
| B02 | Validateur minimal registre + batches ; test `git ls-remote` et push à blanc ; mesure mémoire avec deux exécutions lourdes ; plafond disque des artefacts ; en-tête provisoire des livrables. |
| B03, B04 | Ancres de lignes citées avec le SHA de la source. Le relecteur de B04 échantillonne l’index contre le contrat (clauses tirées du contrat, pas de l’index). |
| B07, B08 | Rapprochement écrit entre la comparaison `Option<SystemTime>` du Rust et la séquence monotone du §11.2. |
| B11, B18 | `VIE-08` en trois énoncés : sûreté de l’état fermé, reprise automatique, rétablissement après intervention. |
| B13 | `IFC-08` : conditions de transfert pour invariant, propriété temporelle et équivalence. `IFC-04` : contrat le plus permissif et contrats restreints par backend, chacun nommé. |
| B14 | `PROP-SCHEMA` : garanties importées, hypothèses résiduelles, table mutation → lot, nature Cible sans trace = composante ouverte, objection non résolue, étiquette « protocole ». Scinder B14 si la fenêtre ne suffit pas. |
| B15, B16 | Non-vacuité par mode. `ETAT-03` : fraîcheur et appartenance séparées ; pas d’appartenance par égalité de PSK en `static_psk`. |
| B21 | Critère de sortie du pilote (`DEC-14`). Portabilité entre connexions, redémarrage, cache secondaire. |
| B27, B25 | Validation de méthode propre (équivalence, divulgations différées). |
| B30, B38 | Modèle sous contrat `IFC-04` le plus permissif d’abord ; `H-ETAT03-*` nommée ; mutation qui la retire. |
| B46 à B49 | Livrables étiquetés « protocole » ; verdict ouvert avec mesure requise. |
| B50 à B52 | Grille post-quantique par objet et par mode. |
| B52, B53, B54 | Relecteur spécialisé réellement disponible, sinon revue ouverte. `CMP-05` ne décharge pas `H-ETAT03-*`. `REV-COMP` contrôle les décharges croisées. |
