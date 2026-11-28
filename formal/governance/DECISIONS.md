# Journal des décisions méthodologiques

Le statut **proposée** indique une décision que Fable peut instruire et
arbitrer dans la délégation initiale. Les interprétations et écarts restent
visibles dans les [questions ouvertes](OPEN-QUESTIONS.md).

| ID | Statut | Décision soumise à validation |
| --- | --- | --- |
| DEC-01 | Proposée | Référentiel initial épinglé à `fced071d8946c6a9c04ce050b06a9d36b11aafc3`. Le catalogue reste canonique pour obligations, menaces et hypothèses. |
| DEC-02 | Proposée | Une propriété élémentaire a la forme `<obligation>-Pnn`. Une atteignabilité associée utilise `<obligation>-Enn`. Les symboles propres aux outils ont une correspondance explicite au registre. |
| DEC-03 | Proposée | Les résultats distinguent preuve symbolique, exploration d’état, argument computationnel, audit et expérience. Les conclusions sur Rust et sur cible ont leur propre provenance. |
| DEC-04 | Proposée | Les modèles partagent des événements et contrats. Ils peuvent raffiner ces contrats ou invoquer une garantie externe après revue, avec sa provenance et ses conditions. |
| DEC-05 | Proposée | La révision du code, les versions d’outils et la configuration sont fixées pour chaque exécution. `PROP-SCHEMA` fixe le format minimal avant les premiers résultats. La phase 11 intègre le suivi, la génération et la CI. |
| DEC-06 | Retenue | `GOV-APPROVAL` consigne l’autorisation initiale unique. Fable arbitre les étapes intermédiaires et la décision humaine suivante porte sur le dossier remis via `IND-04`. |
| DEC-07 | Retenue | Une dépendance ouverte borne les seuls résultats qui l’importent. Les jalons publient les portions utilisables, conditionnelles ou ouvertes. La campagne continue sur résolutions alternatives et lots indépendants. |
| DEC-08 | Retenue | La coordination conserve dans Git des points de reprise réguliers et remet un dossier indiquant ce qui reste ouvert ou incomplet si une limite autorisée met fin à la campagne. |
| DEC-09 | Proposée | Chaque nature déclarée par le catalogue pour une obligation est portée par au moins un lot de la méthode correspondante. Corrections du 2026-11-28 : `RUST-09`, `RUST-10`, `EXP-12` et `CMP-05` ajoutés, obligations complétées dans `TAM-01`, `TAM-04`, `TAM-06`, `TLA-02`, `TLA-04`, `TLA-06`, `TLA-08` à `TLA-10`, `CMP-02`, `RUST-01`, `RUST-06`, `EXP-01` et `EXP-02`. `PROP-SCHEMA` intègre ce contrôle au validateur du registre. |
| DEC-10 | Retenue | La campagne s’exécute par batches (`formal/BATCHES.yaml`) dimensionnés pour une fenêtre d’usage Claude de 5 heures : une session par batch, deux sous-agents au plus en parallèle, Sonnet par défaut, relecteur distinct par batch, exécutions longues détachées et point de reprise poussé en fin de session. |
| DEC-11 | Retenue | Arbitrage `GOV-REVIEW` B01 (N1), Fable, 2026-11-28, révision `4c442fa7`. « Conditionnel » s’écrit « établie sous hypothèses » avec l’hypothèse nommée et son état. Une composante de nature Cible sans trace exécutée sur cible est ouverte et rend l’agrégat ouvert. Un contre-exemple sous le contrat d’interface le plus permissif est rapporté « contredite dans le modèle » avec sa portée. À réexaminer : toute formulation « conditionnelle » des obligations Cible, dont `ETAT-03`. |
| DEC-12 | Retenue | Arbitrage B01 (N2, N3, N6). `ETAT-03` porte une hypothèse résiduelle `H-ETAT03-<backend>-<mode>`, non équivalente à l’obligation, héritée par `TLA-04`, `TIM-06`, `CMP-05`, jamais déchargée sans mesure sur cible et dont le retrait dans une copie du modèle doit donner le contre-exemple. Fraîcheur de l’observation et appartenance au PSK candidat sont deux énoncés par mode. Tout import d’un résultat sous hypothèse hérite de l’hypothèse. |
| DEC-13 | Retenue | Arbitrage B01 (N4, N5). Une objection P0 ou P1 non résolue interdit « établie » sur son périmètre ; elle est levée par son auteur ou par un second relecteur indépendant, pas par Fable seul. Le relecteur reçoit le modèle complet, la configuration, la sortie brute et les hypothèses importées. Sans relecteur spécialisé disponible, la revue de `CMP-04`, `CMP-05` et `REV-COMP` reste ouverte. |
| DEC-14 | Retenue | Arbitrage B01 (N8). `TAM-01`, `TAM-04`, `TAM-06`, `TAM-08`, `TAM-09`, `TAM-10` dépendent de `TAM-FRA-02` ; B23, B24, B26 viennent après B21. Sortie du pilote : non-vacuité, mutation négative, reproduction par le relecteur. `TAM-11` et `TAM-12` valident leur propre méthode. |
| DEC-15 | Retenue | Arbitrage B01 (constats opérationnels). Statuts de batch et de tâche et leurs transitions fixés dans `formal/AGENTS.md`. Push indisponible : commit local, une tentative par session, « push en attente » au point de reprise. Deux agents en parallèle au plus (le plafond autorisé de 6 n’est pas un objectif). Sans cible, un livrable de mesure devient protocole, analyse des sources et verdict ouvert. Validateur minimal et en-tête provisoire des livrables dès B02. |

Détail et conditions par batch :
[arbitrage B01](gov-review/ARBITRAGE-B01.md).

Pour enregistrer une décision, indiquer l’auteur, le relecteur, la
portée de l’arbitrage de Fable, la révision des sources et les
propriétés ou résultats à réexaminer. Conserver les propositions
supplantées pour expliquer les résultats historiques.
