# Relecture R4 : B14, B46, B47 et passage à l’hôte (passe du 2026-12-23)

Tête relue : `09297a10`. Lecture seule ; seul ce fichier est écrit.

## 1. Verdicts

| Entrée | Verdict | Motif |
| --- | --- | --- |
| A, B14 (`PROP-SCHEMA`, `IND-01`) | **à corriger**, avant le premier résultat « établie » | Le validateur accepte une « établie » qui devrait être ouverte (I-1) et sous-hérite des hypothèses (I-2). Aucun résultat réel touché. |
| B, B46 (`EXP-PLAN`, `EXP-01`, `EXP-02`) | **validé avec réserves** | L’attendu de `CE-01` est juste d’après ma connaissance de Noise IKpsk2 ; les suppositions sont dites comme telles. |
| C, B47 (`EXP-03` à `05`) | **validé avec réserves** | D-58 confirmée, à classer `code`. D-59 à classer `contrat`, après correction de la fiche (I-3). |
| D, passage à l’hôte | **validé avec réserves** | Épingles identiques ; un contrôle d’empreinte se contourne à la seconde exécution (I-4). |

## 2. Constats

Aucun constat Critique.

### Important

**I-1 (B14). L’état des hypothèses est déclaré par le producteur, jamais comparé au registre.**
`check_prop_schema.py:_check_import` et le bloc « hypotheses » de `_validate_result` ne lisent que les identifiants de `hypotheses.yaml`. `I-07` force « ouverte » d’après les états **déclarés** (`status.values()`) et la justification de la clause.
Vérifié par sonde : `examples/result-established-import.yaml`, import remplacé par `IFC-04.c7` (« lecture du code »), toutes les hypothèses (HYP-18, HYP-09, quatre `H-ETAT03`) déclarées « écrite dans le texte » : `validate_result` rend **aucun constat** et « établie sous hypothèses ». Or HYP-18 et HYP-09 sont « mesure sur cible requise » dans `hypotheses.yaml`, et `SPEC-INTERFACES` §7 dit l’état « copié de SPEC-HYPOTHESES ».
Correction la plus sûre : lire l’état au registre (`H-ETAT03` : « non déchargée »), refuser tout état déclaré plus favorable (import et résultat), ajouter le cas invalide ci-dessus.

**I-2 (B14, §13). L’héritage « par clause » omet les hypothèses des fiches `H-ETAT03` héritées.**
Les quatre fiches portent `depends_on_hyp: [HYP-09, HYP-18]` (`hypotheses.yaml`, `h_etat03`). Onze clauses d’`IFC-04` citent une fiche sans l’une des deux : `c1, c3, c4, c9, c11, c12, c15, c16, c19` sans HYP-09 ; `c13, c14` sans HYP-18. `I-05` ne contrôle que `clause.hypotheses`. Exemple commité : `examples/result-import-ifc04.yaml:95-101` (import de `c3`, sans HYP-09), accepté.
`SPEC-INTERFACES` §7 exige « toutes les hypothèses dont dépend la clause, y compris celles de ses propres imports ». L’arbitrage du §13 (`PROP-SCHEMA.md:269-272`, texte d’`ef049d71`) compare clause et contrat sans voir cette fermeture.
Vérifié exact dans ce même texte : l’égalité « liste du contrat = union des clauses » (11 sur 11). Trompeur : l’exemple « hériterait des fiches `wgnt` et `static_psk` » : `c3`, `c4`, `c9`, etc. listent déjà les quatre.
Correction : garder l’héritage par clause, mais fermer par `depends_on_hyp` dans le script et le §13 ; cas invalide.

**I-3 (B47, fiche D-59). La fiche décrit mal le code.**
`fixes.yaml` (D-59) : « sans seconde écriture au plan de données ; l’état du noyau reste incertain et le slot reste `preparing` ». `data_plane.rs:386-398` ne restaure bien que la mémoire, **mais** après l’échec de pose d’un candidat, `protocol.rs:425-440` appelle `abandon`, qui réécrit le PSK précédent au plan de données (`transaction.rs:877-908`, `install_attempted` posé à la l. 956). Le slot reste `preparing` seulement si cette seconde écriture échoue aussi. `EXP-05.md:228` (SC-03) le dit correctement ; `EXP-05.md:460` (« n’émet pas de seconde écriture ») vaut pour la seule fonction du plan de données.
Correction : amender la fiche avant le classement, sinon le contrat serait réécrit sur une prémisse fausse. Voir §3.

**I-4 (D). Un `tla2tools.jar` refusé reste en place et sert à l’exécution suivante.**
`install-host.sh:92-96` télécharge directement vers `$prefix/tla/tla2tools.jar`. Si l’empreinte diffère, `fetch` échoue (l. 34-38) sans supprimer le fichier. À la relance, `[ ! -f … ]` saute téléchargement **et** contrôle, puis le lanceur `tlc` est créé. Vérifié par lecture, non exécuté.
Correction : télécharger dans `$work`, déplacer après contrôle ; vérifier aussi l’empreinte d’un jar déjà présent.

### Mineur

- **M-1** `B14.md` §4, P3-6 : « non refusés par `S-03` » est faux pour deux des trois cas. Sonde : `status.review` non mapping sur `revu` refusé ; `..` à barres inverses refusé ; seul le `périmé` passe. La revue d’`IND-01` disait « sans cas invalide ».
- **M-2** P3-7 toujours ouvert : `IND-01.md:146` renvoie au « rapport de tâche » (chiffre : 10 sur 10). P3-5 reste un manque de tests, sans effet observé.
- **M-3** `DEC-13` : `COORDINATORS` (`check_prop_schema.py`) ignore le coordinateur de `DEC-20`. Sonde : une levée d’objection P1 par « Claude Opus 5.5 (session hôte) » en `second_reviewer` passe.
- **M-4** `PROP-SCHEMA.md` §13 dit « SG-5 reste en vigueur jusqu’à l’acceptation » ; `B14.md` la dit levée. `ef049d71` n’a changé que deux puces du §13 ; le reste vient du producteur.
- **M-5** `EXP-01.md:123` (`Q-06`) affirme que la gateway date le handshake au premier paquet de données, sur la foi d’un commentaire (`protocol.rs` l. 552), alors que `CE-01` le dit « hypothèse à vérifier ». Étiqueter pareil.
- **M-6** `CE-01` « aucune donnée de transport n’est échangée » : une session antérieure peut subsister côté gateway (changer le PSK ne détruit pas les clés de transport, d’après ma connaissance du noyau, non vérifiée). Écrire « sous le candidat ».
- **M-7** Les plafonds de `TOOLS-PIN` §11.3 ne sont posés par les lanceurs que pour TLC. Tamarin, Apalache, ProVerif et TChecker n’en ont aucun : discipline manuelle.

### B14 : usage par B15

`formal-v5/B15` n’écrit aucune fiche d’import et ne cite pas le §13 de `PROP-SCHEMA` ; il épingle le `schema.yaml` courant (`79e8031e`). Aucune incohérence aujourd’hui. Pour la suite : `PROP-IDE` importe HYP-09 « sans aucune `H-ETAT03` » ; un résultat qui importerait la clause `IFC-04.c14` (l’énoncé de HYP-09) hériterait des quatre fiches.
Héritage par clause, amendement `status.review` et `S-03` : ce dernier a été relu (note de `REVIEW-B14-PROP-SCHEMA.md`), rien à redire hors M-1. Sur la tête : `check_prop_schema.py` 0 erreur, `check_ind01.py` 0 erreur, `import_results.py --check` 0 anomalie (6 résultats `périmé`).

### B : jugement sur `CE-01` et `CE-04`

D’après la spécification WireGuard/Noise (de mémoire, noyau non lu) : le PSK entre à la fin du message 2 ; le répondeur ne peut pas voir l’écart au message 1, il répond ; l’initiateur échoue à authentifier le message 2 et le rejette. Le répondeur n’inscrit le « dernier handshake » qu’à la réception d’une donnée authentifiée sous les nouvelles clés, qui ne vient jamais ; l’initiateur n’inscrit rien. L’attendu est donc juste.
Restent des suppositions jusqu’à mesure : l’horodatage de chaque côté ; la suppression de la session par `ReplacePeers` (prémisse de D-56) ; tout le comportement WireGuardNT. `CE-01` et `CE-04` les disent comme telles. `CE-04` ne prend pas une référence absente pour preuve : elle nomme la branche d’échec et dit ne pas éprouver la logique d’Orion. Les six résultats `EXP` sont `ouverte`, `protocole`, `target_real: false`.

## 3. Fiches à classer ou à ouvrir

**D-58 : `code`, sans escalade.** Raisonnement confirmé : `age = max(monotone, mural)` (`transaction.rs:217-225`) inclut le saut J, donc `min(mural − last_handshake, age) = s + J` (l. 265-269). Appelants : `server.rs:204` et `reclaim_restored`. §12.4 (« la gateway ne détruit jamais quelque chose qui fonctionnait encore ») est clair ; le code s’en écarte.
- Effet : disponibilité pour le pair légitime. Coupure non immédiate (les clés de transport tiennent jusqu’au rekey).
- « PSK retiré = échec fermé » : vrai pour Orion, qui tient un PSK et échoue. **Pas** pour le contrôle d’accès : le slot vidé écrit une clé nulle (`kernel.rs:114-131`) et garde les `AllowedIPs` ; le détenteur de la seule clé privée WireGuard du client peut alors faire un handshake sans PSK. C’est l’état normal d’un slot vide (récupération, redémarrage), pas un effet propre à D-58 ; D-58 permet seulement de le provoquer par l’horloge. Aucune perte de confidentialité du trafic passé.
- Option la plus sûre : silence = minimum du silence mural et du temps monotone depuis que la gateway a vu `last_handshake` changer. La durée de vie de 24 h garde son `max`. À accepter : après une mise en veille, la récupération par silence est retardée d’au plus 300 s de marche.
- Test d’abord : utiliser le paramètre `wall` à la l. 268 (aujourd’hui `SystemTime::now()`, donc le saut n’est pas simulable proprement).

**D-59 : `contrat`, `weakens_guarantee: false`, sans escalade**, après correction de la fiche (I-3). Texte sûr pour §11.3 : sur échec d’écriture, l’orchestrateur remet sa configuration en mémoire à la valeur d’avant l’écriture ; l’état du plan de données est incertain ; pour la pose d’un candidat, la transaction réécrit ensuite le PSK précédent ; si cette réécriture échoue, le slot reste `preparing`, en échec fermé. Ne rien promettre sur le noyau ; `IFC-11.c6` reste « mesure sur cible requise ».

**Question au responsable (pas une fiche à ce stade).** Un pair au plancher `ml_kem` dont le slot est vide reste joignable sans PSK au plan de données. Je n’ai pas trouvé de texte qui le dise ou l’accepte (recherche par motifs, non exhaustive ; pare-feu non examiné). À confirmer comme propriété voulue, ou à traiter. L’ADR (l. 733-736) invoque l’adversaire quantique actif pour écarter TLS seul.

## D. Passage à l’hôte

- Sept versions et sept SHA-256 : **identiques** entre `install-host.sh` et le `Dockerfile` (comparaison programmatique). Non repris par le script : Rust, Node, `cargo-fuzz`, `cargo-audit` (hors outils de preuve, sauf Rust pour Kani).
- Java 21 forcé pour TLC et Apalache ; OCaml 5.4.0 ne concerne que ProVerif ; les autres binaires viennent des mêmes archives.
- **« Aucun modèle exécuté hors fumée » : à nuancer.** Vrai sur la branche dédiée. Faux sur `formal-v5/B19` (non intégrée) : `TAM-00.md` rapporte des exécutions Tamarin 1.12.0 / Maude 3.5.1 de ses bancs (plafond `-M2G`, 90 s, verdict `ouverte`, aucune propriété importée). Elles ne dépendent ni d’OCaml, ni de Java, ni des plafonds de §11.3. Aucun résultat ProVerif, TLC ou Apalache hors fumée trouvé.
- Aucun résultat de la campagne ne dépend donc à ce jour de ces différences. L’écart Python/PyYAML (déjà connu) garde les résultats `périmé`.

## 4. Non exécuté, non vérifié

- `cargo test -p heliosd` (D-58, D-59) : `cargo` absent. Aucun test de reproduction écrit.
- `install-host.sh` et les outils de preuve : non exécutés ; I-4 par lecture seule.
- Validateurs `EXP` : non relancés (consigne). Livrables `EXP` lus par sondage (`CE-*`, `CP-*`, `SC-*` utiles), pas ligne à ligne ; `EXP-PLAN`, `EXP-03`, `EXP-04` non relus au fond.
- Module noyau WireGuard et WireGuardNT : non lus.
- Après un échec de restauration, la mémoire porte le candidat : qu’un rechargement à chaud le repose au plan de données est plausible, non vérifié.
