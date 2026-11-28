# Revue scientifique des écarts · batch B01

Révision examinée `4c442fa72ee5df3c5c57586ca093b07afbf75a8e`.
Révision de la revue précédente `922c782be2c5d9f13355b69a43339ef7818e00ed`
(rapport de référence : `REVIEW-SCIENTIFIC.md`). Revue des écarts
`git diff 922c782b..4c442fa7 -- formal/` (13 fichiers), lecture seule, par
un relecteur Sonnet indépendant, sans consultation de l’autre revue ni de la
consolidation. Le code produit, `docs/` et `apps/` sont inchangés.

## Suivi des constats antérieurs

| Constat | État | Preuve |
| --- | --- | --- |
| P0 ETAT-03, provenance du handshake | **Partiel** : la frontière est mieux posée, rien n’est établi. | `CMP-05` créé (`TASK-REGISTRY.yaml:943`, dépend de TLA-04, TIM-06, EXP-03/04, RUST-08), Q-01 reformulée (`OPEN-QUESTIONS.md`, `Option<SystemTime>`), `INTERFACE-CONTRACTS.md:21-25` (handshake antérieur admis tant qu’aucune garantie indépendante ne l’exclut), `CLAUDE-PROMPT.md:176` (observation ≠ usage du PSK courant). Le contrôle ACCEPTANCE `l.25` est inchangé. Aucune règle pour `static_psk`, aucun rapprochement imposé entre sources backend, trace et transitions Rust. |
| P0 Composition entre modèles | **Partiel** | `CMP-05` et la règle `INTERFACE-CONTRACTS.md:36-42` (producteur, révision, hypothèses). `PROP-SCHEMA` (`TASK-REGISTRY.yaml:286`) ne mentionne ni registre de garanties importées, ni hypothèses transitives, ni profil ou backend. `CLAUDE-PROMPT.md:169` demande la révision productrice : bien, mais en prose. |
| P1 VIE-08 | **Ouvert** | Aucune occurrence nouvelle dans `formal/` (grep). Séparation sûreté de l’état fermé, reprise automatique, rétablissement non reprise. |
| P1 Non-vacuité | **Partiel** | `CLAUDE-PROMPT.md:172` : antécédent par mode et scénario, deux mondes pour l’équivalence. Absent : configuration `static_psk` compatible, plancher `ml_kem` des nouvelles admissions, capacité adverse pertinente. `ACCEPTANCE-CRITERIA.md` n’a pas changé. |
| P1 IFC-08 | **Partiel** | `CLAUDE-PROMPT.md:105` et `AGENTS.md:100` distinguent cartographie, conformité observée, raffinement. `INTERFACE-CONTRACTS.md:16` inchangé : conditions de transfert par type de propriété toujours absentes. |
| P1 CMP-03 | **Partiel** | `CLAUDE-PROMPT.md:104,111` (PSK, clés de transport, trafic capturé ; résultats symbolique et computationnel séparés `:179`). Pas de grille par objet et par mode ; la revendication « sans argument validé reste ouverte » n’est pas écrite. |
| P2 FRA-02 | **Partiel** | Pilote `TAM-FRA-02` (`TASK-REGISTRY.yaml:482`). Portabilité entre connexions, redémarrage et cache secondaire non traités. |

## Constats nouveaux

### P0

**N1 · Le verdict `conditionnelle` n’existe pas, et la contradiction est exclue d’avance pour ETAT-03.**
Sources : `APPROVAL.md:61-65` (« restent conditionnelles ou ouvertes »), `CLAUDE-PROMPT.md:181` (trois verdicts), `ACCEPTANCE-CRITERIA.md:53-57` (agrégat ouvert dès qu’une composante est ouverte), `INTERFACE-CONTRACTS.md:21-25`.
Portée : ETAT-03 et les 12 autres obligations de nature « Cible » (AUT-03, ETAT-02, ETAT-08, VIE-01/03/04/06/09, OBS-01/03/04/05) ; lots EXP-01 à EXP-04, TLA-03/04, TIM-06, CMP-05.
Objection : sans cible, aucune composante « Cible » ne peut être établie. L’agrégat de ces 13 obligations est donc ouvert par construction, et « conditionnelle » n’est pas l’un des trois verdicts. Pire : IFC-04 impose de représenter un handshake antérieur à la pose, publié ou lu après. Le modèle, par construction, a un contre-exemple à « cette observation prouve un handshake avec le candidat ». Le résultat honnête est donc **contredite dans le modèle sous le contrat IFC-04 maximal**, établie seulement sous un contrat restreint H_b, par backend, dont la vérité sur cible reste ouverte. Annoncer par avance « conditionnelle ou ouverte » écarte le verdict contredit et laisse croire que l’état normal est un succès conditionnel.
Correction : mapper explicitement « conditionnelle » vers « établie sous hypothèses H_b » avec H_b nommée et son état (ouverte), exiger le verdict contredit sous le contrat maximal, et interdire tout agrégat « établie » pour une obligation à composante Cible sans trace exécutée.

**N2 · Circularité possible par le « contrat d’interface retenu » (HYP-18, IFC-04, autorité d’interprétation de Fable).**
Sources : `HYP-18` du catalogue (« selon le contrat d’interface retenu »), `AGENTS.md:21-24` (Fable introduit des hypothèses), `MASTER-PLAN.md:27` (Fable interprète les clauses ambiguës), `CLAUDE-PROMPT.md:176`, `TASK-REGISTRY.yaml:943`.
Portée : TLA-03/04, TIM-06, CMP-05, EXP-01 à EXP-04.
Objection : sans mesure, le contenu de « retenu » ne vient que de sources lues. La même instance fixe H_b, modélise sous H_b, compose en CMP-05 et arbitre les objections. Si H_b est « une valeur publiée supérieure à la référence atteste un handshake avec le PSK candidat », ETAT-03 est l’hypothèse même. `HYP-09` (catalogue) précise qu’elle ne rattache aucun handshake observé à un candidat : l’hypothèse manquante est donc exactement la conclusion.
Correction : interdire que H_b soit équivalente à ETAT-03 ; exiger un identifiant unique d’hypothèse résiduelle par backend et par mode, hérité tel quel par TLA-04, TIM-06 et CMP-05, que CMP-05 ne décharge jamais ; fournir un contre-modèle montrant que H_b est nécessaire (mutation : la retirer doit produire le contre-exemple).

### P1

**N3 · Attribution à un candidat sans objet en `static_psk` (lot CMP-05, TLA-03/04, EXP-01/02).**
Source : §11.2 (« nécessairement utilisé le candidat »), `protocol.rs:531-536`, `AGENTS.md:100`.
Objection : en `static_psk`, le candidat égale le PSK courant ; « nouvelle observation » et « usage du PSK courant » coïncident, seule la fraîcheur subsiste. En `ml_kem` aussi, la fenêtre lecture de référence, pose, handshake en vol n’est exclue par rien : `(None, Some(_)) => true` et `after > before` ne portent que de la fraîcheur.
Correction : deux énoncés distincts, fraîcheur (comparaison) et appartenance (PSK utilisé), par mode ; ne prétendre à l’appartenance que si H_b la garantit.

**N4 · Indépendance de la revue dans une chaîne où Fable décide de tout.**
Sources : `MASTER-PLAN.md:27,31` et phase 10, `TASK-REGISTRY.yaml` (REV-GATE et PROP-GATE : propriétaire Fable ; phase 10 relecteur « Coordination »), `ACCEPTANCE-CRITERIA.md:24` (« révision de propriété à approuver » sans approbateur désigné).
Objection : Fable définit l’énoncé, interprète, retient H_b, consolide et résout les objections. « Une objection peut réviser un verdict ou rester ouverte » : rien n’empêche de la requalifier en « portée limitée » et de garder « établie ».
Correction : une objection P0/P1 d’un relecteur non résolue interdit « établie » pour son périmètre ; seul un second relecteur peut la lever ; désigner l’approbateur des changements de propriété.

**N5 · Lots critiques par Sonnet, relecteur sans le raisonnement (`BATCHES.yaml` B52, B53 ; `AGENTS.md:64-75`).**
Objection : même famille de modèles pour produire et relire, et « Opus si le compte le permet » rend la revue spécialisée facultative alors qu’ACCEPTANCE l’exige pour la composition. Le relecteur « reçoit le diff » : or non-vacuité, circularité et hypothèses importées se jugent sur le modèle entier, sa configuration et les sorties d’outil, pas sur un diff. Les « lectures bornées » reposent sur l’index AUD-01 et la carte AUD-08, produits par Sonnet : une omission s’y propage à tous les batches aval.
Correction : le relecteur reçoit le modèle complet, la configuration, la sortie brute et la liste des hypothèses importées ; sans relecteur spécialisé, CMP-04, CMP-05 et REV-COMP restent ouverts (`CLAUDE-PROMPT.md:115` le dit pour un modèle manquant, à rendre explicite ici) ; audit par échantillonnage de l’index AUD-01 contre le contrat avant B11.

**N6 · Garantie importée sans registre exécutable (lots CMP-03/04/05, REV-COMP).**
Sources : `INTERFACE-CONTRACTS.md:36-42`, `PROP-SCHEMA`.
Objection : cycle sémantique, absent du DAG (aucun cycle détecté par script) : TLA-04 et TIM-06 portent ETAT-03 sous H_b, CMP-05 les « compose » avec des EXP qui ne livrent que des protocoles ; CMP-03 importe EXP-03 qui n’a pas de mesure ; CLE-02 repose alors sur HYP-09 non vérifiée. La composition peut valider ce qu’elle importe.
Correction : champ « garanties importées » dans le schéma de résultat (producteur, révision, verdict, hypothèses transitives, backend) ; tout import d’un verdict conditionnel hérite de la condition et la liste ; REV-COMP contrôle l’absence de décharge croisée.

**N7 · Revendications post-quantiques par objet (CMP-02/03, TAM-12).**
Objection : la confidentialité du trafic capturé ne suit de HKDF et ML-KEM que si le PSK reste secret et si WireGuard (Noise IKpsk2) fournit la propriété voulue dans le modèle computationnel ; ce transfert est une hypothèse bibliographique, non une propriété de la trace Tamarin. En `static_psk`, aucune revendication post-quantique par la négociation.
Correction : grille (PSK, clés de transport, trafic capturé) × (mode) × (symbolique, computationnel) ; cases sans argument revu = ouvertes ; relecteur spécialisé obligatoire (voir N5).

**N8 · Le pilote TAM-FRA-02 ne pilote rien (`CLAUDE-PROMPT.md` : « avant d’étendre la couverture Tamarin »).**
Source : registre, script de dépendances. Seuls TAM-05 et TAM-RESULTS dépendent de TAM-FRA-02 ; TAM-00 à TAM-04, 06 à 12 n’en dépendent pas. B20 (noyau, TAM-02/03) précède le pilote en B21.
Objection : l’intention déclarée n’est pas contrainte par le graphe ; un défaut de méthode découvert au pilote invalide des lots déjà produits. FRA-02 (accord injectif) n’est pas représentatif des équivalences (TAM-11) ni des divulgations différées (TAM-12), plus risquées.
Correction : faire dépendre TAM-04 à TAM-12 du pilote, ajouter un critère de sortie du pilote (non-vacuité, mutation, reproduction par un tiers), ou renommer en « premier lot ».

### P2

**N9 · DEC-09 mesure la déclaration, pas l’exécution.** `DECISIONS.md:17`. Le contrôle « chaque nature a un lot » (script, aucun écart) n’établit pas la couverture par mode ni par scénario. DEC-09 est « Proposée » mais appliquée ; `PROP-SCHEMA` (deliverable) n’énonce pas le contrôle. Le rapport final ne doit pas présenter ce comptage comme couverture de preuve.

**N10 · Mutations de référence sans lot porteur nommé** (`ACCEPTANCE-CRITERIA.md:33-38`) : consommation du challenge, signature sans handshake, rollback après signature, plancher non persisté, propriétaire obsolète. Les rattachements plausibles (TAM-03, TLA-04, TLA-06, TLA-05/08) sont déduits, non écrits. Ajouter une colonne mutation → lot dans PROP-SCHEMA.

**N11 · DEC-09, RUST-09/10, EXP-12, CMP-05 sont cohérents** en nature, mais EXP-12 (VIE-03) et les EXP-* ne livrent que des protocoles : leur « résultat » est un plan, à étiqueter « protocole » et non « mesure ». RUST-08 n’a aucune obligation propre alors que la divergence `Option<SystemTime>` vs séquence monotone relève d’AUD-08 : prévoir un livrable écrit de rapprochement.

**N12 · Rôles du registre** : les phases nomment des « Opus … », BATCHES des Sonnet ; `AGENTS.md` précise « responsabilités ». Cohérent en principe, mais les cellules CMP-05 sans propriétaire ni relecteur hériteraient de la phase 07 : consigner l’affectation réelle au lancement du batch.

## Objection la plus décisive

N1+N2 : l’ensemble « sans cible, ETAT-03 conditionnelle » peut devenir un succès apparent obtenu en choisissant le contrat d’interface. Il faut un verdict contredit sous IFC-04 maximal et une hypothèse résiduelle unique, non déchargeable, par backend et par mode. Sans quoi la campagne produit un résultat qui n’exclut pas le scénario qu’elle prétend examiner (handshake antérieur lu après la pose).

## Ce que l’on peut encore établir sans cible

Établir : fraîcheur d’une comparaison sous contrat restreint H_b (modèle) ; contre-exemple sous contrat maximal ; sensibilité de ETAT-03 à H_b ; divergence Rust/contrat par audit. Rester ouvert : provenance, ordre de publication, remise à zéro, retard, handshake en vol à la pose, attribution au PSK utilisé en `static_psk`, comportement réel de chaque backend. Lecture des sources du backend (B46) : non vérifié si le conteneur y a accès (hors ligne ?) ; elle n’est pas une mesure.

## Contrôles exécutés

- `git diff --stat 922c782b..4c442fa7 -- formal/` : 13 fichiers, 1708 insertions, 140 suppressions. `git diff --stat 922c782b..4c442fa7 -- crates docs apps` : vide. `git diff --check` : aucune sortie.
- Script `cov.py` (python3 + PyYAML, non commité : `/tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/cov.py`, lancé depuis la racine du worktree ; il parse les tableaux du catalogue et `TASK-REGISTRY.yaml`) : 51 obligations lues dans le catalogue, 30 MEN, 20 HYP ; aucune obligation sans lot ; aucune obligation du registre absente du catalogue ; aucun cycle dans `depends_on` ; ETAT-03 portée par CMP-05, EXP-01 à 04, PROP-ETAT, TIM-06, TLA-03, TLA-04 ; les 13 obligations « Cible » ont un lot EXP ; chaque nature (Secret, Accord, Persistance, Vivacité, Temps, Composition, Équivalence, Unicité, Atteignabilité) a un lot de la méthode attendue (correspondance nature→méthode déduite par moi, non écrite dans le dépôt). « Audit » est porté par RUST ou AUD.
- `BATCHES.yaml` : 56 batches ; toutes les tâches du registre sauf GOV-APPROVAL et GOV-PLAN (déjà faites) y figurent ; AUD-01 et AUD-08 sont répartis sur deux batches (voulu) ; ids inconnus : aucun.
- Dépendance TAM-FRA-02 : 12 tâches TAM non dépendantes du pilote (voir N8).

## Avis

**Poursuivre sous conditions.** Ne pas suspendre les audits (B03 à B10), le référentiel ni les préparations EXP. Avant tout verdict sur ETAT-03, les 13 obligations « Cible » et la composition CLE-02/CMP-05 : intégrer N1, N2, N6 et N7 au schéma de résultats (B14) et à ACCEPTANCE ; avant B52 et B53 : N5. Suspendre l’annonce de tout verdict « établi » ou « conditionnel » pour ces périmètres tant que ces conditions manquent.

Non couvert : relecture complète des sources, lecture intégrale de BATCHES, TASK-REGISTRY, ADR, comportement réel de WireGuard (Linux, NT), non vérifié dans le conteneur, Rust hors `protocol.rs` autour de l. 345-360 et 520-548.
