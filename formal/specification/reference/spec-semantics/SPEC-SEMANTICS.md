---
task: SPEC-SEMANTICS
batch: B13
repo_sha: ce3315e2   # git rev-parse --short HEAD au départ ; sources normatives inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: formal/AGENTS.md   # entier
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3
  - path: formal/ACCEPTANCE-CRITERIA.md   # entier
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md   # entier
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/governance/DECISIONS.md   # DEC-02 à DEC-05, DEC-11 à DEC-17
    git_blob_or_sha256: 0fd5543ccf26b265a15486b1562a8c10b6971892
  - path: formal/governance/gov-review/ARBITRAGE-B01.md   # N2, N3, N6, ligne B13
    git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01
  - path: formal/governance/checkpoints/B11.md   # réserves transmises
    git_blob_or_sha256: d73238daffcb99ccb0584801037568475eb891f0
  - path: formal/governance/checkpoints/B12.md   # réserves transmises
    git_blob_or_sha256: acc770889c7c1f8c4e587c522a0da8e53d7e74b0
  - path: formal/specification/MODEL-SEMANTICS.md   # entier
    git_blob_or_sha256: d53dff04f1fab3b69117b25482bd1478a459de1b
  - path: formal/specification/INTERFACE-CONTRACTS.md   # entier
    git_blob_or_sha256: 320259a1fe6679b8e6ffb963a326a6bb0b85825b
  - path: formal/specification/reference/spec-events/events.yaml   # chargé par script (156 événements, groupes, consumer_lots, points LIN)
    git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2
  - path: formal/specification/reference/spec-state/state.yaml   # chargé par script (variables, domaines, projections, conditions PRJ-01 à PRJ-16)
    git_blob_or_sha256: c44c4718ead899e3e7e22f7e77c50fbe8e9d8651
  - path: formal/specification/reference/spec-interfaces/interfaces.yaml   # chargé par script (contrats et clauses citées)
    git_blob_or_sha256: 9e38b2cacac666fbf82622618dcb1abe8be0eade
  - path: formal/specification/reference/spec-hypotheses/hypotheses.yaml   # chargé par script (HYP, HC, fiches, NV)
    git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955
  - path: formal/specification/reference/spec-adversary/adversary.yaml   # chargé par script (noyau de 19 profils, tool_projection par famille)
    git_blob_or_sha256: 4055e130b0d369cda668ba2c9e8fd8c81f512a27
  - path: formal/specification/reference/REVIEW-B11.md   # section « Seconde passe »
    git_blob_or_sha256: dca424bb93a9e1bde2121a0367f9835ccff4b239
  - path: formal/specification/audit/aud-gate/AUD-GATE.md   # §2, §3
    git_blob_or_sha256: 27fd9d9307f05194824e1e93d22bbf149233acd6
  - path: formal/specification/audit/aud-gate/gate.yaml   # CT-36, CT-37, CT-56, Q-04 ; chargé par script
    git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d
  - path: formal/governance/OPEN-QUESTIONS.md   # Q-04 et identifiants des questions
    git_blob_or_sha256: 68af743e2d719fe2ecca7abb285d1e9b01b237c1
  - path: .devcontainer/formal-v5/README.md   # Particularités, Kani et fuzzing, Limites
    git_blob_or_sha256: ca312d78f4ebd47f21a29c7a5217ef937877c0a8
  - path: formal/governance/tools-pin/TOOLS-PIN.md   # tableau des versions et tests de fumée
    git_blob_or_sha256: 91854ffeef705de6b6a128421ff473f4811edd79
  - path: formal/models/composition/cmp-01/NOTIONS.md   # §2.1 (trous), cité seulement
    git_blob_or_sha256: b49d9cc6396d01cb10e97ae846bfe9e3228f026e
  - path: formal/TASK-REGISTRY.yaml   # identifiants des lots
    git_blob_or_sha256: 50df2ed09725805dd28ff1fc65db4b8057b8e724
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/reference/spec-semantics/check_semantics.py
bounds: n/a (lecture, définition et contrôle mécanique ; aucun outil de preuve, aucun build, aucun accès réseau)
verdict: ouverte
limits: >-
  Règles de traduction produites par lecture ; aucun modèle, aucun verdict, aucune sortie d'outil, aucune mesure sur cible (aucune cible disponible).
  Les descriptions d'outils reposent sur TOOLS-PIN.md et le README du conteneur pour les versions, les plafonds de mémoire et les verdicts observés au smoke test ; la syntaxe et les fonctionnalités fines (mode diff de Tamarin, liveness de TChecker, propriétés temporelles d'Apalache, concurrence sous Kani) sont de la connaissance générale, marquée « à vérifier par le lot ».
  La table événement par outil est dérivée par règle d'events.yaml et de state.yaml (porté) ; le choix entre abstrait et hors portée est une proposition à relire. La carte de code d'AUD-08 n'a pas été rouverte ; le Rust, ROTATION-CERTIFICATS.md et les sources cryptographiques primaires n'ont pas été lus.
  Les conditions SEM-C01 à SEM-C16 sont à vérifier par les lots cités.
reviewer: relecteur Sonnet indépendant de B13 (à désigner par le coordinateur ; non encore intervenu)
artifacts: n/a (aucun artefact hors Git)
---

# SPEC-SEMANTICS : règles de traduction par outil

Ce lot fixe comment un événement, un état, une capacité adverse, une hypothèse, une clause d'interface et un point de linéarisation se traduisent dans chaque outil, et comment la portée d'un résultat doit le dire. Il ne modélise rien, n'exécute aucun outil de preuve et ne rend aucun verdict. `semantics.yaml` fait foi ; ce document le résume. Le contrôle est `check_semantics.py`.

**Chiffres.** 156 événements, 5 outils, 16 conditions nouvelles ; 780 cases, 190 portées, 183 consommées, 340 abstraites, 67 hors portée, aucune vide.

## 1. Règles de lecture

| Règle | Application |
| --- | --- |
| Cinq outils | `tamarin` (symbolique), `tla` (TLA+ avec TLC et Apalache), `timed` (automates temporisés TChecker ou TLA+ à temps discret), `rust` (audit du Rust et Kani), `target` (mesure sur cible). |
| Quatre valeurs | `porté` (construction : transition, justification sans effet d'état ou projection), `consommé` (un lot le consomme, sans transition qui le déclenche : le lot l'écrit ou la justifie), `abstrait` (avec une condition PRJ-xx de state.yaml ou SEM-Cnn de ce lot), `hors portée` (avec un motif). Pas de case vide. |
| Règle de portée | Quatre valeurs. « porté » : l'outil a une construction pour l'événement : pour tamarin, tla et timed, l'événement déclenche une transition de state.yaml, ou figure dans `events_without_state_effect` (message, observation pure, adversaire), ou est conservé par la projection (`must_keep_events`). « consommé » : un lot de la famille de l'outil (TAM, TLA, TIM, RUST, EXP) le consomme dans events.yaml (`consumer_lots`) sans qu'il figure dans `may_abstract_events` de l'outil et sans transition qui le déclenche : le lot doit écrire la transition ou la justifier ; pour rust et target, qui n'ont pas de transitions, tout événement consommé par un lot de la famille est « consommé » (la correspondance à une opération ou à une mesure reste à écrire). « abstrait » : avec une condition PRJ-xx de state.yaml ou SEM-Cnn de ce lot. « hors portée » : avec un motif. Exception explicite : un événement de `may_abstract_events` d'un outil est abstrait même si un lot de l'outil le consomme (seul cas : TlsFingerprintResolved en tla, consommé par TLA-02). La règle est mécanique et contrôlée ; le choix entre abstrait et hors portée est une proposition à relire. |
| Aucune atomicité affirmée | Un point LIN-xx n'est une action unique que s'il est accepté « à vérifier » ; sinon des actions séparées (PRJ-16). |
| Hypothèses | Aucune hypothèse ni clause n'impose un résultat (R-G6) ; une hypothèse refusée pour circularité n'est jamais codée. |

## 2. Traduction par outil

### `tamarin` Tamarin (symbolique)

Versions : tamarin-prover 1.12.0, maude 3.5.1 (TOOLS-PIN.md) ; ProVerif 2.05 présent, hors usage prévu pour les lots TAM.

| Concept | Traduction |
| --- | --- |
| Événement | Un fait d'action dans la partie action d'une règle de réécriture (`--[ E_<Événement>(paramètres) ]->`) ; le nom est le nom d'événement de events.yaml préfixé, les paramètres sont les termes du modèle. Un événement abstrait n'a pas de fait d'action. Connaissance générale du langage, à confirmer par TAM-00. |
| État | Faits linéaires `St_<variable>(…)` consommés et reproduits par les règles pour l'état volatil et durable ; faits persistants `!Pers_…` pour ce qui ne disparaît jamais (clés de longue durée, ancres épinglées). Volatile et durable sont deux familles de faits ; une règle de panne consomme le volatil (PRJ-03 : les classes de panne ne sont pas portées par Tamarin, voir conditions). |
| Capacité adverse | Le réseau de Dolev-Yao est intégré (`In`, `Out`). Les divulgations sont des règles `Reveal_<secret>` dont l'instant se contraint par restrictions d'ordre ; l'usage de clé sans export est un oracle ; les profils du noyau viennent de adversary.yaml (`tool_projection.by_family`). Une restriction n'impose jamais le résultat recherché (R-G6). |
| Hypothèse | Une équation de la théorie (primitive parfaite, IFC-03), une restriction (`restriction`) portant sa justification normative, ou une prémisse de lemme. Une hypothèse HYP, HC ou fiche H-ETAT03 est nommée dans l'en-tête du résultat et dans un commentaire de la restriction. Une hypothèse refusée pour circularité n'est jamais codée. |
| Clause d'interface | IFC-03 est la théorie équationnelle (signature, KEM par équations, hachage, HKDF comme fonction publique à sens unique) ; IFC-01 est le canal (TLS parfait, identité liée à la connexion) ; IFC-04 et IFC-05 ne sont pas représentables au-delà de l'ordre : une clause « abstrait » reste hors du modèle et la portée le dit. Une clause se traduit en équation, règle ou restriction, jamais en lemme. |
| Point de linéarisation | Un point LIN-xx accepté « à vérifier » est une seule règle dont la partie action porte tous ses événements ; sinon une suite de règles reliées par un fait d'état, sans atomicité. L'atomicité d'une règle est une propriété du modèle, non de la clause. |

**Ce que l'outil ne peut pas exprimer.**

- Temps métrique, horloges, délais, suspension : l'ordre des points de la trace seul est exprimable.
- Vivacité et équité : un lemme porte sur des traces finies ; les propriétés de progression relèvent de TLA+ et du modèle temporel.
- Cryptographie computationnelle, adversaire quantique, entropie réduite d'un secret (G1 à G13 de CMP-01).
- Classes de panne (arrêt, coupure, restauration d'instantané) : non portées par ce lot (choix de PRJ-03, non incapacité : une règle de panne est exprimable, à vérifier par TAM-00).
- Compteurs bornés et épuisement de génération : non portés par ce lot (choix de PRJ-04 ; des termes successeurs ou le type `nat` les expriment peut-être, à vérifier par TAM-00).
- Résultat sous nombre non borné de sessions : la terminaison de la preuve n'est pas garantie ; un résultat peut rester non terminé.

**Portée d'un résultat.** Un résultat Tamarin se déclare : version exacte, théorie équationnelle (primitives parfaites), profils adverses du noyau (noms de adversary.yaml), lectures de gate.yaml, restrictions et leur justification, hypothèses importées (IFC-03, H-ETAT03), mode (`ml_kem` ou `static_psk`), précondition NV pour `static_psk`, lemmes de non-vacuité (`exists-trace`). Verdicts de l'outil observés au smoke test : « verified », « falsified - found trace » (TOOLS-PIN) ; une analyse interrompue reste ouverte.

**À vérifier par le lot.**

- Syntaxe exacte des faits d'action et des restrictions, mode `--diff` pour l'équivalence observationnelle, limites mémoire (RSS au-delà de `-M8G`, README du conteneur) (lot TAM-00)
- Modélisation du KEM par équations et lien avec la bibliothèque de KEM citée par NOTIONS (S30) (lot TAM-00)
- Relation entre points de linéarisation et règles uniques (lot TAM-FRA-02)

### `tla` TLA+ : TLC et Apalache (états)

Versions : TLC2 2.19 (jar épinglé 936a2620…0e88), Apalache 0.62.4 (TOOLS-PIN.md).

| Concept | Traduction |
| --- | --- |
| Événement | Une action (terme de la disjonction `Next`) nommée `Act_<Événement>`, avec une variable fantôme `lastEvent` ou un historique pour que les propriétés nomment l'événement ; un événement exogène est une action d'environnement sans garde de protocole ; un événement abstrait n'est pas une action. |
| État | Une variable par variable de state.yaml conservée (PRJ-05 à PRJ-10) ; les variables volatiles et durables sont distinctes ; `wg_gw.handshake_log` est une variable fantôme, jamais lue par une garde (PRJ-06) ; les valeurs initiales viennent de `initial_states` (IS-1 à IS-5). |
| Capacité adverse | Variable de connaissance de l'adversaire et actions d'environnement `Env…` gardées par la phase de la transaction (adversary.yaml, `tool_projection.by_family`) ; l'adversaire cryptographique est abstrait en booléens d'authenticité (SEM-C04) valables seulement si Tamarin les établit sous le même profil. |
| Hypothèse | Une hypothèse d'environnement est une garde sur une action d'environnement ou un `ASSUME` ; une hypothèse d'équité est `WF_vars` ou `SF_vars` déclarée dans la portée (HYP-06, HYP-16, HC-02) ; une fiche H-ETAT03 est une garde sur les actions du backend dont le retrait dans une copie doit redonner le contre-exemple. |
| Clause d'interface | Un contrat IFC est un module d'environnement : le contrat permissif est une action non déterministe sans garde, le contrat strict ajoute la garde de la clause, la variante implémentation reproduit l'ordre du code. La mutation de retrait est le passage du contrat strict au contrat permissif dans une copie (IFC-04, IFC-11). |
| Point de linéarisation | Un point LIN-xx accepté est une action unique qui écrit toutes les variables des événements du point ; sinon des actions séparées entrelacées. La mise en séquence d'actions séparées est la valeur par défaut (aucune atomicité affirmée). |

**Ce que l'outil ne peut pas exprimer.**

- Temps métrique sans discrétisation (renvoyé au modèle temporel, PRJ-11).
- Cryptographie : seule l'abstraction booléenne est possible (SEM-C04).
- Observation par un adversaire et équivalence observationnelle : propriétés de trace seulement.
- TLC borne l'exploration par des CONSTANTS et des contraintes d'état ; Apalache vérifie jusqu'à une longueur donnée : l'absence de contre-exemple n'est pas une preuve au-delà des bornes sauf invariant inductif.

**Portée d'un résultat.** Un résultat TLA+ se déclare : outil et version, constantes et bornes (pairs, générations, tentatives, longueur), contraintes d'état, hypothèses d'équité, contrat IFC nommé et variante, mode, lectures de gate.yaml, atteignabilité de l'antécédent (formule `E` par mode), invariant inductif ou longueur explorée, nombre de fils (`-workers`), mémoire (`TLC_JAVA_OPTS`, `JVM_ARGS`). Un contre-exemple sous le contrat permissif se rapporte « contredite dans le modèle » avec sa portée (DEC-11).

**À vérifier par le lot.**

- Propriétés temporelles et d'équité sous Apalache 0.62.4 : fonctionnalités supportées et typage requis (lot TLA-12)
- Écrasement `-Xmx` interdit pour `tlc` (enveloppe du conteneur) : régler par `TLC_JAVA_OPTS` (lot TLA-13)
- Choix TLC ou Apalache par obligation selon la taille de l'espace (lot TLA-13)

### `timed` Modèle temporel : automates temporisés (TChecker) ou TLA+ à temps discret

Versions : TChecker 0.8 déduit du chemin d'installation (aucune option de version, TOOLS-PIN) ; TLC 2.19 et Apalache 0.62.4 pour le temps discret ; UPPAAL absent (licence).

| Concept | Traduction |
| --- | --- |
| Événement | Automate temporisé : une arête étiquetée par le nom de l'événement, avec garde d'horloge, remise à zéro et, pour un point LIN-xx accepté, un vecteur de synchronisation entre processus ; temps discret : une action TLA+ qui lit et remet à zéro des horloges entières, et une action `Tick` qui avance toutes les horloges d'une unité. |
| État | Localités et variables entières bornées (automates) ; variables entières bornées et horloges entières (temps discret) ; les structures de données (tables par pair) sont réduites à un pair et à un slot (PRJ-11, PRJ-12). |
| Capacité adverse | Les divulgations ne sont qu'un ordre d'événements ; les pannes sont des transitions non déterministes ; le retard réseau est une borne d'horloge ; les horloges de l'adversaire horloge (ADV-CLOCK-CLI, ADV-CLOCK-GW) sont des automates ou des variables propres. |
| Hypothèse | Borne de dérive, de suspension, de cadence (HYP-15, HC-02, HC-06) : invariant de localité ou garde d'horloge ; hypothèse d'équité : condition d'acceptation du vérificateur de vivacité ou `WF` en temps discret. |
| Clause d'interface | IFC-06 est le contrat de ce formalisme : horloge monotone avec ou sans suspension, sauts de l'horloge murale, retard de lecture, ordonnancement ; IFC-04 y apparaît par le retard d'observation seulement (TIM-06). |
| Point de linéarisation | Un point LIN-xx accepté est une synchronisation d'arêtes (automates) ou une action unique (temps discret) ; sinon des événements entrelacés, avec un retard borné ou libre entre eux. |

**Ce que l'outil ne peut pas exprimer.**

- Données de grande taille : 100 Gio et 24 h exigent une mise à l'échelle des unités ; TChecker ne porte que des entiers bornés.
- Tables par pair, générations non bornées, schémas de messages.
- Cryptographie et authentification.
- Jump arbitraire d'une horloge murale : exprimable par un choix non déterministe parmi des décalages finis, jamais continu (à vérifier par TIM-00).

**Portée d'un résultat.** Un résultat temporel se déclare : représentation (TChecker ou temps discret), unité de temps et échelle, bornes des horloges, modèle d'horloge (monotone avec suspension, murale avec sauts), hypothèses d'équité, contrat IFC-06 nommé, seuils et leurs points de départ (pose ou commit, variante D-14, D-35), atteignabilité de l'antécédent. Un résultat temporel ne vaut pas mesure de temps sur cible (EXP-10, EXP-12).

**À vérifier par le lot.**

- Expression des gardes d'horloge dépendant de variables entières et lecture de l'horloge dans une variable dans TChecker 0.8 (lot TIM-00)
- Vérification de vivacité par `tck-liveness` : conditions d'acceptation disponibles (lot TIM-08)
- Équivalence entre automates synchronisés et temps discret pour les cas de suspension (lot TIM-07)

### `rust` Audit du Rust et Kani

Versions : rustc 1.100.0, cargo 1.100.0 ; Kani 0.68.0 avec CBMC 6.11.0 sur toolchain nightly propre (TOOLS-PIN) ; aucun build du workspace dans ce lot.

| Concept | Traduction |
| --- | --- |
| Événement | Un point d'instrumentation ou une opération identifiée dans la carte de code d'AUD-08 (fichier, fonction, ligne, point d'annulation) ; la correspondance (RUST-08) donne pour chaque événement l'opération qui le réalise, ou la liste des observations et hypothèses qui l'inférent. Un événement sans opération (événement de WireGuard, du noyau ou du stockage) est « inféré ». |
| État | Un champ ou une structure lue dans le code ; la correspondance variable du modèle vers état du code est versionnée ; l'état du backend n'est pas dans le Rust. |
| Capacité adverse | Hors portée : l'adversaire n'est pas du code. Les entrées arbitraires d'un analyseur sont des octets quelconques dans un harnais Kani (RUST-01). |
| Hypothèse | Une hypothèse du modèle est soit une précondition `kani::assume` d'un harnais, soit un point de la lecture (écart D-xx) ; une hypothèse de plateforme (HYP-11, HYP-15) reste une limite documentée. |
| Clause d'interface | Une clause d'interface est une précondition de l'API du harnais ou une lecture du code qui la réalise (variante « implémentation ») ; le Rust ne tranche pas la lecture normative (DEC-16). |
| Point de linéarisation | Une section critique, un `Option::take`, un verrou, une portion sans `await` ; les points d'annulation sont listés par AUD-08. Un point LIN-xx n'est jamais vérifié par Kani : concurrence et tâches asynchrones sont hors de ce que Kani modélise (à confirmer par RUST-04). |

**Ce que l'outil ne peut pas exprimer.**

- Concurrence, annulation de tâches asynchrones et ordonnancement du runtime (RUST-04 par audit, non par Kani).
- Comportement des dépendances (pile QUIC et TLS, bibliothèque de configuration WireGuard) : non lues.
- Propriétés de protocole sur plusieurs transactions.
- Fonction privée ou type sans `kani::Arbitrary` : le harnais hors workspace n'atteint que l'API publique (README du conteneur).

**Portée d'un résultat.** Un résultat Rust se déclare : révision du code, carte de lecture (AUD-08, code-map) utilisée, correspondance d'événements versionnée, écarts D-xx portés en variante, harnais Kani (borne `kani::unwind`, hypothèses `assume`), ce qui est lu et ce qui est exécuté, et que la correspondance de trace n'établit pas la conformité (IFC-08.c7). Un échec Kani par `unwinding assertion` n'est pas un contre-exemple (README).

**À vérifier par le lot.**

- Couverture des événements par la carte AUD-08 : événements sans lot RUST dans events.yaml (lot RUST-08)
- Harnais pour les fonctions publiques de la gateway et d'Orion (lot RUST-03)
- Annulations et verrous : liste des points d'annulation par transition (lot RUST-04)

### `target` Mesure sur cible

Versions : aucune cible disponible : aucun outil de mesure exécuté (README du conteneur, Limites).

| Concept | Traduction |
| --- | --- |
| Événement | Un point d'observation d'un protocole de mesure : journal, valeur lue, trace réseau ou fichier relu, daté ; un événement est « porté » si un protocole EXP le mesure ; « abstrait » s'il ne s'observe que par un indicateur ; sinon hors portée. Aucune mesure n'est exécutée par ce lot. |
| État | Une valeur relevée sur la cible (observation du backend, fichier du plancher après crash, horloges) avec sa provenance ; l'état interne du processus n'est pas observable. |
| Capacité adverse | Un scénario d'injection défini par le protocole de mesure (coupure, perte, saut d'horloge) ; l'adversaire cryptographique est hors portée. |
| Hypothèse | Une hypothèse « mesure sur cible requise » (HYP-05, HYP-08, HYP-09, HYP-15, HYP-18, HC-01, HC-02) est ce qu'un protocole EXP doit confirmer ou réfuter ; une mesure peut réfuter, pas établir une propriété de course (IMP-01). |
| Clause d'interface | Une clause « mesure sur cible requise » d'interfaces.yaml est l'objet d'un protocole ; son retrait dans le modèle doit redonner le contre-exemple, la mesure dit si la cible le réalise. |
| Point de linéarisation | Aucun point LIN-xx n'est mesurable en soi : la mesure observe des instants, non des atomicités. |

**Ce que l'outil ne peut pas exprimer.**

- Aucune exécution sur cible : tout résultat de ce formalisme est ouvert.
- État interne du processus, atomicité, crypto computationnelle, exécutions non provoquées par le protocole.
- Exhaustivité : un jeu de mesures ne couvre pas les entrelacements.

**Portée d'un résultat.** Un résultat de mesure se déclare : cible (backend, version, système), protocole EXP, instrumentation, ce qui a réellement été exécuté (rien pour l'instant), analyse des sources, verdict toujours ouvert tant qu'aucune trace sur cible n'existe (DEC-11, DEC-15).

**À vérifier par le lot.**

- Instrumentation de `last_handshake` sur noyau Linux et WireGuard-NT (lot EXP-01)
- Protocole de saut d'horloge et de suspension (lot EXP-04)
- Protocole de coupure de courant et de restauration d'instantané (lot EXP-06)

## 3. Conditions de projection

Les conditions PRJ-01 à PRJ-16 de `state.yaml` sont reprises sans changement. Les conditions nouvelles sont à vérifier par les lots cités.

| Condition | Outil | Objet | Condition à vérifier | Risque | Lots |
| --- | --- | --- | --- | --- | --- |
| `SEM-C01` | tamarin | pose, effet et acquittement | La pose du candidat, son effet réel, son acquittement, les lectures de référence et les événements de pose côté Orion sont abstraits en au plus un fait d'action « pose » ; aucun résultat Tamarin ne conclut sur ETAT-02, ETAT-03 (part observation), IMP-14 ou IMP-15, qui relèvent de TLA+ et de IFC-04. À vérifier : aucune propriété Tamarin ne dépend de l'ordre appel, effet, acquittement. | ordre de la pose invisible ; ETAT-02 non couverte | TAM-03, TLA-03 |
| `SEM-C02` | tamarin | rollback, restauration, retrait, rechargement, révocation d'état | L'état du slot et du backend après rollback, restauration, retrait, vieillissement, rechargement et révocation est abstrait ; ces comportements relèvent de TLA+ et du modèle temporel. Tamarin porte la décision de révocation (PeerRemoveIssued) seulement. À vérifier : aucune propriété Tamarin ne lit l'état du slot après ces événements. | ETAT-05, ETAT-07, VIE-04 non couvertes par Tamarin | TAM-10, TLA-05, TLA-08 |
| `SEM-C03` | tamarin | fin de transaction côté Orion, reprises et ressources | L'émission, la livraison et la vérification du commit, la déclaration Up, le reçu, l'élévation du plancher, la fermeture, les tentatives, les reprises, les budgets et les permis sont abstraits en un fait « commit livré » ou en rien ; la perte du commit est une capacité réseau (NetworkDeliveryFault). TLA-04, TLA-09, TLA-11 et le modèle temporel les portent. | VIE-07, ETAT-06 non couvertes par Tamarin | TAM-04, TLA-04, TLA-11 |
| `SEM-C04` | tla | messages, signatures et dérivations | Les messages, signatures, vérifications, dérivations de candidat et canaux sont abstraits en booléens d'authenticité (émis, reçu, valide) ; l'abstraction n'est valable que si les propriétés d'authentification et de liaison sont établies sous le même profil adverse du noyau dans Tamarin ; l'import suit IFC-03 et la règle de composition du registre des garanties importées. | une propriété d'authentification supposée dans TLA+ sans résultat Tamarin importé | TLA-13, TAM-04, CMP-05 |
| `SEM-C05` | tla | enrôlement et bootstrap | L'enrôlement, l'émission et l'import de documents et le bootstrap de la gateway sont abstraits en un état initial (IS-1) ou en un événement d'admission ; PROP-ENR et TAM-01 portent les propriétés ENR-xx ; TLA+ ne conclut pas sur elles. | ENR-01 à ENR-08 lues comme couvertes par TLA+ | TLA-06, TAM-01, PROP-ENR |
| `SEM-C06` | timed | messages, cryptographie, enrôlement, confiance, adversaire | Les messages, la cryptographie, l'enrôlement, la rotation de confiance et la connaissance de l'adversaire sont abstraits en événements de séquence sans contenu : seuls leurs instants comptent ; le modèle temporel ne conclut sur aucune propriété d'authentification ni de confiance. | conclusion d'authentification tirée d'un automate | TIM-00, TIM-08 |
| `SEM-C07` | timed | pose, backend, rollback, retrait non temporel, redémarrage, plancher, commit | Les opérations de pose, d'effet, d'acquittement, de rollback, de restauration, de retrait logique, de redémarrage, de plancher et de commit sont abstraites en un événement daté ou en rien ; leur ordre fin relève de TLA+ ; le retard d'observation WireGuard est porté séparément par les quatre événements du handshake (PRJ-06). | ordre de la pose masqué dans le modèle temporel | TIM-06, TLA-03 |
| `SEM-C08` | rust | événement sans lot RUST dans events.yaml | Un événement qu'aucun lot RUST ne consomme dans events.yaml est soit inféré (il a lieu dans WireGuard, le noyau, le stockage, le réseau ou chez l'opérateur : la correspondance cite les observations et hypothèses HYP-18, HYP-09, HYP-05 qui l'inférent), soit une opération concrète que la carte de code n'a pas encore reliée : RUST-08 complète la table et la signale. | un événement tenu pour inféré alors qu'une opération existe | RUST-08, RUST-03 |
| `SEM-C09` | target | événement observé par indicateur | Un événement qu'aucun protocole EXP ne mesure directement ne s'observe que par un indicateur (valeur lue, journal, fichier relu) ; le lien entre l'indicateur et l'événement est une hypothèse de mesure (HC-01, HYP-18) que le protocole justifie ; aucune mesure n'est exécutée. | indicateur pris pour l'événement | EXP-PLAN, EXP-01, EXP-02 |
| `SEM-C10` | tla | variables de confiance | Les variables de confiance sont réduites à l'état admis ou révoqué par pair et à des activations libres (contrat IFC-02 permissif) ; TLA-08 conclut seulement sur ces projections ; les garanties G-A01 à G-A17 sont importées avec leurs hypothèses. | rotation de confiance lue comme modélisée | TLA-08, TAM-09 |
| `SEM-C11` | tla | horloges, suspension et échéances | Les horloges, les lectures d'horloge, les sauts, la suspension et les échéances sont portés par le modèle temporel (PRJ-11, PRJ-12) ; TLA+ non temporisé les abstrait en actions d'échéance non déterministes sous équité nommée (PRJ-10) ; aucune borne de durée n'y est prouvée. | échéance lue comme bornée dans TLA+ | TLA-12, TIM-00 |
| `SEM-C12` | tla | codes publics, réponses d'erreur et réponse du release | Le code public d'un refus, l'erreur interne et la réponse du `release` sont une énumération `publicCode` par connexion, écrite par l'action de réponse ; la forme, la longueur, le temps et le texte sont perdus ; OBS-01 et OBS-02 ne sont conclues dans TLA+ que sur la trace d'énumérations, sous chaque affectation de CT-36, CT-37 et CT-56 ; l'équivalence relève de TAM-11. | équivalence observationnelle lue comme couverte par TLA+ | TLA-10, TAM-11, PROP-OBS |
| `SEM-C13` | tla | effacement des secrets | L'effacement de la clé privée ML-KEM, du PSK et des secrets du §16 n'est pas représenté : TLA+ n'a pas de variable de secret en mémoire ; CLE-05 relève de RUST-06 et de TAM-06 ; la non-divulgation est portée par la connaissance de l'adversaire (SEM-C15). | CLE-05 lue comme couverte par TLA+ | TLA-13, RUST-06, TAM-06 |
| `SEM-C14` | tla | cycle de vie du challenge | Le challenge est réduit à un état consommé ou non ; la demande, la vérification par Orion et la destruction sont fusionnées avec l'émission, l'acceptation et la fermeture ; FRA-02 relève de TAM-FRA-02 et de LIN-01 « à vérifier ». | FRA-02-P06 non formulable dans TLA+ | TLA-01, TAM-FRA-02 |
| `SEM-C15` | tla | capacités adverses | Les divulgations, la capacité de signature, le déchiffrement différé et l'injection de message sont des booléens de connaissance et des actions d'environnement gardées par la phase (adversary.yaml, `tool_projection.by_family`) ; la cryptographie reste en Tamarin (SEM-C04). | un profil du noyau codé sans son parent Tamarin | TLA-13, TAM-07, TAM-12 |
| `SEM-C16` | rust | événements d'horloge | Le saut de l'horloge murale et la suspension ne sont pas des opérations du Rust ; le Rust lit l'horloge murale (âge du handshake côté Orion, D-33) et l'horloge monotone (D-14, D-35) : la correspondance est la lecture d'horloge citée par AUD-08, non l'événement d'environnement. | saut d'horloge lu comme opération du code | RUST-08, TIM-09 |

## 4. Table événement par outil

Les 156 événements de `events.yaml`. Décomptes par outil : `tamarin` 58 portés, 11 consommés, 81 abstraits, 6 hors portée; `tla` 95 portés, 29 consommés, 32 abstraits, 0 hors portée; `timed` 37 portés, 3 consommés, 114 abstraits, 2 hors portée; `rust` 0 portés, 90 consommés, 59 abstraits, 7 hors portée; `target` 0 portés, 50 consommés, 54 abstraits, 52 hors portée.

| Événement | Groupe | `tamarin` | `tla` | `timed` | `rust` | `target` |
| --- | --- | --- | --- | --- | --- | --- |
| `EnrollmentInvitationIssued` | enrolment | porté | abstrait `SEM-C05` | abstrait `SEM-C06` | consommé | hors portée |
| `OperatorAnchorPinned` | enrolment | porté | abstrait `SEM-C05` | abstrait `SEM-C06` | consommé | hors portée |
| `EnrollmentRequestCreated` | enrolment | porté | abstrait `SEM-C05` | abstrait `SEM-C06` | consommé | hors portée |
| `EnrollmentRequestChecked` | enrolment | consommé | abstrait `SEM-C05` | abstrait `SEM-C06` | consommé | hors portée |
| `InvitationMarkedConsumed` | enrolment | porté | porté | abstrait `SEM-C06` | consommé | hors portée |
| `InvitationConsumeSyncReturned` | enrolment | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | consommé |
| `InvitationConsumeDurable` | enrolment | abstrait `PRJ-15` | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | consommé |
| `CertificatesIssued` | enrolment | consommé | consommé | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `PeerAdmitted` | enrolment | porté | porté | abstrait `SEM-C06` | consommé | hors portée |
| `EnrollmentDocumentIssued` | enrolment | consommé | abstrait `SEM-C05` | abstrait `SEM-C06` | consommé | hors portée |
| `EnrollmentDocumentImported` | enrolment | porté | abstrait `SEM-C05` | abstrait `SEM-C06` | consommé | hors portée |
| `GatewayBootstrapRequestProduced` | enrolment | consommé | abstrait `SEM-C05` | abstrait `SEM-C06` | consommé | hors portée |
| `GatewayLeafIssued` | enrolment | consommé | abstrait `SEM-C05` | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `TrustDomainInitialized` | enrolment | porté | abstrait `SEM-C05` | abstrait `SEM-C06` | consommé | hors portée |
| `StaticPskConfigured` | enrolment | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `FloorLoweredLocally` | enrolment | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `QuicAddressValidated` | canal | abstrait `SEM-C03` | porté | porté | abstrait `SEM-C08` | consommé |
| `NegotiationPermitAcquired` | canal | abstrait `SEM-C03` | porté | porté | abstrait `SEM-C08` | consommé |
| `NegotiationPermitReleased` | canal | abstrait `SEM-C03` | porté | porté | abstrait `SEM-C08` | consommé |
| `ChannelAuthenticatedAtGateway` | canal | porté | abstrait `SEM-C04` | abstrait `SEM-C06` | consommé | consommé |
| `ChannelAuthenticatedAtOrion` | canal | porté | abstrait `SEM-C04` | abstrait `SEM-C06` | consommé | hors portée |
| `TlsFingerprintResolved` | canal | porté | abstrait `SEM-C04` | abstrait `SEM-C06` | consommé | hors portée |
| `ChallengeRequested` | canal | porté | abstrait `SEM-C14` | abstrait `SEM-C06` | consommé | hors portée |
| `ChallengeIssued` | canal | porté | porté | abstrait `SEM-C06` | consommé | hors portée |
| `ChallengeVerifiedByOrion` | canal | porté | abstrait `SEM-C14` | abstrait `SEM-C06` | consommé | hors portée |
| `ChallengeDestroyed` | canal | porté | abstrait `SEM-C14` | porté | consommé | hors portée |
| `RequestSent` | requete | porté | abstrait `SEM-C04` | abstrait `SEM-C06` | consommé | hors portée |
| `RequestReceived` | requete | porté | abstrait `SEM-C04` | abstrait `SEM-C06` | consommé | hors portée |
| `RequestChecksPassed` | requete | porté | abstrait `SEM-C04` | porté | consommé | hors portée |
| `RequestRejected` | requete | porté | abstrait `SEM-C12` | abstrait `SEM-C06` | consommé | consommé |
| `ChallengeConsumed` | requete | porté | consommé | abstrait `SEM-C06` | consommé | consommé |
| `RequestAccepted` | requete | porté | porté | abstrait `SEM-C06` | consommé | hors portée |
| `TransactionIdRecorded` | requete | consommé | consommé | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `SlotReserved` | preparation | porté | consommé | abstrait `SEM-C06` | consommé | hors portée |
| `GenerationCounterExhausted` | preparation | abstrait `PRJ-04` | porté | abstrait `SEM-C06` | consommé | hors portée |
| `CandidateDerivedAtGateway` | preparation | porté | abstrait `SEM-C04` | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `CandidateDerivedAtOrion` | preparation | porté | abstrait `SEM-C04` | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `GatewaySecretZeroized` | preparation | porté | abstrait `SEM-C13` | hors portée | consommé | consommé |
| `OrionSecretZeroized` | preparation | porté | abstrait `SEM-C13` | hors portée | consommé | consommé |
| `ResponseSigned` | preparation | porté | abstrait `SEM-C04` | abstrait `SEM-C06` | consommé | hors portée |
| `ResponseSent` | preparation | porté | porté | abstrait `SEM-C06` | consommé | hors portée |
| `ResponseVerifiedByOrion` | preparation | consommé | abstrait `SEM-C04` | abstrait `SEM-C06` | consommé | hors portée |
| `ReferenceObservationRead` | pose | abstrait `SEM-C01` | porté | porté | abstrait `SEM-C08` | consommé |
| `InstallCallIssued` | pose | abstrait `SEM-C01` | porté | abstrait `SEM-C07` | consommé | consommé |
| `InstallEffectApplied` | pose | abstrait `SEM-C01` | porté | porté | abstrait `SEM-C08` | consommé |
| `InstallAcknowledged` | pose | abstrait `SEM-C01` | porté | abstrait `SEM-C07` | consommé | consommé |
| `BackendSyncPeersFailed` | pose | abstrait `SEM-C01` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `OrionPoseReferenceTaken` | pose | abstrait `SEM-C01` | porté | porté | abstrait `SEM-C08` | consommé |
| `OrionInstallCallIssued` | pose | abstrait `SEM-C01` | porté | abstrait `SEM-C07` | consommé | consommé |
| `OrionProfileInstalled` | pose | abstrait `SEM-C01` | porté | porté | abstrait `SEM-C08` | consommé |
| `OrionInstallReturned` | pose | abstrait `SEM-C01` | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `OrionPeerSessionReset` | pose | abstrait `SEM-C01` | porté | porté | abstrait `SEM-C08` | consommé |
| `HandshakeStarted` | handshake | abstrait `PRJ-01` | porté | porté | abstrait `SEM-C08` | consommé |
| `HandshakeCompleted` | handshake | abstrait `PRJ-01` | porté | porté | abstrait `SEM-C08` | consommé |
| `HandshakePublished` | handshake | abstrait `PRJ-01` | porté | porté | abstrait `SEM-C08` | consommé |
| `HandshakeReadByGateway` | handshake | abstrait `PRJ-01` | porté | porté | abstrait `SEM-C08` | consommé |
| `HandshakeReadByOrion` | handshake | abstrait `PRJ-01` | consommé | porté | abstrait `SEM-C08` | consommé |
| `ConfirmationSent` | confirmation | porté | porté | abstrait `PRJ-11` | abstrait `SEM-C08` | hors portée |
| `ConfirmationReceived` | confirmation | abstrait `PRJ-01` | porté | porté | consommé | hors portée |
| `ConfirmationAccepted` | confirmation | porté | consommé | abstrait `PRJ-11` | consommé | hors portée |
| `HandshakeProofEvaluated` | confirmation | porté | porté | consommé | abstrait `SEM-C08` | consommé |
| `OrionHandshakeProofEvaluated` | confirmation | abstrait `PRJ-01` | consommé | consommé | abstrait `SEM-C08` | consommé |
| `FloorElevatedInMemory` | plancher | abstrait `PRJ-03` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `FloorWriteRequested` | plancher | abstrait `PRJ-03` | porté | abstrait `SEM-C07` | consommé | consommé |
| `FloorSyncCallReturned` | plancher | abstrait `PRJ-03` | porté | abstrait `SEM-C07` | abstrait `SEM-C08` | consommé |
| `FloorDurabilityEffective` | plancher | abstrait `PRJ-03` | porté | abstrait `SEM-C07` | abstrait `SEM-C08` | consommé |
| `FloorPersistFailed` | plancher | abstrait `PRJ-03` | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `CommitSignatureFailed` | commit | abstrait `SEM-C03` | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `CommitSigned` | commit | porté | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `RestorationDataDestroyed` | commit | abstrait `SEM-C03` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `SlotCommittedLogically` | commit | abstrait `SEM-C03` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `CommitSent` | commit | abstrait `SEM-C03` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `CommitStreamFinished` | commit | abstrait `SEM-C03` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `CommitReceivedByOrion` | commit | abstrait `SEM-C03` | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `CommitVerifiedByOrion` | commit | consommé | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `OrionDeclaredUp` | commit | abstrait `SEM-C03` | porté | abstrait `SEM-C07` | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `OrionReceiptStored` | commit | abstrait `SEM-C03` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `OrionFloorElevationDispatched` | commit | abstrait `SEM-C03` | porté | abstrait `SEM-C07` | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `QuicConnectionClosed` | commit | abstrait `SEM-C03` | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `OrionNegotiationStarted` | orion | abstrait `SEM-C03` | porté | abstrait `PRJ-11` | consommé | abstrait `SEM-C09` |
| `OrionNegotiationEnded` | orion | abstrait `SEM-C03` | porté | abstrait `PRJ-11` | consommé | abstrait `SEM-C09` |
| `NegotiationAttemptFailed` | orion | abstrait `SEM-C03` | porté | porté | consommé | abstrait `SEM-C09` |
| `RetryScheduled` | orion | abstrait `SEM-C03` | porté | porté | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `AttemptBudgetExhausted` | orion | abstrait `SEM-C03` | porté | porté | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `AttemptBudgetRestored` | orion | abstrait `SEM-C03` | porté | porté | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `RenegotiationTriggered` | orion | abstrait `SEM-C03` | porté | porté | consommé | abstrait `SEM-C09` |
| `StaleHandshakeDetectedByOrion` | orion | abstrait `SEM-C03` | consommé | porté | abstrait `SEM-C08` | consommé |
| `TransactionTaskCancelled` | rollback | abstrait `SEM-C02` | consommé | abstrait `SEM-C07` | consommé | consommé |
| `RollbackTriggered` | rollback | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | consommé |
| `RollbackSkippedStale` | rollback | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `RestoreCallIssued` | rollback | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | consommé |
| `RestoreEffectApplied` | rollback | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | consommé |
| `RestoreAcknowledged` | rollback | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `RestoreFailed` | rollback | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | consommé |
| `SlotRestoredLogically` | rollback | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `RestPeriodStarted` | rollback | abstrait `SEM-C02` | consommé | porté | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `InternalErrorEmitted` | requete | porté | abstrait `SEM-C12` | abstrait `SEM-C06` | consommé | consommé |
| `TunnelConnectionClassified` | renouvellement | consommé | consommé | abstrait `SEM-C07` | consommé | consommé |
| `OrionRollbackTriggered` | renouvellement | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | consommé |
| `OrionPreviousPskReinscribed` | renouvellement | abstrait `SEM-C02` | consommé | abstrait `SEM-C07` | consommé | consommé |
| `OrionRestoreFailed` | renouvellement | abstrait `SEM-C02` | consommé | abstrait `SEM-C07` | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `OrionDisconnectRequested` | release | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `ReleaseRequestedByOrion` | release | consommé | consommé | abstrait `SEM-C07` | consommé | consommé |
| `ReleaseReceivedByGateway` | release | porté | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `ReleaseApplied` | release | porté | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `ReleaseNoOp` | release | porté | porté | abstrait `SEM-C07` | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `ReleaseResponded` | release | consommé | abstrait `SEM-C12` | abstrait `SEM-C07` | consommé | consommé |
| `OrionReleaseOutcomeUnknown` | release | abstrait `SEM-C02` | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `OrionAdapterTornDown` | release | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `SlotClearCallIssued` | retrait | abstrait `SEM-C02` | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `SlotClearEffectApplied` | retrait | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | consommé |
| `SlotClearedLogically` | retrait | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `LifetimeClockStarted` | retrait | abstrait `PRJ-03` | consommé | porté | abstrait `SEM-C08` | consommé |
| `LifetimeDeadlineReached` | retrait | abstrait `PRJ-03` | porté | porté | abstrait `SEM-C08` | consommé |
| `AgingThresholdCrossed` | retrait | abstrait `PRJ-03` | porté | porté | abstrait `SEM-C08` | consommé |
| `RemovalDeferredDuringPreparing` | retrait | abstrait `SEM-C02` | porté | porté | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `DeferredRemovalCancelledByCommit` | retrait | abstrait `SEM-C02` | consommé | consommé | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `DeferredRemovalAppliedAfterRollback` | retrait | abstrait `SEM-C02` | consommé | abstrait `SEM-C07` | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `OrionPskExpired` | retrait | abstrait `PRJ-03` | porté | porté | consommé | abstrait `SEM-C09` |
| `PeerRemoveIssued` | revocation | porté | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `NetworkConfigReloaded` | rechargement | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `NetworkConfigReloadFailed` | rechargement | abstrait `SEM-C02` | consommé | abstrait `SEM-C07` | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `RuntimeSecretsAdopted` | rechargement | abstrait `SEM-C02` | consommé | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `PeerRemovedFromDataPlane` | revocation | porté | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `SlotRevoked` | revocation | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `ProcessStopped` | redemarrage | porté | porté | porté | consommé | consommé |
| `PowerLost` | redemarrage | hors portée | porté | abstrait `SEM-C07` | hors portée | consommé |
| `SnapshotRestored` | redemarrage | hors portée | porté | abstrait `SEM-C07` | hors portée | abstrait `SEM-C09` |
| `ProcessStarted` | redemarrage | abstrait `PRJ-03` | porté | porté | consommé | abstrait `SEM-C09` |
| `GatewaySlotsClearedAtStartup` | redemarrage | abstrait `PRJ-03` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `StartupSyncPeersCalled` | redemarrage | abstrait `PRJ-03` | consommé | abstrait `SEM-C07` | abstrait `SEM-C08` | consommé |
| `StartupSyncPeersEffectApplied` | redemarrage | abstrait `PRJ-03` | porté | abstrait `SEM-C07` | abstrait `SEM-C08` | consommé |
| `PersistedFloorLoaded` | redemarrage | abstrait `PRJ-03` | consommé | abstrait `SEM-C07` | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `TrustTransitionDecided` | confiance | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `TrustTransitionPublished` | confiance | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `OrionTrustStateUpdated` | confiance | porté | porté | abstrait `SEM-C06` | consommé | hors portée |
| `GatewayIdentityActivated` | confiance | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `OrionGenerationSwitched` | confiance | porté | porté | porté | abstrait `SEM-C08` | hors portée |
| `ClientGenerationCommitted` | confiance | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `ClientGenerationAdmissionActivated` | confiance | porté | porté | porté | abstrait `SEM-C08` | hors portée |
| `CaLeafsActivated` | confiance | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `TrustGenerationRetired` | confiance | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `TrustRevocationDecided` | confiance | porté | porté | abstrait `SEM-C06` | abstrait `SEM-C08` | hors portée |
| `GatewayTrustStateRead` | confiance | porté | porté | abstrait `SEM-C06` | consommé | hors portée |
| `OrionTrustStateRead` | confiance | porté | porté | abstrait `SEM-C06` | consommé | hors portée |
| `SecretDisclosed` | adversaire | porté | abstrait `SEM-C15` | abstrait `SEM-C06` | hors portée | hors portée |
| `SigningCapabilityGranted` | adversaire | porté | abstrait `SEM-C15` | abstrait `SEM-C06` | hors portée | hors portée |
| `LateDecryptionCapabilityGranted` | adversaire | porté | abstrait `SEM-C15` | abstrait `SEM-C06` | hors portée | hors portée |
| `NetworkDeliveryFault` | adversaire | porté | porté | porté | hors portée | hors portée |
| `AdversaryMessageInjected` | adversaire | porté | abstrait `SEM-C15` | abstrait `SEM-C06` | hors portée | hors portée |
| `ClockRead` | horloge | hors portée | porté | porté | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `WallClockStepped` | horloge | hors portée | porté | porté | abstrait `SEM-C16` | consommé |
| `HostSuspended` | horloge | hors portée | abstrait `SEM-C11` | porté | abstrait `SEM-C16` | consommé |
| `TimerExpired` | horloge | hors portée | porté | porté | abstrait `SEM-C08` | abstrait `SEM-C09` |
| `SlotAdmissionReconciled` | revocation | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |
| `StaleOperationRefused` | rollback | abstrait `SEM-C02` | porté | abstrait `SEM-C07` | consommé | abstrait `SEM-C09` |

**Motifs des cases « hors portée »** (une ligne par motif distinct ; le texte exact est dans `semantics.yaml`).

| Outil | Événements | Motif |
| --- | --- | --- |
| `rust` | `SecretDisclosed`, `SigningCapabilityGranted`, `LateDecryptionCapabilityGranted`, `NetworkDeliveryFault`, `AdversaryMessageInjected` | Capacité adverse : l'adversaire n'est pas du code ; seules ses entrées arbitraires sont des octets quelconques dans un harnais Kani (RUST-01). |
| `rust` | `PowerLost`, `SnapshotRestored` | Événement d'environnement (alimentation, instantané) : aucune opération du Rust ne le réalise ; ses effets sont les points d'annulation et les relectures d'AUD-08. |
| `tamarin` | `ClockRead`, `WallClockStepped`, `HostSuspended`, `TimerExpired` | Tamarin ne porte ni temps métrique ni horloges : seul l'ordre des points de la trace s'exprime (PRJ-03). |
| `tamarin` | `PowerLost`, `SnapshotRestored` | Tamarin ne porte pas les classes de panne : ETAT-04 et ETAT-08 relèvent de TLA+ (PRJ-03). |
| `target` | `SlotReserved`, `GenerationCounterExhausted`, `CandidateDerivedAtGateway`, `CandidateDerivedAtOrion`, `ResponseSigned`, `ResponseSent`, `ResponseVerifiedByOrion` | Calcul ou message interne : aucun protocole EXP ne le mesure. |
| `target` | `SecretDisclosed`, `SigningCapabilityGranted`, `LateDecryptionCapabilityGranted`, `NetworkDeliveryFault`, `AdversaryMessageInjected` | Capacité adverse : hors cible ; un protocole de mesure peut seulement injecter coupure, perte ou saut d'horloge. |
| `target` | `EnrollmentInvitationIssued`, `OperatorAnchorPinned`, `EnrollmentRequestCreated`, `EnrollmentRequestChecked`, `InvitationMarkedConsumed`, `CertificatesIssued`, `PeerAdmitted`, `EnrollmentDocumentIssued`, `EnrollmentDocumentImported`, `GatewayBootstrapRequestProduced`, `GatewayLeafIssued`, `TrustDomainInitialized`, `StaticPskConfigured`, `FloorLoweredLocally` | Geste d'opérateur ou événement de protocole : aucun protocole EXP ne le sépare du reste ; EXP-PLAN ne le prévoit pas. |
| `target` | `ConfirmationSent`, `ConfirmationReceived`, `ConfirmationAccepted` | Message interne : aucun protocole EXP ne le mesure en dehors de l'observation du handshake (EXP-01, EXP-02). |
| `target` | `TrustTransitionDecided`, `TrustTransitionPublished`, `OrionTrustStateUpdated`, `GatewayIdentityActivated`, `OrionGenerationSwitched`, `ClientGenerationCommitted`, `ClientGenerationAdmissionActivated`, `CaLeafsActivated`, `TrustGenerationRetired`, `TrustRevocationDecided`, `GatewayTrustStateRead`, `OrionTrustStateRead` | Rotation de confiance : aucun protocole EXP ne la porte (EXP-07 et EXP-09 visent QUIC, pare-feu et routage). |
| `target` | `RequestSent`, `RequestReceived`, `RequestChecksPassed`, `RequestAccepted`, `TransactionIdRecorded` | Étape interne de validation : aucun protocole EXP ne la mesure. |
| `target` | `ChannelAuthenticatedAtOrion`, `TlsFingerprintResolved`, `ChallengeRequested`, `ChallengeIssued`, `ChallengeVerifiedByOrion`, `ChallengeDestroyed` | Étape interne du canal : visible au mieux par la trace réseau, aucun protocole EXP ne la mesure seule. |
| `timed` | `GatewaySecretZeroized`, `OrionSecretZeroized` | L'effacement d'un secret n'a pas de dimension temporelle dans les propriétés TIM ; il relève de RUST-06 et de TAM-06. |

## 5. Table par domaine de variables

| Domaine | Variables | `tamarin` | `tla` | `timed` | `rust` | `target` |
| --- | --- | --- | --- | --- | --- | --- |
| gateway_app | 21 | porté | porté | porté | porté | hors portée |
| orion_app | 11 | porté | porté | porté | porté | hors portée |
| wg_gateway | 6 | abstrait `SEM-C01` | porté | porté | abstrait `SEM-C08` | porté |
| wg_orion | 4 | abstrait `SEM-C01` | porté | porté | abstrait `SEM-C08` | porté |
| durable | 7 | porté | porté | abstrait `SEM-C07` | porté | porté |
| trust | 16 | porté | abstrait `SEM-C10` | abstrait `SEM-C06` | porté | hors portée |
| time | 2 | hors portée | abstrait `SEM-C11` | porté | abstrait `SEM-C08` | porté |
| adversary | 1 | porté | abstrait `SEM-C15` | hors portée | hors portée | hors portée |

Notes par case dans `semantics.yaml` (`domains_table`). Pour les trois outils à projection, « porté » signifie qu'au moins une variable du domaine est dans `must_keep_vars`.

## 6. Observables

Pour OBS-01, OBS-02, CLE-03 et l'équivalence TAM-11 (Q-04 : fixer les observables et les paires d'exécutions ; distinguer la revendication de trace de la mesure temporelle).

| Type | Définition |
| --- | --- |
| `public_code` | code public : le code ou statut rendu à un pair non fiable (`protocol`, `rejected`, `internal`, statuts HTTP du `release`) |
| `form` | forme : structure et longueur de la réponse |
| `closure` | fermeture : fermeture de connexion avec ou sans code, immédiate ou différée |
| `timing` | temps : durée de traitement ou de rejet |

| Outil | Code public | Forme | Fermeture | Temps | Équivalence |
| --- | --- | --- | --- | --- | --- |
| `tamarin` | Terme public envoyé sur le réseau (`Out`) ; deux codes sont deux constantes distinctes ; l'adversaire les lit. | Seule la structure du terme est visible ; la longueur n'est pas un observable sauf fonction publique explicite ajoutée. | Fait d'action de fermeture ou terme public de fermeture ; la fermeture sans code est un observable distinct d'une réponse. | Hors portée : le temps n'est pas observable (adversary.yaml, CAP-NET-04) ; la revendication de trace est distincte de la mesure temporelle (Q-04). | Équivalence observationnelle (mode `diff`) entre deux exécutions ; une revendication de trace ne la remplace pas. Syntaxe et limites à vérifier par TAM-11. |
| `tla` | Variable `publicCode` par connexion, énumération finie, écrite par l'action de réponse. | Énumération abstraite de formes ; pas d'octets. | Variable booléenne ou énumérée `closed` par connexion. | Hors portée : modèle sans temps. | Propriété hyper-trace par deux copies du système et comparaison des séquences d'observables ; non requise par un lot TLA ; à instruire par TAM-11 si utile. |
| `timed` | Étiquette de l'arête de réponse. | Hors portée : pas de structure de données. | Étiquette de fermeture. | Durée entre la requête et la réponse ou la fermeture, comme borne d'horloge ; compare deux automates par atteignabilité de délais, non par équivalence. | Non exprimable comme équivalence ; seules des bornes de délai sont comparées. |
| `rust` | Valeur renvoyée par le code (énumération de code, statut HTTP) ; relevée par RUST-10 pour CT-36, CT-37, CT-56. | Octets sérialisés (RUST-01). | `drain_then_close`, `close`, ou retour sans trame ni fermeture explicite (D-11, D-29). | Hors portée : non mesuré par audit ni par Kani. | Comparaison de toutes les sorties du code pour les entrées du modèle (IFC-08.c5, c6) ; correspondance de trace insuffisante. |
| `target` | Statut ou code observé sur le fil. | Taille et structure observées sur le fil. | Fermeture QUIC observée. | Temps de rejet mesuré (EXP-10) ; seule mesure du temps. | Comparaison statistique de mesures pour des paires d'exécutions fixées par PROP-OBS ; aucune mesure exécutée. |

**Ensembles d'observables et affectations instruites.**

| Propriété | Décisions | Ensemble | Affectations |
| --- | --- | --- | --- |
| OBS-01 | CT-36, CT-56 | rank1 : {protocol, rejected} (CT-36, option C retenue : OBS-01 instruite sous les deux affectations A et B); after_install : {rejected, internal, fermeture sans code} (CT-56, option C retenue ; affectations A et B instruites) | CT_36 A : `protocol` seulement avant l'achèvement de mTLS et pour les trames ; tout contenu invalide au rang 1 est `rejected`; CT_36 B : `protocol` pour toute invalidité de forme avant la vérification de signature, rang 1 compris; CT_56 A : `rejected` pour tout refus d'un message authentifié, `internal` seulement pour l'erreur de pose ou d'écriture; CT_56 B : `internal` pour tout refus postérieur à l'installation |
| OBS-02 | CT-37 | release : {204, 400, 401, 403, 413, 415, 500} (CT-37) | CT_37 B : `500` atteignable seulement sur le chemin de retrait effectif : instruite d'abord (R-G2) ; prémisse de lecture, pas un fait; CT_37 A : `500` échec spontané du backend indépendant de l'état : contrat restreint nommé |
| CLE-03 | CT-36 | static_psk : Engagement observé par un adversaire passif ou actif : corrélation de deux transactions par la valeur de l'engagement (mode `static_psk` seulement) | - |
| TAM-11 | CT-36, CT-37, CT-56 | pairs : Paires d'exécutions à comparer : à fixer par PROP-OBS (Q-04). Candidates à instruire : requête invalide au rang 1 contre requête invalide après installation ; `release` avec retrait effectif contre `release` sans effet ; énumération de pairs par les erreurs. | - |

- OBS-01 : L'exigence « exactement `rejected` » du §20.1 n'est tenue que sous l'affectation A de CT-36 (gate.yaml).
- OBS-02 : Sous la lecture B, si le modèle la confirme, OBS-02 est rapportée contredite sur cette observable avec sa portée (gate.yaml).
- CLE-03 : La corrélation par l'engagement lui-même est l'objet de la propriété ; la mesure du temps n'est pas une revendication de trace (Q-04).
- TAM-11 : Chaque équivalence est rapportée sous chaque affectation de code retenue ; une équivalence qui ne tient que sous une affectation le dit.

## 7. Portée, bornes, non-vacuité, nommage

| Règle | Énoncé | Source |
| --- | --- | --- |
| SR-10 | IFC-04-strict. Sous IFC-04-strict, ETAT-03 se réduit à la garde de la gateway et à la liaison pair et transaction ; un résultat établi sous ce contrat n'établit ETAT-03 que sous la fiche H-ETAT03, non déchargée : il s'écrit « établie sous hypothèses » avec la fiche nommée, jamais sans elle ; strict contient par conjonction (IFC-04.c3, c6, c11, c14) l'énoncé refusé IFC-04.r1. | interfaces.yaml IFC-04, REVIEW-B13 P2-1 |
| SR-11 | Non-vacuité déclarée. Un résultat liste dans son en-tête (`inputs` ou `limits`) les propriétés `<obligation>-Enn` qui établissent l'atteignabilité de ses antécédents, par mode, ou dit qu'elles manquent. | REVIEW-B13 P3-9, NV-R1 |
| SR-01 | Modes. Un résultat nomme le ou les modes (`ml_kem`, `static_psk`) ; en `static_psk` il cite NV-01 et NV-02 (non établies) et n'énonce pas l'appartenance au PSK candidat (DEC-12, DEC-17). | DEC-12, DEC-17, hypotheses.yaml (nonvacuity) |
| SR-02 | Adversaire. Un résultat nomme les profils du noyau de 19 profils qu'il emploie (adversary.yaml, `core_profiles`) ; il ne dit rien des profils du registre ; l'usage d'un profil hors noyau est déclaré dans `inputs` et `limits` avec sa ligne de catalogue. `ADV-IMP-04` : deux instances par mode (DEC-17). | adversary.yaml, DEC-17 |
| SR-03 | Contrat d'interface. Un résultat nomme chaque contrat IFC importé et sa variante (permissive, restreinte, implémentation) ; le permissif est instruit d'abord ; un contre-exemple sous lui se rapporte « contredite dans le modèle » avec sa portée (DEC-11, DEC-16). | interfaces.yaml, DEC-11, DEC-16 |
| SR-04 | Lectures de gate.yaml. Un résultat nomme chaque décision (CT-xx, AMB-xx) et la lecture retenue ; la lecture de travail ne corrige pas le texte (R-G1) ; la lecture la plus défavorable au protocole passe d'abord (R-G2) ; un choix réductible à un paramètre ou à un ordre reste libre (R-G3). | AUD-GATE §1 |
| SR-05 | Bornes. Un résultat indique les paramètres (nombre de pairs, générations, tentatives, sessions), la profondeur ou longueur, la taille de l'espace, les fils, la mémoire, la durée, la graine ; une recherche interrompue reste ouverte ; l'absence de contre-exemple dans les bornes n'est pas une preuve au-delà (sauf invariant inductif). | RESULT-HEADER.md, AGENTS.md |
| SR-06 | Équité. Un résultat nomme les hypothèses d'équité (HYP-06, HYP-16, HC-02) ; VIE-08 est lue sous trois énoncés distincts (VIE-08-A, VIE-08-S, VIE-08-I, PRJ-10). | state.yaml PRJ-10 |
| SR-07 | Variantes « implémentation ». Un résultat sous un écart D-xx le cite ; le Rust ne tranche pas la lecture normative (DEC-16). | DEC-16, PRJ-13 |
| SR-08 | Garanties importées. Un résultat qui importe une clause remplit la fiche du registre de interfaces.yaml (producteur, révision, verdict, hypothèses transitives, backend, mode) et hérite des hypothèses (DEC-12). | ARBITRAGE-B01 N6 |
| SR-09 | Verdict. Trois valeurs seulement : établie sous hypothèses, contredite dans le modèle, ouverte ; un composant de nature cible sans trace sur cible rend l'agrégat ouvert (DEC-11). | ACCEPTANCE-CRITERIA.md, DEC-11 |

| Règle | Énoncé |
| --- | --- |
| NV-R1 | Atteignabilité de l'antécédent. Pour chaque propriété `<obligation>-Pnn` dont la forme est « si A alors B », une propriété `<obligation>-Enn` établit que A est atteignable dans le modèle, pour chaque mode (formule `exists-trace` en Tamarin, négation d'invariant en TLA+, atteignabilité `tck-reach` en temporel). Par outil : `tamarin` lemme `exists-trace` nommé `<obl>_Enn`; `tla` invariant `~<obl>_Enn_Reach` dont la violation est le témoin ; Apalache : `--inv` sur la négation; `timed` `tck-reach -l <étiquette>` sur l'étiquette `<obl>_Enn`; `rust` harnais Kani `kani::cover!` ou test d'atteinte, à vérifier par RUST-03; `target` non applicable : une mesure n'a pas d'antécédent à atteindre. |
| NV-R2 | `static_psk`. L'atteignabilité est conditionnée par NV-01 (abaissement local du plancher côté gateway) et NV-02 (profil Orion `static_psk`) : tant qu'elles ne sont pas établies, un résultat `static_psk` est ouvert ou conditionnel à la précondition nommée, et la population peut être vide. |
| NV-R3 | Mutations de sensibilité. Sur des copies de modèles de vérification seulement : retrait de chaque clause d'interface importée, retrait de la fiche H-ETAT03, passage du contrat strict au permissif, retrait d'une restriction Tamarin, ajout d'un entrelacement. Le comportement attendu de chaque mutation est écrit avant l'exécution ; un résultat qui n'a aucune mutation détectée sur une clause importée est signalé. |

**Nommage (DEC-02).** Règle DEC-02 : une propriété élémentaire se nomme `<obligation>-Pnn`, une atteignabilité `<obligation>-Enn`, les symboles propres aux outils ont une correspondance explicite au registre de PROP-SCHEMA.

| Outil | Symbole |
| --- | --- |
| `registre` | `ETAT-03-P01`, `ETAT-03-E01` |
| `tamarin` | `ETAT_03_P01` (le tiret devient un souligné) ; lemme `exists-trace` pour `-Enn` |
| `tla` | `ETAT_03_P01` (opérateur ou invariant nommé) |
| `timed` | `ETAT_03_P01` (étiquette d'arête ou de localité) |
| `rust` | `etat_03_p01` (fonction de harnais Kani, minuscules) |
| `target` | `ETAT-03-P01` conservé dans le protocole EXP |

Symboles existants conservés avec correspondance : `FRA_02_unique_acceptance` pour `FRA-02-P02`, `FRA_02_connection_binding` pour `FRA-02-P03` (MODEL-SEMANTICS.md).

## 8. Le temps

| Concept d'`events.yaml` | Événements | Temps discret (TLA+) | Automates temporisés (TChecker) | Lots |
| --- | --- | --- | --- | --- |
| Horloge monotone d'un acteur (temps écoulé incluant la suspension) | `ClockRead`, `LifetimeClockStarted`, `TimerExpired` | Variable entière `mono[acteur]` avancée par l'action `Tick` ; la suspension ne l'arrête pas. | Horloge d'automate `mono_<acteur>` qui progresse pendant toute localité, suspension comprise. | TIM-00, TIM-03, TIM-07 |
| Horloge murale d'un acteur, avec sauts | `WallClockStepped`, `ClockRead` | Variable `wall[acteur]` avancée par `Tick` et modifiée par une action `Step(delta)` avec delta dans un ensemble fini de décalages positifs et négatifs. | Horloge `wall_<acteur>` avec arêtes de saut : remise à zéro puis valeur de décalage choisie parmi un ensemble fini (jump arbitraire non exprimable ; à vérifier par TIM-00). | TIM-00, TIM-09 |
| Lecture d'horloge avec retard de lecture | `ClockRead` | Action `Read` qui copie la variable à un instant libre dans une fenêtre bornée après l'événement daté. | Horloge `lag` remise à zéro à l'événement ; l'arête de lecture a pour garde `lag <= L` ; un retard non borné est le cas sans garde. | TIM-06, TIM-09 |
| Suspension de l'hôte et reprise | `HostSuspended`, `TimerExpired` | Variable `suspended[acteur]` qui bloque les actions du protocole ; `Tick` avance toujours `mono` et peut faire sauter `wall` à la reprise. | Localité `Suspended` sans arête de protocole ; invariant absent pour que le temps s'écoule ; saut de l'horloge murale à la sortie. | TIM-07 |
| Minuterie et échéance (délais de 10, 45, 90, 150, 300 s ; 24 h) | `TimerExpired`, `LifetimeDeadlineReached`, `AgingThresholdCrossed` | Action `Expire` gardée par `clock >= seuil` ; les seuils sont des constantes mises à l'échelle. | Invariant de localité `x <= seuil` et garde `x >= seuil` ; points de départ (pose ou commit) par remises à zéro distinctes (PRJ-11, D-14, D-35). | TIM-01, TIM-02, TIM-03, TIM-05 |
| Volume (100 Gio) et base d'octets | `LifetimeDeadlineReached` | Compteur entier mis à l'échelle (unité de volume) avec incrément non déterministe borné. | Variable entière bornée mise à l'échelle ; la taille réelle n'est pas représentable (TChecker). | TIM-03, TIM-10 |

**Quelle propriété exige quel formalisme.**

| Propriété | Formalisme | Lots |
| --- | --- | --- |
| Ordre d'événements sans durée (ETAT-02, ETAT-05, ETAT-07) | TLA+ non temporisé (TLC, Apalache) | TLA-03, TLA-05 |
| Échéance et délai borné : challenge 45 s, confirmation 45 s, repos 10 s, permis 90 s | Automates temporisés (TChecker) ou TLA+ à temps discret | TIM-01, TIM-02, TIM-08 |
| Durée de vie 24 h, seuils de 80 %, 150 s, 300 s ; point de départ pose ou commit | Automates temporisés ; temps discret si le volume entre en jeu | TIM-03, TIM-04, TIM-05 |
| Retard d'observation WireGuard (publication, lecture) | Temps discret ou automates, avec les quatre événements du handshake (PRJ-06) | TIM-06 |
| Recul de l'horloge murale, suspension | Temps discret (sauts finis) ou automates à décalages finis | TIM-07, TIM-09 |
| Vivacité sous équité (VIE-08) et reprise | TLA+ non temporisé avec équité ; automates avec condition d'acceptation si le temps est déterminant | TLA-12, TIM-08 |
| Épuisement de génération, compteurs non bornés | TLA+ (états) ; hors portée des automates (entiers bornés) | TLA-01, TLA-11 |
| Bornes de ressources (permis, budgets) | TLA+ pour les compteurs, automates pour les fenêtres | TLA-11, TIM-10 |

## 9. Transfert entre modèles

Un résultat d'un outil n'est importé par un autre que sous la correspondance d'événements de la table du §4 et la règle de composition (INTERFACE-CONTRACTS.md, IFC-08).

| Règle | De | Vers | Ce qui s'importe | Condition | Interdit |
| --- | --- | --- | --- | --- | --- |
| TR-1 | tamarin | tla | Authenticité, liaison et secret d'une valeur au sens booléen (SEM-C04) | Même profil adverse du noyau, mêmes modes, mêmes lectures de gate.yaml, correspondance d'événements de cette table ; la fiche du registre est remplie ; les restrictions Tamarin sont nommées. | Aucune propriété de progression, de durabilité ni de backend ne passe de Tamarin vers TLA+. |
| TR-2 | tla | timed | Ordre admis des événements d'une transaction et des opérations de pose, de rollback et de retrait (séquence) | Mêmes lectures, mêmes variantes, événements du handshake conservés (PRJ-06) ; les atomicités acceptées (LIN-xx) sont les mêmes dans les deux modèles. | Une atomicité de TLA+ n'est pas supposée dans le modèle temporel. |
| TR-3 | timed | tla | Bornes d'attente et de reprise qui permettent d'énoncer une équité ou une borne dans TLA+ | La borne est celle du modèle temporel avec ses hypothèses d'horloge (IFC-06) ; l'équité de TLA+ devient une hypothèse nommée, jamais une conséquence. | Une borne temporelle n'est pas une équité sans être déclarée. |
| TR-4 | tamarin, tla, timed | rust | Invariant, propriété temporelle ou équivalence : conditions de IFC-08 par type | Conditions c1 à c6 de IFC-08 remplies ; correspondance d'événements de RUST-08 ; écarts D-xx en variantes. | Une correspondance de trace ne vaut pas conformité (IFC-08.c7). |
| TR-5 | target | tamarin, tla, timed | Valeur d'une hypothèse « mesure sur cible requise » (HC-01, HC-02, HYP-05, HYP-09, HYP-15, HYP-18) et la fiche H-ETAT03 correspondante | Trace datée sur cible, protocole EXP, provenance de l'observation ; une mesure peut réfuter une propriété de course, non l'établir (IMP-01) ; aucune cible disponible : aucun transfert possible. | Aucune décharge de H-ETAT03 sans mesure sur cible (DEC-12). |
| TR-6 | rust | tamarin, tla, timed | Écarts D-xx et ordres lus dans le code, comme variantes « implémentation » ; liste des points d'annulation | Lecture citée (AUD-08), aucune exécution présentée comme telle. | Le Rust ne tranche pas la lecture normative (DEC-16). |
| TR-7 | tamarin, tla, timed, rust, target | composition (CMP-05) | Résultats partiels par backend et par mode pour l'argument ETAT-03 | Règle de composition : tout import identifie l'interface, les scénarios, les hypothèses, la révision du résultat producteur et la correspondance de ses événements ; un import ouvert rend le résultat conditionnel. | Aucune décharge croisée d'hypothèse (REV-COMP). |

## 10. Désaccords et points ouverts

- Les colonnes `rust` et `target` de la table événement par outil disent « consommé » : elles suivent les lots consommateurs d'events.yaml, pas la carte de code d'AUD-08 (non rouverte) ; RUST-08 et EXP-PLAN la complètent.
- La valeur « consommé » des colonnes `tamarin`, `tla` et `timed` signale un événement qu'un lot consomme sans que state.yaml ait une transition qui le déclenche : le lot écrit la transition ou la justifie.
- Les conditions SEM-C01 à SEM-C16 sont nouvelles : elles sont « à vérifier » par les lots cités, aucune préservation de propriété n'est établie.
- Tension : PRJ-03 dit que Tamarin ne porte pas les classes de panne, alors que `ProcessStopped` est conservé par PRJ (identifiant de démarrage, FRA-02-P05). Lecture retenue : `ProcessStopped` est porté comme marqueur de redémarrage, jamais comme classe de panne.
- Les descriptions des outils viennent du conteneur (TOOLS-PIN, README) pour les versions, les limites mémoire et les verdicts ; la syntaxe et les fonctionnalités fines (diff de Tamarin, liveness de TChecker, temporel d'Apalache, concurrence sous Kani) sont de la connaissance générale, marquées « à vérifier par le lot ».
- Le temps de rejet n'est une observable que dans le formalisme temporel et sur cible ; la revendication de trace de Tamarin ne le couvre pas (Q-04 ouverte).
- Q-04 reste ouverte : les ensembles d'observables sont ceux de CT-36, CT-37, CT-56 avec deux affectations instruites ; les paires d'exécutions sont à fixer par PROP-OBS.

## 11. Propositions pour INTERFACE-CONTRACTS.md et MODEL-SEMANTICS.md

Ces fichiers ne sont pas modifiés par ce lot.

| Fichier | Proposition |
| --- | --- |
| MODEL-SEMANTICS.md | Remplacer le tableau « Correspondances par outil » par les sections par outil de semantics.yaml (cinq outils, six concepts). |
| MODEL-SEMANTICS.md | Remplacer le catalogue initial de vingt événements par events.yaml et la table événement par outil (156 lignes). |
| MODEL-SEMANTICS.md | Ajouter la règle de portée SR-01 à SR-09 et les règles de non-vacuité NV-R1 à NV-R3. |
| MODEL-SEMANTICS.md | Ajouter la règle de nommage `<obligation>-Pnn` et `-Enn` avec la correspondance des symboles par outil. |
| INTERFACE-CONTRACTS.md | Renvoyer la règle de composition aux règles de transfert TR-1 à TR-7 et au registre des garanties importées. |
| MODEL-SEMANTICS.md | Retirer la phrase « Une transition d'un outil peut produire plusieurs événements si son atomicité normative est justifiée » : seuls les points LIN-xx « à vérifier » autorisent une action unique. |

## 12. Ce qui n'a pas été fait

- Aucun outil de preuve exécuté ; aucune sortie d'outil n'est inventée ; les descriptions d'outils viennent du conteneur ou sont de la connaissance générale marquée.
- Le Rust, ROTATION-CERTIFICATS.md et les sources cryptographiques primaires n'ont pas été lus.
- La table événement par outil est dérivée par règle de events.yaml et de state.yaml ; les choix « abstrait » ou « hors portée » hors règle de portée sont des propositions à relire.
- Aucune mesure sur cible (aucune cible disponible).
- Aucun point de linéarisation n'est traduit en modèle ; la correspondance LIN-xx par outil est une règle, non une table.
- Les conditions SEM-C01 à SEM-C16 n'ont pas été éprouvées par mutation.

**Mutations du script, rejouées sur des copies** (toutes détectées) : ligne d'événement supprimée ; case abstraite sans condition ; condition inconnue ; case hors portée sans motif ; case « porté » contraire à la règle de portée ; lot inconnu ; clause d'interface inconnue ; outil sans section ; domaine contraire à la projection ; événement retiré de la table du .md.

## 13. Corrections après revue B13

Revue : `REVIEW-B13.md`. Décomptes (avant, après) : valeurs par case porté 373 -> 190, consommé 0 -> 183, abstrait 338 -> 340, hors portée 69 -> 67 ; conditions nouvelles 11 -> 16 ; règles de portée 9 -> 11 ; cases tla qui citent `SEM-C04` 22 -> 10.

| Constat | Verdict | Action |
| --- | --- | --- |
| P2-1 | appliqué | Règle SR-10 (IFC-04-strict : ETAT-03 se réduit à la garde de la gateway et à la liaison pair et transaction ; résultat établi sous la fiche H-ETAT03, non déchargée) ; contrôle de sa présence. |
| P2-6 (TR-4) | appliqué | TR-4 cite les conditions c1, c3 et c5 d'IFC-08 ; c2, c4 et c6 sont des non-garanties de portée. |
| P2-7 | appliqué | Deux valeurs distinctes : `porté` (transition, justification sans effet d'état ou projection) et `consommé` (un lot le consomme sans transition) ; pour `rust` et `target`, tout événement consommé par un lot est `consommé`. Le lot TLA voit ainsi les événements pour lesquels il doit écrire la transition ou la justifier. |
| P2-8 | appliqué | SEM-C04 est réservée aux messages, signatures et dérivations ; conditions propres : SEM-C12 (codes publics et réponses), SEM-C13 (effacement), SEM-C14 (cycle du challenge), SEM-C15 (capacités adverses) ; le champ `applies` de chaque condition SEM est contrôlé (une condition sans rapport avec l'événement est refusée). La traduction des observables de TLA+ (§6) cite SEM-C12. |
| P2-9 | appliqué | Les deux lignes sur les classes de panne et les compteurs de Tamarin sont dites « non portés par ce lot, à vérifier par TAM-00 », non incapacités. |
| P2-10 | appliqué | L'exception `TlsFingerprintResolved` (tla) est écrite dans la règle de portée (`rule_exceptions`). |
| P3-9 | appliqué | Règle SR-11 (nommer les propriétés `-Enn` dans l'en-tête) ; `WallClockStepped` et `HostSuspended` côté `rust` passent à `abstrait` sous SEM-C16 (lecture d'horloge, D-33, D-14, D-35). |
| P3-10 | appliqué | Les lignes manquantes (IFC-02, IFC-06, IFC-08, IFC-11) sont proposées dans SPEC-INTERFACES §12. |

## 14. Sortie exacte du script

```text
$ python3 formal/specification/reference/spec-semantics/check_semantics.py
events: 156 of 156; tools: 5; cells: 780 of 780
  tamarin: porté 58, consommé 11, abstrait 81, hors portée 6
  tla: porté 95, consommé 29, abstrait 32, hors portée 0
  timed: porté 37, consommé 3, abstrait 114, hors portée 2
  rust: porté 0, consommé 90, abstrait 59, hors portée 7
  target: porté 0, consommé 50, abstrait 54, hors portée 52
domains: 8 x 5; new conditions: 16; inherited PRJ used: 5 of 16
observable properties: 4; scope rules: 11; non-vacuity rules: 3; transfer rules: 7
errors: 0
```
