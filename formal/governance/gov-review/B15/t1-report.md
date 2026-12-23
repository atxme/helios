# B15 tâche 1, PROP-FRA : rapport du producteur

Statut : DONE_WITH_CONCERNS. Commit : fad503455db15cf4972ad938e91bb13c4bb33b65 (branche formal-v5/B15, base f9555c87, non poussé).
Livrables : formal/properties/prop-fra/ (prop-fra.yaml, PROP-FRA.md, check_props.py, invalid-cases.yaml).
Contenu : 25 propriétés élémentaires (FRA-01 : 8, FRA-02 : 7, FRA-03 : 6, FRA-04 : 4), 13 atteignabilités, 21 cas de rejeu (RPL-01 à 21 : 17 exclus, 4 non exclus avec propriétaire).

## Contrôles
- check_props.py : errors: 0 ; 55 cas invalides.
- check-all.sh : tout à zéro sauf formal/results/ind-01/check_ind01.py (errors: 2, attendu après ajout d'un .md ; rien commité sous ind-01).
- Mutations du validateur (mut-t1/mutate.py, 3 processus, copies hors dépôt) : 63 mutants, 63 tués, 0 survivant (mut-t1/result.txt). Premier passage : 11 survivants, comblés par INV-46 à 55 et par la précision d'INV-12.
  Les mutants sont engendrés par motif (suppression de chaque err(...) et de chaque branche « or » de premier niveau) ; les « and » et les conditions internes ne sont pas mutés.

## Choix
- Numérotation de FRA-02 reprise de MODEL-SEMANTICS.md l.79-85 (P01 à P06, E01), que le brief ne citait pas : state.yaml et semantics.yaml visent déjà P05 et P06. P07, E02, E03 ajoutés.
- FRA-02-P04 (gateway visée) ne porte que la comparaison locale ; l'accord avec le choix d'Orion est renvoyé à AUT-01 (PROP-IDE).
- Forme réutilisable pour PROP-IDE et B16-B18 : champs antecedent, refutation, mutation {ref|custom, expected}, carriers, clauses ; en tête obligations, coverage, replay_cases, revisions, ambiguities, limits, transmitted.
  Usage : check_props.py <registre.yaml> ; le .md est <dossier>/<task>.md avec les marqueurs BEGIN/END ; --write régénère.
- Trailer de commit : « Claude Sonnet 5.6 » (rappel d'attribution de la session) et non « 5.5 » (common.md).

## Sources lues
Contrat : §4.5, §5 (dont 5.3), §6, §7.1-7.4, §8, §9.1, §11 (11.1-11.5), §12.1, §12.3 (début), §12.5, §13, §17.1-17.2. Catalogue : menaces, compromissions, HYP, table FRA et voisines, fiche FRA-02. PROP-SCHEMA (schema.yaml, check_prop_schema.py, exemple FRA-02, mutation-lot). events.yaml (identifiants, paramètres, instants utiles, LIN-01), hypotheses.yaml (HYP, HC, NV), spec-gate (règles SG), gate.yaml (CT-19, 27, 36, 52, 56, AMB-89, bloc FRA), ambiguities.yaml (AMB-92 et titres liés à FRA), state.yaml (extraits), SPEC-SEMANTICS (SR, NV-R, extraits), CORRECTIONS.md (extraits D-07 à D-18, B61), MODEL-SEMANTICS.md, TASK-REGISTRY.yaml.
Rust à f9555c87 : server.rs (handle_connection, consume_challenge), client.rs (confirm, negotiate), heliosd protocol.rs (prepare, confirm, en partie), messages.rs (validations, assert_fresh, verify_against).
Non lus : ADR-005, reste du contrat (§1-4.4, §10, §14-16, §18-22), interfaces.yaml en détail, adversary.yaml hors noms des profils, spec-state en entier, REVIEW-B1x, AUD-08 hors recherches, orion-core hors négociation.

## Ce que le validateur contrôle et ne contrôle pas
Contrôle : schéma (délégué), obligations = tâche, clauses verbatim couvrant tout le texte du catalogue, natures, antécédent atteint par une -Enn (événements et modes), événements de l'énoncé = formal.events, trace nominale des -Enn, réfutation et mutation, lots porteurs (existence, famille DEC-09, obligation, non-vacuité portée par les mêmes outils), symboles, ancres Rust à la révision citée (git show), cas RPL, chemins personnels et TODO, accord .md/.yaml, en-tête.
Ne contrôle pas : la logique des formules, les arguments des événements (seuls les noms), la vérité d'une correspondance Rust, l'effet réel d'une mutation, la pertinence d'un antécédent choisi par l'auteur, qu'un cas RPL soit réellement exclu par la propriété citée. La dérive des entrées épinglées est une note.

## Révisions proposées (SG-7)
R-01 à R-06, dans le registre. La principale : R-02, arguments ajoutés aux faits (events.yaml ne porte ni la gateway dans ChallengeIssued, ni le challenge dans ResponseSigned, ResponseVerifiedByOrion, CommitVerifiedByOrion, etc.) ; proposition SG-3 à intégrer par le coordinateur.

## Écarts relevés, non corrigés (à ficher par l'hôte)
1. Contrat §13 étape 4 (« dans cet ordre » : horodatage rang 3 avant cible 4, clé WG 5, plancher 6) contre code : server.rs vérifie la clé WireGuard avant prepare, protocol.rs la cible puis le plancher avant verify_against (donc avant assert_fresh). Même code public rejected, motif journalisé différent. Non trouvé dans AUD-08 par recherche de mots-clés (non exhaustive).
2. mutation-lot.yaml MUT-02 : attend FRA-02-P03 contredite ; retirer la comparaison de la gateway désignée contredit P04, et seulement sous un relais avec les clés TLS gateway et client (sinon le challenge propre à la connexion masque la mutation). À dire à TAM-FRA-02 : sans ce profil la mutation passe inaperçue.
3. Mineurs, lecture seule : l'échéance du challenge est armée avant son émission (server.rs:411, plus strict) ; la branche « second challenge_request » retourne sans fermeture explicite (server.rs:433), le cadre protocol peut se perdre comme dans D-11.

## Préoccupations pour le relecteur
- Énoncés non exécutés ; la syntaxe est une notation, pas du Tamarin ni du TLA+. Les mutations custom sont des attendus raisonnés.
- Modes : chaque fiche déclare ml_kem et static_psk ; la population static_psk peut être vide (NV-01, NV-02).
- AMB-92 : je la tiens pour largement résorbée par le texte de B61 (R-06) ; à confirmer.
- FRA-01-P08 recoupe OBS-03 (permis) ; FRA-03-P03 recoupe ETAT-01 (génération) et AUT-02 côté PROP-IDE.
- La séparation « acceptation / consommation » reste une lecture de travail (RequestAccepted, gate).
- TAM-FRA-02 porte P01 à P07, dont P05 (redémarrage) : PRJ-03 n'y porte le redémarrage que comme marqueur.

## Questions laissées à PROP-IDE
AUT-01 (gateway désignée = choix d'Orion ; liaison au canal, RPL-09), AUT-02 (commit implique confirmation de la même transaction), FIL-02 (réflexion confirmation/commit, RPL-18). Autres destinataires dans la section « Réserves transmises » (PROP-ETAT, PROP-VIE, PROP-CLE, PROP-OBS).

## Fix round 1 (base fad50345, commit c169f911)

Fichiers modifiés, tous sous formal/properties/prop-fra/ : prop-fra.yaml, PROP-FRA.md (régénéré par --write), check_props.py, invalid-cases.yaml.

### Importantes
- I-1 : les faits gateway portent deux arguments distincts : c = challenge de la connexion (challenge_id), chal(req) = challenge que porte la requête signée (R-02). Nouvelle FRA-02-P08 (`RequestAccepted(...;req) ⇒ chal(req) = c`) : c'est l'énoncé « inutilisable sur une autre connexion », porté par TAM-FRA-02, TAM-05, TLA-02 ; couverture C03. FRA-04-P04 énonce `ChallengeIssued(g,s,chal(req),...)` avant `RequestSent` avant l'acceptation. P01/P02/P03/E01 gardent leurs numéros ; ajouts : P08, P09, E04, E05. Mutation de P07 corrigée : P07 et P08 contredites, P02 reste établie (son c est celui de la connexion).
- I-2 : chaque propriété, chaque atteignabilité et chaque RPL porte `adversary` (profiles de adversary.yaml, obtains, presents). Relais = ADV-G-TLS + ADV-C-TLS ; FRA-03-P05/P06 = ADV-G-TLS + ADV-G-MLDSA ; FRA-03-P03 = ADV-C-TLS-MLDSA ; rejeu simple = ADV-PEER (clé TLS propre, CAP-NET-07 n'accorde pas l'injection authentifiée). RPL : colonnes Profils, Obtient, Présente. Une -Enn nomme tous les profils des propriétés qui la citent (règle X-18).
- I-3 : P04 : trois traces (pair malveillant, rotation, relais), relais ajouté en FRA-02-E04. Mutation MUT-02 : P04 contredite, P03 reste établie. RPL-08 : « seul cas » retiré. R-03 réécrite, limite et réserve PROP-SCHEMA ajoutées (mutation-lot.yaml non modifié).
- I-4 : FRA-04-P02 est de forme fonction (`fresh` total sur u64 ; succès ⇒ fresh), RequestChecksPassed jamais en équivalence. FRA-04-E01 revue. R-07 le liste. Définition périmée d'events.yaml signalée (réserve FIX-02).
- I-5 : FRA-02-P09 (consommation avant tout contrôle, refus du rang 1 exempté), FRA-02-E05 (atteignabilité), mutation « consommer au rang 12 ». P06 reformulée (ordre avant acceptation). C02 : P01, P06, P09. Limite D-10 corrigée.
- I-6 : AdversaryMessageInjected : 3e argument = origine partout ; FRA-01-E02/E03, FRA-02-E02, FRA-04-E02 réécrites avec RequestReceived(s',t) puis RequestRejected(s'...) ; l'injection de FRA-01-E02 est postérieure à l'expiration (o < y).
- I-7 : a_challenge_cannot_be_replayed_on_another_connection retiré des tests de FRA-01-P02, FRA-02-P02, P07, FRA-04-P04 (et nulle part ailleurs) avec la raison en `gaps` (client.rs:258-262). connection_lifecycle.rs:348 cité par FRA-02-P03, P08, P09 et RPL-23 pour ce qu'il montre : challenge inconnu écrit sur le flux, `rejected`, fermeture « challenge rejected ». Réserve FIX-01 : test à écrire avec write_frame. Catalogue et exemple PROP-SCHEMA citent le même test : non modifiés ici.

### Mineures
- M1 : variables libres corrigées (o, code, why, s, t) ; `m` libre dans les -Enn est déclaré une fois dans l'en-tête et dans `quantifiers`.
- M2 : R-02 refaite (boot_id déjà présent, expires_in_secs, client_nonce, candidate_id_model retirés ; connexion ajoutée où c'est vrai) ; table `event_additions` lisible par machine, rendue dans le .md.
- M3 : réfutation de FRA-03-P03 corrigée.
- M4 : `normative_spec.clause` : citation exacte du texte (comparée mécaniquement au document) sinon préfixe « paraphrase : ».
- M5 : FRA-01-E03 exige une seconde demande ; FRA-01-E05 déclare en limite l'absence d'événement pour trames partielles et demandes répétées.
- M6 : AMB-92 : lecture « émission » justifiée par R-G2 (non la plus défavorable), marge renvoyée à TIM-01.
- M7 : RPL-17 : événement attendu ResponseVerifiedByOrion ; RPL-22 ajouté pour la confirmation après redémarrage ; RPL-23 (challenge inconnu).
- M8 : règle X-17 (arguments de chaque événement des énoncés = events.yaml - retirés + ajoutés de event_additions), invalid cases INV-56 à INV-58, INV-66.
- M9 : réserve FIX-02 (server.rs:509-520 répond `protocol`, contra §13 et §5.3) ; la fiche est ouverte par le coordinateur.
- SG-7 : R-01 étendue, R-02 et R-03 réécrites, R-04 à R-06 gardées, R-07 liste les autres changements d'observable (RequestChecksPassed à sens unique, origine d'AdversaryMessageInjected, noms de modèle, fonctions de modèle, forme fonction de FRA-04-P02). RPL-09 : limite explicite (`limits`) et réserve PROP-IDE.

### Validateur
Règles ajoutées : X-17 (arguments) et X-18 (profils, obtains/presents, atteignabilité couvrant les profils des propriétés citantes), avec INV-56 à INV-67 (67 cas au total). Elles ne s'appliquent qu'à un registre qui déclare `event_additions` (X-17) ou dont au moins une fiche ou un RPL porte `adversary`/`profiles` (X-18) : le PROP-IDE en cours d'écriture n'est pas cassé, mais n'est pas contrôlé non plus tant qu'il ne les déclare pas ; à rendre obligatoires si l'hôte le veut. Forme du registre : champs `adversary` (fiches) et `profiles/obtains/presents` (RPL), table `event_additions` en tête ; non exigés par PROP-SCHEMA (non modifié).

### Commandes
- `python3 -B -I formal/properties/prop-fra/check_props.py --write` puis sans option : elementary=27 reachability=15 replay_cases=23, invalid cases: 67, errors: 0.
- `python3 -B ~/.cache/helios-formal/b15/mut-t1/mutate.py` (3 fils, copie hors dépôt) : mutants: 75 killed: 75 survivors: 0 (première passe 73/75 : deux survivants sur isinstance et obtains, tués par INV-66 et INV-67).
- `~/.cache/helios-formal/b15/check-all.sh ~/helios-wt/formal-b15` : 24 rc=0, dont prop-fra et prop-schema ; seul check_ind01.py rc=1 errors: 2 (attendu : nouveau .md, formal/results/ind-01/ non commité).
- Aucun __pycache__, aucun processus laissé.

## Fix round 2 (base c169f911, commit 7581be56)

Fichiers modifiés, tous sous formal/properties/prop-fra/ : prop-fra.yaml, PROP-FRA.md (régénéré), check_props.py, invalid-cases.yaml.

### Constats (une ligne chacun)
- C-1 : FRA-04-E02 : l'ancienne requête est refusée sur s', la nouvelle est envoyée et acceptée sur une troisième connexion s'' ; FRA-01-E03 : s'arrête à l'injection après le refus (sans RequestReceived) ; l'antécédent de FRA-01-P06 (acceptation puis refus) est atteint par la nouvelle FRA-01-E06.
- N-1 : FRA-04-P04 et FRA-03-P02 restreintes à honnete(p) ; conventions.honnete (clé machine) : partition des 19 profils du noyau en exclus (ADV-PEER pour le pair contrôlé, ADV-C-MLDSA, ADV-C-TLS-MLDSA, ADV-IMP-04) et conservés ; règle X-19 : tout énoncé qui exige un événement d'Orion est restreint à honnete(p) ou a un événement d'Orion dans son antécédent.
- N-2 : FRA-02-P09 porte sur la première requête reçue sur la connexion ; liste fermée des étages (conventions.stages, 16 valeurs, rangs 1 à 12 de §13 étape 4 plus protocol, peer, confirmation, internal) avec citation du contrat ; un challenge expiré est refusé à l'étage challenge (§13 rang 1 « non expiré » ; §5.3 « challenge absent, expiré ou déjà consommé »), FRA-01-E02 corrigée ; règle X-20.
- N-3 : FRA-04-P02 lit l'horloge à l'instant du contrôle (ClockRead(gateway,wall,now,freshness(s)) entre RequestReceived et RequestChecksPassed) et ts vient de la requête reçue (ts_of(req), RequestReceived gagne l'argument req, R-02) ; FRA-04-P01, P03, E01, E03 alignées ; l'ancien lien non établi entre une lecture d'horloge et sa requête est remplacé par le point freshness(s).
- I-2 (reste) : FRA-02-P07 sans RequestSent (même requête signée acceptée deux fois ⇒ même événement), FRA-02-E02 sans RequestSent, accessibles à un pair malveillant ; le cas du client honnête relayé est porté par FRA-02-P08 et FRA-04-P04.
- I-2 (rejeu d'objets d'un client honnête) : FRA-03-P01, FRA-03-P04, RPL-13, RPL-16, RPL-17 : ADV-G-TLS et ADV-C-TLS (relais), ou un pair malveillant qui présente un objet de sa propre transaction.
- I-3 (reste) : FRA-02-E04 : ChallengeIssued(g2,s2,c2,...), s0 ≠ s2, étage target nommé, ChallengeConsumed ajouté.
- Mineur MUT FRA-02-P03 : la mutation « table partagée » contredit P03 seule (le c du fait est le challenge consommé, égal à chal(req) : P08 reste établie).
- Mineur FRA-03-E02 : l'injection tombe sur une troisième connexion (refus protocol), la transaction t2 aboutit ; E02 porte désormais RequestAccepted, SlotReserved et ConfirmationReceived de t2.
- Mineur 8 : règle X-22 (clause marquée « paraphrase : » ou retrouvée mot à mot, espaces normalisés, dans le document nommé) ; cas invalides INV-75, INV-90.
- Mineur AMB-92 : TIM-01 ajouté à `transmitted` ; réserve PROP-IDE sur les conventions communes.
- Nouveau : chaque -Enn porte `formal.trace` (liste ordonnée d'événements avec arguments) et `trace_facts` ; nominal_trace est engendrée par la trace (X-23) ; `profile_traces` : 14 traces, une au moins par couple (propriété, profil) déclaré (X-25) ; évaluateur fini intégré (X-24).

### Contradictions trouvées et corrigées
Par lecture avant écriture (les E de la ronde 1 n'avaient pas de trace évaluable) : C-1 (deux E), N-1 (deux P), N-2 (P09 contre FRA-01-E02 et seconde requête), N-3 ; en outre : (1) la lecture d'horloge de FRA-04-P02 et P03 n'était liée à aucune connexion : une lecture d'une autre connexion pouvait falsifier P03 (point freshness(s)) ; (2) FRA-03-E02 ne portait pas RequestAccepted, SlotReserved et ConfirmationReceived de t2, donc contredisait FRA-03-P03 (INV-69 montre que l'évaluateur le détecte) ; (3) FRA-04-E01 et FRA-02-E04 n'avaient pas ChallengeConsumed avant un refus d'étage ≠ challenge, contraire à FRA-02-P09 (INV-68) ; (4) FRA-02-E04 : g1 n'apparaissait dans aucun événement, l'évaluateur l'a trouvé hors du domaine de la trace (domaine étendu aux clés des fonctions de modèle). L'évaluateur lui-même n'a trouvé aucune contradiction sur les données finales : voir la matrice.

### Matrice (lignes : -Enn puis traces de profil ; colonnes : -Pnn ; x = vérifiée avec antécédent atteint, o = vérifiée à vide, - = non évaluée, F = fausse). Aucune case F.
    rangée -Enn / trace de profil ; colonne -Pnn ; x = vérifiée avec antécédent atteint, o = vérifiée à vide, - = non évaluée, F = fausse

    trace | 01-P01 01-P02 01-P03 01-P04 01-P05 01-P06 01-P07 01-P08 02-P01 02-P02 02-P03 02-P04 02-P05 02-P06 02-P07 02-P08 02-P09 03-P01 03-P02 03-P03 03-P04 03-P05 03-P06 04-P01 04-P02 04-P03 04-P04
    FRA-01-E01 | x x x o x o x o x x x x o x x x x o o o o o o x x o x
    FRA-01-E02 | x x x x x o o o x x x x o x x x x o o o o o o x x o o
    FRA-01-E03 | x o x o o o o o o o o o o o o o o o o o o o o o o o o
    FRA-01-E04 | x o x o o o o o o o o o o o o o o o o o o o o o o o o
    FRA-01-E05 | x x x o x o x x x x x x o x x x x o x x o o o x x o o
    FRA-02-E01 | x x x o x o x o x x x x o x x x x o o o o o o x x o x
    FRA-02-E02 | x x x o x o x o x x x x o x x x x o o o o o o x x o o
    FRA-02-E03 | x x x o x o x o x x x x x x x x x o o o o o o x x o o
    FRA-03-E01 | x x x o x o x o x x x x o x x x x x x x x x x x x o x
    FRA-03-E02 | x x x o x o x o x x x x o x x x x x x x x x x x x o x
    FRA-04-E01 | x x x o x o x o x x x x o x x x x o o o o o o x x x o
    FRA-04-E02 | x x x o x o x o x x x x o x x x x o o o o o o x x o x
    FRA-04-E03 | x x x o o o x o x o o o o o o o x o o o o o o o o x o
    FRA-02-E04 | x x x o o o x o x o o o o o o o x o o o o o o o o o o
    FRA-02-E05 | x x x o x o x o x x x x o x x x x o o o o o o x x o o
    FRA-01-E06 | x x x o x x x o x x x x o x x x x o o o o o o x x o o
    PT-NET-01 | x - - - - - o - - - - - - - - - - - - - - - - - - - -
    PT-PEER-01 | - x - - - x - - x x x - - x x x x - - - - - - - - - -
    PT-PEER-02 | - - x - - o - - - - - - - - - - - - - - - - - - - - -
    PT-PEER-03 | - - - x x - - - - - - - - - - - - - - - - - - - - - -
    PT-PEER-04 | - - - - - - - x - - - - - - - - - - x - - - - - - - -
    PT-PEER-05 | - - - - - - - - - - - - - - - - - - - - - - - - x x -
    PT-PEER-06 | - - - - - - - - - - - o - - - - - - - - - - - - - - -
    PT-GWALT-01 | - - - - - - - - - - o - - - - - - - - - - - - - - - -
    PT-FAULT-01 | - - - - - - - - - - - - o - x - - - - - - - - x - - -
    PT-RELAY-01 | - - - - - - - - - - - - - - - - - - - - - - - - - - x
    PT-RELAY-02 | - - - - - - - - - - - o - - - - - - - - - - - - - - -
    PT-RELAY-03 | - - - - - - - - - - - - - - - - - x - - x - - - - - -
    PT-FORGE-01 | - - - - - - - - - - - - - - - - - - - - - x x - - - -
    PT-CTLSMLDSA-01 | - - - - - - - - - - - - - - - - - - - x - - - - - - -
Lecture : une case o sur une ligne -Enn est normale (la trace n'atteint pas l'antécédent de cette propriété) ; chaque propriété a au moins une trace de profil où son antécédent est atteint, sauf FRA-01-P07, FRA-02-P04 et FRA-02-P05 dont les traces de profil sont des refus ou une perte (antécédent non atteint : le modèle non muté refuse ou ne consomme pas), ce que la mutation attendue inverse ; leur non-vacuité reste portée par les -Enn citées.

### Validateur
Règles ajoutées : X-19 (honnete, partition des profils, événements d'Orion de events.yaml), X-20 (liste fermée des étages, citations du contrat, étage hors liste), X-21 (identifiants non quantifiés, fonctions non déclarées), X-22 (citations du contrat), X-23 (forme et arité des traces), X-24 (évaluateur fini : énoncé de l'-Enn vrai sur sa trace, toute propriété vraie sur toute trace), X-25 (couverture des couples propriété-profil). Toutes opt-in : actives pour un registre qui déclare `conventions` ; X-17 et X-18 restent opt-in comme demandé. Aucune règle existante n'est modifiée ; un registre sans `conventions` (PROP-IDE tant qu'il ne les déclare pas) n'est pas affecté. Registre : nouvelles clés conventions, event_additions.RequestReceived, profile_traces, formal.trace/trace_facts, adversary ; PROP-SCHEMA non modifié. Option `--matrix` de check_props.py pour afficher la matrice.

### Commandes
- `python3 -B -I formal/properties/prop-fra/check_props.py --write` puis sans option : elementary=27 reachability=16 replay_cases=23, invalid cases: 94, errors: 0.
- `python3 -B ~/.cache/helios-formal/b15/mut-t1/mutate.py` (3 fils, copie hors dépôt) : mutants: 104 killed: 104 survivors: 0 (première passe 95/104 ; neuf survivants tués par INV-86 à INV-94).
- `~/.cache/helios-formal/b15/check-all.sh ~/helios-wt/formal-b15` : 25 rc=0 dont prop-fra et prop-schema ; seul check_ind01.py rc=1 errors: 2 (attendu : .md modifié, formal/results/ind-01/ non commité).
- Aucun __pycache__, aucun processus laissé.

### Limites de cette ronde
L'évaluateur ne prouve rien sur le modèle complet : il détecte une contradiction sur une trace d'exemple ; les traces de profil sont écrites à la main, une par groupe de propriétés, non une énumération des traces permises. La rotation de feuille PQ (trace 2 de FRA-02-P04) n'a toujours pas de -Enn. La partition de honnete(p) dépend de la lecture « ADV-PEER = pair contrôlé » ; un autre pair p' sous ADV-PEER reste honnête, ce que la convention ne distingue pas par profil.
