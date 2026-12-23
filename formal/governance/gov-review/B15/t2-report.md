# Rapport tâche 2 (B15) : PROP-IDE

Statut : DONE_WITH_CONCERNS. Commits sur formal-v5/B15 : 762f027b (registre, lot, cas invalides) et f9166513 (version finale, noms d'étages alignés sur PROP-FRA).

## Livrables (formal/properties/prop-ide/)
- prop-ide.yaml : 10 obligations (IDE-01 à 04, FIL-01 à 03, AUT-01 à 03), 112 propriétés élémentaires, 26 atteignabilités, couverture clause par clause, event_additions, révisions R-01 à R-08, ambiguïtés, limites, transmissions, réexamens, transferts, frontière ETAT-03, entrée n3.
- PROP-IDE.md : blocs engendrés/contrôlés (couverture, propriétés, rejeux, compromissions, static_psk, réexamens, frontières, révisions, ambiguïtés, limites, réserves).
- check_ide.py (règles Y-01 à Y-10 en plus du validateur partagé) et invalid-cases.yaml (26 cas). Mutations du lot : ~/.cache/helios-formal/b15/mut-t2/ (29 mutants, 28 tués ; survivant L196-or0 équivalent : un bloc absent lève une exception, donc échoue quand même).

## Contrôles
check_props.py sur prop-ide.yaml : 0 erreur. check_ide.py : 0 erreur, 26 cas invalides tous détectés. check-all.sh : tout à 0 sauf check_ind01.py (attendu après ajout d'un .md ; formal/results/ind-01/ non commité). Aucun __pycache__, aucun processus restant.

## Choix
- AUT-01 : accord injectif nommant chaque champ ; côté gateway sous honnete(p) (P01 à P09), côté Orion P10 à P18 ; P05/P09/P17 répondent au transfert FRA-02-P04 (gateway visée = choisie par Orion) ; MUT-02 reprise en P09 avec l'attendu corrigé.
- RPL-09 : limite explicite, énoncé AUT-01-P19 (accord complet y compris gateway nommée), trace AUT-01-E02 sous C-TLS plus G-TLS cumulés (profil composé absent d'adversary.yaml, déclaré).
- Compromission : table par fiche (sept divulgations du catalogue, profils du noyau et du registre) ; N-3 traitée par IDE-04-P11, IDE-03-P10, IDE-04-E03 sous ADV-CA-PQ/ADV-ISSUER-PQ hors noyau.
- AUT-03 : ordre côté Orion seulement ; preuve de contenu laissée à ETAT-03 ; contenu candidat B09 déclaré non équivalent ; fiche Cible AUT-03-P09 ouverte sans mesure.
- FIL-01-P09 (rejet avant mutation du slot) énoncé d'état séparé, porté par RUST seulement (aucun TLA ne liste FIL-01).

## Réexamens
D-12 : confiance du client relue au commit (IDE-03-P05 à P07, IDE-04-P10). D-42 et D-55 : paire TLS/PQ visée, racines de l'état de confiance (IDE-03-P10 à P13, IDE-01-P08/P09). D-55-contrat : profil sans état (IDE-01-P10). D-47 : deux attentes du commit, seule celle d'Orion énoncée (AUT-03-P07/P08). D-56 : référence prise à la pose, inconnue refuse (AUT-03-P03 à P05).

## Écarts relevés (rapportés, non corrigés)
(a) §8 : clés/empreintes/engagement sur 32 octets sans longueur, le code signe du texte avec longueur u32 (authentication.rs:6-87) ; info HKDF idem (CLE-01) ; empreinte PQ différente. (b) PqCertificate::verify ne contrôle pas les 825 jours. (c) leaf gateway auto-signée acceptée à la réponse. (d) SUSPECTÉ, non vérifié par test : révocation d'urgence ne met à jour que le registre ; repli sur les empreintes de network.toml, donc une génération retirée peut rester admise sans `peer remove`. (e) MUT-02 de mutation-lot.yaml attend FRA-02-P03 mais contredit P04. (f) pas de porteur TLA pour FIL-01.

## Recoupement (convention C4) et corrections faites
Relu à la main : chaque -E contre les -P qui le citent et ses clauses ¬/≠. Corrigés : IDE-03-E03 réécrit (le refus du commit n'est pas un RequestRejected : ConfirmationReceived sans CommitSigned) ; IDE-03-E04 et IDE-02-E03 : littéral d'étage au lieu de variable ; IDE-03-E01/E02 : wgkey(pr) = p, ordres manquants ; IDE-02-E01 : w ≠ p ; IDE-01-P13 : honnete(owner(fp,i)) ; AUT-03-E02 : trace précisée pour ne pas contredire AUT-03-P01 ; Y-09 ignore les événements niés. Non fait : le plus court trace de chaque profil par propriété en modèle non muté (aucun modèle exécuté ; seulement la lecture des tables de compromission).

## Préoccupations
1. PROP-FRA (copie de travail non commitée au moment de la lecture) introduit `conventions`, `formal.trace` et `profile_traces` avec règles X-19 à X-25 (évaluateur fini, une trace par profil). Elles ne s'appliquent qu'aux registres déclarant `conventions` : PROP-IDE ne le déclare pas et ne les passe donc pas ; l'adopter demanderait des traces formelles pour 26 atteignabilités et une trace par profil et par propriété (112). Décision de l'hôte. Les noms d'étages sont alignés sur conventions.stages de FRA.
2. Les noms de fonctions et littéraux de modèle (model_names) sont ceux de PROP-IDE ; la liste de FRA est différente.
3. Aucun énoncé n'est évalué par un outil : validité logique non contrôlée.
4. Écart (d) à vérifier par essai par la session hôte (sécurité).

## Fix round 1

Statut : DONE_WITH_CONCERNS. Commits sur formal-v5/B15, après 7581be56 : 85c15422 (évaluateur commun), 24b8846b (PROP-IDE).
Contenu : 120 propriétés élémentaires (30 de fonction exemptées, 90 sur événements), 28 atteignabilités, 10 traces par profil. Aucun constat contesté.

### Constats
| Constat | Traitement |
| --- | --- |
| C-1 | AUT-03-P04 : preuve et référence impliquent une lecture strictement plus récente avant la preuve. REG-C1a, REG-C1b. |
| C-2 | Retrait, révocation, validité sur l'instantané et l'horloge lus ; forme forte non revendiquée (limits, R-09). REG-C2. |
| C-3 | Énoncé corrigé (REG-C3), mais la fiche FIL-01-P09 est retirée (voir I-14). |
| C-4 | IDE-01-P12 sur gfp sous tlsg_secret ; AUT-03-P08 en sûreté. REG-C4a, REG-C4b. |
| I-1 | c1 = c (IDE-03-P05 à P07, IDE-04-P10, AUT-02-P03, IDE-02-P09). REG-I1. |
| I-2 | Prédicats tlsc_secret, tlsg_secret, mldsag_secret, state_authentic dans les formules. |
| I-3 | Formes de PROP-FRA ; conventions.honnete et stages recopiés (Y-05) ; X-17 à X-25 adoptés ; R-03 réécrite. |
| I-4 | AUT-01-P22 (requête acceptée), P23 (gateway_nonce) ; P15 à P17 exigent la RequestSent ; couverture C01, C03, C08. |
| I-5 | AUT-03-P10 (handshake du candidat, HYP-09 et HYP-18) ; frontière réécrite (R-10). |
| I-6 | IDE-02-P10, P11 sur l'instantané ; IDE-03-P01 et IDE-04-P11 admettent la génération N+1. |
| I-7 | Garde has_trust_state (IDE-03-P10, P12, P13, P14). |
| I-8 | IDE-03-P12 sans relecture forcée ; D-42 et mutation revus. |
| I-9 | P14 sur l'instantané ; génération et non feuille dans E04 ; P02/P06 liés au pair ; P09 sur l'Orion ; AUT-03-P07 avec ¬∃. |
| I-10 | IDE-01-E02 et IDE-03-E05 montrent la tentative après révocation ; AUT-02-E02 avec retrait et réadmission ; IDE-02-E01/E04 et IDE-03-E01/E02 scindés. |
| I-11 | Mutations AUT-01-P08 et FIL-03-P01 reformulées (valeur signée) ; R-07 : MUT-02 contredit aussi P19. |
| I-12 | ADV-CA-TLS, ADV-OOB, CA-PQ, émetteur nommés pour IDE-01 à 04 ; SR-02 en limits et R-05. |
| I-13 | FIL-02-P08 à P11 (confirmation, commit, libération, certificat gateway) ; P01 à P07 en propriétés de fonction ; info HKDF dite non énoncée. |
| I-14 | Aucun porteur inventé : FIL-01 C05 non couvert, propriétaire RUST-08 (R-08). |
| Min. 1 à 8 | 1 : pr = p. 2 : liste des vraies par construction en limits. 3 : texte RPL-09. 4 : E02 sans ADV-G-MLDSA. 5 : A-V4-17. 6 : portée de l'écart (c). 7 : forged_with. 8 : limites des validateurs dites. |
| Doublons | lemma_groups (Y-11), recoupements PROP-FRA en limits. |
| Écart (d) | Inscrit comme confirmé par l'essai de l'hôte (non rejoué ici), D-62 ; rattaché à IDE-02, IDE-03-P02, P03, P05 à P07. |

### Évaluateur commun (prop-fra)
check_props.py : conventions.predicates (vrais seulement pour les tuples donnés par la trace), fonctions à plusieurs arguments, conventions.exempt (règle X-26), X-05 et exigence formal.events du schéma levées pour une fiche de fonction exemptée. Aucun énoncé FRA changé, prop-fra.yaml non modifié. 4 cas invalides ajoutés (INV-X26a à d).

### Matrice et traces
28 traces -Enn contre les 90 propriétés d'événements : aucune fausse (X-24). 10 traces par profil (NET, C-TLS, G-TLS, G-MLDSA, GW-ALT, PEER, TRUST, FAULT, C-WG, relais C-TLS plus G-TLS), chaque couple (propriété, profil) couvert (X-25) et antécédent déclenché (Y-09), sauf AUT-03-P05 dont la conclusion est 0 = 1.
La matrice détaillée se recalcule par check_props.LAST_MATRIX.
Régressions (Y-06) : ancien énoncé faux et nouveau vrai pour C-1, C-2, C-3, C-4, I-1 (REG-C1b : ancien vrai à tort, nouveau faux). Anciens énoncés remis aux formes courantes, ⊥ écrit 0 = 1 ; l'ancien AUT-03-P08 est rejoué sans sa prémisse niée (dépassement de la limite de l'évaluateur avec elle).

### Contrôles
- check_ide.py : errors 0, 32 cas invalides.
- check_props.py (PROP-FRA) : 27 + 16, 98 cas invalides, errors 0.
- check-all.sh : seul check_ind01.py rouge (errors: 2).
- Mutations du lot (mut-t2/mutate.py) : 34 mutants, 33 tués ; survivant L198-or0 équivalent (bloc absent : exception).
- Mutations des lignes partagées (mut-t2/mutate_shared.py) : 10 mutants, 9 tués ; survivant pred-bind (liaison directe des variables de prédicat), optimisation sans effet sur le résultat.
- Aucun __pycache__ ni processus restant.

### Réserves
1. Les faits de prédicats (révoqué, secret, plus récent, etc.) sont écrits avec les traces : la matrice montre la cohérence des énoncés avec ces scénarios, pas leur vérité.
2. Les traces ont été engendrées par un script de travail non commité ; le registre les contient en clair et fait foi.
3. Les traces par profil partagent une même exécution honnête ; elles ne sont pas des traces les plus courtes. Aucune trace static_psk.
4. conventions.functions, literals et predicates sont propres à PROP-IDE ; la relecture doit juger si les prédicats abstraits (client_trusted, made_with, pair_authorised) sont assez définis pour les lots de preuve.
5. FIL-01-P09 retirée : son identifiant n'est plus utilisé.

## Fix round 2

- N-1 : fait. IDE-03-P10, P12, P14 (et P13, même forme) exigent la dernière lecture du profil avant l'événement. Trace du relecteur gardée (REG-N1-IDE-03-P10, P12, P14 : ancien énoncé vrai, nouveau faux). Aucune relecture imposée (R-12).
- H-2 : fait. Même condition pour IDE-01-P08 et P09, avec leurs deux cas.
- N-2 : fait. `conventions.definitions` (nom, arité, sens, lecture, générations, rapports), bloc « definitions » dans PROP-IDE.md, règle Y-12. Secrets datés par `SecretDisclosed` (les profils à compromission l'émettent). `unique_fps`, `peers_unchanged`, `backend_monotone`, `made_with` dépliés. `cert_checks_ok` : neuf contrôles nommés, révocation et retrait exclus.
- N-3 : fait. `lemma_groups` porte un statut (groupe, separe, differee, redondante) et couvre toute fiche de TAM-02, TAM-03, TAM-04. Règle Y-13.
- N-4 : fait. FIL-01 C05 passe à PROP-ETAT (B16), sous ETAT-01, porteur TLA-01. RUST-08 retiré.
- m-1 : fait. AUT-01-P22 exige `selmode(resp) = m`.
- m-2 : fait par H-1 (listes dérivées complètes).
- m-3 : fait. Y-09 n'exempte que la liste nommée `NEVER_FIRES` (AUT-03-P05) ; cas INV-Y09b.
- m-4 : fait. R-03 cite Y-05.
- H-1 : fait. `_children` pour `_identifiers`, `_events_of`, `_stage_args` ; deux cas invalides. PROP-FRA reste à 0 erreur sans ajout de conventions.
- H-3 : fait. IDE-03-P08 bornée par `client_leaf_switch(pr,gn)`.
- H-4 : fait. IDE-01-P13 lie la négociation à la connexion par `ChannelAuthenticatedAtOrion(s,…)` et `prof(s)`.
- H-5 : fait. Transmis à SPEC-EVENTS.
- Traces les plus courtes, refaites à la main : IDE-02-P06 (un rechargement refusé ne doit pas exclure `PeerRemoveIssued`, qui n'est qu'une intention) et AUT-03-P10 (`HandshakeCompleted` seul admet un échange commencé avant la pose ; `HandshakeStarted` postérieur ajouté) resserrées.

Contrôles : check_ide 0 erreur (43 cas invalides) ; check_props 0 erreur (100) ; 44 mutants de check_ide sur 44 tués, 11 mutants des lignes de check_props sur 11 tués ; matrice 0 cellule fausse ; seul `formal/results/ind-01` reste rouge (attendu).

## Fix round 3

Commits : `ac2874cc`, puis un commit de test (cas INV-Y10c).

Correction à la ronde 2 : la ligne « 44 mutants sur 44, 11 sur 11 tués » est fausse. La passe avait tourné alors que `check_ide.py` sortait déjà en erreur (X-15, blob de `check_props.py` pas encore commité) : tout mutant paraissait tué.

- Correction 1 du relecteur : non appliquée telle quelle, elle est fausse sur une trace à deux connexions du même profil : `OrionNegotiationStarted(pr1,connect,1)`, lecture pour s1, `OrionNegotiationStarted(pr1,retry,2)`, puis l'acceptation sur s1. « Lecture après le dernier début du profil » vaut faux alors que s1 a lu son état. Cas REG-R3d (six fiches : énoncé du relecteur faux, énoncé retenu vrai). Le contrat ne sérialise pas les tentatives côté Orion (non vérifié dans le code Rust ; la gateway, elle, refuse la transaction concurrente au rang 11).
- C-R2-1 : fait autrement. `OrionTrustStateRead` reçoit un argument `connection` (l'option que le relecteur nomme) ; IDE-01-P08, P09, IDE-03-P10, P12, P13, P14 exigent une lecture faite pour la connexion de la tentative, avant l'événement, qui satisfait Q. REG-N1 remplacés par REG-R3a (lecture intercalée : vrai), b (feuille retirée : faux), c (cache périmé : faux), d (concurrence : vrai). Limite D-42 écrite. R-12 reprise.
- I-R2-1 : fait. IDE-02-P06 compare les instantanés `pt_reload_entry` et `pt_reload_failed`, sans exclusions, sous H-RELOAD-SER. Tableau du relecteur : application partielle sans événement, `PeerAdmitted` avant, après : faux ; trace fidèle : vrai (REG-R3-reload-*).
- I-R2-2 : fait. `activation_at` dans `tls_root` et `pair_authorised` ; `pq_target` implique `pair_authorised`. Les faits des traces suivent (IDE-03-E04 déclare la paire qu'il vise).
- m-R2-1 : fait. Quinze définitions propres au décodeur ; `cert_checks_ok(cert,w,sn,wg,q)` et IDE-04-P10 lit l'instantané du commit ; `client_trusted` en si et seulement si ; `at(v)` = 0 pour une référence inconnue.
- m-R2-2 : fait. AUT-03-P10 lie le pair du handshake à `gw(profile_of(t))`.
- SG-7 : révision R-13 ; SPEC-EVENTS reçoit l'argument `connection` et les deux points.

Évaluateur, traces les plus courtes (fidèle : vrai ; mutation : faux), 36 sur 36 : IDE-01-P08, P09, IDE-03-P10, P12, P13, P14 (fidèle, cache périmé, deux connexions concurrentes, état défavorable), IDE-02-P06, IDE-04-P10, IDE-03-P05, AUT-03-P09 (dont référence inconnue), AUT-03-P10 (dont échange commencé avant la pose). Les définitions du décodeur ne sont pas évaluables (propriétés de fonction, sans événement).

Contrôles : check_ide 0 erreur (44 cas invalides) ; check_props 0 erreur (100) ; mutants de check_ide : mutants: 44 killed: 44 survivors: 0 ; lignes de check_props : 11 sur 12 tués, survivant `pred-bind` (optimisation équivalente, déjà vue en ronde 1) ; seul `formal/results/ind-01` rouge.
