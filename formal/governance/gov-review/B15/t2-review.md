# B15 tâche 2, PROP-IDE : relecture indépendante

Objet : `762f027b` et `f9166513`, `formal/properties/prop-ide/`. Lecture seule. Lignes : `prop-ide.yaml` à `f9166513` (ligne du `- id:`).
PROP-FRA lu dans ses versions commitées : `c169f911`, puis `7581be56` (commité pendant cette relecture ; il change le recoupement, voir I-3).

## Verdicts
- **Conformité : ❌.**
- **Qualité : refusée.** Plusieurs énoncés universels sont faux dans un modèle fidèle au contrat.
- **Comptes : Critique 4, Important 14, Mineur 8.**

## Étendue de la lecture
`prop-ide.yaml` (12 205 lignes) lu par extraction script, en plusieurs passes : énoncés, résumés, mutations, profils des 138 fiches ; tables de compromission complètes pour AUT-01-P01 à P19, IDE-02, IDE-03, et sondées ailleurs ; couverture, révisions, ambiguïtés, limites, réexamens, transferts, frontière en entier. Non lus champ par champ : `refutation`, `normative_spec`, `rust`, `tool_symbols`, `static_note` (sondés). `PROP-IDE.md` et `invalid-cases.yaml` : non relus, hors début des cas invalides.

## Critique

### C-1. `AUT-03-P04` (l. 10924) est fausse dès la deuxième lecture, et vraie à vide sans lecture
`∀ t,…,h. Proof(t,accepted)@i ∧ PoseRef@r ∧ HandshakeReadByOrion(t,hv,ri)@h ⇒ r<h<i ∧ newer(hv,rv,k)`.
- Orion interroge le backend toutes les 250 ms (§13 étape 8). Les premières lectures ne sont pas plus récentes que la référence : chaque exécution nominale un peu lente contredit la fiche.
- Une preuve acceptée **sans aucune lecture** la satisfait. La mutation annoncée ne garantit donc rien.

**Correction** : `Proof(t,accepted)@i ∧ PoseRef(t,k,rv)@r ⇒ ∃ hv,ri,h. HandshakeReadByOrion(t,hv,ri)@h ∧ r<h<i ∧ newer(hv,rv,k)`.

### C-2. Les énoncés de retrait, de révocation et de validité jugent à l'instant de l'événement ce que le contrat juge à la lecture
`IDE-01-P06` (l. 446), `IDE-03-P02` (l. 2382), `P03`, `P06`, `P07` (l. 2845), `P14`, `IDE-04-P07` (l. 4496), `P10` (l. 4778).
- Forme : « décision (ou `not_after`) antérieure à l'instant i de l'acceptation, de la signature ou de l'ouverture ⇒ ⊥ ».
- Trace fidèle : la gateway lit son état, la confiance tient ; la décision tombe (ou la date passe) ; puis l'événement a lieu. Au commit, le §11.2 relit « immédiatement avant tout effet durable », puis persiste le plancher avec synchronisation disque avant de signer : la fenêtre est réelle.
- `TrustRevocationDecided` est la décision opérateur, pas la connaissance de la gateway. `events.yaml` dit que son effet passe par `PeerRemoveIssued` et que « l'effet futur d'une révocation est hors modèle ». La fiche emploie l'événement hors de sa définition, et aucune publication n'est exigée.
- `IDE-04-P07` et `P10` comparent à `wall(i)` : même défaut que N-3 de PROP-FRA (tout délai non nul réfute).

**Correction** : énoncer sur l'instantané lu (`GatewayTrustStateRead@l`, `revoked(x,snap)`, horloge lue au point de contrôle). Si l'on veut la version forte, la déclarer comme révision SG-7 et comme écart du contrat.

### C-3. `FIL-01-P09` (l. 5832) est contredite par tout rejeu
`∀ … s,r. SlotReserved(p,t,…)@i ∧ RequestReceived(s,t)@r ⇒ ∃ j. RequestChecksPassed(s,t,ranks_1_11)@j ∧ r<j<i`.
`s` et `r` sont universels. Une seconde présentation de la requête après la réservation donne `r>i`, et `r<j<i` est impossible. Profil déclaré : `ADV-PEER`, `ADV-NET`.
**Correction** : `SlotReserved(p,t,…)@i ⇒ ∃ s,r,j. RequestReceived(s,t)@r ∧ RequestChecksPassed(s,t,ranks_1_11)@j ∧ r<j<i`, avec `p` lié à `s`.

### C-4. Deux énoncés exigent un événement futur ou non garanti
- `IDE-01-P12` (l. 976) : `ChannelAuthenticatedAtOrion(s) ⇒ ∃ ChannelAuthenticatedAtGateway(s)`. Orion authentifie le serveur avant que la gateway ait reçu le certificat client. Sous `ADV-NET` (dernier vol perdu), le préfixe de trace réfute. La fiche ne dit d'ailleurs rien de `gfp`, alors que c'est son objet (la gateway du profil détient la clé).
- `AUT-03-P08` (l. 11270) : `TimerExpired ∧ … ⇒ ∃ NegotiationAttemptFailed@f ∧ i<f`. C'est une vivacité écrite en sûreté : la trace qui s'arrête à l'expiration la réfute. De plus `pr` n'est lié ni à `t` ni au profil : l'échec de n'importe qui la satisfait.

**Correction** : P12, énoncer sur `gfp` (clé détenue par `gw(prof(s))`) ; P08, lier `pr`/tentative à `t` et l'énoncer en progrès sous équité nommée (HYP), ou comme « pas de nouvelle tentative ni d'`Up` sans échec enregistré ».

## Important

### I-1. La requête jointe au commit ou à la confirmation n'est pas celle de la transaction
`IDE-03-P05` (l. 2655), `P06`, `P07`, `IDE-04-P10`, `AUT-02-P03` (l. 9608) : `CommitSigned(p,t,c,…) ∧ RequestAccepted(g,p,s,c1,t,…)`, `c1` libre. Toute acceptation ultérieure du même `t` (réutilisé par un pair malveillant, après redémarrage ou éviction du cache) entre dans l'antécédent : `k<l<i` devient impossible (P05). **Correction** : `c1 = c`.

### I-2. Les conditions de compromission sont dans les tables, pas dans les formules
`honnete(p)` est la seule garde. Or :
- `IDE-01-P13` (l. 1063) déclare `ADV-C-TLS` « non revendiqué », mais `honnete(p)` reste vrai sous la seule clé TLS : le lemme écrit tel quel est faux sous `ADV-C-TLS`.
- `AUT-01-P10` à `P17`, `AUT-02-P08`, `IDE-01-P11`, `P12` excluent `ADV-G-TLS-MLDSA` (ou `ADV-G-TLS`) sans aucun prédicat côté gateway.

Un modélisateur doit reconstituer la garde depuis la prose. **Correction** : prédicats explicites par fiche.

### I-3. Les conventions ne sont pas communes aux deux lots
- **`honnete(p)` a deux définitions.** PROP-IDE : « ML-DSA et TLS pas toutes deux détenues ». PROP-FRA (`7581be56`, `conventions.honnete`) : « ni hôte ni clé ML-DSA à l'adversaire », `ADV-C-MLDSA` et `ADV-IMP-04` exclus. Sous `ADV-C-MLDSA`, p est honnête dans un lot et pas dans l'autre.
- **`RequestSent` n'a pas la même forme** : IDE `(s0,t,m;c0,tgt,ts,req)`, FRA `(s0,t;c,tgt,ts,m,req)`. `ResponseVerifiedByOrion` et `ResponseSigned` diffèrent aussi par `resp` (extension, acceptable). R-01 dit « repris de PROP-FRA ».
- PROP-FRA transmet à PROP-IDE ses `conventions` (X-19 à X-25 : évaluateur, trace par profil). PROP-IDE ne déclare pas `conventions` ; aucune de ses traces n'est évaluée. Une évaluation par trace aurait eu une chance de voir C-1 et C-3 (supposé, non essayé).

**Correction** : adopter `conventions` et les traces au moins pour le noyau (voir « Ensemble utilisable »).

### I-4. L'accord vu d'Orion est incomplet
- Aucune fiche ne dit `ResponseVerifiedByOrion(t) ∧ RequestSent(t) ⇒ ∃ RequestAccepted(g,…,c,t,m;…,req0)`. Une gateway qui signe une réponse pour une requête refusée ou jamais acceptée satisfait tout AUT-01 (la chaîne n'apparaît qu'à la confirmation, par `AUT-02-P05`). C'est le membre « la réponse correspond à la requête ».
- Mode demandé : porté seulement par `FIL-03-P03` (TLA-04, RUST-02) ; transaction : seulement par `FRA-03-P06`. `P15` à `P17` sont conditionnelles à un `RequestSent(s0,t)` qu'elles n'exigent pas. La ligne C08 de couverture ne cite ni l'une ni l'autre : TAM-03/04 ne les prouveront pas.
- `gateway_nonce`, champ signé qui entre dans la dérivation, n'a aucun accord (`P21` ne dit que sa présence dans les octets).

### I-5. Frontière AUT-03 / ETAT-03 : un trou
`ETAT-03` (catalogue l. 282) porte sur le **commit signé**, donc sur l'observation de la **gateway**. La frontière écrit « ETAT-03 conclut que le handshake lu est celui du candidat » et y renvoie le contenu du handshake **lu par Orion**. Personne ne possède « le handshake attendu » d'Orion (§13 étape 8, D-56 : un handshake antérieur ou fait avec l'ancien PSK ne doit pas passer). `common.md` : un manque a un propriétaire nommé.
Pas de contrebande en sens inverse : aucune hypothèse `H-ETAT03-*` n'est importée.
**Correction** : énoncer côté AUT-03 « tout handshake accepté a été fait avec le candidat », sous HYP nommées, ou transmettre explicitement à PROP-ETAT le côté Orion et corriger la description d'ETAT-03.

### I-6. Générations suivantes : unicité non observable, et `P01` suppose une admission par génération
- `IDE-02-P02` (l. 1432) et `P03` ne comparent que des `PeerAdmitted`. Une génération suivante entre par `ClientGenerationCommitted(peer, generation, committed_at)`, sans empreinte. « Génération active et suivante comprises » (et `pending`, ROTATION §7.3) n'est pas énoncé ; seul `P04` (rechargement) et `P05` (démarrage) le voient.
- À l'inverse, `IDE-03-P01` (l. 2281) et `IDE-04-P11` (l. 4872) exigent un `PeerAdmitted(p,fp,cfp(req),…)` pour toute acceptation, donc aussi sous la génération N+1. Si la rotation ne l'émet pas, les deux fiches sont fausses et `IDE-03-E02` les contredit.

### I-7. Profil sans état de confiance
`IDE-03-P10` (l. 3113), `P12` (l. 3300), `P13` exigent `OrionTrustStateRead` sans `has_trust_state(prof)`. Elles sont fausses pour le profil que le §3.3 excepte et que `IDE-01-P10`/`E03` modélisent.

### I-8. `IDE-03-P12` est plus forte que le contrat, sans révision
Elle exige une **relecture** au point `pt_response`. Le §13 étape 7 exige une ancre et une paire « en vigueur à l'instant » ; `events.yaml` (`OrionTrustStateRead`) dit que le texte ne précise pas quel état est lu si le profil change. L'« écart » annoncé au réexamen D-42 n'est pas établi, et aucune révision SG-7 ne liste ce changement d'observable.

### I-9. Autres emplois hors définition
- `IDE-03-P14` (l. 3488) et `E04` passent `gleaf(resp)` (empreinte) comme `generation_retired`.
- `IDE-03-P02`, `P06` : `TrustGenerationRetired(client, gen)` sans pair ; faux avec deux pairs, à borner.
- `IDE-03-P09` énonce un choix local d'Orion avec `ChannelAuthenticatedAtGateway` sur `s` : vraie à vide dès qu'un tiers termine la connexion.
- `AUT-03-P07` (l. 11184) et `P08` : `s0,c,g,j` quantifiés universellement sous la négation. Il suffit d'un `j` quelconque sans commit pour que l'antécédent tienne, même si un commit a été vérifié. **Correction** : `¬(∃ s0,c,g,j. …)` ; `P08` a aussi des variables liées deux fois.

### I-10. Non-vacuité insuffisante
- Énoncés « ⇒ ⊥ » : le `-Enn` ne montre pas la tentative que la propriété interdit. `IDE-01-E02` (l. 1223) a `i<j` : authentification **avant** la révocation, alors que son résumé dit « refusée après ». `IDE-03-P03` cite `E03`, où la révocation suit la requête. Un modèle qui ne permet aucune reconnexion après révocation les rend toutes vraies.
- `AUT-02-E02` (l. 10595) : deux réservations pour un pair alors que la première transaction reçoit encore sa confirmation. Le §11.1 n'admet qu'une transaction `preparing` : il faut retrait puis réadmission, ni nommés ni dans les profils.
- `IDE-02-E01`, `IDE-03-E01` « nominales » exigent en une trace rechargement, rechargement refusé, retrait, ou rotation complète : inexploitables comme `exists-trace`. Les scinder.

### I-11. Mutations qui ne produisent pas le contre-exemple annoncé
- `AUT-01-P08` (l. 8033), « la gateway ne consomme pas le challenge », « sur deux connexions » : la comparaison du challenge refuse la seconde. Il faut deux requêtes sur une même connexion, donc retirer aussi la machine d'états.
- `FIL-03-P01` (l. 6709), « borner à 45 au lieu de refuser » : si l'événement porte la valeur effective, P01 reste vraie (seule `AUT-01-P14` la voit). Contraindre la valeur signée.
- `R-07` affirme que `AUT-01-P19` (l. 9025) « reste établie » sous MUT-02. **Faux** : P19 conclut `tgt0 = ident(g)`. Sous MUT-02, un relais vers g2 fait accepter sur `s≠s0` une requête visant g1. Seule la portée « une gateway » de la fiche le masque.

### I-12. Compromission : ligne 101 traitée à moitié
La ligne 101 demande d'examiner chaque autorité séparément pour IDE-01 à IDE-04. `ADV-CA-TLS` et `ADV-OOB` n'apparaissent nulle part. `CA-PQ` et émetteur ne figurent que pour IDE-03-P10/P11 et IDE-04. `limits` ne déclare pas l'usage hors noyau ni la ligne de catalogue (SR-02, `exit_rule`) ; R-05, `n3` et `obtains` le font partiellement.

### I-13. FIL-02 couverte en partie, sans le dire
Injectivité énoncée pour requête, réponse, certificat client seulement : ni confirmation, ni commit, ni libération dans le tunnel (§8.4), ni certificat gateway (`P06` est ancrée sur la requête). `P04` à `P06` sont ancrées sur un événement d'acceptation sans raison : ce sont des propriétés de fonction. §10 (`info`) n'est que transmis en écart.

### I-14. Porteurs incapables
`FIL-01-P09` est un ordre d'événements du serveur, portée par RUST-05 (comportements indéfinis) et RUST-01 (fonctions) : ni l'un ni l'autre ne le vérifie. Nommer un porteur d'état ou un test d'intégration, ou déclarer le manque avec un propriétaire.

## Mineur
1. `IDE-02-P08` ne lie pas `p` de l'acceptation au pair résolu `pr`.
2. Vraies par construction ou constantes : `IDE-04-P09` (définition de `fpr`), `FIL-02-P07`, `P02`, `AUT-02-P04`, `P11`, `IDE-03-P15`, `IDE-02-P07` (en partie).
3. `limits` RPL-09 : « avec une seule clé il n'obtient pas le challenge » est inexact (un pair malveillant en obtient un, et peut le donner à Orion). La conclusion (pas de présentation possible) tient.
4. `AUT-01-E02` cite `ADV-G-MLDSA`, inutile au relais.
5. Réexamen D-47 : `AMB-89` n'est pas « les deux attentes du commit » ; c'est la population des 79 dispositions, dont `A-V4-17` (le délai de 5 s). Citer `A-V4-17`, dont la relation `absent` tombe.
6. Écart (c) : « borné à un profil sans domaine de confiance » est faux (voir plus bas).
7. `IDE-04-E03` n'exige pas que le certificat présenté soit forgé avec la clé divulguée.
8. Validateur : ni le sens ni les citations ne sont contrôlés (attendu, mais à dire : voir mes mutants).

## Points demandés

### a. Les 112 propriétés sont-elles utilisables telles quelles par TAM-02 à TAM-05 ?
**Non.** TAM-05 n'est porteur d'aucune fiche (il n'est concerné que par PROP-FRA). Et il faut d'abord corriger C-1 à C-4, I-1, I-2.

Doublons :
- `AUT-01-P01` à `P07` : un seul accord découpé ; chacune peut choisir un `RequestSent` différent (sans effet si `t` est frais). Un lemme unique vaut mieux.
- `AUT-01-P09` = `P05` + `FRA-02-P04`. `P19` est impliquée par `P01` à `P09`. `P08` = `FRA-02-P07` (restreinte).
- `AUT-01-P20`/`P21` = `FIL-02-P04`/`P05` champ par champ.
- `AUT-01-P10`+`P18` = `FRA-03-P01` ; `AUT-02-P01`+`P02` = `FRA-03-P02` ; `AUT-02-P08`+`P09` = `FRA-03-P04`.
- `AUT-02-P04`/`P11` ⊂ `FIL-02-P01` ; `IDE-01-P11` ≈ `AUT-02-P08` ; `IDE-04-P11` ⊂ `IDE-04-P05` + `IDE-03-P01`.

Noyau à retenir :
- **TAM-02** : `IDE-02-P01`, `P07`, `P08`, `P09` ; `IDE-03-P01`, `P05` ; `IDE-04-P05` ; `IDE-01-P11`.
- **TAM-03** : `AUT-01-E01`, `E02`, et un accord nominal.
- **TAM-04** : un accord injectif gateway (P01 à P09 fusionnées), un accord Orion (P10 à P18 fusionnées, plus I-4), `AUT-02-P01`, `P02`, `P03`, `P08`, `P09`, `P10`.
- Les prédicats de fonction (FIL, IDE-04-P01 à P09) restent à RUST-01/05 ; aucun lemme symbolique à en tirer (leurs mutations ne produisent rien en symbolique, faute de clé `CA-PQ` dans les profils).

### b. AUT-01 : paramètres, sens, compromissions, RPL-09
- Requête (gateway sur Orion) : transaction, challenge, mode, matériel, clé WireGuard cliente, cible (clé, nom, empreinte PQ), certificat client, horodatage : couverts. `client_nonce` : seulement par les octets (`P20`).
- Réponse (Orion sur gateway) : signataire, mode, clés, ciphertext, délais, challenge : couverts. Manquent `gateway_nonce`, et l'acceptation de la requête (I-4).
- Compromissions : les sept divulgations figurent ; la lecture est juste en prose, absente des formules côté gateway (I-2). `ADV-C-TLS-MLDSA` non revendiqué sur la requête : correct.
- **RPL-09 : correctement énoncé** comme limite (deux clés TLS, accord applicatif complet, pas de liaison au canal, profil composé manquant déclaré). Réserves : mineur 3, et l'affirmation de R-07 sur P19 (I-11).

### c. AUT-03 / ETAT-03
Pas de contrebande ; un trou (I-5).

### d. Profils hors noyau (`IDE-04-P11`, `IDE-03-P10`)
Acceptable au titre de la règle de sortie : profils du registre, nommés, aucun ajout au noyau. Déclaration **incomplète** au regard de SR-02 (I-12). Les profils de fiche ne contiennent pas la capacité qui forge (contrainte X-18) : le texte `obtains` doit être suivi par le modélisateur. `IDE-03-P10` sous `ADV-CA-PQ` est revendiquée « tant que l'adversaire ne pilote pas l'état » : condition à mettre dans la formule, puisque la même clé signe les transitions.

### e. Réexamens
| Entrée | Verdict |
| --- | --- |
| D-12 | **Correct** sur le texte (§3.3, §3.4, §11.2 étape 4). Les fiches porteuses sont sur-fortes (C-2) ou mal jointes (I-1). |
| D-42 | **Partiel** : paire visée et appariement corrects ; la relecture à la vérification n'est pas dans le contrat (I-8). |
| D-55 | **Correct** (`IDE-01-P08`, `P09`, §3.3). |
| D-55-contrat | **Correct** pour IDE-01 ; oublié dans IDE-03 (I-7). La mention `static_psk`/NV-02 est sans rapport avec ce profil. |
| D-47 | **Correct sur le fond** (§4.5), libellé AMB-89 inexact (mineur 5) ; `P07`/`P08` défectueuses (C-4, I-9). |
| D-56 | **Correct** (§11.2, §13 étape 8). `P03` impose `pose < référence` : pour un pair recréé la référence naît à la pose elle-même ; `P04` est fausse (C-1). |

### f. Trace la plus courte sous les profils
Faite pour AUT-01, AUT-02, IDE-02, IDE-03 (toutes les fiches), et pour IDE-01, FIL, AUT-03, IDE-04. Résultats : C-1 à C-4, I-1, I-2, I-6, I-7, I-9. Aucun contre-exemple trouvé, hors ces constats, pour AUT-01-P01 à P07, P10 à P18, AUT-02-P05 à P07, P12, IDE-02-P01, P04 à P09, IDE-03-P04, P08, P11. `AUT-01-P08` : sans `honnete`, elle tombe si un pair malveillant apprend `t` en terminant la connexion d'Orion (`ADV-G-TLS` + `ADV-PEER`, cumul non déclaré) ; exiger le même `req`.

### g. Écarts contrat / code
- **(a) Confirmé.** §8 (« toujours 32 octets, sans longueur ») contre `crates/aether/src/key_negotiation/authentication.rs:22` (certificat), `:39-40` et `:53` (requête), `:67-68` et `:73` (réponse), et l'engagement signé en texte ; `append_bytes` préfixe la longueur. §10.2 `K_O:32 || K_H:32` contre `derivation.rs:45-70` (texte, longueur `u16`). Le chemin n'est pas dans `aether-key-negotiation`.
- **(b) Confirmé.** `messages.rs:70-88` : aucune borne de 825 jours (appliquée à l'émission, `heliosd` `identity.rs:662`, `candidate.rs:159`). Le code refuse aussi `not_after <= not_before`, plus strict que `<=` du §3.4.
- **(c) Confirmé, portée sous-estimée.** `messages.rs:354-360` prend la branche auto-signée dès `issuer == subject`, quelles que soient les ancres de `target` ; même chose à l'épinglage, `orion-core/src/config.rs:371-374`, même avec un bloc de confiance. La seule borne est l'égalité avec la feuille visée (`messages.rs:387-392`). Que l'état de confiance ne puisse jamais contenir une feuille auto-signée n'est pas vérifié : ne pas écrire « borné à un profil sans domaine de confiance ». Contraire au §3.4.
- **(d)** Non examiné (coordinateur).

## Décisions SG-7
| Révision | Décision |
| --- | --- |
| R-01 | **Refusée en partie** : ajouts de `resp`, connexion, challenge, gateway approuvés ; forme de `RequestSent` divergente de PROP-FRA refusée (I-3). |
| R-02 | **Approuvée** pour l'origine d'`AdversaryMessageInjected`, le sens de `RequestChecksPassed` et la liste des étages ; l'énoncé FIL-01-P09 qui l'emploie est refusé (C-3). |
| R-03 | **Refusée** : définition différente de PROP-FRA, garde insuffisante (I-2, I-3). |
| R-04 | **Approuvée**, sous réserve de la déclaration en `limits` (I-12). |
| R-05 | **Refusée en partie** : traitement `CA-PQ`/émetteur approuvé ; `CA-TLS`, `OOB` et SR-02 manquent (I-12). |
| R-06 | **Approuvée** (contrat d'abord ; vérifié, écart (a)). |
| R-07 | **Refusée** : attendu faux pour `AUT-01-P19` (I-11). Le reste de l'attendu (P09 et FRA-02-P04) est approuvé. |
| R-08 | **Refusée en partie** : séparation état / fonction approuvée, porteurs refusés (I-14). |
| Non listées | Relecture Orion au point `pt_response` (I-8) : refusée. Jugement à l'instant de l'événement plutôt qu'à la lecture (C-2) : refusé. |

## Trois lemmes esquissés
- `AUT-01-P09` : `All … RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i & Honest(p) ==> Ex … #j. RequestSent(…)@j & j<i & tgt0 = ident(g)`. Écrivable ; question : quel `Honest` (I-3).
- `AUT-01-P10` : écrivable, mais il faut inventer la garde « gateway non doublement compromise » (I-2).
- `IDE-03-P07` : écrivable, et contredit par la trace lecture, révocation, signature (C-2).

## Validateur et échantillons
- `check_ide.py` à `7581be56` (clone jetable) : `errors: 0`, 112 + 26, 26 cas invalides ; notes de dérive de `prop-fra`.
- 11 mutations à moi : 8 tuées (événement retiré, atteignabilité hors sujet, porteur sans obligation, couverture fausse, arité, ligne d'ancre fausse, `honnete` retiré, profil hors noyau en fiche) ; 3 survivantes (citation inventée, énoncé vidé en gardant les événements, mutation sans rapport). Aucune affirmation « contrôlé » prise en défaut.
- Ancres Rust : les 33 ancres distinctes relues sur la ligne, toutes présentes.
- Citations : les 138 `normative_spec.clause` non préfixées « paraphrase » se retrouvent dans leur document.
- Copie jetable `review-mut/` supprimée.

## Non vérifié
- Aucun modèle, test Rust, `check-all.sh`, ni les 29 mutants du producteur.
- Ambiguïtés autres qu'AMB-89 : non confrontées à `gate.yaml`. Modes `static_psk` (NV-01, NV-02) : sondés.
- ROTATION-CERTIFICATS lu par extraits (§3.4, §7.3).
- Écart (d), exclu par la consigne.
