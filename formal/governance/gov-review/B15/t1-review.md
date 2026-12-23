# B15 tâche 1, PROP-FRA : relecture indépendante

Objet : `fad50345` (base `f9555c87`), `formal/properties/prop-fra/`. Lecture seule.

## Verdicts
- **Conformité : ❌** (clauses de FRA-02 portées incomplètement, fiches inexploitables en l'état pour le pilote, événements employés hors définition).
- **Qualité : avec réserves** (structure, couverture textuelle, ancres et validateur solides ; corrections à faire avant TAM-FRA-02).
- **Comptes : Critique 0, Important 7, Mineur 9.**

Références : `yaml` = `prop-fra.yaml`, désigné par identifiant de fiche.

## Important

### I-1. Le challenge `c` des faits gateway n'est pas défini ; FRA-02 laisse passer un rejeu (`yaml` en-tête, R-02, FRA-02-P02/P03/P07, RPL-07)
La convention « (t,c) portés par l'objet reçu » ne vise que les trois faits de vérification. Pour `RequestAccepted`, rien ne dit si `c` est le challenge de la connexion (`challenge_id`) ou celui de la requête signée. Sous la mutation « la gateway ne compare plus » :
- `c` = connexion : une requête retenue ou enregistrée, **jamais acceptée**, présentée sur une autre connexion et acceptée, laisse P01, P02, P03, P05 et P06 vraies, et P07 aussi (il faut deux acceptations). Seule `FRA-04-P04` la voit, et `TAM-FRA-02` ne la porte pas. RPL-07 le montre : il n'est exclu que par FRA-04-P04.
- `c` = requête : P02 et P03 sont contredites, et les attendus « P02 reste établie » (P07) changent.

La clause « inutilisable sur une autre connexion » (FRA-02 C03) n'est donc pas portée par les fiches FRA-02 dans la première lecture, et un modélisateur doit reposer la question.
**Correction** : deux arguments distincts (`c_conn`, `req.server_challenge`), et un énoncé FRA-02 : `RequestAccepted(…;req) ⇒ ChallengeIssued(g,s,req.challenge,…)` antérieur.

### I-2. La capacité qui permet de présenter un rejeu n'est déclarée nulle part (RPL-01 à 07 et 10 à 12, FRA-02-P01/P02/P07, E02, FRA-04-E02, FRA-03-P03/P05/P06)
`HYP-01` lie la livraison à la connexion tant que les clés TLS tiennent, et `CAP-NET-07` (`adversary.yaml:1129-1135`) n'accorde **pas** l'injection de données authentifiées sur un canal honnête. Présenter une requête sur une connexion de ce pair exige la clé TLS du client (ou un pair corrompu), et en connaître le texte signé exige en plus de l'avoir lu (gateway corrompue, clé TLS gateway en intercepteur, ou pair corrompu). « Divulgation : aucune » est donc faux, et les fiches ne citent aucun profil (le texte de HYP-07 renvoie aux « profils cités par la fiche »).
Effet sur le pilote :
- avec un Orion honnête et un canal protégé, `MUT-01` ne donne pas deux acceptations (une seule requête arrive) et la mutation de P07 est masquée ;
- `FRA-02-E02` et `FRA-04-E02` sont inatteignables, ou le modélisateur choisit seul la capacité.

De même P05/P06 demandent `ADV-G-TLS` en plus de la clé ML-DSA gateway pour livrer le faux objet à Orion ; « sous la clé de signature divulguée » ne suffit pas. P03 demande `ADV-C-TLS` en plus de ML-DSA.
**Correction** : un profil par fiche et par cas `RPL` (`ADV-C-TLS`, `ADV-PEER`, etc.), et dire comment l'adversaire obtient `req`.

### I-3. MUT-02 : « seulement sous un relais avec les deux clés TLS » est faux (FRA-02-P04, R-03, RPL-08, `limits`, rapport écart 2)
Juste : retirer `assert_addressed_to` ne contredit pas P03 (le challenge reste local à la connexion). P03 ne tombe que si le challenge devient partagé, ce qui est la mutation custom de P03. `mutation-lot.yaml` (MUT-02, `expected_negative`) est bien à corriger. Le relais décrit est valide.
Faux : ce n'est pas la seule trace. P04 est universelle, sans HYP-02 ni client honnête :
1. un pair admis malveillant (`ADV-PEER`), avec ses propres clés, signe sur le challenge de g2 une requête qui désigne g1 ;
2. sans aucun adversaire, dès que la rotation est modélisée : §13 étape 7 fait viser à un Orion honnête la feuille PQ suivante ou périmée, puis réessayer sur `rejected`. La gateway mutée l'accepte, donc `tgt ≠ ident(g)`.

Dire au pilote « sans ce profil la mutation passe inaperçue » est donc inexact. La trace relais reste la seule qui montre un tort fait à un client honnête contre son intention ; il faut le dire ainsi. De plus P04 ne cite que `E01` (honnête) : aucune atteignabilité du profil relais.
**Correction** : attendu MUT-02 = P04 contredite (trace la plus simple : pair malveillant ; trace de sécurité : relais) ; corriger R-03 et la note de RPL-08 (« seul cas ») ; ajouter un `-Enn` relais.

### I-4. `RequestChecksPassed` employé hors de sa définition (FRA-04-P02, FRA-04-E01)
`events.yaml` : « les contrôles de rang 1 à 11 ont réussi ». P02 écrit `RequestChecksPassed(s,t,freshness)` possible **ssi** `ts≠0 ∧ |now-ts|≤30` : avec le sens de l'événement, la réciproque est fausse (cible, signature, cache, etc.). C'est un changement d'observable non listé en révision (SG-1, SG-7). La définition porte aussi l'ancien ordre (consommation au rang 12), périmée depuis B61 : à signaler à l'hôte.
**Correction** : énoncer P02 sur la fonction `assert_fresh`/`validate` (nature Fonctions, sans événement de succès), ou « non refusée au stade horodatage » ; `RequestChecksPassed ⇒ formule` dans un seul sens.

### I-5. « Consommé avant tout contrôle » n'est porté par aucun énoncé (§6.1 règles 5 et 7, §13 rang 1, D-10)
`limits` affirme que D-10 est relu par FRA-02-P01, P06 et R-06. Or P01 borne le nombre de consommations et P06 place la consommation avant l'acceptation. Une gateway qui consomme au rang 12 (l'ancien texte), atomiquement, satisfait les 25 propriétés. P06 omet aussi « l'atomicité » et « distinguer la fin refusée », demandées par `MODEL-SEMANTICS.md:84`.
**Correction** : ajouter `FRA-02-P08` : tout `RequestChecksPassed` ou `RequestRejected` postérieur au rang 1 d'une requête reçue sur `s` est précédé de `ChallengeConsumed(s,c,t)` (ou du refus de rang 1 lui-même), avec son `-Enn` de refus après consommation et sa mutation « consommer au rang 12 ».

### I-6. Atteignabilités de rejeu mal formées (FRA-02-E02, FRA-01-E02, FRA-01-E03)
- `AdversaryMessageInjected(channel, message_kind, origin_session)` : le troisième argument est l'**origine**. FRA-01-E02 et E03 l'emploient comme connexion de destination ; FRA-02-E02 comme origine.
- FRA-02-E02 ne relie pas le refus à la requête rejouée : `RequestRejected(s',…)` sans `t`, donc n'importe quel refus sur une autre connexion satisfait l'énoncé. **Correction** : `RequestReceived(s',t)@r` avec `s'≠s`, puis le refus sur `s'`.
- FRA-01-E02 : l'injection n'a pas d'instant ; la « tentative après expiration » (`o <` injection) n'est pas énoncée.

### I-7. Preuve Rust citée qui n'atteint pas la gateway (fiches FRA-01-P02, FRA-02-P02, P03, P07, FRA-04-P04)
`a_challenge_cannot_be_replayed_on_another_connection` (`tests/transport.rs:223-259`) appelle `negotiate`, qui refuse **localement** un challenge différent (`client.rs:258-262`) par `TransportError::Protocol` avant toute écriture. Le test attend justement `Protocol` (un refus gateway serait `rejected`). La requête rejouée n'est jamais envoyée.
**Correction** : retirer ce test des `tests` des cinq fiches (ou le dire vacuel côté gateway) ; fiche à ouvrir par l'hôte (écrire la trame avec `write_frame`, comme `connection_lifecycle.rs:348`). Le catalogue et l'exemple PROP-SCHEMA citent le même test.

## Mineur
1. Variables libres ou non quantifiées : `o` (FRA-02-E03, FRA-04-E01, E02), `s,t,code,why` (FRA-04-P02) ; `m` libre partout dans les `-Enn` (voulu, à dire une fois).
2. R-02 inexact : `boot_id` est déjà dans `ChallengeIssued` ; `ResponseSigned` n'ajoute pas la connexion annoncée ; `client_nonce` et `candidate_id_model` de `RequestSent` disparaissent sans mention.
3. FRA-03-P03 : la réfutation parle d'une « génération qui n'est plus la sienne » ; l'énoncé demande seulement la génération réservée, pas qu'elle soit courante (ETAT-01).
4. `normative_spec.clause` présenté comme citation mais paraphrasé dans une vingtaine de fiches sur 38 (ex. « Orion accepte le commit seulement pour sa transaction courante », introuvable au contrat). Marquer la paraphrase ou citer mot à mot.
5. Non-vacuité faible : FRA-01-E03 n'impose pas de seconde `challenge_request` (antécédent utile de P03) ; FRA-01-E05 n'énonce ni la demande répétée ni la trame partielle annoncées.
6. AMB-92 : l'origine des 45 s reste ouverte ; la lecture « émission » doit être justifiée par R-G2, pas seulement par la mesurabilité.
7. RPL-17 : `RollbackTriggered` n'a pas de sens pour une réponse ou un commit reçus par Orion.
8. Validateur : ne compare pas l'arité des événements à `events.yaml` (ce contrôle aurait aidé sur I-4/I-6 et mineur 2) ni les citations du contrat.
9. Écart supplémentaire non relevé : `server.rs:509-520` répond `protocol` à une requête mal formée, alors que §13 dit « tout échec produit un unique `rejected` » (§5.3 réserve `protocol` à « avant toute authentification »). À ficher.

## Points demandés
- **a. Numérotation : confirmée.** `MODEL-SEMANTICS.md:79-85` donne P01 à P06 et E01 ; P02 et P03 portent bien les symboles hérités (`semantics.yaml:3520`, `PROP-SCHEMA.md:96-100`). P07, E02, E03 sont des ajouts légitimes. Réserve : P06 plus faible que la ligne 84 (I-5).
- **b. R-02 :** les ajouts `g`, `tgt`, `ts`, `req`, `c` sont nécessaires et ne changent pas le sens. La convention (t,c) « de l'objet reçu » est juste dans le modèle nominal et utile aux mutations, mais elle redéfinit `transaction_id`/`challenge_id` sans les distinguer de l'attendu et ne dit rien des faits gateway (I-1). Autres emplois hors définition : I-4, I-6.
- **c. MUT-02 :** « P04 et non P03 » confirmé ; « seulement sous relais » réfuté (I-3).
- **d. Ordre du §13 : confirmé.** Contrat l. 2423-2439. Code : forme (`server.rs:509`, rang 2), clé WireGuard (`server.rs:525`, rang 5), puis `protocol.rs:56` (forme), `:65` (cible, 4), `:122` (clé WG, 5), `:148` (plancher, 6), `:172` `verify_against` où `messages.rs:273` fait la fraîcheur (3) avant certificat et signature. Fraîcheur avant cryptographie : respectée. Seuls le motif journalisé et l'ordre diffèrent.
- **e. AMB-92 : confirmé pour L1/L2.** Le rang 1 consomme avant tout contrôle (§6.1 règle 5, l. 2423-2425) : la fenêtre rang 3 à rang 12 n'existe plus. L3 (origine) reste (mineur 6). `events.yaml`, `state.yaml`, `LIN-01` portent encore l'ancienne forme.
- **f. RPL-09 : correct, pas d'échec d'authentification caché.** La requête est signée par Orion sur le challenge de la connexion d'arrivée et nomme la gateway ; l'accord applicatif (gateway, `t`, `c`, mode, clés) tient. Seul le canal TLS diffère, et le contrat ne revendique pas de liaison au canal. Exige les deux clés TLS ; la clé WireGuard intacte empêche le relais d'utiliser le tunnel. La transmission à PROP-IDE doit y devenir un énoncé ou une limite explicite : je ne l'ai pas vérifié (dossier ignoré).

## Décisions SG-7
| Révision | Décision |
| --- | --- |
| R-01 | Approuvée, sous réserve de I-5 (P06). |
| R-02 | **Refusée en l'état** : définir `c` des faits gateway (I-1), corriger la liste (mineur 2). Les ajouts d'arguments eux-mêmes sont acceptés. |
| R-03 | **Refusée en l'état** : l'observable est approuvé, la condition de compromission est fausse (I-3). |
| R-04 | Approuvée. |
| R-05 | Approuvée (P04 suppose `ADV-C-MLDSA` exclu, déjà déclaré). |
| R-06 | Approuvée. |
| Non listées | `RequestChecksPassed` pour la seule fraîcheur : refusée (I-4). Troisième argument d'`AdversaryMessageInjected` comme destination : refusée (I-6). |

## Trois lemmes esquissés
- FRA-02-P02 : `All … #i #j. RequestAccepted(g,p,s,c,t,m)@i & RequestAccepted(g,p2,s2,c,t2,m2)@j ==> #i=#j & s=s2 & t=t2`. Écrivable ; question bloquante : quel `c` (I-1), et quelle règle permet la seconde livraison (I-2).
- FRA-03-P01 : existence de `ResponseSigned(t,…,g,c)` avant, et injectivité sur `(t,c,g)`. Écrivable ; `g` (clé de vérification ou gateway visée) n'est pas défini.
- FRA-04-P04 : `Accepted(…,req)@i ==> Ex ChallengeIssued@j, RequestSent(…,req)@k. j<k & k<i`. Écrivable sans question, sous client honnête.

## Validateur et échantillons
- `check_props.py` : `errors: 0`, 55 cas invalides.
- 8 mutations à moi, dans une copie ensuite supprimée : 2 tuées (mutation hors obligation, clause déclarée non couverte), 6 survivantes (énoncé trivialisé, mauvais cas RPL, énoncé de rejeu inversé, porteur pilote retiré, arité, citation du contrat). Les six survivantes relèvent de limites annoncées ou de l’absence de règle ; aucune affirmation « contrôlé » du rapport n'a été prise en défaut.
- Ancres Rust : les 18 ancres distinctes relues sur la ligne à `f9555c87`, toutes pertinentes. Citations contractuelles des 38 fiches comparées mot à mot (mineur 4).

## Non vérifié
- Aucun modèle, test Rust, `check-all.sh`, ni les 63 mutants du producteur.
- Familles de porteurs et lecture de `CORRECTIONS.md` : sondées, pas revues une à une (D-10 seul suivi à fond).
- Coïncidence des énoncés avec `spec-state` et `interfaces.yaml`.
- Contrat lu aux §4.5, §5.3, §6, §7.1-7.4, §8.2-8.4, §11.2, §12.5, §13, §17.2 seulement.
- `prop-ide/` (ignoré, comme demandé).
