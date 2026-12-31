# PROP-ETAT : transactions et persistance (B16)

## Objet

Propriétés élémentaires et traces nominales des obligations ETAT-01 à ETAT-09.
Le registre [prop-etat.yaml](prop-etat.yaml) fait foi ; les tableaux ci-dessous
en sont générés par `check_etat.py --write`.

Aucun modèle n'est exécuté et aucune fiche ne porte de verdict : les énoncés ont
été jugés par lecture.

## Couverture

<!-- BEGIN:couverture -->
| Obligation | Objectif | Fiches |
| --- | --- | --- |
| ETAT-01 | Une seule transaction possède le slot du pair et aucune écriture ne réutilise un jeton. | ETAT-01-P01, ETAT-01-P02, ETAT-01-P03, ETAT-01-P04, ETAT-01-E01, ETAT-01-E02, ETAT-01-E03 |
| ETAT-02 | La réponse n’annonce le candidat qu’après sa pose côté gateway. | ETAT-02-P01, ETAT-02-P02, ETAT-02-P03, ETAT-02-E01, ETAT-02-E02 |
| ETAT-03 | Un commit signé implique une confirmation valide et une observation établissant un handshake du pair avec le candidat de la transaction courante. | ETAT-03-P01, ETAT-03-P02, ETAT-03-P03, ETAT-03-P04, ETAT-03-E01, ETAT-03-E02 |
| ETAT-04 | Le plancher requis est durable avant la signature du commit. | ETAT-04-P01, ETAT-04-P02, ETAT-04-P03, ETAT-04-P04, ETAT-04-E01, ETAT-04-E02, ETAT-04-E03, ETAT-04-P05, ETAT-04-E04, ETAT-04-E05 |
| ETAT-05 | Avant le point de non-retour, un échec restaure ou vide le slot selon l’état de départ et la génération. | ETAT-05-P01, ETAT-05-P02, ETAT-05-P03, ETAT-05-P04, ETAT-05-P05, ETAT-05-P06, ETAT-05-P07, ETAT-05-E01, ETAT-05-E02, ETAT-05-E03, ETAT-05-E04, ETAT-05-P08, ETAT-05-P09, ETAT-05-E05 |
| ETAT-06 | Après la signature du commit, aucun rollback. | ETAT-06-P01, ETAT-06-P02, ETAT-06-E01, ETAT-06-E02, ETAT-06-P03, ETAT-06-E03 |
| ETAT-07 | Aucune opération obsolète ne restaure un pair retiré, son ancien PSK ou un état moins protecteur. | ETAT-07-P01, ETAT-07-P02, ETAT-07-P03, ETAT-07-P04, ETAT-07-P05, ETAT-07-P06, ETAT-07-E01, ETAT-07-E02, ETAT-07-E03, ETAT-07-E04, ETAT-07-E05, ETAT-07-P07, ETAT-07-E06 |
| ETAT-08 | Le redémarrage nettoie les slots négociés, restaure la configuration statique et conserve le plancher durable, sauf abaissement local explicite. | ETAT-08-P01, ETAT-08-P02, ETAT-08-P03, ETAT-08-P04, ETAT-08-P05, ETAT-08-E01, ETAT-08-E02 |
| ETAT-09 | Les deux côtés refusent la baisse réseau du mode ; Orion conserve le plancher d’un profil Helios et refuse sa conversion en classic. | ETAT-09-P01, ETAT-09-P02, ETAT-09-P03, ETAT-09-P04, ETAT-09-E01, ETAT-09-E02, ETAT-09-E03 |
<!-- END:couverture -->

## Propriétés

<!-- BEGIN:proprietes -->
### ETAT-01

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-01-P01 | elementary | Deux réservations d’un même pair sont toujours séparées par la fin de la première ; le test du slot et la réservation sont un seul pas. | ∀ p,t1,t2,i,k. SlotReserved(p,t1;…)@i ∧ SlotReserved(p,t2;…)@k ∧ i<k ⇒ ∃ j∈(i,k). fin(p,t1)@j, fin(p,t) étant SlotCommittedLogically(p,t;…), SlotRestoredLogically(p,t;…), SlotRevoked(p;…) ou un redémarrage (GatewaySlotsClearedAtStartup). |
| ETAT-01-P02 | elementary | Une transaction qui n’est plus propriétaire ne pose plus, ne signe plus et ne restaure plus. | ∀ p,t,g,i. (InstallCallIssued(p,t,_,g)@i ∨ CommitSigned(p,t,_,g,_)@i) ⇒ proprietaire(p,i) = t ∧ g = g(t) ; RestoreCallIssued(p,t,_)@i ⇒ proprietaire(p,i) = t ; proprietaire(p,i) étant le t du dernier SlotReserved(p,t;…) avant i sans fin(p,t) depuis, et g(t) sa generation_after ; fin(p,t) étant SlotCommittedLogically(p,t;…), SlotRestoredLogically(p,t;…), SlotRevoked(p;…) ou un redémarrage (GatewaySlotsClearedAtStartup). |
| ETAT-01-P03 | elementary | La génération d’un pair croît strictement à chaque mutation de son slot. | ∀ p,i,k. mutation(p;a1)@i ∧ mutation(p;a2)@k ∧ i<k ∧ aucun redémarrage (GatewaySlotsClearedAtStartup) entre i et k ⇒ a1 < a2, hors révocation au compteur épuisé (a2 = a1 = MAX) ; mutation(p;a) étant SlotReserved, SlotCommittedLogically, SlotRestoredLogically, SlotClearedLogically ou SlotRevoked de p, de generation_after a. |
| ETAT-01-P04 | elementary | Aucun commit n’est signé à une génération réservée qui n’a plus de successeur, ni après l’épuisement. | ∀ p,g,i. CommitSigned(p,_,_,g,_)@i ⇒ g < MAX ; et ∀ k>i sans redémarrage, GenerationCounterExhausted(p,_)@i ⇒ ¬SlotReserved(p,…)@k ∧ ¬CommitSigned(p,…)@k. |
| ETAT-01-E01 | reachability | Une réservation aboutit à un commit. | ∃ p,t. SlotReserved(p,t;…) puis InstallCallIssued(p,t,…), CommitSigned(p,t,…) et SlotCommittedLogically(p,t;…). |
| ETAT-01-E02 | reachability | Une restauration est demandée par le propriétaire courant. | ∃ p,t. SlotReserved(p,t;…) puis RollbackTriggered(p,t,…) puis RestoreCallIssued(p,t,_). |
| ETAT-01-E03 | reachability | L’épuisement du compteur est atteint dans le modèle. | ∃ p,g. GenerationCounterExhausted(p,g). |

### ETAT-02

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-02-P01 | elementary | La réponse part après l’acquittement de la pose puis la lecture de la référence. | ∀ p,t,c,i. ResponseSent(c,t)@i ⇒ ∃ j<k<i. InstallAcknowledged(p,t,succès)@j ∧ ReferenceObservationRead(p,t,_,_)@k. |
| ETAT-02-P02 | elementary | Quand la réponse part, le candidat est effectif au plan de données, sauf remplacement écrit au contrat. | ∀ p,t,c,i. ResponseSent(c,t)@i ∧ ni PeerRemovedFromDataPlane(p,_), ni SlotRevoked(p,…), ni psk_operateur(p) entre la pose et i ⇒ ∃ j<i. InstallEffectApplied(p,candidat(t),complet)@j, sans RestoreEffectApplied ni SlotClearEffectApplied de p entre j et i ; psk_operateur étant un PSK neuf de l’opérateur publié (§11.1 point 4, fait de modèle proposé). |
| ETAT-02-P03 | elementary | Sur la cible, un acquittement de succès suit un effet complet au plan de données. | ∀ p,t,i. InstallAcknowledged(p,t,succès)@i ⇒ ∃ j<i. InstallCallIssued(p,t,k,_) ∧ InstallEffectApplied(p,k,complet)@j. |
| ETAT-02-E01 | reachability | Pose, acquittement, référence puis réponse. | ∃ p,t. InstallCallIssued(p,t,k,_), InstallEffectApplied(p,k,complet), InstallAcknowledged(p,t,succès), ReferenceObservationRead(p,t,_,_) puis ResponseSent(_,t). |
| ETAT-02-E02 | reachability | L’effet a lieu et l’appel rend une erreur. | ∃ p,t. InstallEffectApplied(p,candidat(t),_) puis InstallAcknowledged(p,t,erreur) ou TransactionTaskCancelled(t), puis RestoreCallIssued(p,t,_), sans ResponseSent(_,t). |

### ETAT-03

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-03-P01 | elementary | Aucun commit sans confirmation acceptée du même pair, de la même transaction, du même challenge et de la même génération. | ∀ p,t,c,g,m,i. CommitSigned(p,t,c,g,m)@i ⇒ ∃ j<i. ConfirmationAccepted(p,t,c,g)@j. |
| ETAT-03-P02 | elementary | La référence est lue après l’acquittement de la pose, et le commit suit une preuve évaluée contre elle. | ∀ p,t,i. CommitSigned(p,t,…)@i ⇒ ∃ a,h,j. a<h<j<i ∧ InstallAcknowledged(p,t,succès)@a ∧ ReferenceObservationRead(p,t,r,_)@h ∧ HandshakeProofEvaluated(p,t,r,o,réussie)@j. |
| ETAT-03-P03 | elementary | Seule une valeur brute non nulle et strictement postérieure à une référence connue vaut preuve. | ∀ p,t,r,o,j. HandshakeProofEvaluated(p,t,r,o,réussie)@j ⇒ r ≠ inconnue ∧ o ≠ aucun ∧ (r = aucun ∨ o > r) ; et CommitSigned(p,t,…) n’a lieu que précédé d’une telle évaluation. |
| ETAT-03-P04 | elementary | Un handshake a réellement été complété avec le candidat de la transaction qui commite. | ∀ p,t,i. CommitSigned(p,t,…)@i ⇒ ∃ a,h. a<h<i ∧ InstallEffectApplied(p,candidat(t),_)@a ∧ HandshakeCompleted(_,p,_)@h ∧ psk_du_handshake(p,h) = candidat(t) ; psk_du_handshake, le PSK choisi au début de l’échange, étant un fait de modèle proposé. |
| ETAT-03-E01 | reachability | La preuve de handshake aboutit à un commit. | ∃ p,t. InstallEffectApplied(p,candidat(t),_) puis HandshakeCompleted(_,p,_), HandshakeProofEvaluated(p,t,_,_,réussie) et CommitSigned(p,t,…). |
| ETAT-03-E02 | reachability | Une confirmation authentique sans handshake n’obtient pas de commit. | ∃ p,t. ConfirmationAccepted(p,t,…) puis HandshakeProofEvaluated(p,t,_,_,échouée), sans aucun CommitSigned(p,t,…) ensuite. |

### ETAT-04

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-04-P01 | elementary | Au moment de la signature, le plancher durable du pair est au moins le mode signé. | ∀ p,t,m,i. CommitSigned(p,t,_,_,m)@i ∧ intact(p,i) ⇒ plancher_durable(p,i) ≥ m ; plancher_durable(p,i) étant la dernière valeur fixée avant i par un chargement au démarrage (PersistedFloorLoaded), une admission (PeerAdmitted, floor_mode) ou une écriture rendue durable pour les pannes du périmètre (FloorDurabilityEffective) ; intact(p,k) : depuis le dernier chargement au démarrage ou la dernière admission de p qui précède la signature, et jusqu’à k, ni FloorLoweredLocally(p,_), ni SnapshotRestored, ni ecrase(p) (révocation écrite sans verrou, §11.2), ni releve_fichier(p) (plancher relevé à la main dans le fichier et adopté par rechargement) ; ecrase et releve_fichier sont des faits de modèle proposés. |
| ETAT-04-P02 | elementary | Après redémarrage, le plancher chargé couvre tout commit signé avant la panne. | ∀ p,m,f,i,k. CommitSigned(p,_,_,_,m)@i ∧ PersistedFloorLoaded(_,p,f)@k ∧ i<k ∧ intact(p,k) ⇒ f ≥ m ; intact(p,k) : depuis le dernier chargement au démarrage ou la dernière admission de p qui précède la signature, et jusqu’à k, ni FloorLoweredLocally(p,_), ni SnapshotRestored, ni ecrase(p) (révocation écrite sans verrou, §11.2), ni releve_fichier(p) (plancher relevé à la main dans le fichier et adopté par rechargement) ; ecrase et releve_fichier sont des faits de modèle proposés. |
| ETAT-04-P03 | elementary | Un échec de persistance du plancher n’aboutit à aucun commit signé. | ∀ p,t,i. FloorPersistFailed(p,_)@i ∧ t = transaction propriétaire de p à i (dernier SlotReserved(p,t;…) sans fin) ⇒ ¬∃ k. CommitSigned(p,t,…)@k. |
| ETAT-04-P04 | elementary | Le plancher durable ne descend que par un abaissement local, une restauration de sauvegarde ou l’écrasement écrit au §11.2. | ∀ p,i,k. i<k ∧ i et k sont des instants qui fixent le plancher durable (PersistedFloorLoaded, PeerAdmitted, FloorDurabilityEffective) ∧ valeur(k) < valeur(i) ⇒ ∃ j∈(i,k). FloorLoweredLocally(p,_)@j ∨ SnapshotRestored(_,_)@j ∨ ecrase(p)@j. |
| ETAT-04-E01 | reachability | Un commit suit une élévation durable du plancher. | ∃ p,t. FloorWriteRequested(p,m,w) puis FloorDurabilityEffective(p,m,_) puis CommitSigned(p,t,_,_,m). |
| ETAT-04-E02 | reachability | Un démarrage recharge un plancher élevé avant la panne. | ∃ p,t,m. FloorDurabilityEffective(p,m,_) depuis un plancher plus bas, puis CommitSigned(p,t,_,_,m), ProcessStopped et PersistedFloorLoaded(_,p,m), sans CommitVerifiedByOrion(t,_). |
| ETAT-04-E03 | reachability | La persistance échoue dans le modèle. | ∃ p,t. SlotReserved(p,t;…) puis FloorPersistFailed(p,_). |
| ETAT-04-P05 | elementary | Quand la transaction écrit le plancher, la synchronisation est revenue avec succès avant la signature. | ∀ p,t,m,w,i,j,k. SlotReserved(p,t;…)@i ∧ FloorWriteRequested(p,m,w)@j émise par le commit de t ∧ CommitSigned(p,t,…)@k ∧ i<j<k ⇒ ∃ l∈(j,k). FloorSyncCallReturned(p,m,w,succès)@l. |
| ETAT-04-E04 | reachability | Un abaissement local est rechargé au démarrage. | ∃ p,m,f. FloorDurabilityEffective(p,m,_) puis FloorLoweredLocally(p,f) puis PersistedFloorLoaded(_,p,f) avec f < m. |
| ETAT-04-E05 | reachability | Une élévation durable survit à une transaction qui ne signe pas. | ∃ p,t,m. SlotReserved(p,t;…), FloorDurabilityEffective(p,m,_) depuis un plancher plus bas, RollbackTriggered(p,t,…) ou ProcessStopped, puis PersistedFloorLoaded(_,p,m), sans CommitSigned(p,t,…). |

### ETAT-05

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-05-P01 | elementary | La restauration rend au slot l’état qu’il avait à la réservation. | ∀ p,t,s,r,i,k. SlotReserved(p,t,_,_,s,_)@i ∧ SlotRestoredLogically(p,t,r,_,_)@k ⇒ r = s, propriétaire compris : un committed restauré nomme la même transaction qu’au départ. |
| ETAT-05-P02 | elementary | Le slot n’est rendu qu’après l’acceptation de l’écriture de restauration. | ∀ p,t,i. SlotRestoredLogically(p,t,…)@i ⇒ ∃ j<k<i. RestoreCallIssued(p,t,_)@j ∧ RestoreAcknowledged(p,t,succès)@k. |
| ETAT-05-P03 | elementary | Une restauration refusée laisse le pair réservé. | ∀ p,t,t2,i,k. RestoreFailed(p,t,_)@i ∧ SlotReserved(p,t2,…)@k ∧ i<k ⇒ ∃ j∈(i,k). SlotRestoredLogically(p,t,…) ∨ SlotCommittedLogically(p,t,…) ∨ SlotRevoked(p,…) ∨ redémarrage (GatewaySlotsClearedAtStartup). |
| ETAT-05-P04 | elementary | Une restauration refusée est redemandée jusqu’à une issue. | ∀ p,t,i. RestoreFailed(p,t,_)@i ∧ ¬GenerationCounterExhausted(p,_) ⇒ ◇ après i : SlotRestoredLogically(p,t,…) ∨ SlotCommittedLogically(p,t,…) ∨ SlotRevoked(p,…) ∨ redémarrage (GatewaySlotsClearedAtStartup), sous équité de la boucle (HYP-06) et acceptation finale du backend (HYP-16). |
| ETAT-05-P05 | elementary | Après un rollback suivant une tentative de pose, le pair se repose dix secondes. | ∀ p,t,i,j,k. InstallCallIssued(p,t,…)@i ∧ SlotRestoredLogically(p,t,…)@j ∧ i<j<k ∧ InstallCallIssued(p,_,…)@k ∧ τ(k)−τ(j) < 10 s ⇒ ∃ l∈(j,k). SlotRevoked(p,…) ∨ redémarrage (GatewaySlotsClearedAtStartup). |
| ETAT-05-P06 | elementary | Un échec après la réservation et avant la pose rend le slot sans armer de repos. | ∀ p,t,i. RollbackTriggered(p,t,…)@i ∧ ¬∃ j<i. InstallCallIssued(p,t,…)@j ⇒ □ (¬InstallCallIssued(p,t,…) ∧ aucun RestPeriodStarted(p,_) du fait de t) ∧ la fin de t n’est jamais SlotCommittedLogically mais SlotRestoredLogically(p,t,…), SlotRevoked(p,…) ou un redémarrage (GatewaySlotsClearedAtStartup). |
| ETAT-05-P07 | elementary | Un refus de restauration est journalisé avec sa cause. | ∀ p,t,c,i. RestoreFailed(p,t,c)@i ⇒ journal(p,c′), c′ étant la cause que le backend rend, fait de modèle proposé, sans clé ni secret. |
| ETAT-05-E01 | reachability | Un échec avant signature restaure un slot committed. | ∃ p,t,s. SlotReserved(p,t,_,_,s,_), InstallCallIssued(p,t,…), RollbackTriggered(p,t,…), RestoreCallIssued, RestoreAcknowledged(p,t,succès), SlotRestoredLogically(p,t,s,…), sans CommitSigned(p,t,…) ; s = committed en ml_kem, empty ou configured_static en static_psk. |
| ETAT-05-E02 | reachability | Une restauration est refusée puis acceptée. | ∃ p,t,t2. RestoreFailed(p,t,_), RestoreCallIssued(p,t,_), SlotRestoredLogically(p,t,…) puis SlotReserved(p,t2,…). |
| ETAT-05-E03 | reachability | Une nouvelle pose est acceptée après le repos. | ∃ p,t,t2. InstallCallIssued(p,t,…), SlotRestoredLogically(p,t,…), RestPeriodStarted(p,u) puis InstallCallIssued(p,t2,…) après u. |
| ETAT-05-E04 | reachability | Une demande refusée après réservation rend le slot. | ∃ p,t. SlotReserved(p,t,…), RollbackTriggered(p,t,…), SlotRestoredLogically(p,t,…), sans InstallCallIssued(p,t,…). |
| ETAT-05-P08 | elementary | Une transaction réservée finit par une issue : commit, restauration, révocation ou redémarrage. | ∀ p,t,i. SlotReserved(p,t,…)@i ∧ ¬GenerationCounterExhausted(p,_) ⇒ ◇ après i : SlotCommittedLogically(p,t,…) ∨ SlotRestoredLogically(p,t,…) ∨ SlotRevoked(p,…) ∨ redémarrage (GatewaySlotsClearedAtStartup), sous équité des échéances et de la boucle (HYP-06) et acceptation finale du backend (HYP-16). |
| ETAT-05-P09 | elementary | Un refus aux rangs 14 ou 15 abandonne la transaction réservée. | ∀ s,t,p,w,i,j. RequestReceived(s,t)@_ ∧ SlotReserved(p,t,…)@i ∧ RequestRejected(s,w,…)@j ∧ i<j ∧ w∈{static_commitment, kem_input} ⇒ ◇ après i : RollbackTriggered(p,t,…) ∨ SlotRevoked(p;…) ∨ redémarrage (GatewaySlotsClearedAtStartup), sous équité de la boucle (HYP-06). Aucune pose ni aucun repos ne suivent (ETAT-05-P06). |
| ETAT-05-E05 | reachability | Une copie refusée pendant la préparation n’empêche pas la transaction en cours d’aboutir. | ∃ p,t,s,s2. SlotReserved(p,t,…) sur la requête de s, RequestReceived(s2,t) avec s2 ≠ s, RequestRejected(s2,…), puis SlotCommittedLogically(p,t;…). |

### ETAT-06

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-06-P01 | elementary | Après la signature du commit, sa transaction ne restaure plus rien. | ∀ p,t,i,k. CommitSigned(p,t,…)@i ∧ i<k ⇒ ¬RestoreCallIssued(p,t,_)@k ∧ ¬SlotRestoredLogically(p,t,…)@k. |
| ETAT-06-P02 | elementary | Orion n’accepte un commit que pour sa transaction courante et une signature de la gateway. | ∀ t,i. CommitVerifiedByOrion(t,accepté)@i ⇒ t = transaction_courante(Orion,i) ∧ ∃ j<i. CommitSigned(_,t,c,_,_)@j, c étant le challenge de cet essai ; transaction_courante étant le t du dernier RequestSent(_,t,…) avant i. |
| ETAT-06-E01 | reachability | Le commit est perdu et la gateway reste engagée. | ∃ p,t. CommitSigned(p,t,…) puis NetworkDeliveryFault sur le commit de t ou QuicConnectionClosed de la connexion de t, puis NegotiationAttemptFailed de l’essai de t, sans CommitReceivedByOrion(_,t), alors que SlotCommittedLogically(p,t;…). |
| ETAT-06-E02 | reachability | Une négociation nominale s’achève des deux côtés. | ∃ t. CommitSigned(_,t,…) puis CommitSent puis CommitReceivedByOrion puis CommitVerifiedByOrion(t,accepté). |
| ETAT-06-P03 | elementary | La transaction signée est la prochaine mutation du slot, sauf retrait du pair ou redémarrage. | ∀ p,t,i,k. CommitSigned(p,t,…)@i ∧ k = premier instant après i d’un SlotReserved, SlotRestoredLogically ou SlotClearedLogically de p ⇒ ∃ j∈(i,k). SlotCommittedLogically(p,t;…)@j ∨ SlotRevoked(p;…)@j ∨ redémarrage (GatewaySlotsClearedAtStartup)@j. |
| ETAT-06-E03 | reachability | Après un commit, le slot est réservé de nouveau. | ∃ p,t,t2. CommitSigned(p,t,…) puis SlotCommittedLogically(p,t;…) puis SlotReserved(p,t2;…). |

### ETAT-07

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-07-P01 | elementary | Après la révocation, aucune transaction antérieure n’écrit, ne restaure ni ne signe. | ∀ p,t,i,j,k. SlotReserved(p,t,…)@j ∧ SlotRevoked(p,…)@i ∧ j<i<k ⇒ ¬InstallCallIssued(p,t,…)@k ∧ ¬RestoreCallIssued(p,t,_)@k ∧ ¬SlotRestoredLogically(p,t,…)@k ∧ ¬CommitSigned(p,t,…)@k. |
| ETAT-07-P02 | elementary | La révocation d’un slot suit le retrait du pair au plan de données, même si une réadmission est déjà passée. | ∀ p,i. SlotRevoked(p,…)@i ∧ ¬BackendSyncPeersFailed pour ce retrait ⇒ ∃ j<i. PeerRemovedFromDataPlane(p,_)@j, sans autre SlotRevoked(p,…) entre j et i. |
| ETAT-07-P03 | elementary | La première réservation après une réadmission part d’un slot vide. | ∀ p,s,i,j,k. PeerRemovedFromDataPlane(p,_)@i ∧ PeerAdmitted(p,…)@j ∧ SlotReserved(p,_,_,_,s,_)@k ∧ i<j<k ∧ k est la première réservation après i ⇒ s = empty. |
| ETAT-07-P04 | elementary | Un rechargement ne fait pas accepter un mode sous le plancher élevé en mémoire. | ∀ p,m,m2,i,k. FloorElevatedInMemory(p,_,m)@i ∧ SlotReserved(p,_,_,_,_,m2)@k ∧ i<k ∧ aucun FloorPersistFailed(p,_), SlotRevoked(p,…) ni redémarrage (GatewaySlotsClearedAtStartup) entre i et k ⇒ m2 ≥ m. |
| ETAT-07-P05 | elementary | Une révocation au compteur épuisé retire le pair et ferme son slot jusqu’au redémarrage. | ∀ p,i,k. SlotRevoked(p,MAX,MAX,_)@i ∧ i<k ∧ aucun redémarrage (GatewaySlotsClearedAtStartup) entre i et k ⇒ ¬SlotReserved(p,…)@k ∧ ¬InstallCallIssued(p,…)@k. |
| ETAT-07-P06 | elementary | Un release ne retire que le slot committed qu’il nomme. | ∀ p,id,i. ReleaseApplied(p,id,_)@i ⇒ ∃ j<i. SlotCommittedLogically(p,id,committed,_,_)@j, et entre j et i : ni SlotClearedLogically, ni SlotRevoked de p, ni redémarrage (GatewaySlotsClearedAtStartup), et toute SlotReserved(p,t2,…) a été close par SlotRestoredLogically(p,t2,…). |
| ETAT-07-E01 | reachability | Un pair est retiré pendant une transaction. | ∃ p,t. SlotReserved(p,t,…), PeerRemoveIssued(p,_), PeerRemovedFromDataPlane(p,_) puis SlotRevoked(p,…). |
| ETAT-07-E02 | reachability | Un pair retiré est réadmis et renégocie. | ∃ p,t. PeerRemovedFromDataPlane(p,_), PeerAdmitted(p,…) puis SlotReserved(p,t,_,_,empty,_). |
| ETAT-07-E03 | reachability | Un plancher élevé est suivi d’un rechargement et d’une réservation. | ∃ p,m,t. FloorElevatedInMemory(p,_,m), NetworkConfigReloaded puis SlotReserved(p,t,_,_,_,m). |
| ETAT-07-E04 | reachability | Une révocation survient au compteur maximal. | ∃ p. GenerationCounterExhausted(p,_) puis SlotRevoked(p,MAX,MAX,_). |
| ETAT-07-E05 | reachability | Un release nommant le propriétaire est appliqué. | ∃ p,id. SlotCommittedLogically(p,id,committed,_,_), ReleaseReceivedByGateway(_,p,_,id) puis ReleaseApplied(p,id,_). |
| ETAT-07-P07 | elementary | Après le retrait d’un pair du plan de données, aucune écriture d’une transaction de l’ancienne admission n’y prend effet. | ∀ p,t,i,j,k. SlotReserved(p,t,…)@j ∧ PeerRemovedFromDataPlane(p,_)@i ∧ j<i<k ⇒ ¬InstallEffectApplied(p,candidat(t),_)@k, et aucun RestoreEffectApplied(p,…)@k issu d’une restauration de t. |
| ETAT-07-E06 | reachability | Un rollback est déclenché après le retrait et avant la révocation. | ∃ p,t. SlotReserved(p,t,…), PeerRemovedFromDataPlane(p,_), RollbackTriggered(p,t,…) puis SlotRevoked(p,…). |

### ETAT-08

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-08-P01 | elementary | Une transaction en cours à l’arrêt ne commite jamais après le redémarrage. | ∀ p,t,i,j,k,b. SlotReserved(p,t,…)@i ∧ GatewaySlotsClearedAtStartup(b,_)@j ∧ i<j<k ∧ aucune nouvelle SlotReserved(p,t,…) entre j et k ⇒ ¬CommitSigned(p,t,…)@k. |
| ETAT-08-P02 | elementary | Aucun PSK négocié avant le démarrage ne reste ou ne revient sur le plan de données. | ∀ p,t,i,j,k,b. InstallEffectApplied(p,candidat(t),_)@i ∧ StartupSyncPeersEffectApplied(b,_)@j ∧ i<j<k ∧ aucune nouvelle SlotReserved(p,t,…) entre j et k ⇒ psk_du_slot(p,k) ≠ candidat(t) ; les deux valeurs de kernel_psk_survived sont explorées. |
| ETAT-08-P03 | elementary | Le plancher d’un mode commité est relu au redémarrage, sauf abaissement local, restauration, réadmission ou écrasement. | ∀ p,t,m,m2,i,j,k,b. CommitSigned(p,t,_,_,m)@i ∧ ProcessStarted(gateway,b)@j ∧ PersistedFloorLoaded(b,p,m2)@k ∧ i<j<k, la panne entre i et j étant d’une classe du périmètre de durabilité, ∧ aucun FloorLoweredLocally(p,_), SnapshotRestored(_,_), PeerAdmitted(p,…), SlotRevoked(p,…) ni ecrase(p) entre le dernier chargement ou la dernière admission qui précède i et k ⇒ m2 ≥ m. |
| ETAT-08-P04 | elementary | Le redémarrage restaure le PSK statique configuré. | ∀ p,j,k,b. StartupSyncPeersEffectApplied(b,_)@j ∧ j<k ∧ aucun ProcessStopped(gateway,…), PowerLost(_,_) ni ProcessStarted(gateway,_) entre j et k, aucun InstallEffectApplied(p,…), RestoreEffectApplied(p,…), SlotClearEffectApplied(p,…), SlotRevoked(p,…) ni PeerRemovedFromDataPlane(p,_) entre j et k, ni psk_operateur(p), ∧ statique_au_démarrage(p,b) défini ⇒ psk_du_slot(p,k) = statique_au_démarrage(p,b) ; statique_au_démarrage(p,b) : le PSK que le démarrage b prend dans network.toml, sinon dans la table scellée, indéfini dans les cas de refus du §11.1 ; psk_operateur : PSK neuf de l’opérateur publié (faits de modèle proposés). |
| ETAT-08-P05 | elementary | Un pair de plancher ml_kem n’est jamais posé sans PSK après un redémarrage. | ∀ p,j,k,b. StartupSyncPeersEffectApplied(b,_)@j ∧ j<k ∧ aucun ProcessStopped(gateway,…), PowerLost(_,_) ni ProcessStarted(gateway,_) entre j et k, aucun InstallEffectApplied(p,…), RestoreEffectApplied(p,…), SlotClearEffectApplied(p,…), SlotRevoked(p,…) ni PeerRemovedFromDataPlane(p,_) entre j et k ∧ plancher(p,j) = ml_kem ⇒ psk_du_slot(p,k) ∉ {aucun, nul}. |
| ETAT-08-E01 | reachability | Après un redémarrage, un pair renégocie et commite. | ∃ p,t,u,m,b. CommitSigned(p,t,_,_,m), ProcessStarted(gateway,b), PersistedFloorLoaded(b,p,m), GatewaySlotsClearedAtStartup(b,_), StartupSyncPeersEffectApplied(b,_), puis SlotReserved(p,u,…) et CommitSigned(p,u,…) ; en ml_kem, m = ml_kem ; en static_psk, statique_au_démarrage(p,b) est défini. |
| ETAT-08-E02 | reachability | L’abaissement local suivi d’un redémarrage prend effet. | ∃ p,b. FloorLoweredLocally(p,static_psk) puis ProcessStarted(gateway,b) et PersistedFloorLoaded(b,p,static_psk), après un plancher ml_kem. |

### ETAT-09

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ETAT-09-P01 | elementary | La gateway n’accepte aucune requête sous le plancher du pair, ni pour un pair sans plancher. | ∀ g,p,c,n,t,m,k. RequestAccepted(g,p,c,n,t,m)@k ⇒ m ∈ {static_psk, ml_kem} ∧ plancher(p,k) défini ∧ m ≥ plancher(p,k) ; plancher(p,k) étant le plancher en vigueur à la gateway pour p à l’instant k. |
| ETAT-09-P02 | elementary | Aucun rechargement ni commit n’abaisse le plancher en vigueur d’un pair. | ∀ p,i,k. i<k ∧ p admis sur tout [i,k] ∧ aucun ProcessStarted(gateway,_), SlotRevoked(p,…), PeerAdmitted(p,…) ni PeerRemovedFromDataPlane(p,_) entre i et k ⇒ plancher(p,k) ≥ plancher(p,i), quels que soient les CommitSigned et NetworkConfigReloaded intermédiaires. |
| ETAT-09-P03 | elementary | Orion n’envoie aucune requête sous le plancher de son profil. | ∀ pr,c,t,n,m,i,k. OrionNegotiationStarted(pr,_,_)@i ∧ RequestSent(c,t,n,m,_)@k de cette négociation ⇒ m ≥ plancher_orion(pr,k). Le rattachement d’une requête à son profil, profil(c), est un fait de modèle proposé. |
| ETAT-09-P04 | elementary | Un profil Helios enregistré reste Helios et ne perd jamais son plancher. | ∀ pr,i,k. i<k ∧ helios(pr,i) ∧ existe(pr,k) ⇒ helios(pr,k) ∧ plancher_orion(pr,k) ≥ plancher_orion(pr,i), quels que soient les EnrollmentDocumentImported, OrionFloorElevationDispatched, éditions et rechargements entre i et k. |
| ETAT-09-E01 | reachability | Un pair au plancher ml_kem négocie et commite. | ∃ p,t. plancher(p) = ml_kem ∧ RequestAccepted(_,p,_,_,t,ml_kem) puis CommitSigned(p,t,…). |
| ETAT-09-E02 | reachability | Le refus sous le plancher est observable. | ∃ c. RequestRejected(c,_,rejected,_) d’une requête sous le plancher, sans RequestAccepted sur c. |
| ETAT-09-E03 | reachability | Un profil importé négocie au mode fort. | ∃ pr. EnrollmentDocumentImported(_,succès,_) puis OrionNegotiationStarted(pr,_,_) et RequestSent(_,_,_,ml_kem,_). |
<!-- END:proprietes -->

## Transmissions reçues de PROP-FRA

| Transmission | Réponse |
| --- | --- |
| ETAT-05 : abandon après les rangs 14 et 15 (FRA-03-P08, P09), sans repos. | ETAT-05-P09 pour l'abandon, ETAT-05-P06 pour l'absence de pose et de repos, ETAT-05-E04 pour l'atteignabilité. |
| ETAT-05 : effet d'un rejeu refusé sur la transaction en cours (RPL-21, D-09). | ETAT-05-E05 pour l'atteignabilité ; l'absence d'effet est une non-interférence, dite dans les limites. |
| ETAT-06 : pas de rollback après signature. | ETAT-06-P01. |

## Événements proposés

`events.yaml` n'est pas modifié par ce lot. Trois faits que des énoncés nomment
faute d'événement sont proposés à son responsable :

| Nom proposé | Instant |
| --- | --- |
| `ecrase` | Une révocation écrite sans le verrou efface un plancher relevé entre sa lecture et son écriture. |
| `releve_fichier` | Un plancher relevé dans `network.toml` est adopté par la gateway. |
| `psk_operateur` | Un PSK écrit par l'opérateur est publié au plan de données. |

## Limites

<!-- BEGIN:limites -->
- ETAT-03-P04 est le résultat à établir : aucun événement ne porte le PSK d’un handshake (faits de modèle psk_du_handshake, psk_du_slot). Verdict ouvert tant que les fiches H-ETAT03 ne sont pas déchargées (CMP-05). Un PSK opérateur publié après le handshake laisse la confirmation commiter un candidat que la gateway ne pose plus (limite écrite au §11.1).
- ETAT-03 n’est énoncé que côté gateway ; la référence d’Orion (§11.2) relève d’AUT-03.
- ETAT-08-P02 : ce que le noyau garde d’un PSK quand heliosd est arrêté n’est pas connu ; verdict ouvert jusqu’à EXP-06.
- La conversion implicite d’un profil Helios par suppression puis recréation, et l’édition d’un profil, n’ont pas d’événement : helios et plancher_orion sont des fonctions de modèle.
- Écart d’ETAT-09 : le refus qu’aucun format hérité ne contourne le mode (§19, dont POST /api/provision) n’a ni fiche ni événement ici.
- Aucun modèle exécuté ; les énoncés ne sont pas évalués sur des traces.
- Les fonctions proprietaire, plancher_durable et transaction_courante sont définies sur l’historique des événements ; un modèle ne les remplace pas par ses variables de garde.
- L’atomicité de la réservation est vérifiée en séparant le test du slot de la réservation (ETAT-01-P01).
- ETAT-04 ne vaut qu’en ml_kem : static_psk est le plus bas plancher admis, aucune transaction de ce mode n’élève un plancher.
- Sous la limite écrite du §11.2 (révocation écrite sans verrou), les formes strictes de ETAT-04-P01, P02 et P04 sont contredites ; les formes énoncées l’excluent par ecrase(p), qui n’a pas d’événement dans events.yaml (ajout proposé).
- L’incrément de génération à la réadmission (revoked vers empty) n’a pas d’événement.
- Aucune phrase du contrat ne dit qu’Orion n’accepte que le commit de sa transaction courante : le catalogue le dit (ETAT-06), le §7.4 n’exige que la signature.
- Échéance et récupération (SlotClearCallIssued) n’ont pas de propriété ici : à énoncer avec TIM.
- Une restauration demandée avant la signature dont l’effet arrive après n’est pas énoncée.
- Le rejeu refusé d’une demande pendant une transaction en cours (RPL-21, transmis par PROP-FRA) est porté par FRA-02 ; aucun événement ne nomme un refus de demande.
- Le plancher runtime n’est énoncé que pour les réservations après une élévation (ETAT-07-P04).
- Les publications de PSK (rechargement, API) n’ont pas d’événement : « une publication ancienne ne repose ni le candidat ni le PSK relâché » (§11.3) n’est pas énoncée ; psk_operateur est un fait de modèle proposé.
- Restrictions à ml_kem d’ETAT-07-P04, P06, E03 et E05 : seul ml_kem élève un plancher au-dessus de static_psk et laisse un slot committed.
- ETAT-05-E05 montre qu’un rejeu refusé laisse la transaction en cours aboutir ; que ce refus n’ait aucun effet sur elle est une non-interférence, qu’aucune propriété de trace n’énonce (RPL-21, D-09). La transaction unique est portée par ETAT-01.
<!-- END:limites -->
