# PROP-VIE : cycle du PSK (B18)

## Objet

Propriétés de renouvellement, de retrait et de vivacité des obligations VIE-01 à
VIE-09. Le registre [prop-vie.yaml](prop-vie.yaml) fait foi ; les tableaux
ci-dessous en sont générés par `check_vie.py --write`. Énoncés seulement : aucun
modèle n'est exécuté et aucune fiche ne porte de verdict. Rédigé par la session
hôte (Claude Sonnet 5.6).

## Transmission reçue de PROP-FRA

FRA-03-P07 (rang 12 du §13 étape 4) est repris sous VIE-01 par VIE-01-P02. Le
rejeu du `release` (RPL-19) est porté par VIE-04-P02.

## Couverture

<!-- BEGIN:couverture -->
| Obligation | Objectif | Fiches |
| --- | --- | --- |
| VIE-01 | Le renouvellement automatique utilise le tunnel et exige l'accord entre identité VIP, pair mTLS et slot ml_kem committé. Les vérifications du canal et du mode empêchent l'amorçage ou le downgrade par ce chemin. Aucun renouvellement ne se replie sur le port public. | VIE-01-E01, VIE-01-P01, VIE-01-P02, VIE-01-P03 |
| VIE-02 | Le renouvellement rejoue la transaction complète avec un nouveau contexte et un nouveau secret. Son échec respecte l'ancien propriétaire, les échéances et les règles de reprise. | VIE-02-E01, VIE-02-E02, VIE-02-P01, VIE-02-P02, VIE-02-P03, VIE-02-P04 |
| VIE-03 | Orion déclenche le renouvellement au premier seuil de temps ou d'octets atteint. La gateway retire au premier plafond. Vérifier suspension, recul d'horloge, réinitialisation de compteur, événement différé pendant preparing et latence de la boucle d'observation. | VIE-03-E01, VIE-03-E02, VIE-03-E03, VIE-03-P01, VIE-03-P02, VIE-03-P03, VIE-03-P04, VIE-03-P05, VIE-03-P06 |
| VIE-04 | Le release utilise le tunnel et vérifie le pair issu de la source, le certificat PQ et la signature. Il n'efface que le slot ml_kem committé du propriétaire nommé, plan de données d'abord. Un retrait périmé, répété ou concernant un slot statique ou en préparation est inoffensif. | VIE-04-E01, VIE-04-E02, VIE-04-P01, VIE-04-P02, VIE-04-P03 |
| VIE-05 | La perte de la réponse au release ne bloque pas la déconnexion locale. Le retrait reste possible par vieillissement, remplacement, révocation ou échéance. La fermeture QUIC libère les ressources de négociation et la vivacité s'appuie sur WireGuard. | VIE-05-E01, VIE-05-E02, VIE-05-P01, VIE-05-P02, VIE-05-P03 |
| VIE-06 | La récupération d'un pair absent dépend d'une observation valide et de la politique de keep-alive. Un instantané antérieur au commit du propriétaire courant ne retire pas prématurément son slot. | VIE-06-E01, VIE-06-P01, VIE-06-P02, VIE-06-P03, VIE-06-P04 |
| VIE-07 | Après perte du commit, échec ou redémarrage, le client peut rétablir l'accord sous les conditions annoncées. Les tentatives sont bornées et le dernier reçu valide reste utilisable selon le contrat jusqu'à son remplacement. Expliciter les hypothèses nécessaires à toute borne de récupération. | VIE-07-E01, VIE-07-E02, VIE-07-P01, VIE-07-P02, VIE-07-P03, VIE-07-P04 |
| VIE-08 | Une négociation annulée finit par quitter preparing si le backend répond et que le nettoyage progresse. Un scénario nominal doit pouvoir aller de l'admission au commit, puis au renouvellement ou au retrait, pour chaque chemin applicable. | VIE-08-E01, VIE-08-E02, VIE-08-E03, VIE-08-P01 |
| VIE-09 | Un échec de négociation côté Orion conserve la protection de routage annoncée. La durée et l'effet de la coupure au renouvellement relèvent aussi d'un essai sur WireGuard Linux et WireGuard-NT. | VIE-09-E01, VIE-09-E02, VIE-09-E03, VIE-09-P01, VIE-09-P02, VIE-09-P03 |
<!-- END:couverture -->

## Propriétés

<!-- BEGIN:proprietes -->
### VIE-01

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-01-E01 | reachability | Un renouvellement dans le tunnel est commité. | ∃ connexion de tunnel, réservation sur committed_ml_kem, puis CommitSigned. |
| VIE-01-P01 | elementary | Un renouvellement dans le tunnel n’est accepté que si la VIP, le pair mTLS et le slot concordent. | ∀ connexion de tunnel. RequestAccepted(g,p,s,…) ⇒ la source est la VIP /32 ou /128 de p, p étant le pair que mTLS a résolu depuis l’état de confiance. |
| VIE-01-P02 | elementary | Le tunnel ne peut ni amorcer un premier PSK ni abaisser le mode. | ∀ réservation faite pour une connexion de tunnel. l’état antérieur est committed_ml_kem et le mode demandé ml_kem ; le contrôle est celui de FRA-03-P07, repris ici sous son obligation. |
| VIE-01-P03 | elementary | Un renouvellement proprement dit en échec est retenté dans le tunnel, jamais sur le port public, hors lien étroit décidé avant la tentative. | ∀ tentative d’un renouvellement (seuil de 80 %, action manuelle ou activation d’identité), reçu vérifié, heliosd_url valide, MTU portant QUIC ⇒ RequestSent part de la VIP vers l’adresse de la gateway dans le tunnel. La reconnexion et la réparation à 150 s passent par le port public et ne sont pas visées. |

### VIE-02

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-02-E01 | reachability | Un pair renouvelle deux fois. | ∃ p. trois CommitSigned successifs de p sous trois transactions. |
| VIE-02-E02 | reachability | Un renouvellement échoue, avant puis après la preuve. | ∃ un échec avant la preuve suivi de OrionPreviousPskReinscribed, et ∃ un échec après la preuve suivi de RetryScheduled. |
| VIE-02-P01 | elementary | Un renouvellement est une transaction complète, au contexte et au secret neufs. | ∀ deux transactions t≠u d’un pair. challenge, nonces, transaction_id, matériel ML-KEM et candidat de u diffèrent de ceux de t. |
| VIE-02-P02 | elementary | Après une preuve de handshake, Orion garde le nouveau PSK si la confirmation échoue, et renégocie. | ∀ renouvellement t. échec après la preuve observée par Orion ⇒ ¬ OrionPreviousPskReinscribed de t, et ◇ renouvellement planifié, déconnexion, limite de 100 %, budget épuisé ou arrêt ; sous HYP-06. |
| VIE-02-P03 | elementary | Avant la preuve, un échec remet l’ancien PSK chez Orion, sauf échéance atteinte. | ∀ renouvellement t en échec avant la preuve, après la pose. si l’ancien PSK n’est pas échu : ◇ OrionPreviousPskReinscribed, OrionRestoreFailed (le candidat reste alors jusqu’à son échéance) ou arrêt ; s’il est échu, le candidat est retiré sous une clé aléatoire. Sous HYP-06. |
| VIE-02-P04 | elementary | Après un échec, Orion retente dans le tunnel après 1, 2, 4, 8 puis 15 minutes, jusqu’à la limite. | ∀ renouvellement en échec. les RetryScheduled successifs ont des délais 1, 2, 4, 8 puis 15 minutes plafonnés à 15, et cessent à 100 % de la limite. |

### VIE-03

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-03-E01 | reachability | Le seuil de 80 % déclenche un renouvellement. | ∃ seuil 80 % constaté, RenegotiationTriggered(cause = seuil), puis CommitSigned. |
| VIE-03-E02 | reachability | Une échéance retire un slot. | ∃ WallClockStepped en arrière et HostSuspended, puis LifetimeDeadlineReached et SlotClearedLogically. |
| VIE-03-E03 | reachability | Un retrait dû est refusé jusqu’au plafond strict. | ∃ LifetimeDeadlineReached, SlotClearCallIssued refusé jusqu’à 25 h ou 120 Gio, puis coupure. |
| VIE-03-P01 | elementary | Orion renouvelle au premier seuil atteint : 80 % de la durée ou du volume. | ∀ reçu ml_kem vérifié, tunnel up, heliosd_url valide. seuil 80 % de durée ou de volume constaté (fait de modèle) ⇒ ◇ RenegotiationTriggered(cause = seuil) ∨ OrionDisconnectRequested ∨ ProcessStopped, sous HYP-06, à une période près. |
| VIE-03-P02 | elementary | La gateway retire le slot committé à 100 % de la durée ou du volume, sans grâce. | ∀ slot committed_ml_kem. le balayage qui constate âge ≥ 24 h ou volume ≥ 100 Gio émet le retrait, sans grâce ; ◇ SlotClearedLogically, remplacement, release, révocation, redémarrage ou arrêt ; sous HYP-06 et HYP-16. Aucun retrait à ces limites sur un candidat preparing : l’échéance échue s’applique une fois le slot restauré. |
| VIE-03-P03 | elementary | Un recul de l’horloge murale ne prolonge pas un slot. | ∀ trace avec recul mural ou suspension comptée par la source. l’échéance retenue est la plus précoce des âges monotone et mural. |
| VIE-03-P04 | elementary | Après un compteur reparti de zéro, le point de départ suit et le volume compté repart de zéro. | ∀ relevé des compteurs inférieur au point de départ (fait de modèle) ⇒ le point de départ prend la valeur courante ; le volume compté n’est jamais négatif. Il repart de zéro, limite écrite par le §12.3, sauf retrait déjà refusé, alors redemandé. |
| VIE-03-P05 | elementary | Un PSK non confirmé retiré à 25 h ou 120 Gio coupe le trafic de ce seul pair. | ∀ pair p, gateway Linux. retrait dû non confirmé à 25 h ou 120 Gio ⇒ ◇ règles de coupure pour les seules adresses de p, à deux périodes de dix secondes près, si le pare-feu les accepte ; la coupure tient jusqu’à retrait accepté, commit d’un nouveau PSK ou retrait du pair. Sous HYP-06. |
| VIE-03-P06 | elementary | Orion juge l’âge au plus long des temps monotone, mural et veille incluse. | ∀ trace avec recul mural après ou pendant une veille, source de veille lisible (Linux, Windows). l’âge retenu est le plus long des trois et le seuil n’est pas repoussé. |

### VIE-04

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-04-E01 | reachability | Une déconnexion retire le slot. | ∃ ReleaseRequestedByOrion puis ReleaseApplied puis SlotClearedLogically. |
| VIE-04-E02 | reachability | Un release périmé reste sans effet. | ∃ un commit plus récent puis ReleaseNoOp d’une transaction antérieure. |
| VIE-04-P01 | elementary | Un release appliqué vient du pair de la VIP source et porte sa signature PQ. | ∀ p,t. ReleaseApplied(p,t) ⇒ un release reçu de la VIP de p, nommant les deux clés tunnel attendues, certificat PQ admis et signature ML-DSA valide. |
| VIE-04-P02 | elementary | Un release périmé, répété, ou visant un slot statique ou en préparation est sans effet. | ∀ release recevable (authentifié, jugé sous le sérialiseur) dont installed_transaction_id n’est pas le propriétaire committed courant ⇒ ReleaseNoOp et slot inchangé, rejeu compris (RPL-19). Même objet qu’ETAT-07-P06. |
| VIE-04-P03 | elementary | Le retrait agit sur le plan de données d’abord, l’état ensuite. | ∀ release appliqué. SlotClearedLogically de cause release est précédé de SlotClearEffectApplied pour ce release ; une écriture refusée garde le PSK committé. |

### VIE-05

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-05-E01 | reachability | La réponse au release se perd et le slot est ensuite récupéré. | ∃ OrionReleaseOutcomeUnknown puis OrionAdapterTornDown puis SlotClearedLogically. |
| VIE-05-E02 | reachability | La connexion se ferme après commit et le slot reste. | ∃ CommitSigned puis QuicConnectionClosed, slot toujours committé, en ml_kem et en static_psk. |
| VIE-05-P01 | elementary | La déconnexion locale n’attend pas la réponse au release au-delà de deux secondes. | ∀ déconnexion. ◇ démontage de l’adaptateur ou arrêt du processus, réponse reçue ou non, l’attente du release étant bornée à deux secondes ; sous HYP-06 et HYP-16. |
| VIE-05-P02 | elementary | La fermeture de QUIC après commit ne touche pas le slot. | ∀ t commité. aucun SlotClearedLogically n’a pour cause la fermeture de la connexion de t ; la ressource de négociation est libérée. |
| VIE-05-P03 | elementary | Un slot dont le release est perdu reste retirable par vieillissement, remplacement, révocation ou échéance. | ∀ slot committed_ml_kem d’un pair parti. ◇ SlotClearedLogically, SlotRevoked, remplacement, redémarrage ou arrêt ; sous HYP-06 et HYP-16. |

### VIE-06

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-06-E01 | reachability | Un pair disparu est récupéré, un pair revenu ne l’est pas. | ∃ un slot retiré pour silence, et ∃ un renouvellement commité après une absence d’une heure dont le slot survit à 300 s de handshakes. |
| VIE-06-P01 | elementary | Un pair sans handshake depuis 300 secondes voit son PSK ml_kem retiré. | ∀ slot committed_ml_kem. AgingThresholdCrossed (silence ≥ 300 s) ⇒ ◇ SlotClearedLogically, remplacement, révocation, redémarrage, arrêt, ou handshake revenu après une écriture refusée ; sous HYP-06, HYP-16 et keep-alive posé par la gateway. |
| VIE-06-P02 | elementary | Le silence se compte au plus tôt depuis le commit du slot courant. | ∀ retrait pour silence d’un slot commité à i, à l’instant j ⇒ j - i ≥ 300 s, quel que soit l’instantané observé. |
| VIE-06-P03 | elementary | Aucun pair négocié n’existe sans keep-alive persistant. | ∀ admission, chargement ou rechargement. un pair négocié au keep-alive nul est refusé ; la gateway pose 25 s par défaut. |
| VIE-06-P04 | elementary | Un saut de l’horloge murale ne fabrique aucun silence. | ∀ retrait pour silence. le silence jugé est le minimum de l’âge mural du handshake et du temps monotone écoulé depuis le dernier changement de la valeur observée. |

### VIE-07

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-07-E01 | reachability | Un commit se perd puis un nouveau est vérifié. | ∃ le commit d’un renouvellement perdu, RenegotiationTriggered, puis CommitVerifiedByOrion d’une transaction ultérieure. |
| VIE-07-E02 | reachability | La gateway redémarre et le tunnel se rétablit. | ∃ GatewaySlotsClearedAtStartup, RenegotiationTriggered, CommitVerifiedByOrion. |
| VIE-07-P01 | elementary | Après une perte du commit, les deux PSK restent égaux et Orion renégocie. | ∀ tunnel établi au reçu vérifié, budget disponible. CommitSigned(t) ∧ ¬ CommitReceivedByOrion(t) ⇒ slot gateway = PSK du pilote Orion jusqu’à la prochaine mutation d’un des deux bouts, et ◇ RenegotiationTriggered, déconnexion demandée ou arrêt ; sous HYP-06. |
| VIE-07-P02 | elementary | Après un redémarrage de la gateway, un Orion au reçu ml_kem renégocie de lui-même. | ∀ tunnel up au reçu vérifié. après redémarrage de la gateway, gateway joignable et aucune négociation en cours : ◇ RenegotiationTriggered à partir de 150 s sans handshake, ou OrionDisconnectRequested, budget épuisé ou arrêt ; sous HYP-06. |
| VIE-07-P03 | elementary | Les tentatives de réparation sont bornées à trois. | ∀ panne. au plus trois réparations avant AttemptBudgetExhausted ; le budget n’est rendu que par un handshake vu sur un tunnel up sans négociation en cours. Trace d’épuisement : VIE-09-E01. |
| VIE-07-P04 | elementary | Le reçu précédent reste détenu jusqu’au commit vérifié de son remplaçant. | ∀ renouvellement non vérifié. le reçu détenu est celui du dernier commit vérifié, et un release le nomme. |

### VIE-08

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-08-E01 | reachability | En ml_kem, admission, commit, renouvellement puis retrait. | ∃ PeerAdmitted, CommitSigned, CommitSigned d’un renouvellement dans le tunnel, ReleaseApplied. |
| VIE-08-E02 | reachability | En static_psk, admission puis commit, sans release. | ∃ PeerAdmitted, StaticPskConfigured, CommitSigned de mode static_psk, slot configured_static. |
| VIE-08-E03 | reachability | Un renouvellement passe par le port public sur lien étroit. | ∃ MTU sous le seuil, RenegotiationTriggered, RequestSent sur le port public, CommitSigned, adaptateur resté monté. |
| VIE-08-P01 | elementary | Une négociation annulée quitte preparing si le backend répond. | ∀ t. SlotReserved(p,t) puis abandon ⇒ ◇ SlotRestoredLogically, CommitSigned du propriétaire prouvé, révocation, redémarrage ou GenerationCounterExhausted ; sous HYP-06 et HYP-16. Reprend ETAT-05-P04 et ETAT-05-P08. |

### VIE-09

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-09-E01 | reachability | Un renouvellement échoue et la capture reste. | ∃ un tunnel établi, trois tentatives en échec, adaptateur toujours en place. |
| VIE-09-E02 | reachability | Une première connexion échoue et l’accès est rendu. | ∃ trois tentatives en échec d’une première connexion, puis OrionAdapterTornDown. |
| VIE-09-E03 | reachability | Un PSK arrive à échéance chez Orion. | ∃ OrionPskExpired puis réinscription sous une clé aléatoire. |
| VIE-09-P01 | elementary | Un échec de négociation d’un tunnel établi garde la capture du trafic. | ∀ tunnel établi. NegotiationAttemptFailed d’une réparation ou d’un renouvellement, sans connexion ni déconnexion demandée et processus vivant ⇒ ¬ OrionAdapterTornDown ; les préfixes restent captés, sous les limites écrites au §11.4. |
| VIE-09-P02 | elementary | Une connexion demandée en échec retire l’adaptateur et rend l’accès. | ∀ première connexion demandée dont les trois tentatives échouent ⇒ ◇ OrionAdapterTornDown ∨ ProcessStopped ; sous HYP-06 et HYP-16. |
| VIE-09-P03 | elementary | À l’échéance, Orion retire le PSK sans laisser le tunnel continuer sans lui. | ∀ PSK échu qu’aucune clé posée depuis n’a remplacé. ◇ réinscription du pair sous une clé aléatoire, redemandée à chaque sondage jusqu’au succès, sans retirer adaptateur ni routes ; aucune pose ultérieure ne remet le PSK échu. Sous HYP-06 et HYP-16. |
<!-- END:proprietes -->

## Limites

<!-- BEGIN:limites -->
- Énoncés seulement : aucun modèle exécuté, aucune mesure, Rust non examiné.
- Toute propriété de vivacité suppose HYP-06 et un backend ou un pilote qui finit par répondre ; aucune borne de temps n’est promise au-delà des périodes écrites.
- VIE-03 : le plafond strict n’existe que sur gateway Linux ; heliosd arrêté, rien n’est coupé (§12.3). La veille réelle n’est pas mesurée.
- VIE-07 : aucune borne de récupération n’est énoncée quand le budget est épuisé, sans reçu, ou sur disparition d’interface sous Windows (§12.5).
- VIE-09 : la durée et l’effet de la coupure au renouvellement relèvent de l’essai V1 sur WireGuard Linux et WireGuard-NT (§12.3, §20.2), non mené.
- VIE-09 : sous Windows et macOS, sans route de garde, le trafic peut sortir un court instant quand les adresses sont reposées (§11.4).
- VIE-04, VIE-05 : le rollback gateway est porté par ETAT-05, la révocation et le release périmé par ETAT-07 ; ils ne sont pas répétés.
- Les événements cités comme état du pilote ou règles de pare-feu sont des faits de modèle proposés, absents d’events.yaml.
<!-- END:limites -->
