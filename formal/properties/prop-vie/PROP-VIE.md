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
| VIE-01 | Le renouvellement automatique utilise le tunnel et exige l'accord entre identité VIP, pair mTLS et slot ml_kem committé. Les vérifications du canal et du mode empêchent l'amorçage ou le downgrade par ce chemin. Aucun renouvellement ne se replie sur le port public. | VIE-01-P01, VIE-01-P02, VIE-01-P03, VIE-01-E01 |
| VIE-02 | Le renouvellement rejoue la transaction complète avec un nouveau contexte et un nouveau secret. Son échec respecte l'ancien propriétaire, les échéances et les règles de reprise. | VIE-02-P01, VIE-02-P02, VIE-02-P03, VIE-02-E01, VIE-02-E02 |
| VIE-03 | Orion déclenche le renouvellement au premier seuil de temps ou d'octets atteint. La gateway retire au premier plafond. Vérifier suspension, recul d'horloge, réinitialisation de compteur, événement différé pendant preparing et latence de la boucle d'observation. | VIE-03-P01, VIE-03-P02, VIE-03-P03, VIE-03-P04, VIE-03-P05, VIE-03-E01, VIE-03-E02 |
| VIE-04 | Le release utilise le tunnel et vérifie le pair issu de la source, le certificat PQ et la signature. Il n'efface que le slot ml_kem committé du propriétaire nommé, plan de données d'abord. Un retrait périmé, répété ou concernant un slot statique ou en préparation est inoffensif. | VIE-04-P01, VIE-04-P02, VIE-04-P03, VIE-04-E01, VIE-04-E02 |
| VIE-05 | La perte de la réponse au release ne bloque pas la déconnexion locale. Le retrait reste possible par vieillissement, remplacement, révocation ou échéance. La fermeture QUIC libère les ressources de négociation et la vivacité s'appuie sur WireGuard. | VIE-05-P01, VIE-05-P02, VIE-05-P03, VIE-05-E01 |
| VIE-06 | La récupération d'un pair absent dépend d'une observation valide et de la politique de keep-alive. Un instantané antérieur au commit du propriétaire courant ne retire pas prématurément son slot. | VIE-06-P01, VIE-06-P02, VIE-06-P03, VIE-06-E01 |
| VIE-07 | Après perte du commit, échec ou redémarrage, le client peut rétablir l'accord sous les conditions annoncées. Les tentatives sont bornées et le dernier reçu valide reste utilisable selon le contrat jusqu'à son remplacement. Expliciter les hypothèses nécessaires à toute borne de récupération. | VIE-07-P01, VIE-07-P02, VIE-07-P03, VIE-07-P04, VIE-07-E01, VIE-07-E02 |
| VIE-08 | Une négociation annulée finit par quitter preparing si le backend répond et que le nettoyage progresse. Un scénario nominal doit pouvoir aller de l'admission au commit, puis au renouvellement ou au retrait, pour chaque chemin applicable. | VIE-08-P01, VIE-08-E01, VIE-08-E02 |
| VIE-09 | Un échec de négociation côté Orion conserve la protection de routage annoncée. La durée et l'effet de la coupure au renouvellement relèvent aussi d'un essai sur WireGuard Linux et WireGuard-NT. | VIE-09-P01, VIE-09-P02, VIE-09-P03, VIE-09-E01, VIE-09-E02 |
<!-- END:couverture -->

## Propriétés

<!-- BEGIN:proprietes -->
### VIE-01

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-01-P01 | elementary | Un renouvellement dans le tunnel n’est accepté que si la VIP, le pair mTLS et le slot concordent. | ∀ connexion de tunnel. RequestAccepted(g,p,s,…) ⇒ la source est la VIP /32 ou /128 de p, p étant le pair que mTLS a résolu depuis l’état de confiance. |
| VIE-01-P02 | elementary | Le tunnel ne peut ni amorcer un premier PSK ni abaisser le mode. | ∀ réservation faite pour une connexion de tunnel. l’état antérieur est committed_ml_kem et le mode demandé ml_kem ; le contrôle est celui de FRA-03-P07, repris ici sous son obligation. |
| VIE-01-P03 | elementary | Un renouvellement en échec est retenté dans le tunnel, jamais sur le port public, hors lien étroit décidé avant la tentative. | ∀ tentative de renouvellement. si la MTU de l’adaptateur porte QUIC et que le reçu est vérifié, RequestSent part de la VIP vers l’adresse de la gateway dans le tunnel. |
| VIE-01-E01 | reachability | Un renouvellement dans le tunnel est commité. | ∃ connexion de tunnel, réservation sur committed_ml_kem, puis CommitSigned. |

### VIE-02

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-02-P01 | elementary | Un renouvellement est une transaction complète, au contexte et au secret neufs. | ∀ deux transactions t≠u d’un pair. challenge, nonces, transaction_id, matériel ML-KEM et candidat de u diffèrent de ceux de t. |
| VIE-02-P02 | elementary | Après une preuve de handshake, Orion garde le nouveau PSK si la confirmation échoue, et renégocie. | ∀ renouvellement t. échec après la preuve observée par Orion ⇒ ¬ OrionPreviousPskReinscribed de t, et un renouvellement est planifié. |
| VIE-02-P03 | elementary | Avant la preuve, un échec remet l’ancien PSK chez Orion, sauf échéance atteinte. | ∀ renouvellement t en échec avant la preuve, après la pose : ◇ OrionPreviousPskReinscribed si l’ancien PSK n’a pas atteint son échéance ; sinon le candidat est retiré sous une clé aléatoire. Sous HYP-06. |
| VIE-02-E01 | reachability | Un pair renouvelle deux fois. | ∃ p. trois CommitSigned successifs de p sous trois transactions. |
| VIE-02-E02 | reachability | Un renouvellement échoue, avant puis après la preuve. | ∃ un échec avant la preuve suivi de OrionPreviousPskReinscribed, et ∃ un échec après la preuve suivi de RetryScheduled. |

### VIE-03

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-03-P01 | elementary | Orion renouvelle au premier seuil atteint : 80 % de la durée ou du volume. | ∀ reçu ml_kem. âge ≥ 80 % de la durée, ou volume ≥ 80 % du plafond, constaté par la boucle d’observation ⇒ ◇ RenegotiationTriggered, sous HYP-06, à une période près. |
| VIE-03-P02 | elementary | La gateway retire le slot committé à 100 % de la durée ou du volume, sans grâce. | ∀ slot committed_ml_kem. âge ≥ 24 h ou volume ≥ 100 Gio ⇒ ◇ SlotClearedLogically, sous HYP-06 ; aucun retrait à ces limites sur un candidat preparing. |
| VIE-03-P03 | elementary | Un recul de l’horloge murale ne prolonge pas un slot. | ∀ trace avec recul mural ou suspension comptée par la source. l’échéance retenue est la plus précoce des âges monotone et mural. |
| VIE-03-P04 | elementary | Un compteur reparti de zéro ne rend pas de volume. | ∀ relevé inférieur au point de départ ⇒ le point de départ prend la valeur courante ; le volume compté n’est jamais négatif. Le volume repart alors de zéro : limite écrite par le §12.3. |
| VIE-03-P05 | elementary | Un PSK non confirmé retiré à 25 h ou 120 Gio coupe le trafic de ce seul pair. | ∀ pair p, gateway Linux. retrait dû non confirmé à 25 h ou 120 Gio ⇒ ◇ règles de coupure pour les adresses de p seulement, si le pare-feu les accepte, sous HYP-06. |
| VIE-03-E01 | reachability | Le seuil de 80 % déclenche un renouvellement. | ∃ AgingThresholdCrossed puis RenegotiationTriggered puis CommitSigned. |
| VIE-03-E02 | reachability | Une échéance retire un slot. | ∃ LifetimeDeadlineReached puis SlotClearedLogically, avec un recul mural antérieur. |

### VIE-04

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-04-P01 | elementary | Un release appliqué vient du pair de la VIP source et porte sa signature PQ. | ∀ p,t. ReleaseApplied(p,t) ⇒ un release reçu de la VIP de p, nommant les deux clés tunnel attendues, certificat PQ admis et signature ML-DSA valide. |
| VIE-04-P02 | elementary | Un release périmé, répété, ou visant un slot statique ou en préparation est sans effet. | ∀ release dont installed_transaction_id n’est pas le propriétaire committed courant ⇒ ReleaseNoOp et slot inchangé ; rejeu compris (RPL-19). Complète ETAT-06-P01. |
| VIE-04-P03 | elementary | Le retrait agit sur le plan de données d’abord, l’état ensuite. | ∀ release appliqué. SlotClearedLogically est précédé de SlotClearEffectApplied ; une écriture refusée garde le PSK committé. |
| VIE-04-E01 | reachability | Une déconnexion retire le slot. | ∃ ReleaseRequestedByOrion puis ReleaseApplied puis SlotClearedLogically. |
| VIE-04-E02 | reachability | Un release périmé reste sans effet. | ∃ un commit plus récent puis ReleaseNoOp d’une transaction antérieure. |

### VIE-05

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-05-P01 | elementary | La déconnexion locale n’attend pas la réponse au release au-delà de deux secondes. | ∀ déconnexion. ◇ démontage de l’adaptateur, réponse reçue ou non, l’attente du release étant bornée à deux secondes ; sous HYP-06 et un pilote qui répond. |
| VIE-05-P02 | elementary | La fermeture de QUIC après commit ne touche pas le slot. | ∀ t commité. QuicConnectionClosed de sa connexion ne cause aucun changement du slot ; la ressource de négociation est libérée. |
| VIE-05-P03 | elementary | Un slot dont le release est perdu reste retirable par vieillissement, remplacement, révocation ou échéance. | ∀ slot committed_ml_kem d’un pair parti. ◇ SlotClearedLogically, SlotRevoked ou remplacement ; sous HYP-06 et un backend qui répond. |
| VIE-05-E01 | reachability | La réponse au release se perd et le slot est ensuite récupéré. | ∃ OrionReleaseOutcomeUnknown puis OrionAdapterTornDown puis SlotClearedLogically. |

### VIE-06

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-06-P01 | elementary | Un pair sans handshake depuis 300 secondes voit son PSK ml_kem retiré. | ∀ slot committed_ml_kem. silence ≥ 300 s constaté ⇒ ◇ SlotClearedLogically, sous HYP-06 et keep-alive posé par la gateway. |
| VIE-06-P02 | elementary | Le silence se compte au plus tôt depuis le commit du slot courant. | ∀ retrait pour silence d’un slot commité à i, à l’instant j ⇒ j - i ≥ 300 s, quel que soit l’instantané observé. |
| VIE-06-P03 | elementary | Aucun pair négocié n’existe sans keep-alive persistant. | ∀ admission, chargement ou rechargement. un pair négocié au keep-alive nul est refusé ; la gateway pose 25 s par défaut. |
| VIE-06-E01 | reachability | Un pair disparu est récupéré, un pair revenu ne l’est pas. | ∃ un slot retiré pour silence, et ∃ un renouvellement commité après une absence d’une heure dont le slot survit à 300 s de handshakes. |

### VIE-07

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-07-P01 | elementary | Après une perte du commit, les deux PSK restent égaux et Orion renégocie. | ∀ t. CommitSigned(t) ∧ ¬ CommitReceivedByOrion(t) ⇒ slot gateway = PSK du pilote Orion, et ◇ RenegotiationTriggered ou reconnexion demandée ; sous HYP-06. |
| VIE-07-P02 | elementary | Après un redémarrage de la gateway, un Orion au reçu ml_kem renégocie de lui-même. | ∀ tunnel up au reçu vérifié. après redémarrage, sous HYP-06, gateway joignable et aucune négociation en cours : ◇ RenegotiationTriggered à partir de 150 s sans handshake. |
| VIE-07-P03 | elementary | Les tentatives de réparation sont bornées à trois. | ∀ panne. au plus trois réparations avant AttemptBudgetExhausted ; le budget n’est rendu que par un handshake vu sur un tunnel up sans négociation en cours. |
| VIE-07-P04 | elementary | Le reçu précédent reste détenu jusqu’au commit vérifié de son remplaçant. | ∀ renouvellement non vérifié. le reçu détenu est celui du dernier commit vérifié, et un release le nomme. |
| VIE-07-E01 | reachability | Un commit se perd puis un nouveau est vérifié. | ∃ un commit perdu, RenegotiationTriggered, puis CommitVerifiedByOrion d’une transaction ultérieure. |
| VIE-07-E02 | reachability | La gateway redémarre et le tunnel se rétablit. | ∃ GatewaySlotsClearedAtStartup, RenegotiationTriggered, CommitVerifiedByOrion. |

### VIE-08

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-08-P01 | elementary | Une négociation annulée quitte preparing si le backend répond. | ∀ t. SlotReserved(p,t) puis abandon ⇒ ◇ SlotRestoredLogically, révocation ou redémarrage, sous HYP-06 et un backend qui finit par accepter l’écriture. Reprend ETAT-02 pour les deux modes. |
| VIE-08-E01 | reachability | En ml_kem, admission, commit, renouvellement puis retrait. | ∃ PeerAdmitted, CommitSigned, CommitSigned d’un renouvellement dans le tunnel, ReleaseApplied. |
| VIE-08-E02 | reachability | En static_psk, admission puis commit, sans release. | ∃ PeerAdmitted, StaticPskConfigured, CommitSigned de mode static_psk, slot configured_static. |

### VIE-09

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| VIE-09-P01 | elementary | Un échec de négociation d’un tunnel établi garde la capture du trafic. | ∀ tunnel établi puis en échec de négociation, sans déconnexion demandée ⇒ ¬ OrionAdapterTornDown ; les préfixes restent captés, sous les limites écrites au §11.4. |
| VIE-09-P02 | elementary | Une première connexion en échec retire l’adaptateur et rend l’accès. | ∀ connexion demandée dont les trois tentatives échouent ⇒ ◇ OrionAdapterTornDown ; sous un pilote qui répond. |
| VIE-09-P03 | elementary | À l’échéance, Orion retire le PSK sans laisser le tunnel continuer sans lui. | ∀ PSK échu. Orion réinscrit le pair sous une clé aléatoire, sans retirer adaptateur ni routes ; aucune pose ultérieure ne remet le PSK échu. |
| VIE-09-E01 | reachability | Un renouvellement échoue et la capture reste. | ∃ un tunnel établi, trois tentatives en échec, adaptateur toujours en place. |
| VIE-09-E02 | reachability | Une première connexion échoue et l’accès est rendu. | ∃ trois tentatives en échec d’une première connexion, puis OrionAdapterTornDown. |
<!-- END:proprietes -->

## Limites

<!-- BEGIN:limites -->
- Énoncés seulement : aucun modèle exécuté, aucune mesure, Rust non examiné.
- Toute propriété de vivacité suppose HYP-06 et un backend ou un pilote qui finit par répondre ; aucune borne de temps n’est promise au-delà des périodes écrites.
- VIE-03 : le plafond strict n’existe que sur gateway Linux ; heliosd arrêté, rien n’est coupé (§12.3). La veille réelle n’est pas mesurée.
- VIE-07 : aucune borne de récupération n’est énoncée quand le budget est épuisé, sans reçu, ou sur disparition d’interface sous Windows (§12.5).
- VIE-09 : la durée et l’effet de la coupure au renouvellement relèvent de l’essai V1 sur WireGuard Linux et WireGuard-NT (§12.3, §20.2), non mené.
- VIE-09 : sous Windows et macOS, sans route de garde, le trafic peut sortir un court instant quand les adresses sont reposées (§11.4).
- VIE-04, VIE-05 : la révocation et le rollback gateway sont portés par ETAT-05 et ETAT-06 et ne sont pas répétés.
- Les événements cités comme état du pilote ou règles de pare-feu sont des faits de modèle proposés, absents d’events.yaml.
<!-- END:limites -->
