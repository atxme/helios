# PROP-CLE : dérivation et confidentialité (B17)

## Objet

Propriétés élémentaires et traces nominales des obligations CLE-01 à CLE-06, par
mode et par divulgation. Le registre [prop-cle.yaml](prop-cle.yaml) fait foi ;
les tableaux ci-dessous en sont générés par `check_cle.py --write`.

Ce sont des énoncés : aucun modèle n'est exécuté, aucune fiche ne porte de
verdict, et aucune cryptanalyse n'a été faite. La robustesse des primitives est
posée en hypothèse. Rédigé par la session hôte (Claude Sonnet 5.6), à la demande
du responsable.

## Couverture

<!-- BEGIN:couverture -->
| Obligation | Objectif | Fiches |
| --- | --- | --- |
| CLE-01 | En ml_kem, deux transactions correspondantes obtiennent le même PSK et l’associent aux mêmes identités, au mode et au contexte. | CLE-01-P01, CLE-01-P02, CLE-01-P03, CLE-01-E01 |
| CLE-02 | En ml_kem, la fraîcheur isole les transactions ; la confidentialité du PSK et la protection du premier handshake ont des hypothèses explicites. | CLE-02-P01, CLE-02-P02, CLE-02-P03, CLE-02-P04, CLE-02-E01, CLE-02-E02 |
| CLE-03 | En static_psk, l’engagement lie le secret au contexte ; seul le PSK configuré est installé, sans dérivation. | CLE-03-P01, CLE-03-P02, CLE-03-P03, CLE-03-P04, CLE-03-E01 |
| CLE-04 | Challenges, nonces, identifiants et clés satisfont les exigences de génération et d’échec d’aléa. | CLE-04-P01, CLE-04-P02, CLE-04-P03 |
| CLE-05 | Le PSK négocié ne passe ni sur le fil ni sur disque ; les secrets sont effacés aux étapes spécifiées. | CLE-05-P01, CLE-05-P02, CLE-05-P03, CLE-05-P04, CLE-05-P05, CLE-05-E01, CLE-05-E02 |
| CLE-06 | Le fournisseur d’aléa respecte l’instanciation, le reseed et le fork ; une panne empêche toute émission. | CLE-06-P01, CLE-06-P02, CLE-06-P03, CLE-06-P04 |
<!-- END:couverture -->

## Propriétés

<!-- BEGIN:proprietes -->
### CLE-01

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-01-P01 | elementary | Les deux côtés d’une transaction ml_kem dérivent le même PSK. | ∀ t,k,k2,i,j. CandidateDerivedAtGateway(t,ml_kem,k)@i ∧ CandidateDerivedAtOrion(t,ml_kem,k2)@j ⇒ k = k2, les deux acteurs honnêtes. |
| CLE-01-P02 | elementary | Les deux côtés associent ce PSK aux mêmes identités, au même mode et au même contexte. | ∀ t,k,i,j. CandidateDerivedAtGateway(t,ml_kem,k)@i ∧ CandidateDerivedAtOrion(t,ml_kem,k)@j ⇒ contexte_gateway(t) = contexte_orion(t), le contexte étant le challenge, les deux nonces, la version, le mode, l’horodatage, le server_name et les deux clés tunnel ; faits de modèle proposés. |
| CLE-01-P03 | elementary | L’entrée de la KDF détermine chacun de ses champs. | ∀ x,y. sel(x) = sel(y) ∧ info(x) = info(y) ⇒ x = y, sur les domaines bornés du §10. |
| CLE-01-E01 | reachability | Une transaction ml_kem s’achève avec le même PSK des deux côtés. | ∃ t,k. CandidateDerivedAtGateway(t,ml_kem,k) puis CandidateDerivedAtOrion(t,ml_kem,k). |

### CLE-02

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-02-P01 | elementary | Le PSK négocié d’une transaction honnête n’est pas connu de l’adversaire. | ∀ t,k,i. CandidateDerivedAtOrion(t,ml_kem,k)@i ∧ ¬∃ SecretDisclosed d’un secret propre à t (clé ML-KEM éphémère, secret partagé, PSK négocié) ∧ ¬∃ SecretDisclosed de la clé ML-DSA de la gateway avant i ⇒ ¬K(k). |
| CLE-02-P02 | elementary | La divulgation des secrets d’une transaction n’atteint pas les autres. | ∀ t,u,k,i. t ≠ u ∧ CandidateDerivedAtOrion(t,ml_kem,k)@i ∧ SecretDisclosed(_,_,_,u,_,_)@_ et aucune divulgation propre à t ⇒ ¬K(k). |
| CLE-02-P03 | elementary | Une transcription enregistrée ne livre pas le PSK à un déchiffrement classique tardif. | ∀ t,k,i,j. CandidateDerivedAtOrion(t,ml_kem,k)@i ∧ LateDecryptionCapabilityGranted(_,_,j) ∧ i < j ∧ aucune divulgation propre à t ⇒ ¬K(k). |
| CLE-02-P04 | elementary | Le premier handshake qui prouve une transaction emploie son PSK. | ∀ p,t,k,i. HandshakeProofEvaluated(p,t,_,_,succès)@i ∧ CandidateDerivedAtGateway(t,ml_kem,k)@_ ⇒ le handshake observé a employé k ; fait de modèle proposé, qui repose sur HYP-09. |
| CLE-02-E01 | reachability | Une transaction honnête dérive un PSK puis est prouvée par un handshake. | ∃ p,t,k. CandidateDerivedAtOrion(t,ml_kem,k) puis HandshakeProofEvaluated(p,t,_,_,succès), sans divulgation. |
| CLE-02-E02 | reachability | Deux transactions se succèdent et l’adversaire reçoit ensuite une capacité. | ∃ t,u. t ≠ u ∧ CandidateDerivedAtOrion(t,…), CandidateDerivedAtOrion(u,…), puis SecretDisclosed d’un secret de u et LateDecryptionCapabilityGranted. |

### CLE-03

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-03-P01 | elementary | En static_psk, le slot reçoit le PSK configuré, sans dérivation. | ∀ t,k,i. CandidateDerivedAtGateway(t,static_psk,k)@i ⇒ ∃ j<i. StaticPskConfigured(p,k)@j, p étant le pair de t et k le secret dont l’engagement de la requête a été vérifié. |
| CLE-03-P02 | elementary | Sans divulgation, les messages ne livrent pas le PSK statique. | ∀ p,k,i. StaticPskConfigured(p,k)@i ∧ ¬∃ SecretDisclosed du PSK statique de p ⇒ ¬K(k), transcription applicative comprise. |
| CLE-03-P03 | elementary | L’engagement n’ajoute aucun moyen de relier deux transactions au même secret. | Deux exécutions, l’une où deux RequestSent static_psk emploient le même PSK, l’autre deux PSK distincts, à identités visibles égales, sont indistinguables tant qu’aucun des deux n’est divulgué. |
| CLE-03-P04 | elementary | Un PSK statique de longueur autre que 32 octets est refusé au chargement. | ∀ configuration. un PSK statique dont le décodage ne fait pas 32 octets ⇒ refus au chargement, avant toute négociation. |
| CLE-03-E01 | reachability | Une négociation static_psk pose le secret configuré. | ∃ p,t,k. StaticPskConfigured(p,k) puis CandidateDerivedAtGateway(t,static_psk,k). |

### CLE-04

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-04-P01 | elementary | Un identifiant, nonce ou challenge entièrement nul est refusé à la réception. | ∀ réception d’un identifiant, nonce ou challenge nul ⇒ refus ; aucun RequestAccepted ne le porte. |
| CLE-04-P02 | elementary | Aucun résultat qui dépend de la fraîcheur n’est lu sans ses hypothèses. | Toute fiche dont l’énoncé suppose des valeurs fraîches ou un secret imprévisible cite HYP-04 ou HYP-19 avec sa portée : entre connexions, gateways et redémarrages. |
| CLE-04-P03 | elementary | Un échec d’aléa est ferme : aucune valeur de remplacement. | ∀ tirage en échec ⇒ erreur, aucun ChallengeIssued ni RequestSent portant une valeur de remplacement ou partielle. |

### CLE-05

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-05-P01 | elementary | Le PSK négocié ne passe pas sur le fil. | ∀ t,k. CandidateDerivedAtOrion(t,ml_kem,k) ⇒ aucun message émis ne contient k. |
| CLE-05-P02 | elementary | Ni la gateway ni Orion n’écrivent le PSK négocié sur disque. | ∀ t,k négocié, ∀ fichier écrit par heliosd ou Orion. ¬ contient(fichier, k). |
| CLE-05-P03 | elementary | La clé privée ML-KEM est effacée avant la dérivation. | ∀ t,i. CandidateDerivedAtOrion(t,ml_kem,_)@i ⇒ ∃ j<i. OrionSecretZeroized(clé_privée_ml_kem,t)@j. |
| CLE-05-P04 | elementary | Les données de restauration sont détruites à la signature du commit. | ∀ p,t,i. CommitSigned(p,t,…)@i ⇒ ◇ après i : RestorationDataDestroyed(p,t), sous HYP-06. |
| CLE-05-P05 | elementary | Le PSK retiré d’un slot est effacé côté gateway. | ∀ p,i. SlotClearedLogically(p,…)@i ⇒ ◇ après i : GatewaySecretZeroized(psk_du_slot,t), t étant la transaction retirée, sous HYP-06 ; ou arrêt du processus. |
| CLE-05-E01 | reachability | Une transaction dérive, signe son commit et détruit les données de restauration. | ∃ p,t. OrionSecretZeroized, CandidateDerivedAtOrion(t,ml_kem,_), CommitSigned(p,t,…), RestorationDataDestroyed(p,t). |
| CLE-05-E02 | reachability | Un slot est retiré et son PSK effacé. | ∃ p. SlotClearedLogically(p,…) puis GatewaySecretZeroized. |

### CLE-06

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-06-P01 | elementary | Le mécanisme est l’un des deux admis, annoncé au démarrage, sans repli. | ∀ démarrage servi. le DRBG est HMAC-DRBG-SHA-512 ou CTR-DRBG-AES-256, une seule instanciation est journalisée sans secret, et l’absence de fournisseur est une erreur de démarrage. |
| CLE-06-P02 | elementary | Aucune sortie avant une instanciation et un apport d’entropie réussis. | ∀ tirage. une sortie n’est rendue que si le DRBG est instancié et son dernier apport d’entropie a réussi ; sinon erreur, aucun octet écrit. |
| CLE-06-P03 | elementary | Le reseed est borné et suit tout fork. | ∀ suite de tirages. l’intervalle de reseed est au plus 2^20 appels, et un processus enfant ne rend rien avant réinstanciation ou reseed réussi. |
| CLE-06-P04 | elementary | Les secrets tirés par le projet reçoivent une entrée additionnelle. | ∀ secret que le projet tire lui-même. l’appel fournit 32 octets d’entrée additionnelle tirés d’un DRBG distinct du même fournisseur. |
<!-- END:proprietes -->

## Divulgations

Sous quels profils d'`adversary.yaml` chaque énoncé est revendiqué ou non. Un
profil absent d'une ligne n'est pas examiné par elle.

<!-- BEGIN:divulgations -->
| Fiche | Revendiqué sous | Non revendiqué sous |
| --- | --- | --- |
| CLE-01-P01 | ADV-NET, ADV-C-TLS, ADV-G-TLS | ADV-G-MLDSA, ADV-HOST-CLI, ADV-HOST-GW |
| CLE-02-P01 | ADV-NET, ADV-C-TLS, ADV-C-TLS-LATE, ADV-G-TLS-LATE, ADV-C-WG, ADV-G-WG, ADV-PSK-PAST | ADV-KEM-SK, ADV-KEM-SS, ADV-PSK-NEG, ADV-G-MLDSA, ADV-DRBG, ADV-HOST-CLI, ADV-HOST-GW |
| CLE-02-P03 | ADV-HNDL, ADV-C-TLS-LATE, ADV-G-TLS-LATE | ADV-KEM-SK, ADV-KEM-SS, ADV-PSK-NEG |
| CLE-03-P02 | ADV-NET, ADV-HNDL, ADV-C-TLS-LATE | ADV-PSK-STATIC, ADV-HOST-CLI, ADV-HOST-GW, ADV-DRBG |
| CLE-03-P03 | ADV-OBS, ADV-HNDL | ADV-PSK-STATIC |
<!-- END:divulgations -->

## Limites

<!-- BEGIN:limites -->
- Aucun modèle exécuté et aucune cryptanalyse : la robustesse de ML-KEM, ML-DSA, HKDF, HMAC et du DRBG est posée en hypothèse.
- Aucune fiche n’a été confrontée au Rust : correspondance non examinée partout.
- La divulgation d’un PSK statique compromet toutes les sessions passées et futures qui l’emploient (§9.1) : perte écrite, aucune fiche ne revendique le contraire.
- La résistance à la recherche hors ligne d’un PSK statique repose sur HYP-19 ; un PSK saisi ou tiré hors de l’outillage n’est pas vérifiable par le code (§9.1).
- CLE-03-P03 ne dit rien de la corrélation par les identités visibles : les deux clés tunnel sont dans la requête.
- CLE-05 énonce les sorties du protocole et les instants d’effacement ; que la mémoire soit effectivement effacée (copies, pagination, bibliothèques) n’est pas une propriété de trace.
- L’absence de secret dans les journaux et les erreurs est portée par OBS-05-P01 et n’est pas répétée.
- L’effacement côté Orion du PSK à la déconnexion, au remplacement et à la désinstallation n’a pas de fiche propre.
- CLE-02-P04 repose sur HYP-09 : la preuve par handshake n’observe pas le PSK employé (ETAT-03).
- La fuite de l’état du DRBG en mémoire laisse calculer les tirages suivants jusqu’au reseed (§4.3) : aucun secret n’est revendiqué sous ADV-DRBG.
<!-- END:limites -->
