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
| CLE-01 | En ml_kem, deux transactions correspondantes obtiennent le même PSK et l’associent aux mêmes identités, au mode et au contexte. | CLE-01-P01, CLE-01-P02, CLE-01-P03, CLE-01-P04, CLE-01-E01 |
| CLE-02 | En ml_kem, la fraîcheur isole les transactions ; la confidentialité du PSK et la protection du premier handshake ont des hypothèses explicites. | CLE-02-P01, CLE-02-P02, CLE-02-P03, CLE-02-P04, CLE-02-E01, CLE-02-E02 |
| CLE-03 | En static_psk, l’engagement lie le secret au contexte ; seul le PSK configuré est installé, sans dérivation. | CLE-03-P01, CLE-03-P02, CLE-03-P03, CLE-03-P04, CLE-03-P05, CLE-03-E01 |
| CLE-04 | Challenges, nonces, identifiants et clés satisfont les exigences de génération et d’échec d’aléa. | CLE-04-P01, CLE-04-P02, CLE-04-P03 |
| CLE-05 | Le PSK négocié ne passe ni sur le fil ni sur disque ; les secrets sont effacés aux étapes spécifiées. | CLE-05-P01, CLE-05-P02, CLE-05-P03, CLE-05-P04, CLE-05-P05, CLE-05-E01, CLE-05-E02 |
| CLE-06 | Le fournisseur d’aléa respecte l’instanciation, le reseed et le fork ; une panne empêche toute émission. | CLE-06-P01, CLE-06-P02, CLE-06-P03, CLE-06-P05, CLE-06-P04 |
<!-- END:couverture -->

## Propriétés

<!-- BEGIN:proprietes -->
### CLE-01

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-01-P01 | elementary | Les deux côtés d’une transaction ml_kem dérivent le même PSK. | ∀ t,k,k2,i,j. CandidateDerivedAtGateway(t,ml_kem,k)@i ∧ CandidateDerivedAtOrion(t,ml_kem,k2)@j ⇒ k = k2, les deux acteurs honnêtes. |
| CLE-01-P02 | elementary | Les deux côtés associent ce PSK aux mêmes identités, au même mode et au même contexte. | ∀ t,k,i,j. CandidateDerivedAtGateway(t,ml_kem,k)@i ∧ CandidateDerivedAtOrion(t,ml_kem,k)@j ⇒ contexte_gateway(t) = contexte_orion(t), le contexte étant le challenge, les deux nonces, la version, le mode, l’horodatage, le server_name et les deux clés tunnel ; faits de modèle proposés. |
| CLE-01-P03 | elementary | L’entrée de la KDF détermine chacun de ses champs. | ∀ x,y. sel(x) = sel(y) ∧ info(x) = info(y) ⇒ x = y, sur les domaines bornés du §10. |
| CLE-01-P04 | elementary | L’entrée de la KDF suit les octets et le domaine prescrits. | ∀ t. le candidat est HKDF-Expand-SHA-512(HKDF-Extract-SHA-512(C ‖ T ‖ N_O ‖ N_H, S), info, 32), info étant l’étiquette v5, la version, le mode, l’horodatage, puis server_name, K_O et K_H préfixés de leur longueur u16. |
| CLE-01-E01 | reachability | Une transaction ml_kem s’achève avec le même PSK des deux côtés. | ∃ t,k. CandidateDerivedAtGateway(t,ml_kem,k) puis CandidateDerivedAtOrion(t,ml_kem,k). |

### CLE-02

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-02-P01 | elementary | Le PSK négocié d’une transaction honnête n’est pas connu de l’adversaire. | ∀ t,k,i. CandidateDerivedAtOrion(t,ml_kem,k)@i ∧ ¬∃ SecretDisclosed d’un secret propre à t (clé ML-KEM éphémère, secret partagé, PSK négocié) ∧ ¬∃ SecretDisclosed de la clé ML-DSA de la gateway, de la CA-PQ ou de l’émetteur PQ délégué avant l’acceptation de la réponse ⇒ ¬K(k), Orion, la gateway et le pair honnêtes. |
| CLE-02-P02 | elementary | La divulgation des secrets d’une autre transaction n’atteint pas le PSK de celle-ci. | ∀ t,u,k,i. t ≠ u ∧ CandidateDerivedAtOrion(t,ml_kem,k)@i ∧ SecretDisclosed(_,_,_,u,_,_)@_ et aucune divulgation propre à t ∧ ¬∃ SecretDisclosed de la clé ML-DSA de la gateway, de la CA-PQ ou de l’émetteur PQ délégué avant l’acceptation de la réponse ⇒ ¬K(k), Orion, la gateway et le pair honnêtes. |
| CLE-02-P03 | elementary | Une transcription enregistrée ne livre pas le PSK à un déchiffrement classique tardif. | ∀ t,k,i,j. CandidateDerivedAtOrion(t,ml_kem,k)@i ∧ LateDecryptionCapabilityGranted(_,_,j) ∧ i < j ∧ aucune divulgation propre à t ∧ ¬∃ SecretDisclosed de la clé ML-DSA de la gateway, de la CA-PQ ou de l’émetteur PQ délégué avant l’acceptation de la réponse ⇒ ¬K(k), Orion, la gateway et le pair honnêtes. |
| CLE-02-P04 | elementary | La protection du premier handshake compose le secret du PSK avec le PSK effectivement employé. | ∀ p,t,k. HandshakeProofEvaluated(p,t,_,_,succès)@_ ∧ psk_du_handshake = k (conclusion d’ETAT-03-P04, fiches H-ETAT03 non déchargées) ∧ ¬K(k) ⇒ une capture de ce handshake ne livre pas ses données à LateDecryptionCapabilityGranted. |
| CLE-02-E01 | reachability | Une transaction honnête dérive un PSK puis est prouvée par un handshake. | ∃ p,t,k. CandidateDerivedAtOrion(t,ml_kem,k) puis HandshakeProofEvaluated(p,t,_,_,succès), sans divulgation. |
| CLE-02-E02 | reachability | Deux transactions se succèdent et l’adversaire reçoit ensuite une capacité. | ∃ t,u. t ≠ u ∧ CandidateDerivedAtOrion(t,…), CandidateDerivedAtOrion(u,…), puis SecretDisclosed d’un secret de u et LateDecryptionCapabilityGranted. |

### CLE-03

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-03-P01 | elementary | En static_psk, le candidat est le PSK configuré, sans dérivation. | ∀ t,k,i. CandidateDerivedAtGateway(t,static_psk,k)@i ⇒ ∃ j<i. StaticPskConfigured(p,k)@j, p étant le pair de t et k le secret dont l’engagement de la requête a été vérifié. |
| CLE-03-P02 | elementary | Sans divulgation, les messages ne livrent pas le PSK statique. | ∀ p,k,i. StaticPskConfigured(p,k)@i ∧ ¬∃ SecretDisclosed de la valeur k, quel que soit le pair ⇒ ¬K(k), transcription applicative comprise, les détenteurs de k honnêtes. |
| CLE-03-P03 | elementary | L’engagement n’ajoute aucun moyen de relier deux transactions au même secret. | Deux exécutions, l’une où deux RequestSent static_psk emploient le même PSK, l’autre deux PSK distincts, à identités visibles égales, sont indistinguables tant qu’aucun des deux n’est divulgué. |
| CLE-03-P04 | elementary | Un PSK statique de longueur autre que 32 octets est refusé au chargement. | ∀ configuration. un PSK statique dont le décodage ne fait pas 32 octets ⇒ refus au chargement, avant toute négociation. |
| CLE-03-P05 | elementary | L’engagement lie le secret au contexte de la transaction. | ∀ t. l’engagement d’une requête static_psk est HMAC-SHA-256 sous le PSK de l’étiquette v5, de transaction_id, client_nonce, server_challenge et des deux clés tunnel ; la gateway n’accepte que s’il est égal pour un PSK configuré du pair. |
| CLE-03-E01 | reachability | Une négociation static_psk pose le secret configuré. | ∃ p,t,k. StaticPskConfigured(p,k) puis CandidateDerivedAtGateway(t,static_psk,k). |

### CLE-04

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-04-P01 | elementary | Un identifiant, nonce ou challenge entièrement nul est refusé à la réception. | ∀ réception d’un identifiant, nonce ou challenge nul ⇒ refus ; aucun RequestAccepted ne le porte. |
| CLE-04-P02 | elementary | Tout matériel aléatoire listé vient du pipeline source d’entropie puis DRBG. | ∀ transaction_id, client_nonce, gateway_nonce, server_challenge, série de certificat, PSK statique, clé ML-KEM ou ML-DSA produit par un acteur honnête ⇒ tiré du DRBG du fournisseur, amorcé par la source d’entropie de la plateforme. |
| CLE-04-P03 | elementary | Un échec d’aléa est ferme : aucune valeur de remplacement. | ∀ tirage en échec ⇒ erreur, aucun ChallengeIssued, RequestSent ni ResponseSent portant une valeur de remplacement ou partielle. |

### CLE-05

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-05-P01 | elementary | Le PSK négocié ne passe pas sur le fil. | ∀ t,k. CandidateDerivedAtOrion(t,ml_kem,k) ⇒ aucun message émis ne contient k. |
| CLE-05-P02 | elementary | Ni la gateway ni Orion n’écrivent le PSK négocié sur disque. | ∀ t,k négocié, ∀ fichier écrit par heliosd ou Orion. ¬ contient(fichier, k). |
| CLE-05-P03 | elementary | La clé privée ML-KEM est effacée avant la dérivation. | ∀ t,i. CandidateDerivedAtOrion(t,ml_kem,_)@i ⇒ ∃ j<i. OrionSecretZeroized(clé_privée_ml_kem,t)@j. |
| CLE-05-P04 | elementary | Les données de restauration sont détruites à la signature du commit ou après la restauration. | ∀ p,t,i,k. (CommitSigned(p,t,…)@i ∧ CommitSent(_,t)@k ∧ i<k ⇒ ∃ j∈(i,k). RestorationDataDestroyed(p,t)@j) ∧ (SlotRestoredLogically(p,t,…)@i ⇒ ◇ après i : RestorationDataDestroyed(p,t) ∨ ProcessStopped), sous HYP-06. |
| CLE-05-P05 | elementary | Le PSK négocié d’un slot retiré ou remplacé est effacé côté gateway. | ∀ p,i. (SlotClearedLogically(p,…)@i ∨ SlotRevoked(p;…)@i ∨ SlotCommittedLogically(p,…)@i remplaçant un PSK négocié) ⇒ ◇ après i : GatewaySecretZeroized(psk_retiré,_) ∨ ProcessStopped, sous HYP-06. |
| CLE-05-E01 | reachability | Une transaction dérive, signe son commit et détruit les données de restauration. | ∃ p,t. OrionSecretZeroized, CandidateDerivedAtOrion(t,ml_kem,_), CommitSigned(p,t,…), RestorationDataDestroyed(p,t). |
| CLE-05-E02 | reachability | Un slot est retiré et son PSK effacé. | ∃ p. SlotClearedLogically(p,…) puis GatewaySecretZeroized. |

### CLE-06

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| CLE-06-P01 | elementary | Le mécanisme est l’un des deux admis, annoncé au démarrage, sans repli. | ∀ démarrage servi. le DRBG est HMAC-DRBG-SHA-512 ou CTR-DRBG-AES-256, une seule instanciation est journalisée sans secret, et l’absence de fournisseur est une erreur de démarrage. |
| CLE-06-P02 | elementary | Aucune sortie avant une instanciation et un apport d’entropie réussis. | ∀ tirage. une sortie n’est rendue que si le DRBG est instancié et son dernier apport d’entropie a réussi ; sinon erreur, aucun octet écrit. |
| CLE-06-P03 | elementary | Le reseed est borné et suit tout fork. | ∀ suite de tirages. l’intervalle de reseed est au plus 2^20 appels, et un processus enfant ne rend rien avant réinstanciation ou reseed réussi. |
| CLE-06-P05 | elementary | Le pipeline n’est pas présenté comme validé sans la variante validée. | ∀ code, journal ou document du projet. il ne présente le pipeline comme validé que si la variante validée de la bibliothèque tourne. |
| CLE-06-P04 | elementary | Les secrets tirés par le projet reçoivent une entrée additionnelle. | ∀ secret que le projet tire lui-même. l’appel fournit 32 octets d’entrée additionnelle tirés d’un DRBG distinct du même fournisseur. |
<!-- END:proprietes -->

## Divulgations

Sous quels profils d'`adversary.yaml` chaque énoncé est revendiqué ou non. Un
profil absent d'une ligne n'est pas examiné par elle.

<!-- BEGIN:divulgations -->
| Fiche | Revendiqué sous | Non revendiqué sous |
| --- | --- | --- |
| CLE-01-P01 | ADV-NET, ADV-C-TLS, ADV-G-TLS | ADV-G-MLDSA, ADV-HOST-CLI, ADV-HOST-GW, ADV-CA-PQ, ADV-ISSUER-PQ |
| CLE-02-P01 | ADV-NET, ADV-C-TLS, ADV-G-TLS, ADV-C-TLS-LATE, ADV-G-TLS-LATE, ADV-C-WG, ADV-G-WG | ADV-KEM-SK, ADV-KEM-SS, ADV-PSK-NEG, ADV-PSK-PAST, ADV-G-MLDSA, ADV-DRBG, ADV-HOST-CLI, ADV-HOST-GW, ADV-CA-PQ, ADV-ISSUER-PQ |
| CLE-02-P02 | ADV-KEM-SK, ADV-KEM-SS, ADV-PSK-NEG, ADV-PSK-PAST | ADV-G-MLDSA, ADV-DRBG, ADV-HOST-CLI, ADV-HOST-GW, ADV-CA-PQ, ADV-ISSUER-PQ |
| CLE-02-P03 | ADV-HNDL, ADV-C-TLS-LATE, ADV-G-TLS-LATE | ADV-KEM-SK, ADV-KEM-SS, ADV-PSK-NEG, ADV-DRBG, ADV-G-MLDSA, ADV-HOST-CLI, ADV-HOST-GW, ADV-CA-PQ, ADV-ISSUER-PQ |
| CLE-03-P01 | ADV-NET, ADV-PEER | ADV-HOST-GW, ADV-STORE-WRITE |
| CLE-03-P02 | ADV-NET, ADV-HNDL, ADV-C-TLS-LATE | ADV-PSK-STATIC, ADV-HOST-CLI, ADV-HOST-GW, ADV-DRBG |
| CLE-03-P03 | ADV-OBS, ADV-HNDL | ADV-PSK-STATIC |
| CLE-05-P01 | ADV-NET, ADV-HNDL | ADV-HOST-CLI, ADV-HOST-GW |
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
- L’effacement des autres secrets du §16 (secret partagé, PRK, clé HMAC, PSK d’Orion, PSK statique à l’arrêt) est porté par OBS-05-P02.
- La résistance à la prédiction n’est pas exigée (§4.3, ECA-16) : aucune fiche ne la revendique.
- Toute fiche qui repose sur des valeurs fraîches ou un secret imprévisible doit citer HYP-04 ou HYP-19 ; le validateur ne le vérifie pas.
- Qu’un PSK ml_kem ne passe pas sur le fil est déduit du §9.2 et du §10 ; aucune phrase du contrat ne le dit.
- CLE-02-P04 repose sur HYP-09 : la preuve par handshake n’observe pas le PSK employé (ETAT-03).
- La fuite de l’état du DRBG en mémoire laisse calculer les tirages suivants jusqu’au reseed (§4.3) : aucun secret n’est revendiqué sous ADV-DRBG.
<!-- END:limites -->
