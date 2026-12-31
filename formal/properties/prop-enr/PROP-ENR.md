# PROP-ENR : enrôlement et confiance (B16)

## Objet

Propriétés élémentaires et traces nominales des obligations ENR-01 à ENR-08. Le
registre [prop-enr.yaml](prop-enr.yaml) fait foi ; les tableaux ci-dessous en
sont générés par `check_enr.py --write`.

Aucun modèle n'est exécuté et aucune fiche ne porte de verdict : les énoncés ont
été jugés par lecture.

## Couverture

<!-- BEGIN:couverture -->
| Obligation | Objectif | Fiches |
| --- | --- | --- |
| ENR-01 | L’ancre opérateur provient de la confirmation hors bande qui précède la demande ; un document reçu ne crée pas sa propre ancre. | ENR-01-P01, ENR-01-P02, ENR-01-E01 |
| ENR-02 | L’invitation signée lie la gateway, sa fenêtre, le plancher et la réadmission ; seule une invitation valide et non révoquée autorise l’émission. | ENR-02-P01, ENR-02-P02, ENR-02-P03, ENR-02-E01 |
| ENR-03 | CSR TLS, auto-signature ML-DSA et preuve X25519/HMAC établissent la possession des trois clés de la même demande. | ENR-03-P01, ENR-03-P02, ENR-03-P03, ENR-03-E01 |
| ENR-04 | La consommation est atomique et durable avant émission ou admission ; un échec ne rouvre pas l’invitation. | ENR-04-P01, ENR-04-P02, ENR-04-P03, ENR-04-P04, ENR-04-P05, ENR-04-E01 |
| ENR-05 | La réadmission d’une clé révoquée exige une invitation qui l’autorise ; toute admission exige un certificat PQ et le plancher ml_kem. | ENR-05-P01, ENR-05-P02, ENR-05-E01, ENR-05-P03, ENR-05-E02 |
| ENR-06 | L’import vérifie la signature JCS sous l’ancre épinglée et lie le profil à la demande locale et aux trois clés. | ENR-06-P01, ENR-06-P02, ENR-06-P03, ENR-06-E01 |
| ENR-07 | Les fichiers échangés ne contiennent aucune clé privée. | ENR-07-P01, ENR-07-P02, ENR-07-P03, ENR-07-E01 |
| ENR-08 | L’amorçage gateway lie demande et preuve à la bonne clé WireGuard ; l’émission exige l’autorisation opérateur. | ENR-08-P01, ENR-08-P02, ENR-08-P03, ENR-08-E01 |
<!-- END:couverture -->

## Propriétés

<!-- BEGIN:proprietes -->
### ENR-01

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ENR-01-P01 | elementary | Aucune demande avant l’épinglage d’une ancre confirmée. | ∀ r,v,wg,tls,pq,n,i. EnrollmentRequestCreated(r,v,wg,tls,pq,n)@i ∧ producteur(r) honnête ⇒ ∃ j<i,f,d. OperatorAnchorPinned(f,d,v)@j ∧ confirmée(f,v,j) ; confirmée : comparaison hors bande de l’empreinte, MAC du code d’appareil vérifié (§15.6), ou ancre lue dans le coffre ouvert sur ce poste (§15.5) ; fait de modèle proposé. |
| ENR-01-P02 | elementary | Le document est vérifié sous l’ancre épinglée avant la demande, jamais sous la sienne. | ∀ r,i. EnrollmentDocumentImported(r,succès,_)@i ⇒ ∃ j<k<i,f,d,v. OperatorAnchorPinned(f,d,v)@j ∧ EnrollmentRequestCreated(r,v,…)@k ∧ ancre_de_vérification(r,i) = f, ou une ancre atteinte depuis f par des transitions valides. |
| ENR-01-E01 | reachability | Un enrôlement aboutit sous l’ancre confirmée. | ∃ r,v. OperatorAnchorPinned(_,_,v), EnrollmentRequestCreated(r,v,…), puis EnrollmentDocumentImported(r,succès,_) ; une exécution par voie de confirmation : empreinte comparée, code d’appareil, coffre local. |

### ENR-02

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ENR-02-P01 | elementary | Seule une invitation émise, dans sa fenêtre et non révoquée autorise des certificats. | ∀ r,i. CertificatesIssued(r,_,_)@i ⇒ ∃ j<i,v. EnrollmentInvitationIssued(v,…,w,…)@j ∧ demande(r) nomme v ∧ i_de_vérification ∈ w ∧ ¬révoquée(v,i) ; révoquée et demande(r) : faits de modèle proposés. |
| ENR-02-P02 | elementary | Sans transition de confiance, le profil importé vise la gateway que l’invitation nomme. | ∀ r,v,g,l,i. EnrollmentDocumentImported(r,succès,_)@i ∧ demande(r) nomme v ∧ EnrollmentInvitationIssued(v,g,l,…) ⇒ clé_gateway(profil(r)) = g ∧ feuille_gateway(profil(r)) est l, ou une feuille atteinte depuis l par des transitions valides ; sur le parcours par code d’appareil, sauf code connu de l’adversaire avant i. |
| ENR-02-P03 | elementary | Orion n’emploie que les champs signés de l’invitation. | ∀ r,v,i. EnrollmentRequestCreated(r,v,…)@i ∧ producteur(r) honnête ⇒ ∃ j<i,g,l,w,m,ra. EnrollmentInvitationIssued(v,g,l,w,m,ra)@j ∧ Orion emploie exactement g, l, w, m, ra et le nom de service signés, à un instant dans w, sauf SecretDisclosed ou SigningCapabilityGranted de la clé CA-PQ avant i ; sur le parcours par code d’appareil, sauf code connu de l’adversaire avant i. |
| ENR-02-E01 | reachability | Une invitation vivante mène à un profil. | ∃ v,r. EnrollmentInvitationIssued(v,…), EnrollmentRequestCreated(r,v,…), CertificatesIssued(r,_,_) puis EnrollmentDocumentImported(r,succès,non). |

### ENR-03

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ENR-03-P01 | elementary | Une demande acceptée prouve la possession des clés wg et ML-DSA ; la CSR prouve seulement qu’elle a été signée par la clé TLS. | ∀ r,i. EnrollmentRequestChecked(r,acceptée)@i ⇒ le producteur de la demande r détient les clés privées de wg(r) et pq(r), et le titulaire de tls(r) a signé la CSR de r, sauf SecretDisclosed de la clé manquante ou de la clé éphémère de l’invitation avant i. |
| ENR-03-P02 | elementary | Les certificats portent les clés de la demande vérifiée, et d’aucune autre. | ∀ r,t,q,i. CertificatesIssued(r,t,q)@i ⇒ ∃ j<i. EnrollmentRequestChecked(r,acceptée)@j ∧ les feuilles t et q certifient exactement tls(r), pq(r) et wg(r) de la demande vérifiée. |
| ENR-03-P03 | elementary | Orion et l’opérateur refusent un secret X25519 nul ; Orion vérifie d’abord l’invitation. | ∀ r,v,i. (EnrollmentRequestCreated(r,v,…)@i ∧ producteur(r) honnête ⇒ la signature de l’invitation v a été vérifiée avant i ∧ X25519(wg_privée, clé_de_preuve(v)) ≠ 0) ∧ (EnrollmentRequestChecked(r,acceptée)@i ⇒ X25519(clé_de_preuve_privée(v), wg(r)) ≠ 0). |
| ENR-03-E01 | reachability | Une demande honnête est acceptée. | ∃ r. EnrollmentRequestCreated(r,…), EnrollmentRequestChecked(r,acceptée) puis CertificatesIssued(r,_,_), producteur honnête. |

### ENR-04

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ENR-04-P01 | elementary | La consommation est durable avant toute émission. | ∀ r,i. CertificatesIssued(r,_,_)@i ⇒ ∃ j<k<i,v,c. InvitationMarkedConsumed(v,r)@j ∧ InvitationConsumeDurable(v,c)@k, c couvrant les pannes du périmètre. |
| ENR-04-P02 | elementary | Une invitation est consommée une seule fois, demandes concurrentes comprises. | ∀ v,r,s,i,k. InvitationMarkedConsumed(v,r)@i ∧ InvitationMarkedConsumed(v,s)@k ∧ i<k ∧ aucun SnapshotRestored entre i et k ⇒ (une panne (PowerLost, ProcessStopped) survient entre i et k ∧ aucun InvitationConsumeDurable(v,c) de classe couvrant cette panne ne la précède depuis i) ∨ (InvitationConsumeSyncReturned(v,erreur) survient entre i et k, sans InvitationConsumeDurable(v,_) entre i et cette erreur). |
| ENR-04-P03 | elementary | Une admission issue d’un enrôlement suit la consommation durable. | ∀ p,i. PeerAdmitted(p,…)@i ∧ admission_d’enrôlement(p,r,v,i) ⇒ ∃ j<i. InvitationConsumeDurable(v,_)@j ∧ certificats(p) = ceux émis pour r ; admission_d’enrôlement : fait de modèle (guichet ou ligne peer add du §15.2), les admissions de la console et de l’API hors enrôlement n’étant pas visées. |
| ENR-04-P04 | elementary | Une admission signée ne réadmet pas un pair retiré. | ∀ p,a,i,j,k. PeerAdmitted(p,…)@i par l’admission signée a ∧ PeerRemoveIssued(p,_)@j ∧ i<j<k ∧ aucun SnapshotRestored entre i et k ⇒ ¬PeerAdmitted(p,…)@k par la même admission a. |
| ENR-04-P05 | elementary | Le guichet n’admet que sur une admission signée et applicable. | ∀ p,i. PeerAdmitted(p,…)@i par le guichet ⇒ ∃ j≤i : à j, le guichet a vérifié une admission signée sous la CA-PQ alors en vigueur, pour ce domaine, l’époque alors en vigueur et cette gateway, dans sa fenêtre à j, qui nomme p et ses deux feuilles, et p n’est pas admin, sauf SecretDisclosed ou SigningCapabilityGranted de la clé CA-PQ avant j. |
| ENR-04-E01 | reachability | Un enrôlement admet un pair, qui peut être retiré. | ∃ v,r,p,a. InvitationMarkedConsumed(v,r), InvitationConsumeDurable(v,_), CertificatesIssued(r,_,_), PeerAdmitted(p,…) par a présentée au guichet, PeerRemoveIssued(p,_), puis SlotRevoked(p,…). |

### ENR-05

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ENR-05-P01 | elementary | Une clé retirée ne revient que par une invitation qui l’autorise. | ∀ p,r,v,i. PeerAdmitted(p,…)@i ∧ admission_d’enrôlement(p,r,v,i) ∧ retirée(p,i) ⇒ ∃ j<i. EnrollmentInvitationIssued(v,…,oui)@j ; retirée(p,i) : p a été retiré et pas réadmis depuis ; faits de modèle proposés. |
| ENR-05-P02 | elementary | Toute admission porte un certificat PQ et le plancher ml_kem. | ∀ p,tls,q,g,f,ka,ra,i. PeerAdmitted(p,tls,q,g,f,ka,ra)@i par un écrivain d’admission (peer add, API d’admission, guichet), p n’étant pas un pair déclaré à la main dans la table ⇒ q ≠ aucun ∧ f = ml_kem. |
| ENR-05-E01 | reachability | La réadmission autorisée aboutit. | ∃ p,r,v. PeerAdmitted(p,…), PeerRemoveIssued(p,_), SlotRevoked(p,…), EnrollmentInvitationIssued(v,…,oui) puis PeerAdmitted(p,…,oui) avec admission_d’enrôlement(p,r,v,·). |
| ENR-05-P03 | elementary | La console et l’API d’admission ne réadmettent une clé retirée que sur demande explicite. | ∀ p,ra,i. PeerAdmitted(p,…,ra)@i par peer add ou par l’API d’admission ∧ retirée(p,i) ⇒ ra = oui ; retirée(p,i) : juste avant i, le registre de certificats a une fiche de p (ou la console une admission en attente) et la table ne le déclare pas ; fait de modèle proposé. |
| ENR-05-E02 | reachability | La réadmission demandée à la console ou à l’API aboutit. | ∃ p. PeerAdmitted(p,…), PeerRemoveIssued(p,_), SlotRevoked(p,…) puis PeerAdmitted(p,…,oui) par peer add ou par l’API d’admission. |

### ENR-06

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ENR-06-P01 | elementary | Aucun champ du document importé n’est hors de la signature. | ∀ r,i. EnrollmentDocumentImported(r,succès,_)@i ⇒ ∃ j<i. le titulaire de la CA-PQ épinglée (ou d’une ancre atteinte par transitions) a signé, sous le domaine du document, la forme JCS de tous les champs importés, sauf SecretDisclosed ou SigningCapabilityGranted de sa clé avant i. |
| ENR-06-P02 | elementary | Un profil connectable correspond à une demande locale en attente et à ses trois clés. | ∀ r,i. EnrollmentDocumentImported(r,succès,_)@i ⇒ ∃ j<i,v,wg,tls,pq. EnrollmentRequestCreated(r,v,wg,tls,pq,_)@j sur ce poste ∧ le document nomme r, v et l’empreinte de cette demande ∧ ses certificats portent tls et pq, sa clé cliente est wg. |
| ENR-06-P03 | elementary | Un réimport ne change pas silencieusement l’identité de la gateway. | ∀ r,i. EnrollmentDocumentImported(r,succès,_)@i sur un profil existant ⇒ la clé wg de la gateway du profil ne change pas ∧ sa feuille PQ ne change que par une transition de génération consécutive signée par la CA déjà épinglée (sauf SecretDisclosed ou SigningCapabilityGranted de sa clé). |
| ENR-06-E01 | reachability | Un document honnête est importé et une transition appliquée. | ∃ r. EnrollmentRequestCreated(r,…), EnrollmentDocumentIssued(_,r,_), EnrollmentDocumentImported(r,succès,_), puis un réimport avec transition valide et OrionTrustStateUpdated. |

### ENR-07

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ENR-07-P01 | elementary | Les clés privées du client ne sortent pas du poste par les fichiers. | ∀ r,i. EnrollmentRequestCreated(r,…)@i ∧ producteur(r) honnête ∧ aucun SecretDisclosed des clés privées de r ⇒ aucune trace ne donne à l’adversaire, qui lit tous les fichiers échangés, les clés privées wg, tls ou pq de r. |
| ENR-07-P02 | elementary | Les fichiers échangés ne portent aucune clé privée de l’opérateur. | ∀ v,i. EnrollmentInvitationIssued(v,…)@i ∧ aucun SecretDisclosed des clés concernées ⇒ aucun fichier échangé (invitation, demande, admission, export, document, demande d’amorçage) ne contient de clé privée CA-PQ, CA-TLS, X25519 de v, ni de clé privée wg, TLS ou ML-DSA de la gateway. |
| ENR-07-P03 | elementary | La clé éphémère est détruite à la consommation. | ∀ v,c,i,k. InvitationConsumeDurable(v,c)@i ∧ k>i, après la fin de l’opération de consommation, ∧ aucun SnapshotRestored entre i et k, les pannes intermédiaires étant couvertes par c ⇒ la clé privée X25519 de v n’existe plus au registre. |
| ENR-07-E01 | reachability | Un enrôlement complet sous observation. | ∃ v,r. EnrollmentInvitationIssued(v,…), EnrollmentRequestCreated(r,v,…), InvitationMarkedConsumed(v,r), InvitationConsumeDurable(v,_) puis EnrollmentDocumentImported(r,succès,_), l’adversaire ayant lu les fichiers. |

### ENR-08

| Fiche | Nature | Résumé | Énoncé |
| --- | --- | --- | --- |
| ENR-08-P01 | elementary | La feuille gateway certifie la clé qui a signé la demande présentée, liée à la clé wg que cette demande nomme. | ∀ q,a,i. GatewayLeafIssued(q,a)@i ⇒ ∃ d. la feuille q certifie pq(d) et wg(d) ∧ la preuve de possession de la demande présentée d se vérifie sous pq(d) et lie wg(d) ; d : demande lue par l’opérateur, fait de modèle proposé. |
| ENR-08-P02 | elementary | L’émission exige l’autorisation opérateur prévue. | ∀ q,a,i. GatewayLeafIssued(q,a)@i ⇒ a porte les deux credentials du périmètre d’amorçage de la gateway, vérifiés avant i. |
| ENR-08-P03 | elementary | Le domaine n’est créé que sur une feuille vérifiée sous l’ancre. | ∀ d,e,i. TrustDomainInitialized(d,e)@i ⇒ ∃ j<i,tls,pq,wg. GatewayBootstrapRequestProduced(tls,pq,wg)@j par cette gateway ∧ la feuille installée certifie pq et wg, est signée sous l’ancre fournie et n’est pas auto-signée, sauf SecretDisclosed ou SigningCapabilityGranted de la clé CA-PQ avant i. |
| ENR-08-E01 | reachability | L’amorçage aboutit. | ∃ d,q. GatewayBootstrapRequestProduced(…), GatewayLeafIssued(q,_) puis TrustDomainInitialized(d,1). |
<!-- END:proprietes -->

## Fiches de correction ouvertes par la relecture

| Fiche | Objet | État |
| --- | --- | --- |
| D-207 | La CSR TLS d'une demande ne nomme ni l'invitation ni la demande. | à classer |
| D-208 | La demande d'amorçage de la gateway n'est pas authentifiée à l'opérateur. | à classer |
| D-209 | Le contrat disait qu'une clé retirée ne revient que par invitation. | tranchée par le responsable : la voie de réparation reste, le §15.2 la dit |
| D-210 | La console et l’API d’admission réadmettaient une clé retirée sans le demander. | corrigée sur `main` |

## Limites

<!-- BEGIN:limites -->
- Aucun modèle exécuté ; les énoncés ne sont pas évalués sur des traces.
- Aucune fiche n’a été confrontée au Rust : correspondance non examinée, sauf celle que ENR-05-P03 propose.
- Le code d’appareil (§15.6) et le guichet (§15.5) sont postérieurs au catalogue : ses obligations ne disent rien du jeton, du MAC, de l’annulation sur deux demandes justes, des quatre codes, ni de la signature de la réponse du guichet ; non énoncés.
- La révocation et l’expiration d’une invitation n’ont pas d’événement : révoquée est un fait de modèle.
- La destruction de la clé éphémère à l’expiration n’a lieu qu’à la commande suivante qui ouvre le registre (§15.2) : ENR-07-P03 ne l’énonce que pour la consommation.
- La copie scellée du coffre envoyée à la gateway n’est pas un fichier d’enrôlement ; son secret relève des rotations.
- ENR-03 : la CSR TLS ne nomme ni l’invitation ni la demande ; une CSR copiée d’une autre demande est acceptée. La possession de la clé TLS par le demandeur n’est pas énoncée (D-207, à classer).
- ENR-08 : l’origine de la demande d’amorçage n’est pas authentifiée à l’opérateur (§15.4) ; une feuille peut être émise sur une clé étrangère, refusée ensuite par init-trust-domain (D-208, à classer).
- La destruction de la clé éphémère à la révocation d’une invitation n’a ni fiche ni événement.
- L’hypothèse propre au parcours par code (le code reste inconnu de tout autre que l’opérateur et l’appareil), qui y remplace HYP-10, n’est pas au registre des hypothèses.
- ENR-05 : POST /api/network et le fichier rétablissent une clé retirée sous les certificats de sa fiche, voie de réparation laissée à l’administrateur (§15.2, D-209) ; aucune fiche ne la borne.
<!-- END:limites -->
