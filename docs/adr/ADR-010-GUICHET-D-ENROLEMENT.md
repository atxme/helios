# ADR 010 — Guichet d'enrôlement et admission signée

**Statut** : accepté (2026-12-29).

**Portée** : admettre un appareil depuis un réseau quelconque, sans console et
sans tunnel, sur la signature d'une clé du coffre. C'est le lot 1 de la
[conception de l'enrôlement simplifié](../superpowers/specs/2026-12-29-enrolement-simplifie-design.md).
Le code d'appareil (lot 2) n'est pas décidé ici.

**Amende** : [ADR-005](ADR-005-NEGOCIATION-DE-CLE.md), pour l'admission. Le
point de négociation, son mTLS et le protocole v5 ne changent pas.

## Contexte

Une admission se fait aujourd'hui par l'API d'administration, à travers le
tunnel, ou à la console de la gateway. Un administrateur qui enrôle son propre
portable sans tunnel doit donc transporter des fichiers et lancer deux commandes
`sudo`. Il détient pourtant la clé `CA-PQ`, qui signe déjà les certificats que la
gateway accepte.

## Décision

### 1. Une signature `CA-PQ` peut admettre

La gateway admet un pair sur un objet signé par `CA-PQ`, sous le domaine de
séparation `helios-key-negotiation-admission-v5`. L'objet nomme le domaine,
l'époque de la CA, la clé WireGuard de la gateway, un `request_id`, le nom et la
clé WireGuard du pair, ses deux feuilles, `allow_readmission` et une fenêtre de
15 minutes au plus.

L'admission passe par `helios-provisioning`, par le même écrivain que l'API
d'administration. Elle n'ajoute aucune règle plus faible :

* jamais `admin` ;
* plancher `ml_kem` ;
* un nom, une clé ou un certificat déjà pris restent refusés ;
* une clé retirée n'est réadmise qu'avec `allow_readmission` ;
* `request_id` est enregistré durablement avant l'admission, jusqu'à la fin de
  la fenêtre : un rejeu après retrait est refusé.

Le même objet, renvoyé après une réponse perdue, rend le même export et ne
change rien.

### 2. Un guichet séparé

Un service QUIC sur son propre port UDP, avec l'ALPN `helios-enrolment/1`. Il
offre deux demandes : lire l'identité publique de la gateway, et déposer une
admission signée. Le port est `enrolment_port` dans `network.toml`, 51822 par
défaut. `enrolment_door = false` le ferme, pare-feu compris. Sans domaine de
confiance, il n'existe pas.

### 3. La gateway signe sa réponse

Le transport du guichet n'est pas authentifié : le client ne détient encore
aucune ancre TLS de cette gateway. L'export d'enrôlement était jusqu'ici
transporté par SSH. Son champ `gateway_ca_der` finit dans le document signé, et
aucune vérification ne le relie à `CA-PQ`. Sur un réseau quelconque, un
intermédiaire pourrait donc le remplacer et faire signer sa valeur.

La gateway signe donc l'export avec sa clé ML-DSA-87 de négociation, sur
l'empreinte de l'admission reçue et les octets exacts de l'export, sous
`helios-key-negotiation-enrolment-answer-v5`. Orion vérifie cette signature
avec la feuille PQ vérifiée sous la `CA-PQ` de son coffre, **avant** de lire
l'export. La gateway ne signe qu'après avoir accepté une admission : un inconnu
ne lui fait rien signer.

L'identité publique servie avant toute admission n'est pas signée : la feuille PQ
qu'elle porte l'est déjà par `CA-PQ`.

### 4. Bornes

Messages de taille fixe au plus, débit et connexions simultanées par source comme
pour la négociation, budget global de vérifications. Un seul refus, sans état
d'admission ni motif. Le motif va au journal de la gateway, sans texte venu du
pair.

## Conséquences

* **Le pouvoir d'une clé du coffre grandit.** Une clé qui ouvre le coffre admet
  un appareil depuis Internet. Il fallait auparavant aussi un tunnel
  d'administration ou la console.
* **Retirer une clé ne suffit pas.** Une ancienne copie du coffre, ouverte par
  une clé retirée depuis, signe toujours sous la même `CA-PQ`. Jusqu'ici elle ne
  permettait pas d'admettre à distance ; avec le guichet, si. La seule
  révocation est alors la rotation de l'ancre. Les copies du coffre se traitent
  comme sensibles.
* **La surface publique grandit** d'un service sans authentification de
  transport. Il coûte une vérification ML-DSA-87 par objet bien formé.
* Une gateway mise à jour ouvre le port dans son pare-feu sans autre geste. Une
  box doit en plus le rediriger.
* L'API d'administration et la console restent les seuls moyens d'accorder
  `admin`, et de retirer un pair.
* V5 §14 et §15, le SRS, le SEC, le pare-feu et les cibles de fuzzing sont mis à
  jour avec l'implémentation.

## Alternatives écartées

* **Ouvrir la négociation aux inconnus.** Affaiblit son mTLS pour tout le monde.
* **Exiger deux clés.** Réduit le risque d'une clé ou d'une copie volée, mais
  demande deux clés présentes à chaque ajout. Une seule a été retenue.
* **Guichet ouvert à la demande depuis la console.** Ramène le geste que le
  guichet supprime.
* **Vérifier le certificat TLS du guichet avec une ancre TLS.** Le client ne l'a
  pas avant l'enrôlement.
* **Ajouter la CA TLS au relais de domaine.** Couvre ce champ, mais pas le reste
  de l'export, et demande un relais à jour.

## Validation

Tests de comportement pour chaque règle des §1 à §4, cibles de fuzzing
`enrolment_door` et `enrolment_admission`, FULL. La signature de réponse et le
transport non authentifié demandent une relecture cryptographique. Gateway
réelle, box, TPM et client Windows restent à éprouver sur cible.
