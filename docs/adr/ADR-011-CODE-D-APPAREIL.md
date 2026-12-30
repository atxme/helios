# ADR 011 — Ajouter un autre appareil par code

**Statut** : accepté (2026-12-29). Points du §7 validés par l'opérateur le
2026-12-30, avant la fusion.

**Portée** : enrôler un appareil qui n'a pas le coffre, sans fichier ni console.
C'est le lot 2 de la
[conception de l'enrôlement simplifié](../superpowers/specs/2026-12-29-enrolement-simplifie-design.md).

**Amende** : [ADR-010](ADR-010-GUICHET-D-ENROLEMENT.md), pour les demandes du
guichet et son quota par source. L'admission signée ne change pas.

## Contexte

« Ajouter ce PC » ne sert que la machine qui porte le coffre. Un autre appareil
passe encore par une invitation, une demande et un document transportés à la
main. Il faut lui transmettre deux choses : l'ancre `CA-PQ`, de façon
authentique, et le droit de déposer une demande.

## Décision

### 1. Un code de 80 bits

Orion tire `S`, 80 bits, affiché en quatre groupes de quatre caractères
(Base32 de Crockford). L'utilisateur saisit sur le nouvel appareil l'adresse de
la gateway et ce code. `S` n'est jamais envoyé ni écrit sur disque.

HKDF-SHA-384, avec `S` comme matériel d'entrée et le sel
`helios-key-negotiation-device-code-v5`, en dérive :

| Valeur | `info` | Taille | Rôle |
| --- | --- | --- | --- |
| `invitation_id` | `invitation-id` | 16 octets | désigne l'invitation ; public |
| `K` | `mac` | 48 octets | authentifie l'invitation et la demande |
| `T` | `deposit` | 48 octets | jeton présenté au guichet |

Les MAC sont des HMAC-SHA-384 sur les octets signés de l'objet, préfixés d'une
étiquette propre à l'invitation ou à la demande. Aucune primitive nouvelle,
aucun PAKE.

### 2. Déroulement

1. **Premier toucher.** Orion signe une invitation de 15 minutes, puis un dépôt
   signé `CA-PQ` sous `helios-key-negotiation-code-deposit-v5` qui contient
   l'invitation, son MAC et `SHA-384(T)`. Il le remet au guichet.
2. Le nouvel appareil dérive les trois valeurs, lit l'invitation et vérifie son
   MAC. La `CA-PQ` qu'elle porte devient son ancre.
3. Il dépose sa demande, son MAC et `T`.
4. Orion lit les demandes avec `T` et écarte celles dont le MAC est faux.
5. **Second toucher**, après « Autoriser » sous le nom demandé. Orion consomme
   l'invitation, émet les feuilles, fait admettre (ADR-010), signe le document
   et le remet au guichet.
6. Le nouvel appareil lit le document avec `T`, le vérifie sous son ancre et
   l'importe. Aucune empreinte n'est à comparer.

### 3. Ce que le guichet ajoute

| Demande | Condition |
| --- | --- |
| déposer une invitation | signature `CA-PQ`, pour cette gateway, 15 minutes au plus |
| lire une invitation | `invitation_id` connu |
| déposer une demande | `SHA-384(T)` égal |
| lire les demandes | `T` |
| déposer le document | signature `CA-PQ` du document, invitation ouverte |
| lire le document | `T` |

La gateway ne détient ni `S` ni `K` : elle ne peut ni forger une invitation ni
valider une demande. Elle garde en mémoire quatre invitations ouvertes au plus
et quatre demandes distinctes par invitation. Un redémarrage les oublie ; on
recommence. Tout refus est le refus unique d'ADR-010.

Le quota par source passe de 8 à 30 connexions par minute, car les deux
appareils peuvent attendre derrière la même adresse. Le budget global de 120
ne change pas.

### 4. Deux demandes valides annulent le code

Une demande dont le MAC est juste prouve la connaissance du code. S'il en arrive
deux différentes pour la même invitation, Orion n'en autorise aucune et demande
un nouveau code. La même demande redéposée compte pour une.

### 5. Reprise

Orion opérateur garde `K`, `T` et l'invitation jusqu'à l'expiration, pas `S`.
Après fermeture il reprend l'attente ; un code perdu se remplace. Le nouvel
appareil garde de même `T` et l'ancre vérifiée.

### 6. Interface

Dans *Profils*, « Ajouter un appareil » : « Ce PC » quand le coffre est présent,
« Un autre appareil » sinon ou au choix. Un écran à trois états : code, attente
avec « Autoriser », terminé. Sur le nouvel appareil : adresse et code. Les
parcours par fichiers restent dans *Astra › Enrôlement*.

### 7. Points relus avant la fusion

* la longueur de `S` : la seule valeur publique dérivée est `invitation_id`, et
  la retrouver demande environ 2⁸⁰ dérivations en 15 minutes ;
* la dérivation, les étiquettes et l'absence de PAKE ;
* le remplacement de la confirmation d'ancre hors bande (ENR-01) par le code ;
* le transport non authentifié : un intermédiaire actif lit `T`.

## Conséquences

* **Le code vaut le droit de demander.** Qui le lit peut déposer une demande ;
  rien n'est émis sans le second toucher.
* **Risque accepté.** Si le code est volé et que l'appareil légitime ne dépose
  jamais, l'opérateur peut autoriser l'intrus sous le nom attendu. L'appareil
  attendu ne reçoit alors rien : il faut retirer le pair.
* Un intermédiaire actif peut retarder, supprimer, occuper les quatre places ou
  lire le document, qui ne contient aucune clé privée. Il ne peut rien forger.
* La gateway garde un état ouvert par une signature, en mémoire seulement.
* ENR-01, ENR-02, ENR-03 et ENR-07 sont amendées comme le décrit la conception
  (§6), avec V5 §15, le SRS, le SEC et le fuzzing.

## Alternatives écartées

* **Un seul toucher.** Confie l'émission à l'émetteur délégué d'Astra et élargit
  ses pouvoirs.
* **Un PAKE.** Primitive et dépendance nouvelles pour un secret de 80 bits.
* **Comparer un code sur les deux écrans.** Ne transmet pas l'adresse ni le
  droit de déposer, et reste un geste que l'on valide sans lire.
* **QR code.** Un PC n'a pas toujours de caméra.

## Validation

Tests de comportement pour chaque règle des §1 à §5, cibles
`enrolment_door` et `enrolment_admission` étendues, FULL. Deux machines Windows,
la gateway réelle et la box restent à éprouver sur cible.
