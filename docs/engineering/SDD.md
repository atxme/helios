# SDD — Description de la conception logicielle

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document dit
**comment** les composants du [SAD](SAD.md) réalisent les exigences du
[SRS](SRS.md). Les octets et les routes sont dans l'[ICD](ICD.md), les formats
cryptographiques dans [CRYPTO-SPEC](CRYPTO-SPEC.md), les raisons des choix dans
les [ADR](../adr/README.md).

| Vue | Objet | Section |
| --- | --- | --- |
| `SDD-ETA` | machines à états | [§1](#1-états) |
| `SDD-SEQ` | séquences | [§2](#2-séquences) |
| `SDD-DON` | données et persistance | [§3](#3-données) |
| `SDD-MEC` | mécanismes transverses | [§4](#4-mécanismes-transverses) |
| `SDD-LIM` | limites connues | [§5](#5-limites-connues) |

## 1. États

### SDD-ETA-01 — État du tunnel

Une seule machine, partagée par la gateway et Orion.

```mermaid
stateDiagram-v2
    [*] --> down
    down --> connecting: démarrage demandé
    failed --> connecting: démarrage demandé
    captive_portal --> connecting: portail franchi
    connecting --> up: handshake observé
    up --> connecting: handshake périmé
    down --> captive_portal: portail détecté
    failed --> captive_portal: portail détecté
    connecting --> captive_portal: portail détecté
    connecting --> failed: erreur
    up --> failed: erreur
```

Deux événements sont acceptés depuis tout état : une déconnexion mène à `down`,
une erreur mène à `failed`. Toute autre transition est refusée. Un démarrage
demandé dans un autre état que `down` et `failed` vaut une déconnexion, puis un
démarrage. Un handshake observé ne compte que s'il l'a été sur l'interface en
place : l'observation est rejugée au moment de l'appliquer. Une question
unique, « le trafic est-il autorisé ? », ne répond oui que pour `up`.

| État | Relais LAN et WAN | Ports du tunnel | Administration |
| --- | --- | --- | --- |
| `down`, `connecting`, `failed` | fermé | ouverts | ouverte |
| `up` | ouvert selon la politique | ouverts | ouverte |
| `captive_portal` | HTTP/HTTPS venant du LAN seulement | ouverts | ouverte |

### SDD-ETA-02 — Slot PSK d'un pair

```mermaid
stateDiagram-v2
    [*] --> empty
    empty --> preparing: réservation
    configured_static --> preparing: réservation
    committed --> preparing: réservation
    preparing --> committed: commit ml_kem
    preparing --> configured_static: commit static_psk
    preparing --> empty: restauration
    preparing --> configured_static: restauration
    preparing --> committed: restauration
    committed --> empty: libération, échéance ou silence
    empty --> revoked
    configured_static --> revoked
    committed --> revoked
    preparing --> revoked
    revoked --> empty: réadmission
```

Une restauration revient toujours à l'état qui précédait la réservation.
Règles :

- chaque slot porte une génération `u64`, incrémentée **avant** chaque mutation ;
- toutes les mutations passent par le même sérialiseur ;
- une écriture présente la génération qu'elle a observée ; si elle a changé,
  l'opération n'écrit rien ;
- un slot naît `empty` même si un PSK statique est posé dans le noyau : cet état
  décrit la propriété du slot, pas le contenu du noyau.

Priorités quand plusieurs opérations se croisent : révocation, puis libération
exacte, puis échéance ou récupération, puis rechargement, puis restauration.

### SDD-ETA-03 — Génération de certificat client

```mermaid
stateDiagram-v2
    [*] --> active: admission
    state "active + candidat en attente" as attente
    state "active + suivante validée" as recouvrement
    active --> attente: demande acceptée
    attente --> active: bail échu
    attente --> recouvrement: validation par les deux clés
    recouvrement --> active: fin du recouvrement, la suivante devient active
    active --> revoquee
    attente --> revoquee
    recouvrement --> revoquee
    revoquee --> [*]
```

Le temps seul ne valide jamais un candidat. La génération est un couple TLS + PQ
indivisible.

### SDD-ETA-04 — Transition d'identité de la gateway

```mermaid
stateDiagram-v2
    [*] --> active
    active --> staged: transition signée par CA-PQ
    staged --> aborted: annulation
    aborted --> active: époque consommée
    staged --> published: première distribution
    published --> overlap: date d'activation
    overlap --> active: date de fin, nouvelle identité seule
    active --> revoked
    staged --> revoked
    published --> revoked
    overlap --> revoked
```

L'annulation n'est possible que dans `staged` : dès `published`, un client hors
ligne peut avoir reçu la décision. Une révocation qui ne vise que l'identité
suivante retire la transition et laisse l'identité active.

### SDD-ETA-05 — Démarrage mesuré

```mermaid
flowchart TB
    A[descellement nominal PCR 0, 4, 7] -->|succès| R[fermer une fenêtre restée armée] --> OK[démarrage]
    A -->|mesure différente| B{fenêtre armée et valide ?}
    B -->|oui| C[lire l'index NV, resceller, synchroniser, effacer] --> OK
    B -->|panne| X[arrêt]
    B -->|non| D{billet signé et compteur exact ?}
    D -->|oui| E[incrémenter le compteur, nouveau secret] --> OK
    D -->|non| X
```

## 2. Séquences

### SDD-SEQ-01 — Démarrage de la gateway

1. Prendre le verrou d'instance de l'espace de noms réseau.
2. Charger `network.toml`, résoudre les uplinks, compiler la politique pour tous
   les états.
3. Appliquer la politique `down`.
4. Desceller le secret du TPM, ouvrir les coffres.
5. Créer l'interface WireGuard, y poser les pairs et les routes de tunnel.
6. Passer à `connecting`, ouvrir l'API et le port de négociation.
7. Observer les handshakes, passer à `up`.

Un échec aux étapes 2 à 7 laisse la politique de blocage en place et tente de
retirer l'interface. Un échec avant l'étape 3 applique une politique réduite :
seuls les accès d'administration relus et revalidés sont ouverts.

### SDD-SEQ-02 — Arrêt

Politique `down`, puis retrait de WireGuard, dans cet ordre et sans condition
entre les deux. Les règles de blocage restent après la fin du processus.

### SDD-SEQ-03 — Connexion en `ml_kem`

```mermaid
sequenceDiagram
    participant O as Orion
    participant H as heliosd
    participant K as WireGuard (gateway)
    O->>H: QUIC, adresse validée, TLS 1.3 mutuel
    O->>H: demande de défi
    H-->>O: défi, identité de la gateway
    O->>O: comparer l'identité au profil, créer la paire ML-KEM
    O->>H: requête signée
    H->>H: consommer le défi, contrôler, réserver le slot
    H->>K: poser le PSK candidat
    H-->>O: chiffré ML-KEM, réponse signée
    O->>O: vérifier, dériver le même PSK, le poser
    O->>K: handshake WireGuard
    O->>H: confirmation signée
    K-->>H: handshake postérieur à la pose
    H->>H: revérifier le client, élever et synchroniser le plancher
    H->>H: signer le commit : point de non-retour
    H-->>O: commit signé
    O->>O: vérifier, fermer QUIC, passer à up
```

Ordre des contrôles d'une requête :

1. défi présent, non expiré, égal, puis consommé ;
2. version, formes canoniques, longueurs, matériaux du mode ;
3. clé WireGuard égale à celle du pair désigné par TLS ;
4. gateway visée égale à l'identité servie ;
5. plancher du pair ;
6. horodatage ;
7. empreinte du certificat PQ admise ;
8. certificat PQ signé par `CA-PQ` ;
9. signature de la requête ;
10. identifiant absent du cache de répétition ;
11. ni transaction concurrente, ni repos en cours ;
12. par le tunnel : slot `ml_kem` validé et demande `ml_kem` ;
13. réservation de la génération ;
14. en `ml_kem` : contrôle FIPS 203 de la clé reçue ;
15. en `static_psk` : PSK configuré et engagement égal.

Les contrôles 10 à 13 se font sous le verrou du slot, où l'admission et le
plancher sont relus. Un échec aux contrôles 14 ou 15 défait la réservation sans
armer de repos, puisque rien n'a été posé. Une trame qui ne se décode pas ferme la
connexion sans réponse ; tout autre refus répond `rejected`.

Avant le commit, une garde attachée à la transaction restaure le slot si la
tâche s'arrête pour quelque raison que ce soit. Après le commit, cette garde n'a
plus de transaction à restaurer.

### SDD-SEQ-04 — Renouvellement du PSK

Même transaction que SDD-SEQ-03, mais la connexion QUIC passe **dans** le tunnel
et vise l'adresse de tunnel de la gateway. L'adresse source désigne le pair, qui
doit posséder le slot `ml_kem` validé. L'ancien PSK est gardé en mémoire jusqu'à
l'observation du nouveau handshake, puis effacé. Si la MTU du tunnel ne porte
pas QUIC, la négociation prend le port public : c'est un choix déduit de la MTU,
pas une reprise après échec.

Orion réinscrit le pair avec le candidat, ce qui force un handshake. Une garde
remet l'ancien PSK si la tâche échoue ou est annulée avant la preuve ; dès la
preuve, elle est désarmée et le candidat reste. Un échec programme l'essai
suivant selon PAR-36. À la limite du PSK, Orion l'efface, le retire du pilote sous une clé aléatoire, et cesse d'essayer.

### SDD-SEQ-05 — Fin de vie d'un PSK

| Cause | Décideur | Observation |
| --- | --- | --- |
| déconnexion volontaire | Orion | libération signée, avant de démonter l'adaptateur |
| âge ou volume | gateway | horloge qui compte la veille ; octets du noyau, remise à zéro comprise |
| silence | gateway | handshake plus vieux que le seuil |
| révocation | gateway | retrait du pair |

La gateway ne dépend jamais du client pour retirer un secret.

Côté Orion, un PSK `ml_kem` posé sans reçu a sa propre échéance, comptée depuis sa pose.
Si une connexion échoue avant toute pose, l'ancien PSK est retiré de la même façon.
Côté gateway, le candidat d'une première négociation dont la restauration est refusée
est daté de sa pose et soumis au plafond d'un PSK validé.

Au changement de profil, Orion libère d'abord l'ancien slot par l'ancien tunnel.
Il garde le reçu à part jusqu'à la fin de cette tentative : succès, échec ou
délai PAR-21. Une tentative interrompue est reprise avant tout montage ou
démontage. Répéter une libération est sans effet.

### SDD-SEQ-06 — Enrôlement

```mermaid
sequenceDiagram
    participant P as Opérateur (Orion)
    participant G as Gateway / Astra
    participant U as Utilisateur (Orion)
    P->>U: invitation signée (fichier)
    P-->>U: empreinte CA-PQ, par un autre canal
    U->>U: confirmer l'empreinte, créer les trois clés
    U->>P: demande signée, sans clé privée
    P->>P: vérifier les preuves, consommer l'invitation, signer
    P->>G: admission du pair
    P->>U: document de profil signé
    U->>U: vérifier contre la demande, enregistrer
```

### SDD-SEQ-12 — Ajouter ce PC par le guichet

```mermaid
sequenceDiagram
    participant O as Orion (ce PC, coffre)
    participant G as Gateway, port PAR-62
    O->>G: identité ?
    G-->>O: nom, clé WireGuard, certificat PQ
    O->>O: vérifier sous la CA-PQ du coffre et le relais de domaine
    O->>O: un toucher : invitation, demande, consommation, certificats, admission signée
    O->>G: admission signée
    G->>G: vérifier, enregistrer request_id, admettre sans admin
    G-->>O: export signé par la clé PQ de la gateway
    O->>O: vérifier la signature puis l'export, signer le document, l'importer
```

Le daemon réserve la socket avant de construire la politique : le pare-feu
n'ouvre que le port qu'il écoute. Un seul échange d'admission à la fois. Le registre des `request_id` est à côté
du registre des certificats (`enrolment-door.json`) et purgé à la fin de chaque
fenêtre. L'admission passe par l'écrivain de `peer add` ; le daemon enregistre
les certificats depuis la file, puis l'export est construit
([ADR-010](../adr/ADR-010-GUICHET-D-ENROLEMENT.md)).

### SDD-SEQ-13 — Ajouter un autre appareil par code

```mermaid
sequenceDiagram
    participant O as Orion (coffre)
    participant G as Gateway, port PAR-62
    participant N as Nouvel appareil
    O->>O: un toucher : code S, invitation et dépôt signés
    O->>G: dépôt (invitation, MAC, SHA-384 du jeton)
    O-->>N: S, lu sur l'écran
    N->>G: invitation ?
    N->>N: vérifier le MAC, prendre la CA-PQ pour ancre
    N->>G: demande, MAC, jeton
    O->>G: demandes ?
    O->>O: une seule demande valide, un toucher : admission (SEQ-12)
    O->>G: document signé
    N->>G: document ?
    N->>N: vérifier sous l'ancre, importer
```

La porte garde les codes en mémoire seulement. Orion opérateur garde la clé
de MAC et le jeton (`device-code.pending`), le nouvel appareil le jeton
(`device-code.joining`) ; aucun des deux n'écrit le code
([ADR-011](../adr/ADR-011-CODE-D-APPAREIL.md)).

### SDD-SEQ-07 — Renouvellement de certificat client

Orion crée la génération suivante, la scelle, puis envoie dans le tunnel une
demande signée par les deux clés, que la gateway relaie à Astra. Astra émet avec sa délégation et dépose le
candidat à la gateway, qui rend un reçu. Orion enregistre l'autorisation et
signe la validation. La gateway bascule alors le candidat en « suivante
validée ». Aucune présence de l'opérateur.

Une identité **expirée** suit un autre chemin : origine publique d'Astra, preuve
de l'ancienne clé, accord d'une clé matérielle.

### SDD-SEQ-08 — Geste d'autorité

Tout geste suit la même forme :

1. une campagne s'ouvre par la porte unique d'Astra, avec un objet lisible et
   une échéance ;
2. Orion lit la campagne et affiche l'effet exact ;
3. la clé matérielle approuve l'empreinte de cet objet ;
4. si le geste demande une clé `CA`, le coffre s'ouvre sur le poste, signe, se
   referme ;
5. Astra vérifie, journalise et relaie ; la gateway revérifie avant d'appliquer.

Ouvrir une campagne n'autorise rien.

### SDD-SEQ-09 — Mise à jour de la gateway

```mermaid
sequenceDiagram
    participant A as Administrateur
    participant H as heliosd
    participant I as helios-installer
    A->>H: manifeste, puis fragments
    H->>H: vérifier signatures, séquence, taille, empreinte
    A->>H: confirmation nommant la séquence
    H->>I: fichier de demande (déclencheur)
    I->>I: relire la demande, tout revérifier
    I->>I: installer à côté, basculer le lien
    I->>H: redémarrer
    alt prêt avec la bonne version
        I->>I: confirmer la séquence, effacer la demande
    else délai dépassé
        I->>I: effacer la demande
        I->>I: remettre le lien précédent, redémarrer
    end
```

La demande est effacée **avant** le retour arrière : si celui-ci échoue à son
tour, le déclencheur ne relance pas la même installation en boucle.

### SDD-SEQ-10 — Rechargement de la configuration

1. Lire le fichier et le valider en entier.
2. Reprendre en mémoire les secrets et planchers que le fichier ne porte pas.
3. Refuser ce qui exige un redémarrage (préfixe IPv6).
4. Compiler la politique pour tous les états, l'appliquer.
5. Publier la configuration ; révoquer le slot des pairs retirés ou dont
   l'identité change.

Un refus à une étape laisse tout en place.

### SDD-SEQ-11 — Déconnexion et panne côté Orion

Un tunnel établi puis perdu garde son adaptateur et ses routes, même quand la reprise
automatique échoue : le trafic part dans un tunnel muet et n'est pas envoyé en clair.
Quand c'est une connexion demandée par l'utilisateur qui échoue, ou Orion qui plante, le
poste retrouve son accès normal (SRS-ORI-026, SRS-ORI-023).

Depuis l'échec, Orion répare seul un tunnel dont le reçu ne prouve plus le PSK du pilote :

| Tentative | Départ |
| --- | --- |
| 1 | aussitôt |
| 2 | 1 minute après l'échec constaté |
| 3, annoncée comme la dernière | 2 minutes après l'échec constaté |

Ensuite, il invite à se reconnecter. Un geste de l'utilisateur annule la réparation. `up`
n'est affiché qu'après un commit vérifié dont le PSK est encore sur le pilote.

Le cycle de vie de l'adaptateur est décrit par SDD-MEC-19.

## 3. Données

| ID | Donnée | Porteur | Protection | Perte |
| --- | --- | --- | --- | --- |
| SDD-DON-01 | secret racine de la gateway | blob TPM | PCR 0, 4, 7 | rescellement ou récupération signée |
| SDD-DON-02 | clé WireGuard de la gateway | coffre HVLT + séquestre | secret racine ; clé hors gateway | restauration depuis le séquestre |
| SDD-DON-03 | clés TLS et PQ de la gateway | coffres « actif » et « suivant » | secret racine, contexte lié à la gateway et à l'époque | amorçage par l'opérateur |
| SDD-DON-04 | PSK statiques | coffre dédié | secret racine | nouvelle distribution |
| SDD-DON-05 | PSK négociés | mémoire seulement | effacement, exclusion des dumps | nouvelle négociation |
| SDD-DON-06 | configuration et pairs | `network.toml` | droits de fichier ; aucun secret en production | sauvegarde |
| SDD-DON-07 | registre de certificats | fichier de la gateway | écriture atomique | sauvegarde ; Astra se réaligne sur lui, pas l'inverse |
| SDD-DON-08 | registre et audit d'Astra | volume dédié | chaînage, tête attendue connue hors du conteneur | sauvegarde |
| SDD-DON-09 | autorités `CA` | coffre à plusieurs clés matérielles | FIDO2 | la seconde clé ; sinon domaine à recréer |
| SDD-DON-10 | profil Orion | coffre par profil | TPM puis DPAPI, ou passphrase en plus | nouvel enrôlement |
| SDD-DON-11 | séquence installée | état de l'installateur | droits de root | sauvegarde |
| SDD-DON-12 | compteur de récupération | index NV du TPM | matériel, monotone | |

### SDD-DON-13 — Hiérarchie de clés

```mermaid
flowchart LR
    subgraph Gateway
        T[TPM] --> S[secret racine] --> V1[clé WireGuard]
        S --> V2[clés TLS et PQ]
        S --> V3[PSK statiques]
    end
    subgraph Poste
        T2[TPM] --> D[DPAPI] --> R[racine d'installation] --> P[coffre du profil]
        PW[passphrase nomade] -.-> P
    end
    subgraph Opérateur
        F1[clé FIDO2 A] --> M[clé du coffre]
        F2[clé FIDO2 B] --> M
        M --> CA[CA-PQ, CA-TLS]
    end
    CA -->|délégation bornée| IS[émetteur Astra]
    IS -->|génération suivante| P
```

### SDD-DON-14 — Règle d'écriture

Tout état durable suit : fichier temporaire privé, écriture, synchronisation,
renommage, synchronisation du répertoire. Un nombre qui protège contre le retour
(époque, génération, plancher, compteur) est durable **avant** l'effet qu'il
autorise.

## 4. Mécanismes transverses

### SDD-MEC-01 — Compilation du pare-feu

`politique + état → règles → représentation intermédiaire → un lot Netlink`.
Les trois premières étapes sont pures et testables sans noyau. La table entière
est remplacée ; NAT et filtrage sont dans le même lot. Chaque chaîne commence par
rejeter les paquets invalides et finit par un rejet par défaut.

### SDD-MEC-02 — Ports d'abstraction noyau

WireGuard et le pare-feu sont des traits à deux réalisations : réelle et simulée.
Le choix se fait une fois, au lancement, par la seule option `--dev`. Aucun
chemin d'erreur et aucune détection de plateforme ne passe de la réalisation
réelle à la simulation.

Une troisième réalisation du pare-feu retire la table Helios et n'en pose aucune.
Seule l'option `--unsafe-disable-firewall` la choisit. `firewall_enforced` vaut
alors `false` dans le témoin de disponibilité, `GET /api/status` et
`GET /api/firewall/rules` : sans lui, la politique publiée passerait pour appliquée.

### SDD-MEC-03 — Conteneur HVLT

AES-256-GCM, avec tout l'en-tête authentifié. Le contexte écrit dans le coffre
nomme l'objet (type, profil, gateway, époque) et est comparé à celui attendu :
échanger deux coffres valides échoue.

### SDD-MEC-04 — Séparation des signatures

Chaque type de message signé a une étiquette propre, une version et un encodage
canonique à longueurs préfixées. Deux algorithmes servent deux usages :
ML-DSA-87 pour la négociation et les certificats ; Ed25519 **et** ML-DSA-65
ensemble pour les artefacts éditeur.

### SDD-MEC-05 — Identification dans le tunnel

WireGuard garantit qu'une adresse de tunnel vient de la clé qui la possède.
L'API en déduit le pair à partir de l'adresse IPv4 de la connexion, sans
en-tête. Une adresse absente ou en double ne désigne personne.

### SDD-MEC-06 — Attribution d'adresse

L'adresse candidate est dérivée d'une empreinte BLAKE3 de la clé publique et
d'un compteur d'essai. Si elle est occupée, l'essai suivant refait l'empreinte
avec le compteur suivant, dans la limite d'essais. IPv4 et IPv6 utilisent des
domaines d'empreinte distincts. Le résultat est écrit ; il n'est jamais
recalculé. Formules : [CRYPTO-SPEC §6.5](CRYPTO-SPEC.md#65-adresses-de-tunnel).

Une adresse est prise si elle appartient à la gateway, à un pair déclaré, même
hors ligne, ou aux adresses autorisées d'un pair présent dans le noyau. Un pair
connu garde ses adresses et ne gagne que la famille qui lui manque.

L'IPv6 est posée si trois conditions tiennent : MTU du tunnel d'au moins PAR-29,
IPv6 active dans le noyau, adresse acceptée par lui. Sinon la gateway démarre en
IPv4 seule et publie la raison : `tunnel_mtu_too_small`, `no_kernel_support`,
`disabled_by_kernel` ou `address_refused`.

### SDD-MEC-07 — Délégation d'émission

`CA-PQ` signe une autorisation bornée pour la clé d'Astra. La gateway et Orion
la revérifient à chaque usage, avec l'empreinte de politique épinglée dans leur
profil. Compromettre Astra permet de renouveler des pairs déjà admis jusqu'à
l'échéance, rien d'autre.

### SDD-MEC-08 — Quotas du port public

Du moins cher au plus cher : validation d'adresse sans état, quota par source,
places par source, plafond global, TLS mutuel, quota par identité, durée absolue de
connexion. Une source IPv6 est comptée par `/64`. Le quota borne le débit (PAR-15) ;
les places bornent ce qu'une source garde ouvert (PAR-57), et chacune est rendue à la
fin de sa connexion, erreur et annulation comprises.

### SDD-MEC-09 — Erreurs

Côté public : trois codes, sans cause. Côté journal local : la cause complète et
le pair. Les types qui portent un secret n'ont pas de représentation affichable.

### SDD-MEC-10 — DNS des clients

La gateway propose, l'utilisateur peut remplacer, l'adaptateur applique. La
gateway n'est pas elle-même un résolveur : les requêtes traversent le tunnel
puis son NAT.

### SDD-MEC-11 — Transaction de slot

Le tableau est exhaustif : toute autre combinaison est refusée sans écriture.

| Depuis | Événement | Condition | Vers | Plan de données |
| --- | --- | --- | --- | --- |
| `empty`, `configured_static`, `committed` | réservation | pair admis, plancher respecté, repos PAR-19 écoulé, deux générations encore disponibles | `preparing` | inchangé |
| `preparing` | pose | même transaction, même génération, admission inchangée | `preparing` | PSK candidat |
| `preparing` | commit | preuve de handshake, client encore admis et valide, plancher écrit | `committed` ou `configured_static` | inchangé |
| `preparing` | restauration | même transaction | état antérieur | PSK antérieur, si une pose a été tentée |
| `committed` | libération | la demande nomme la transaction validée | `empty` | PSK retiré |
| `committed` | échéance, volume, silence | génération inchangée | `empty` | PSK retiré |
| tous | retrait du pair | aucune | `revoked` | pair retiré |
| `revoked` | réadmission | génération non épuisée | `empty` | pair posé sans PSK négocié (règle 6) |

Règles d'exécution :

1. **Un verrou couvre la décision et l'écriture.** L'état n'est changé qu'après
   l'acquittement du plan de données. Une tâche annulée entre les deux
   n'interrompt pas l'écriture engagée.
2. **Trois gardes.** La génération écarte une décision périmée. L'identifiant de
   transaction désigne le propriétaire. Le numéro d'admission écarte une pose
   décidée avant un retrait, même si la clé a été réadmise depuis.
3. **Libération, échéance et silence ignorent `preparing`.** Ce qui était dû
   pendant la préparation s'applique dès la fin de la restauration.
4. **Une restauration ratée ne libère pas le slot.** La sortie de la connexion la
   redemande une fois, puis la boucle de récupération à chaque période PAR-07. Tant
   qu'elle est refusée, il reste `preparing`, fermé à toute autre transaction. La configuration en mémoire porte déjà le PSK précédent :
   une réécriture ultérieure du pair pose celui-là, pas le candidat.
5. **Une écriture de retrait ratée ne change rien.** Une libération renvoie une
   erreur ; une échéance ou un silence est repris à la période PAR-07 suivante.
6. **« PSK retiré » n'est pas « clé nulle ».** Un pair de plancher `ml_kem` sans PSK
   est écrit sous une clé aléatoire que personne ne détient (SRS-PSK-068). Elle est
   tirée à chaque écriture, dans la projection commune au démarrage, à la publication
   et à l'écriture d'un seul pair. La mémoire garde « sans PSK ». Si l'aléa manque,
   l'écriture échoue.
6. **Compteur épuisé.** Aucune réservation n'est plus acceptée. Une révocation
   reste possible, efface les secrets et devient définitive ; les autres pairs
   continuent d'être traités.

Ordre du commit, sans permutation possible :

1. retrouver la transaction, puis vérifier propriété et génération ;
2. vérifier le défi et la signature de la confirmation ;
3. attendre la preuve de handshake, jusqu'à l'échéance comptée depuis la pose ;
4. revérifier admission, validité et révocation du client ;
5. élever le plancher et le synchroniser sur disque ;
6. signer le commit : **point de non-retour** ;
7. détruire la donnée de restauration, avancer la génération, changer l'état ;
8. envoyer le commit et fermer la connexion.

Un échec aux étapes 1 à 5 restaure. Un échec à l'étape 8 ne restaure rien : Orion
a déjà le nouveau PSK et son handshake le confirme.

### SDD-MEC-12 — Preuve de handshake et silence

La **référence** est la date du dernier handshake, lue après l'acquittement de la
pose. La preuve exige une date observée strictement plus grande.

| Référence | Observation | Preuve |
| --- | --- | --- |
| aucun handshake | aucun | non |
| aucun handshake | une date | oui |
| une date | date égale ou plus ancienne | non |
| une date | date plus récente | oui |
| lecture impossible | indifférent | non, et la pose est défaite |

Poser avant de lire est indispensable : un handshake survenu juste avant la pose
utilise l'ancien PSK et ne prouve rien. Côté Orion, réinscrire le pair remet la
référence à « aucun handshake ».

Le **silence** d'un pair est la plus petite de deux durées : l'âge du handshake
selon l'horloge murale, et le temps monotone écoulé depuis que la date observée
n'a plus changé, compté au plus tôt depuis le commit. Un saut d'horloge ne touche
que la première. Il peut retarder une récupération, jamais en causer une.

L'**âge** d'un PSK est le plus grand de deux âges : celui d'une horloge monotone
qui compte la veille (`CLOCK_BOOTTIME` ; `GetTickCount64` sous Windows) et celui
de l'horloge murale. Orion y ajoute son horloge monotone ordinaire. Un recul de
l'horloge ne prolonge donc rien ; un saut avant de 24 heures retire le PSK d'un
pair présent. Le **volume** part du compteur lu au commit et
repart de zéro si le compteur recule, ce qui signale un pair recréé.

**Du seuil au retrait**, quatre instants se suivent :

| Instant | Délai |
| --- | --- |
| 1. le seuil est franchi | référence |
| 2. la gateway le constate | PAR-07 au plus pour l'âge ; deux fois PAR-07 pour le volume et le silence, dont le relevé peut déjà dater de PAR-07 |
| 3. elle demande le retrait | aussitôt après |
| 4. le plan de données confirme | non borné ; en cas de refus, nouvelle demande à chaque PAR-07 |

Un PSK en préparation n'est jamais visé.

**Deux seuils** (décision du 24 décembre 2026). Le retrait part à PAR-08 ou PAR-09,
valeurs partagées par la gateway et Orion. Le plafond, PAR-55 ou PAR-56, est la limite
que la clé ne doit jamais dépasser. L'écart entre les deux absorbe le délai du tableau.

| Écart | Couvre |
| --- | --- |
| 1 heure | PAR-07, puis de nouveaux essais pendant une heure si le retrait est refusé |
| 20 Gio | deux fois PAR-07 à environ 4 Gbit/s dans chaque sens, en même temps |

Tant que le retrait est accepté, le plafond est donc tenu. S'il est refusé jusqu'au
plafond, `heliosd` ajoute au pare-feu un rejet par adresse de tunnel du pair (SRS-PSK-058,
MEC-13 rang 2). La coupure cesse au retrait du PSK, au commit d'un nouveau ou au retrait du
pair. Elle vient aussi avant le plafond si un retrait dû a été refusé et que deux lectures
de suite des compteurs échouent.

Limites : la coupure peut suivre le seuil de deux périodes PAR-07 ; rien ne coupe quand
`heliosd` est arrêté ; elle n'est pas gardée après un redémarrage. Si le pare-feu refuse
aussi, une erreur est affichée et l'essai reprend.

La **fraîcheur** d'un pair (PAR-06), qui décide de l'état `up`, se compte avec
l'horloge qui inclut la veille, depuis le dernier changement observé. Une valeur
seulement trouvée est aussi jugée sur l'horloge murale. Une horloge illisible ne
prouve aucune présence. La console affiche ce verdict sans le recalculer.

### SDD-MEC-13 — Ordre des règles du pare-feu

Les règles sont évaluées dans cet ordre ; la première qui correspond décide.

| Rang | Chaînes | Règle | État |
| --- | --- | --- | --- |
| 1 | entrée, relais, sortie | paquet `invalid` : rejet | tous |
| 2 | entrée, relais, sortie | pair coupé au plafond de son PSK : rejet de ses adresses de tunnel ; WireGuard et négociation publique restent ouverts | tous |
| 3 | entrée | API : accepté depuis le tunnel, rejeté depuis toute autre origine | tous |
| 4 | entrée, relais, sortie | boucle locale, puis flux établis | tous |
| 5 | entrée, sortie | canal privé et origine publique d'Astra | tous |
| 6 | sortie | services locaux déclarés | tous |
| 7 | entrée, sortie | WireGuard sur chaque WAN ; négociation sur chaque WAN et dans le tunnel | tous |
| 8 | sortie | pairs site à site | tous |
| 9 | entrée, sortie | DHCPv4 et DHCPv6 du WAN, si déclaré | tous |
| 10 | sortie | DNS, HTTP, HTTPS et NTP de la gateway, si déclaré | tous |
| 11 | entrée, sortie | contrôle IPv6 du lien | tous |
| 12 | entrée, relais, sortie | overlay Meshnet déclaré | tous |
| 13 | entrée, sortie | ICMP (en IPv6, la demande d'écho seule), SSH et mesure de débit dans le tunnel | tous |
| 14 | entrée | SSH par source, puis par interface hors bande | tous |
| 15 | sortie, relais | portail HTTP/HTTPS, pour la gateway et les LAN | `captive_portal` |
| 16 | relais | LAN vers les réseaux hors tunnel et vers les WAN ; clients IPv4 vers les WAN, si activé | `up` |
| 17 | relais | IPv6 d'un client vers un WAN : refus ICMPv6 explicite | tous |
| 18 | entrée, relais, sortie | politique de chaîne : rejet | tous |

Le rang 2 précède le rang 3 : un flux déjà établi vers l'API depuis une autre
interface est donc coupé. Dans l'état `up`, le même lot ajoute la réécriture MSS
et la traduction d'adresses IPv4 sur chaque WAN.

Le refus IPv6 existe aussi en `prerouting`, dont la politique est d'accepter :
sans relais IPv6 activé dans le noyau, le paquet n'atteindrait jamais la chaîne
de relais et le client attendrait un délai.

Contrôle IPv6 du lien, sur les WAN et les LAN :

| Message | Entrée | Sortie | Limite de sauts exigée |
| --- | --- | --- | --- |
| sollicitation et annonce de voisin | WAN, LAN | WAN, LAN | 255 |
| sollicitation de routeur | aucune | WAN | 255 |
| annonce de routeur | WAN | aucune | 255 |
| MLD (requête, rapport v1 et v2, fin) | WAN, LAN | WAN, LAN | aucune |
| redirection | aucune | aucune | sans objet |

Une interface qui sert aussi de LAN, de tunnel, d'administration ou d'overlay
n'est pas un WAN pour les messages de routeur.

### SDD-MEC-14 — Compteurs et registre de certificats

Le registre borne chaque famille : deux ancres, deux identités de gateway et deux
générations par pair au plus. Un candidat en attente et une génération suivante
s'excluent.

Une décision portant le compteur `n`, face au compteur courant `c` :

| Cas | Effet |
| --- | --- |
| `n = c + 1`, prédécesseur exact | appliquée, puis écrite avant d'être servie |
| `n = c` | selon l'objet : tableau suivant |
| `n < c` | refus : retour en arrière |
| `n > c + 1` | refus : décision manquante |

Deux exceptions à la dernière ligne, pour une révocation (ROTATION §4.2) : Orion l'applique
si l'ancre épinglée l'a signée, et Astra suit le compteur que la gateway annonce quand c'est
elle qu'il faut révoquer, en signalant l'écart.

Répétition d'une décision au compteur courant :

| Décision | Octets identiques | Octets différents |
| --- | --- | --- |
| validation d'un candidat client | succès sans effet | refus : conflit |
| transition d'identité de gateway, de `CA-PQ`, de `CA-TLS`, de clé de service | succès sans effet | refus : conflit |
| retour de service temporaire | succès sans effet | refus |
| registre des clés matérielles | succès sans effet | refus : conflit |
| tout objet déposé une seconde fois chez Astra, révocation comprise | succès sans effet | refus |
| révocation reçue par Orion, compteur antérieur compris | succès sans effet | refus : conflit |
| révocation reçue par la gateway | succès sans effet si c'est la dernière appliquée depuis le démarrage ; refus sinon, sans changer l'état | refus : conflit |

Ce refus restant ne bloque pas le rattrapage d'Astra : avant de renvoyer une
révocation, elle lit l'état de la gateway et n'envoie que celle qui manque. Pour la
révocation de la gateway elle-même, c'est le compteur que celle-ci annonce qui le dit
(SRS-PKI-066, SRS-PKI-067) : il est distinct de son compteur de décisions d'identité.

Une époque annulée reste consommée. Un retour de service choisit l'identité à
présenter sans toucher aux compteurs.

La confiance envers un pair vient du registre dès qu'il y a une fiche. Les
empreintes de `network.toml` ne servent que sans fiche. Un fichier qui n'a
jamais existé vaut « pas de registre » ; un fichier illisible, ou disparu alors que son
témoin est là, arrête le démarrage (SRS-PKI-029, SRS-PKI-063).

Une révocation laisse une trace jusqu'à la fin de validité du certificat, dans la
limite PAR-40. Une trace échue libère sa place ; une trace vivante n'est jamais
évincée. La gateway trace aussi ses propres certificats révoqués ; si la liste est
pleine, elle applique quand même la révocation de sa propre identité, et le journal
porte une erreur. Une demande de certificat vaut PAR-42 au plus, une demande de récupération
PAR-43, et une campagne vise PAR-44 cibles au plus.

Une révocation ne se programme pas à l'avance : Astra refuse toute révocation à
effet futur (SRS-PKI-044), et la gateway applique aussitôt celle qu'elle reçoit.
Orion garde, dans la limite PAR-41, celle que son horloge en retard juge future,
et l'applique à sa date.

Une révocation ne touche ni la table des pairs ni le slot PSK : le tunnel monté
continue. En `ml_kem`, le renouvellement est ensuite refusé et la gateway retire le
PSK à sa limite. En `static_psk`, rien ne le borne : seul le retrait du pair coupe.

Fenêtre d'une transition : `not_before < activation_at < not_after`, avec un
recouvrement borné par PAR-22. Le candidat n'est accepté que si l'heure de la
gateway précède la fin du bail.

### SDD-MEC-15 — Mise à jour de confiance

1. Orion signe une demande qui contient l'empreinte de son état complet.
2. La gateway identifie Orion par son adresse de tunnel et relaie à Astra.
3. Astra rend un manifeste signé, puis des fragments : PAR-38 objets au plus,
   PAR-39 par objet.
4. Orion vérifie le manifeste, puis chaque fragment contre lui.
5. Orion recalcule l'empreinte de son état. Si elle a changé, il abandonne tout.
6. Il applique les objets dans l'ordre fixé, sur une copie : autorités, clé de
   service et émetteur, identité de gateway, génération client, révocations,
   statuts. Chaque objet est vérifié par sa propre autorité.
7. Il écrit la copie en une seule opération. Un échec antérieur laisse l'état
   courant intact.

Un manifeste n'accorde aucun droit : il ordonne des objets qui se vérifient
seuls. Le document hors ligne suit les étapes 5 à 7 sous la signature de `CA-PQ`,
prise dans le profil local et jamais dans le document.

Orion interroge à la connexion, puis toutes les PAR-58. Après une erreur, il reprend au bout
de 5, 15 puis 60 minutes. La gateway relaie à Astra une demande d'un poste à jour dans deux
cas seulement : une rotation d'autorité est en préparation, ou la gateway a connu une
révocation. PAR-59 borne ces relais. Un poste absent pendant toute la préparation d'une
rotation la manque, et aucune réparation n'existe ensuite.

### SDD-MEC-16 — Fichiers partagés et verrous

| Fichier | Écrivains |
| --- | --- |
| `network.toml` | commit d'une négociation, API, démarrage, `peer add`, `peer remove`, `init-ipv6-prefix` |
| `static-psk.hvlt` | `peer remove`, adoption au démarrage, rotation d'identité, purge du démon |

Chaque écrivain tient un verrou consultatif (`flock`) sur un fichier voisin
`.lock`, de sa lecture à son écriture, PAR-45 au plus. Verrou non obtenu : rien
n'est écrit et l'opération échoue. Seule la révocation passe outre, et le dit.

Ordre de prise : le verrou de `network.toml`, puis la configuration en mémoire.
L'ordre inverse bloquerait tous ses lecteurs derrière un détenteur suspendu. Aucun
chemin ne tient les deux verrous de fichier.

L'élévation d'un plancher n'édite que cette valeur dans le fichier lu sur le
moment : elle ne réécrit pas la configuration en mémoire, qui peut être plus
ancienne.

Le verrou ordonne les écritures, pas leur contenu. Une modification par l'API est
donc refusée si, sous le verrou, la configuration courante ou le fichier a changé
depuis qu'elle a été construite. Un retrait n'est jamais refusé pour cela : il édite
le fichier tel qu'il est. L'API publie dans l'ordre où elle écrit, et le veilleur lit
et publie sous le même verrou. Une édition à la main ne prend pas le verrou.

### SDD-MEC-17 — PSK statiques et publications

Une publication (rechargement ou API) porte les numéros d'admission et le compte
d'écritures de PSK lus avec sa configuration. À l'application :

| Situation du pair | PSK retenu |
| --- | --- |
| retiré depuis la lecture | celui de la configuration courante, ou aucun |
| PSK écrit depuis la lecture | celui de la configuration courante |
| PSK neuf fourni par la source | le PSK neuf, même sur un candidat posé |
| dernier PSK statique répété | le PSK en cours ; reposé s'il n'y en a plus de négocié |
| ancien PSK déjà remplacé | refusé : le PSK en cours reste |
| identité modifiée | aucun, sauf un PSK neuf fourni avec elle |

« Neuf » : jamais tenu par ce pair depuis le démarrage. La gateway le reconnaît
par des empreintes SHA-256 gardées en mémoire ; un redémarrage les oublie.
Planchers et épingles sont relus à l'application et à l'écriture : une publication
ancienne ne les abaisse pas.

Table scellée au démarrage :

| État de la table | Effet |
| --- | --- |
| lisible | les PSK complètent ceux du fichier, qui l'emporte |
| absente | pairs posés comme déclarés, selon la règle 6 de MEC-11 |
| présente, illisible | tout pair sans PSK connu est posé sous une clé aléatoire que personne ne détient |
| entrée d'une autre admission | ce pair est posé sous une telle clé ; l'entrée reste |
| ancien format | chaque entrée est liée à l'admission du pair présent, puis la table est réécrite |

Chaque entrée porte l'empreinte SHA-256 de l'identifiant d'admission et des deux
épingles du pair. L'identifiant, tiré par `peer add` ou par l'API, est dans
`network.toml` : il distingue une réadmission d'un fichier inchangé.

Une rotation d'identité écrit la table réenveloppée à côté, scelle l'identité,
puis remplace la table. Au démarrage, le fichier voisin remplace une table que
l'identité n'ouvre pas, et disparaît si elle s'ouvre.

Limite : un pair retiré puis réécrit à la main tel qu'il était, sans que le démon ait
vu le retrait, passe inaperçu et garde son PSK.

### SDD-MEC-18 — De la commande à son effet

Accepter une commande n'est pas l'avoir réalisée. Une modification passe par ces
étapes :

```mermaid
flowchart LR
    A[reçue] --> B[validée] --> C[enregistrée] --> D[mise en file] --> E[appliquée]
    B --> R[refusée]
    D --> X[refusée à l'application]
```

| Commande | Un succès veut dire | L'application se constate par |
| --- | --- | --- |
| modification ou retrait par l'API | enregistrée et mise en file | l'état de la gateway, relu ensuite |
| `heliosd peer add`, `heliosd peer remove` | enregistrée ; le démon la relit en PAR-49 | la commande de retrait échoue si le démon en marche refuse le fichier ; sinon l'état de la gateway |

**Conception visée, non disponible par l'API** : la réponse distingue « enregistrée »
et « appliquée », et un refus à l'application remonte à l'appelant. Tant qu'elle
manque, une interface ne doit pas présenter un retrait comme effectif avant d'avoir
relu l'état.

### SDD-MEC-19 — Protection du poste

Comportement décidé le 24 décembre 2026 (ADR-001 §3 bis, amendement), réalisé le 25.

Principe : pas de pare-feu sur le poste. Orion monte l'adaptateur et ses routes dès la
demande, avec un pair placé **sous une clé aléatoire que personne d'autre n'a** : aucun
handshake n'aboutit, WireGuard capte les flux du profil (`AllowedIPs`) et les jette. Les
autres flux ne sont pas touchés. Quand la négociation réussit, le même adaptateur reçoit
le vrai pair. Un pair sans adresse de gateway, d'abord envisagé, n'est pas possible : la
bibliothèque du pilote Windows l'exige.

| Moment | Action |
| --- | --- |
| demande de connexion | résoudre le nom de la gateway, monter l'adaptateur, puis négocier |
| nouvel essai | réutiliser l'adresse déjà résolue ; l'adaptateur reste |
| la connexion demandée échoue | retirer l'adaptateur, puis afficher l'échec : l'accès est rétabli |
| connexion classique sans handshake après PAR-60 | échec, comme ci-dessus |
| un tunnel établi se perd | l'adaptateur reste, même si la reprise automatique échoue |
| changement de profil | l'ancien tunnel reste jusqu'au montage du nouveau |
| déconnexion voulue, verrouillage `nomade` | retirer l'adaptateur |
| mort du moteur | l'accès est rétabli : sous Windows, l'adaptateur disparaît avec lui ; sous Linux, le gardien le retire |
| mort de l'interface | le moteur retire l'adaptateur et s'arrête |

**Poser la clé sans ouvrir de trou (ECA-59).** Sous Linux, reconfigurer une interface retire un
instant ses adresses, donc ses routes. Orion ne remplace donc que le pair quand
l'interface porte déjà les mêmes adresses, les mêmes préfixes et le même pair : c'est le cas
à la pose de la vraie clé et au renouvellement. Avant de s'y fier à une pose, il relit les routes et
les adresses de l'adaptateur (un renouvellement les relit après, et signale ce qui manque) ; sous Linux, la route par défaut IPv4, posée dans une table
à part, n'est pas relue, mais chaque pose la remet. Ce que la dernière configuration n'a pas pu poser,
par exemple l'IPv6 sur un poste qui n'en a pas, ne provoque pas de nouvelle
configuration ; ce qui est revenu depuis, puis disparaît encore, en provoque une. Une MTU
de lien qui change est réglée seule, à la pose suivante de l'interface ; un simple
renouvellement ne la relit pas. La MTU de l'interface ne descend jamais sous 1280 octets si
le profil capte de l'IPv6, que le système retirerait en dessous.

L'interface est reconfigurée quand l'un de ces réglages change alors qu'elle est montée, soit
à un changement de profil sans déconnexion, quand une adresse ou une route a disparu depuis,
et sous Windows quand l'adresse d'une gateway qui écoute sur le port 53 change. Sous Linux,
Orion relit d'abord le noyau : une interface qui porte déjà tout ne prend encore que son
pair. Sinon il pose à côté de chaque route du tunnel une **route de garde** `unreachable`, de
dernier rang, retirée dès que la route du tunnel est revenue. Entre les deux, et après une
pose qui échoue, le trafic du profil est refusé, il ne sort pas. La pose suivante, le retrait
de l'adaptateur et le démarrage du moteur retirent ces routes ; si le moteur meurt avant, le
gardien les retire.

**Le gardien (Linux, ECA-60).** L'interface WireGuard appartient au noyau : elle survit au
moteur. Avant de la créer, Orion lance donc son propre exécutable avec `--adapter-guard`. Ce
processus attend sur un tube que seul le moteur tient. Quand le tube se ferme, le moteur est
mort : le gardien retire l'interface, ses règles de routage, son DNS et les routes de garde.
Il ne reçoit ni profil ni clé, et ignore les demandes d'arrêt ordinaires : une session qui se
ferme arrête Orion et son gardien ensemble. Orion le tue après un retrait normal, et en lance
un autre à la pose suivante s'il a disparu. S'il ne peut pas être lancé, la connexion
continue et le journal le dit. Limite : si le gardien n'a pas pu démarrer, ou s'il est tué de force avec le moteur,
l'interface et ses routes restent jusqu'à une nouvelle connexion suivie d'une déconnexion, ou
un redémarrage du poste. Le démarrage d'Orion ne retire que les routes de garde : l'interface
peut servir à une autre instance. Pour les seules routes de garde, le responsable a accepté ce
reste le 26 décembre 2026. Autre limite : un Orion relancé qui se connecte pendant les quelques
millisecondes de ce nettoyage perdrait son interface.

Sous Windows, les adresses et les routes restent (ECA-61). La bibliothèque arrêtait puis
relançait l'adaptateur pour changer sa MTU, et le trafic sortait entre les deux : Orion pose la
MTU à part, sans arrêt.

**Une gateway prise dans le tunnel (Linux, ECA-81).** Sous un tunnel partagé dont un réseau
contient la gateway, les paquets chiffrés suivent les routes ordinaires et peuvent repartir
dans le tunnel. Orion demande donc au noyau par où sort un paquet vers la gateway : avant
chaque essai de négociation, pour toutes les adresses résolues, puis une fois la vraie clé
posée, pour l'adresse retenue. Il écarte les adresses qui passent par le tunnel : l'une d'elles
pourrait répondre la première à travers un tunnel encore vivant. S'il n'en reste aucune, ou si
l'adresse WireGuard d'un autre hôte y passe, l'essai échoue en nommant le réseau. Les essais
ordinaires se poursuivent, car le poste peut changer de réseau entre deux : l'échec d'une
connexion négociée demandée s'affiche donc après environ 22 secondes ; celui d'une connexion
classique, tout de suite. En tunnel complet la question ne se pose pas : ces paquets sont
marqués et sortent à côté.

**Changer de profil sans déconnexion (ECA-65).** Le système garde une partie de l'ancien
profil : ses adresses et ses routes sous Windows, ses routes IPv6 sous Linux. Une fois le
nouveau profil posé, Orion retire ce que lui seul demandait. Sous Windows, retirer une adresse
emporte la route de son réseau, parfois la seule d'un préfixe voulu : d'autres routes couvrent
donc chaque préfixe du nouveau profil pendant l'échange. Si le système refuse un retrait, le
journal le dit et la pose suivante recommence.

Limite : si une route du nouveau profil n'a pas pu être posée, celles de l'ancien dans la même
famille, IPv4 ou IPv6, restent jusqu'à la déconnexion, même si la route revient. Ce trafic est
bloqué, il ne sort pas en clair. L'interface signale la route qui manque, pas ces flux bloqués.
Sous Windows, une route de couverture peut rester de même : pour une adresse seule, elle
bloque aussi l'adresse voisine.

| Profil | Ce que voit l'utilisateur pendant une connexion qui échoue |
| --- | --- |
| tunnel partiel | Internet marche tout du long ; seules les adresses du réseau distant sont bloquées pendant les essais |
| tunnel complet | Internet est coupé pendant les essais (PAR-20), puis revient seul |

**Exceptions.** Quand une connexion demandée échoue, l'accès revient dès le retrait de
l'adaptateur, avant l'affichage de l'échec : environ deux secondes avant, constaté sous
Windows. Rien n'est retenu tant que le nom de la gateway n'est pas résolu : il n'y
a pas encore d'adresse à donner au pilote. Un tunnel partiel classique sans keepalive ne
parle que si l'utilisateur envoie quelque chose : son silence n'est pas un échec. Si le
pilote refuse de retirer l'adaptateur, l'erreur le dit et indique de se déconnecter.

La négociation sort par l'interface physique, hors du tunnel : par le choix de
l'interface sous Windows, par la marque des paquets de WireGuard sous Linux. Après une panne, la
règle DNS de Windows peut rester, mais elle ne désigne que des résolveurs publics : les
noms se résolvent encore.

**Risques acceptés** : SEC-RIS-01 et SEC-RIS-10.

Sous Linux, un essai avec le vrai pilote confirme la capture, la sortie de la négociation
et le rétablissement. La CI le confirme avec celui de Windows, vraies connexions vers
Internet comprises : négociation routes posées, pose de la vraie clé, reconfiguration. Reste
à vérifier une récupération par Astra après une connexion échouée.

## 5. Limites connues

Limites acceptées de la conception actuelle, avec ce qui les lèverait.

| ID | Limite | Pourquoi | Levée par |
| --- | --- | --- | --- |
| SDD-LIM-01 | si le moteur ou l'interface d'Orion meurt, l'adaptateur disparaît et le trafic du poste repart en clair | choix du responsable : un Orion en panne ne coupe pas le poste (SRS-ORI-023) | aucune : risque accepté, SEC-RIS-01 |
| SDD-LIM-02 | sous Linux, Orion n'enregistre aucun profil protégé | pas de racine matérielle intégrée | une intégration TPM ou trousseau sous Linux |
| SDD-LIM-03 | une nouvelle identité de gateway exige un redémarrage de `heliosd` | l'identité est chargée au lancement | un rechargement du serveur de négociation |
| SDD-LIM-04 | la restauration complète d'un poste à un état ancien n'est pas détectée | aucun compteur non restaurable côté poste | un compteur matériel côté poste |
| SDD-LIM-05 | le secret de la fenêtre TPM est lisible par un autre système signé démarré pendant la fenêtre | la bibliothèque TPM n'expose pas la politique nécessaire | une politique liée au compteur de redémarrage |
| SDD-LIM-06 | Astra n'est pas une source de fraîcheur indépendante de la gateway | même machine | un témoin externe |
| SDD-LIM-07 | deux clés matérielles ne prouvent pas deux personnes | un seul opérateur | un quorum d'opérateurs |
| SDD-LIM-08 | certains paquets « trop gros » hors d'une connexion suivie sont rejetés | priorité au suivi de connexion | une règle ciblée, si un besoin est mesuré |
| SDD-LIM-09 | Orion n'est pas reconstructible à l'identique | chaîne Windows non déterministe | un environnement de fabrication figé |
| SDD-LIM-10 | la première installation n'a pas de racine de confiance locale | le trousseau arrive avec le lot | vérification hors bande par l'opérateur |
| SDD-LIM-11 | sous Linux, un DNS déjà appliqué reste jusqu'à la déconnexion si la gateway cesse d'en proposer | la bibliothèque d'adaptateur ignore une liste vide | une évolution de cette bibliothèque |
