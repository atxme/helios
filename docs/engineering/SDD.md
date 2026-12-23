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
une erreur mène à `failed`. Toute autre transition est refusée. Une question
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
    revoked --> [*]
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

Ordre des contrôles d'une requête : défi, forme, horodatage, identité visée,
pair, plancher, certificat PQ, empreinte admise, signature, répétition,
concurrence et repos, réservation. Les contrôles bon marché passent avant la
cryptographie.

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

### SDD-SEQ-05 — Fin de vie d'un PSK

| Cause | Décideur | Observation |
| --- | --- | --- |
| déconnexion volontaire | Orion | libération signée, avant de démonter l'adaptateur |
| âge ou volume | gateway | horloge qui compte la veille ; octets du noyau, remise à zéro comprise |
| silence | gateway | handshake plus vieux que le seuil |
| révocation | gateway | retrait du pair |

La gateway ne dépend jamais du client pour retirer un secret.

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

Un échec, un handshake périmé ou une négociation perdue laissent l'adaptateur et
ses routes en place : le trafic part dans un tunnel muet et n'est pas envoyé en
clair. Seule la déconnexion demandée par l'utilisateur, ou le verrouillage d'un
profil `nomade`, démonte l'adaptateur.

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
Le choix se fait une fois, au lancement : par l'option `--dev`, ou de lui-même si
le noyau est celui de WSL2 et que le module WireGuard n'y est pas chargé. Ce
second cas contredit SRS-TUN-009 (ECA-20). Hors de WSL2, aucun chemin d'erreur ne
passe de la réalisation réelle à la simulation.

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
recalculé.

### SDD-MEC-07 — Délégation d'émission

`CA-PQ` signe une autorisation bornée pour la clé d'Astra. La gateway et Orion
la revérifient à chaque usage, avec l'empreinte de politique épinglée dans leur
profil. Compromettre Astra permet de renouveler des pairs déjà admis jusqu'à
l'échéance, rien d'autre.

### SDD-MEC-08 — Quotas du port public

Du moins cher au plus cher : validation d'adresse sans état, quota par source,
plafond global, TLS mutuel, quota par identité, durée absolue de connexion. Une
source IPv6 est comptée par `/64`.

### SDD-MEC-09 — Erreurs

Côté public : trois codes, sans cause. Côté journal local : la cause complète et
le pair. Les types qui portent un secret n'ont pas de représentation affichable.

### SDD-MEC-10 — DNS des clients

La gateway propose, l'utilisateur peut remplacer, l'adaptateur applique. La
gateway n'est pas elle-même un résolveur : les requêtes traversent le tunnel
puis son NAT.

## 5. Limites connues

Limites acceptées de la conception actuelle, avec ce qui les lèverait.

| ID | Limite | Pourquoi | Levée par |
| --- | --- | --- | --- |
| SDD-LIM-01 | si le processus Orion meurt, l'adaptateur disparaît et le trafic du poste repart en clair | Orion n'a pas de pare-feu local | un filtrage système côté poste |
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
