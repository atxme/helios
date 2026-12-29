# SAD — Description de l'architecture logicielle

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document donne
la **structure** du système : contexte, frontières de confiance, composants,
processus et privilèges. Le comportement interne est dans le [SDD](SDD.md), les
interfaces dans l'[ICD](ICD.md), les raisons dans les [ADR](../adr/README.md).

| Vue | Objet | Section |
| --- | --- | --- |
| `SAD-CTX` | contexte et frontières de confiance | [§1](#1-contexte) |
| `SAD-CMP` | composants | [§2](#2-composants) |
| `SAD-PRO` | processus et privilèges | [§3](#3-processus-et-privilèges) |
| `SAD-DEF` | pannes et leur portée | [§4](#4-domaines-de-panne) |

## 1. Contexte

### SAD-CTX-01 — Vue d'ensemble

```mermaid
flowchart LR
    subgraph Poste
        UI[Interface Orion<br/>non élevée]
        EN[Moteur Orion<br/>élevé]
        UI <-->|canal local| EN
    end
    subgraph Gateway
        HD[heliosd]
        KN[noyau Linux<br/>WireGuard + nftables]
        TPM[(TPM 2.0)]
        subgraph Conteneur
            AS[Astra]
        end
        HD -->|Netlink| KN
        HD --> TPM
        HD <-->|mTLS, pont privé| AS
    end
    ED[Éditeur<br/>hors ligne] -.->|artefacts signés| HD
    EN <-->|WireGuard UDP| KN
    EN <-->|QUIC négociation| HD
    EN <-->|HTTP dans le tunnel| HD
    EN -.->|HTTPS public<br/>secours| AS
    KN --- LAN[LAN]
    KN --- WAN[Internet]
```

### SAD-CTX-02 — Frontières de confiance

| Frontière | De | Vers | Ce qui la garde |
| --- | --- | --- | --- |
| réseau public | Internet | port de négociation | validation d'adresse, quotas, TLS mutuel, signature |
| réseau public | Internet | guichet d'enrôlement | admission signée `CA-PQ`, réponse signée par la gateway, quotas ; aucun certificat client |
| tunnel | pair admis | API de la gateway | adresse de tunnel unique, liée à une clé par WireGuard |
| administration | pair | routes d'administration | drapeau `admin` du pair, relu à chaque requête |
| hôte local | processus local | socket d'administration | identité fournie par le noyau |
| conteneur | Astra | `heliosd` | pont privé, règles fixes, TLS mutuel épinglé |
| poste | interface | moteur élevé | droits du canal, contrôle du processus client |
| livraison | canal quelconque | installateur | deux signatures vérifiées avec un trousseau compilé |
| autorité | poste opérateur | coffre `CA` | clé matérielle présente et vérifiée |

### SAD-CTX-03 — Principe d'autorité

Chaque information a un seul détenteur qui fait foi :

| Information | Détenteur |
| --- | --- |
| pairs admis, adresses, drapeaux `admin`, planchers | `network.toml` sur la gateway |
| PSK en vigueur et génération du slot | mémoire de `heliosd` |
| politique de pare-feu | dérivée de la configuration et de l'état, jamais saisie |
| générations de certificats clients | registre de certificats de la gateway |
| campagnes, délégations, audit | registre d'Astra |
| clés d'autorité | coffre ouvert sur le poste opérateur |
| dernière séquence installée | état de l'installateur |

## 2. Composants

### SAD-CMP-01 — Carte des composants

Les dépendances vont vers le bas ; aucune ne remonte.

```mermaid
flowchart TB
    ORIUI[apps/orion] --> ENG[orion-engine] --> CORE[orion-core]
    ORIUI --> OPER[astra-operator]
    HD[heliosd] --> API[helios-api]
    HD --> FW[helios-firewall]
    HD --> WG[helios-wireguard]
    HD --> TPM[helios-tpm]
    HD --> PROV[helios-provisioning]
    HD --> CH[astra-channel]
    API --> FW & WG & PROV & UPD[helios-update] & CH
    AST[astra] --> CH
    CORE --> KN[aether-key-negotiation]
    HD --> KN
    TPM --> ESC[helios-escrow]
    CORE & TPM & OPER --> VLT[aether-vault]
    OPER --> FID[aether-fido]
    KN & VLT & FID & CH & ESC & FW & PROV & UPD --> AE[aether]
```

`orion-core` est aussi une dépendance **de test** de `heliosd`, pour les essais
d'interopérabilité entre les deux côtés du protocole. Elle n'entre pas dans le
binaire livré.

| ID | Composant | Responsabilité | Ne fait pas |
| --- | --- | --- | --- |
| SAD-CMP-02 | `aether` | types partagés, états, politique, messages signés, certificats, signatures, aléa | aucun accès réseau ni noyau |
| SAD-CMP-03 | `aether-key-negotiation` | transport QUIC/TLS de la négociation, quotas, cadrage | ne connaît ni WireGuard ni la CA |
| SAD-CMP-04 | `aether-vault` | conteneur chiffré HVLT | ne choisit pas la clé |
| SAD-CMP-05 | `aether-fido` | dialogue avec les clés FIDO2 | ne décide d'aucune autorisation |
| SAD-CMP-06 | `helios-firewall` | politique → règles → transaction Netlink | ne lit pas la configuration |
| SAD-CMP-07 | `helios-wireguard` | interface et pairs WireGuard du noyau | ne décide pas de l'admission |
| SAD-CMP-08 | `helios-provisioning` | admission, attribution d'adresses, registre de certificats | ne parle pas au noyau |
| SAD-CMP-09 | `helios-tpm` | scellement, rescellement, fenêtre, récupération | |
| SAD-CMP-10 | `helios-escrow` | chiffrement du séquestre WireGuard vers une clé hors gateway | |
| SAD-CMP-11 | `helios-update` | vérification des manifestes, anti-retour, dépôt | n'installe pas |
| SAD-CMP-12 | `helios-api` | routeur HTTP, autorisation, console, WebSocket | ne modifie pas le noyau directement |
| SAD-CMP-13 | `heliosd` | orchestration : démarrage, état, négociation, transactions | |
| SAD-CMP-14 | `astra-channel` | TLS mutuel épinglé entre Astra et la gateway | |
| SAD-CMP-15 | `astra` | registre, émission déléguée, campagnes, audit | ne détient pas les clés `CA` en clair |
| SAD-CMP-16 | `astra-operator` | gestes d'autorité, coffre, approbations, signature | |
| SAD-CMP-17 | `orion-core` | profils, coffre local, client de négociation, renouvellements, adaptateur | |
| SAD-CMP-18 | `orion-engine` | service élevé et son protocole local | n'affiche rien |
| SAD-CMP-19 | `apps/orion` | interface Tauri, espace opérateur | ne voit aucune clé privée |
| SAD-CMP-20 | `helios` (outil) | administration en ligne de commande, séquestre | |
| SAD-CMP-21 | `helios-installer` | revérifie, bascule et restaure une version | n'utilise pas le réseau |
| SAD-CMP-22 | `helios-publisher`, `xtask` | signature éditeur, fabrication, contrôle de reproductibilité | |

## 3. Processus et privilèges

| ID | Processus | Compte | Privilèges | Confinement |
| --- | --- | --- | --- | --- |
| SAD-PRO-01 | `heliosd` | root, groupe `tss` | `CAP_NET_ADMIN`, `CAP_NET_RAW` seulement | système en lecture seule hors de son état, sans core dump, trousseau noyau privé, journal séparé |
| SAD-PRO-02 | `helios-installer` | root, à la demande | écrit les versions installées, pilote le service | sans réseau, déclenché par un fichier |
| SAD-PRO-03 | Astra | uid dédié en conteneur | aucune capacité | racine en lecture seule, un seul volume, la clé remise par `heliosd` en lecture seule, ni socket Docker ni TPM |
| SAD-PRO-04 | moteur Orion (Windows) | administrateur | adaptateur réseau, coffre | un seul client admis |
| SAD-PRO-05 | interface Orion | utilisateur | aucun | ne reçoit que des vues expurgées |
| SAD-PRO-06 | expiration de fenêtre TPM | root, minuterie | efface l'index NV | processus court |

La liste exacte des privilèges de SAD-PRO-01 et SAD-PRO-03 est à
l'[ICD §2.1](ICD.md#21-privilèges-des-services).

### SAD-PRO-07 — Pourquoi deux processus Orion

L'interface traite du contenu et du rendu web ; le moteur tient les clés. Les
séparer fait qu'un programme non élevé du même compte, y compris une interface
compromise, n'atteint pas le coffre. Le moteur contrôle le compte, l'identifiant
de processus, l'exécutable et l'heure de création de son client.

## 4. Domaines de panne

Ce qu'une panne arrête, et ce qu'elle n'arrête pas.

| ID | En panne | S'arrête | Continue | Reprise |
| --- | --- | --- | --- | --- |
| SAD-DEF-01 | `heliosd` | négociations, API, renouvellements ; après un arrêt ordonné, tout le trafic | les règles de pare-feu en place ; après un arrêt brutal, l'état du noyau reste tel quel jusqu'au redémarrage | redémarrage automatique après 2 s en cas d'échec ; les postes renégocient |
| SAD-DEF-02 | TPM de la gateway | le démarrage | un `heliosd` déjà lancé | récupération autorisée (SYS-24) |
| SAD-DEF-03 | Astra | renouvellement et campagnes de certificats | tunnels, PSK, admission locale | redémarrage du conteneur |
| SAD-DEF-04 | hôte de la gateway | tout, Astra comprise : même machine | le poste garde son adaptateur, sans trafic en clair | remise en route de l'hôte |
| SAD-DEF-05 | moteur Orion | le tunnel du poste ; **le trafic repart en clair** par choix (SRS-ORI-023) | les autres postes | relancer Orion |
| SAD-DEF-06 | interface Orion | le moteur démonte le tunnel : même effet que SAD-DEF-05 | les autres postes | relancer Orion |
| SAD-DEF-07 | poste opérateur ou clés matérielles | admission par invitation, révocation, cérémonies | le service rendu aux postes admis ; le retrait par un pair administrateur | clé de secours |
| SAD-DEF-08 | horloge d'un côté | nouvelles négociations au-delà de PAR-17 d'écart | tunnel monté, jusqu'au renouvellement | synchroniser l'horloge |
