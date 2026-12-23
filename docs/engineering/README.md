# Documentation d'ingénierie Helios / Orion

Ce dossier décrit le système en deux temps séparés : **ce qu'il doit faire**
(exigences), puis **comment il le fait** (conception). Chaque élément porte un
identifiant stable, pour qu'un test, une revue ou une preuve puisse le nommer.

## 1. Statut

**Non normatif à ce jour.** Par décision du responsable (décembre 2026) :

1. l'ancienne documentation (`docs/adr/`, `docs/specification/`,
   `docs/ARCHITECTURE.md`, etc.) reste la référence tant que ce dossier n'est
   pas complet ;
2. une fois ce dossier complet, il devient la référence et l'ancienne
   documentation reprise est supprimée ;
3. le raccordement de la preuve formelle vient ensuite.

En cas de désaccord entre ce dossier et une source, **la source a raison** et
l'écart est à corriger ici, ou à inscrire au
[registre des écarts](REPRISE.md#4-registre-des-écarts) si c'est la source qui
est fausse.

## 2. Documents

| Document | Désignation | Contenu | État |
| --- | --- | --- | --- |
| [CONOPS](CONOPS.md) | Concept of Operations | contexte d'exploitation, acteurs, cas d'utilisation, modes | rédigé |
| [SyRS](SyRS.md) | System Requirements Specification | exigences du système entier, hypothèses, contraintes | rédigé |
| [SRS](SRS.md) | Software Requirements Specification | exigences logicielles, paramètres, glossaire | rédigé, haut niveau |
| [SAD](SAD.md) | Software Architecture Description | contexte, composants, processus et privilèges | rédigé |
| [SDD](SDD.md) | Software Design Description | états, séquences, données, mécanismes, limites | haut niveau ; à détailler par domaine |
| [ICD](ICD.md) | Interface Control Document | ports, routes, messages, fichiers, commandes | rédigé, hors options secondaires |
| [ADR](../adr/README.md) | Architecture Decision Records | raisons des choix | existants, à réduire à leur rôle |
| [SEC](SEC.md) | Security Documentation | biens, adversaires, scénarios, risques résiduels | rédigé |
| [CRYPTO-SPEC](CRYPTO-SPEC.md) | Cryptographic Specification | algorithmes, clés, octets signés, dérivations | négociation complète ; objets de certificats recensés |
| [VTP](VTP.md) | Verification Test Plan | méthodes, environnements, campagnes, critères | rédigé |
| [VTR](VTR.md) | Verification Test Report | résultats | première campagne : 3 échecs, aucun essai sur cible |
| [RTM](RTM.md) | Requirements Traceability Matrix | exigence → conception → code → test | générée, à relire ligne à ligne |
| [PERF](PERF.md) | Performance Documentation | objectifs, limites, méthodes, mesures | méthodes ; presque aucune mesure |
| [SBOM](SBOM.md) | Software Bill of Materials | dépendances, licences, contrôles | rédigé ; pas de fichier normalisé |

[REPRISE](REPRISE.md) s'y ajoute le temps de la migration : sort de chaque
ancien document, écarts constatés, conditions de bascule. Il disparaîtra
ensuite.

Les ADR restent dans `docs/adr/` : ils sont cités par le code et par `AGENTS.md`
à cet emplacement.

```mermaid
flowchart LR
    CONOPS --> SyRS --> SRS --> SAD --> SDD
    SAD --> ICD
    SDD --> CRYPTO[CRYPTO-SPEC]
    SEC --> SyRS
    ADR -.->|justifie| SAD
    SRS --> VTP --> VTR
    SRS --> RTM
    SDD --> RTM
    VTP --> RTM
```

Ordre de lecture : CONOPS, SyRS, SEC, SAD, puis le domaine voulu dans le SRS et
le SDD.

## 3. Où écrire quoi

| Contenu | Destination |
| --- | --- |
| qui utilise le système et comment | CONOPS |
| « Le système doit… », constatable de l'extérieur | SyRS |
| « `heliosd` / Orion doit… », vérifiable, sans dire comment | SRS |
| découpage, responsabilité, privilège | SAD |
| algorithme, ordre des opérations, état | SDD |
| port, chemin, route, champ, code d'erreur | ICD |
| octet signé, clé, dérivation, format chiffré | CRYPTO-SPEC |
| pourquoi ce choix plutôt qu'un autre | ADR |
| menace, risque accepté | SEC |
| comment vérifier, où, avec quel critère | VTP |
| ce qui a été vérifié, quand, avec quel résultat | VTR |
| chiffre mesuré de débit, latence, charge | PERF |
| comment déployer, exploiter, réparer | guides existants, hors de ce dossier |
| compte rendu daté, plan de lot | hors de ce dossier ; l'historique Git suffit |

Trois conséquences :

- une valeur chiffrée n'est écrite qu'une fois, au
  [tableau des paramètres du SRS](SRS.md#5-paramètres), sauf les tailles
  cryptographiques, dans CRYPTO-SPEC ; les autres documents citent
  l'identifiant ;
- un document décrit l'état voulu **au présent**, sans raconter comment on y est
  arrivé ;
- un écart entre l'exigence et le code s'écrit au registre des écarts, jamais
  en affaiblissant l'exigence.

## 4. Identifiants

| Forme | Objet | Document |
| --- | --- | --- |
| `UC-<nn>` | cas d'utilisation | CONOPS |
| `SYS-<nn>`, `SYS-CON-<nn>`, `SYRS-ENV-<nn>` | exigence système, contrainte, hypothèse | SyRS |
| `SRS-<domaine>-<nnn>`, `PAR-<nn>` | exigence logicielle, paramètre | SRS |
| `SAD-<vue>-<nn>` | élément d'architecture | SAD |
| `SDD-<vue>-<nn>` | élément de conception | SDD |
| `ICD-<nn>` | interface | ICD |
| `CRY-<nn>`, `CRY-KEY-<nn>` | algorithme, clé | CRYPTO-SPEC |
| `SEC-BIEN-`, `SEC-ADV-`, `SEC-SCN-`, `SEC-RIS-<nn>` | bien, adversaire, scénario, risque | SEC |
| `VTP-<nn>`, `VTP-ENV-<nn>` | campagne, environnement | VTP |
| `VTR-<nn>` | résultat | VTR |
| `PERF-<nn>`, `PERF-MET-<nn>` | objectif, méthode | PERF |
| `ECA-<nn>` | écart | REPRISE |

Domaines d'exigences :

| Code | Domaine | Code | Domaine |
| --- | --- | --- | --- |
| `TUN` | cycle de vie du tunnel et de la gateway | `SEC` | secrets au repos et en mémoire |
| `FW` | pare-feu | `TPM` | démarrage mesuré et récupération |
| `NET` | adressage et DNS des clients | `UPD` | livraison et mises à jour |
| `NEG` | protocole de négociation de clé | `API` | administration et autorisation |
| `PSK` | cycle de vie du slot PSK | `ORI` | client Orion |
| `ADM` | admission et enrôlement | `OPS` | exploitation et observabilité |
| `PKI` | certificats, Astra et autorité opérateur | | |

Règles :

- un identifiant attribué n'est **jamais** réutilisé ni renuméroté. Une
  exigence retirée garde sa ligne avec la mention « retirée » et la raison ;
- une exigence = une phrase, un seul « doit », un résultat observable ;
- ces préfixes sont distincts de ceux de la campagne de vérification formelle en
  cours (`ENR`, `ETAT`, `MEN`, `HYP`, `C-`, `D-`, `DEC-`…). Aucune équivalence
  n'est affirmée ici entre les deux.

## 5. Méthodes de vérification

| Code | Méthode | Lieu |
| --- | --- | --- |
| `T` | test automatisé | dépôt, WSL2 compris |
| `C` | essai sur cible (noyau, TPM, Windows, clé FIDO2 réels) | matériel |
| `I` | inspection du code, d'une unité ou d'une configuration | dépôt |
| `A` | analyse ou raisonnement écrit | dépôt |
| `P` | preuve formelle | réservé, aucune exigence ne l'utilise encore |

Un `C` ne se coche jamais depuis WSL2.

## 6. Modifier ce dossier

1. Trouver l'exigence touchée. Si elle n'existe pas, l'ajouter au SRS avec le
   prochain numéro libre de son domaine.
2. La rattacher à une exigence du SyRS, puis mettre à jour l'élément du SAD, du
   SDD, de l'ICD ou de CRYPTO-SPEC qui la réalise.
3. Mettre à jour sa ligne dans RTM.
4. Tant que l'ancienne documentation est normative, faire **aussi** la
   modification dans la source citée : sinon les deux divergent.

Contrôles à refaire après une modification : identifiants uniques, chaque
exigence présente dans RTM, chaque référence
définie, chaque chemin, test et lien existant.
