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
[registre des écarts](ECARTS.md) si c'est la source qui est fausse.

## 2. Documents

| Document | Désignation | Contenu | État |
| --- | --- | --- | --- |
| [CONOPS](CONOPS.md) | Concept of Operations | contexte d'exploitation, acteurs, cas d'utilisation, modes | rédigé |
| [SyRS](SyRS.md) | System Requirements Specification | exigences du système entier, modes, hypothèses, contraintes | rédigé, 32 exigences |
| [SRS](SRS.md) | Software Requirements Specification | exigences logicielles avec critère d'acceptation, paramètres, glossaire | rédigé, 414 exigences |
| [SAD](SAD.md) | Software Architecture Description | contexte, composants, processus et privilèges, domaines de panne | rédigé |
| [SDD](SDD.md) | Software Design Description | états, séquences, données, mécanismes, limites | rédigé |
| [ICD](ICD.md) | Interface Control Document | ports, routes, messages, fichiers, commandes | rédigé, hors options secondaires |
| [ADR](../adr/README.md) | Architecture Decision Records | raisons des choix | existants, à réduire à leur rôle |
| [SEC](SEC.md) | Security Documentation | biens, adversaires, scénarios, risques résiduels | rédigé |
| [CRYPTO-SPEC](CRYPTO-SPEC.md) | Cryptographic Specification | algorithmes, clés, octets signés, dérivations | rédigé, à l'octet |
| [VTP](VTP.md) | Verification Test Plan | méthodes, environnements, campagnes, essais système, critères | rédigé |
| [REGRESSION](REGRESSION.md) | Régression sélective | audit, choix, mesures et limites | expérimentation locale |
| [VTR](VTR.md) | Verification Test Report | résultats | tests automatisés concluants ; aucun essai sur cible |
| [RTM](RTM.md) | Requirements Traceability Matrix | exigence → conception → code → test → verdict | complète ; 327 lignes dont les tests restent à relire |
| [PERF](PERF.md) | Performance Documentation | objectifs, limites, méthodes, mesures | 13 objectifs à chiffrer ; presque aucune mesure |
| [SBOM](SBOM.md) | Software Bill of Materials | dépendances, licences, contrôles | rédigé ; pas de fichier normalisé |
| [FORMAL-MAPPING](FORMAL-MAPPING.md) | Formal verification mapping | obligations, hypothèses, menaces et écarts de la campagne formelle, face à ce dossier | provisoire ; aucune preuve disponible |
| [ECARTS](ECARTS.md) | registre des écarts | ce que le logiciel ne tient pas encore, gravité, décision, preuve | tenu à jour |
| [SPEC-A-CORRIGER](SPEC-A-CORRIGER.md) | textes à corriger | chaque passage de spécification à changer, ce qu'il doit dire, et qui le fait | tenu à jour |

[REPRISE](REPRISE.md) s'y ajoute le temps de la migration : sort de chaque
ancien document, contradictions entre anciens documents, conditions de bascule.
Il disparaîtra ensuite.

Les ADR restent dans `docs/adr/` : ils sont cités par le code et par `AGENTS.md`
à cet emplacement.

```mermaid
flowchart LR
    CONOPS --> SyRS --> SRS --> SAD --> SDD
    SAD --> ICD
    SDD --> CRYPTO[CRYPTO-SPEC]
    SEC --> SyRS
    ADR -.->|justifie| SAD
    SRS --> RTM
    SDD --> RTM
    SRS --> VTP
    SyRS -->|essais de bout en bout| VTP
    VTP --> VTR
    RTM --> VTR
    ECARTS -.->|non-conformités| RTM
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
- un écart entre l'exigence et le code s'écrit dans ECARTS, jamais en
  affaiblissant l'exigence ;
- une conception prévue mais pas encore disponible porte la mention « non
  disponible » et son écart.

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
| `ECA-<nn>` | écart | ECARTS ; REPRISE pour les contradictions entre documents |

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
  exigence retirée garde sa ligne avec la mention « retirée » et la raison. Une
  exigence découpée garde son numéro pour la première obligation ; les autres
  prennent un nouveau numéro ;
- ces préfixes sont distincts de ceux de la campagne de vérification formelle en
  cours (`ENR`, `ETAT`, `MEN`, `HYP`, `C-`, `D-`, `DEC-`…). Le rapprochement est
  fait dans [FORMAL-MAPPING](FORMAL-MAPPING.md), et là seulement.

## 5. Rédiger une exigence

Le but : deux ingénieurs qui travaillent séparément comprennent le même
comportement et rendent le même verdict.

1. **Une obligation.** Un seul « doit ». Si une partie peut réussir quand l'autre
   échoue, ce sont deux exigences.
2. **Un acteur.** Dire qui agit : la gateway, Orion, l'installateur. Ordre conseillé :
   acteur, action, objet, condition.
3. **Un critère d'acceptation.** Ce qu'on observe, avec la valeur à la borne quand
   il y en a une. Le critère fait partie de l'exigence et porte sur **le même acteur**
   qu'elle : le refus d'Orion ne prouve rien sur la gateway.
4. **Des mots vérifiables.** « Immédiatement », « résister », « nécessaire »,
   « borné » ou « dès que possible » ne suffisent pas : donner un délai, une
   charge, une liste ou un `PAR-nn`.
5. **Le comportement, pas la solution.** Le mécanisme va au SDD. S'il est imposé
   par la sécurité ou l'interopérabilité, l'exigence le dit et le justifie par sa
   source.
6. **Un champ d'application.** Mode, plateforme et exceptions sont écrits dans
   l'exigence ou dans l'introduction du domaine.
7. **Une valeur inconnue n'est pas inventée.** Elle s'inscrit à
   [PERF §2](PERF.md#2-objectifs) et l'exigence y renvoie.

| Avant | Après |
| --- | --- |
| « L'API doit borner la taille du corps de chaque requête. » Une limite de 100 Go suffirait. | « L'API doit refuser une requête dont le corps dépasse la limite de sa route. » Critère : un octet de trop reçoit `413` et ne modifie rien. |
| « Une invitation doit être signée, viser une gateway, expirer et n'être utilisable qu'une fois. » Quatre verdicts. | Quatre exigences : SRS-ADM-008, 026, 027 et 028. |

## 6. Méthodes de vérification

| Code | Méthode | Lieu |
| --- | --- | --- |
| `T` | test automatisé | dépôt, WSL2 compris |
| `C` | essai sur cible (noyau, TPM, Windows, clé FIDO2 réels) | matériel |
| `I` | inspection du code, d'une unité ou d'une configuration | dépôt |
| `A` | analyse ou raisonnement écrit | dépôt |
| `P` | preuve formelle | réservé ; accueil préparé dans FORMAL-MAPPING §9 |

Un `C` ne se coche jamais depuis WSL2.

## 7. Modifier ce dossier

1. Trouver l'exigence touchée. Si elle n'existe pas, l'ajouter au SRS avec le
   prochain numéro libre de son domaine.
2. La rattacher à un parent principal du SyRS et aux exigences auxquelles elle
   contribue, puis mettre à jour l'élément du SAD, du SDD, de l'ICD ou de
   CRYPTO-SPEC qui la réalise.
3. Mettre à jour sa ligne dans RTM, couverture et verdict compris, et sa ligne dans
   FORMAL-MAPPING si une obligation formelle la cite. Tout résultat formel qui la couvre
   passe alors « à revalider ».
4. Tant que l'ancienne documentation est normative, faire **aussi** la
   modification dans la source citée : sinon les deux divergent.

Contrôles à refaire après une modification :

- identifiants uniques, chaque référence définie, chaque chemin, test et lien
  existant ;
- chaque exigence : un seul « doit », un critère d'acceptation, un parent principal,
  une ligne dans la RTM ;
- chaque écart ouvert : reporté en « non conforme » dans la RTM.

Le script [`engineering_docs.py`](../../scripts/engineering_docs.py) fait ces
contrôles, ainsi que la concordance des verdicts, des écarts, des essais système et des
totaux publiés. Une fonction citée doit être un vrai test.
La CI le lance à chaque modification, code compris : renommer un test cité casse la
matrice et doit la mettre à jour. Il ne juge pas le sens : dire qu'un test prouve son
exigence reste une relecture.

```sh
python3 -B scripts/engineering_docs.py --base origin/main
```
