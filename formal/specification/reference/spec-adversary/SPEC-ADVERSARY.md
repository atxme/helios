---
task: SPEC-ADVERSARY
batch: B12
repo_sha: fc68cdd8
inputs:
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f   # lu en entier (376 lignes)
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # §2, §3, §4.3, §4.4, §9.1-9.2, §13 étape 8, §14, §15.1, §16, §17, §21 ; le reste par l'index AUD-01 et par script
  - path: docs/specification/ROTATION-CERTIFICATS.md
    git_blob_or_sha256: e14b521aff0cf643fcbfed761ee5e884072e2627   # §7.4, §9.3, §10.1, §15 seulement (l.1779-1800, 2739-2750, 2876-2900, 4325-4360)
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2   # non lu pour ce livrable
  - path: formal/specification/audit/aud-gate/gate.yaml
    git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d   # lu en entier
  - path: formal/specification/audit/aud-gate/AUD-GATE.md
    git_blob_or_sha256: 27fd9d9307f05194824e1e93d22bbf149233acd6   # §5 (profil d'adversaire) et tableau des exigences implicites ; le reste non relu
  - path: formal/specification/audit/aud-05/ambiguities.yaml
    git_blob_or_sha256: 5b04d5c2cf1d707c4ddf4f2e7849c88b3484fd9c   # entrées AMB-38, AMB-39, AMB-41, AMB-42, AMB-89, AMB-99 en entier ; liste des entrées dont lots contient SPEC-ADVERSARY ou SPEC-HYPOTHESES
  - path: formal/specification/audit/aud-06/implicit.yaml
    git_blob_or_sha256: 704ce0077821fe532441c4fab07bf5e19853b3b1   # IMP-01 à IMP-04, IMP-06, IMP-09, IMP-10, IMP-20, IMP-23, IMP-24, IMP-26, IMP-30, IMP-33
  - path: formal/specification/audit/aud-07/AUD-07.md
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d   # l.30-286 (corps en entier ; en-tête partiel)
  - path: formal/specification/audit/aud-08/AUD-08-gateway.md
    git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2   # §9 seulement
  - path: formal/specification/audit/aud-08/AUD-08-orion.md
    git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871   # §6 et §10 seulement
  - path: formal/specification/audit/aud-09/AUD-09.md
    git_blob_or_sha256: bef63866a0e64102a06e49ce614bb9bf0645c554   # recherche ciblée (adversaire, P-07) ; non lu en entier
  - path: formal/models/composition/cmp-01/NOTIONS.md
    git_blob_or_sha256: b49d9cc6396d01cb10e97ae846bfe9e3228f026e   # §2 (maillons et trous G1 à G13) et §3 (grille) ; §1 en extraits
  - path: formal/specification/audit/aud-03/coverage.yaml
    git_blob_or_sha256: 9aab4769691ed24a6a741287a25324453431cc41   # liste des 51 obligations et des revendications C-17.1, C-17.2, C-17.3
  - path: formal/specification/audit/aud-01/clauses-16-22.yaml
    git_blob_or_sha256: 49c9f68efcc2879e4a5db47df6b7d95732f0a744   # index des clauses, par script (clauses-00, 01-10, 11-15 aussi)
  - path: formal/specification/audit/aud-04/conflicts.yaml
    git_blob_or_sha256: 94054e002a946748de42767f1285fec05076e031   # CT-19 lu ; liste des identifiants par script
  - path: formal/governance/DECISIONS.md
    git_blob_or_sha256: 9ef72f65a93bc85a645e7c8192b85f4cef907136   # DEC-11 à DEC-16
  - path: formal/governance/gov-review/ARBITRAGE-B01.md
    git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01   # lignes N2, N3, N6, N7 seulement
  - path: formal/governance/OPEN-QUESTIONS.md
    git_blob_or_sha256: caafd2d5f45e514384c805cd91214f2996c5b162   # tableau Q-01 à Q-19
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf   # en entier
  - path: formal/AGENTS.md
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3   # en entier
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5   # en entier
  - path: formal/TASK-REGISTRY.yaml
    git_blob_or_sha256: a738434f9c5e6359500949a702261b58042bff63   # entrées SPEC-ADVERSARY, SPEC-HYPOTHESES et listes d'identifiants par script
tool:
  name: "n/a pour l'analyse (lecture documentaire) ; contrôle : python3 + PyYAML"
  version: "python 3.12.3, PyYAML 6.0.1"
command: >-
  python3 formal/specification/reference/spec-adversary/check_adversary.py   # depuis la racine du dépôt ; lit les sources par git show fced071d8946c6a9c04ce050b06a9d36b11aafc3:<fichier>
bounds: "n/a : aucun modèle exécuté, aucun outil de preuve. Baseline normative fced071d8946c6a9c04ce050b06a9d36b11aafc3."
verdict: ouverte
limits: >-
  Aucun verdict sur une obligation : « revendiquée », « hors revendication » et « ouvert » décrivent le texte. Les profils de statut lecture, precision et proposé sont des choix du producteur soumis à l'approbation du relecteur (DEC-13). ROTATION-CERTIFICATS.md lu seulement aux §7.4, §9.3, §10.1 et §15 : l'émetteur PQ délégué et les effets d'Astra reposent sur AUD-07. ADR-005, AUD-09 et AUD-05.md non relus en entier. Aucun code Rust ouvert ; les constats D-nn d'AUD-08 sont des constats de lecture. Les sources de CMP-01 (S01 à S47) sont citées d'après NOTIONS.md et CORPUS.md, non relues. Le script contrôle la forme et les citations, pas la justesse des lectures.
reviewer: "à désigner : relecteur distinct du producteur (Claude Sonnet 5.5, producteur)"
artifacts: "n/a : aucun artefact hors Git"
---

# SPEC-ADVERSARY : capacités, profils adverses et correspondance avec les scénarios MEN

Lot B12. Ce document précise le modèle d'adversaire du [catalogue canonique](../../../../docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md). Il ne le remplace pas et ne le modifie pas (DEC-01). Il ne modélise rien et ne rend aucun verdict. Les données sont dans `adversary.yaml`, contrôlées par `check_adversary.py`.

Lignes citées : celles de la baseline `fced071d8946c6a9c04ce050b06a9d36b11aafc3`. `l.N` désigne la ligne N du catalogue, sauf mention contraire.

## 1. Ce que contient le lot

- 54 capacités élémentaires, chacune avec détenteur, portée, instants et sources citées.
- 52 profils adverses, du plus faible au plus fort, avec relation d'inclusion contrôlée par script (32 catalogue, 1 contrat, 6 lecture, 12 precision, 1 proposé).
- Table des 30 scénarios MEN vers profils, capacités et obligations visées : aucun scénario n'est non couvert ; 9 sont marqués ambigus (§4).
- Table des 51 obligations : revendiquée sous, hors revendication sous, ouverte sous (avec la question).
- Instruction du profil `ADV-IMP-04` proposé par AUD-GATE : avis « à admettre », présenté comme proposition.
- Grille post-quantique : 3 objets, 2 modes, 2 types d'argument, 12 cases, aucune case `ml_kem` avec argument revu.
- Projection de chaque capacité sur Tamarin, TLA+ et les automates temporisés, avec ce qui n'est pas exprimable.
- 12 écarts du producteur (DEV-01 à DEV-12), listés pour approbation, aucun appliqué en silence.

**Vocabulaire.** *Instants* : `before` (avant la session ou la transaction), `during` (pendant), `after` (après la fin ou l'effacement pertinent), `deferred` (après l'expiration, la révocation ou le remplacement : divulgation différée). *Accès* : `export` (le secret est connu) ou `usage_only` (la clé est utilisable via un hôte qui la protège de l'export, catalogue l.79-81). *Modes* : `ml_kem`, `static_psk`, `both`.

## 2. Capacités élémentaires

Familles : network (5), time (4), fault (4), resource (6), actor (3), enrolment (3), disclosure (21), storage (3), host (4), quantum (1).

Chaque divulgation de secret est une capacité séparée. Les capacités `CAP-HOST-*` sont composites : leur champ `implies` liste ce qu'elles donnent, et le script vérifie que tout profil qui les porte porte aussi ce qu'elles impliquent. Ces listes sont une lecture du producteur.

| ID | Famille | Libellé | Détenteur | Portée | Instants | Base |
| --- | --- | --- | --- | --- | --- | --- |
| `CAP-NET-01` | network | Dolev-Yao actif sur le port public | adversaire réseau | toutes les connexions du port public | any | catalogue, capacity |
| `CAP-NET-02` | network | Contrôle actif des paquets WireGuard sur le WAN | adversaire réseau | sessions WireGuard, toutes générations | any | lecture, capacity |
| `CAP-NET-03` | network | Capture passive de longue durée | observateur passif | WAN, QUIC, WireGuard, fichiers publics | any | catalogue, capacity |
| `CAP-NET-04` | network | Observation des métadonnées | observateur passif | toute observation du WAN | any | catalogue, capacity |
| `CAP-NET-05` | network | Transcriptions applicatives en clair après coup | observateur disposant des transcriptions | sessions honnêtes passées | after | catalogue, capacity |
| `CAP-TIME-01` | time | Retard, rejeu et livraison tardive | adversaire réseau | message, connexion, gateway | any | catalogue, capacity |
| `CAP-TIME-02` | time | Manipulation de l'horloge de l'hôte Orion | propriétaire du poste Orion | poste client, processus Orion | any | catalogue, capacity |
| `CAP-TIME-03` | time | Manipulation de l'horloge de l'hôte gateway | propriétaire de l'hôte gateway | hôte gateway, processus heliosd | any | catalogue, capacity |
| `CAP-TIME-04` | time | Dérive, suspension et remise à zéro ordinaires | environnement | chaque acteur sur sa propre horloge | any | catalogue, environment |
| `CAP-FLT-01` | fault | Arrêt et redémarrage du processus à instant libre | environnement ou adversaire réseau | processus Orion, processus heliosd | any | catalogue, environment |
| `CAP-FLT-02` | fault | Échec d'E/S disque, écriture partielle | environnement | état durable de chaque hôte | any | catalogue, environment |
| `CAP-FLT-03` | fault | Échec, retard et remise à zéro du backend WireGuard | environnement | backend d'un hôte | any | catalogue, environment |
| `CAP-FLT-04` | fault | Aléa indisponible ou changement de processus du fournisseur | environnement | fournisseur DRBG d'un processus | any | catalogue, environment |
| `CAP-RES-01` | resource | Sources UDP non validées nombreuses | adversaire réseau | port public | any | catalogue, capacity |
| `CAP-RES-02` | resource | Source réelle unique non admise | adversaire réseau | une adresse IPv4 ou un préfixe IPv6 /64 | any | contrat, capacity |
| `CAP-RES-03` | resource | Pair admis multipliant sessions et adresses | pair admis malveillant | identité admise, gateway | any | catalogue, capacity |
| `CAP-RES-04` | resource | Entrées lentes, tronquées ou surdimensionnées | adversaire réseau ou pair admis | connexion, flux | any | catalogue, capacity |
| `CAP-RES-05` | resource | Botnet ou saturation de la bande passante | adversaire de ressources | lien réseau de la gateway | any | contrat, out_of_claim |
| `CAP-RES-06` | resource | Calcul borné classique | tout adversaire | global | any | lecture, environment |
| `CAP-ACT-01` | actor | Pair admis malveillant | pair admis | son identité (TLS, ML-DSA, WireGuard) et sa génération | any | catalogue, capacity |
| `CAP-ACT-02` | actor | Gateway distincte valide sous la même CA | gateway adversaire | gateway distincte | any | catalogue, capacity |
| `CAP-ACT-03` | actor | Demandeur non admis | demandeur | sa propre identité, hors admission | any | catalogue, capacity |
| `CAP-ENR-01` | enrolment | Fichiers d'enrôlement modifiés, intervertis ou mal remis | adversaire du canal de fichiers | fichiers d'enrôlement | any | catalogue, capacity |
| `CAP-ENR-02` | enrolment | Invitation ou profil sous une autre ancre ou vers une autre gateway | adversaire | invitation, profil | any | catalogue, capacity |
| `CAP-OOB-01` | enrolment | Confirmation hors bande contrôlée | canal hors bande | empreinte CA-PQ confirmée | before | catalogue, capacity |
| `CAP-DISC-01` | disclosure | Clé privée TLS du client | Orion (poste client, stockage protégé) | un pair, une génération TLS | before, during, after | catalogue, disclosure |
| `CAP-DISC-02` | disclosure | Clé privée ML-DSA du client | Orion | un pair, une génération PQ | before, during, after | catalogue, disclosure |
| `CAP-DISC-03` | disclosure | Clé privée WireGuard du client | Orion (WG-O) | un pair | before, during, after | catalogue, disclosure |
| `CAP-DISC-04` | disclosure | PSK statique | Orion et Helios (configurations des deux côtés) | un pair (tous les pairs qui partagent la valeur), toutes générations | before, during, after, deferred | catalogue, disclosure |
| `CAP-DISC-05` | disclosure | PSK négocié courant | Orion et Helios (slot du pair) | une transaction, le slot courant d'un pair | during, after | catalogue, disclosure |
| `CAP-DISC-06` | disclosure | PSK négocié passé | Orion ou Helios, selon le lieu de la copie | une transaction passée | after, deferred | catalogue, disclosure |
| `CAP-DISC-07` | disclosure | Clé privée ML-KEM éphémère | Orion (processus) | une transaction | during | catalogue, disclosure |
| `CAP-DISC-08` | disclosure | Secret partagé ML-KEM d'une transaction | Orion et Helios (processus) | une transaction | during, after | catalogue, disclosure |
| `CAP-DISC-09` | disclosure | Clé privée TLS de la gateway | Helios (hôte gateway, keystore TPM) | la gateway | before, during, after | catalogue, disclosure |
| `CAP-DISC-10` | disclosure | Clé privée ML-DSA de la gateway | Helios | la gateway, une génération PQ | before, during, after | catalogue, disclosure |
| `CAP-DISC-11` | disclosure | Clé privée WireGuard de la gateway | Helios (hôte gateway) | la gateway | before, during, after | catalogue, disclosure |
| `CAP-DISC-12` | disclosure | Clé privée CA-PQ | Opérateur (poste opérateur) | domaine de confiance (trust_domain_id) | before, during, after, deferred | catalogue, disclosure |
| `CAP-DISC-13` | disclosure | Clé privée CA-TLS | Opérateur | domaine, CA-TLS active ou suivante | before, during, after, deferred | catalogue, disclosure |
| `CAP-DISC-14` | disclosure | Clé de l'émetteur PQ délégué | Astra / hôte gateway co-implanté | domaine, fenêtre de délégation | before, during, after, deferred | catalogue, disclosure |
| `CAP-DISC-15` | disclosure | Clé X25519 d'invitation | Opérateur (registre local d'invitations) | une invitation | before, during, after | catalogue, disclosure |
| `CAP-DISC-16` | disclosure | Invitation valide copiée | Opérateur et demandeur légitime | une invitation | before, during, after | catalogue, disclosure |
| `CAP-DISC-17` | disclosure | État du DRBG | Orion ou Helios (processus) | un processus, un intervalle de reseed | before, during, after | catalogue, disclosure |
| `CAP-DISC-18` | disclosure | Fichiers d'identité du poste | Orion (poste Windows ou Linux) | un poste, un compte | before, during, after | catalogue, disclosure |
| `CAP-DISC-19` | disclosure | network.toml | Helios (hôte gateway) | la gateway | before, during, after | catalogue, disclosure |
| `CAP-DISC-20` | disclosure | Instantané de stockage | hôte gateway ou hôte Orion | un hôte | before, during, after | catalogue, disclosure |
| `CAP-DISC-21` | disclosure | Journal et diagnostics | hôte gateway ou hôte Orion | un hôte | before, during, after | catalogue, disclosure |
| `CAP-STO-01` | storage | Restauration d'un instantané antérieur | administrateur de l'hôte | un hôte | any | catalogue, capacity |
| `CAP-STO-02` | storage | Altération non autorisée du stockage | attaquant avec accès en écriture | un hôte | any | catalogue, capacity |
| `CAP-STO-03` | storage | Abaissement local explicite du plancher | opérateur ou root de l'hôte gateway | un pair, plancher persistant | any | contrat, configuration_action |
| `CAP-HOST-01` | host | Accès root à l'hôte gateway | attaquant root | hôte gateway | any | catalogue, capacity |
| `CAP-HOST-02` | host | Poste client compromis sous le compte de l'utilisateur | attaquant sur le poste Orion | poste client | any | contrat, capacity |
| `CAP-HOST-03` | host | Astra compromise | attaquant sur Astra | domaine de confiance | any | lecture, capacity |
| `CAP-HOST-04` | host | Opérateur malveillant ou contrôlé | opérateur | domaine de confiance | any | catalogue, capacity |
| `CAP-PQ-01` | quantum | Adversaire quantique futur (récolter maintenant, déchiffrer plus tard) | adversaire quantique | sessions capturées avant l'horizon | deferred | catalogue, capacity |

Capacités que le catalogue ne nomme pas comme telles et que le producteur ajoute ou sépare : `CAP-NET-02` (séparation port public et tunnel), `CAP-DISC-06` à `CAP-DISC-08` (séparations), `CAP-DISC-11` (clé WireGuard de la gateway seule), `CAP-DISC-17` (état du DRBG), `CAP-RES-06` (calcul borné), `CAP-HOST-03` (Astra). Voir §9.

## 3. Profils adverses

Un profil est un ensemble de capacités avec leurs instants. `extends` donne les inclusions directes ; le script calcule la clôture et exige qu'une inclusion stricte fasse croître le rang. Le rang va de 0 (observateur passif) à 7. Deux profils ne sont jamais identiques. Le champ `generations: mixed` de `ADV-C-GEN-MIX` distingue le mélange de générations d'`ADV-C-TLS-MLDSA`.

| ID | Rang | Statut | Étend | Capacités propres | Ligne du catalogue |
| --- | ---: | --- | --- | --- | --- |
| `ADV-OBS` | 0 | catalogue | - | NET-03, NET-04, RES-06 |  |
| `ADV-NET` | 1 | catalogue | ADV-OBS | NET-01, NET-02, TIME-01, RES-01, RES-02, RES-04 |  |
| `ADV-OBS-L` | 1 | catalogue | ADV-OBS | NET-05 |  |
| `ADV-FAULT` | 2 | catalogue | ADV-NET | FLT-01, FLT-02, FLT-03, FLT-04, TIME-04 |  |
| `ADV-GW-ALT` | 2 | catalogue | ADV-NET | ACT-02 |  |
| `ADV-NET-L` | 2 | lecture | ADV-NET, ADV-OBS-L | (aucune) |  |
| `ADV-REQ` | 2 | catalogue | ADV-NET | ACT-03 |  |
| `ADV-C-MLDSA` | 3 | catalogue | ADV-NET | DISC-02 | l.91 |
| `ADV-C-TLS` | 3 | catalogue | ADV-NET | DISC-01 | l.90 |
| `ADV-C-TLS-LATE` | 3 | precision | ADV-NET-L | DISC-01 | l.96 |
| `ADV-C-WG` | 3 | catalogue | ADV-NET | DISC-03 | l.92 |
| `ADV-CLOCK-CLI` | 3 | lecture | ADV-FAULT | TIME-02 |  |
| `ADV-CLOCK-GW` | 3 | lecture | ADV-FAULT | TIME-03 |  |
| `ADV-DOS` | 3 | contrat | ADV-NET | RES-05 |  |
| `ADV-DRBG` | 3 | lecture | ADV-FAULT | DISC-17 |  |
| `ADV-ENR` | 3 | catalogue | ADV-REQ | ENR-01, ENR-02 |  |
| `ADV-G-MLDSA` | 3 | catalogue | ADV-NET | DISC-10 | l.95 |
| `ADV-G-TLS` | 3 | catalogue | ADV-NET | DISC-09 | l.95 |
| `ADV-G-TLS-LATE` | 3 | precision | ADV-NET-L | DISC-09 | l.96 |
| `ADV-G-WG` | 3 | precision | ADV-NET | DISC-11 |  |
| `ADV-HNDL` | 3 | catalogue | ADV-OBS-L | PQ-01 |  |
| `ADV-INV-COPY` | 3 | catalogue | ADV-REQ | DISC-16 | l.100 |
| `ADV-KEM-SK` | 3 | catalogue | ADV-NET-L | DISC-07 | l.97 |
| `ADV-KEM-SS` | 3 | catalogue | ADV-NET-L | DISC-08 | l.97 |
| `ADV-OOB` | 3 | catalogue | ADV-NET | OOB-01, ENR-02 | l.101 |
| `ADV-PEER` | 3 | catalogue | ADV-NET | ACT-01, RES-03 | l.102 |
| `ADV-PSK-NEG` | 3 | catalogue | ADV-NET-L | DISC-05 | l.98 |
| `ADV-PSK-PAST` | 3 | precision | ADV-NET-L | DISC-06 | l.98 |
| `ADV-PSK-STATIC` | 3 | catalogue | ADV-NET-L | DISC-04 | l.99 |
| `ADV-STORE-READ` | 3 | catalogue | ADV-NET | DISC-18, DISC-19, DISC-20, DISC-21 |  |
| `ADV-C-MLDSA-WG` | 4 | precision | ADV-C-MLDSA, ADV-C-WG | (aucune) | l.94 |
| `ADV-C-TLS-MLDSA` | 4 | catalogue | ADV-C-TLS, ADV-C-MLDSA | (aucune) | l.93 |
| `ADV-C-TLS-WG` | 4 | precision | ADV-C-TLS, ADV-C-WG | (aucune) | l.94 |
| `ADV-CA-PQ` | 4 | catalogue | ADV-NET | DISC-12 | l.101 |
| `ADV-CA-TLS` | 4 | catalogue | ADV-NET | DISC-13 | l.101 |
| `ADV-G-TLS-MLDSA` | 4 | precision | ADV-G-TLS, ADV-G-MLDSA | (aucune) |  |
| `ADV-INV-KEY` | 4 | catalogue | ADV-INV-COPY | DISC-15 | l.100 |
| `ADV-ISSUER-PQ` | 4 | catalogue | ADV-NET | DISC-14 | l.101 |
| `ADV-PEER-X` | 4 | lecture | ADV-PEER | DISC-01 |  |
| `ADV-STORE-RESTORE` | 4 | catalogue | ADV-FAULT | STO-01 |  |
| `ADV-ASTRA` | 5 | lecture | ADV-ISSUER-PQ | HOST-03 |  |
| `ADV-C-ALL3` | 5 | precision | ADV-C-TLS-WG, ADV-C-MLDSA-WG | (aucune) |  |
| `ADV-C-GEN-MIX` | 5 | catalogue | ADV-C-TLS-MLDSA | DISC-01, DISC-02 | l.94 |
| `ADV-G-ALL3` | 5 | precision | ADV-G-TLS-MLDSA, ADV-G-WG | (aucune) |  |
| `ADV-IMP-04` | 5 | proposé | ADV-C-TLS-MLDSA | DISC-04 |  |
| `ADV-STORE-WRITE` | 5 | catalogue | ADV-STORE-RESTORE, ADV-STORE-READ | STO-02 |  |
| `ADV-HOST-CLI` | 6 | catalogue | ADV-C-ALL3, ADV-FAULT | NET-05, DISC-01, DISC-04, DISC-05, DISC-07, DISC-08, DISC-17, DISC-18, DISC-21, TIME-02, HOST-02 | l.103 |
| `ADV-HOST-GW` | 6 | catalogue | ADV-G-ALL3, ADV-FAULT, ADV-STORE-WRITE | NET-05, DISC-04, DISC-05, DISC-09, DISC-10, DISC-11, DISC-14, DISC-17, TIME-03, STO-03, HOST-01 | l.103 |
| `ADV-HOST-OP` | 6 | catalogue | ADV-CA-PQ, ADV-CA-TLS, ADV-INV-KEY, ADV-OOB | STO-03, HOST-04 | l.103 |
| `ADV-SUCC-CLI` | 6 | precision | ADV-NET-L | DISC-01, DISC-02, DISC-03, DISC-04, DISC-05, DISC-06, DISC-08 |  |
| `ADV-SUCC-GW` | 6 | precision | ADV-NET-L | DISC-09, DISC-10, DISC-11, DISC-04, DISC-05, DISC-06, DISC-08 |  |
| `ADV-HNDL-SUCC` | 7 | precision | ADV-HNDL, ADV-SUCC-CLI, ADV-SUCC-GW | (aucune) |  |

**Chaîne principale** (inclusions directes) : `ADV-OBS` ⊂ `ADV-OBS-L` ⊂ `ADV-NET-L` ; `ADV-OBS` ⊂ `ADV-NET` ⊂ `ADV-NET-L` ; `ADV-NET` ⊂ `ADV-FAULT` ⊂ `ADV-CLOCK-CLI`, `ADV-CLOCK-GW`, `ADV-STORE-RESTORE`, `ADV-DRBG` ; `ADV-NET` ⊂ profils de divulgation d'une clé ⊂ profils de deux clés ⊂ `ADV-C-ALL3` ⊂ `ADV-HOST-CLI` ; même schéma côté gateway jusqu'à `ADV-HOST-GW` ; `ADV-C-TLS-MLDSA` ⊂ `ADV-IMP-04`. Aucun profil `ADV-TOP` n'est défini : l'union de tous les profils ne porte aucune garantie.

## 4. Scénarios MEN vers profils

Résultat : 30 scénarios sur 30 sont couverts par au moins un profil ; **9 sont ambigus** (MEN-05, MEN-11, MEN-13, MEN-14, MEN-15, MEN-19, MEN-22, MEN-24, MEN-28) : le texte ne nomme pas l'acteur, l'observable ou l'horloge, et le producteur propose une lecture par profil. Aucun scénario n'est non couvert.

| MEN | Profils | Obligations visées | Statut | Ambiguïtés du registre |
| --- | --- | --- | --- | --- |
| MEN-01 | `ADV-ENR`, `ADV-OOB` | ENR-01, ENR-02, ENR-06 | couvert | - |
| MEN-02 | `ADV-REQ`, `ADV-INV-COPY` | ENR-02, ENR-03, ENR-04 | couvert | - |
| MEN-03 | `ADV-REQ`, `ADV-FAULT` | ENR-02, ENR-04, ENR-05 | couvert | - |
| MEN-04 | `ADV-ENR`, `ADV-NET` | ENR-06, ENR-07, FIL-01, FIL-02 | couvert | - |
| MEN-05 | `ADV-REQ` | ENR-08, IDE-04 | ambigu | - |
| MEN-06 | `ADV-REQ`, `ADV-PEER`, `ADV-FAULT` | IDE-01, IDE-02, IDE-04, ETAT-07 | couvert | - |
| MEN-07 | `ADV-C-GEN-MIX`, `ADV-FAULT`, `ADV-NET` | IDE-03, IDE-04, FRA-03, ETAT-07 | couvert | - |
| MEN-08 | `ADV-GW-ALT`, `ADV-NET` | IDE-01, IDE-03, AUT-01, FRA-02 | couvert | - |
| MEN-09 | `ADV-NET`, `ADV-FAULT` | FRA-01, FRA-02, FRA-03, FRA-04, AUT-02 | couvert | - |
| MEN-10 | `ADV-NET`, `ADV-ENR`, `ADV-PEER` | FIL-01, FIL-02, IDE-04, ETAT-09 | couvert | - |
| MEN-11 | `ADV-PEER`, `ADV-G-MLDSA`, `ADV-GW-ALT` | FIL-03, AUT-01, ETAT-04, ETAT-08, ETAT-09 | ambigu | - |
| MEN-12 | `ADV-PEER`, `ADV-DRBG`, `ADV-FAULT` | FRA-01, CLE-01, CLE-02, CLE-04, CLE-06 | couvert | - |
| MEN-13 | `ADV-HNDL`, `ADV-C-TLS-LATE`, `ADV-G-TLS-LATE`, `ADV-KEM-SS`, `ADV-PSK-PAST`, `ADV-HNDL-SUCC` | CLE-01, CLE-02, CLE-05 | ambigu | AMB-41 |
| MEN-14 | `ADV-OBS`, `ADV-OBS-L`, `ADV-PSK-STATIC` | CLE-03, CLE-04, OBS-01 | ambigu | AMB-42 |
| MEN-15 | `ADV-C-TLS-MLDSA`, `ADV-IMP-04`, `ADV-FAULT` | AUT-02, AUT-03, ETAT-02, ETAT-03 | ambigu | AMB-01, AMB-03 |
| MEN-16 | `ADV-FAULT`, `ADV-NET` | ETAT-01, ETAT-02, ETAT-05, VIE-08 | couvert | - |
| MEN-17 | `ADV-FAULT`, `ADV-PEER` | ETAT-01, ETAT-07, VIE-03, VIE-06 | couvert | - |
| MEN-18 | `ADV-FAULT`, `ADV-NET` | ETAT-04, ETAT-05, ETAT-06, ETAT-08, VIE-07 | couvert | - |
| MEN-19 | `ADV-FAULT`, `ADV-CLOCK-CLI`, `ADV-CLOCK-GW` | FRA-04, VIE-02, VIE-03, VIE-05, VIE-06, VIE-07 | ambigu | - |
| MEN-20 | `ADV-PEER`, `ADV-NET`, `ADV-FAULT` | VIE-04, VIE-05, OBS-02 | couvert | - |
| MEN-21 | `ADV-PEER`, `ADV-PEER-X`, `ADV-FAULT` | VIE-01, VIE-02, VIE-09 | couvert | - |
| MEN-22 | `ADV-OBS`, `ADV-PEER`, `ADV-NET` | OBS-01, OBS-02 | ambigu | AMB-38, AMB-39 |
| MEN-23 | `ADV-DOS`, `ADV-NET`, `ADV-PEER` | OBS-03, OBS-04, FRA-01, ETAT-05 | couvert | - |
| MEN-24 | `ADV-STORE-READ`, `ADV-HOST-CLI`, `ADV-HOST-GW` | ENR-07, CLE-05, OBS-05 | ambigu | - |
| MEN-25 | `ADV-NET`, `ADV-FAULT` | AUT-02, ETAT-06, VIE-05, VIE-07, OBS-02 | couvert | - |
| MEN-26 | `ADV-STORE-RESTORE`, `ADV-STORE-WRITE`, `ADV-FAULT` | ENR-04, ETAT-04, ETAT-07, ETAT-08, ETAT-09 | couvert | - |
| MEN-27 | `ADV-NET`, `ADV-PEER`, `ADV-FAULT` | IDE-02, VIE-01, VIE-04, VIE-09, OBS-05 | couvert | - |
| MEN-28 | `ADV-SUCC-CLI`, `ADV-SUCC-GW`, `ADV-PSK-STATIC`, `ADV-PSK-PAST` | IDE-03, CLE-02, CLE-03, ETAT-07, VIE-02 | ambigu | - |
| MEN-29 | `ADV-NET`, `ADV-FAULT`, `ADV-ENR` | IDE-01, FIL-01, FIL-02, ENR-06, ETAT-09 | couvert | - |
| MEN-30 | `ADV-FAULT`, `ADV-NET` | ETAT-03, ETAT-08, VIE-03, VIE-06, VIE-07, VIE-09 | couvert | - |

Notes par scénario (lecture du producteur) :

- **MEN-01** : Invitation ou profil sous une autre ancre (CAP-ENR-02), fichiers sur canal public (CAP-ENR-01) ; la confiance confirmée hors bande varie : ADV-OOB. Le texte ne dit pas qui contrôle la confirmation hors bande dans ce scénario (HYP-10 la suppose honnête).
- **MEN-02** : Le demandeur compose sa demande à partir d'éléments publics ou copiés d'autres demandes : ADV-REQ avec invitation copiée (CAP-DISC-16). Les « preuves » de tiers ne sont pas des secrets : aucune divulgation de clé privée n'est modélisée.
- **MEN-03** : Deux demandes concurrentes sur une invitation : ADV-REQ ; révocation, expiration et pannes avant ou après persistance : ADV-FAULT ; réadmission d'une clé retirée : geste opérateur honnête.
- **MEN-04** : Fichiers modifiés, intervertis, mal remis : CAP-ENR-01. Documents partiels et JSON ambigus : capacité de l'adversaire du canal, sans clé.
- **MEN-05** : L'amorçage gateway reçoit une preuve d'une autre identité, une autorisation insuffisante ou une leaf sous une ancre non approuvée. L'acteur qui présente ces éléments n'est pas nommé : ADV-REQ (demandeur non admis) est la lecture du producteur ; une leaf sous une ancre non approuvée suppose une CA propre de l'adversaire, sans clé de l'opérateur.
- **MEN-06** : Certificat valide non admis : ADV-REQ ; pair admis distinct : ADV-PEER ; identité retirée après établissement du canal : retrait concurrent (ADV-FAULT), la divulgation de clé n'est pas nécessaire ; empreinte TLS et clé WireGuard déclarée variées par l'adversaire (CAP-ACT-01, CAP-ACT-03).
- **MEN-07** : Mélange de générations TLS/PQ : ADV-C-GEN-MIX ; états de confiance différents sur les deux bouts et redémarrage à instant libre : ADV-FAULT (AUD-07 ND-01 à ND-04, ND-12, CT-27).
- **MEN-08** : Autre gateway sous la même CA, relais, réutilisation de messages : ADV-GW-ALT.
- **MEN-09** : Transfert entre sessions, redélivrance près de l'expiration, présentation après fermeture ou redémarrage : CAP-TIME-01 et CAP-FLT-01.
- **MEN-10** : Entrées avec champs inattendus : sur le port public (ADV-NET, avant authentification), après mTLS (ADV-PEER), dans les fichiers d'enrôlement (ADV-ENR).
- **MEN-11** : « Un participant disposant de sa clé de signature propose un mode, un délai ou une durée différents » : le participant n'est pas nommé. Pair admis (mode, plancher) : ADV-PEER ; gateway signant un délai ou une durée hors borne dans une réponse correctement signée (FIL-03) : ADV-GW-ALT (clés propres) ou ADV-G-MLDSA (clé de la gateway visée divulguée). Le réseau perturbe la tentative au mode fort : CAP-NET-01.
- **MEN-12** : Réutilisation du nonce client : ADV-PEER ; aléa indisponible, collision modélisée, changement de processus : ADV-FAULT ; état du DRBG dupliqué : ADV-DRBG (lecture, DEV-07).
- **MEN-13** : « Accès différé au clair classique ou à un secret de session selon la matrice de compromission » : la matrice est la table du catalogue (l.88-103) ; chaque case utile est un profil de confidentialité ; l'horizon et les données protégées sont la question d'AMB-41 (Q-03).
- **MEN-14** : Comparaison d'engagements statiques, avec ou sans identités déjà visibles : ADV-OBS (métadonnées CAP-NET-04) et ADV-OBS-L ; divulgation éventuelle du PSK : ADV-PSK-STATIC. Les observables exacts de la corrélation ne sont pas définis par le contrat (AMB-42).
- **MEN-15** : Le « partenaire » qui présente une confirmation valide sans preuve WireGuard n'est pas nommé : ADV-C-TLS-MLDSA (confirmation applicative authentique, sans clé WireGuard). « Faire varier le PSK statique ou négocié » : en static_psk le partenaire qui connaît le PSK statique est ADV-IMP-04. Ancien handshake et livraison tardive : ADV-FAULT (CAP-FLT-03).
- **MEN-16** : Ordonnancement entre réserve, pose, confirmation et rollback ; opération backend avant son retour ; échec pendant la restauration : CAP-FLT-01, CAP-FLT-03, CAP-TIME-01.
- **MEN-17** : Révocation, réadmission, échéance, rechargement, fin du compteur de générations autour d'une mutation : événements honnêtes ordonnés librement (ADV-FAULT) ; mutation du pair concerné : ADV-PEER.
- **MEN-18** : Arrêt du disque ou du processus autour de la persistance, de la signature ou de l'envoi du commit ; livraison partielle : CAP-FLT-01, CAP-FLT-02, CAP-NET-01.
- **MEN-19** : Recul de l'heure : le catalogue (l.72-73) réserve la falsification d'horloge par un hôte compromis à des hypothèses distinctes. Réveil, remise à zéro de compteur, observation ancienne, indisponibilité : ADV-FAULT. Recul d'horloge malveillant : ADV-CLOCK-CLI et ADV-CLOCK-GW, profils de lecture du producteur (qui manipule l'horloge n'est pas dit).
- **MEN-20** : Commande de retrait par un autre chemin ou un autre pair source, vers un ancien propriétaire ; perte de la réponse : ADV-PEER, CAP-NET-02, CAP-TIME-01.
- **MEN-21** : Renouvellement avec identité de tunnel et identité mTLS différentes : ADV-PEER-X (pair admis avec la clé TLS d'un second pair, lecture) ; chemin public : ADV-NET ; défaillance pendant le renouvellement légitime : ADV-FAULT.
- **MEN-22** : Observateurs distincts : WAN anonyme (ADV-OBS), pair admis (ADV-PEER), réponses de l'API interne (ADV-PEER dans le tunnel). Les observables retenus (code, forme, fermeture, quantités, temps) ne sont pas fixés (AMB-38, AMB-39, Q-04).
- **MEN-23** : Sources non validées, une source réelle, pair admis multipliant ses sessions, entrées lentes : ADV-NET et ADV-PEER ; nombreuses sources réelles et saturation : ADV-DOS, hors revendication (§17.3).
- **MEN-24** : Accès à un fichier de profil, au stockage, au journal : ADV-STORE-READ ; accès à un processus en cours : ADV-HOST-CLI ou ADV-HOST-GW. Le compte et les droits (« faire varier ») ne sont pas énumérés par le catalogue.
- **MEN-25** : Livraison perdue ou interruption ; journal manquant ou local : CAP-NET-01, CAP-FLT-01. Pas de capacité de divulgation.
- **MEN-26** : Panne qui interrompt une écriture : ADV-FAULT ; restauration administrative : ADV-STORE-RESTORE ; altération non autorisée : ADV-STORE-WRITE (hypothèses distinctes, HYP-11).
- **MEN-27** : Paquets sur le WAN ou le tunnel autour d'une transition d'interface ; identité du pair et adresse source : CAP-NET-02, CAP-ACT-01. Les garanties de routage et de pare-feu relèvent de mesures sur cible, hors modèle.
- **MEN-28** : « Un acteur divulgue successivement plusieurs clés » : l'acteur n'est pas nommé, deux profils (client, gateway) ; ordre des divulgations libre (AUD-07 ND-14) ; PSK statique réutilisé : ADV-PSK-STATIC.
- **MEN-29** : Versions incompatibles, profils anciens, perturbation du chemin v5 : CAP-NET-01, CAP-FLT-01 ; objets hérités présentés : CAP-ENR-02.
- **MEN-30** : Le processus disparaît pendant la bascule vers un nouveau PSK ; effets observables des clés de transport précédentes : CAP-FLT-01, CAP-FLT-03.

Les capacités de chaque scénario (union de celles de ses profils) sont dans `adversary.yaml`, `men_map[].capabilities`.

## 5. Instruction du profil `ADV-IMP-04`

**Origine.** AUD-GATE §5 propose le profil « clés TLS et ML-DSA du client et PSK statique divulgués, clé privée WireGuard non divulguée » (`gate.yaml`, `adversary`, source IMP-04). C'est un changement de condition de compromission : il n'est admis qu'avec l'approbation du relecteur de ce lot (DEC-13). Ce document présente un avis. Il ne décide pas.

**Est-il déjà dans le catalogue ?** Non comme profil. La ligne l.93 (clés TLS et ML-DSA du même client, WireGuard intacte) n'écrit pas le PSK statique ; la ligne l.99 (PSK statique) traite sa divulgation seule. Aucun MEN ne combine les deux : MEN-15 fait varier « le PSK statique ou négocié » pour un partenaire sans preuve WireGuard, sans dire que le partenaire connaît le PSK statique. IMP-04 est donc un ajout, mais conforme à la règle l.81-82 (garanties qui changent explicitement avec les autres secrets du même acteur).

**Cohérence : que peut faire cet adversaire.**

- S'authentifier en mTLS comme le client (CAP-DISC-01), signer requête et confirmation (CAP-DISC-02), et en static_psk franchir l'engagement HMAC lié à la transaction (il connaît le PSK, CAP-DISC-04).
- En static_psk, obtenir une pose candidate égale au PSK déjà configuré (IMP-04 : le candidat égale le PSK posé), puis voir une observation de handshake produite par le pair légitime (keep-alive à 25 s, rekey) : l'observation postérieure à la référence peut ne rien devoir au candidat. La phrase « jamais la committer » (C-13-93) n'est alors pas établie sur ce chemin.
- En ml_kem, mener la négociation complète (KEM, ML-DSA) et provoquer une pose candidate au PSK frais, qui interrompt le tunnel existant jusqu'au rollback (REN-27, AUD-09 P-07).
- Consommer des ressources de négociation avec l'identité du client (budgets par identité, OBS-03).

**Ce qu'il ne peut pas faire.**

- Terminer un handshake WireGuard avec un PSK candidat nouveau (pas de clé WireGuard) : en ml_kem le commit exige donc une observation attribuable au candidat, sous H-ETAT03-<backend>-ml_kem.
- Relever le plancher au-delà de static_psk par ce chemin, car le plancher s'élève au mode utilisé (§14) et static_psk est le mode minimal ; la phrase « ni relever le plancher » n'est donc pas contredite dans ce cas.
- Lire le trafic WireGuard sans clé WireGuard ni adversaire quantique : aucune revendication post-quantique en static_psk (ARBITRAGE-B01 N7).
- Retrouver un PSK ml_kem : un PSK ML-KEM indépendant demeure secret (catalogue l.99).

**Ce qui reste inconnu.**

- Effet d'un commit « statique » signé sur l'état du slot : le code lu montre un pair à PSK statique `Empty` jusqu'au premier commit statique (AUD-08 D-20) ; le contrat ne dit pas si un commit statique ouvre une vie de 24 h ou un vieillissement qui retire ensuite le PSK configuré (AUD-08 gateway §9 D-20, non vérifié). Question pour PROP-ETAT et PROP-VIE.
- Atteignabilité du mode static_psk : voir NV-01 et NV-02 de SPEC-HYPOTHESES (CT-19, lecture).

**Observation sur REN-27.** AUD-GATE rattache REN-27 (disponibilité du tunnel face aux poses candidates d'une identité sans clé WireGuard) à ADV-IMP-04. Le phénomène est propre à ml_kem : en static_psk la pose candidate égale le PSK posé et n'interrompt rien. ADV-IMP-04 contient ADV-C-TLS-MLDSA : une propriété prouvée ou réfutée sous ADV-C-TLS-MLDSA en ml_kem vaut pour ADV-IMP-04. Proposition : attacher P-07 à ADV-C-TLS-MLDSA en ml_kem.

**Avis : à admettre** (proposition, non décision).

- Le profil ajoute une capacité (PSK statique) sans modifier un profil existant : il ne rend aucune obligation vraie en affaiblissant l'adversaire.
- Sans lui, l'énoncé d'ETAT-03 en static_psk et la phrase C-13-93 n'ont pas de population adverse définie : le contre-exemple potentiel (observation produite par le pair légitime) ne serait ni cherché ni nommé.
- Il se déduit des lignes l.93 et l.99 par la règle l.81-82 ; le coût d'admission est une instance de plus par mode.
- Conditions proposées : deux instances (ml_kem et static_psk) ; les garanties de la ligne l.93 restent sur ADV-C-TLS-MLDSA sans changement ; sous ADV-IMP-04 en static_psk, ETAT-03 n'énonce que la fraîcheur (DEC-12) et l'appartenance au candidat est `ouvert` ; un contre-exemple se rapporte « contredite dans le modèle » avec sa portée (DEC-11) ; IMP-04 devient nécessaire (règle d'AUD-06).

Point de vigilance : un contre-exemple à ETAT-03 obtenu en `static_psk` sous ce profil tient à la définition du profil et du mode. Il ne dit pas que le contrat est défaillant : il dit que la phrase C-13-93 n'est pas établie pour un adversaire qui connaît le PSK statique (IMP-04). Le rapport doit nommer le profil, le mode et la lecture du contrat d'observation (`H-ETAT03-<backend>-static_psk`).

## 6. Les 51 obligations : revendiquées, hors revendication, ouvertes

**Règles de classement.** Un couple (obligation, profil, mode) est :

1. **revendiqué** s'il figure dans une ligne de compromission du catalogue (l.90-103, garantie candidate) ou dans une ligne du tableau §17.1 du contrat, rattachée à un profil par le producteur (revendications principales et partielles d'`aud-03/coverage.yaml`) ;
2. **hors revendication** si un texte l'exclut : contrat §17.3 (poste compromis, saturation, temps constant, accord sur le verdict, perte du commit, détection immédiate, interruption, CRL) ; arbitrage B01 N7 (aucune revendication post-quantique en `static_psk`) ; catalogue l.101 et l.103 (ancre compromise, hôte contrôlé) ; la règle porte alors une clause et, si l'exclusion est partielle, une `part` : une revendication partielle et une exclusion partielle d'un même couple sont compatibles ;
3. **ouvert** si le catalogue rattache l'obligation à un profil par un scénario MEN sans énoncer ni garantie ni exclusion. L'entrée porte la question.

Décompte : 174 entrées revendiquées, 50 hors revendication, 168 ouvertes. Le nombre d'entrées ouvertes dit une lacune du texte : il énonce les obligations par scénario, rarement par profil adverse. Chaque entrée ouverte est à relire par le relecteur avant de devenir une exigence de modèle.

| Obligation | Revendiquée sous | Hors revendication sous | Ouverte sous (nombre ; profils) |
| --- | --- | --- | --- |
| AUT-01 | ADV-C-TLS, ADV-G-MLDSA, ADV-G-TLS, ADV-GW-ALT, ADV-HOST-CLI, ADV-HOST-GW, ADV-HOST-OP, ADV-NET | - | 1 ; ADV-PEER |
| AUT-02 | ADV-C-GEN-MIX, ADV-C-MLDSA-WG, ADV-C-TLS, ADV-C-TLS-WG, ADV-C-WG, ADV-G-MLDSA, ADV-G-TLS | - | 4 ; ADV-C-TLS-MLDSA, ADV-FAULT, ADV-IMP-04, ADV-NET |
| AUT-03 | ADV-C-TLS-MLDSA, ADV-G-MLDSA, ADV-G-TLS | - | 2 ; ADV-FAULT, ADV-IMP-04 |
| CLE-01 | ADV-KEM-SK@ml_kem, ADV-KEM-SS@ml_kem, ADV-NET | - | 8 ; ADV-C-TLS-LATE, ADV-DRBG, ADV-FAULT, ADV-G-TLS-LATE, ADV-HNDL, ADV-HNDL-SUCC, ADV-PEER, ADV-PSK-PAST |
| CLE-02 | ADV-C-TLS-LATE@ml_kem, ADV-G-TLS-LATE@ml_kem, ADV-HNDL@ml_kem, ADV-HOST-CLI, ADV-HOST-GW, ADV-HOST-OP, ADV-KEM-SK@ml_kem, ADV-KEM-SS@ml_kem, ADV-PSK-NEG@ml_kem, ADV-PSK-PAST@ml_kem, ADV-PSK-STATIC@ml_kem | ADV-C-TLS-LATE@static_psk (OUT-04), ADV-G-TLS-LATE@static_psk (OUT-04), ADV-HNDL-SUCC@static_psk (OUT-04), ADV-HNDL@static_psk (OUT-04), ADV-PSK-STATIC@static_psk (OUT-05) | 5 ; ADV-DRBG, ADV-FAULT, ADV-PEER, ADV-SUCC-CLI, ADV-SUCC-GW |
| CLE-03 | ADV-OBS-L@static_psk, ADV-OBS@static_psk, ADV-PSK-STATIC@ml_kem | ADV-PSK-STATIC@static_psk (OUT-05) | 3 ; ADV-PSK-PAST, ADV-SUCC-CLI, ADV-SUCC-GW |
| CLE-04 | ADV-KEM-SK@ml_kem, ADV-KEM-SS@ml_kem, ADV-OBS-L@static_psk | - | 5 ; ADV-DRBG, ADV-FAULT, ADV-OBS, ADV-PEER, ADV-PSK-STATIC |
| CLE-05 | ADV-C-TLS-LATE@ml_kem, ADV-ENR, ADV-G-TLS-LATE@ml_kem, ADV-KEM-SK@ml_kem, ADV-KEM-SS@ml_kem | ADV-C-TLS-LATE@static_psk (OUT-04), ADV-G-TLS-LATE@static_psk (OUT-04), ADV-HNDL-SUCC@static_psk (OUT-04), ADV-HNDL@static_psk (OUT-04), ADV-HOST-CLI (OUT-01), ADV-HOST-GW (OUT-02) | 2 ; ADV-PSK-PAST, ADV-STORE-READ |
| CLE-06 | ADV-OBS-L@static_psk | - | 3 ; ADV-DRBG, ADV-FAULT, ADV-PEER |
| ENR-01 | ADV-CA-PQ, ADV-CA-TLS, ADV-ENR, ADV-ISSUER-PQ, ADV-OOB | ADV-CA-PQ (OUT-12), ADV-CA-TLS (OUT-12), ADV-ISSUER-PQ (OUT-12), ADV-OOB (OUT-12) | 0 ;  |
| ENR-02 | ADV-INV-COPY, ADV-INV-KEY, ADV-REQ | - | 3 ; ADV-ENR, ADV-FAULT, ADV-OOB |
| ENR-03 | ADV-INV-COPY, ADV-REQ | - | 1 ; ADV-INV-KEY |
| ENR-04 | ADV-INV-COPY, ADV-INV-KEY, ADV-REQ | - | 3 ; ADV-FAULT, ADV-STORE-RESTORE, ADV-STORE-WRITE |
| ENR-05 | ADV-INV-COPY, ADV-INV-KEY, ADV-REQ | ADV-ASTRA (OUT-11) | 1 ; ADV-FAULT |
| ENR-06 | ADV-CA-PQ, ADV-CA-TLS, ADV-ENR, ADV-ISSUER-PQ, ADV-OOB | ADV-CA-PQ (OUT-12), ADV-CA-TLS (OUT-12), ADV-ISSUER-PQ (OUT-12), ADV-OOB (OUT-12) | 2 ; ADV-FAULT, ADV-NET |
| ENR-07 | ADV-ENR | ADV-HOST-CLI (OUT-01), ADV-HOST-GW (OUT-02) | 2 ; ADV-NET, ADV-STORE-READ |
| ENR-08 | - | - | 1 ; ADV-REQ |
| ETAT-01 | ADV-C-TLS-MLDSA, ADV-IMP-04@ml_kem, ADV-PEER, ADV-PEER@ml_kem | - | 2 ; ADV-FAULT, ADV-NET |
| ETAT-02 | ADV-FAULT | - | 3 ; ADV-C-TLS-MLDSA, ADV-IMP-04, ADV-NET |
| ETAT-03 | ADV-C-TLS, ADV-C-TLS-MLDSA, ADV-C-WG, ADV-IMP-04@ml_kem | - | 3 ; ADV-FAULT, ADV-IMP-04@static_psk, ADV-NET |
| ETAT-04 | ADV-NET | - | 6 ; ADV-FAULT, ADV-G-MLDSA, ADV-GW-ALT, ADV-PEER, ADV-STORE-RESTORE, ADV-STORE-WRITE |
| ETAT-05 | ADV-C-TLS-MLDSA, ADV-FAULT, ADV-IMP-04@ml_kem | - | 4 ; ADV-DOS, ADV-IMP-04@static_psk, ADV-NET, ADV-PEER |
| ETAT-06 | ADV-FAULT | ADV-FAULT (OUT-07) | 1 ; ADV-NET |
| ETAT-07 | ADV-C-GEN-MIX, ADV-C-MLDSA-WG, ADV-C-TLS-WG, ADV-HOST-CLI, ADV-HOST-GW, ADV-HOST-OP, ADV-PEER | ADV-ASTRA (OUT-11) | 9 ; ADV-FAULT, ADV-NET, ADV-PSK-PAST, ADV-PSK-STATIC, ADV-REQ, ADV-STORE-RESTORE, ADV-STORE-WRITE, ADV-SUCC-CLI, ADV-SUCC-GW |
| ETAT-08 | ADV-FAULT@ml_kem, ADV-NET | - | 5 ; ADV-G-MLDSA, ADV-GW-ALT, ADV-PEER, ADV-STORE-RESTORE, ADV-STORE-WRITE |
| ETAT-09 | ADV-NET | - | 7 ; ADV-ENR, ADV-FAULT, ADV-G-MLDSA, ADV-GW-ALT, ADV-PEER, ADV-STORE-RESTORE, ADV-STORE-WRITE |
| FIL-01 | - | - | 4 ; ADV-ENR, ADV-FAULT, ADV-NET, ADV-PEER |
| FIL-02 | ADV-NET | - | 3 ; ADV-ENR, ADV-FAULT, ADV-PEER |
| FIL-03 | ADV-GW-ALT, ADV-NET | - | 2 ; ADV-G-MLDSA, ADV-PEER |
| FRA-01 | ADV-NET | - | 4 ; ADV-DOS, ADV-DRBG, ADV-FAULT, ADV-PEER |
| FRA-02 | ADV-GW-ALT, ADV-NET | - | 1 ; ADV-FAULT |
| FRA-03 | ADV-NET | - | 2 ; ADV-C-GEN-MIX, ADV-FAULT |
| FRA-04 | ADV-NET | - | 3 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-FAULT |
| IDE-01 | ADV-C-MLDSA, ADV-CA-PQ, ADV-CA-TLS, ADV-G-MLDSA, ADV-G-TLS, ADV-ISSUER-PQ, ADV-OOB | ADV-CA-PQ (OUT-12), ADV-CA-TLS (OUT-12), ADV-ISSUER-PQ (OUT-12), ADV-OOB (OUT-12) | 6 ; ADV-ENR, ADV-FAULT, ADV-GW-ALT, ADV-NET, ADV-PEER, ADV-REQ |
| IDE-02 | ADV-C-MLDSA, ADV-C-TLS, ADV-C-WG, ADV-CA-PQ, ADV-CA-TLS, ADV-HOST-CLI, ADV-HOST-GW, ADV-HOST-OP, ADV-ISSUER-PQ, ADV-NET, ADV-OOB, ADV-PEER | ADV-CA-PQ (OUT-12), ADV-CA-TLS (OUT-12), ADV-ISSUER-PQ (OUT-12), ADV-OOB (OUT-12) | 2 ; ADV-FAULT, ADV-REQ |
| IDE-03 | ADV-C-GEN-MIX, ADV-C-MLDSA, ADV-C-MLDSA-WG, ADV-C-TLS-WG, ADV-CA-PQ, ADV-CA-TLS, ADV-G-MLDSA, ADV-G-TLS, ADV-GW-ALT, ADV-ISSUER-PQ, ADV-OOB | ADV-ASTRA (OUT-11), ADV-CA-PQ (OUT-12), ADV-CA-TLS (OUT-12), ADV-ISSUER-PQ (OUT-12), ADV-OOB (OUT-12) | 6 ; ADV-FAULT, ADV-NET, ADV-PSK-PAST, ADV-PSK-STATIC, ADV-SUCC-CLI, ADV-SUCC-GW |
| IDE-04 | ADV-CA-PQ, ADV-CA-TLS, ADV-ISSUER-PQ, ADV-OOB | ADV-CA-PQ (OUT-12), ADV-CA-TLS (OUT-12), ADV-ISSUER-PQ (OUT-12), ADV-OOB (OUT-12) | 6 ; ADV-C-GEN-MIX, ADV-ENR, ADV-FAULT, ADV-NET, ADV-PEER, ADV-REQ |
| OBS-01 | ADV-PEER | ADV-OBS (OUT-06), ADV-PEER (OUT-06) | 3 ; ADV-NET, ADV-OBS-L, ADV-PSK-STATIC |
| OBS-02 | ADV-PEER | - | 3 ; ADV-FAULT, ADV-NET, ADV-OBS |
| OBS-03 | ADV-C-TLS, ADV-C-TLS-MLDSA, ADV-IMP-04@ml_kem, ADV-NET | ADV-DOS (OUT-03) | 1 ; ADV-PEER |
| OBS-04 | - | ADV-DOS (OUT-03) | 2 ; ADV-NET, ADV-PEER |
| OBS-05 | ADV-HOST-CLI, ADV-HOST-GW, ADV-HOST-OP, ADV-STORE-READ | - | 3 ; ADV-FAULT, ADV-NET, ADV-PEER |
| VIE-01 | ADV-PEER | - | 3 ; ADV-FAULT, ADV-NET, ADV-PEER-X |
| VIE-02 | ADV-FAULT@ml_kem, ADV-PSK-NEG@ml_kem, ADV-PSK-PAST@ml_kem | - | 7 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-PEER, ADV-PEER-X, ADV-PSK-STATIC, ADV-SUCC-CLI, ADV-SUCC-GW |
| VIE-03 | ADV-FAULT@ml_kem | ADV-FAULT (OUT-10) | 4 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-NET, ADV-PEER |
| VIE-04 | ADV-C-GEN-MIX, ADV-C-MLDSA, ADV-C-MLDSA-WG, ADV-C-TLS-WG, ADV-C-WG, ADV-PEER, ADV-PEER@ml_kem | - | 2 ; ADV-FAULT, ADV-NET |
| VIE-05 | ADV-FAULT@ml_kem, ADV-NET | - | 3 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-PEER |
| VIE-06 | ADV-FAULT@ml_kem | ADV-FAULT (OUT-09) | 4 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-NET, ADV-PEER |
| VIE-07 | ADV-FAULT@ml_kem | ADV-FAULT (OUT-08) | 3 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-NET |
| VIE-08 | - | - | 2 ; ADV-FAULT, ADV-NET |
| VIE-09 | ADV-FAULT | ADV-FAULT (OUT-10) | 3 ; ADV-NET, ADV-PEER, ADV-PEER-X |

**Règles hors revendication.**

| Règle | Motif | Clause d'index ou décision | Partie exclue |
| --- | --- | --- | --- |
| OUT-01 | Poste Orion compromis sous le compte de l'utilisateur : le contrat ne le protège pas. | C-17.3-09 | - |
| OUT-02 | Hôte ou opérateur entièrement contrôlé : le catalogue restreint les conclusions au comportement et aux secrets de l'hôte contrôlé ; seul l'isolation des autres pairs reste visée. | catalogue l.103 | - |
| OUT-03 | Botnet et saturation de la bande passante : hors revendication. | C-17.3-01 | au-delà des bornes par source, identité et plafond global |
| OUT-04 | Aucune revendication post-quantique par la négociation en static_psk ; compromettre le secret compromet toutes les sessions. | C-09.1-14 | - |
| OUT-05 | Les sessions qui emploient le PSK statique divulgué perdent la garantie fondée sur sa confidentialité. | C-09.1-14 | garantie fondée sur la confidentialité du PSK statique |
| OUT-06 | Les chemins de rejet ne sont pas tous constants en temps : le temps n'est pas une revendication. | C-17.3-11 | équivalence de temps d'exécution |
| OUT-07 | Non-revendication de §17.3. | C-17.3-04 | accord des deux bouts sur le verdict |
| OUT-08 | Non-revendication de §17.3. | C-17.3-05 | évitement de la perte du commit |
| OUT-09 | Non-revendication de §17.3. | C-17.3-02 | détection immédiate d'un client disparu |
| OUT-10 | Non-revendication de §17.3. | C-17.3-06 | renouvellement sans interruption du trafic |
| OUT-11 | Pas de révocation instantanée ni de canal de fraîcheur indépendant : la v5 échoue fermement après les échéances sans prétendre avoir reçu une révocation absente. | - | révocation retenue par l'hôte compromis |
| OUT-12 | Les affirmations fondées sur l'ancre compromise perdent leur justification (catalogue l.101, ROTATION §9.3 et §15) ; l'isolation des autres identités et domaines est revendiquée (claimed). | catalogue l.101 | affirmations fondées sur l'ancre compromise |

Obligations sans entrée revendiquée : ENR-08, FIL-01, OBS-04, VIE-08. Aucune ligne de compromission ni du §17.1 ne les attache à un profil adverse : leur énoncé repose sur le corps du contrat (clauses d'index d'aud-03), pas sur un profil.

## 7. Grille post-quantique (arbitrage B01 N7, AMB-41)

Objets : le PSK, les clés de transport WireGuard, le trafic capturé. Aucune revendication post-quantique n'est portée par la négociation en `static_psk`. Aucun argument revu n'existe : `ouvert` partout en `ml_kem`.

| Objet | Mode | Argument | Ce que le contrat revendique | Ce que l'adversaire sait | État |
| --- | --- | --- | --- | --- | --- |
| PSK | `ml_kem` | symbolique | Protection du premier handshake contre « récolter maintenant, déchiffrer plus tard » (§2.1) ; « ML-KEM-1024 avant WireGuard » (§17.1, ligne non conditionnée au mode). | Captures du port public (messages v5 en clair après CAP-PQ-01 : kem_public_key, kem_ciphertext, nonces, challenge, signatures) et des datagrammes WireGuard ; secrets classiques après l'horizon H (clés TLS de session, secrets Curve25519 du handshake WireGuard). Ne connaît ni la clé ML-KEM éphémère (effacée), ni le secret partagé, ni le PRK, ni le PSK. | **ouvert** |
| PSK | `ml_kem` | computationnel | Protection du premier handshake contre « récolter maintenant, déchiffrer plus tard » (§2.1) ; « ML-KEM-1024 avant WireGuard » (§17.1, ligne non conditionnée au mode). | Captures du port public (messages v5 en clair après CAP-PQ-01 : kem_public_key, kem_ciphertext, nonces, challenge, signatures) et des datagrammes WireGuard ; secrets classiques après l'horizon H (clés TLS de session, secrets Curve25519 du handshake WireGuard). Ne connaît ni la clé ML-KEM éphémère (effacée), ni le secret partagé, ni le PRK, ni le PSK. | **ouvert** |
| PSK | `static_psk` | symbolique | Aucune revendication post-quantique par la négociation en static_psk (ARBITRAGE-B01 N7). Le contrat écrit que compromettre le secret compromet toutes les sessions passées et futures (§9.1). | Le PSK statique est un secret hors bande fixé par pair : sa connaissance par l'adversaire (CAP-DISC-04) ou son entropie (HYP-19) décide. Ni confidentialité postquantique ni isolation entre sessions ne sont revendiquées. | **hors_revendication** |
| PSK | `static_psk` | computationnel | Aucune revendication post-quantique en static_psk (ARBITRAGE-B01 N7). | Idem ; recherche exhaustive hors ligne écartée par la taille et l'aléa du PSK (HYP-19), pas par un argument post-quantique. | **hors_revendication** |
| clés de transport WireGuard | `ml_kem` | symbolique | Le contrat n'énonce aucune protection des clés de transport WireGuard : il revendique le premier handshake (PSK) et nomme la composition avec WireGuard sans la porter (AMB-41 lecture L2 non retenue). | Mêmes captures ; en plus, secrets classiques du handshake WireGuard après H. Ne connaît pas le PSK : les clés de transport dépendent du PSK dans Noise IKpsk2 (NOTIONS.md M5). | **ouvert** |
| clés de transport WireGuard | `ml_kem` | computationnel | Le contrat n'énonce aucune protection des clés de transport WireGuard : il revendique le premier handshake (PSK) et nomme la composition avec WireGuard sans la porter (AMB-41 lecture L2 non retenue). | Mêmes captures ; en plus, secrets classiques du handshake WireGuard après H. Ne connaît pas le PSK : les clés de transport dépendent du PSK dans Noise IKpsk2 (NOTIONS.md M5). | **ouvert** |
| clés de transport WireGuard | `static_psk` | symbolique | Aucune revendication post-quantique en static_psk (ARBITRAGE-B01 N7). | PSK statique supposé secret ; aucun argument postquantique. | **hors_revendication** |
| clés de transport WireGuard | `static_psk` | computationnel | Aucune revendication post-quantique en static_psk (ARBITRAGE-B01 N7). | PSK d'entropie opérateur (HYP-19) ; aucun argument postquantique. | **hors_revendication** |
| trafic capturé | `ml_kem` | symbolique | Le contrat ne revendique pas la confidentialité du trafic capturé ; le catalogue la demande comme argument de composition (l.112-113) et le contrat nomme seulement la protection du premier handshake. | Mêmes captures du trafic de données ; clés de transport inconnues si les deux cases précédentes tiennent. Primitives symétriques supposées non cassées (DEV-09). | **ouvert** |
| trafic capturé | `ml_kem` | computationnel | Le contrat ne revendique pas la confidentialité du trafic capturé ; le catalogue la demande comme argument de composition (l.112-113) et le contrat nomme seulement la protection du premier handshake. | Mêmes captures du trafic de données ; clés de transport inconnues si les deux cases précédentes tiennent. Primitives symétriques supposées non cassées (DEV-09). | **ouvert** |
| trafic capturé | `static_psk` | symbolique | Aucune revendication post-quantique en static_psk (ARBITRAGE-B01 N7). | Idem. | **hors_revendication** |
| trafic capturé | `static_psk` | computationnel | Aucune revendication post-quantique en static_psk (ARBITRAGE-B01 N7). | Idem. | **hors_revendication** |

Notes : le contrat revendique la protection du premier handshake (§2.1, §17.1) ; il ne revendique ni les clés de transport ni le trafic capturé, que le catalogue (l.112-113) demande comme argument de composition. La lecture L2 d'AMB-41 est la plus exigeante ; elle n'est pas instruisible en l'état (gate.yaml). Les sources candidates sont celles de CMP-01 (S16, S18, S20, S35, S40 et les trous G1 à G13), non relues ici. Détails par case dans `adversary.yaml`, `pq_grid[].note`.

## 8. Correspondance par outil

Une projection par famille, avec des écarts par capacité (`overrides`). Rien n'est modélisé ici.

| Famille | Tamarin | TLA+ | Temps | Non exprimable |
| --- | --- | --- | --- | --- |
| network | Adversaire Dolev-Yao intégré (In/Out) ; chaque canal est une règle de livraison explicite quand une propriété de trace parle d'une connexion ou d'une gateway (le canal TLS honnête est une règle à part, sous HYP-01). | Actions de l'environnement sur un multi-ensemble de messages en transit : EnvDeliver, EnvDrop, EnvDuplicate, EnvDelay, EnvReorder, EnvRedirect, EnvInject (injection limitée aux messages que l'adversaire peut fabriquer). | Canal avec délai non borné supérieurement et non urgent ; l'adversaire choisit l'instant de livraison dans les bornes de l'automate de la phase. | Capacité réelle d'un adversaire sur les internes de QUIC et de TLS (hors contrat d'interface) ; volume de trafic et saturation. |
| time | Pas de temps dans Tamarin au sens strict : ordre des événements par instants symboliques, lemmes de restriction (par exemple ordre entre émission et réception) ; l'horloge, le retard borné et le recul d'horloge ne sont pas exprimables. | Variable de temps par acteur, avance libre par action EnvTick(acteur, delta), recul libre pour CAP-TIME-02 et CAP-TIME-03 ; bornes de dérive en paramètres (HYP-15). | Horloges explicites par acteur, dérive bornée par paramètre, sauts d'horloge comme réinitialisation ou affectation d'horloge ; sémantique de temps à nommer par le lot TIM. | Dérive réelle des horloges matérielles et sémantique de suspension de std::time::Instant (AUD-08 D-14) : mesure sur cible. |
| fault | Règle de panne explicite qui consomme le fait d'état de l'acteur (fait linéaire) : perte de l'état volatil, conservation de l'état persistant. Pas de redémarrage temporisé. | Actions EnvCrash(acteur), EnvRestart(acteur), EnvIOFail(écriture), EnvBackendFail, EnvBackendLate, EnvBackendReset ; durabilité séparée des variables volatiles (HYP-05). | Pannes comme transitions non déterministes de l'automate d'un acteur, redémarrage avec délai borné ou libre selon le profil. | Comportement réel du disque, du noyau et du backend WireGuard : mesure sur cible (HYP-05, HYP-18). |
| resource | Non exprimable comme propriété de ressources ; seuls l'unicité et l'accord par transaction le sont. Le nombre de sessions est un paramètre du modèle (réplication de règle). | Variables de compte par source, identité, connexion et gateway ; actions EnvOpenSession(source) bornées par paramètre ; invariants de bornes d'admission. | Fenêtres de temps des budgets par minute, échéance absolue de 90 s, idle timeout de 50 s. | Coût CPU réel, mémoire, débit, comportement de QUIC sous charge : mesure sur cible (OBS-03, OBS-04, EXP). |
| actor | Instances de rôles supplémentaires avec leurs propres clés : un second pair admis, une gateway distincte (rôle Gateway avec clés propres), un demandeur non admis. Les clés propres d'un acteur adverse sont publiques à l'adversaire. | Variables d'identité par acteur ; un acteur adverse est une action EnvActAs(identité) restreinte aux clés qu'il détient. | Automate supplémentaire pour l'acteur adverse si une propriété temporelle le requiert. | Capacité de l'acteur sur son propre poste au-delà de ses clés (voir CAP-HOST-02). |
| enrolment | Règles d'entrée/sortie du canal de fichiers : fichiers modifiables par l'adversaire (Out/In), confirmation hors bande modélisée par un canal sécurisé distinct, détourné par CAP-OOB-01 (règle de substitution de l'empreinte). | Actions EnvTamperFile, EnvSwapFile, EnvMisdeliver ; empreinte confirmée comme variable de l'opérateur. | Non requis (durées de validité de l'invitation : fenêtres de 24 h par propriété TIM éventuelle). | Lecture réelle de l'empreinte par un humain (HYP-10) ; interprétations JSON divergentes des parseurs réels (vecteurs de test, lot RUST). |
| disclosure | Règle de divulgation Reveal_<secret> : [!Secret(acteur, portée, secret)] --[Reveal(acteur, portée, instant)]-> [Out(secret)] ; l'instant (avant, pendant, après, différé) s'exprime par des restrictions d'ordre sur Reveal par rapport aux faits de début et de fin de session ; la variante « usage sans export » est un oracle (règle qui signe ou déchiffre sans sortir le secret). Les secrets éphémères et le PSK d'une transaction sont des termes frais par transaction. | Variable advKnows (ensemble de secrets connus) et action EnvReveal(secret) gardée par la phase du protocole (variable phase de la transaction) ; l'usage sans export est une action EnvUseKey(clé) qui ajoute des signatures ou messages sans ajouter la clé. | L'ordre des divulgations différées par rapport à l'expiration, à la révocation et au remplacement est un ordre d'événements globaux : une horloge globale ou une variable d'époque suffit ; aucun automate propre. | Divulgation partielle (fuite de bits, canal auxiliaire), entropie réduite d'un secret mal tiré (HYP-19) : non exprimable symboliquement ; arguments computationnels à part. |
| storage | Hors périmètre de Tamarin pour la durabilité : états persistants modélisés comme faits qui survivent à la règle de panne ; la restauration d'un instantané est une règle qui réinstalle un fait ancien. | Variables durable et runtime séparées ; actions EnvRestoreSnapshot(hôte), EnvWriteState(hôte, valeur) (altération non autorisée) et EditNetworkToml avec redémarrage (abaissement local du plancher). | Non requis. | Garanties réelles du système de fichiers, de fsync, du TPM et de DPAPI : mesure sur cible (HYP-05, HYP-11). |
| host | Composition de règles de divulgation (voir champ `implies`) plus une règle de comportement arbitraire de l'hôte : l'acteur contrôlé est un rôle dont toutes les règles sont remplacées par Out/In libres ; les conclusions sur l'hôte ne sont pas énoncées. | Les actions de l'acteur contrôlé sont remplacées par des actions libres (havoc) restreintes à ses variables ; conclusions sur ses variables exclues des invariants. | Horloge de l'hôte libre (CAP-TIME-02, CAP-TIME-03). | Effet d'un hôte contrôlé sur le matériel, les autres processus ou le noyau ; aucune garantie sur l'hôte lui-même. |
| quantum | Deux phases : capture (règles Out du WAN) puis règle de déchiffrement différé qui rend publics les secrets classiques de la session (clés TLS de session, secrets Curve25519 du handshake WireGuard) après un instant de phase 2 ; ML-KEM, ML-DSA, HKDF et HMAC restent des fonctions parfaites. Ce n'est pas un calcul quantique : c'est une divulgation tardive des termes classiques. | Variable de phase globale (phase 1, phase 2) et action EnvQuantumBreak qui ajoute à advKnows les secrets classiques capturés ; horizon H paramètre. | L'horizon H est une durée : paramètre d'une horloge globale, sans automate (comparaison à la vie du PSK de 24 h). | Le modèle de sécurité computationnel face à un adversaire quantique (QROM, deux phases) : argument de composition par CMP, non symbolique ; la case est ouverte (grille PQ). |

Écarts par capacité : `CAP-NET-04`, `CAP-NET-05`, `CAP-DISC-05`, `CAP-STO-03`, `CAP-RES-06`, `CAP-PQ-01`.

**Ce qui n'est exprimable dans aucun outil prévu.** L'adversaire quantique au sens computationnel (case ouverte de la grille) ; les canaux temporels réels (temps de rejet, dérive matérielle) ; le coût CPU, la mémoire et la saturation ; les garanties réelles du disque, du TPM, de DPAPI et du backend WireGuard. Ces points relèvent de CMP, d'EXP et des mesures sur cible.

## 9. Écarts du producteur par rapport au catalogue (pour approbation)

Aucune condition de compromission du catalogue n'est modifiée en silence. Chaque écart ci-dessous est un ajout, un découpage ou une lecture. « Renforce » veut dire que l'adversaire est plus fort que la ligne ; aucun écart ne l'affaiblit.

| ID | Objet | Nature | Changement |
| --- | --- | --- | --- |
| DEV-01 | Profil ADV-IMP-04 ajouté | renforce l'adversaire (ajout) | Ajout d'un profil (TLS, ML-DSA et PSK statique du client divulgués, WireGuard intacte). La ligne l.93 du catalogue ne nomme pas le PSK statique ; la ligne l.99 donne la perte de garantie de ses sessions ; la règle l.81-82 exige que les garanties « changent explicitement » quand plusieurs secrets d'un acteur sont disponibles. Aucune condition d'un profil existant n'est modifiée. |
| DEV-02 | Réseau séparé en deux capacités (port public, tunnel) | neutre (découpage) | Le catalogue décrit un seul adversaire réseau actif. Le producteur sépare CAP-NET-01 (port public) et CAP-NET-02 (paquets WireGuard) pour permettre la projection par outil. Les deux sont accordés à ADV-NET : aucun affaiblissement. |
| DEV-03 | Clé WireGuard de la gateway seule, et deux clés de la gateway | renforce l'adversaire (ajout) | La ligne l.95 couvre la clé TLS seule et la clé ML-DSA seule. Le texte l.62-63 parle d'« une ou plusieurs clés de la gateway visée ». Ajout de ADV-G-WG, ADV-G-TLS-MLDSA et ADV-G-ALL3, sans garantie nominale du catalogue : leurs obligations sont `ouvert` ou hors revendication. |
| DEV-04 | Base réseau des profils de confidentialité plus forte que la ligne | renforce l'adversaire | Les lignes l.96 à l.99 ne nomment que la divulgation. Les profils correspondants reposent sur ADV-NET-L (réseau actif et transcriptions en clair), et non sur un observateur passif. Une garantie établie sous ADV-NET-L vaut a fortiori sous un observateur passif ; l'inverse est faux. |
| DEV-05 | Propriétaire de la clé TLS divulguée après coup | neutre (découpage) | La ligne l.96 ne dit pas si la clé TLS est celle du client ou de la gateway. Deux profils : ADV-C-TLS-LATE et ADV-G-TLS-LATE, mêmes obligations (CLE-02, CLE-05). |
| DEV-06 | Séparation du PSK courant et passé, de la clé ML-KEM et du secret partagé | neutre (découpage) | Le catalogue écrit « clé privée ML-KEM éphémère ou secret partagé » (une ligne) et « PSK négocié d'une transaction » (une ligne). Quatre capacités : CAP-DISC-05 à CAP-DISC-08, avec des instants propres (la clé éphémère n'a pas d'instant « après » : elle est effacée, §16). |
| DEV-07 | État du DRBG comme divulgation | renforce l'adversaire (ajout) | MEN-12 nomme l'aléa indisponible, la collision modélisée et le changement de processus du fournisseur ; l'état du DRBG divulgué ou dupliqué est demandé par le coordinateur et ajouté (CAP-DISC-17, ADV-DRBG). |
| DEV-08 | Instants des divulgations | neutre | Règle générale l.77-82 : avant, pendant, après. Écarts du producteur : CAP-DISC-01 limitée à « avant ou pendant » dans ADV-C-TLS (ligne l.90) ; CAP-DISC-07 limitée à « pendant » (clé effacée après décapsulation, §16). Aucun instant n'est retiré à un profil du catalogue. L'instant « divulgation différée » (après expiration, révocation ou remplacement) est ajouté pour les capacités qui y ont un sens. |
| DEV-09 | Portée de l'adversaire quantique | incertain : dépend de la lecture | Lecture : « mécanismes classiques » = échanges de clé et signatures classiques de TLS, échange Curve25519 de WireGuard. Les primitives symétriques (ChaCha20-Poly1305, BLAKE2s) ne sont pas supposées cassées, car le catalogue ne le dit pas et NOTIONS.md G7 note l'absence de théorème. Si le relecteur lit « classiques » plus largement, le profil ADV-HNDL se renforce et la grille PQ change. L'horizon H est laissé en paramètre. |
| DEV-10 | Confirmation hors bande séparée de l'ancre compromise | neutre (découpage) | La ligne l.101 regroupe quatre autorités. Quatre profils séparés (ADV-CA-TLS, ADV-CA-PQ, ADV-ISSUER-PQ, ADV-OOB), conformément à « examiner chaque autorité séparément ». Les garanties de la ligne s'appliquent à chacun. |
| DEV-11 | Sous-ensembles de clés du client énumérés | renforce l'adversaire (ajout) | La ligne l.94 reste générique. Énumération : ADV-C-TLS-WG, ADV-C-MLDSA-WG, ADV-C-GEN-MIX et ADV-C-ALL3, avec les obligations de la ligne l.94 pour les trois premiers ; ADV-C-ALL3 sans garantie (le client est contrôlé). |
| DEV-12 | Garantie de la ligne l.93 sous ADV-IMP-04 en ml_kem par combinaison | neutre (lecture) | Pour ADV-IMP-04 en ml_kem, les obligations de la ligne l.93 sont portées par combinaison des lignes l.93 et l.99 (un PSK ML-KEM indépendant demeure secret). Aucun texte n'écrit cette combinaison : elle est présentée à l'approbation. |

Ambiguïtés locales (identifiants `LA-nn`, sans lien avec le registre `AMB-nn`) :

- **LA-01** Propriétaire de la clé TLS divulguée (l.96) : Client ou gateway ? Traité par : DEV-05.
- **LA-02** Instants de divulgation des lignes l.91 à l.103 : Seule la ligne l.90 dit « avant ou pendant ». Les autres lignes n'écrivent pas l'instant ; la règle générale l.77-82 demande avant, pendant et après. Traité par : DEV-08.
- **LA-03** Adversaire de MEN-05, MEN-11, MEN-15 : Qui est le « participant », le « partenaire » ou l'acteur qui présente la preuve ? Deux lectures au moins par scénario ; un profil par lecture. Traité par : men_map.
- **LA-04** Observateur passif ou actif pour les lignes de confidentialité : Les lignes l.96 à l.99 valent-elles contre un adversaire réseau actif ? Le producteur retient l'actif (plus fort). Traité par : DEV-04.
- **LA-05** Qui manipule l'horloge dans MEN-19 : Le catalogue réserve la falsification d'horloge par un hôte compromis (l.72-73) mais MEN-19 nomme « le recul de l'heure » sans acteur. Traité par : men_map.
- **LA-06** Divulgation par usage sans export : La règle l.79-81 inclut l'usage d'une clé via un hôte qui la protège de l'export. L'usage cesse avec l'accès à l'hôte : le catalogue ne dit pas si la divulgation « usage seul » est limitée dans le temps. Champ `access` des capacités ; instant fixé par le scénario. Traité par : capabilities.
- **LA-07** Garantie de l'obligation ETAT-03 sous ADV-C-TLS en static_psk : La ligne l.90 ne dit pas si la garantie vaut en static_psk sans connaissance du PSK statique : sans le PSK l'engagement HMAC n'est pas franchissable. Traité par : obligations.

## 10. Désaccords et points ouverts

**Désaccords avec les sources audités.**

- **D1. REN-27 et ADV-IMP-04.** AUD-GATE attache la disponibilité du tunnel face aux poses candidates à `ADV-IMP-04`. Le phénomène est propre à `ml_kem` (§5). Proposition : l'attacher à `ADV-C-TLS-MLDSA` en `ml_kem`.
- **D2. « Limite de portée » d'IMP-04.** AUD-GATE garde IMP-04 comme limite tant que le profil n'est pas admis. Avis contraire : l'admettre, car sans lui ETAT-03 n'a pas de population adverse en `static_psk` (§5).
- **D3. Hôte gateway et opérateur contrôlés.** Le contrat n'exclut que le poste Orion (§17.3). Pour la gateway et l'opérateur, seule la ligne l.103 du catalogue restreint les conclusions. Le producteur les classe hors revendication par cette ligne seule (règle `decision: catalogue l.103`) : c'est une lecture.

**Points ouverts.**

- **OUV-01** Acteur de MEN-05, MEN-11, MEN-15, MEN-28 : non nommé (LA-03). Un profil par lecture.
- **OUV-02** Instants de divulgation des lignes l.91 à l.103 : non écrits (LA-02).
- **OUV-03** Horizon H de l'adversaire quantique : illimité ou limité à la vie du PSK (24 h, AMB-41 L4) ; à fixer.
- **OUV-04** Portée de CAP-PQ-01 : primitives symétriques non cassées (DEV-09). Si le relecteur lit « classiques » plus largement, la grille change.
- **OUV-05** Effet d'un commit signé en `static_psk` sur l'état du slot (AUD-08 D-20) : le contrat ne le dit pas.
- **OUV-06** 168 couples (obligation, profil) ouverts : le texte n'énonce pas de garantie par profil adverse (§6).
- **OUV-07** Divulgation « usage sans export » : durée de validité non dite (LA-06).
- **OUV-08** Émetteur PQ délégué (CAP-DISC-14) : non défini dans le contrat de négociation ; lu seulement dans AUD-07 (N-A02).
- **OUV-09** Observables des rejets (AMB-38, AMB-39, Q-04) : non fixés ici ; le profil n'ajoute rien, l'observable est une définition de propriété.

## 11. Propositions soumises à l'approbation du relecteur

Le relecteur approuve ou refuse chacune (DEC-13). Tant qu'une proposition n'est pas approuvée, les résultats qui en dépendent le disent.

1. **Admettre `ADV-IMP-04`** en deux instances de mode (§5, DEV-01, DEV-12).
2. **Attacher REN-27 (AUD-09 P-07) à `ADV-C-TLS-MLDSA` en `ml_kem`** et non à `ADV-IMP-04` (D1).
3. **Approuver les 12 écarts DEV-01 à DEV-12** (§9), un par un.
4. **Admettre les profils de statut `lecture`** : ADV-NET-L, ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-PEER-X, ADV-DRBG, ADV-ASTRA ; et ceux de statut `precision` (§3).
5. **Fixer l'horizon H** (OUV-03) et la portée de CAP-PQ-01 (OUV-04).
6. **Classer hors revendication** les obligations hors lignes l.101 et l.103 sous hôte gateway et opérateur contrôlés (D3).
7. **Lire la grille PQ** avec `static_psk` hors revendication (N7) et `ml_kem` ouvert partout tant que CMP-02 à CMP-04 n'ont pas de relecteur spécialisé (DEC-13).

## 12. Limites et ce qui n'a pas été fait

- Aucun verdict, aucun modèle, aucun outil de preuve exécuté.
- ROTATION-CERTIFICATS.md : seuls §7.4, §9.3, §10.1 et §15 lus ; §0, §1, §2.3-2.4, §5, §6, §7.1-7.3, §7.6, §8, §9.1-9.2, §9.4-9.6, §11-14, §16-17 non lus par ce lot. Les effets d'Astra et de l'émetteur délégué reposent sur AUD-07.
- ADR-005 non relu ; ses 79 dispositions `unclear` ne fondent aucune exigence (AUD-GATE AMB-89, proposition instruite par SPEC-HYPOTHESES).
- AUD-GATE.md : §5 et le tableau des exigences implicites lus ; le reste non relu. AUD-09 et AUD-05.md : recherches ciblées, non lus en entier.
- Code Rust : jamais ouvert. Les constats D-nn sont ceux d'AUD-08, constats de lecture et non faits d'exécution.
- Sources cryptographiques (CMP-01 S01 à S47) : citées d'après NOTIONS.md et CORPUS.md, non relues.
- Les listes `implies` des capacités composites, la base réseau des profils de confidentialité et la classification des couples MEN par profil sont des lectures du producteur, relues par le seul script pour leur forme.

## 13. Sortie du script

```text
capacités: 54  profils: 52  inclusions (paires, clôture): 242
sources: 155  MEN: 30  obligations: 51  grille PQ: 12  écarts: 12
entrées d'obligations : revendiquées 174, hors revendication 50, ouvertes 168
ambiguïtés adressées à SPEC-ADVERSARY : ['AMB-38', 'AMB-39', 'AMB-41', 'AMB-42'] ; traitées : ['AMB-38', 'AMB-39', 'AMB-41', 'AMB-42']
errors: 0
exit=0
```
