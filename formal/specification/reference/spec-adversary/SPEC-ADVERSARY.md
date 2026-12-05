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
reviewer: "relecteur Sonnet indépendant de B12, deux passes, accepté avec réserves (REVIEW-B12.md)"
artifacts: "n/a : aucun artefact hors Git"
---

# SPEC-ADVERSARY : capacités, profils adverses et correspondance avec les scénarios MEN

Lot B12. Ce document précise le modèle d'adversaire du [catalogue canonique](../../../../docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md). Il ne le remplace pas et ne le modifie pas (DEC-01). Il ne modélise rien et ne rend aucun verdict. Les données sont dans `adversary.yaml`, contrôlées par `check_adversary.py`.

Lignes citées : celles de la baseline `fced071d8946c6a9c04ce050b06a9d36b11aafc3`. `l.N` désigne la ligne N du catalogue, sauf mention contraire.

## 1. Ce que contient le lot

- 67 capacités élémentaires, chacune avec détenteur, portée, instants et sources citées.
- 55 profils adverses, du plus faible au plus fort, avec relation d'inclusion contrôlée par script (1 admis, 33 catalogue, 1 contrat, 7 lecture, 13 precision).
- Table des 30 scénarios MEN vers profils, capacités et obligations visées : aucun scénario n'est non couvert ; les ambigus sont définis par un critère écrit (§4).
- Table des 51 obligations : revendiquée sous, hors revendication sous, ouverte sous (avec la question).
- Instruction du profil `ADV-IMP-04` proposé par AUD-GATE : avis « à admettre », présenté comme proposition.
- Grille post-quantique : 3 objets, 2 modes, 2 types d'argument, 12 cases, aucune case `ml_kem` avec argument revu.
- Projection de chaque capacité sur Tamarin, TLA+ et les automates temporisés, avec ce qui n'est pas exprimable.
- 12 écarts du producteur (DEV-01 à DEV-12), listés pour approbation, aucun appliqué en silence.

**Vocabulaire.** *Instants* : `before` (avant la session ou la transaction), `during` (pendant), `after` (après la fin ou l'effacement pertinent), `deferred` (après l'expiration, la révocation ou le remplacement : divulgation différée). *Accès* : `export` (le secret est connu) ou `usage_only` (la clé est utilisable via un hôte qui la protège de l'export, catalogue l.79-81). *Modes* : `ml_kem`, `static_psk`, `both`.

## 2. Capacités élémentaires

Familles : network (8), time (5), fault (5), resource (6), actor (6), enrolment (3), disclosure (21), storage (3), host (4), quantum (2), trust (4).

Chaque divulgation de secret est une capacité séparée. Les capacités `CAP-HOST-*` sont composites : leur champ `implies` liste ce qu'elles donnent, et le script vérifie que tout profil qui les porte porte aussi ce qu'elles impliquent. Ces listes sont une lecture du producteur.

| ID | Famille | Libellé | Détenteur | Portée | Instants | Base |
| --- | --- | --- | --- | --- | --- | --- |
| `CAP-NET-01` | network | Livraison : suppression, duplication, réordonnancement, partition | adversaire réseau | toutes les connexions du port public | any | catalogue, capacity |
| `CAP-NET-06` | network | Redirection de paquets et de connexions | adversaire réseau | port public et tunnel | any | catalogue, capacity |
| `CAP-NET-07` | network | Injection sur les surfaces accessibles | adversaire réseau | surfaces accessibles du port public | any | catalogue, capacity |
| `CAP-NET-08` | network | Sessions ouvertes vers plusieurs gateways | adversaire réseau | plusieurs gateways | any | catalogue, capacity |
| `CAP-NET-02` | network | Contrôle actif des paquets WireGuard sur le WAN | adversaire réseau | sessions WireGuard, toutes générations | any | lecture, capacity |
| `CAP-NET-03` | network | Capture passive de longue durée | observateur passif | WAN, QUIC, WireGuard, fichiers publics | any | catalogue, capacity |
| `CAP-NET-04` | network | Observation des métadonnées | observateur passif | toute observation du WAN | any | catalogue, capacity |
| `CAP-NET-05` | network | Transcriptions applicatives en clair après coup | observateur disposant des transcriptions | sessions honnêtes passées | after | catalogue, capacity |
| `CAP-TIME-01` | time | Retard et livraison tardive | adversaire réseau | message, connexion, gateway | any | catalogue, capacity |
| `CAP-TIME-05` | time | Rejeu de messages enregistrés | adversaire réseau | message enregistré | any | catalogue, capacity |
| `CAP-TIME-02` | time | Manipulation de l'horloge de l'hôte Orion | propriétaire du poste Orion | poste client, processus Orion | any | catalogue, capacity |
| `CAP-TIME-03` | time | Manipulation de l'horloge de l'hôte gateway | propriétaire de l'hôte gateway | hôte gateway, processus heliosd | any | catalogue, capacity |
| `CAP-TIME-04` | time | Dérive, suspension et remise à zéro ordinaires | environnement | chaque acteur sur sa propre horloge | any | catalogue, environment |
| `CAP-FLT-01` | fault | Arrêt et redémarrage du processus à instant libre | environnement ou adversaire réseau | processus Orion, processus heliosd | any | catalogue, environment |
| `CAP-FLT-05` | fault | Annulation d'opération | environnement | opération d'un processus | any | catalogue, environment |
| `CAP-FLT-02` | fault | Échec d'E/S disque, écriture partielle | environnement | état durable de chaque hôte | any | catalogue, environment |
| `CAP-FLT-03` | fault | Échec, retard et remise à zéro du backend WireGuard | environnement | backend d'un hôte | any | catalogue, environment |
| `CAP-FLT-04` | fault | Aléa indisponible ou changement de processus du fournisseur | environnement | fournisseur DRBG d'un processus | any | catalogue, environment |
| `CAP-RES-01` | resource | Sources UDP non validées nombreuses | adversaire réseau | port public | any | catalogue, capacity |
| `CAP-RES-02` | resource | Source réelle unique non admise | adversaire réseau | une adresse IPv4 ou un préfixe IPv6 /64 | any | contrat, capacity |
| `CAP-RES-03` | resource | Pair admis multipliant sessions et adresses | pair admis malveillant | identité admise, gateway | any | catalogue, capacity |
| `CAP-RES-04` | resource | Entrées lentes, tronquées ou surdimensionnées | adversaire réseau ou pair admis | connexion, flux | any | catalogue, capacity |
| `CAP-RES-05` | resource | Botnet ou saturation de la bande passante | adversaire de ressources | lien réseau de la gateway | any | contrat, out_of_claim |
| `CAP-RES-06` | resource | Calcul borné classique | tout adversaire | global | any | lecture, environment |
| `CAP-ACT-01` | actor | Pair admis : signer avec ses propres clés | pair admis | son identité et sa génération | any | catalogue, capacity |
| `CAP-ACT-04` | actor | Pair admis : choisir ses messages et leur ordre | pair admis | sa session | any | catalogue, capacity |
| `CAP-ACT-05` | actor | Pair admis : réutiliser son nonce, ignorer les délais | pair admis | sa session | any | catalogue, capacity |
| `CAP-ACT-06` | actor | Pair admis avec rôle opérateur | pair admis à rôle opérateur | fonctions opérateur de son identité | any | catalogue, capacity |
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
| `CAP-DISC-07` | disclosure | Clé privée ML-KEM éphémère | Orion (processus) | une transaction | during, after | catalogue, disclosure |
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
| `CAP-PQ-02` | quantum | Variante large : primitives symétriques de WireGuard cassées | adversaire quantique, lecture large | sessions capturées avant l'horizon | deferred | lecture, out_of_claim |
| `CAP-ENV-01` | trust | Activation, expiration ou remplacement à instant libre | environnement | état de confiance d'un bout | any | catalogue, environment |
| `CAP-ENV-02` | trust | Révocation à instant libre | environnement ou opérateur honnête | identité d'un pair | any | catalogue, environment |
| `CAP-ENV-03` | trust | Réadmission et rechargement à instant libre | environnement ou opérateur honnête | admission, configuration | any | catalogue, environment |
| `CAP-ENV-04` | trust | États de confiance différents aux deux bouts | environnement | état de confiance de chaque bout | any | catalogue, environment |

Capacités que le catalogue ne nomme pas comme telles et que le producteur ajoute ou sépare : `CAP-NET-02` (séparation port public et tunnel), `CAP-DISC-06` à `CAP-DISC-08` (séparations), `CAP-DISC-11` (clé WireGuard de la gateway seule), `CAP-DISC-17` (état du DRBG), `CAP-RES-06` (calcul borné), `CAP-HOST-03` (Astra). Voir §9.

## 3. Profils adverses

Un profil est un ensemble de capacités avec leurs instants. `extends` donne les inclusions directes ; le script calcule la clôture et exige qu'une inclusion stricte fasse croître le rang. Le rang va de 0 (observateur passif) à 7. Le champ `tier` distingue le noyau (§4 bis) du registre. Deux profils ne sont jamais identiques. Le champ `generations: mixed` de `ADV-C-GEN-MIX` distingue le mélange de générations d'`ADV-C-TLS-MLDSA`.

| ID | Rang | Tier | Statut | Étend | Capacités propres | Ligne du catalogue |
| --- | ---: | --- | --- | --- | --- | --- |
| `ADV-OBS` | 0 | registre | catalogue | - | NET-03, NET-04, RES-06 |  |
| `ADV-NET` | 1 | noyau | catalogue | ADV-OBS | NET-01, NET-02, NET-06, NET-07, NET-08, TIME-01, TIME-05, RES-01, RES-02, RES-04 |  |
| `ADV-OBS-L` | 1 | registre | catalogue | ADV-OBS | NET-05 |  |
| `ADV-FAULT` | 2 | noyau | catalogue | ADV-NET | FLT-01, FLT-02, FLT-03, FLT-04, FLT-05, TIME-04 |  |
| `ADV-GW-ALT` | 2 | noyau | catalogue | ADV-NET | ACT-02 |  |
| `ADV-NET-L` | 2 | noyau | lecture | ADV-NET, ADV-OBS-L | (aucune) |  |
| `ADV-REQ` | 2 | noyau | catalogue | ADV-NET | ACT-03 |  |
| `ADV-C-MLDSA` | 3 | noyau | catalogue | ADV-NET | DISC-02 | l.91 |
| `ADV-C-TLS` | 3 | noyau | catalogue | ADV-NET | DISC-01 | l.90 |
| `ADV-C-TLS-LATE` | 3 | registre | precision | ADV-NET-L | DISC-01 | l.96 |
| `ADV-C-WG` | 3 | noyau | catalogue | ADV-NET | DISC-03 | l.92 |
| `ADV-CLOCK-CLI` | 3 | registre | lecture | ADV-FAULT | TIME-02 |  |
| `ADV-CLOCK-GW` | 3 | registre | lecture | ADV-FAULT | TIME-03 |  |
| `ADV-DOS` | 3 | registre | contrat | ADV-NET | RES-05 |  |
| `ADV-DRBG` | 3 | registre | lecture | ADV-FAULT | DISC-17 |  |
| `ADV-ENR` | 3 | noyau | catalogue | ADV-REQ | ENR-01, ENR-02 |  |
| `ADV-G-MLDSA` | 3 | noyau | catalogue | ADV-NET | DISC-10 | l.95 |
| `ADV-G-TLS` | 3 | noyau | catalogue | ADV-NET | DISC-09 | l.95 |
| `ADV-G-TLS-LATE` | 3 | registre | precision | ADV-NET-L | DISC-09 | l.96 |
| `ADV-G-WG` | 3 | registre | precision | ADV-NET | DISC-11 |  |
| `ADV-HNDL` | 3 | noyau | catalogue | ADV-OBS-L | PQ-01 |  |
| `ADV-INV-COPY` | 3 | registre | catalogue | ADV-REQ | DISC-16 | l.100 |
| `ADV-KEM-SK` | 3 | registre | catalogue | ADV-NET-L | DISC-07 | l.97 |
| `ADV-KEM-SS` | 3 | noyau | catalogue | ADV-NET-L | DISC-08 | l.97 |
| `ADV-OOB` | 3 | registre | catalogue | ADV-NET | OOB-01, ENR-02 | l.101 |
| `ADV-PEER` | 3 | noyau | catalogue | ADV-NET | ACT-01, ACT-04, ACT-05, RES-03 | l.102 |
| `ADV-PSK-NEG` | 3 | noyau | catalogue | ADV-NET-L | DISC-05 | l.98 |
| `ADV-PSK-PAST` | 3 | registre | precision | ADV-NET-L | DISC-06 | l.98 |
| `ADV-PSK-STATIC` | 3 | noyau | catalogue | ADV-NET-L | DISC-04 | l.99 |
| `ADV-STORE-READ` | 3 | registre | catalogue | ADV-NET | DISC-18, DISC-19, DISC-20, DISC-21 |  |
| `ADV-TRUST` | 3 | noyau | precision | ADV-FAULT | ENV-01, ENV-02, ENV-03, ENV-04 |  |
| `ADV-C-MLDSA-WG` | 4 | registre | precision | ADV-C-MLDSA, ADV-C-WG | (aucune) | l.94 |
| `ADV-C-TLS-MLDSA` | 4 | noyau | catalogue | ADV-C-TLS, ADV-C-MLDSA | (aucune) | l.93 |
| `ADV-C-TLS-WG` | 4 | registre | precision | ADV-C-TLS, ADV-C-WG | (aucune) | l.94 |
| `ADV-CA-PQ` | 4 | registre | catalogue | ADV-NET | DISC-12 | l.101 |
| `ADV-CA-TLS` | 4 | registre | catalogue | ADV-NET | DISC-13 | l.101 |
| `ADV-G-TLS-MLDSA` | 4 | registre | precision | ADV-G-TLS, ADV-G-MLDSA | (aucune) |  |
| `ADV-HNDL-SYM` | 4 | registre | lecture | ADV-HNDL | PQ-02 |  |
| `ADV-INV-KEY` | 4 | registre | catalogue | ADV-INV-COPY | DISC-15 | l.100 |
| `ADV-ISSUER-PQ` | 4 | registre | catalogue | ADV-NET | DISC-14 | l.101 |
| `ADV-PEER-OP` | 4 | registre | catalogue | ADV-PEER | ACT-06 |  |
| `ADV-PEER-X` | 4 | registre | lecture | ADV-PEER | DISC-01 |  |
| `ADV-STORE-RESTORE` | 4 | registre | catalogue | ADV-FAULT | STO-01 |  |
| `ADV-ASTRA` | 5 | registre | lecture | ADV-ISSUER-PQ | HOST-03 |  |
| `ADV-C-ALL3` | 5 | registre | precision | ADV-C-TLS-WG, ADV-C-MLDSA-WG | (aucune) |  |
| `ADV-C-GEN-MIX` | 5 | registre | catalogue | ADV-C-TLS-MLDSA | DISC-01, DISC-02 | l.94 |
| `ADV-G-ALL3` | 5 | registre | precision | ADV-G-TLS-MLDSA, ADV-G-WG | (aucune) |  |
| `ADV-IMP-04` | 5 | noyau | admis | ADV-C-TLS-MLDSA | DISC-04 |  |
| `ADV-STORE-WRITE` | 5 | registre | catalogue | ADV-STORE-RESTORE, ADV-STORE-READ | STO-02 |  |
| `ADV-SUCC-CLI` | 6 | registre | precision | ADV-NET-L | DISC-01, DISC-02, DISC-03, DISC-04, DISC-05, DISC-06, DISC-07, DISC-08 |  |
| `ADV-SUCC-GW` | 6 | registre | precision | ADV-NET-L | DISC-09, DISC-10, DISC-11, DISC-04, DISC-05, DISC-06, DISC-08 |  |
| `ADV-HNDL-SUCC` | 7 | registre | precision | ADV-HNDL, ADV-SUCC-CLI, ADV-SUCC-GW | (aucune) |  |
| `ADV-HOST-CLI` | 7 | registre | catalogue | ADV-C-ALL3, ADV-FAULT, ADV-PEER, ADV-SUCC-CLI | DISC-01, DISC-02, DISC-03, DISC-04, DISC-05, DISC-07, DISC-08, DISC-17, DISC-18, DISC-21, TIME-02, HOST-02 | l.103 |
| `ADV-HOST-GW` | 7 | registre | catalogue | ADV-G-ALL3, ADV-FAULT, ADV-SUCC-GW, ADV-STORE-RESTORE | DISC-04, DISC-05, DISC-06, DISC-08, DISC-09, DISC-10, DISC-11, DISC-14, DISC-17, DISC-19, DISC-20, DISC-21, TIME-03, STO-02, STO-03, HOST-01 | l.103 |
| `ADV-HOST-OP` | 7 | registre | catalogue | ADV-CA-PQ, ADV-CA-TLS, ADV-INV-KEY, ADV-OOB | DISC-12, DISC-13, DISC-15, DISC-16, STO-03, HOST-04 | l.103 |

**Chaîne principale** (inclusions directes) : `ADV-OBS` ⊂ `ADV-OBS-L` ⊂ `ADV-NET-L` ; `ADV-OBS` ⊂ `ADV-NET` ⊂ `ADV-NET-L` ; `ADV-NET` ⊂ `ADV-FAULT` ⊂ `ADV-CLOCK-CLI`, `ADV-CLOCK-GW`, `ADV-STORE-RESTORE`, `ADV-DRBG` ; `ADV-NET` ⊂ profils de divulgation d'une clé ⊂ profils de deux clés ⊂ `ADV-C-ALL3` ⊂ `ADV-HOST-CLI` ; même schéma côté gateway jusqu'à `ADV-HOST-GW` ; `ADV-C-TLS-MLDSA` ⊂ `ADV-IMP-04`. Aucun profil `ADV-TOP` n'est défini : l'union de tous les profils ne porte aucune garantie.

## 4. Scénarios MEN vers profils

Résultat : 30 scénarios sur 30 sont couverts par au moins un profil ; **7 sont ambigus** (MEN-11, MEN-13, MEN-14, MEN-15, MEN-19, MEN-22, MEN-28) : le texte ne nomme pas l'acteur, l'observable ou l'horloge, et le producteur propose une lecture par profil. Aucun scénario n'est non couvert.

**Critère d'ambiguïté.** `ambigu` si, et seulement si, le texte du scénario laisse (a) un acteur adversaire non nommé dont les lectures donnent au moins deux profils non comparables par inclusion (`acteur_non_nomme`), ou (b) un observable, une horloge ou un horizon non défini, rattaché à une ambiguïté du registre (`observable_non_defini`). Une consigne de variation (« faire varier… ») n'est pas une ambiguïté. Sinon `couvert`. Un scénario dont les lectures sont comparables par inclusion est `couvert`.

| MEN | Profils | Obligations visées | Statut | Ambiguïtés du registre |
| --- | --- | --- | --- | --- |
| MEN-01 | `ADV-ENR`, `ADV-OOB` | ENR-01, ENR-02, ENR-06 | couvert | - |
| MEN-02 | `ADV-REQ`, `ADV-INV-COPY` | ENR-02, ENR-03, ENR-04 | couvert | - |
| MEN-03 | `ADV-REQ`, `ADV-FAULT` | ENR-02, ENR-04, ENR-05 | couvert | - |
| MEN-04 | `ADV-ENR`, `ADV-NET` | ENR-06, ENR-07, FIL-01, FIL-02 | couvert | - |
| MEN-05 | `ADV-REQ` | ENR-08, IDE-04 | couvert | - |
| MEN-06 | `ADV-REQ`, `ADV-PEER`, `ADV-TRUST` | IDE-01, IDE-02, IDE-04, ETAT-07 | couvert | - |
| MEN-07 | `ADV-C-GEN-MIX`, `ADV-TRUST`, `ADV-NET` | IDE-03, IDE-04, FRA-03, ETAT-07 | couvert | - |
| MEN-08 | `ADV-GW-ALT`, `ADV-NET` | IDE-01, IDE-03, AUT-01, FRA-02 | couvert | - |
| MEN-09 | `ADV-NET`, `ADV-FAULT` | FRA-01, FRA-02, FRA-03, FRA-04, AUT-02 | couvert | - |
| MEN-10 | `ADV-NET`, `ADV-ENR`, `ADV-PEER` | FIL-01, FIL-02, IDE-04, ETAT-09 | couvert | - |
| MEN-11 | `ADV-PEER`, `ADV-G-MLDSA`, `ADV-GW-ALT` | FIL-03, AUT-01, ETAT-04, ETAT-08, ETAT-09 | ambigu | - |
| MEN-12 | `ADV-PEER`, `ADV-DRBG`, `ADV-FAULT` | FRA-01, CLE-01, CLE-02, CLE-04, CLE-06 | couvert | - |
| MEN-13 | `ADV-HNDL`, `ADV-C-TLS-LATE`, `ADV-G-TLS-LATE`, `ADV-KEM-SS`, `ADV-PSK-PAST`, `ADV-HNDL-SUCC` | CLE-01, CLE-02, CLE-05 | ambigu | AMB-41 |
| MEN-14 | `ADV-OBS`, `ADV-OBS-L`, `ADV-PSK-STATIC` | CLE-03, CLE-04, OBS-01 | ambigu | AMB-42 |
| MEN-15 | `ADV-C-TLS-MLDSA`, `ADV-IMP-04`, `ADV-PEER`, `ADV-FAULT` | AUT-02, AUT-03, ETAT-02, ETAT-03 | ambigu | AMB-01, AMB-03 |
| MEN-16 | `ADV-FAULT`, `ADV-NET` | ETAT-01, ETAT-02, ETAT-05, VIE-08 | couvert | - |
| MEN-17 | `ADV-TRUST`, `ADV-PEER` | ETAT-01, ETAT-07, VIE-03, VIE-06 | couvert | - |
| MEN-18 | `ADV-FAULT`, `ADV-NET` | ETAT-04, ETAT-05, ETAT-06, ETAT-08, VIE-07 | couvert | - |
| MEN-19 | `ADV-FAULT`, `ADV-CLOCK-CLI`, `ADV-CLOCK-GW` | FRA-04, VIE-02, VIE-03, VIE-05, VIE-06, VIE-07 | ambigu | - |
| MEN-20 | `ADV-PEER`, `ADV-NET`, `ADV-FAULT` | VIE-04, VIE-05, OBS-02 | couvert | - |
| MEN-21 | `ADV-PEER`, `ADV-PEER-X`, `ADV-FAULT` | VIE-01, VIE-02, VIE-09 | couvert | - |
| MEN-22 | `ADV-OBS`, `ADV-PEER`, `ADV-NET` | OBS-01, OBS-02 | ambigu | AMB-38, AMB-39 |
| MEN-23 | `ADV-DOS`, `ADV-NET`, `ADV-PEER` | OBS-03, OBS-04, FRA-01, ETAT-05 | couvert | - |
| MEN-24 | `ADV-STORE-READ`, `ADV-HOST-CLI`, `ADV-HOST-GW` | ENR-07, CLE-05, OBS-05 | couvert | - |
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
- **MEN-05** : Le présentateur de la preuve rattachée à une autre identité, de l'autorisation insuffisante ou de la leaf sous une ancre non approuvée est le demandeur : ADV-REQ. Une leaf sous une ancre non approuvée suppose une CA propre de l'adversaire, sans clé de l'opérateur. Le texte ne nomme pas l'acteur mais une seule lecture est compatible avec un profil : couvert (critère §4).
- **MEN-06** : Certificat valide non admis : ADV-REQ ; pair admis distinct : ADV-PEER ; identité retirée après établissement du canal : révocation à instant libre (CAP-ENV-02, ADV-TRUST), la divulgation de clé n'est pas nécessaire ; empreinte TLS et clé WireGuard déclarée variées par l'adversaire (CAP-ACT-01, CAP-ACT-03).
- **MEN-07** : Mélange de générations TLS/PQ : ADV-C-GEN-MIX ; activation, expiration, révocation et états de confiance différents aux deux bouts, redémarrage à instant libre : ADV-TRUST (CAP-ENV-01, CAP-ENV-04, CAP-FLT-01 ; AUD-07 ND-01 à ND-04, ND-12, CT-27).
- **MEN-08** : Autre gateway sous la même CA, relais, réutilisation de messages : ADV-GW-ALT.
- **MEN-09** : Transfert entre sessions, redélivrance près de l'expiration, présentation après fermeture ou redémarrage : CAP-TIME-01 et CAP-FLT-01.
- **MEN-10** : Entrées avec champs inattendus : sur le port public (ADV-NET, avant authentification), après mTLS (ADV-PEER), dans les fichiers d'enrôlement (ADV-ENR).
- **MEN-11** : « Un participant disposant de sa clé de signature propose un mode, un délai ou une durée différents » : le participant n'est pas nommé. Pair admis (mode, plancher) : ADV-PEER ; gateway signant un délai ou une durée hors borne dans une réponse correctement signée (FIL-03) : ADV-GW-ALT (clés propres) ou ADV-G-MLDSA (clé de la gateway visée divulguée). Le réseau perturbe la tentative au mode fort : CAP-NET-01.
- **MEN-12** : Réutilisation du nonce client : ADV-PEER ; aléa indisponible, collision modélisée, changement de processus : ADV-FAULT ; état du DRBG dupliqué : ADV-DRBG (lecture, DEV-07).
- **MEN-13** : « Accès différé au clair classique ou à un secret de session selon la matrice de compromission » : la matrice est la table du catalogue (l.88-103) ; chaque case utile est un profil de confidentialité ; l'horizon et les données protégées sont la question d'AMB-41 (Q-03).
- **MEN-14** : Comparaison d'engagements statiques, avec ou sans identités déjà visibles : ADV-OBS (métadonnées CAP-NET-04) et ADV-OBS-L ; divulgation éventuelle du PSK : ADV-PSK-STATIC. Les observables exacts de la corrélation ne sont pas définis par le contrat (AMB-42).
- **MEN-15** : Le « partenaire » qui présente une confirmation valide sans preuve WireGuard n'est pas nommé : soit un pair sans clé WireGuard (ADV-C-TLS-MLDSA ; en static_psk avec le PSK statique, ADV-IMP-04), soit un pair admis qui détient sa clé WireGuard et choisit de ne pas s'en servir (ADV-PEER, l.133 « un partenaire »). Ancien handshake et livraison tardive : ADV-FAULT (CAP-FLT-03).
- **MEN-16** : Ordonnancement entre réserve, pose, confirmation et rollback ; opération backend avant son retour ; échec pendant la restauration : CAP-FLT-01, CAP-FLT-03, CAP-TIME-01.
- **MEN-17** : Révocation, réadmission, échéance, rechargement ou fin du compteur de générations autour d'une mutation concurrente : ordre libre des transitions de confiance (CAP-ENV-01 à CAP-ENV-03, ADV-TRUST ; AUD-07 ND-05, ND-11) ; mutation du pair concerné : ADV-PEER.
- **MEN-18** : Arrêt du disque ou du processus autour de la persistance, de la signature ou de l'envoi du commit ; livraison partielle : CAP-FLT-01, CAP-FLT-02, CAP-NET-01.
- **MEN-19** : Recul de l'heure : le catalogue (l.72-73) réserve la falsification d'horloge par un hôte compromis à des hypothèses distinctes. Réveil, remise à zéro de compteur, observation ancienne, indisponibilité : ADV-FAULT. Recul d'horloge malveillant : ADV-CLOCK-CLI et ADV-CLOCK-GW, profils de lecture du producteur (qui manipule l'horloge n'est pas dit).
- **MEN-20** : Commande de retrait par un autre chemin ou un autre pair source, vers un ancien propriétaire ; perte de la réponse : ADV-PEER, CAP-NET-02, CAP-TIME-01.
- **MEN-21** : Renouvellement avec identité de tunnel et identité mTLS différentes : ADV-PEER-X (pair admis avec la clé TLS d'un second pair, lecture) ; chemin public : ADV-NET ; défaillance pendant le renouvellement légitime : ADV-FAULT.
- **MEN-22** : Observateurs distincts : WAN anonyme (ADV-OBS), pair admis (ADV-PEER), réponses de l'API interne (ADV-PEER dans le tunnel). Les observables retenus (code, forme, fermeture, quantités, temps) ne sont pas fixés (AMB-38, AMB-39, Q-04).
- **MEN-23** : Sources non validées, une source réelle, pair admis multipliant ses sessions, entrées lentes : ADV-NET et ADV-PEER ; nombreuses sources réelles et saturation : ADV-DOS, hors revendication (§17.3).
- **MEN-24** : Accès à un fichier de profil, au stockage, au journal : ADV-STORE-READ ; accès à un processus en cours : ADV-HOST-CLI ou ADV-HOST-GW. « Faire varier le compte, les droits et l'étape du cycle de vie » est une consigne de variation, non une ambiguïté : couvert (critère §4).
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
- Relever le plancher au-delà du mode utilisé : le plancher s'élève au mode utilisé (§14) et static_psk est le mode minimal ; la phrase « ni relever le plancher » n'est donc pas contredite dans ce cas (lecture du producteur).
- Lire le trafic WireGuard sans clé WireGuard ni adversaire quantique : aucune revendication post-quantique en static_psk (ARBITRAGE-B01 N7).
- Retrouver un PSK ml_kem : un PSK ML-KEM indépendant demeure secret (catalogue l.99).

**Ce qui reste inconnu.**

- Effet d'un commit « statique » signé sur l'état du slot : le code lu montre un pair à PSK statique `Empty` jusqu'au premier commit statique (AUD-08 D-20) ; le contrat ne dit pas si un commit statique ouvre une vie de 24 h ou un vieillissement qui retire ensuite le PSK configuré (AUD-08 gateway §9 D-20, non vérifié). Question pour PROP-ETAT et PROP-VIE.
- Atteignabilité du mode static_psk : voir NV-01 et NV-02 de SPEC-HYPOTHESES (CT-19, lecture).

**Observation sur REN-27.** AUD-GATE (gate.yaml, ADV-REN-27) rattache REN-27 (disponibilité du tunnel face aux poses candidates d'une identité sans clé WireGuard) à ADV-IMP-04 ; AUD-GATE §5 ne le dit pas en prose. Le phénomène est propre à ml_kem : en static_psk la pose candidate égale le PSK posé et n'interrompt rien, et sans PSK statique l'engagement échoue avant la pose. Le plus faible profil qui le déclenche est ADV-C-TLS-MLDSA@ml_kem. Sens de l'inclusion : ADV-IMP-04 contient ADV-C-TLS-MLDSA ; une propriété réfutée sous ADV-C-TLS-MLDSA l'est aussi sous ADV-IMP-04 (la réfutation se transmet à un profil plus fort) ; une propriété prouvée sous le profil faible ne se transmet pas au profil fort sans l'argument d'absence d'effet de DISC-04 sur le slot ml_kem.

**Avis du producteur : à admettre.** Le relecteur l'a approuvé sous condition (section « Approbations du relecteur (DEC-13) »).

- Le profil ajoute une capacité (PSK statique) sans modifier un profil existant : il ne rend aucune obligation vraie en affaiblissant l'adversaire.
- Sans lui, l'énoncé d'ETAT-03 en static_psk et la phrase C-13-93 n'ont pas de population adverse définie : le contre-exemple potentiel (observation produite par le pair légitime) ne serait ni cherché ni nommé.
- Il se déduit des lignes l.93 et l.99 par la règle l.81-82 ; le coût d'admission est une instance de plus par mode.
- Conditions du relecteur (approuvées) : deux instances par mode ; NV-01 et NV-02 cités en static_psk ; en static_psk ETAT-03 n'énonce que la fraîcheur, l'appartenance est non énoncée ; revendications sous @ml_kem marquées « dérivée, à confirmer » ; IMP-04 devient nécessaire (règle d'AUD-06).

Point de vigilance : un contre-exemple à ETAT-03 obtenu en `static_psk` sous ce profil tient à la définition du profil et du mode. Il ne dit pas que le contrat est défaillant : il dit que la phrase C-13-93 n'est pas établie pour un adversaire qui connaît le PSK statique (IMP-04). Le rapport doit nommer le profil, le mode et la lecture du contrat d'observation (`H-ETAT03-<backend>-static_psk`).

## 6. Les 51 obligations : revendiquées, hors revendication, ouvertes

**Règles de classement.** Un couple (obligation, profil, mode) est :

1. **revendiqué** s'il figure dans une ligne de compromission du catalogue (l.90-103, garantie candidate) ou dans une ligne du tableau §17.1 du contrat, rattachée à un profil par le producteur (revendications principales et partielles d'`aud-03/coverage.yaml`) ;
2. **hors revendication** si un texte l'exclut : contrat §17.3 (poste compromis, saturation, temps constant, accord sur le verdict, perte du commit, détection immédiate, interruption, CRL) ; arbitrage B01 N7 (aucune revendication post-quantique en `static_psk`) ; catalogue l.101 et l.103 (ancre compromise, hôte contrôlé) ; la règle porte alors une clause et, si l'exclusion est partielle, une `part` : une revendication partielle et une exclusion partielle d'un même couple sont compatibles ;
3. **ouvert** si le catalogue rattache l'obligation à un profil par un scénario MEN sans énoncer ni garantie ni exclusion. L'entrée porte la question ;
4. **non énoncé** : réservé à ETAT-03 en `static_psk` : l'appartenance du handshake au candidat n'y est ni revendiquée ni ouverte (DEC-12, arbitrage B01 N3).

**Un seul classement par couple.** Un couple (obligation, profil, mode, énoncé) n'a qu'un classement. Seule exception : un champ `part` des deux côtés, qui dit quelle part est revendiquée et quelle part est hors revendication, avec la clause (hôtes contrôlés, l.103). ETAT-03 se classe par mode en deux énoncés : `freshness` (fraîcheur de l'observation, `both`) et `membership` (appartenance au candidat, `ml_kem` seulement).

Décompte : 179 entrées revendiquées, 63 hors revendication, 181 ouvertes, 4 non énoncées. Le nombre d'entrées ouvertes dit une lacune du texte : il énonce les obligations par scénario, rarement par profil adverse. Chaque entrée ouverte est à relire par le relecteur avant de devenir une exigence de modèle.

| Obligation | Revendiquée sous | Hors revendication sous | Non énoncée sous | Ouverte sous (nombre ; profils) |
| --- | --- | --- | --- | --- |
| AUT-01 | ADV-C-TLS, ADV-G-MLDSA, ADV-G-TLS, ADV-GW-ALT, ADV-HOST-CLI (part), ADV-HOST-GW (part), ADV-HOST-OP (part), ADV-NET | ADV-HOST-CLI (OUT-11), ADV-HOST-GW (OUT-12), ADV-HOST-OP (OUT-12) | - | 1 ; ADV-PEER |
| AUT-02 | ADV-C-GEN-MIX, ADV-C-MLDSA-WG, ADV-C-TLS, ADV-C-TLS-WG, ADV-C-WG, ADV-G-MLDSA, ADV-G-TLS | - | - | 5 ; ADV-C-TLS-MLDSA, ADV-FAULT, ADV-IMP-04, ADV-NET, ADV-PEER |
| AUT-03 | ADV-C-TLS-MLDSA, ADV-G-MLDSA, ADV-G-TLS | - | - | 3 ; ADV-FAULT, ADV-IMP-04, ADV-PEER |
| CLE-01 | ADV-KEM-SK@ml_kem, ADV-KEM-SS@ml_kem, ADV-NET | - | - | 8 ; ADV-C-TLS-LATE, ADV-DRBG, ADV-FAULT, ADV-G-TLS-LATE, ADV-HNDL, ADV-HNDL-SUCC, ADV-PEER, ADV-PSK-PAST |
| CLE-02 | ADV-C-TLS-LATE@ml_kem, ADV-G-TLS-LATE@ml_kem, ADV-HNDL@ml_kem, ADV-HOST-CLI (part), ADV-HOST-GW (part), ADV-HOST-OP (part), ADV-KEM-SK@ml_kem, ADV-KEM-SS@ml_kem, ADV-PSK-NEG@ml_kem, ADV-PSK-PAST@ml_kem, ADV-PSK-STATIC@ml_kem | ADV-C-TLS-LATE@static_psk (OUT-03), ADV-G-TLS-LATE@static_psk (OUT-03), ADV-HNDL-SUCC@static_psk (OUT-03), ADV-HNDL@static_psk (OUT-03), ADV-HOST-CLI (OUT-11), ADV-HOST-GW (OUT-12), ADV-HOST-OP (OUT-12), ADV-PSK-STATIC@static_psk (OUT-04) | - | 5 ; ADV-DRBG, ADV-FAULT, ADV-PEER, ADV-SUCC-CLI, ADV-SUCC-GW |
| CLE-03 | ADV-OBS-L@static_psk, ADV-OBS@static_psk, ADV-PSK-STATIC@ml_kem | ADV-PSK-STATIC@static_psk (OUT-04) | - | 3 ; ADV-PSK-PAST, ADV-SUCC-CLI, ADV-SUCC-GW |
| CLE-04 | ADV-KEM-SK@ml_kem, ADV-KEM-SS@ml_kem, ADV-OBS-L@static_psk | - | - | 5 ; ADV-DRBG, ADV-FAULT, ADV-OBS, ADV-PEER, ADV-PSK-STATIC |
| CLE-05 | ADV-C-TLS-LATE@ml_kem, ADV-ENR, ADV-G-TLS-LATE@ml_kem, ADV-KEM-SK@ml_kem, ADV-KEM-SS@ml_kem | ADV-C-TLS-LATE@static_psk (OUT-03), ADV-G-TLS-LATE@static_psk (OUT-03), ADV-HNDL-SUCC@static_psk (OUT-03), ADV-HNDL@static_psk (OUT-03), ADV-HOST-CLI (OUT-01) | - | 3 ; ADV-HOST-GW, ADV-PSK-PAST, ADV-STORE-READ |
| CLE-06 | ADV-OBS-L@static_psk | - | - | 3 ; ADV-DRBG, ADV-FAULT, ADV-PEER |
| ENR-01 | ADV-CA-PQ (part), ADV-CA-TLS (part), ADV-ENR, ADV-ISSUER-PQ (part), ADV-OOB (part) | ADV-CA-PQ (OUT-13), ADV-CA-TLS (OUT-13), ADV-ISSUER-PQ (OUT-13), ADV-OOB (OUT-13) | - | 0 ;  |
| ENR-02 | ADV-INV-COPY, ADV-INV-KEY, ADV-REQ | - | - | 3 ; ADV-ENR, ADV-FAULT, ADV-OOB |
| ENR-03 | ADV-INV-COPY, ADV-REQ | - | - | 1 ; ADV-INV-KEY |
| ENR-04 | ADV-INV-COPY, ADV-INV-KEY, ADV-REQ | - | - | 3 ; ADV-FAULT, ADV-STORE-RESTORE, ADV-STORE-WRITE |
| ENR-05 | ADV-INV-COPY, ADV-INV-KEY, ADV-REQ | ADV-ASTRA (OUT-10) | - | 1 ; ADV-FAULT |
| ENR-06 | ADV-CA-PQ (part), ADV-CA-TLS (part), ADV-ENR, ADV-ISSUER-PQ (part), ADV-OOB (part) | ADV-CA-PQ (OUT-13), ADV-CA-TLS (OUT-13), ADV-ISSUER-PQ (OUT-13), ADV-OOB (OUT-13) | - | 2 ; ADV-FAULT, ADV-NET |
| ENR-07 | ADV-ENR | ADV-HOST-CLI (OUT-01) | - | 3 ; ADV-HOST-GW, ADV-NET, ADV-STORE-READ |
| ENR-08 | - | - | - | 1 ; ADV-REQ |
| ETAT-01 | ADV-C-TLS-MLDSA, ADV-IMP-04@ml_kem (dérivée), ADV-PEER, ADV-PEER@ml_kem | - | - | 3 ; ADV-FAULT, ADV-NET, ADV-TRUST |
| ETAT-02 | ADV-FAULT | - | - | 4 ; ADV-C-TLS-MLDSA, ADV-IMP-04, ADV-NET, ADV-PEER |
| ETAT-03 | ADV-C-TLS-MLDSA@ml_kem[membership], ADV-C-TLS-MLDSA[freshness], ADV-C-TLS@ml_kem[membership], ADV-C-TLS[freshness], ADV-C-WG@ml_kem[membership], ADV-C-WG[freshness], ADV-IMP-04@ml_kem[membership] (dérivée), ADV-IMP-04[freshness] (dérivée) | - | ADV-C-TLS-MLDSA@static_psk[membership], ADV-C-TLS@static_psk[membership], ADV-C-WG@static_psk[membership], ADV-IMP-04@static_psk[membership] | 4 ; ADV-FAULT, ADV-IMP-04@static_psk, ADV-NET, ADV-PEER |
| ETAT-04 | ADV-NET | - | - | 6 ; ADV-FAULT, ADV-G-MLDSA, ADV-GW-ALT, ADV-PEER, ADV-STORE-RESTORE, ADV-STORE-WRITE |
| ETAT-05 | ADV-C-TLS-MLDSA, ADV-FAULT, ADV-IMP-04@ml_kem (dérivée) | - | - | 4 ; ADV-DOS, ADV-IMP-04@static_psk, ADV-NET, ADV-PEER |
| ETAT-06 | ADV-FAULT (part) | ADV-FAULT (OUT-06) | - | 1 ; ADV-NET |
| ETAT-07 | ADV-C-GEN-MIX, ADV-C-MLDSA-WG, ADV-C-TLS-WG, ADV-HOST-CLI (part), ADV-HOST-GW (part), ADV-HOST-OP (part), ADV-PEER | ADV-ASTRA (OUT-10), ADV-HOST-CLI (OUT-11), ADV-HOST-GW (OUT-12), ADV-HOST-OP (OUT-12) | - | 10 ; ADV-FAULT, ADV-NET, ADV-PSK-PAST, ADV-PSK-STATIC, ADV-REQ, ADV-STORE-RESTORE, ADV-STORE-WRITE, ADV-SUCC-CLI, ADV-SUCC-GW, ADV-TRUST |
| ETAT-08 | ADV-FAULT@ml_kem, ADV-NET | - | - | 5 ; ADV-G-MLDSA, ADV-GW-ALT, ADV-PEER, ADV-STORE-RESTORE, ADV-STORE-WRITE |
| ETAT-09 | ADV-NET | - | - | 7 ; ADV-ENR, ADV-FAULT, ADV-G-MLDSA, ADV-GW-ALT, ADV-PEER, ADV-STORE-RESTORE, ADV-STORE-WRITE |
| FIL-01 | - | - | - | 4 ; ADV-ENR, ADV-FAULT, ADV-NET, ADV-PEER |
| FIL-02 | ADV-NET | - | - | 3 ; ADV-ENR, ADV-FAULT, ADV-PEER |
| FIL-03 | ADV-GW-ALT, ADV-NET | - | - | 2 ; ADV-G-MLDSA, ADV-PEER |
| FRA-01 | ADV-NET | - | - | 4 ; ADV-DOS, ADV-DRBG, ADV-FAULT, ADV-PEER |
| FRA-02 | ADV-GW-ALT, ADV-NET | - | - | 1 ; ADV-FAULT |
| FRA-03 | ADV-NET | - | - | 3 ; ADV-C-GEN-MIX, ADV-FAULT, ADV-TRUST |
| FRA-04 | ADV-NET | - | - | 3 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-FAULT |
| IDE-01 | ADV-C-MLDSA, ADV-CA-PQ (part), ADV-CA-TLS (part), ADV-G-MLDSA, ADV-G-TLS, ADV-ISSUER-PQ (part), ADV-OOB (part) | ADV-CA-PQ (OUT-13), ADV-CA-TLS (OUT-13), ADV-ISSUER-PQ (OUT-13), ADV-OOB (OUT-13) | - | 7 ; ADV-ENR, ADV-FAULT, ADV-GW-ALT, ADV-NET, ADV-PEER, ADV-REQ, ADV-TRUST |
| IDE-02 | ADV-C-MLDSA, ADV-C-TLS, ADV-C-WG, ADV-CA-PQ (part), ADV-CA-TLS (part), ADV-HOST-CLI (part), ADV-HOST-GW (part), ADV-HOST-OP (part), ADV-ISSUER-PQ (part), ADV-NET, ADV-OOB (part), ADV-PEER | ADV-CA-PQ (OUT-13), ADV-CA-TLS (OUT-13), ADV-HOST-CLI (OUT-11), ADV-HOST-GW (OUT-12), ADV-HOST-OP (OUT-12), ADV-ISSUER-PQ (OUT-13), ADV-OOB (OUT-13) | - | 3 ; ADV-FAULT, ADV-REQ, ADV-TRUST |
| IDE-03 | ADV-C-GEN-MIX, ADV-C-MLDSA, ADV-C-MLDSA-WG, ADV-C-TLS-WG, ADV-CA-PQ (part), ADV-CA-TLS (part), ADV-G-MLDSA, ADV-G-TLS, ADV-GW-ALT, ADV-ISSUER-PQ (part), ADV-OOB (part) | ADV-ASTRA (OUT-10), ADV-CA-PQ (OUT-13), ADV-CA-TLS (OUT-13), ADV-ISSUER-PQ (OUT-13), ADV-OOB (OUT-13) | - | 6 ; ADV-NET, ADV-PSK-PAST, ADV-PSK-STATIC, ADV-SUCC-CLI, ADV-SUCC-GW, ADV-TRUST |
| IDE-04 | ADV-CA-PQ (part), ADV-CA-TLS (part), ADV-ISSUER-PQ (part), ADV-OOB (part) | ADV-CA-PQ (OUT-13), ADV-CA-TLS (OUT-13), ADV-ISSUER-PQ (OUT-13), ADV-OOB (OUT-13) | - | 6 ; ADV-C-GEN-MIX, ADV-ENR, ADV-NET, ADV-PEER, ADV-REQ, ADV-TRUST |
| OBS-01 | ADV-PEER (part) | ADV-OBS (OUT-05), ADV-PEER (OUT-05) | - | 3 ; ADV-NET, ADV-OBS-L, ADV-PSK-STATIC |
| OBS-02 | ADV-PEER | - | - | 3 ; ADV-FAULT, ADV-NET, ADV-OBS |
| OBS-03 | ADV-C-TLS, ADV-C-TLS-MLDSA, ADV-IMP-04@ml_kem (dérivée), ADV-NET | ADV-DOS (OUT-02) | - | 1 ; ADV-PEER |
| OBS-04 | - | ADV-DOS (OUT-02) | - | 2 ; ADV-NET, ADV-PEER |
| OBS-05 | ADV-HOST-CLI (part), ADV-HOST-GW (part), ADV-HOST-OP (part), ADV-STORE-READ | ADV-HOST-CLI (OUT-11), ADV-HOST-GW (OUT-12), ADV-HOST-OP (OUT-12) | - | 3 ; ADV-FAULT, ADV-NET, ADV-PEER |
| VIE-01 | ADV-PEER | - | - | 3 ; ADV-FAULT, ADV-NET, ADV-PEER-X |
| VIE-02 | ADV-FAULT@ml_kem, ADV-PSK-NEG@ml_kem, ADV-PSK-PAST@ml_kem | - | - | 7 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-PEER, ADV-PEER-X, ADV-PSK-STATIC, ADV-SUCC-CLI, ADV-SUCC-GW |
| VIE-03 | ADV-FAULT@ml_kem (part) | ADV-FAULT (OUT-09) | - | 5 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-NET, ADV-PEER, ADV-TRUST |
| VIE-04 | ADV-C-GEN-MIX, ADV-C-MLDSA, ADV-C-MLDSA-WG, ADV-C-TLS-WG, ADV-C-WG, ADV-PEER, ADV-PEER@ml_kem | - | - | 2 ; ADV-FAULT, ADV-NET |
| VIE-05 | ADV-FAULT@ml_kem, ADV-NET | - | - | 3 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-PEER |
| VIE-06 | ADV-FAULT@ml_kem (part) | ADV-FAULT (OUT-08) | - | 5 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-NET, ADV-PEER, ADV-TRUST |
| VIE-07 | ADV-FAULT@ml_kem (part) | ADV-FAULT (OUT-07) | - | 3 ; ADV-CLOCK-CLI, ADV-CLOCK-GW, ADV-NET |
| VIE-08 | - | - | - | 2 ; ADV-FAULT, ADV-NET |
| VIE-09 | ADV-FAULT (part) | ADV-FAULT (OUT-09) | - | 3 ; ADV-NET, ADV-PEER, ADV-PEER-X |

**Règles hors revendication.**

| Règle | Motif | Clause d'index ou décision | Partie exclue |
| --- | --- | --- | --- |
| OUT-01 | Poste Orion compromis sous le compte de l'utilisateur : le contrat ne le protège pas. | C-17.3-09 | - |
| OUT-02 | Botnet et saturation de la bande passante : hors revendication. | C-17.3-01 | au-delà des bornes par source, identité et plafond global |
| OUT-03 | Aucune revendication post-quantique par la négociation en static_psk ; compromettre le secret compromet toutes les sessions. | C-09.1-14 | - |
| OUT-04 | Les sessions qui emploient le PSK statique divulgué perdent la garantie fondée sur sa confidentialité. | C-09.1-14 | garantie fondée sur la confidentialité du PSK statique |
| OUT-05 | Les chemins de rejet ne sont pas tous constants en temps : le temps n'est pas une revendication. | C-17.3-11 | équivalence de temps d'exécution |
| OUT-06 | Non-revendication de §17.3. | C-17.3-04 | accord des deux bouts sur le verdict |
| OUT-07 | Non-revendication de §17.3. | C-17.3-05 | évitement de la perte du commit |
| OUT-08 | Non-revendication de §17.3. | C-17.3-02 | détection immédiate d'un client disparu |
| OUT-09 | Non-revendication de §17.3. | C-17.3-06 | renouvellement sans interruption du trafic |
| OUT-10 | Le contrat ne révoque pas par CRL ni OCSP (§17.3). ROTATION-CERTIFICATS.md §15 (l.4335-4338) ajoute : pas de révocation instantanée ni de canal de fraîcheur indépendant ; la v5 échoue fermement après les échéances sans prétendre avoir reçu une révocation absente. | C-17.3-07 | révocation retenue par l'hôte compromis |
| OUT-11 | Poste Orion compromis : le contrat ne protège pas un poste compromis sous le compte de l'utilisateur ; l.103 restreint les conclusions au comportement et aux secrets de l'hôte contrôlé. | C-17.3-09 | comportement et secrets de l'hôte contrôlé |
| OUT-12 | Hôte gateway ou opérateur contrôlé : l.103 écrit « Restreindre les conclusions sur le comportement ou les secrets de l'hôte contrôlé ». | catalogue l.103 | comportement et secrets de l'hôte contrôlé |
| OUT-13 | Les affirmations fondées sur l'ancre compromise perdent leur justification (catalogue l.101, ROTATION §9.3 et §15) ; l'isolation des autres identités et domaines est revendiquée (claimed). | catalogue l.101 | affirmations fondées sur l'ancre compromise |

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
| trafic capturé | `ml_kem` | computationnel | Aucune revendication sur le trafic capturé ; lecture large de « mécanismes classiques » (DEV-09) : les primitives symétriques de WireGuard sont aussi cassées à l'horizon H. | Le trafic chiffré capturé est déchiffrable sans clé de transport si l'AEAD est cassé : aucun secret du PSK ni des clés de transport ne protège le trafic. | **ouvert** |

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
| trust | Faits d'état de confiance par acteur (génération admise, ancres, révocations) et règles de transition libres : Activate, Expire, Revoke, Readmit, Reload, chacune consommant et reproduisant le fait de l'acteur concerné, sans ordre entre les deux bouts ; restrictions d'ordre seulement quand le contrat en impose un (priorité de peer remove). | Variables trustState[acteur] et actions EnvActivate, EnvExpire, EnvRevoke, EnvReadmit, EnvReload, EnvRestart gardées par les seules règles du contrat ; états différents aux deux bouts = variables indépendantes ; instant de lecture libre (IMP-16). | Instant d'activation et d'expiration par horloge propre à chaque bout, dérive libre dans les bornes ; aucune synchronisation supposée (AUD-07 ND-04). | Effets réels d'Astra, ordre de diffusion et de réception entre les deux bouts (non spécifié, AUD-07 N-A08, E-17) ; seul le non-déterminisme est représenté. |
| quantum | Deux phases : capture (règles Out du WAN) puis règle de déchiffrement différé qui rend publics les secrets classiques de la session (clés TLS de session, secrets Curve25519 du handshake WireGuard) après un instant de phase 2 ; ML-KEM, ML-DSA, HKDF et HMAC restent des fonctions parfaites. Ce n'est pas un calcul quantique : c'est une divulgation tardive des termes classiques. | Variable de phase globale (phase 1, phase 2) et action EnvQuantumBreak qui ajoute à advKnows les secrets classiques capturés ; horizon H paramètre. | L'horizon H est une durée : paramètre d'une horloge globale, sans automate (comparaison à la vie du PSK de 24 h). | Le modèle de sécurité computationnel face à un adversaire quantique (QROM, deux phases) : argument de composition par CMP, non symbolique ; la case est ouverte (grille PQ). |

Écarts par capacité : `CAP-PQ-02`, `CAP-NET-04`, `CAP-NET-05`, `CAP-DISC-05`, `CAP-STO-03`, `CAP-RES-06`, `CAP-PQ-01`.

**Ce qui n'est exprimable dans aucun outil prévu.** L'adversaire quantique au sens computationnel (case ouverte de la grille) ; les canaux temporels réels (temps de rejet, dérive matérielle) ; le coût CPU, la mémoire et la saturation ; les garanties réelles du disque, du TPM, de DPAPI et du backend WireGuard. Ces points relèvent de CMP, d'EXP et des mesures sur cible.

## 9. Écarts du producteur par rapport au catalogue (pour approbation)

Aucune condition de compromission du catalogue n'est modifiée en silence. Chaque écart ci-dessous est un ajout, un découpage ou une lecture. « Renforce » veut dire que l'adversaire est plus fort que la ligne ; aucun écart ne l'affaiblit.

| ID | Objet | Nature | Changement | Décision du relecteur |
| --- | --- | --- | --- | --- |
| DEV-01 | Profil ADV-IMP-04 ajouté | renforce l'adversaire (ajout) | Ajout d'un profil (TLS, ML-DSA et PSK statique du client divulgués, WireGuard intacte). La ligne l.93 du catalogue ne nomme pas le PSK statique ; la ligne l.99 donne la perte de garantie de ses sessions ; la règle l.81-82 exige que les garanties « changent explicitement » quand plusieurs secrets d'un acteur sont disponibles. Aucune condition d'un profil existant n'est modifiée. | approuvé sous condition : Deux instances de mode (ADV-IMP-04@ml_kem, @static_psk) nommées dans tout résultat ; en static_psk tout résultat cite NV-01 et NV-02 (non établies, CT-19) ; en static_psk ETAT-03 n'énonce que la fraîcheur, l'appartenance est non énoncée ; revendications sous @ml_kem marquées « dérivée, à confirmer » ; IMP-04 devient nécessaire. |
| DEV-02 | Réseau séparé en deux capacités (port public, tunnel) | neutre (découpage) | Le catalogue décrit un seul adversaire réseau actif. Le producteur sépare CAP-NET-01 (port public) et CAP-NET-02 (paquets WireGuard) pour permettre la projection par outil. Les deux sont accordés à ADV-NET : aucun affaiblissement. | approuvé : Les deux restent dans ADV-NET. |
| DEV-03 | Clé WireGuard de la gateway seule, et deux clés de la gateway | renforce l'adversaire (ajout) | La ligne l.95 couvre la clé TLS seule et la clé ML-DSA seule. Le texte l.62-63 parle d'« une ou plusieurs clés de la gateway visée ». Ajout de ADV-G-WG, ADV-G-TLS-MLDSA et ADV-G-ALL3, sans garantie nominale du catalogue : leurs obligations sont `ouvert` ou hors revendication. | approuvé : Aucune garantie nominale du catalogue n'est ajoutée. |
| DEV-04 | Base réseau des profils de confidentialité plus forte que la ligne | renforce l'adversaire | Les lignes l.96 à l.99 ne nomment que la divulgation. Les profils correspondants reposent sur ADV-NET-L (réseau actif et transcriptions en clair), et non sur un observateur passif. Une garantie établie sous ADV-NET-L vaut a fortiori sous un observateur passif ; l'inverse est faux. | approuvé : Un contre-exemple sous ADV-NET-L n'en est pas un pour un observateur passif : le résultat nomme le profil. |
| DEV-05 | Propriétaire de la clé TLS divulguée après coup | neutre (découpage) | La ligne l.96 ne dit pas si la clé TLS est celle du client ou de la gateway. Deux profils : ADV-C-TLS-LATE et ADV-G-TLS-LATE, mêmes obligations (CLE-02, CLE-05). | approuvé : Les deux lectures sont instruites. |
| DEV-06 | Séparation du PSK courant et passé, de la clé ML-KEM et du secret partagé | neutre (découpage) | Le catalogue écrit « clé privée ML-KEM éphémère ou secret partagé » (une ligne) et « PSK négocié d'une transaction » (une ligne). Quatre capacités : CAP-DISC-05 à CAP-DISC-08, avec des instants propres (la clé éphémère n'a pas d'instant « après » : elle est effacée, §16). | approuvé : Séparation élémentaire. |
| DEV-07 | État du DRBG comme divulgation | renforce l'adversaire (ajout) | MEN-12 nomme l'aléa indisponible, la collision modélisée et le changement de processus du fournisseur ; l'état du DRBG divulgué ou dupliqué est demandé par le coordinateur et ajouté (CAP-DISC-17, ADV-DRBG). | approuvé : Ajout d'adversaire, aucune garantie n'en est tirée. |
| DEV-08 | Instants des divulgations | neutre | Règle générale l.77-82 : avant, pendant, après. Écarts du producteur : CAP-DISC-01 limitée à « avant ou pendant » dans ADV-C-TLS (ligne l.90, conforme) ; CAP-DISC-07 passe à « pendant » et « après » (après la revue : « après » porte une copie résiduelle non effacée, AUD-08 D-50, car l.77-79 demande avant, pendant et après l'effacement). L'instant « divulgation différée » (après expiration, révocation ou remplacement) est ajouté pour les capacités qui y ont un sens. | approuvé sous condition : « Aucun instant n'est retiré » est inexact pour DISC-07 : ajouter l'instant « après » (copie résiduelle) ; fait. |
| DEV-09 | Portée de l'adversaire quantique | incertain : dépend de la lecture | Lecture : « mécanismes classiques » = échanges de clé et signatures classiques de TLS, échange Curve25519 de WireGuard. Les primitives symétriques (ChaCha20-Poly1305, BLAKE2s) ne sont pas supposées cassées, car le catalogue ne le dit pas et NOTIONS.md G7 note l'absence de théorème. Si le relecteur lit « classiques » plus largement, le profil ADV-HNDL se renforce et la grille PQ change. L'horizon H est laissé en paramètre. Après la revue : la lecture étroite est la plus favorable au protocole (DEC-16) ; la lecture large est nommée ADV-HNDL-SYM (CAP-PQ-02) et sa case de grille est ouverte ; l'horizon H est un paramètre ; tout résultat nomme la lecture. | approuvé sous condition : Nommer la variante large ADV-HNDL-SYM comme case ouverte de la grille ; fixer H en paramètre ; nommer la lecture dans tout résultat ; HC-17 reste non justifiée ; faits. |
| DEV-10 | Confirmation hors bande séparée de l'ancre compromise | neutre (découpage) | La ligne l.101 regroupe quatre autorités. Quatre profils séparés (ADV-CA-TLS, ADV-CA-PQ, ADV-ISSUER-PQ, ADV-OOB), conformément à « examiner chaque autorité séparément ». Les garanties de la ligne s'appliquent à chacun. | approuvé : l.101 : « examiner chaque autorité séparément ». |
| DEV-11 | Sous-ensembles de clés du client énumérés | renforce l'adversaire (ajout) | La ligne l.94 reste générique. Énumération : ADV-C-TLS-WG, ADV-C-MLDSA-WG, ADV-C-GEN-MIX et ADV-C-ALL3, avec les obligations de la ligne l.94 pour les trois premiers ; ADV-C-ALL3 sans garantie (le client est contrôlé). | approuvé : ADV-C-ALL3 sans garantie, cohérent avec l.81-82. |
| DEV-12 | Garantie de la ligne l.93 sous ADV-IMP-04 en ml_kem par combinaison | renforce l'adversaire (revendication nouvelle sous un adversaire plus fort) | Pour ADV-IMP-04 en ml_kem, les obligations de la ligne l.93 (ETAT-01, ETAT-03, ETAT-05, OBS-03) sont portées par combinaison des lignes l.93 et l.99 (un PSK ML-KEM indépendant demeure secret). Aucun texte n'écrit cette combinaison : ce sont des revendications nouvelles, marquées « dérivée, à confirmer ». L'inclusion de ADV-C-TLS-MLDSA dans ADV-IMP-04 ne suffit pas à les transférer : une garantie vraie contre l'adversaire faible ne passe pas à l'adversaire fort. Il faut un argument : DISC-04 est sans effet sur le slot ml_kem (le PSK statique ne sert ni à l'engagement ni à la dérivation). | approuvé sous condition : Direction « neutre » inexacte, corrigée : revendication nouvelle sous un adversaire plus fort ; entrées marquées « dérivée, à confirmer » ; argument à écrire. |

Ambiguïtés locales (identifiants `LA-nn`, sans lien avec le registre `AMB-nn`) :

- **LA-01** Propriétaire de la clé TLS divulguée (l.96) : Client ou gateway ? Traité par : DEV-05.
- **LA-02** Instants de divulgation des lignes l.91 à l.103 : Seule la ligne l.90 dit « avant ou pendant ». Les autres lignes n'écrivent pas l'instant ; la règle générale l.77-82 demande avant, pendant et après. Traité par : DEV-08.
- **LA-03** Adversaire de MEN-05, MEN-11, MEN-15 : Qui est le « participant », le « partenaire » ou l'acteur qui présente la preuve ? Deux lectures au moins par scénario ; un profil par lecture. Traité par : men_map (critère §4 : MEN-05 couvert, MEN-11 et MEN-15 ambigus).
- **LA-04** Observateur passif ou actif pour les lignes de confidentialité : Les lignes l.96 à l.99 valent-elles contre un adversaire réseau actif ? Le producteur retient l'actif (plus fort). Traité par : DEV-04.
- **LA-05** Qui manipule l'horloge dans MEN-19 : Le catalogue réserve la falsification d'horloge par un hôte compromis (l.72-73) mais MEN-19 nomme « le recul de l'heure » sans acteur. Traité par : men_map.
- **LA-06** Divulgation par usage sans export : La règle l.79-81 inclut l'usage d'une clé via un hôte qui la protège de l'export. L'usage cesse avec l'accès à l'hôte : le catalogue ne dit pas si la divulgation « usage seul » est limitée dans le temps. Champ `access` des capacités ; instant fixé par le scénario. Traité par : capabilities.
- **LA-07** Garantie de l'obligation ETAT-03 sous ADV-C-TLS en static_psk : La ligne l.90 ne dit pas si la garantie vaut en static_psk sans connaissance du PSK statique : sans le PSK l'engagement HMAC n'est pas franchissable. Traité par : obligations.

## 10. Désaccords et points ouverts

**Désaccords avec les sources audités.**

- **D1. REN-27 et ADV-IMP-04.** AUD-GATE (gate.yaml, `ADV-REN-27`) attache la disponibilité du tunnel face aux poses candidates à `ADV-IMP-04`. Le phénomène est propre à `ml_kem` : il est rattaché à `ADV-C-TLS-MLDSA@ml_kem` (approuvé par le relecteur). L'écart avec gate.yaml est consigné ; gate.yaml n'est pas édité ; tout résultat sur P-07 cite les deux.
- **D2. « Limite de portée » d'IMP-04.** AUD-GATE garde IMP-04 comme limite tant que le profil n'est pas admis. Le relecteur l'admet sous condition : IMP-04 devient nécessaire.
- **D3. Hôte gateway et opérateur contrôlés.** Le contrat n'exclut que le poste Orion (§17.3). Pour la gateway et l'opérateur, seule la ligne l.103 du catalogue restreint les conclusions. Après la revue : les cinq obligations de l.103 portent une part revendiquée (isolation des autres pairs et gateways) et une part exclue (comportement et secrets de l'hôte contrôlé, avec la clause) ; les autres obligations sous gateway et opérateur contrôlés sont ouvertes, non exclues.

**Points ouverts.**

- **OUV-01** Acteur de MEN-11, MEN-15, MEN-19, MEN-28 : non nommé (LA-03). Un profil par lecture.
- **OUV-02** Instants de divulgation des lignes l.91 à l.103 : non écrits (LA-02).
- **OUV-03** Horizon H de l'adversaire quantique : illimité ou limité à la vie du PSK (24 h, AMB-41 L4) ; à fixer.
- **OUV-04** Portée de CAP-PQ-01 : primitives symétriques non cassées (DEV-09, approuvé sous condition). La lecture large est ADV-HNDL-SYM, case ouverte de la grille ; tout résultat nomme la lecture.
- **OUV-05** Effet d'un commit signé en `static_psk` sur l'état du slot (AUD-08 D-20) : le contrat ne le dit pas.
- **OUV-06** 181 couples (obligation, profil) ouverts : le texte n'énonce pas de garantie par profil adverse (§6).
- **OUV-07** Divulgation « usage sans export » : durée de validité non dite (LA-06). Chaque profil choisit désormais `export` ou `usage_only` ; une divulgation après ou différée exige `export`.
- **OUV-08** Émetteur PQ délégué (CAP-DISC-14) : non défini dans le contrat de négociation ; lu seulement dans AUD-07 (N-A02).
- **OUV-09** Observables des rejets (AMB-38, AMB-39, Q-04) : non fixés ici ; le profil n'ajoute rien, l'observable est une définition de propriété.

## 11. Propositions soumises à l'approbation du relecteur

Le relecteur a rendu ses approbations (section « Approbations du relecteur (DEC-13) »). Etat de chaque proposition du livrable initial :

1. **Admettre `ADV-IMP-04`** en deux instances de mode : approuvé sous condition.
2. **Attacher REN-27 (AUD-09 P-07) à `ADV-C-TLS-MLDSA` en `ml_kem`** : approuvé sous condition, écart avec gate.yaml consigné.
3. **Les 12 écarts DEV-01 à DEV-12** : approuvés ; DEV-01, 08, 09 et 12 sous condition, appliquée.
4. **Profils de statut `lecture` et `precision`** : non retirés par le relecteur ; restent des choix du producteur, au registre sauf ADV-NET-L et ADV-TRUST, au noyau.
5. **Horizon H et portée de CAP-PQ-01** : H reste un paramètre (DEV-09) ; portée étroite approuvée sous condition (lecture nommée, case ouverte `ADV-HNDL-SYM`).
6. **Classement des hôtes contrôlés** : corrigé (P1-1, D3).
7. **Lecture de la grille PQ** : `static_psk` hors revendication (N7), `ml_kem` ouvert partout tant que CMP-02 à CMP-04 n'ont pas de relecteur spécialisé (DEC-13).

## 12. Limites et ce qui n'a pas été fait

- Aucun verdict, aucun modèle, aucun outil de preuve exécuté.
- ROTATION-CERTIFICATS.md : seuls §7.4, §9.3, §10.1 et §15 lus ; §0, §1, §2.3-2.4, §5, §6, §7.1-7.3, §7.6, §8, §9.1-9.2, §9.4-9.6, §11-14, §16-17 non lus par ce lot. Les effets d'Astra et de l'émetteur délégué reposent sur AUD-07.
- ADR-005 non relu ; ses 79 dispositions `unclear` ne fondent aucune exigence (AUD-GATE AMB-89, proposition instruite par SPEC-HYPOTHESES).
- AUD-GATE.md : §5 et le tableau des exigences implicites lus ; le reste non relu. AUD-09 et AUD-05.md : recherches ciblées, non lus en entier.
- Code Rust : jamais ouvert. Les constats D-nn sont ceux d'AUD-08, constats de lecture et non faits d'exécution.
- Sources cryptographiques (CMP-01 S01 à S47) : citées d'après NOTIONS.md et CORPUS.md, non relues.
- Les listes `implies` des capacités composites, la base réseau des profils de confidentialité et la classification des couples MEN par profil sont des lectures du producteur, relues par le seul script pour leur forme.

## Approbations du relecteur (DEC-13)

Inscrites telles que rendues par le relecteur (`REVIEW-B12.md` §3, verdict « accepté sous corrections listées »). Aucune n'est un verdict d'obligation.

| Objet | Décision | Conditions et application dans ce lot |
| --- | --- | --- |
| `ADV-IMP-04` | approuvé sous condition | (1) Deux instances de mode nommées dans tout résultat : ADV-IMP-04@ml_kem et ADV-IMP-04@static_psk. ; (2) En static_psk, tout résultat cite NV-01 et NV-02 (non établies, CT-19) : la population peut être vide ; aucun « établie » sans elles. ; (3) En static_psk, ETAT-03 n'énonce que la fraîcheur (DEC-12, N3) ; l'appartenance au candidat n'est pas énoncée (ni revendiquée ni ouverte) ; la phrase C-13-93 est instruite par mode ; un contre-exemple se rapporte « contredite dans le modèle » avec profil, mode et lecture de H-ETAT03-<backend>-static_psk (DEC-11, DEC-16). ; (4) Les revendications sous @ml_kem (ETAT-01, ETAT-03, ETAT-05, OBS-03) sont dérivées par DEV-12 et marquées « dérivée, à confirmer » ; elles reposent sur un argument à écrire (DISC-04 sans effet sur le slot ml_kem). ; (5) IMP-04 devient nécessaire (AUD-06, AUD-GATE §5). Appliqué : profil `admis`, deux instances, entrées sous @ml_kem marquées « dérivée, à confirmer », ETAT-03 par mode. |
| REN-27 et P-07 | approuvé sous condition (rattachement du producteur retenu) | P-07 reste une proposition de propriété bornée sans valeur d'obligation (gate.yaml, C-17.3-01) ; rattachée à ADV-C-TLS-MLDSA@ml_kem, et à ADV-IMP-04@ml_kem seulement par l'argument d'absence d'effet de DISC-04. ; La phrase « prouvée ou réfutée vaut pour ADV-IMP-04 » est corrigée : seule une réfutation se transmet à un profil plus fort. ; L'écart avec gate.yaml (ADV-REN-27 : « sous le profil ADV-IMP-04 ») est consigné ; gate.yaml n'est pas édité ; tout résultat sur P-07 cite les deux. |
| DEV-01 Profil ADV-IMP-04 ajouté | approuvé sous condition | Deux instances de mode (ADV-IMP-04@ml_kem, @static_psk) nommées dans tout résultat ; en static_psk tout résultat cite NV-01 et NV-02 (non établies, CT-19) ; en static_psk ETAT-03 n'énonce que la fraîcheur, l'appartenance est non énoncée ; revendications sous @ml_kem marquées « dérivée, à confirmer » ; IMP-04 devient nécessaire. |
| DEV-02 Réseau séparé en deux capacités (port public, tunnel) | approuvé | Les deux restent dans ADV-NET. |
| DEV-03 Clé WireGuard de la gateway seule, et deux clés de la gateway | approuvé | Aucune garantie nominale du catalogue n'est ajoutée. |
| DEV-04 Base réseau des profils de confidentialité plus forte que la ligne | approuvé | Un contre-exemple sous ADV-NET-L n'en est pas un pour un observateur passif : le résultat nomme le profil. |
| DEV-05 Propriétaire de la clé TLS divulguée après coup | approuvé | Les deux lectures sont instruites. |
| DEV-06 Séparation du PSK courant et passé, de la clé ML-KEM et du secret partagé | approuvé | Séparation élémentaire. |
| DEV-07 État du DRBG comme divulgation | approuvé | Ajout d'adversaire, aucune garantie n'en est tirée. |
| DEV-08 Instants des divulgations | approuvé sous condition | « Aucun instant n'est retiré » est inexact pour DISC-07 : ajouter l'instant « après » (copie résiduelle) ; fait. |
| DEV-09 Portée de l'adversaire quantique | approuvé sous condition | Nommer la variante large ADV-HNDL-SYM comme case ouverte de la grille ; fixer H en paramètre ; nommer la lecture dans tout résultat ; HC-17 reste non justifiée ; faits. |
| DEV-10 Confirmation hors bande séparée de l'ancre compromise | approuvé | l.101 : « examiner chaque autorité séparément ». |
| DEV-11 Sous-ensembles de clés du client énumérés | approuvé | ADV-C-ALL3 sans garantie, cohérent avec l.81-82. |
| DEV-12 Garantie de la ligne l.93 sous ADV-IMP-04 en ml_kem par combinaison | approuvé sous condition | Direction « neutre » inexacte, corrigée : revendication nouvelle sous un adversaire plus fort ; entrées marquées « dérivée, à confirmer » ; argument à écrire. |

## 4 bis. Noyau de profils pour les lots aval

18 profils proposés par le relecteur (REVIEW-B12.md P2-10), plus ADV-TRUST (P1-2) : 19. Liste nommée (19) : `ADV-NET`, `ADV-NET-L`, `ADV-FAULT`, `ADV-TRUST`, `ADV-PEER`, `ADV-C-TLS`, `ADV-C-MLDSA`, `ADV-C-WG`, `ADV-C-TLS-MLDSA`, `ADV-IMP-04`, `ADV-G-TLS`, `ADV-G-MLDSA`, `ADV-GW-ALT`, `ADV-HNDL`, `ADV-KEM-SS`, `ADV-PSK-NEG`, `ADV-PSK-STATIC`, `ADV-REQ`, `ADV-ENR`.

**Critère de choix.** Un profil est du noyau s'il est porté par une ligne de compromission du catalogue (l.90-103) ou par un scénario MEN de base et s'il apparaît dans la table des obligations (revendiquée, hors revendication, non énoncée ou ouverte) ou s'il est le parent d'un profil du noyau qui y apparaît ; les profils d'hôte contrôlé, d'Astra, de divulgations successives, de stockage et de lecture large restent au registre.

**Quand un lot sort du noyau.** Un lot sort du noyau quand une de ses obligations exige un profil du registre (cité par un MEN de son périmètre) : il le déclare dans l'en-tête de son résultat (`inputs`, `limits`), nomme le profil et sa ligne de catalogue, et ne l'ajoute pas au noyau. L'ajout ou le retrait d'un profil du noyau est une décision du relecteur du lot (DEC-13). Un résultat qui ne cite qu'un profil du noyau ne dit rien des profils du registre.

**Autres profils.** Les autres profils restent au registre, rangés par rang d'inclusion, sans devenir un cas d'instance par défaut.

## Corrections après revue B12

Les approbations et corrections ci-dessous répondent à `REVIEW-B12.md` (0 P0, 4 P1, P2, P3). Chaque constat a été vérifié aux lignes citées du catalogue et du contrat avant correction.

| Constat | Suite | Action ou motif |
| --- | --- | --- |
| P1-1 hôtes contrôlés revendiqués et hors revendication | appliqué | Les cinq obligations de l.103 portent un champ `part` : revendiquée (isolation des autres pairs et gateways) et hors revendication (comportement et secrets de l'hôte, clause C-17.3-09 pour le poste, l.103 pour gateway et opérateur). OUT-02 ne porte plus que sur ces cinq ; CLE-05 et ENR-07 sous HOST-GW (non citées par l.103) sont redevenues des entrées ouvertes. HOST-OP traité comme HOST-GW. Un couple n'a qu'un classement, ou une `part` des deux côtés (contrôlé par script). |
| P1-2 transitions de confiance | appliqué | CAP-ENV-01 à CAP-ENV-04 (activation, expiration, remplacement ; révocation ; réadmission et rechargement ; états différents aux deux bouts) ; redémarrage à instant libre = CAP-FLT-01 ; profil `ADV-TRUST` ; MEN-06, MEN-07 et MEN-17 rattachés ; AUD-07 ND-01 à ND-16 cités. |
| P1-3 ETAT-03 en `both` | appliqué | Deux énoncés : `freshness` (both) et `membership` (ml_kem) ; en static_psk l'appartenance est « non énoncée » (nouvelle liste `not_stated`), pas ouverte ; sous ADV-IMP-04@static_psk la phrase C-13-93 reste une question ouverte distincte. |
| P1-4 HC-09 | appliqué | Voir SPEC-HYPOTHESES.md. |
| P2-1 capacités non élémentaires | appliqué | NET-01 séparée en NET-01 (livraison), NET-06 (redirection), NET-07 (injection), NET-08 (multi-gateways) ; TIME-01 (retard) et TIME-05 (rejeu) ; ACT-01 séparée en ACT-01, ACT-04, ACT-05, ACT-06 ; paramètre `owner` sur chaque divulgation d'un profil (client visé, gateway visée, pair visé, second pair admis, domaine ou opérateur). Les `CAP-HOST-*` restent composites (`implies`), assumés. |
| P2-2 pair avec rôle opérateur | appliqué | CAP-ACT-06 et profil `ADV-PEER-OP`. |
| P2-3 inclusions d'hôte | appliqué en partie | ADV-HOST-CLI contient ADV-PEER et ADV-SUCC-CLI ; ADV-HOST-GW contient ADV-PSK-STATIC et ADV-SUCC-GW (HOST-01 implique DISC-06 et DISC-08) ; ADV-HOST-GW n'hérite plus de DISC-18 (STORE-READ). Contesté : `ADV-PEER ⊄ ADV-HOST-GW`. Preuve : un hôte gateway ne détient aucune identité de pair admis (l.56-60 décrit le pair comme le poste client ; l.61-66 décrit la gateway par ses clés et son hôte) ; seul un poste Orion contrôlé est un pair malveillant. |
| P2-4 critère « ambigu » | appliqué | Critère écrit (§4, `vocabulary.men_status_criterion`) et contrôlé par script ; MEN-05 et MEN-24 passent à `couvert` ; MEN-15 inclut `ADV-PEER` ; ambigus : MEN-11, 13, 14, 15, 19, 22, 28. |
| P2-5 énoncé des MEN | appliqué | `statement`, `question` et `statement_source` (cellule exacte du catalogue) pour les 30 MEN, comparés à la baseline par script. |
| P2-6 DEV-12 et IMP-04@ml_kem | appliqué | Champ `status: dérivée, à confirmer` ; direction de DEV-12 corrigée. |
| P2-9 sens de l'inclusion (REN-27) | appliqué | Phrase corrigée : seule une réfutation se transmet à un profil plus fort. |
| P2-10 noyau de profils | appliqué | 19 profils (les 18 du relecteur plus ADV-TRUST), critère, règle de sortie ; champ `tier`. |
| P2-11 accès export ou usage_only | appliqué | Chaque divulgation d'un profil porte `access` ; une divulgation après ou différée exige `export` (script) ; les profils d'hôte portent les deux. |
| P3-1 CLE-05 sous ADV-ENR | appliqué en partie | Conservée, avec une note « rattachement lâche » (rôle partiel de C-17.1-29 dans coverage.yaml) : non reclassée, car la ligne §17.1 l.2685 est la seule ligne du contrat qui parle de secrets hors du poste. |
| P3-2 ADV-SUCC-CLI | appliqué en partie | DISC-07 ajoutée. Contesté pour DISC-15 : la clé X25519 d'invitation est un secret de l'opérateur, non du client ; `ADV-HNDL-SUCC` n'est donc pas le plus fort des profils de divulgation de clés d'un client (il l'était jamais dit plus fort que ADV-HOST-*). |
| P3-3 OUT-11 | appliqué | Fondée sur la clause C-17.3-07 du contrat ; ROTATION §15 en complément dans le motif. |
| P3-4 HYP-07 et HYP-17 | appliqué | Voir SPEC-HYPOTHESES.md. |
| P3-5 `inputs` de l'en-tête | appliqué | ADR-005, non lu pour ce livrable, retiré des `inputs`. |
| P3-6 FLT-01 | appliqué | Annulation d'opération séparée : CAP-FLT-05 ; FLT-01 ne porte que l'arrêt et le redémarrage. |
| Mutations non détectées A11, A12 | appliqué | Script : présence de DEV-01 à DEV-12 avec décision du relecteur, statut des MEN contre le critère, comparaison du `.md` au YAML (statuts MEN, décompte des ambigus, table des profils), énoncé des MEN contre la baseline, classement unique ou `part`, ETAT-03 par mode, noyau, ND cités. |
| Conditions DEV-08 et DEV-09 | appliqué | DISC-07 reçoit l'instant « après » (copie résiduelle, AUD-08 D-50) ; variante large `ADV-HNDL-SYM` (CAP-PQ-02) et case ouverte de la grille ; H reste un paramètre. |

**Contestations, avec la preuve.** (1) `ADV-PEER ⊄ ADV-HOST-GW` : voir P2-3. (2) DISC-15 dans `ADV-SUCC-CLI` : voir P3-2 ; catalogue l.100 et CAP-DISC-15 (détenteur : opérateur). (3) CLE-05 sous `ADV-ENR` non reclassée : voir P3-1. Aucun autre constat n'est contesté.

**Décomptes avant et après.**

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Capacités | 54 | 67 |
| Profils | 52 | 55 |
| Profils du noyau | 0 | 19 |
| Entrées revendiquées | 174 | 179 |
| Entrées hors revendication | 50 | 63 |
| Entrées ouvertes | 168 | 181 |
| Entrées non énoncées | 0 | 4 |
| MEN ambigus | 9 | 7 |
| Sources citées | 155 | 196 |
| Cases de la grille PQ | 12 | 13 |
| Règles hors revendication | 12 | 13 |

## 13. Sortie du script

```text
capacités: 67  profils: 55  inclusions (paires, clôture): 261
sources: 196  MEN: 30  obligations: 51  grille PQ: 12  écarts: 12
entrées d'obligations : revendiquées 179, hors revendication 63, ouvertes 181
ambiguïtés adressées à SPEC-ADVERSARY : ['AMB-38', 'AMB-39', 'AMB-41', 'AMB-42'] ; traitées : ['AMB-38', 'AMB-39', 'AMB-41', 'AMB-42']
errors: 0
exit=0
```
