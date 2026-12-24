# REPRISE — De l'ancienne documentation à la nouvelle

Statut : suivi de migration. Ce document disparaît une fois la bascule faite.
Relevé fait sur le commit `aef81fb4`.

## 1. État

L'état de chaque nouveau document est au [README §2](README.md#2-documents).

**La bascule n'est pas possible aujourd'hui.** L'ancienne documentation contient
encore des règles précises que ce dossier ne reprend pas (§3), et le code la cite
(§5).

## 2. Sort de chaque ancien document

« Repris » dit ce que le nouveau dossier contient déjà. « Reste » dit ce qui
serait perdu en supprimant le fichier maintenant.

### 2.1 Architecture et spécifications

| Document | Destination | Repris | Reste |
| --- | --- | --- | --- |
| [ARCHITECTURE](../ARCHITECTURE.md) | SRS, SAD, SDD | démarrage, états, API, secrets | détails des secours de démarrage, surveillance des files Netlink |
| [overview](../architecture/overview.md) | SAD | tout | rien |
| [FIREWALL-V2](../architecture/FIREWALL-V2.md) | SRS §4.2, SDD-MEC-01, SDD-MEC-13 | principes, ordre des règles, contrôle IPv6 du lien | encodage Netlink, limites du backend |
| [CRATE-REORGANIZATION](../architecture/CRATE-REORGANIZATION.md) | SAD §2 | carte des composants | règles de placement du code |
| [ETUDE-IPV6](../architecture/ETUDE-IPV6.md) | aucune : étude | | supprimable une fois retiré le renvoi du seul fichier de code qui la cite |
| [ECOCONCEPTION](../architecture/ECOCONCEPTION.md) | PERF, en partie | mesure de processeur | à garder ou déplacer |
| [NEGOCIATION-DE-CLE-V5](../specification/NEGOCIATION-DE-CLE-V5.md) | SRS §4.4 à §4.6, SDD, CRYPTO-SPEC §4 à §6 | exigences, états, transitions, ordre du commit, renouvellement, octets signés, dérivations | mesures attendues sur cible (§20) |
| [NEGOCIATION-DE-CLE-V4](../specification/NEGOCIATION-DE-CLE-V4.md) | aucune : plus servie | | supprimable |
| [ROTATION-CERTIFICATS](../specification/ROTATION-CERTIFICATS.md) | SRS §4.7, SDD, ICD-07, ICD-08, CRYPTO-SPEC §7 | exigences, états, compteurs, mise à jour de confiance, octets de chaque objet | formats JSON transportés, gestes des cérémonies |
| [ADRESSAGE-IPV6](../specification/ADRESSAGE-IPV6.md) | SRS §4.3, SDD-MEC-06, CRYPTO-SPEC §6.5 | exigences, attribution, dérivation | rien |
| [SORTIE-IPV6](../specification/SORTIE-IPV6.md) | SRS §4.2, SDD-MEC-13 | exigences, règles | options écartées |
| [SPEEDTEST](../specification/SPEEDTEST.md) | ICD-06 | port, accès | format du protocole |

### 2.2 Décisions

Les ADR disent **pourquoi**. Ni le SRS ni le SDD n'ont vocation à le dire.

| Document | Repris | Reste |
| --- | --- | --- |
| [ADR-001 à ADR-008](../adr/README.md) | le résultat de chaque décision | contexte, alternatives écartées, conséquences |

Les ADR font partie de la documentation cible : ils sont **gardés**. Une fois
leur contenu technique repris dans les autres documents, ils peuvent être
réduits à contexte, choix et alternatives.

### 2.3 Sécurité

| Document | Destination | Reste |
| --- | --- | --- |
| [SECURITY](../security/SECURITY.md) | SEC, SBOM | contrôles automatisés, dette suivie |
| [POST-QUANTUM](../security/POST-QUANTUM.md) | CRYPTO-SPEC §1, §8 | rien |
| [PUBLISHER-SIGNING](../security/PUBLISHER-SIGNING.md) | SRS §4.10 | procédures de l'éditeur |
| [ORION-DISTRIBUTION](../security/ORION-DISTRIBUTION.md) | SRS §4.10 | procédures de diffusion |
| [OPERATOR-TOOLING](../security/OPERATOR-TOOLING.md) | SDD-SEQ-08 | gestes détaillés, codes de refus |
| [GATEWAY-HARDENING](../security/GATEWAY-HARDENING.md) | SYRS-ENV-10, SAD §3 | procédure |
| [PUBLICATION](../security/PUBLICATION.md), [CLIPPY](../security/CLIPPY.md) | règles de contribution | à garder hors de ce dossier |
| [NETTOYAGE-HISTORIQUE](../security/NETTOYAGE-HISTORIQUE.md) | aucune : compte rendu | à examiner |

### 2.4 Exploitation, test et développement

Ces documents répondent à « comment faire ». Ils ne deviennent ni SRS ni SDD.

| Document | Destination proposée |
| --- | --- |
| [MAINTENANCE](../MAINTENANCE.md), [DEPLOIEMENT-ASTRA](../DEPLOIEMENT-ASTRA.md), [RENOUVELLEMENT-CERTIFICATS](../RENOUVELLEMENT-CERTIFICATS.md), [PREMIER-DEPLOIEMENT](../testing/PREMIER-DEPLOIEMENT.md) | un manuel d'exploitation unique |
| [TESTING](../testing/TESTING.md), [MANUAL-TESTING](../testing/MANUAL-TESTING.md), [WSL2-DEV](../testing/WSL2-DEV.md) | VTP pour la stratégie, VTR pour les résultats ; les recettes pas à pas restent des guides |
| [reproductibilite-f15](../testing/reproductibilite-f15.md) | VTR |
| [build](../development/build.md), [git-workflow](../development/git-workflow.md), [testing](../development/testing.md) | à garder : guide du développeur |
| [profiling](../development/profiling.md) | PERF pour les méthodes ; guide à garder |
| [ROADMAP](../ROADMAP.md) | à garder : ce n'est pas de l'ingénierie du système |

### 2.5 Historique de travail

`docs/superpowers/` et `docs/audits/` : 83 fichiers, environ 24 000 lignes de
plans de lot et d'audits datés. Aucun n'est repris. Certains sont encore cités :
par des ADR, par la feuille de route et par du code. Une fois ces citations
déplacées, ils sont supprimables ; l'historique Git les conserve.

## 3. Reste à écrire

Les exigences, la conception et les octets sont écrits. Il reste des résultats et
des guides, qui ne changent pas la spécification.

| Lot | Contenu | Reprend |
| --- | --- | --- |
| 5 | VTR : résultats des campagnes sur cible ; PERF : mesures | TESTING, MANUAL-TESTING |
| 6 | manuel d'exploitation | §2.4 |
| 7 | réduction des ADR | §2.2 |

## 4. Contradictions entre anciens documents

Constatées en rédigeant. Rien n'a été corrigé dans les anciens documents. Les
écarts du logiciel lui-même sont dans [ECARTS](ECARTS.md), qui survit à ce
document.

| ID | Constat | Retenu ici |
| --- | --- | --- |
| ECA-01 | ARCHITECTURE « Certificate lifecycle » dit « Not implemented ». ROTATION et le code disent le contraire. | implémenté |
| ECA-02 | ARCHITECTURE prend la référence de handshake **avant** la pose du candidat. V5 §11.2 et le code la prennent **après**. | après la pose |
| ECA-03 | ADR-001, POST-QUANTUM et la matrice de TESTING décrivent une négociation signée en ML-DSA-65, avec trois modes. | V5 : ML-DSA-87, deux modes |
| ECA-05 | V5 §2.2 et §17.3 disent le DNS client hors du tunnel. L'amendement DNS de l'ADR-001 le fait passer dedans. | dans le tunnel |
| ECA-06 | ADR-006 §2, SECURITY et l'en-tête d'`aether-vault` disent le compteur anti-rejeu non arbitré. L'amendement 2 de l'ADR-002 l'a tranché. | compteur NV du TPM |
| ECA-07 | V5 §12.3 et TESTING disent le renouvellement de PSK à chaud non mesuré. ROADMAP dit le chemin sain validé le 24 octobre 2026. Aucun relevé de mesure n'a été trouvé. | non tranché |
| ECA-08 | V5 s'annonce « partiellement implémenté » en tête et décrit plus loin un cycle livré. | cycle livré |
| ECA-11 | ADR-004 dit la séparation moteur / interface non observée sous Windows. ROADMAP la dit validée le 28 octobre 2026. | non tranché |
| ECA-12 | ADRESSAGE-IPV6 et l'index `docs/README.md` disent l'adressage IPv6 « en cours d'implémentation ». | livré |
| ECA-13 | ADR-005 décrit encore la v4 dans son corps (libération par fermeture QUIC, expiration à 35 s) et un seuil de renouvellement à 21 h 36. V5 fixe 80 %, soit 19 h 12. | V5 |
| ECA-15 | ADR-006 dit le protocole moteur / interface en version 3 et le profil `nomade` sur une branche. Le code est en version 4 et le profil est dans `main`. | code |

## 5. Références du code vers l'ancienne documentation

Supprimer un document casse ces renvois. Ils sont à réécrire vers des
identifiants `SRS-`, `SDD-` ou `ICD-`, dans la même modification que la
suppression.

| Cible citée | Fichiers hors documentation |
| --- | --- |
| un paragraphe `§n` d'une spécification | 364 fichiers Rust |
| ADR-001 | 39 |
| ADR-002 | 11 |
| ADR-003 | 13 |
| ADR-004 | 33 |
| ADR-005 | 4 |
| ADR-006 | 65 |
| ADR-007 | 5 |
| ADR-008 | 49 |
| `ADRESSAGE-IPV6.md` | 39 |
| `TESTING.md` | 23 |

`AGENTS.md` place les ADR acceptés en tête des sources de vérité : cette règle
est à modifier au moment de la bascule, pas avant.

La campagne de vérification formelle, sur sa propre branche, s'appuie sur la
spécification v5 actuelle, texte et numéros de ligne compris. Supprimer ou
réécrire cette spécification pendant la campagne casserait son index.

## 6. Conditions de la bascule

La suppression de l'ancienne documentation demande que tout ceci soit vrai :

1. les lots du §3 sont écrits, et relus par le responsable ;
2. chaque ligne « Reste » du §2 est reprise ou abandonnée explicitement ;
3. chaque contradiction du §4 est tranchée, et aucun écart P0 ou P1 de
   [ECARTS](ECARTS.md) ne reste sans décision ;
4. chaque ligne de la RTM a été relue dans le corps du test ;
5. le code ne cite plus aucun document supprimé ;
6. la campagne formelle est terminée, ou son index est rattaché au nouveau
   dossier ;
7. `AGENTS.md`, `CONTRIBUTING.md` et `docs/README.md` désignent ce dossier comme
   référence.

La suppression peut se faire document par document, dès qu'un document remplit
seul ces conditions.
