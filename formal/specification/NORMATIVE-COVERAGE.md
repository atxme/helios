# Couverture normative initiale

Cette matrice indexe le catalogue gelé. Elle vérifie la présence d’un
point d’entrée pour chaque ligne du §17.1. Pendant `AUD-03`, relire les
clauses, comparer leurs quantificateurs, leurs exceptions et leurs
hypothèses avec les obligations correspondantes, puis enregistrer les
écarts. Le contrôle transversal des obligations hors §17.1 relève des
autres tâches d’audit.

## Propriétés énumérées au §17.1

| Revendication | Obligations candidates |
| --- | --- |
| Protection du premier handshake | `CLE-02`, `ETAT-02`, `ETAT-03` |
| Intégrité de la clé publique KEM | `AUT-01`, `FIL-02` |
| Intégrité du ciphertext | `AUT-01`, `FIL-02` |
| Liaison au bon pair | `IDE-02`, `AUT-01`, `CLE-01` |
| Rejeu de requête authentifiée | `FRA-01`, `FRA-02` |
| Rejeu vers une autre gateway | `AUT-01`, `FRA-02` |
| Réponse d’une autre transaction | `AUT-01`, `FRA-03` |
| Changement de mode | `AUT-01`, `FIL-03`, `ETAT-09` |
| Modification de l’horodatage | `AUT-01`, `FRA-04` |
| Corrélation en mode statique | `CLE-03` |
| Recherche exhaustive du PSK statique | `CLE-03`, `CLE-04`, `CLE-06` |
| Énumération des pairs par les erreurs | `IDE-02`, `OBS-01` |
| Immobilisation par délai signé | `FIL-03`, `OBS-03` |
| Source UDP falsifiée | `OBS-03` |
| Coût CPU par source réelle | `OBS-03`, `OBS-04` |
| Rétention des permis QUIC | `OBS-03`, `VIE-05` |
| Concurrence par pair | `ETAT-01`, `ETAT-07` |
| Pose avant annonce | `ETAT-02` |
| Preuve de possession à la confirmation | `AUT-03`, `ETAT-03` |
| Point de non-retour du commit | `ETAT-05`, `ETAT-06` |
| Vieillissement et remplacement du PSK | `VIE-02`, `VIE-03` |
| Récupération du slot sans client | `VIE-05`, `VIE-06` |
| Renégociation après redémarrage | `ETAT-08`, `VIE-07` |
| Retrait demandé par un autre pair | `VIE-04`, `OBS-02` |
| Rejeu d’un retrait d’ancien propriétaire | `VIE-04`, `ETAT-01` |
| Protection du routage après échec Orion | `VIE-09` |
| Downgrade réseau | `ETAT-04`, `ETAT-08`, `ETAT-09` |
| Vol du fichier d’identité Windows | `OBS-05` |
| Confidentialité des clés à l’enrôlement | `ENR-07`, `CLE-05` |
| Autorisation et rejeu d’une demande d’enrôlement | `ENR-02`, `ENR-04`, `ENR-05` |
| Preuve de possession WireGuard à l’enrôlement | `ENR-03` |
| Authenticité du document d’enrôlement | `ENR-01`, `ENR-06`, `FIL-02` |

## Rattachements retenus après `AUD-03`

Intégré au jalon `AUD-GATE` (B10). Le tableau initial ci-dessus est conservé
tel quel. Les rattachements ci-dessous sont ceux qu’`AUD-03` retient après
comparaison texte contre texte ; ils sont générés depuis
[`coverage.yaml`](audit/aud-03/coverage.yaml), qui fait foi. « complète » est
un décompte d’énoncés, pas une couverture de preuve.

| Clause | Revendication | Obligations retenues (rôle) | Couverture |
| --- | --- | --- | --- |
| C-17.1-01 (l. 2657) | Protection du premier handshake | `CLE-02` (principal), `ETAT-02` (partiel), `ETAT-03` (support) | partielle |
| C-17.1-02 (l. 2658) | Substitution de `kem_public_key` | `AUT-01` (principal), `FIL-02` (partiel) | complète |
| C-17.1-03 (l. 2659) | Substitution du ciphertext | `AUT-01` (principal), `FIL-02` (partiel) | complète |
| C-17.1-04 (l. 2660) | Confusion de pair | `AUT-01` (principal), `CLE-01` (principal), `IDE-02` (partiel), `CLE-03` (support) | complète |
| C-17.1-05 (l. 2661) | Rejeu d'une requête authentifiée | `FRA-02` (principal), `FRA-01` (partiel), `AUT-01` (support) | complète |
| C-17.1-06 (l. 2662) | Rejeu vers une autre gateway | `AUT-01` (principal), `FRA-02` (partiel), `IDE-03` (partiel) | partielle |
| C-17.1-07 (l. 2663) | Réponse d'une autre transaction | `FRA-03` (principal), `AUT-01` (partiel) | complète |
| C-17.1-08 (l. 2664) | Changement de mode | `AUT-01` (principal), `FIL-03` (partiel), `ETAT-09` (partiel) | complète |
| C-17.1-09 (l. 2665) | Modification de l'horodatage | `FRA-04` (principal), `AUT-01` (partiel), `CLE-01` (support) | partielle |
| C-17.1-10 (l. 2666) | Corrélation de deux sessions `static_psk` | `CLE-03` (principal) | partielle |
| C-17.1-11 (l. 2667) | Recherche exhaustive sur un PSK statique | `CLE-03` (partiel), `CLE-04` (partiel), `CLE-06` (partiel) | partielle |
| C-17.1-12 (l. 2668) | Énumération des pairs par les erreurs | `OBS-01` (principal), `IDE-02` (partiel), `OBS-02` (partiel), `VIE-01` (support) | partielle |
| C-17.1-13 (l. 2669) | Immobilisation par délai signé | `FIL-03` (principal), `OBS-03` (support) | complète |
| C-17.1-14 (l. 2670) | Source UDP falsifiée | `OBS-03` (principal) | partielle |
| C-17.1-15 (l. 2671) | Abus CPU par source réelle | `OBS-03` (principal), `OBS-04` (support) | partielle |
| C-17.1-16 (l. 2672) | Rétention des permis QUIC | `OBS-03` (principal), `FRA-01` (partiel), `VIE-05` (partiel) | complète |
| C-17.1-17 (l. 2673) | Concurrence par pair | `ETAT-01` (principal), `ETAT-07` (partiel) | complète |
| C-17.1-18 (l. 2674) | PSK annoncé avant pose | `ETAT-02` (principal) | complète |
| C-17.1-19 (l. 2675) | Confirmation sans clé WireGuard | `ETAT-03` (principal), `AUT-03` (partiel) | partielle |
| C-17.1-20 (l. 2676) | État incohérent après commit | `ETAT-06` (principal), `ETAT-05` (partiel) | partielle |
| C-17.1-21 (l. 2677) | Vieillissement d'un PSK | `VIE-03` (principal), `VIE-02` (partiel), `FIL-03` (support) | partielle |
| C-17.1-22 (l. 2678) | Slot conservé pour un pair disparu | `VIE-06` (principal), `VIE-05` (partiel) | partielle |
| C-17.1-23 (l. 2679) | Tunnel mort après redémarrage gateway | `VIE-07` (principal), `ETAT-08` (partiel) | partielle |
| C-17.1-24 (l. 2680) | Retrait demandé par un autre pair | `VIE-04` (principal), `IDE-04` (support) | partielle |
| C-17.1-25 (l. 2681) | Ancien retrait rejoué contre un nouveau tunnel | `VIE-04` (principal), `ETAT-01` (partiel) | complète |
| C-17.1-26 (l. 2682) | Fuite après échec Orion | `VIE-09` (principal) | partielle |
| C-17.1-27 (l. 2683) | Downgrade réseau | `ETAT-09` (principal), `ETAT-04` (partiel), `ETAT-08` (partiel) | partielle |
| C-17.1-28 (l. 2684) | Vol du fichier d'identité Windows | `OBS-05` (partiel) | partielle |
| C-17.1-29 (l. 2685) | Fuite de clé privée à l'enrôlement | `ENR-07` (principal), `CLE-05` (partiel) | complète |
| C-17.1-30 (l. 2686) | Demande d'enrôlement non autorisée ou rejouée | `ENR-02` (principal), `ENR-04` (principal), `ENR-05` (partiel) | complète |
| C-17.1-31 (l. 2687) | Absence de possession WireGuard | `ENR-03` (principal) | complète |
| C-17.1-32 (l. 2688) | Substitution du document d'enrôlement | `ENR-06` (principal), `ENR-01` (principal), `FIL-02` (support) | complète |

## Audit au-delà du tableau

| Source | Couverture à contrôler | Tâche |
| --- | --- | --- |
| Contrat v5 §2–§16, §17.2–§17.3 et §18–§21 | Exigences filaires, contrôles d’entrée, cycle complet, conditions de progression, limites et fermeture des chemins hérités. Lister les exclusions motivées. | `AUD-01`, `AUD-03` à `AUD-06`, `AUD-09` |
| Amendements v5 de l’ADR-005 | Vérifier la hiérarchie des décisions de négociation, retrait et renouvellement avec le contrat. Le corps v4 est historique. | `AUD-02`, `AUD-04` |
| Spécification de rotation Astra | État de confiance visible, réévaluation de l’admission, activation, révocation, chevauchement et reprise. | `AUD-07` |
| Rust et tests, en s’appuyant sur le §22 | Inventorier les transitions et frontières effectives. Vérifier chaque écart à la révision étudiée et séparer conformité et couverture de tests. | `AUD-08`, `RUST-08` |
| Contrat v5 §20 et documentation de test | Lier les conditions observables et les limites de chaque environnement à une vérification sur cible. | `EXP-PLAN` |

Lors de l’audit, attribuer à chaque clause une référence stable, une ou
plusieurs obligations ou une exclusion motivée, un statut d’audit et
l’éventuel arbitrage ouvert. Utiliser le
[journal des questions](../governance/OPEN-QUESTIONS.md) pour les écarts
déjà repérés. Le [registre des tâches](../TASK-REGISTRY.yaml) rattache les
livrables aux responsables de lot.

Sources.
[Contrat v5](../../docs/specification/NEGOCIATION-DE-CLE-V5.md) ·
[ADR-005](../../docs/adr/ADR-005-NEGOCIATION-DE-CLE.md) ·
[Catalogue](../../docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md) ·
[Rotation Astra](../../docs/specification/ROTATION-CERTIFICATS.md) ·
[Validation sur cible](../../docs/testing/TESTING.md)
