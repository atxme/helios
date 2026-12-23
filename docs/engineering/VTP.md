# VTP — Plan de vérification

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document dit
comment les exigences du [SRS](SRS.md) sont vérifiées, où, et ce qui permet de
conclure. Les résultats sont dans le [VTR](VTR.md), le lien exigence par
exigence dans la [RTM](RTM.md).

## 1. Méthodes

| Code | Méthode | Conclut quand |
| --- | --- | --- |
| `T` | test automatisé | le test nommé dans la RTM passe, et son corps vérifie bien l'exigence |
| `C` | essai sur cible | la recette est jouée sur le matériel visé et son résultat consigné au VTR |
| `I` | inspection | une personne a lu le code ou l'unité désignés et daté son constat |
| `A` | analyse | le raisonnement est écrit et relu |
| `P` | preuve formelle | réservé, non utilisé à ce jour |

Une exigence marquée `T C` demande les deux. **Un `C` ne se conclut jamais
depuis WSL2 ni en simulation.**

## 2. Environnements

| ID | Environnement | Prouve | Ne prouve pas |
| --- | --- | --- | --- |
| VTP-ENV-01 | poste de développement, WSL2 | logique, formats, transactions, refus | noyau en production, TPM, Windows, clé matérielle |
| VTP-ENV-02 | banc à espaces de noms réseau | WireGuard et nftables réels du noyau, NAT, rejets | négociation `ml_kem`, TPM, carte réseau, fournisseur d'accès |
| VTP-ENV-03 | CI Linux et Windows | compilation et tests des parties modifiées ; coffre DPAPI sous Windows | WireGuard-NT, TPM physique |
| VTP-ENV-04 | gateway de laboratoire avec TPM | scellement, pare-feu posé, installation, retour arrière | comportement du poste Windows |
| VTP-ENV-05 | poste Windows avec TPM et clé FIDO2 | WireGuard-NT, séparation moteur / interface, cérémonies | |

## 3. Campagnes

| ID | Campagne | Commande ou recette | Env. | Fréquence | Vérifie |
| --- | --- | --- | --- | --- | --- |
| VTP-01 | régression complète | `bash scripts/regression.sh` | 01 | avant chaque fusion | toutes les exigences `T` |
| VTP-02 | tests d'un composant | `scripts/wsl-cargo test -p <crate>` | 01 | pendant le développement | celles du composant |
| VTP-03 | séquences aléatoires du slot PSK | test `random_sequences_keep_the_slot_invariants` | 01 | dans VTP-01 ; passe longue à la demande | PSK, ADM-006 |
| VTP-04 | fuzzing | workflow *Fuzzing planifié* | 03 | chaque semaine | NEG-012, ORI-010, SEC-002, SEC-003, API-004, UPD-005 |
| VTP-05 | banc réseau | `bash scripts/netns-bench.sh` | 02 | à la demande | TUN, FW, NET, en partie |
| VTP-06 | campagne sur gateway | `python3 scripts/target_campaign.py` | 04 | avant une livraison | TUN, FW, TPM, UPD-007 |
| VTP-07 | moteur Orion sous Windows | `python3 scripts/target_campaign.py --only orion-windows` | 04, 05 | avant une livraison d'Orion | NEG-001, PSK-002, PSK-003, PSK-016 |
| VTP-08 | recettes manuelles | [MANUAL-TESTING](../testing/MANUAL-TESTING.md) | 04, 05 | selon le composant touché | ORI, ADM, PKI, TPM |
| VTP-09 | reproductibilité du lot | workflow `reproducible.yml` | 03 | avant une publication | UPD-012 |
| VTP-10 | dépendances | `cargo audit`, `cargo deny check`, `npm audit` | 01, 03 | à chaque changement de dépendance | [SBOM §5](SBOM.md#5-contrôles) |
| VTP-11 | couverture | `bash scripts/coverage.sh` | 01 | à la demande | aucune : mesure de l'effort de test |
| VTP-12 | renouvellement de PSK sous trafic | [TESTING](../testing/TESTING.md), « Renouvellement du PSK à chaud » | 04, 05 | une fois par version majeure du protocole | PSK-016 à PSK-018, [PERF-01 à PERF-04](PERF.md#2-objectifs-connus) |

## 4. Critères

### 4.1 Livrer

1. VTP-01 est verte sur le commit livré.
2. Chaque exigence `T` touchée par la modification a un test qui échouerait sans
   elle.
3. Les campagnes cible des domaines touchés sont jouées et consignées au VTR.
4. Aucun écart de [REPRISE §4.1](REPRISE.md#4-registre-des-écarts) n'est
   aggravé.

### 4.2 Déclarer une exigence vérifiée

Toutes ses méthodes sont concluantes, sur une version identifiée, et la ligne
correspondante du VTR le dit. Un essai non joué se note « non joué », jamais
« réussi ».

### 4.3 Règles de conception des tests

- un défaut corrigé laisse un test de non-régression ;
- le temps est passé en argument, pas lu, dans les tests de durée ;
- une valeur attendue est écrite en dur, pas recalculée par le code testé ;
- un test porte le nom du comportement qu'il vérifie.

## 5. Ce qui manque

| Manque | Effet | Ce qui le lève |
| --- | --- | --- |
| trois exigences `T` sans test | [RTM §5](RTM.md#5-exigences-sans-test-repéré) | écrire ces tests |
| corps des tests non relus un à un | une ligne de RTM peut être fausse | revue par domaine |
| pas de vecteurs de test publiés pour CRYPTO-SPEC | une seconde implémentation ne peut pas se vérifier | extraire des vecteurs figés du code |
| résultats cible dispersés ou absents | la plupart des `C` ne sont pas concluants | tenir le VTR à chaque campagne |
| redémarrage avec PCR modifiés non automatisé | essai manuel | une cible à console série pilotable |
