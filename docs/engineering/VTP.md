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
| `P` | preuve formelle | réservé, non utilisé à ce jour ; règles dans [FORMAL-MAPPING §9](FORMAL-MAPPING.md#9-accueillir-les-résultats) |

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
| VTP-12 | renouvellement de PSK sous trafic | [TESTING](../testing/TESTING.md), « Renouvellement du PSK à chaud » | 04, 05 | une fois par version majeure du protocole | PSK-016 à PSK-018, [PERF-01 à PERF-04](PERF.md#21-fixés) |

### 3.1 Itérations sélectives

Pour VTP-02, suivre les [commandes locales](../testing/TESTING.md).
Conserver la base Git, le diff, le plan et les journaux. FAST et IMPACTED
servent au diagnostic. Un test exclu, ignoré ou réutilisé ne donne aucun
verdict. FULL reste VTP-01. EXTENDED ajoute VTP-11 si VTP-01 réussit.
VTP-04 et les essais sur cible gardent leurs propres déclencheurs.

Avant d'élargir la liste des chemins admissibles, comparer sur le même état
les suites retenues et VTP-01, y compris un défaut injecté et un témoin sain.
Un échec causal manqué invalide la règle. Une campagne interrompue laisse
la comparaison ouverte. Voir le [rapport de sélection](REGRESSION.md).

## 4. Critères

### 4.1 Livrer

1. VTP-01 est verte sur le commit livré.
2. Chaque exigence `T` touchée par la modification a un test qui échouerait sans
   elle.
3. Les campagnes cible des domaines touchés sont jouées et consignées au VTR.
4. Aucun écart `P0` du registre [ECARTS](ECARTS.md) n'est ouvert, et chaque `P1`
   ouvert a une acceptation écrite du responsable. Règle proposée, à valider.
5. Aucun autre écart ouvert n'est aggravé.
6. Une exigence non conforme touchée par la livraison est citée dans ses notes.

### 4.2 Déclarer une exigence vérifiée

**Exigence logicielle.** Toutes ses méthodes sont concluantes sur une version
identifiée, le corps des tests a été relu contre le critère d'acceptation, et aucun
écart ouvert ne la contredit.

**Exigence système.** Les exigences logicielles qui la portent ou y contribuent sont
vérifiées, et son essai du §5 est concluant sur la configuration réelle.

Un essai non joué se note « non joué », jamais « réussi ». Les verdicts possibles
sont définis dans la [RTM §1](RTM.md#1-lire-ce-tableau).

### 4.3 Règles de conception des tests

- un défaut corrigé laisse un test de non-régression ;
- le temps est passé en argument, pas lu, dans les tests de durée ;
- une valeur attendue est écrite en dur, pas recalculée par le code testé ;
- un test porte le nom du comportement qu'il vérifie.

## 5. Vérification des exigences système

Ces essais se jouent sur le système assemblé. **Aucun n'a été joué ni consigné sous
cette forme à ce jour.**

| ID | Exigence | Essai | Attendu | Env. |
| --- | --- | --- | --- | --- |
| VTP-SYS-01 | SYS-01 | (a) capturer le trafic public d'une connexion et d'un renouvellement, chercher un contenu connu ; (b) relire la dérivation du PSK contre CRYPTO-SPEC §5.7 ; (c) justifier par écrit la résistance post-quantique, hypothèses SYRS-ENV-03 à 05 comprises | (a) aucun contenu, mode annoncé `ml_kem` ; (b) aucun écart ; (c) analyse relue. (a) seul ne prouve pas SYS-01 | 05 |
| VTP-SYS-02 | SYS-02 | présenter une fausse gateway à Orion, puis un faux poste à la gateway, avec des certificats TLS valides | aucun commit, aucun PSK changé | 01, 05 |
| VTP-SYS-03 | SYS-03 | après une session `ml_kem`, demander `static_psk` par le réseau, par l'API, puis par rechargement | trois refus ; plancher inchangé | 01, 04 |
| VTP-SYS-04 | SYS-04 | (a) session de plus de 24 h, puis plus de 80 Gio ; (b) renouvellement rendu impossible jusqu'à la limite de durée ; (c) la même chose jusqu'à la limite de volume ; (d) retrait refusé par le plan de données ; (e) relire le PSK du noyau après chaque retrait | (a) un renouvellement avant chaque limite, sans geste ; (b)(c) clé retirée au plus tard à PAR-55 ou PAR-56 ; (d) flux coupé à ce plafond, nouvel essai de retrait à chaque PAR-07 ; (e) ancien PSK absent. **Échec attendu** de (d) (ECA-39) | 05 |
| VTP-SYS-05 | SYS-05 | couper le réseau, puis tuer un côté, à chaque étape de SDD-SEQ-03 | reconnexion après PAR-19 ; jamais d'état mêlé | 05 |
| VTP-SYS-06 | SYS-06 | envoyer des négociations depuis des sources au-delà de leur quota, et connecter un poste admis | taux de réussite de PERF-17, **à fixer** | 04 |
| VTP-SYS-07 | SYS-07 | envoyer un flux continu et passer par chaque mode du SyRS §3 | aucun paquet relayé là où le tableau dit « bloqué » | 02, 04 |
| VTP-SYS-08 | SYS-08 | balayer la gateway depuis le tunnel, le LAN et un WAN, en IPv4 et IPv6 | seules les ouvertures déclarées répondent | 02, 04 |
| VTP-SYS-09 | SYS-09 | déposer une configuration invalide pendant un transfert | transfert intact ; règles identiques | 04 |
| VTP-SYS-10 | SYS-10 | ouvrir une session SSH hors bande dans chacun des cinq états | cinq sessions ouvertes | 04 |
| VTP-SYS-11 | SYS-11 | relever l'adresse d'un poste après reconnexion, redémarrage et réadmission | même adresse | 04, 05 |
| VTP-SYS-12 | SYS-12 | capturer l'interface physique dans chaque phase du SyRS §3.2, sous Windows, port de négociation bloqué compris ; en tunnel complet, puis en tunnel partiel | aucun flux destiné au tunnel ne sort en clair dans les phases « protégé » ; en tunnel partiel, les autres flux passent toujours ; après l'échec affiché d'une connexion demandée, l'accès normal revient seul, comme après un arrêt forcé du moteur ou de l'interface. | 05 |
| VTP-SYS-13 | SYS-13 | importer un profil WireGuard ordinaire et s'y connecter | aucune protection post-quantique annoncée | 05 |
| VTP-SYS-14 | SYS-14 | tenter une admission sans invitation, puis avec une invitation expirée ou déjà utilisée | aucune admission | 04, 05 |
| VTP-SYS-15 | SYS-15 | retirer un poste pendant un flux continu ; le faire revenir ; redémarrer la gateway ; recommencer avec une modification concurrente par l'API | flux coupé dans le délai de PERF-12, **à fixer** ; aucun retour, modification concurrente comprise | 04, 05 |
| VTP-SYS-16 | SYS-16 | laisser un poste passer son échéance de renouvellement, puis récupérer une identité expirée | renouvelé sans geste ; récupéré avec accord | 04, 05 |
| VTP-SYS-17 | SYS-17 | avec les droits complets sur la gateway et sur Astra, chercher à signer sous `CA-PQ` | impossible | 04 |
| VTP-SYS-18 | SYS-18 | changer d'autorité et d'identité de gateway avec un poste en service | le poste se reconnecte sans réenrôlement | 04, 05 |
| VTP-SYS-19 | SYS-19 | arrêter Astra pendant un flux ; puis agir avec son état complet | flux intact ; aucune admission | 04 |
| VTP-SYS-20 | SYS-20 | copier le disque de la gateway, un poste et le volume d'Astra sur d'autres machines | secrets inutilisables, sauf les clés de service et de canal d'Astra ; aucune signature d'émission possible | 04, 05 |
| VTP-SYS-21 | SYS-21 | chercher des secrets connus dans journaux, interfaces, sauvegardes et fichiers | aucun trouvé | 04, 05 |
| VTP-SYS-22 | SYS-22 | depuis un programme non élevé du même compte, lire le coffre et ouvrir le canal du moteur | deux refus | 05 |
| VTP-SYS-23 | SYS-23 | démarrer le disque sur une autre machine, puis avec un autre chargeur | secrets fermés ; réseau bloqué | 04 |
| VTP-SYS-24 | SYS-24 | utiliser une autorisation de récupération, la rejouer, la présenter à une autre machine | une réussite, deux refus | 04 |
| VTP-SYS-25 | SYS-25 | présenter un lot modifié, un lot d'un autre canal, un lot d'une autre architecture | trois refus | 04 |
| VTP-SYS-26 | SYS-26 | installer une version qui ne démarre pas, puis une version saine | retour automatique dans le premier cas ; durées de PERF-13 et PERF-14, **à fixer** | 04 |
| VTP-SYS-27 | SYS-27 | reconstruire le lot depuis le dépôt sur une machine neuve et vérifier les signatures | empreintes identiques | 03 |
| VTP-SYS-28 | SYS-28 | (a) appeler chaque route de l'ICD §5 comme pair ordinaire, comme inconnu et depuis une page web étrangère ; (b) appeler chaque route de l'ICD §6 comme pair ordinaire, pour soi puis pour un autre pair | (a) refus, aucune donnée, aucun effet ; (b) acceptée pour soi, refusée pour un autre | 01, 04 |
| VTP-SYS-29 | SYS-29 | relever les privilèges des deux services en marche | identiques à l'ICD §2.1 | 04 |
| VTP-SYS-30 | SYS-30 | provoquer chaque mode dégradé et chaque type de refus | cause lisible dans l'état ou le journal | 04, 05 |
| VTP-SYS-31 | SYS-31 | révoquer un poste **sans retirer son admission**, puis le laisser négocier avec l'ancien puis le nouveau certificat ; vérifier avant et après que le pair est toujours admis | deux refus, dus à la révocation et non au retrait ; un tunnel déjà monté continue | 04, 05 |
| VTP-SYS-32 | SYS-32 | PERF-MET-07, dans chaque sens | médiane au moins égale à PERF-07 dans chaque sens ; toutes les valeurs consignées | 04, 05 |

## 6. Ce qui manque

| Manque | Effet | Ce qui le lève |
| --- | --- | --- |
| exigences `T` sans test, ou à test partiel | [RTM §5](RTM.md#5-exigences-sans-test-repéré) et [§6](RTM.md#6-couverture-partielle) | écrire ces tests |
| essais du §5 non joués | aucune exigence système n'est vérifiée | une campagne sur gateway et poste réels |
| seuils de [PERF §2.2](PERF.md#22-à-fixer-par-le-responsable) non fixés | SYS-06, SYS-15 et SYS-26 sans verdict complet | décision du responsable |
| corps des tests non relus un à un | une ligne de RTM peut être fausse | revue par domaine |
| pas de vecteurs de test publiés pour CRYPTO-SPEC | une seconde implémentation ne peut pas se vérifier | extraire des vecteurs figés du code |
| résultats cible dispersés ou absents | la plupart des `C` ne sont pas concluants | tenir le VTR à chaque campagne |
| redémarrage avec PCR modifiés non automatisé | essai manuel | une cible à console série pilotable |
