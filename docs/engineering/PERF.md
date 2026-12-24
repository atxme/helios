# PERF — Performances

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document réunit
les objectifs, les limites fixées par conception, les méthodes et les mesures.

## 1. État

**Aucune mesure de débit, de latence ou de charge du produit n'est consignée
dans le dépôt.** Les outils existent (§4) ; les campagnes restent à jouer et à
consigner au §5. Aucun chiffre de débit ne doit être annoncé d'ici là.

## 2. Objectifs

### 2.1 Fixés

PERF-01 à PERF-04 portent sur le renouvellement du PSK sous trafic. Source :
[V5 §12.3](../specification/NEGOCIATION-DE-CLE-V5.md#123-politique-de-renouvellement).
PERF-07 est une décision du responsable, du 24 décembre 2026.

| ID | Grandeur | Seuil |
| --- | --- | --- |
| PERF-01 | handshake après réinitialisation de la session | moins de 5 s, sur les deux extrémités |
| PERF-02 | interruption du trafic applicatif | moins de 1 s |
| PERF-03 | connexions TCP rompues | aucune |
| PERF-04 | renouvellements consécutifs réussis | 20 sur 20 |
| PERF-07 | débit utile minimal d'un poste seul, dans chaque sens | 500 Mbit/s |

**Conditions de PERF-07.** TCP, à travers le tunnel et le relais de la gateway,
un sens à la fois, par PERF-MET-07. Jamais mesuré à ce jour. PERF-MET-01 ne suffit
pas : il s'arrête sur la gateway.

- **Matériel** : la gateway et le poste de production, décrits au VTR (processeur, carte
  réseau, noyau, versions). Le poste, la gateway, le serveur de mesure et tout le trajet
  sont reliés à 1 Gbit/s au moins ; le débit négocié de chaque lien est relevé.
- **Mesure** : quatre flux TCP, 60 s par essai, cinq essais par sens, sans autre poste.
- **Réussite** : médiane des cinq essais au moins égale au seuil, dans chacun des deux
  sens. Les cinq valeurs sont consignées, avec le processeur de la gateway.

Le dernier relevé du lien de la gateway de l'exploitant donnait 100 Mbit/s
([ECOCONCEPTION](../architecture/ECOCONCEPTION.md)) : à ce débit de lien, l'objectif
est hors d'atteinte quel que soit le logiciel. Son état actuel est à relever.

À 500 Mbit/s soutenus dans un seul sens, un PSK atteint le seuil de
renouvellement (80 Gio) en 23 minutes environ, et sa limite (100 Gio) moins de
6 minutes plus tard. Ces durées sont deux fois plus courtes si les deux sens sont
pleins.

### 2.2 À fixer par le responsable

« Proposé » vient de la troisième revue, du 24 décembre 2026 : ce n'est pas une
décision, et rien n'est mesuré. « — » : attendre une première campagne. « Connu
aujourd'hui » donne ce que la conception impose déjà ; ce n'est ni une mesure ni un
engagement.

PERF-10 et PERF-18 se comptent **après** le constat de la panne. Ce que l'utilisateur
attend est plus long : la perte du tunnel n'est constatée qu'après PAR-06, et un échec
de connexion qu'après PAR-20 essais.

Ordre de décision proposé : PERF-12, puis PERF-10, PERF-09, PERF-17, PERF-13 et
PERF-14, PERF-05 et PERF-06, enfin le débit total, la mémoire et le processeur.

| ID | Grandeur à fixer | Proposé | Exigence | Connu aujourd'hui | À mesurer par |
| --- | --- | --- | --- | --- | --- |
| PERF-05 | nombre de postes enregistrés | — | SYS-11 | aucune limite dans le code | PERF-MET-04 |
| PERF-06 | nombre de tunnels actifs à la fois | — | SYS-06 | PAR-14 négociations simultanées ; tunnels non limités | PERF-MET-04 |
| PERF-08 | débit total minimal de la gateway | — | aucune | jamais mesuré | PERF-MET-02, puis essai sur cible |
| PERF-09 | temps maximal de connexion | ≤ 5 s, réseau sain | SYS-05 | une négociation est coupée à PAR-13 | essai sur cible |
| PERF-10 | temps maximal de reconnexion après coupure | ≤ 10 s après constat de la panne, réseau rétabli | SYS-05 | la perte n'est constatée qu'après PAR-06 | essai sur cible |
| PERF-11 | durée maximale d'un redémarrage de la gateway | ≤ 30 s, système démarré | SYS-26 | non mesurée ; les postes renégocient ensuite | essai sur cible |
| PERF-12 | délai maximal entre le retrait d'un poste et la coupure de son trafic | ≤ 1 s par l'API ; ≤ 3 s par le fichier | SYS-15, SRS-ADM-006 | par l'API : mis en file aussitôt ; par le fichier : relu toutes les PAR-49 | capture sur la gateway |
| PERF-13 | indisponibilité maximale pendant une mise à jour | ≤ 30 s, mise à jour applicative réussie | SYS-26 | non mesurée | essai sur cible |
| PERF-14 | durée maximale d'un retour à la version précédente | ≤ 120 s | SYS-26 | PAR-46 d'attente, puis un redémarrage | essai sur cible |
| PERF-15 | mémoire maximale de `heliosd` | — | aucune | jamais mesurée | PERF-MET-04 |
| PERF-16 | processeur de `heliosd`, au repos et en charge | — | aucune | un relevé isolé, §5 | PERF-MET-04 |
| PERF-17 | charge d'attaque à soutenir, et part des connexions légitimes qui doivent réussir | — | SYS-06 | PAR-14, PAR-15, PAR-16, PAR-57 | banc avec sources multiples |
| PERF-18 | délai maximal d'affichage d'une erreur dans Orion | ≤ 1 s après constat | SYS-30 | trois essais espacés de 11 s avant l'échec | essai sur poste |

La rétention du journal est déjà fixée : PAR-47 et PAR-48.

## 3. Limites par conception

Ces valeurs bornent le système. Ce ne sont pas des mesures.

| Grandeur | Limite | Origine |
| --- | --- | --- |
| négociations simultanées | PAR-14 | plafond du port public |
| négociations par poste | PAR-16 | quota par identité |
| connexions depuis une même adresse | PAR-15 | quota par source ; des postes derrière un même NAT le partagent |
| connexions tenues à la fois par une même adresse | PAR-57 | places par source, un quart de PAR-14 |
| tunnels montés | aucune fixée | la négociation se ferme après le commit |
| volume par clé | retrait à PAR-09, plafond PAR-56 | un renouvellement à PAR-12 de ce volume |
| fréquence de renouvellement à 1 Gbit/s soutenu | environ une toutes les 11 minutes | calcul : 80 Gio à 1 Gbit/s |
| surcoût du tunnel | 80 octets par paquet | valeur retenue par `aether::mtu` ; 60 mesurés en IPv4 |
| test de débit | 32 flux TCP et 32 sessions UDP | protection du service |

## 4. Méthodes

| ID | Mesure | Outil | Limite |
| --- | --- | --- | --- |
| PERF-MET-01 | débit et latence entre Orion et la gateway | test de débit intégré (ICD-06) | s'arrête sur la gateway : relais et NAT non mesurés |
| PERF-MET-02 | justesse du test de débit, coût du relais | `bash scripts/netns-bench.sh --throughput --release` | processeur partagé : seuls les écarts ont un sens |
| PERF-MET-03 | ce qui plafonne un tunnel réel | `scripts/tunnel_profile.py --gateway <hôte>` | le NAT de Hyper-V est dans le trajet |
| PERF-MET-04 | processeur, mémoire, latence de l'API | [guide de profilage](../development/profiling.md) | à jouer sur les machines cibles |
| PERF-MET-05 | PERF-01 à PERF-04 | VTP-12 | demande Windows et une gateway physique |
| PERF-MET-06 | taille des livrables | `scripts/binary-size.py` | borne : PAR-33 |
| PERF-MET-07 | débit utile d'un poste vers un serveur placé derrière la gateway | `iperf3`, serveur côté WAN de la gateway | mesure aussi le serveur et son lien : les qualifier d'abord sans tunnel |

Règles de mesure :

- binaires de production, jamais de débogage ;
- au moins cinq répétitions, en alternant référence et candidat ;
- noter version, matériel, noyau, nombre de postes, sens et durée ;
- donner médiane et 95ᵉ centile, pas une moyenne seule ;
- une mesure sous WSL2 ou en simulation n'est pas une mesure du produit.

## 5. Mesures consignées

| Date | Grandeur | Résultat | Conditions | Source |
| --- | --- | --- | --- | --- |
| non datée | taille maximale d'un paquet dans le tunnel, transport à 1280 | 1220 passe, 1221 échoue | IPv4, gateway de laboratoire | [TESTING](../testing/TESTING.md) |
| 1er octobre 2026 | processeur de `heliosd` | environ 0,13 % sur 15 s | gateway de l'exploitant, charge non précisée | [ECOCONCEPTION](../architecture/ECOCONCEPTION.md) |
| 24 octobre 2026 | renouvellement du PSK sous trafic, chemin sain | déclaré validé, **sans valeurs** | Orion sous WireGuard-NT, noyau Linux | [ROADMAP](../ROADMAP.md) V1 ; voir ECA-07 |

La troisième ligne ne permet pas de conclure PERF-01 à PERF-04 : les relevés
sont à retrouver ou à refaire.
