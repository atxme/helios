# PERF — Performances

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document réunit
les objectifs, les limites fixées par conception, les méthodes et les mesures.

## 1. État

**Aucune mesure de débit, de latence ou de charge du produit n'est consignée
dans le dépôt.** Les outils existent (§4) ; les campagnes restent à jouer et à
consigner au §5. Aucun chiffre de débit ne doit être annoncé d'ici là.

## 2. Objectifs connus

Les seuls seuils fixés portent sur le renouvellement du PSK sous trafic. Source :
[V5 §12.3](../specification/NEGOCIATION-DE-CLE-V5.md#123-politique-de-renouvellement).

| ID | Grandeur | Seuil |
| --- | --- | --- |
| PERF-01 | handshake après réinitialisation de la session | moins de 5 s, sur les deux extrémités |
| PERF-02 | interruption du trafic applicatif | moins de 1 s |
| PERF-03 | connexions TCP rompues | aucune |
| PERF-04 | renouvellements consécutifs réussis | 20 sur 20 |

À fixer par le responsable, faute de quoi rien ne peut être déclaré conforme :
débit minimal par poste, débit total, nombre de postes, durée de connexion,
processeur et mémoire de la gateway au repos.

## 3. Limites par conception

Ces valeurs bornent le système. Ce ne sont pas des mesures.

| Grandeur | Limite | Origine |
| --- | --- | --- |
| négociations simultanées | PAR-14 | plafond du port public |
| négociations par poste | PAR-16 | quota par identité |
| connexions depuis une même adresse | PAR-15 | quota par source ; des postes derrière un même NAT le partagent |
| tunnels montés | aucune fixée | la négociation se ferme après le commit |
| volume par clé | PAR-09 | un renouvellement à PAR-12 de ce volume |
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
