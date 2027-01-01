---
task: TLA-02
batch: B29
repo_sha: 0dffcb27
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-fra/prop-fra.yaml, git_blob_or_sha256: 4cdc8bf6c008f587a1baecf1525b8df7dcb24f0a}
  - {path: formal/properties/prop-schema/mutation-lot.yaml, git_blob_or_sha256: 9d2c0f05d27aa80b170c9ce5f8339b318983128e}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: 8c363a7ddb661dba57bbb6935e58f8a99b35e845}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: formal/models/tla/tla-02/Challenge.tla, git_blob_or_sha256: 95f356df637740d74427f43674847e6ca887e659}
  - {path: formal/models/tla/tla-02/check_challenge.py, git_blob_or_sha256: 75aabb9e410ad794306f00aad2c8a28e79f4f06c}
  - {path: formal/models/tla/replay_tla.py, git_blob_or_sha256: 952be066a5f3dd688ce6bc3c46deb5ab9f2ebac8}
tool:
  name: tlc
  version: "TLC2 2.19 (rev 5a47802) ; tla2tools.jar sha256 936a2620…0e88"
command: python3 -B formal/models/tla/tla-02/check_challenge.py
bounds: 3 connexions (2 vers la gateway 1, 1 vers la gateway 2), 2 requêtes signées, 1 redémarrage ; second passage à 4 connexions (2 par gateway), 1 requête, sans redémarrage ; 4 fils TLC ; TLC_JAVA_OPTS=-Xmx3g ; 3600 s par variante ; hôte WSL2
verdict: établie sous hypothèses
limits: un pair, deux gateways, aucun mode ni temps ; voir « Abstractions et limites »
reviewer: relecteur distinct, une passe sur a5725524 ; retouches non relues
artifacts: journaux non conservés ; la commande les régénère
---

# TLA-02 : négociations concurrentes

Auteur : producteur de B29 (Claude Sonnet 5.6).

[`Challenge.tla`](Challenge.tla) porte un pair admis, deux gateways et des
connexions concurrentes. Chaque connexion a au plus un challenge, une minuterie
libre, et un lecteur de trames : la première requête consomme le challenge, les
contrôles suivent, puis la réservation sous le verrou. Le pair, ou un
adversaire qui rejoue ses requêtes, signe tout challenge émis en désignant
n'importe quelle gateway.

## Ce qui est vérifié

Les variantes fidèles vérifient `TypeOK` et les quatorze invariants :
10 417 221 états distincts à 3 connexions, 12 999 003 à 4 connexions.

La colonne « nature » dit ce que vaut le résultat. « Contrôle direct » :
l'invariant tient par une garde du code que le modèle recopie. « Traitement
séquentiel » : il tient par l'ordre des pas d'un lecteur unique. Comme pour
`FRA-01-P02` plus bas, aucun de ces résultats ne va au-delà de la présence de
cette garde ou de cet ordre ; TLC vérifie qu'aucun entrelacement, rejeu ou
redémarrage exploré ne les contourne.

| Fiche | Nature | Contredit par | Retire ou change |
| --- | --- | --- | --- |
| `FRA-01-P04` | contrôle direct | `no_expiry_check` | l'échéance à la consommation |
| `FRA-01-P06` (*) | contrôle direct (un seul opérateur de refus) | `refusal_keeps_open` | la fermeture après refus |
| `FRA-02-P01` | traitement séquentiel | `nonatomic_consume` | la lecture unique et le retrait atomique |
| `FRA-02-P02` | deux défenses combinées | `nonatomic_no_slot`, `nonatomic_end_keeps_open` | voir ci-dessous |
| `FRA-02-P03` | contrôle direct | `global_table` | le challenge propre à la connexion |
| `FRA-02-P04` | contrôle direct | `no_target_check` | le contrôle de la gateway désignée |
| `FRA-02-P06` | traitement séquentiel | `consume_after_accept` | la consommation avant l'acceptation |
| `FRA-02-P08` | contrôle direct | `no_challenge_compare` | la comparaison du challenge présenté |
| `FRA-02-P09` | traitement séquentiel | `consume_at_reserve` | la consommation au rang 1 |

**`FRA-02-P02` sous lecture concurrente.** Elle tient encore
(`nonatomic_slot_keeps_P02`) par deux faits réunis : une seule réservation par
pair et par gateway, **et** toute fin de transaction ferme la connexion, donc
détruit le second traitement. Retirer l'un ou l'autre la contredit : la
réservation (`nonatomic_no_slot`), ou la fermeture, la première transaction
libérant le slot sans fermer (`nonatomic_end_keeps_open`).

**Vrais par la forme du modèle, non comptés comme résultats.** Le modèle
recopie ici la structure du code ; la mutation change cette structure.

| Fiche | Raison | Contredit par |
| --- | --- | --- |
| `FRA-01-P01` | le challenge est un compteur (`HYP-04`) | `cached_challenge` |
| `FRA-01-P02` | la consommation ne lit que l'état de la connexion | `global_table` |
| `FRA-01-P03` | un compteur par connexion (`challenge_requests`) refuse la seconde demande | `replace_challenge` |
| `FRA-01-P07` | la fermeture détruit l'état de la connexion | `survive_close` |
| `FRA-02-P05` | le redémarrage détruit les connexions | `persist_challenge` |

(*) `FRA-01-P06` est presque du même ordre que ce second tableau : tous les refus
passent par un seul opérateur qui ferme. Les branches du code ont été lues, non testées.

**Non-vacuité.** TLC atteint `FRA-01-E01`, `E02`, `E03`, `E04`, `E06` et
`FRA-02-E01` à `E05`. Ces témoins sont des formes affaiblies des énoncés : ils
retiennent les faits et une partie de leur ordre ; `E02` de `FRA-01` ne fixe pas
tout l'ordre des échéances, `E03` ne distingue pas les messages injectés, `E04`
ne modélise pas la connexion d'Orion ni son honnêteté (`FRA-01-E04` et
`FRA-02-E04`).

## Écarts avec les attendus des fiches

Aucune divergence entre le code et les propriétés n'a été trouvée dans ce
périmètre. Trois attendus de mutation ne se vérifient pas tels qu'écrits
(détail dans [B29](../../../governance/checkpoints/B29.md)) :

- `cached_challenge` contredit `FRA-01-P01` et rend `FRA-01-E01`
  inatteignable (`cached_challenge_loses_E01`), alors que la fiche attend
  qu'il reste atteint ;
- `MUT-01` pris à la lettre (ne plus retirer le challenge) ne contredit rien
  (`removal_dropped_alone_is_inert`) : une connexion ne lit qu'une requête ;
- avec lecture concurrente, `FRA-02-P01` tombe, comme la fiche l'attend, mais
  `FRA-02-P02` tient encore tant que restent la réservation unique et la
  fermeture à la fin de toute transaction : la fiche demande une précision, non
  un renversement.

## Abstractions et limites

- Un seul pair : les quantifications sur `p, p'` de `FRA-02-P02` et `P03` ne sont
  pas couvertes, ni le liage mTLS du pair.
- La cible signée (clé WireGuard, `server_name`, empreinte PQ) est un
  identifiant de gateway. La trace de rotation de `FRA-02-P04` (feuille PQ
  suivante ou périmée) n'est pas modélisée ; la trace relais n'est que le fait
  de désigner l'autre gateway.
- Des contrôles de rang 2 à 15, seuls la cible, la signature, la réservation et
  la confirmation sont représentés ; `FRA-02-P09` n'est établi que pour eux.
- Aucun mode : les témoins « une trace par mode » ne sont pas couverts. Ni
  horodatage, ni cache anti-rejeu, ni admission, ni plancher.
- Le temps n'existe pas : l'échéance est un événement libre. `FRA-01-P05`,
  `P08`, `E05` relèvent de TIM-01 ; `FRA-02-P07` de TAM ; `FRA-03` et `FRA-04`
  ne sont pas de ce lot.
- `FRA-02-P05` et `FRA-01-P01` avec deux connexions par gateway : le
  redémarrage n'est exploré qu'à 3 connexions.
- La propriété du slot n'est pas revérifiée ici (TLA-01) ; le commit est une
  fin de transaction sans contrôle.
- Le slot est libéré dans le même pas que la fermeture : ni rollback retardé ni
  repos après rollback.
- Pendant l'attente de confirmation, la seule trame fautive essayée est une
  seconde requête.
- Bornes : celles de l'en-tête ; rien au-delà. Interblocage non contrôlé,
  aucune équité, sûreté et atteignabilité seulement.
- La correspondance Rust est une lecture ; aucun test n'a été exécuté.
