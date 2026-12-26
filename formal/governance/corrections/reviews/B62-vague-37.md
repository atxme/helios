# B62, vague 37 : relecture de la correction du responsable pour D-111, vérification de D-119

- Objet : commit `2c37d35b` (« hold the traffic during a connection and give it
  back on failure »), fusion `4f446fe8`, Orion 7.11.8, fait par le responsable
  sur `main`, hors de la campagne.
- Relecteur : agent distinct de l'auteur (relecteur Orion de la campagne), le
  2026-12-26. Consigné par Fable (Claude Fable 5.2).
- Méthode : **par lecture**, sans `cargo`. Une expérience `ip` sur interfaces
  factices dans un espace de noms réseau jetable. Rien n'a été exécuté avec le
  vrai pilote WireGuard, ni sous Windows (non compilable ici).

## Verdict

- D-111 : corrigée **en partie**. Les chemins d'échec, d'épuisement,
  d'annulation, de réparation, d'interface disparue et d'arrêt sont conformes à
  la décision du responsable, par lecture.
- D-119 : corrigée pour la marque (lue après le routage, posée sur chaque
  socket QUIC hors tunnel avant tout envoi). Deux restes.

## Constats

| N° | Gravité | Constat | Fiche |
| --- | --- | --- | --- |
| I1 | importante | Sous Linux, chaque nouvelle pose sur l'adaptateur retenu vide d'abord ses adresses (`backend/wireguard.rs:1224`, `configure_interface`) ; le noyau retire alors les routes IPv4 du tunnel jusqu'à `configure_peer_routing`, et le trafic sort par l'interface physique. Reproduit sur interfaces factices (`ip addr flush`, puis `ip route get`), **pas** avec le vrai pilote. Vaut pour la retenue puis la pose du PSK, les essais 2 et 3, et le renouvellement par port public (antérieur à `2c37d35b`). | D-190 |
| I2 | mineure | `negotiation.rs:670-671` : le nom de la gateway est résolu avant la retenue. Écrit au SDD, pas au contrat. | D-191 |
| I3 | mineure | Changement de profil : les routes de l'ancien profil sont remplacées à la retenue, avant la négociation ; un préfixe propre à l'ancien profil sort hors tunnel. `SDD.md:815` dit que l'ancien tunnel reste jusqu'au montage. | D-191 |
| I4 | mineure, antérieure, non essayée | Plantage d'Orion sous Linux : l'interface du noyau et ses règles survivent, le poste reste coupé ; `ADR-001:213` et `SDD.md:817` disent l'inverse. | D-191 |
| C1 | contrat | `NEGOCIATION-DE-CLE-V5.md:2262-2263` (« pas de fuite » pendant les essais) : faux avec I1 et I2. `:2497` (« Orion y pose d'abord un pair sous une clé aléatoire ») : faux pour la reconnexion en `classic` et pour un profil déjà capté. | D-191 |
| R1 | à établir | D-119 : réparation en tunnel complet avec une gateway nommée, la résolution du nom passe par le tunnel mort (antérieur). Tunnel complet écrit sans `/0` : aucune marque. | D-192 |

## Essais

Les essais ajoutés portent surtout sur `orion-core` avec le backend d'essai
(ordre des appels et état, aucune route). Un seul passe par `orion-engine`
(chemin classique). Le seul essai sur pilote est `#[ignore]` et n'observe
qu'entre les appels : il ne voit pas I1. Aucun essai d'annulation pendant la
retenue.

## Non vérifié

Windows ; I1 avec le vrai pilote ; panique de la tâche de connexion ;
changement de réseau ; tout essai sur un réseau réel.
