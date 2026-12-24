# B62 : relecture du classement de D-104, D-105, D-107 et D-108

Date : 2026-12-24. Classement proposé par Fable, relu par un agent distinct en
lecture seule sur `main` `6a45cdee` (rien compilé ni exécuté). Source de la
fiche D-109.

| Fiche | Verdict | Disposition retenue |
|---|---|---|
| D-104 | confirmé | `code` |
| D-105 | en partie inexact, très faible | `contrat` (et non `code`) |
| D-107 | confirmé, (3) plus grave | `code` |
| D-108 | confirmé, effet plus large | `code` |

Ordre conseillé : D-104 et D-105 en parallèle de `fix/formal-D-101` ; D-108
après sa fusion ; D-107 après D-108.

## Conditions et corrections

- **D-104.** Appliquer la seule échéance de 100 % avant le test d'état, pour
  tout reçu ; renouvellement, relecture d'identité et reprises restent
  réservés à `Up`. Ne toucher ni l'adaptateur, ni la copie du pilote, ni
  l'état ; pas de `release`. Essais en `Connecting` et `Failed`. L'attente
  entre tentatives passe par `Clocks`, sans jamais retarder l'expiration.
- **D-105.** Le recul de l'horodatage est bien vu comme un changement
  (`heliosd/src/orchestrator/observation.rs`), mais daté à l'horloge murale
  seule ; l'effet est du côté fermé. La correction de code proposée par le
  relecteur repose sur une propriété du noyau (une date non nulle n'est écrite
  qu'à la fin d'un vrai handshake ; un pair retiré puis remis repart à zéro)
  qui n'est pas vérifiée ici : Fable retient `contrat`, dire la limite au
  §12.4, et laisse le code tel qu'il est. La preuve du commit (`after >
  before`) n'est pas touchée.
- **D-107.** (1) Booléen « table non lue » et état bloqué par pair dans l'API
  d'administration, sans chemin ni texte d'erreur, affichés par la console ;
  messages de `withhold_unkeyed` en anglais ; le journal ne dit plus
  « classic » pour un pair bloqué. (2) Ne pas effacer la valeur du fichier :
  la marquer « déjà tenue » quand l'API fournit un PSK, pour que la relecture
  l'écarte. (3) Le veilleur prend son empreinte après le chargement et
  l'adoption : un retrait fait entre-temps n'est jamais relu et le pair reste
  actif en mémoire ; prendre l'empreinte avant le chargement initial et relire
  le fichier sous le verrou de la table avant d'y insérer, sans tenir les deux
  verrous. (4) Les scripts tournent démon en marche : `flock` sur
  `network.toml.lock`, de la lecture au renommage, attente bornée.
- **D-108.** (1) Durcir `validate()` est plus sûr : les backends valident tous
  les pairs avant toute pose, donc aucune gateway qui fonctionne n'a une telle
  clé ; aujourd'hui le démon s'arrête au rechargement et ne redémarre plus.
  Accepter exactement ce que les backends acceptent ; `wg_private_key` vide
  reste valide ; `peer remove` doit pouvoir retirer l'entrée fautive.
  (2) `400` est le contrat déjà écrit de la route : correction. (3) Aussi
  `certificates/trust_update.rs` et `operator_relay.rs`.
- **D-109 (nouvelle).** `poll_handshake` d'Orion tiendrait pour frais un
  handshake daté dans le futur, sans borne.

## Non vérifié

Aucun essai ni course reproduite ; formats acceptés par la crate WireGuard ;
comportement de `last_handshake` dans le noyau (de mémoire) ; `flock(1)` sur
la cible ; effet d'un refus au démarrage sur le retour arrière de
`helios-update`.
