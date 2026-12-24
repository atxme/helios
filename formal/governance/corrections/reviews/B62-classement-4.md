# B62 : relecture du classement de D-96, D-98 et D-100 à D-102

Date : 2026-12-24. Classement proposé par Fable, relu par un agent distinct en
lecture seule sur `main` `2695fb53` (rien compilé ni exécuté). Source de la
fiche D-103.

| Fiche | Verdict | Disposition retenue |
|---|---|---|
| D-96 | reclassée : un verrou de fichier ferme la course | `code` (et non `escalade`) |
| D-98 | confirmé, plus étroit pour la CLI | `code` (et non `escalade`) |
| D-100 | confirmé, (1) plus large | `code` |
| D-101 | confirmé, plus large | `code` |
| D-102 | confirmé | `contrat` |

Ordre conseillé : D-96 et D-98 ensemble (avec D-103), puis D-101, puis D-100
(après D-89, qui touche `tools/helios`) ; D-102 est indépendante.

## Conditions et corrections

- **D-98 et D-96.** Les écrivains de la table scellée sont la CLI
  (`heliosd/src/commands/peer.rs`), l'adoption (`static_psk.rs`), la rotation
  (`gateway_key.rs`) et la purge (`orchestrator/commands.rs`) ; les trois
  derniers vivent dans un seul démon, seule la CLI concourt, et seulement avec
  une identité en clair. Correction locale sûre : un verrou consultatif
  (`flock`) sur un fichier voisin, autour de chaque lecture-modification-
  écriture. Ni format, ni propriétaire des fichiers, ni garantie ne changent :
  ce n'est pas une escalade. Conditions : fichier de verrou en 0600, sans
  suivre de lien, jamais supprimé ni renommé ; attente bornée (une CLI
  suspendue ne fige pas l'orchestrateur) ; verrou non réentrant (`rotate`
  appelle `load` et `store`) ; la révocation dans `network.toml` n'attend
  jamais le verrou de la table ; une purge en échec reste dans `unpurged` ;
  la rotation est refusée si le verrou manque ; la purge de la CLI reste
  (§11.1). Le même mécanisme vaut pour `network.toml` : écritures de
  `aether/src/config.rs`, `migrate_legacy_classic_floor`, `strip_from_file`,
  `ipv6_prefix.rs`, l'API, et `peer add`, dont le chargement passe sous le
  verrou.
- **Limite qui reste chez le responsable (D-81, question 14).** L'API écrit
  la copie `running` et peut écraser un retrait fait par la CLI que le démon
  n'a pas encore relu ; le verrou ne ferme ni ce cas, ni deux requêtes API
  concurrentes, ni l'édition à la main.
- **D-103 (oublis de D-98, un seul écrivain).** Une table vidée n'est pas
  ré-enveloppée par la rotation et devient indéchiffrable ; `init-identity
  --rotate` remplace l'identité sans ré-envelopper la table ; un échec entre
  la table ré-enveloppée et l'identité enregistrée les désaccorde. À corriger
  dans la même branche. La réparation d'une table illisible reste à
  documenter, après essai.
- **D-100.** (1) La CLI ne connaît pas la configuration courante du démon :
  elle compare ce qu'elle peut lire (adresse portée par l'interface) et rejoue
  la vérification de politique du pare-feu, qui refuse aussi tout le fichier ;
  dans le doute elle sort en code non nul avec « effet non confirmé ». Ne pas
  appliquer les seuls retraits malgré un refus à chaud, ne pas faire passer la
  révocation par le démon. (2) `tools/helios` réutilise son décodage d'erreur
  existant ; même défaut dans `api_post` et `api_status`.
- **D-101.** Règle : ne jamais citer une `public_key` refusée (un PSK ou une
  clé privée en ont la forme) ; désigner l'entrée par sa position, plus le nom
  s'il est court et fait de `[A-Za-z0-9._-]` ; citer les valeurs typées et les
  chaînes qui passent leur grammaire, sinon le nom du champ et la longueur ;
  le nom et la clé d'un pair accepté restent dans les journaux. Oublis : noms
  hérités avant validation, désérialiseurs d'adresse IPv6 (repris par le rejet
  axum), `local_services`, corps non validés de l'API dont celui qui porte la
  clé privée de la gateway, en-tête d'import d'Orion. Garder les codes HTTP,
  la ligne et la colonne ; essais avec un secret témoin dans chaque champ.
- **D-102.** Aligner le §11.3 (lignes 1989-1992) sur le §13 : « la redemande
  une fois ». Ne pas promettre la réussite ; garder l'exception de l'arrêt
  sans runtime ; ne pas toucher au §13.

## Non vérifié

Aucun essai ni course reproduite ; comportement de `flock` sous systemd ;
messages du compilateur de pare-feu, qui peuvent citer des valeurs ;
`ADRESSAGE-IPV6.md` §5.4 non relu.
