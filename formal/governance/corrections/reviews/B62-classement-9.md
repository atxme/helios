# B62 : relecture du classement de D-140 à D-144

Date : 2026-12-25. Fiches `a_classer`, relues en lecture seule sur `main` `01ce5f1f` (rien compilé ni exécuté : « confirmé » veut dire confirmé par lecture). Chemins sous
`crates/`. NEG = `docs/specification/NEGOCIATION-DE-CLE-V5.md`, ROT = `docs/specification/ROTATION-CERTIFICATS.md`.

| Fiche | Verdict sur le constat | Disposition retenue | Gravité |
|---|---|---|---|
| D-140 | confirmé ; vaut aussi pour `POST /api/peers` | `code` | élevée (conditions étroites) |
| D-141 | confirmé | `code+contrat` | faible |
| D-142 | confirmé | `code+contrat` | élevée |
| D-143 | confirmé ; manque plus large | `escalade` (chantier) | faible ; moyenne si clé compromise |
| D-144 | partiellement exact : le journal avertit déjà | `code` | faible |

## D-140
- **Chemin.** `persist_over` (`helios-api/src/routes/network.rs:377-389`) appelle `save_redacted`, qui écrit `wg_private_key` vide. L'atteignent `POST /api/network` (`network.rs:303`), l'admission
  par `POST /api/peers` (`routes/peers.rs:209`) et la révocation seulement si le fichier manque ou n'est pas du TOML (`network.rs:550`). `peer remove`, `peer add` et l'adoption des PSK gardent la clé.
- **Gateways touchées** : identité en clair que le coffre n'a pas prise (`heliosd/src/gateway_key.rs:469-506`) : TPM désactivé, contourné (`enforce=false`), scellement échoué, coffre
  illisible avec repli sur le fichier. **`--dev` n'est pas touché** (`save_for_development`). Coffre scellé sain : l'effacement est voulu.
- **Démarrage suivant** : aucune identité régénérée ; `do_connect` échoue (`orchestrator/mod.rs:283`, `data_plane.rs:548-556`), le démon sort, kill-switch tenu. Le conseil du journal
  (`POST /api/gateway/wireguard-key`) est alors inapplicable. Sans copie de la clé, identité perdue (pas de séquestre sans scellement) et tous les profils à refaire.
- **Correction la plus sûre.** Identité non scellée : réécrire **la valeur que le fichier porte**, telle quelle, comme pour les PSK conservés ; identité scellée : expurger comme aujourd'hui.
  Conditions : `resolve` doit dire si le coffre tient la clé (un `PlaintextConfig` scellé au même démarrage s'expurge) ; ne jamais écrire la valeur en mémoire quand le fichier n'en porte
  pas ; ne pas comparer à l'identité en service (l'opérateur sans TPM édite le fichier puis redémarre). Fichier illisible et identité non scellée : réécrire l'identité prise de ce fichier.
- **Pièges.** `save_preserving_legacy_identity` écrit la clé **en mémoire** : sur une gateway scellée, elle la mettrait en clair. Refuser la mutation bloquerait une gateway sans TPM (et jamais une
  révocation) ; « sceller d'abord » y est impossible. NEG §11 (« sans identité scellée, la clé du fichier est prise au redémarrage ») est clair : pas de question au responsable.
- **Essais** : route en mode réel, non scellée (clé conservée), scellée (clé vide), fichier sans clé (rien d'ajouté) ; admission par `POST /api/peers`.

## D-142
- **Chemin.** `trust_asked` est levé une fois par `start_connection` (`orion-engine/src/service/connection.rs:119`, `:185-191`) ; ni `Failed` puis `Up`, ni §12.5, ni le renouvellement ne le
  rabaissent ; `report_trust_refresh` journalise l'échec sans réessai (`service/certificates.rs:56-90`).
- **Période proposée : 6 h**, avec gigue, après l'appel de connexion. La préparation vaut 7 jours par défaut mais **1 au minimum** (`astra-operator/src/operations/rotation.rs:72-78`) :
  6 h laissent environ quatre essais, 12 h un ou deux. Coût : quatre relais par jour et par poste, loin de la borne de trois par minute (`heliosd/src/certificates/service.rs:16-20`).
- **Échec ou `503`** : reprises à 5, 15 puis 60 min, puis la période ; jamais sous la minute, jamais en boucle serrée (un poste qui a manqué une rotation reçoit `503` pour toujours) ; un seul
  avertissement visible par épisode.
- **Sans changement sur le fil** : oui, même route, nouveau `request_id` ; les fragments en file ne coûtent pas de relais.
- **Pièges.** Le magasin de confiance est lu puis réécrit (`orion-core/src/trust_update.rs:385-405`) sans verrou commun trouvé : un sondage périodique peut écraser un renouvellement en cours ;
  un seul verrou pour tous ses écrivains. Tâche annulée à `Down`/`Failed` et au changement de profil ; rien hors `Up` ; comparer l'heure murale (veille du poste). Écrire la période au §8.1.1.

## D-143
- **Promis** : ROT §9.6 (transition à trois signatures et remplacement d'urgence), ordre de campagne §11, et §12.1 les déclare **obligatoires**. Le §12.5 ne les reporte pas.
- **Présent** : types et signatures (`aether`), application par Orion (`orion-core/src/certificates.rs:363-385`), révocation au registre.
- **Manque** : aucun producteur (`astra-operator`) ; `accept_transitions` refuse l'objet, `transition_window` ne le retient pas (`astra/src/registry/transitions.rs:565-575`) ; `select_objects`
  n'a pas de branche ; Astra n'a ni deuxième clé ni bascule ; aucune installation côté gateway, dont l'époque ne bouge jamais.
- **Chantier, pas défaut.** L'urgence demande en plus une conception : le manifeste est vérifié sous la clé de service épinglée (`certificates.rs:291`), donc ici sous la clé compromise, et le
  document hors ligne n'est pas branché dans Orion.
- **Question** : « La rotation et le remplacement d'urgence de la clé de service sont-ils à construire (opérateur, Astra, gateway, Orion, avec une livraison d'urgence à concevoir), ou à
  reporter explicitement au §12.5 en écrivant qu'une clé compromise impose un ré-enrôlement ? »

## D-141 et D-144
- **D-141.** `fill_missing` pose une clé de blocage (`heliosd/src/static_psk.rs:650`), mais `psk_blocked` n'est calculé que si la table n'est pas lue (`routes/status.rs:104-112`) : le pair paraît
  pourvu. Publier du démon à l'API l'ensemble des pairs bloqués, retiré dès qu'un PSK est posé ; jamais la clé ni la valeur. Amender NEG §11.1 (« absents sinon »). Pas de lot propre : avec D-140.
- **D-144.** La gateway avertit déjà à l'installation tardive, par l'API (`certificates/gateway_identity.rs:198-206`) et en ligne de commande (`commands/trust.rs:160-172`). Il manque l'avis à
  l'opérateur dans Orion : `install` (`rotation.rs:1079-1085`) ne compare pas `activation_at` à l'heure. Avertir là, avant et après l'envoi, sans champ nouveau dans la réponse ; ne jamais
  refuser l'installation (ROT §9.2 l'exige). Petit ; avec D-142.

## Questions au responsable
1. D-143 : la question ci-dessus. Aucune autre.

## Ordre de correction recommandé
1. D-140 (perte d'identité sur un geste courant), avec D-141 en commit séparé (mêmes `helios-api` et `heliosd`).
2. D-142, puis D-144 dans le même lot Orion.
3. D-143 : poser la question maintenant ; rien à coder avant la réponse (au minimum, inscrire le report au contrat).

## Non vérifié
Aucun essai ni redémarrage ; combien de gateways tournent sans TPM ; autre verrou sur le magasin de confiance d'Orion hors des fichiers lus ; comportement d'Orion au réveil d'un poste ;
affichage du `409` ou de l'avertissement dans les interfaces.
