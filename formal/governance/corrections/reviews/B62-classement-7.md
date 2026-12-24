# B62 : relecture du classement de D-117 à D-122 et de D-124 à D-129

Date : 2026-12-24. Classement proposé par Fable, relu par un agent distinct en lecture seule sur `main` `a7041291` (rien compilé ni
exécuté). Chemins sous `crates/`. `defguard_wireguard_rs` 0.12.6 et `netlink-packet-wireguard` 0.5.1 lus dans le registre du conteneur.

| Fiche | Classement proposé | Verdict | Disposition retenue (gravité) |
|---|---|---|---|
| D-117 | `code` | confirmé avec conditions | `code` (moyenne) |
| D-118 | `code` | confirmé avec conditions | `code` (moyenne pour (1), faible sinon) |
| D-119 | `code` ou à clore | confirmé avec conditions | `code` (faible), avec D-111 |
| D-120 | `code` (1), `escalade` (2) | à reclasser | `code` pour (1) et (2) (moyenne) |
| D-121 | `code` | confirmé avec conditions | `code` (moyenne, moyenne, faible) |
| D-122 | `code` | à reclasser : constat en partie faux | `code`, niveau `trace` seul (faible) |
| D-124 | `code` ou `escalade` | à reclasser | `code+contrat` (1)(2), `escalade` (3) (moyenne à haute) |
| D-125 | `code` | confirmé avec conditions | `code+contrat` ; correction proposée à changer (élevée) |
| D-126 | `escalade` (1), `code` (2) | confirmé avec conditions | `escalade` (1), `code+contrat` (2) (moyenne) |
| D-127 | `escalade` ou `code` | confirmé avec conditions | `code`, sans escalade (moyenne) |
| D-128 | à classer | confirmé avec conditions | `code`, sans changement sur le fil (moyenne à haute) |
| D-129 | `code` | à reclasser | `contrat` + essai seul (faible) |

## Conditions et corrections

- **D-117.** Confirmé (`heliosd/src/orchestrator/observation.rs:61`, aussi `:248`, `helios-api/src/routes/status.rs:88`, `heliosd/src/key_negotiation/transaction.rs:1257` ; doublons
  `aether/src/config.rs:1667`). Plus large : le registre est indexé par le texte (`helios-provisioning/src/certificates.rs:303`), donc un pair écrit en hexadécimal échappe à
  `contradicts_pins` et au refus du repli sur les épingles (par lecture, atteignable ou non : à essayer). Correction : forme base64 canonique à la désérialisation du pair (fichier et API),
  sans refuser l'hexadécimal (refus = compatibilité). Conditions : les retraits comparent le TOML brut (`config.rs:467`, `:1378`) et doivent canoniser, sinon la révocation n'ôte plus le pair
  ; table des PSK scellée relue avec la même forme, sinon un pair est posé sans PSK. Deux écritures d'une même clé feront refuser le fichier : à dire au responsable.
- **D-118.** (1) Confirmé et pire : avec TPM, `identity_context` échoue et `heliosd/src/gateway_key.rs:481-484` rend une identité **absente**, pas seulement non scellée. (2) Confirmé par
  lecture (`config.rs:1988` juge la valeur rognée, `data_plane.rs:50` passe la valeur brute). (3) Confirmé (`helios-api/src/key_negotiation.rs:213`) ; journaliser catégorie et position
  seules. (4) Veilleur **corrigé** par D-107 (`orchestrator/reload.rs:155-171`). Reste `POST /api/network` : un corps avec `wg_private_key` remplace l'identité en mémoire sans la sceller
  (`config.rs:1578` ne remplit que si vide). Faire comme le veilleur, dans l'orchestrateur : identité en cours non vide conservée, avertissement ; `POST /api/gateway/wireguard-key` reste la
  voie de rotation, le premier provisionnement reste possible. (5) Par lecture : `static_psk.rs:639` rend la valeur de la table sans la juger. Ne jamais poser le pair sans PSK : clé de
  blocage comme `Withholding`, journal nommant le pair.
- **D-119.** Confirmé par lecture (`orion-core/src/net_pin.rs` : rien hors Windows ; `backend/wireguard.rs:678-689` sans endpoint ; marque sur la seule socket WireGuard). La limite est
  écrite au §12.2 et échoue fermé, mais la seule issue est de déconnecter, donc de sortir en clair. Correction : marquer la seule socket de négociation publique (`SO_MARK`, marque lue sur
  l'interface) ; jamais la socket de renouvellement. Concevoir avec D-111 (SDD-MEC-19) ; essai réseau réel exigé.
- **D-120.** (1) Confirmé (`backend/controller.rs:876-881`, `:900`). Exiger en plus que le PSK du reçu ne soit pas marqué remplacé ; une restauration réussie ou partielle remet la marque à
  faux (`slot_renewal.rs`, `RestorePrevious`), l'exception de SRS-PSK-059 reste donc servie. Couvrir aussi un `up` qui échoue après pose partielle. (2) Confirmé (`controller.rs:1253-1263`).
  Pas d'escalade : §13 étape 9 et SRS-PSK-059 sont clairs, §11.5 dit déjà « négociation échouée ». Le reçu repointé reste (libération, échéance) mais ne vaut pas preuve pour `up`. Coût à
  écrire : depuis `Failed`, ni renouvellement ni §12.5 ne partent. Le renouvellement dans le tunnel (`Unconfirmed`, état déjà `up`) ne change pas.
- **D-121.** (1) Confirmé par lecture : la branche (`Up`, silence) ignore `negotiating` (`controller.rs:915-926`). Ne pas lancer §12.5 tant qu'une négociation court ; lire le drapeau avant
  le handshake **et** après ; la restauration (tâche lancée depuis `Drop`) doit tenir la garde jusqu'à un handshake ou un délai borné, sinon la course revient. (2) Confirmé
  (`controller.rs:870-874`). `!negotiating` ne suffit pas (le handshake du candidat reste frais après l'échec) : rendre le budget seulement si l'état est `Up` et aucune négociation ne court
  ; avec D-120. (3) Confirmé (`connect` déplace le reçu vers `to_release`). Retirer le PSK du pilote seulement **après** l'échec sans pose de la nouvelle négociation : avant, Linux perdrait
  le chemin de négociation (D-119). D-111 peut rendre ce point sans objet.
- **D-122.** **Faux pour `debug!` et `info!`** : `Peer` et `Host` ont un `Debug` manuel qui omet PSK et clé privée (`defguard` `peer.rs:33`, `host.rs`). **Vrai à `trace`** sous Linux,
  gateway et Orion : `netlink.rs:195` écrit les réponses netlink brutes, dont `PrivateKey` et `PresharedKey` des lectures d'interface. Correction : plafonner la seule cible
  `defguard_wireguard_rs::netlink` à `debug`, par un filtre global distinct de `EnvFilter` (que `RUST_LOG` ne doit pas lever), dans `heliosd/src/main.rs:596`,
  `apps/orion/src-tauri/src/main.rs:649` et `headless.rs:138`. Les autres journaux ne changent pas ; les événements viennent du pont `log`, l'essai doit le traverser. Réécrire la fiche.
- **D-124.** Confirmé (`orion-core/src/certificates.rs:486-500`, limites écrites dans le code ; `astra/src/distribution.rs:305-319`). **« Ne resservir que la dernière » est à écarter** :
  elle crée le cas (3) pour qui n'a jamais vu l'époque 1. (1)(2) Orion : objet **identique** déjà au registre local, d'époque inférieure ou égale : sans effet, sans rejeter le lot (le §4.2
  dit « rollback » : une phrase à amender, rien n'est affaibli). Astra : ne pas offrir une révocation dont `ca_epoch` n'est pas celui de la requête signée, invérifiable. Vérifier que le
  registre garde l'empreinte après application. (3) **Escalade** : « une révocation signée dont l'époque dépasse `current + 1` peut-elle être appliquée (ROTATION §4.2 refuse le saut), au
  prix de ne jamais apprendre les empreintes intermédiaires ? » Purge puis `GenerationConflict` : limite à écrire.
- **D-125.** (1) Confirmé (`helios-api/src/routes/network.rs:475-520`). **La correction proposée n'est pas sûre** : l'époque avance aussi à un changement d'identité (`commands.rs`,
  `retired.extend(reidentified)`) et pour un retrait suivi d'une réadmission ; des pairs admis seraient écartés, sans nouvelle publication. Plus sûr, côté API seul : quand le fichier n'est
  pas applicable, publier la configuration courante **restreinte aux clés que le TOML déclare encore** (lecture du document brut, l'ajout est impossible). Même filtre pour la réécriture d'un
  fichier illisible (`persist_over`, qui y remet le premier pair). (2) Confirmé (`commands.rs`, échec de `commit_policy` : `return Ok(())`) : appliquer les **retraits** au plan de données
  même si le pare-feu échoue ; attendre l'orchestrateur avant le 200 changerait l'architecture. (3) Confirmé : chercher le nom dans le fichier avant le 404. (4) Confirmé
  (`reload.rs:125-135`) : corriger le §11.2 ; par lecture, cette lecture sans verrou peut aussi publier après une révocation un fichier d'avant elle, à essayer dans le même lot. Correction à
  coordonner (D-81).
- **D-126.** (1) Confirmé (`network.rs:207-240`, limite écrite au §11.2). **Question** : « `GET /api/network` rend-il un jeton de version que `POST` exige (une requête sans jeton est refusée
  : changement de compatibilité de l'API), ou la limite reste-t-elle ? » (2) Confirmé : `declares_the_same_as` écrase `wan_ifaces`. Ne refuser (409) que si la liste courante diffère de celle
  de `EditBasis` ; `refuse_unapplied_file` inchangé (`auto`) ; préciser le §11.2. Ne ferme pas un corps préparé avant l'arrivée de la requête, qui relève de (1).
- **D-127.** (1) Confirmé (`commands.rs:72-91` ne voit que les pairs présents). Le §11.1 est clair : contrôler aussi les pairs **ajoutés**, et ne pas les poser ; ne pas révoquer la fiche au
  retrait (irréversible, hors de la décision). Conditions : admission en file exemptée, et `peer add` doit l'écrire **avant** `network.toml` (`heliosd/src/commands/peer.rs`, l'inverse
  aujourd'hui : un pair neuf serait refusé) ; après « révoquer, retirer, admettre », la réadmission passe. Le chargement au démarrage ne contrôle rien : à couvrir ou à écrire. (2) Confirmé,
  comportement déjà dit au §11.2 : journal et 409 doivent nommer le pair et demander de rétablir les épingles ; ne pas laisser l'API écraser le fichier. (3) Doublons : revalider après
  `keep_running_pins`, écarter le pair ajouté en conflit sans bloquer les retraits ; commentaire de `certificates/admission.rs:95` faux, confirmé. Avertissement D-66 non vérifié. Coordonner
  (D-78).
- **D-128.** Confirmé (`heliosd/src/certificates/mod.rs:189`, `trust_update.rs:165-173`). La requête n'a pas à changer : la gateway tient `gateway.revocation_epoch` ; s'il est non nul,
  interroger Astra même pour un poste à jour. « Rien à donner » doit alors rendre « à jour » et non `503` ; Astra injoignable reste `Unavailable`. **Après D-124**, sinon la révocation
  resservie rejette des lots. Coût : un relais par sondage, à borner.
- **D-129.** Le mécanisme cité est inexact : `fill_missing` ne sert qu'au démarrage ; après un retrait **appliqué**, le rajout ne reprend rien. Restent le retrait et le rajout en une
  publication (limite déjà écrite au §11.1, indétectable) et la fenêtre de démarrage, que l'essai de `static_psk.rs:1158-1215` garde volontairement. Retirer le PSK poserait le pair sans lui,
  donc moins sûr : `contrat` (étendre la limite au démarrage). Essai à ajouter : un 409 de D-81 ne marque aucun PSK (`helios-api/src/routes/network.rs:479-481` : refus avant
  `hold_file_psks`, confirmé par lecture).

## Ordre de correction recommandé

1. D-125, puis D-127 et D-126 (2) : `network.rs`, `commands.rs`, avec le responsable ; poser maintenant les questions D-126 (1) et D-124 (3).
2. D-120 avec D-121 : `orion-core/src/backend/controller.rs`, `slot_renewal.rs`.
3. D-124 (1)(2), puis D-128 : rotation (Orion, Astra, gateway).
4. D-117 avec D-118 : `aether/src/config.rs`, `gateway_key.rs`, `static_psk.rs`.
5. D-122, D-129 ; D-119 avec D-111.

## Non vérifié

Aucun essai ni course reproduite, y compris ceux des relectures d'origine ; contournement du registre par une clé hexadécimale ; lecture sans verrou du veilleur face à une
révocation ; contenu des erreurs netlink (écho possible de la requête) ; Orion sous macOS (`WGApi<Userspace>`) ; Linux et Windows sur réseau réel ; avertissement D-66.
