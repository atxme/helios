# Renouvellement du PSK sur un lien à MTU étroite

Statut : **conception**, 6 décembre 2026. Amende la spécification v5 (§7.6,
§12.3) et l'ADR-005 (amendement du 9 octobre 2026).

## 1. Intention

Le renouvellement automatique du PSK `ml_kem` à 80 % passe par QUIC **dans le
tunnel** (v5 §7.6). QUIC exige des datagrammes UDP d'au moins 1200 octets
(RFC 9000 §14 ; `SAFE_UDP_PAYLOAD` dans `aether-key-negotiation/src/endpoint.rs`).
Avec l'en-tête UDP et IPv4, un paquet de 1228 octets doit tenir dans le tunnel,
dont la MTU vaut celle du lien moins 80 (`aether::mtu::SURCOUT_WIREGUARD`).
Sous un lien d'environ 1308 octets (WSL2 à 1280, certains réseaux mobiles,
tunnels empilés), le renouvellement dans le tunnel ne peut jamais aboutir.

Effet constaté le 3 décembre 2026 lors du passage réel : 4 h 48 de tentatives
inutiles (1, 2, 4, 8, puis 15 minutes), retrait du slot par la gateway à
24 h, tunnel qui meurt au rekey suivant, puis renégociation publique après
150 s de handshake vieilli (§12.5). Résultat : **environ 3 minutes de coupure
par jour, non annoncée**. Le PSK reste ML-KEM, il n'y a pas de perte de
protection post-quantique. Le défaut touche la disponibilité et la clarté.

But : sur ces liens, renouveler quand même à 80 %, par une renégociation
complète sur le port public, avec une coupure de quelques secondes dont la
raison est donnée.

## 2. Décision du responsable

- 6 décembre 2026 : **approche 1 retenue** (§4). Le chemin du renouvellement
  se choisit d'après la MTU du tunnel ; sous le seuil QUIC, Orion renégocie par
  le port public, sans démonter l'adaptateur.
- Cette décision lève, pour ce seul cas, l'interdiction « aucun repli vers le
  port public pendant un renouvellement » (ADR-005, amendement du 9 octobre ;
  v5 §7.6). C'est une décision du responsable (`decided_by: responsable` pour
  la campagne formelle, §8).

## 3. Objectifs, non-objectifs, anti-objectifs

Objectifs :

- le PSK d'un tunnel sur lien étroit est renouvelé à 80 %, comme ailleurs ;
- la coupure est brève, annoncée dans le journal avec sa cause (MTU du tunnel
  et seuil requis) ;
- le bouton « Renouveler la clé post-quantique » suit la même règle.

Non-objectifs :

- faire passer QUIC dans un tunnel trop étroit (impossible : 1200 est le
  minimum du standard) ;
- changer la MTU de l'interface de la gateway (une seule pour tous les pairs,
  `aether::mtu`) ;
- suivre un changement de MTU du lien en cours de session sans remontage :
  la valeur de référence est celle appliquée à l'adaptateur (§5.1).

Anti-objectifs, qui feraient échouer le projet même s'il « marche » :

- **démonter l'adaptateur** pendant le renouvellement : sous Orion,
  l'adaptateur est le kill-switch ; entre `down()` et `up()`, le trafic
  sortirait en clair ;
- **tenter d'abord dans le tunnel puis basculer** sur le port public après un
  échec : ce serait le repli que §7.6 interdit, avec en prime des minutes de
  tentatives perdues ;
- affaiblir une vérification de la gateway (classement par origine, plancher
  anti-downgrade §14, preuve par handshake au commit) pour faciliter ce
  chemin.

## 4. Approches considérées

1. **Choisir le chemin à 80 % d'après la MTU du tunnel — retenue.** Si la MTU
   appliquée à l'adaptateur ne porte pas un datagramme QUIC depuis la VIP,
   Orion renégocie sur le même profil, dans une tâche propre du contrôleur qui
   réutilise la négociation de `connect` : socket épinglée hors tunnel sous
   Windows (sous Linux, voir §6), adaptateur gardé monté, remplacement atomique
   du slot
   committé côté gateway (§12.2). C'est exactement le chemin de la reprise sur
   handshake vieilli (§12.5), déjà en production.
2. **Le repli pré-arbitré de §12.3 pris à la lettre** (« déconnexion puis
   reconnexion complètes ») : `disconnect` envoie le `release` puis démonte
   l'adaptateur, ce qui ouvre une fenêtre de fuite. Écartée.
3. **Dans le tunnel d'abord, port public après échec** : contraire à §7.6 sur
   le fond, et lent (une tentative perdue par échéance, voire plusieurs).
   Écartée.

Réduire la taille des datagrammes QUIC n'est pas une option : `quinn` et la
RFC 9000 fixent 1200 comme plancher.

## 5. Ce qui est décidé

### 5.1 Le critère

Un tunnel « porte QUIC » si sa MTU est au moins égale à 1200 + 8 (UDP) + l'en-tête
IP de la famille de la socket de renouvellement :

| Famille de l'hôte de `heliosd_url` | MTU du tunnel requise | MTU du lien correspondante |
| --- | --- | --- |
| IPv4 | 1228 | 1308 |
| IPv6 | 1248 | 1328 |

- La fonction et ses constantes vivent dans `aether::mtu`, à côté de
  `carries_ipv6`. Une seule source pour 1200 : `aether-key-negotiation`
  dépend d'`aether`, donc la constante descend dans `aether::mtu` et
  `SAFE_UDP_PAYLOAD` (`endpoint.rs`) la reprend.
- La MTU de référence est **celle appliquée à l'adaptateur au montage**
  (`wireguard.rs`, `mtu_transport(...).map(tunnel_mtu)`), retenue par le
  backend ou par le reçu. Elle ne se relit pas à chaque échéance : c'est elle
  qui borne réellement les paquets émis par l'interface.
- MTU du lien illisible (`None`) : l'interface garde la valeur par défaut de
  WireGuard (1420), le tunnel porte QUIC, **comportement actuel inchangé**.
- `heliosd_url` absent ou invalide : rien ne change, §7.6 mène déjà au chemin
  de reconnexion existant.

### 5.2 Le geste

Dans `VpnController::poll_renewal` et `renew_now`, avant `start_renewal` :

- tunnel qui porte QUIC → renouvellement dans le tunnel, comme aujourd'hui ;
- sinon → renégociation du même profil (`reçu.profile`) par la négociation de
  `connect`, dans une tâche propre qui garde la main sur le plan de données,
  précédée d'une entrée de
  journal `info` qui nomme la cause, par exemple : « renouvellement par le
  port public : la MTU du tunnel (1200) ne laisse pas passer la négociation
  dans le tunnel (1228 requis) ; coupure de quelques secondes ».

La tâche garde le reçu jusqu'au commit du remplaçant (elle ne l'écarte jamais,
contrairement à une connexion sur un autre profil), ne démonte pas l'adaptateur
(`up()` est
idempotent et reconfigure une interface montée), et un nouveau reçu repart
avec une horloge neuve au commit.

### 5.3 Échec et nouvel essai

Le calendrier de §12.3 s'applique tel quel : avant de lancer la tâche, le
reçu enregistre l'échec probable comme le fait un renouvellement dans le
tunnel (`failures`, `next_attempt` selon `retry_delay` : 1, 2, 4, 8, puis 15
minutes), et le commit d'un remplaçant l'efface en installant un reçu neuf.
Ainsi une renégociation publique qui échoue ne se relance pas à chaque tour de
la boucle d'état. À 100 %, le comportement existant reprend (`expired`,
handshake vieilli, §12.5).

Pendant la renégociation, l'état passe à `Connecting` à son lancement : c'est
la coupure annoncée. Comme l'ancienne session reste fraîche, le sondage de
handshake peut le ramener à `Up` avant l'issue ; la renégociation compte donc
comme un renouvellement en cours (même drapeau, événement `Renewal`), si bien
que ni le bouton ni le tour suivant n'en lancent un second par-dessus.

Le PSK candidat est posé avant d'être prouvé. Trois issues d'un échec :

- **aucun candidat n'a atteint le plan de données** (échec de préparation :
  connexion, QUIC, identité) : rien n'a changé, rien n'est remis en place ;
- **un candidat a été posé et la confirmation n'est pas partie** : la gateway
  revient à son ancien slot, le plan de données précédent est remis en place
  (même garde que `RestorePrevious`, qui survit à l'annulation et s'efface si
  une connexion ou une déconnexion a repris la main) ;
- **la confirmation est partie** : la gateway a pu valider. Le candidat reste
  et le reçu est repointé vers lui (transaction, plan de données, horloge de
  cette tentative), comme `settle_renewal` pour un renouvellement non
  confirmé, tant que la tâche tient le plan de données et que le reçu est
  celui dont elle est partie ; `failures` et `next_attempt` sont conservés.
  Sans cela, une tentative suivante qui échouerait avant la pose
  réinscrirait un PSK que la gateway n'a plus. Si la gateway avait en fait
  annulé, le handshake vieillit et §12.5 reprend.

La tâche ne démarre pas tant qu'une connexion (utilisateur ou §12.5) négocie
encore : elle ne compte alors aucun échec.

### 5.4 Côté gateway

Rien à changer. Une source hors VIP est classée `Origin::Public`
(`heliosd/src/key_negotiation/origin.rs`), et une négociation publique
committée remplace le slot de façon atomique (§12.2). Le budget par identité
(§4.5) admet largement une négociation par jour. Les garanties sont celles de
l'établissement initial : mTLS, ML-DSA-87, plancher §14, preuve par handshake.

Ce que l'on perd par rapport au chemin dans le tunnel : un observateur du WAN
voit une négociation par jour au lieu de rien. C'est une donnée de
métadonnées, déjà visible à chaque connexion ; accepté.

### 5.5 Contrat et documentation

- **v5 §7.6**, puce « Aucun repli vers le port public » : garder la règle pour
  un renouvellement qui échoue, et ajouter l'exception de §5.1, décidée avant
  toute tentative, d'après la MTU appliquée à l'adaptateur.
- **v5 §12.3** : ajouter le cas à la liste « Orion renégocie également sur
  événement » ; dans « l'issue de repli pré-arbitrée », préciser que la
  reconnexion garde l'adaptateur monté (la formulation actuelle,
  « déconnexion puis reconnexion », décrit un geste qui fuirait).
- **ADR-005** : nouvel amendement daté du 6 décembre 2026, court, qui renvoie
  à ces deux paragraphes et à cette conception.
- **TESTING / MANUAL-TESTING** : recette « S. Renouvellement sur lien
  étroit ».

## 6. Validation

- `aether::mtu` : bornes 1227/1228 (IPv4) et 1247/1248 (IPv6).
- `orion-core`, contrôleur avec backend factice : échéance à MTU 1200 →
  tâche de renégociation publique et aucune transaction dans le tunnel ; à MTU 1420 et à MTU
  inconnue → renouvellement dans le tunnel ; bouton manuel → même règle ;
  échec de la renégociation publique → `next_attempt` posé, pas de relance au
  tour suivant.
- Régression complète (`scripts/regression.sh`, `CARGO_BUILD_JOBS=2`).
- **Épinglage de la socket.** Seul Windows épingle la socket du port public
  hors du tunnel. Sous Linux, un profil dont `AllowedIPs` couvre l'adresse
  publique de la gateway ferait passer la renégociation dans le tunnel, face au
  même mur : le profil doit laisser cette adresse hors d'`AllowedIPs` (comme le
  profil du banc headless, restreint à `100.64.0.1/32`). Orion n'est pas livré
  sous Linux.
- **Sur cible** : la campagne headless sous WSL tourne déjà sur un lien à
  1280 (le défaut qui a révélé le problème) ; un renouvellement manuel doit y
  passer par le port public et finir committé, PSK égal des deux côtés
  (`wg show helios0 preshared-keys`). À rejouer sous Windows avec une MTU de
  lien abaissée.

## 7. Laissé au constructeur

- Où retenir la MTU appliquée (accesseur du `VpnBackend` ou champ du reçu) ;
  les backends sans MTU (simulation, tests) répondent `None`.
- Le nom des fonctions et constantes, dans le style de `aether::mtu`.
- Le libellé exact du journal, en français, sur le modèle des messages voisins
  de `controller.rs`.

## 8. Effet sur la campagne formelle

Aucun changement de format sur le fil, de transcription signée, de génération
ni de preuve de commit. La liste des déclencheurs de §12.3 (référentiel :
`state.yaml` et `events.yaml`, clauses C-12.3-07 et C-12.3-29) devient
incomplète, et C-7.6 « aucun repli » reçoit une exception. Les ancres de la
campagne sont épinglées par commit : rien ne casse. À sa prochaine fusion de
`main`, la campagne consigne l'amendement dans `CORRECTIONS.md` comme décision
du responsable (§2) et réexamine ces entrées, selon `METHODE.md`. Cette
branche ne touche pas `formal/`.
