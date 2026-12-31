# SRS — Spécification des exigences logicielles

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document décline
les exigences système du [SyRS](SyRS.md) en exigences vérifiables sur le
logiciel. Le contexte et les acteurs sont dans le [CONOPS](CONOPS.md), les biens
et les menaces dans [SEC](SEC.md).

## 1. Logiciels concernés

| Logiciel | Exigences principales |
| --- | --- |
| `heliosd` (gateway) | TUN, FW, NET, NEG, PSK, ADM, SEC, TPM, API, OPS |
| Orion (interface et moteur) | NEG, PSK, ADM, PKI, SEC, ORI |
| Astra | PKI, SEC, OPS |
| `helios-installer`, `helios-publisher`, `xtask` | UPD |

## 2. Hypothèses

Les exigences supposent vraies les hypothèses
[SYRS-ENV](SyRS.md#2-hypothèses-denvironnement). Si l'une est fausse, celles qui
en dépendent ne sont plus garanties.

## 3. Forme d'une exigence

Chaque exigence suit la [règle de rédaction](README.md#5-rédiger-une-exigence) :

- **titre** : l'intention, en quelques mots ;
- **exigence** : une seule obligation, un seul « doit » ;
- **critère d'acceptation** : ce qu'on observe pour rendre un verdict. Il fait
  partie de l'exigence ;
- **source** : le texte normatif actuel ;
- **vérif.** : les méthodes demandées.

**Applicabilité.** Sauf mention contraire, une exigence vaut pour une gateway en
mode réel, pare-feu actif, et pour un Orion livré. Le mode `--dev` et la
maintenance sans pare-feu sont hors du champ des exigences TUN et FW, sauf
celles qui les nomment ([SyRS §3](SyRS.md#3-modes-et-garanties)). NEG et PSK ne
s'appliquent qu'aux pairs Helios v5.

Le rattachement aux exigences système est dans le
[SyRS §4](SyRS.md#4-exigences-système).

## 4. Exigences

Colonne « Vérif. » : `T` test, `C` cible, `I` inspection, `A` analyse. Les
sources abrégées sont : `V5` = [négociation v5](../specification/NEGOCIATION-DE-CLE-V5.md),
`ROT` = [rotation des certificats](../specification/ROTATION-CERTIFICATS.md),
`IP6` = [adressage IPv6](../specification/ADRESSAGE-IPV6.md),
`SOR` = [sortie IPv6](../specification/SORTIE-IPV6.md),
`FW2` = [Firewall v2](../architecture/FIREWALL-V2.md),
`ARC` = [architecture opérationnelle](../ARCHITECTURE.md),
`TST` = [stratégie de test](../testing/TESTING.md),
`ADR-n` = [décisions](../adr/README.md).

### 4.1 TUN — Cycle de vie du tunnel et de la gateway

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-TUN-001 | **Blocage d'abord.** Au démarrage, la gateway doit appliquer la politique de blocage avant toute autre action sur le réseau ou le TPM. | Le blocage est posé avant l'ouverture d'un port, le descellement et la création de l'interface WireGuard ; s'il échoue, aucune de ces étapes n'a lieu. | ARC « Gateway startup » | T C |
| SRS-TUN-002 | **États du tunnel.** L'état publié du tunnel doit être l'un des cinq états `down`, `connecting`, `up`, `failed`, `captive_portal`. | Aucune autre valeur n'apparaît dans l'état publié. | ADR-001 §3 | T |
| SRS-TUN-003 | **Relais conditionné.** La gateway ne doit relayer le trafic des clients que dans l'état `up`. | Dans les quatre autres états, aucun paquet ne passe entre le tunnel, le LAN et un WAN, hors SRS-FW-011. | ADR-001 §3, TST invariant 1 | T C |
| SRS-TUN-004 | **Passage à `up`.** La gateway ne doit passer à `up` que si au moins un pair a un handshake d'âge strictement inférieur à PAR-06. | 149 s : `up`. 150 s : `connecting`. Un handshake absent ou daté du futur laisse aussi l'état à `connecting`. | ADR-001 §3 | T |
| SRS-TUN-005 | **Période d'observation.** La gateway doit relire l'âge des handshakes au moins toutes les PAR-07. | L'intervalle programmé entre deux lectures ne dépasse pas PAR-07. | ADR-001 §3 | I |
| SRS-TUN-006 | **Démarrage en échec.** Un démarrage qui échoue doit laisser la politique de blocage appliquée. | Pour chaque étape mise en échec, le blocage est encore en place après la fin du processus. | ARC « Gateway startup » | T C |
| SRS-TUN-007 | **Ordre d'arrêt.** À l'arrêt, la gateway doit appliquer la politique de l'état `down` avant de démonter WireGuard. | L'ordre est respecté même si l'une des deux opérations échoue ; l'autre est quand même tentée. | ADR-003 §6 | T C |
| SRS-TUN-008 | **Instance unique.** Une seule instance réelle de `heliosd run` doit pouvoir piloter un espace de noms réseau. | La seconde instance s'arrête en erreur sans toucher au plan de données ; le verrou tombe avec la première. | ARC « Gateway startup » | T |
| SRS-TUN-009 | **Pas de repli simulé.** Sans `--dev`, l'absence d'un backend noyau opérationnel doit faire échouer le démarrage. | Le processus sort en erreur ; aucun composant simulé n'est construit. | TST invariant 3 | T |
| SRS-TUN-010 | **Secrets conservés au rechargement.** Un rechargement à chaud doit conserver la clé privée, les PSK et les planchers détenus en mémoire. | Après rechargement d'un fichier sans secret, les trois valeurs sont inchangées pour tout pair resté admis sous la même identité. | ADR-004 §4, V5 §11.1 | T |
| SRS-TUN-011 | **Refus sans effet.** Une configuration ou une politique refusée doit laisser en vigueur celle qui tourne. | Après un refus, la configuration, les règles du noyau et l'état du tunnel sont identiques à ceux d'avant. Le retrait d'un pair ou de son identité s'applique quand même, et lui seul. | ARC « Gateway startup » | T |
| SRS-TUN-012 | **Politique impossible.** Une configuration dont la politique ne se compile pas dans les cinq états doit empêcher le démarrage. | Le refus précède tout descellement et toute ouverture de port. | ARC « Gateway startup » | T |
| SRS-TUN-013 | **Préfixe IPv6 figé.** La gateway doit refuser à chaud tout changement du préfixe IPv6 du tunnel. | Le rechargement est refusé et l'ancien préfixe reste en vigueur jusqu'au redémarrage. | IP6 §5.4 | T |
| SRS-TUN-014 | **MTU du tunnel.** La gateway doit fixer la MTU du tunnel à celle du transport moins 80 octets. | Transport à 1500 : tunnel à 1420. | ARC « Backends and validation » | T C |
| SRS-TUN-015 | **Saut d'horloge en avant.** Un saut avant de l'horloge murale ne doit pas périmer un handshake que la gateway a vu changer. | Un pair qui parle toujours reste frais après le saut. Limite admise : horloge d'abord reculée, un handshake à la date antérieure peut être jugé périmé jusqu'au suivant. | V5 §12.4 | T |
| SRS-TUN-016 | **Transitions du tunnel.** L'état du tunnel ne doit évoluer que par les transitions de SDD-ETA-01. | Toute autre transition demandée est rejetée et l'état ne change pas. | ADR-001 §3 | T |
| SRS-TUN-017 | **Retour à l'attente.** La gateway doit quitter `up` pour `connecting` quand aucun pair n'a plus de handshake frais. | Le passage a lieu à la première observation (PAR-07) où l'âge du dernier handshake a atteint PAR-06. | ADR-001 §3 | T |
| SRS-TUN-018 | **Interface héritée.** Un démarrage qui échoue doit tenter de retirer l'interface WireGuard laissée par une instance précédente. | L'interface héritée est retirée derrière le blocage ; un échec de ce retrait est journalisé. | ARC « Gateway startup » | T C |
| SRS-TUN-019 | **Refus journalisé.** Tout refus d'une configuration ou d'une politique doit être journalisé avec sa cause. | Le journal contient une ligne par refus, qui nomme le champ ou la règle en cause. | ARC « Gateway startup » | T |
| SRS-TUN-020 | **Borne MSS.** La borne MSS posée par le pare-feu doit être déduite de la MTU appliquée au tunnel. | Un segment plein remplit exactement un paquet du tunnel, sans fragmentation. | ARC « Backends and validation » | T C |
| SRS-TUN-021 | **Veille du système.** Le temps passé en veille doit compter dans l'âge d'un handshake. | Une veille qui porte l'âge à PAR-06 périme le handshake ; une horloge illisible vaut « périmé ». | V5 §12.4 | T |
| SRS-TUN-022 | **Valeur fautive nommée.** Le refus d'une politique qui ne se compile pas doit nommer la valeur fautive. | Le message contient le champ et l'entrée refusée. | ARC « Gateway startup » | T |

### 4.2 FW — Pare-feu

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-FW-001 | **Rejet par défaut.** Tout paquet qui ne correspond à aucune ouverture déclarée doit être rejeté. | Vrai en entrée, en sortie et en relais, dans les cinq états, en IPv4 comme en IPv6. | ADR-001 §1, FW2 | T C |
| SRS-FW-002 | **Remplacement atomique.** Le filtrage et le NAT doivent être remplacés par une seule transaction du noyau. | Aucun paquet n'est jugé par un mélange de l'ancienne et de la nouvelle politique. | TST invariant 4, FW2 | T C |
| SRS-FW-003 | **Paquets invalides.** Un paquet que le suivi de connexion juge invalide doit être rejeté avant l'examen de toute ouverture. | La règle de rejet précède toutes les règles d'acceptation dans chaque chaîne. | FW2 « Ordre des règles conntrack » | T |
| SRS-FW-004 | **API dans le tunnel.** Le port de l'API ne doit être joignable à distance que par l'interface du tunnel. | PAR-03 est refusé depuis le LAN, un WAN et une interface d'administration. | ARC « Administration API » | T C |
| SRS-FW-005 | **SSH de secours.** SSH doit rester accepté sur les interfaces d'administration hors bande déclarées, dans tous les états. | Une connexion SSH aboutit par cette interface dans chacun des cinq états. | ADR-001 §3 quater | T C |
| SRS-FW-006 | **Interface d'administration.** La configuration doit refuser comme interface d'administration hors bande celle du tunnel ou d'un WAN. | Le chargement échoue en nommant l'interface. | ADR-001 §3 quater | T |
| SRS-FW-007 | **Sortie Internet fermée.** La sortie Internet des clients doit être fermée par défaut. | Sans `allow_client_internet`, aucune règle de relais vers un WAN ni de NAT n'existe pour les clients. | FW2 « Aucun relais IPv6 » | T C |
| SRS-FW-008 | **Refus IPv6 explicite.** Un paquet IPv6 d'un client destiné à un WAN doit recevoir un refus immédiat. | Le client reçoit une réponse de rejet, pas un silence, dans tous les états. | SOR §3.1 | T C |
| SRS-FW-009 | **Aucun relais IPv6.** Aucune règle ne doit relayer ni traduire l'IPv6 d'un client vers un WAN. | L'inspection des règles des cinq états n'en montre aucune. | SOR §3.1 | T |
| SRS-FW-010 | **Contrôle IPv6 du lien.** La découverte de voisins et les messages multicast MLD doivent rester possibles sur chaque WAN et LAN, dans tous les états. | Les types ICMPv6 correspondants sont acceptés en entrée et en sortie. | FW2 « Contrôle IPv6 des liens » | T C |
| SRS-FW-011 | **Portail captif.** Dans l'état `captive_portal`, la gateway ne doit ouvrir vers les WAN que le HTTP et le HTTPS, pour elle-même et pour ses interfaces LAN. | Seuls les ports TCP 80 et 443 passent ; vers la seule adresse du portail si elle est connue, vers toute adresse sinon. | FW2 « Rejet explicite » | T |
| SRS-FW-012 | **Contournement de tunnel.** Un contournement de tunnel partagé ne doit s'appliquer qu'au trafic entrant par une interface LAN, dans l'état `up`. | Hors de `up`, ou par une autre interface, le même paquet est rejeté. | FW2 « Rejet explicite » | T |
| SRS-FW-013 | **Tous les uplinks.** Une règle qui nomme le WAN doit exister pour chaque uplink configuré. | Avec deux uplinks, chaque règle WAN apparaît deux fois, une par interface. | ARC « Gateway startup » | T C |
| SRS-FW-014 | **Port WireGuard.** Le port WireGuard ne doit être ouvert que sur les interfaces WAN. | PAR-01 est accepté sur chaque WAN et refusé ailleurs. | ADR-005 amendement du 9 octobre | T C |
| SRS-FW-015 | **Service local.** Un service local déclaré ne doit ouvrir qu'une règle de sortie, fixée par interface, source, destination et port TCP. | La politique avec le service diffère de la politique sans lui d'une seule règle. | ADR-001 amendement du 25 novembre | T |
| SRS-FW-016 | **Canal d'Astra.** Le canal privé d'Astra ne doit être ouvert que sur les adresses et ports fixes de l'ICD §2. | Un paquet dont une seule des coordonnées diffère est rejeté. | ROT §8.3 | T C |
| SRS-FW-017 | **Maintenance sans pare-feu.** L'exploitation sans pare-feu doit résulter d'une option explicite de l'opérateur. | Aucune erreur, absence de module ou valeur de configuration n'y conduit. | ADR-001 §3 ter | T C |
| SRS-FW-018 | **Réseau invalide.** Une adresse ou un réseau invalide doit être refusé avant tout envoi au noyau. | Le refus nomme l'entrée ; aucune transaction n'est ouverte. | FW2 « Pipeline » | T |
| SRS-FW-019 | **Pair d'overlay.** L'accès d'un pair d'overlay aux réseaux locaux doit être refusé sauf autorisation déclarée pour ce pair. | La règle de rejet de sa famille d'adresses précède toute acceptation. | FW2 « Cartographie » | T |
| SRS-FW-020 | **Limite de sauts.** Un message de découverte de voisin ou de routeur dont la limite de sauts n'est pas 255 ne doit pas être accepté. | Le même message est accepté à 255 et rejeté à 254. | FW2 « Contrôle IPv6 des liens » | T C |
| SRS-FW-021 | **Règle intraduisible.** Une règle que la gateway ne sait pas traduire pour le noyau doit annuler l'envoi de toute la politique. | Aucune requête n'est émise vers le noyau. | FW2 | T |
| SRS-FW-022 | **Source SSH.** La configuration doit refuser comme nouvelle source SSH une adresse du réseau du tunnel, clé dans le fichier ou non. | L'API et la relecture du fichier la refusent en nommant l'adresse. Au démarrage, une telle source déjà écrite est écartée et nommée au journal, ou gardée et nommée quand elle est la seule voie SSH, sans autre source ni `admin_ifaces`, et tant qu'elle le reste. L'installation n'écrit pas une adresse IPv4 de ce réseau. | ADR-001 §3 quater | T |
| SRS-FW-023 | **Sortie Internet selon l'état.** La sortie Internet activée ne doit exister que dans l'état `up`. | Les règles de relais et de NAT disparaissent dans les quatre autres états. | FW2 « Aucun relais IPv6 » | T C |
| SRS-FW-024 | **Annonces de routeur.** Une annonce de routeur ne doit être acceptée que sur une interface WAN. | La même annonce reçue par un LAN est rejetée. | FW2 « Contrôle IPv6 des liens » | T C |
| SRS-FW-025 | **Redirections ICMPv6.** Aucune redirection ICMPv6 ne doit être acceptée. | Aucune règle n'accepte ce type, dans aucun état. | FW2 « Contrôle IPv6 des liens » | T C |
| SRS-FW-026 | **Portail et clients du tunnel.** L'ouverture de portail captif ne doit jamais s'appliquer au trafic entrant par le tunnel. | Dans `captive_portal`, le HTTP d'un client du tunnel est rejeté. | FW2 « Rejet explicite » | T |
| SRS-FW-027 | **Port de négociation.** Le port de négociation ne doit être ouvert que sur les interfaces WAN et sur celle du tunnel. | PAR-02 est accepté sur ces interfaces et refusé sur un LAN. | ADR-005 amendement du 9 octobre | T C |
| SRS-FW-028 | **Maintenance visible.** L'exploitation sans pare-feu doit être visible dans l'état publié. | Le marqueur `/run/helios/ready` et l'état de l'API portent ce mode. | ADR-001 §3 ter | T C |
| SRS-FW-029 | **Port du guichet.** Le port du guichet ne doit être ouvert que sur les WAN d'une gateway qui le sert. | Sans domaine de confiance, avec `enrolment_door = false`, ou si le daemon n'a pas obtenu le port, PAR-62 est refusé partout ; un port changé à chaud n'est pas ouvert avant le redémarrage. | ADR-010, V5 §15.5 | T C |

### 4.3 NET — Adressage et DNS des clients

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-NET-001 | **Adresse IPv4.** Chaque pair admis doit posséder exactement une adresse IPv4 de tunnel, en `/32`, dans `100.64.0.0/10`. | Un pair sans adresse, avec deux adresses ou hors du réseau est refusé. | IP6 §2.1 | T |
| SRS-NET-002 | **Adresse stable.** L'adresse d'un pair doit être choisie à l'admission seulement. | Après un redémarrage, une déconnexion ou un rechargement, l'adresse rendue est celle du fichier. | IP6 §3 bis.2 | T |
| SRS-NET-003 | **Adresse libre.** La gateway doit attribuer une adresse qui n'est ni réservée ni déjà utilisée. | Sont exclues : celle de la gateway, les adresses réservées, celles des pairs déclarés ou présents dans le plan de données. | IP6 §3 bis.2 | T |
| SRS-NET-004 | **Attribution bornée.** Une attribution qui ne trouve pas d'adresse libre en PAR-28 essais doit échouer. | L'erreur est rendue et rien n'est écrit. | IP6 §3.3 | T |
| SRS-NET-005 | **Réadmission identique.** Réadmettre une clé déjà admise sous la même identité doit rendre les mêmes adresses. | Seule une famille d'adresses manquante peut être ajoutée. | IP6 §3 bis.2 | T |
| SRS-NET-006 | **Gateway sans IPv6.** Une gateway sans préfixe IPv6 ne doit produire aucune adresse, route ni règle IPv6 pour ses clients. | Le fichier écrit, l'interface et les `AllowedIPs` sont ceux d'une gateway IPv4 ; l'état publie « non configurée ». | IP6 §2.2 | T |
| SRS-NET-007 | **Forme du préfixe.** La gateway doit refuser un préfixe IPv6 de tunnel autre qu'un ULA `fd00::/8` de longueur `/64` dont elle est l'hôte `::1`. | Le chargement échoue en nommant la clé. | IP6 §2.4 | T |
| SRS-NET-008 | **Tirage du préfixe.** Le préfixe IPv6 ne doit être tiré que sur commande explicite, une seule fois. | Une seconde commande rend le préfixe existant sans réécrire le fichier. | IP6 §2.5 | T |
| SRS-NET-009 | **Adresse IPv6 unique.** Un pair ne doit pas avoir plus d'une adresse IPv6 de tunnel. | Le champ accepte une seule adresse, en `/128`. | IP6 §2.3 | T |
| SRS-NET-010 | **Pas d'identité par IPv6.** Une adresse source IPv6 ne doit jamais identifier un appelant. | Une requête d'API venue de l'IPv6 du tunnel est refusée. | IP6 §2.6 | T |
| SRS-NET-011 | **Repli en IPv4.** Quand l'IPv6 configurée ne peut pas être installée, la gateway doit démarrer en IPv4 seule. | Vrai si le noyau refuse l'adresse et si la MTU du tunnel est inférieure à PAR-29. | IP6 §6.2 | T C |
| SRS-NET-012 | **Résolveurs proposés.** La gateway doit proposer à chaque pair les résolveurs configurés, ou ceux par défaut si rien n'est configuré. | La route des résolveurs rend cette liste dans l'ordre configuré. | ADR-001 amendement DNS | T |
| SRS-NET-013 | **Liste de résolveurs.** La configuration doit refuser une liste de résolveurs invalide. | Sont refusés : plus de PAR-30 adresses, un doublon, une adresse IPv6, une adresse non publique. | ADR-001 amendement DNS | T |
| SRS-NET-014 | **Adresses autorisées.** Les `AllowedIPs` d'un pair côté gateway doivent être exactement ses adresses de tunnel. | Un `/32`, plus un `/128` si le pair en a un, et rien d'autre. | IP6 §6.1 | T C |
| SRS-NET-015 | **Fichier inchangé.** Une configuration sans IPv6 doit être réécrite à l'identique. | Le fichier produit est égal octet pour octet au fichier lu. | IP6 §5.1 | T |
| SRS-NET-016 | **Adresse rendue.** Le provisionnement doit rendre l'adresse enregistrée du pair. | Après une collision à l'admission, c'est l'adresse retenue qui est rendue, pas l'adresse dérivée. | IP6 §3 bis.2 | T |
| SRS-NET-017 | **Adresse IPv6 invalide.** La configuration doit refuser une adresse IPv6 de pair invalide. | Sont refusées : hors du préfixe, réservée, en double, plus large qu'un `/128`, déclarée sans préfixe de gateway. | IP6 §5.2 | T |
| SRS-NET-018 | **Raison du repli.** La raison d'un démarrage sans l'IPv6 configurée doit être publiée dans l'état de la gateway. | L'état porte « indisponible » et le motif. | IP6 §6.2 | T C |
| SRS-NET-019 | **Pas de résolveur sans Internet.** La gateway ne doit proposer aucun résolveur quand la sortie Internet des clients est fermée. | La liste rendue est vide. | ADR-001 amendement DNS | T |
| SRS-NET-020 | **Adresse illisible.** Le provisionnement d'un pair dont l'adresse enregistrée est illisible doit échouer. | Aucune adresse n'est dérivée à la place. | IP6 §3 bis.2 | T |

### 4.4 NEG — Protocole de négociation de clé

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-NEG-001 | **PSK frais.** En mode `ml_kem`, le premier handshake WireGuard d'une connexion doit utiliser un PSK issu d'un échange ML-KEM-1024 propre à cette connexion. | Sans négociation réussie, le profil n'atteint jamais le plan de données ; les deux extrémités dérivent le même PSK. | ADR-005, V5 §1 | T C |
| SRS-NEG-002 | **Canal authentifié.** L'échange doit se faire sur TLS 1.3 avec authentification des deux extrémités. | Un certificat client d'une autorité non configurée est refusé, de même qu'une version antérieure de TLS. | V5 §4.1 | T |
| SRS-NEG-003 | **Messages signés.** La requête, la réponse, la confirmation, le commit et la libération doivent chacun porter une signature ML-DSA-87 sous un contexte propre à leur type. | Une signature valide pour un type est refusée pour un autre. | V5 §8 | T |
| SRS-NEG-004 | **Défi à usage unique.** La gateway doit refuser une requête qui ne porte pas le défi émis pour sa connexion. | Un défi absent, modifié, déjà utilisé ou venu d'une autre connexion fait refuser la requête. | V5 §6 | T |
| SRS-NEG-005 | **Bonne gateway.** La gateway doit refuser une requête qui ne la nomme pas exactement. | Une différence de clé WireGuard, de nom de serveur ou d'empreinte de certificat suffit ; aucune pose n'a lieu. | V5 §7.1 | T |
| SRS-NEG-006 | **Pair désigné par TLS.** Le pair d'une connexion doit être déterminé par son certificat TLS. | Une requête qui annonce la clé WireGuard d'un autre pair est refusée. | V5 §3.3 | T |
| SRS-NEG-007 | **Modes admis.** Le protocole ne doit accepter que les modes `static_psk` et `ml_kem`. | Toute autre valeur est refusée au décodage, de même qu'un mode avec le matériel de l'autre. | V5 §9, §19 | T |
| SRS-NEG-008 | **Mode inchangé.** La gateway doit conserver le mode de protection demandé. | Le mode de la réponse signée est celui de la requête, pour chacun des deux modes. | ADR-005 §1 | T |
| SRS-NEG-009 | **Contexte du PSK.** Le PSK dérivé doit dépendre de tout le contexte de la transaction listé dans CRYPTO-SPEC §5.7. | Changer un seul de ces champs change le PSK. | V5 §10 | T |
| SRS-NEG-010 | **PSK statique non transmis.** En mode `static_psk`, aucun message ne doit contenir le PSK. | Les messages ne portent qu'un engagement ; un engagement calculé avec un autre PSK est refusé. | V5 §9.1 | T |
| SRS-NEG-011 | **Fraîcheur de la requête.** La gateway doit refuser une requête dont l'horodatage diffère de son heure de plus de PAR-17. | Un écart de 30 s est accepté, un écart de 31 s refusé, dans les deux sens. | V5 §17.2 | T |
| SRS-NEG-012 | **Taille d'un message.** Un message de négociation plus long que PAR-18 doit être refusé. | Le refus a lieu sur la longueur annoncée, avant lecture du contenu. | V5 §5.1 | T |
| SRS-NEG-013 | **Erreurs publiques.** Une erreur renvoyée sur le port public ne doit révéler que l'un des trois codes `protocol`, `rejected`, `internal`. | Aucune trame d'erreur ne contient de texte, de nom ou de motif. | V5 §5.3 | T |
| SRS-NEG-014 | **Adresse source validée.** L'adresse source d'une connexion doit être validée avant toute allocation d'état ou calcul cryptographique pour elle. | Une source falsifiée ne reçoit qu'un paquet Retry de QUIC. | V5 §4.5 | I C |
| SRS-NEG-015 | **Quota par source.** La gateway doit limiter les handshakes d'une même source à PAR-15. | Le trente-troisième en 60 s est refusé ; une autre source n'est pas touchée ; un préfixe IPv6 `/64` compte pour une source. | V5 §4.5 | T |
| SRS-NEG-016 | **Durée d'une connexion.** Une connexion de négociation doit prendre fin au plus tard PAR-13 après son ouverture. | Un échange de trames continu ne repousse pas cette échéance. | V5 §4.5 | T |
| SRS-NEG-017 | **Panne d'aléa.** Un échec du générateur aléatoire doit faire échouer l'opération. | Aucun octet n'est rendu à l'appelant. | V5 §4.3 | T |
| SRS-NEG-018 | **Contrôles FIPS 203.** Une clé ou un chiffré ML-KEM qui échoue aux contrôles d'entrée de FIPS 203 doit être refusé. | Vrai de la clé reçue par la gateway et du chiffré reçu par Orion. | V5 §9.2 | T |
| SRS-NEG-019 | **Tentatives bornées.** Orion doit arrêter ses tentatives de négociation après PAR-20 échecs consécutifs. | Une erreur définitive, telle qu'une signature fausse, arrête dès la première. | V5 §11.4 | T |
| SRS-NEG-020 | **Un seul échange.** Une connexion de négociation ne doit porter qu'un flux, un défi et une requête. | Un second flux n'est pas servi ; une seconde requête est refusée. | V5 §4.5, §20.1 | T I |
| SRS-NEG-021 | **Défi consommé d'abord.** Le défi doit être consommé avant tout autre contrôle de la requête. | Après une requête refusée pour une autre raison, le même défi est refusé. | V5 §13 étape 4 | T |
| SRS-NEG-022 | **Délai de confirmation.** Orion doit refuser une réponse dont le délai de confirmation sort de PAR-31. | 0 s et 46 s sont refusés ; la valeur n'est pas corrigée. | V5 §13 étape 7 | T |
| SRS-NEG-023 | **Certificat visé.** Orion doit refuser une réponse dont le certificat PQ n'est pas celui que visait sa requête. | Un autre certificat valide de la même gateway est refusé. | V5 §13 étape 7 | T |
| SRS-NEG-024 | **Identité annoncée.** Orion doit abandonner avant de signer sa requête si l'identité annoncée par la gateway diffère de celle du profil. | Aucune requête signée n'est envoyée ; le journal dit ce qui diffère sans recopier l'identité annoncée. | V5 §5.3, §13 étape 3 | T |
| SRS-NEG-025 | **Refus sans cause.** Après l'authentification, un refus antérieur à la pose doit répondre `rejected`. | Le motif figure au journal, pas dans la réponse. Seule exception : l'épuisement des générations répond `internal`. | V5 §5.3 | T |
| SRS-NEG-026 | **Aucun effet avant accord.** Aucun effet durable ne doit précéder la réussite du dernier contrôle d'une requête. | Après un refus, le fichier, le plancher et le plan de données sont inchangés. | V5 §13 étape 4 | T |
| SRS-NEG-027 | **Défi périmé.** La gateway doit refuser un défi plus vieux que PAR-11. | L'âge se compte depuis l'acceptation du flux. | V5 §6 | T |
| SRS-NEG-028 | **Champs stricts.** Un message qui contient un champ inconnu ou dupliqué doit être refusé. | Le message est refusé en entier, au décodage. | V5 §5.1, §8 | T |
| SRS-NEG-029 | **Forme canonique.** Une représentation non canonique d'une clé ou d'un identifiant doit être refusée. | Une clé en base64 dont les bits de fin ne sont pas nuls est refusée. | V5 §8 | T |
| SRS-NEG-030 | **Quota par identité.** La gateway doit limiter les négociations d'une même identité à PAR-16. | La neuvième en 60 s est refusée, quelle que soit son adresse source. | V5 §4.5 | T |
| SRS-NEG-031 | **Plafond de connexions.** La gateway ne doit pas servir plus de PAR-14 connexions de négociation à la fois. | Quand PAR-14 connexions sont actives, une connexion de plus est refusée, sans file d'attente. Après la libération d'une place, une nouvelle tentative est admise. Une connexion fermée pendant la préparation ou l'attente du handshake rend la sienne une fois le candidat défait. | V5 §4.5 | T |
| SRS-NEG-032 | **Échec affiché.** Orion doit afficher la dernière erreur quand il arrête ses tentatives. | L'état passe à l'échec et porte un message, sans le texte de fermeture reçu du correspondant. | V5 §5.3, §11.4 | T |
| SRS-NEG-033 | **Message hors ordre.** Un message de négociation répété ou hors ordre doit fermer la connexion. | Le PSK candidat éventuel est défait. | V5 §20.1 | T |
| SRS-NEG-034 | **Durée annoncée.** Orion doit refuser une réponse dont la durée de vie du PSK ne correspond pas au mode. | Seules valeurs admises : PAR-08 en `ml_kem`, 0 en `static_psk`. | V5 §13 étape 7 | T |
| SRS-NEG-035 | **Paire de certificats.** Orion doit refuser une réponse dont les certificats TLS et PQ ne forment pas une paire autorisée par le profil. | Deux certificats valides de deux paires différentes sont refusés. | V5 §13 étape 7 | T |
| SRS-NEG-036 | **Engagement non corrélable.** L'engagement sur un PSK statique doit différer à chaque transaction. | Deux transactions du même pair avec le même PSK donnent deux engagements différents. | V5 §9.1 | T |
| SRS-NEG-037 | **Ni reprise ni données anticipées.** La négociation doit refuser la reprise de session TLS et les données anticipées. | Une reconnexion refait un handshake TLS complet. | V5 §4.1 | T |
| SRS-NEG-038 | **Mode vérifié par Orion.** Orion doit refuser une réponse dont le mode n'est pas celui qu'il a demandé. | Aucun PSK issu de cette réponse n'est posé. | V5 §7.2 | T |
| SRS-NEG-039 | **Protocole annoncé.** Une connexion de négociation qui n'annonce pas l'ALPN de la v5 doit être refusée. | Seul `helios-key-negotiation/5` est admis ; le refus a lieu pendant le handshake TLS. | V5 §4.1 | T |
| SRS-NEG-040 | **Signature sans ambiguïté.** Deux objets de sens différent ne doivent jamais produire les mêmes octets signés. | Vrai entre types, entre versions et entre découpages d'un même texte ; les octets sont ceux de CRYPTO-SPEC. | V5 §8 | T |
| SRS-NEG-041 | **Réponse d'une autre transaction.** Orion doit refuser une réponse qui ne porte pas l'identifiant et le défi de sa requête. | Changer l'un des deux suffit. | V5 §13 étape 7 | T |
| SRS-NEG-042 | **Confirmation d'une autre transaction.** La gateway doit refuser une confirmation qui ne porte pas l'identifiant et le défi de la transaction en cours. | Le candidat est défait et la connexion fermée. | V5 §7.3 | T |
| SRS-NEG-043 | **Commit d'une autre transaction.** Orion doit refuser un commit qui ne porte pas l'identifiant et le défi de la transaction en cours. | La négociation est déclarée échouée. | V5 §7.4 | T |
| SRS-NEG-044 | **Valeurs neuves.** Chaque négociation doit tirer au hasard un identifiant, un défi et des nonces neufs. | Aucune valeur ne vient d'un compteur, de l'heure ou d'une transaction précédente ; une valeur nulle est refusée à la réception. | V5 §4.3 | T |
| SRS-NEG-045 | **Générateur admis.** Les valeurs aléatoires de V5 §4.3 doivent venir d'un générateur SP 800-90A de 256 bits. | HMAC-DRBG-SHA-512 ou CTR-DRBG-AES-256, fourni par la bibliothèque cryptographique ; aucun générateur propre au projet. | V5 §4.3 | T I |
| SRS-NEG-046 | **Réamorçage.** Le générateur doit être réamorcé au plus tard après 2^20 générations. | L'entropie vient de la source de la plateforme. Aucun réamorçage n'est exigé avant chaque clé privée. | V5 §4.3 | T I |
| SRS-NEG-047 | **Fork.** Après un fork, le processus enfant ne doit produire aucune valeur aléatoire avant un réamorçage. | Le mécanisme est celui de la bibliothèque ; l'inspection vérifie qu'il est actif dans la version liée. | V5 §4.3 | I |
| SRS-NEG-048 | **Générateur annoncé.** `heliosd` doit journaliser à son démarrage le fournisseur, la version et le mécanisme réels de son générateur. | La version affichée est celle qui tire les secrets. | V5 §4.3 | T |
| SRS-NEG-049 | **Clés volées plus tard.** La divulgation ultérieure des clés de longue durée ne doit révéler aucun PSK `ml_kem` déjà détruit. | Clés visées : TLS, ML-DSA-87 et WireGuard des deux extrémités. Le raisonnement cite SYRS-ENV-03 et SYRS-ENV-04. | V5 §2.1, §17.1 | A |
| SRS-NEG-050 | **Forme du PSK statique.** La gateway doit refuser au chargement un PSK statique qui ne fait pas exactement 32 octets. | La configuration entière est refusée, au démarrage comme au rechargement ; l'erreur ne cite pas la valeur. | V5 §9.1 | T |
| SRS-NEG-051 | **Fermeture après refus.** La gateway doit fermer la connexion après chaque réponse `rejected`. | Un nouvel essai demande une nouvelle connexion, donc un nouveau décompte des quotas. | V5 §5.3 | T |
| SRS-NEG-052 | **Places par source.** La gateway ne doit pas servir plus de PAR-57 connexions de négociation à la fois pour une même source. | Une source qui tient PAR-57 connexions est refusée ; une autre source est admise ; la fin d'une connexion rend une place ; un préfixe IPv6 `/64` compte pour une source. | V5 §4.5 | T |

### 4.5 PSK — Cycle de vie du slot PSK

« Pose » désigne l'écriture du PSK candidat dans le plan de données ; « commit »
désigne la signature par laquelle la gateway rend ce candidat définitif.

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-PSK-001 | **Pose avant annonce.** La gateway doit poser le PSK candidat avant de l'annoncer au client. | La réponse signée n'est émise qu'après l'accusé du plan de données. | V5 §13 étape 6 | T |
| SRS-PSK-002 | **Preuve côté gateway.** La gateway ne doit signer un commit qu'après avoir observé un handshake du pair postérieur à la pose du candidat. | Un handshake égal ou antérieur à la référence fait refuser la confirmation à l'échéance. | V5 §11.2 | T C |
| SRS-PSK-003 | **Preuve côté Orion.** Orion ne doit envoyer sa confirmation qu'après avoir observé un handshake postérieur à sa propre pose. | Un handshake récent mais antérieur à la pose ne suffit pas. | V5 §11.2 | T C |
| SRS-PSK-004 | **Restauration.** Tout échec antérieur au commit doit restaurer l'état précédent du slot. | Vrai aussi si la tâche est annulée ou la connexion détruite. | V5 §11.3 | T |
| SRS-PSK-005 | **Point de non-retour.** Après la signature du commit, aucune opération ne doit restaurer l'état précédent du slot. | Vrai même si le commit n'atteint jamais le client. | V5 §11.2 | T |
| SRS-PSK-006 | **Confiance au commit.** La gateway doit refuser le commit si le client n'est plus digne de confiance à cet instant. | Cas : certificat expiré ou révoqué, épingle modifiée, émetteur retiré depuis la requête. | V5 §11.2 | T |
| SRS-PSK-007 | **Plancher durable.** Le plancher de mode du pair doit être synchronisé sur disque avant la signature du commit. | Après une coupure juste après le commit, le plancher relu est le nouveau. | V5 §11.2 | T |
| SRS-PSK-008 | **Plancher monotone.** Le plancher de mode ne doit baisser que par une modification locale de la configuration suivie d'un redémarrage. | Aucun message, appel d'API ou rechargement à chaud ne l'abaisse. | V5 §14 | T |
| SRS-PSK-009 | **Génération périmée.** Une opération décidée sur une génération périmée du slot ne doit rien écrire. | Le plan de données et le slot sont inchangés. | V5 §11.1 | T |
| SRS-PSK-010 | **Priorité au retrait.** Le retrait d'un pair doit l'emporter sur toute opération concurrente. | Quel que soit l'entrelacement, le pair finit absent du plan de données et de la configuration. | V5 §11.1 | T |
| SRS-PSK-011 | **Repos.** Après une restauration qui suit une pose tentée, la gateway doit refuser toute nouvelle pose pour ce pair pendant PAR-19. | Un refus antérieur à la pose n'arme pas ce repos. | V5 §4.5 | T |
| SRS-PSK-012 | **PSK négocié en mémoire seule.** Un PSK négocié ne doit jamais être écrit sur disque. | Aucun fichier de la gateway ni du poste ne le contient, sous aucune forme. | V5 §12.5 | T I |
| SRS-PSK-013 | **Fin de vie par l'âge.** La gateway doit demander le retrait d'un PSK `ml_kem` du plan de données quand son âge atteint PAR-08. | Rien avant ; la demande part au plus PAR-07 après le seuil. L'âge se compte depuis la pose. Un PSK en préparation relève de SRS-PSK-028, un retrait refusé de SRS-PSK-052 et SRS-PSK-058. | V5 §12.3 | T |
| SRS-PSK-014 | **Horloge manipulée.** L'âge d'un PSK ne doit être réduit ni par un recul de l'horloge ni par une mise en veille. | L'âge retenu est le plus grand de ceux que donnent les horloges de SDD-MEC-12. | V5 §12.3 | T |
| SRS-PSK-015 | **Pair silencieux.** La gateway doit demander le retrait du PSK `ml_kem` d'un pair sans handshake depuis PAR-10. | À 299 s de silence, le PSK n'est pas à retirer ; à 300 s, il l'est. La demande de retrait part au plus deux fois PAR-07 après ce seuil. | V5 §12.4 | T C |
| SRS-PSK-016 | **Renouvellement.** Orion doit lancer le renouvellement du PSK à PAR-12 de l'une ou l'autre limite. | Déclenchement à 19 h 12 d'âge ou à 80 Gio ; rien avant. | V5 §12.3 | T C |
| SRS-PSK-017 | **Renouvellement dans le tunnel.** Le renouvellement doit passer dans le tunnel quand sa MTU porte QUIC. | Aucun paquet de négociation ne part vers le port public. | V5 §7.6 | T |
| SRS-PSK-018 | **Renouvellement manqué.** Un renouvellement qui échoue avant la preuve de handshake doit rétablir l'ancien PSK côté Orion. | Le trafic reprend sous l'ancien PSK sans déconnexion. | V5 §12.3 | T |
| SRS-PSK-019 | **Portée d'une négociation interne.** Une négociation reçue par le tunnel ne doit être acceptée que pour renouveler le slot `ml_kem` validé du pair propriétaire de l'adresse source. | Sont refusés : une première pose, un autre mode, l'adresse d'un autre pair. | V5 §7.6 | T |
| SRS-PSK-020 | **Libération dans le tunnel.** Une libération ne doit être acceptée que si elle arrive par le tunnel. | Le port public la refuse. | V5 §7.5 | T C |
| SRS-PSK-021 | **Déconnexion bornée.** L'échec d'une libération ne doit pas retarder la déconnexion de plus de PAR-21. | Vrai aussi si la lecture de l'identité ou le réseau ne répond pas. | V5 §12.2 | T |
| SRS-PSK-022 | **Reprise automatique.** Orion doit renégocier de lui-même quand l'âge du handshake d'un tunnel négocié atteint PAR-06. | La négociation part sans geste de l'utilisateur et sans démonter l'adaptateur. | V5 §12.5 | T C |
| SRS-PSK-023 | **Compteur épuisé.** La gateway doit refuser toute nouvelle réservation quand le compteur de générations du pair est épuisé. | Le client reçoit `internal`, le compteur ne revient jamais à zéro et rien n'est posé. | V5 §11.1 | T |
| SRS-PSK-024 | **Une transaction à la fois.** Un pair ne doit avoir qu'une transaction en préparation à la fois. | La seconde est refusée et ne peut pas défaire la première. | V5 §11.1 | T |
| SRS-PSK-025 | **Ancien PSK détruit.** L'ancien PSK conservé pour restauration doit être détruit à la signature du commit. | Pendant la préparation, il n'existe qu'en mémoire et ne sert qu'à restaurer. Après le commit, aucune structure de la gateway ne le contient plus. | V5 §11.2, §12.2 | T |
| SRS-PSK-026 | **Référence de handshake.** La gateway doit relever sa référence de handshake après la pose acquittée et avant de répondre. | Un handshake survenu sous l'ancien PSK avant la pose ne vaut pas preuve. | V5 §11.2 | T |
| SRS-PSK-027 | **Référence inconnue.** Orion ne doit accepter aucun handshake comme preuve tant que sa référence est inconnue. | Une lecture en erreur n'est pas traitée comme « aucun handshake ». | V5 §11.2 | T |
| SRS-PSK-028 | **Préparation protégée.** Une échéance ou une récupération ne doit jamais viser un PSK en préparation. | Un slot en préparation n'apparaît pas parmi les PSK à retirer. | V5 §11.1 | T |
| SRS-PSK-029 | **PSK restauré déjà échu.** Un PSK restauré dont l'échéance ou la récupération est déjà due doit être retiré dès la fin de la restauration. | Vrai même si la connexion est détruite. Sans lecture du plan de données, seule la durée est jugée aussitôt. | V5 §11.1 | T |
| SRS-PSK-030 | **Retrait refusé.** Un retrait de PSK dont l'écriture échoue doit laisser le slot inchangé. | Le slot reste occupé par le même PSK et la même génération. | V5 §11.3 | T |
| SRS-PSK-031 | **Restauration refusée.** Si la restauration échoue, le pair doit rester fermé à toute autre préparation. | Seuls le rouvrent : une restauration réussie, le commit prouvé de son propriétaire, son retrait, un redémarrage. | V5 §11.3 | T |
| SRS-PSK-032 | **Silence et horloge.** Un saut de l'horloge murale ne doit jamais avancer la récupération pour silence. | Vrai dans les deux sens, pour un pair qui parle encore. | V5 §12.4 | T |
| SRS-PSK-033 | **Début du silence.** La gateway doit exclure du calcul du silence toute période antérieure au commit du slot. | Un handshake plus ancien que le slot ne le fait pas récupérer. | V5 §12.4 | T |
| SRS-PSK-034 | **Handshake forcé.** Lors d'un renouvellement, Orion doit provoquer un nouveau handshake WireGuard sous le PSK candidat. | Le handshake a lieu sans attendre la rotation spontanée de WireGuard. | V5 §12.3 | T C |
| SRS-PSK-035 | **Annulation avant preuve.** Orion doit rétablir l'ancien PSK si la tâche de renouvellement est annulée avant la preuve. | Vrai pour une annulation à n'importe quel point d'attente. | V5 §12.3 | T |
| SRS-PSK-036 | **Nouvel essai.** Orion doit retenter un renouvellement manqué selon les délais de PAR-36. | Les attentes successives sont 1, 2, 4, 8 puis 15 min. | V5 §12.3 | T |
| SRS-PSK-037 | **Redémarrage.** Un redémarrage de la gateway doit laisser tous les slots sans PSK négocié. | Aucun PSK `ml_kem` n'est présent après le démarrage. | V5 §12.5 | I C |
| SRS-PSK-038 | **Changement de profil.** Avant de changer de profil, Orion doit tenter de libérer l'ancien PSK dans l'ancien tunnel. | Vrai aussi pour un profil devenu générique sous le même nom. | V5 §12.2 | T |
| SRS-PSK-039 | **PSK statique permanent.** Un PSK statique ne doit ni expirer, ni être retiré par une libération ou une récupération. | Ces trois opérations sont sans effet sur lui. | V5 §12.2 | T |
| SRS-PSK-040 | **Renouvellement manuel hors tunnel.** Orion doit refuser un renouvellement demandé par l'utilisateur hors d'un tunnel `ml_kem` monté. | Le refus est affiché et aucun message ne part. | V5 §12.3 | T |
| SRS-PSK-041 | **Écriture limitée au plancher.** L'élévation d'un plancher ne doit modifier que cette valeur dans le fichier de configuration. | Un autre changement fait entre-temps dans le fichier est conservé. | V5 §11.2 | T |
| SRS-PSK-042 | **Mémoire après restauration refusée.** Après une restauration refusée par le plan de données, la configuration en mémoire doit porter le PSK précédent. | Toute réécriture ultérieure du pair pose ce PSK, jamais le candidat. | V5 §11.3 | T |
| SRS-PSK-043 | **Pose refusée.** La gateway doit refuser la requête si la pose du candidat échoue. | Le client reçoit `internal` et l'état précédent du slot est rétabli. | V5 §13 étape 6 | T |
| SRS-PSK-044 | **Réadmission à vide.** La réadmission d'un pair doit repartir d'un slot vide. | Ni PSK, ni transaction, ni génération de l'ancienne admission ne sont repris. | V5 §11.1 | T |
| SRS-PSK-045 | **Fin de vie par le volume.** La gateway doit demander le retrait d'un PSK `ml_kem` du plan de données quand son volume atteint PAR-09. | Rien avant ; la demande part au plus deux fois PAR-07 après le seuil. Le volume se compte depuis le commit, dans les deux sens. | V5 §12.3 | T |
| SRS-PSK-046 | **Renouvellement complet.** Un renouvellement doit être une transaction entièrement nouvelle. | Clé ML-KEM, nonces, défi et identifiant diffèrent de ceux de la précédente. | V5 §12.3 | T |
| SRS-PSK-047 | **Tunnel trop étroit.** Orion ne doit renouveler par le port public que si la MTU du tunnel ne porte pas QUIC. | Une route impossible à établir est un échec, pas un repli. | V5 §7.6 | T |
| SRS-PSK-048 | **Garder le nouveau PSK.** Après la preuve de handshake, Orion doit garder le nouveau PSK même si la confirmation échoue. | L'ancien PSK n'est pas reposé. | V5 §12.3 | T |
| SRS-PSK-049 | **Libération ciblée.** Une libération ne doit agir que sur la transaction validée qu'elle nomme, chez le pair appelant. | Une autre transaction, un autre pair ou un slot en préparation : aucun effet. | V5 §7.5 | T |
| SRS-PSK-050 | **Reprise bornée.** La reprise automatique doit s'arrêter après PAR-20 tentatives. | L'état passe à l'échec, adaptateur monté. | V5 §12.5 | T |
| SRS-PSK-051 | **Référence illisible.** La gateway doit défaire la pose si elle ne peut pas relever sa référence de handshake. | L'état précédent du slot est rétabli et la requête refusée. | V5 §11.2 | T |
| SRS-PSK-052 | **Nouvel essai de retrait.** La gateway doit retenter un retrait de PSK refusé à chaque période PAR-07. | Les essais continuent jusqu'à la réussite. | V5 §11.3 | T |
| SRS-PSK-053 | **Limite côté Orion.** Orion doit effacer son PSK `ml_kem` quand il atteint l'une de ses deux limites. | À 100 %, le PSK est effacé et les renouvellements cessent. | V5 §12.3 | T |
| SRS-PSK-054 | **Libération interrompue.** Orion doit reprendre une libération interrompue avant la fin d'un changement de profil. | Le reçu de l'ancien PSK est gardé tant que l'essai n'est pas terminé. | V5 §12.2 | T |
| SRS-PSK-055 | **Renouvellements simultanés.** Orion doit refuser un renouvellement manuel pendant un autre renouvellement. | Le refus est affiché ; le renouvellement en cours continue. | V5 §12.3 | T |
| SRS-PSK-056 | **Réservation atomique.** La gateway doit réserver la génération d'une transaction et passer le slot à `preparing` en une seule opération indivisible. | Aucune opération concurrente n'observe une génération réservée sans sa transaction, ni une transaction sans sa génération. La réservation précède toute écriture dans le plan de données. | V5 §11.1 | T |
| SRS-PSK-057 | **Identité disparue du fichier.** La gateway doit refuser le commit si le fichier de configuration ne porte plus le pair avec l'identité PQ qui négocie. | Cas : pair absent, pair sans identité PQ, identité PQ remplacée. Le fichier et le plancher sont inchangés. | V5 §11.2 | T |
| SRS-PSK-058 | **Blocage au plafond.** La gateway doit bloquer le trafic d'un pair dont le PSK `ml_kem` atteint PAR-55 ou PAR-56 sans avoir pu être retiré. | Un flux continu s'arrête au plafond même si le plan de données refuse chaque retrait. Aucun autre pair n'est coupé. Le blocage cesse au retrait du PSK ou au commit d'un nouveau. | V5 §12.3 | T C |
| SRS-PSK-059 | **Succès après commit.** Lors d'une négociation, Orion ne doit afficher `up` qu'après avoir vérifié le commit. | Un handshake réussi ne suffit pas. Exception : l'ancien tunnel, dont le reçu est encore valide. | V5 §7.4, §13 étape 9 | T |
| SRS-PSK-060 | **Preuve propre au candidat.** Un handshake fait avec l'ancien PSK ne doit jamais valoir preuve du candidat. | Mesuré sous Linux et sous Windows, avec un handshake provoqué pendant la pose. Repose sur SYRS-ENV-03 et SYRS-ENV-13. | V5 §11.2 | C |
| SRS-PSK-061 | **Reçu conservé.** Orion doit garder le reçu de l'ancien PSK tant que la confirmation de son remplaçant n'est pas partie. | Après un échec avant ce point, une déconnexion libère encore l'ancienne transaction. | V5 §12.5 | T |
| SRS-PSK-062 | **Fin de préparation.** Une transaction annulée avant son commit doit libérer le slot dès que sa restauration est acceptée. | Vrai pour une fermeture, une tâche annulée et un délai dépassé. Deux restaurations refusées : SRS-PSK-031. | V5 §11.3 | T |
| SRS-PSK-063 | **Libération uniforme.** La réponse à une libération authentifiée doit être la même qu'elle ait retiré un PSK ou non. | Statut `204` sans contenu. Cas sans effet : slot vide, ancienne transaction, préparation en cours ; de même un échec qui dépend du slot, écriture du plan de données ou génération épuisée, journalisé. | V5 §7.5 | T |
| SRS-PSK-064 | **Réparation espacée.** Depuis l'échec, Orion doit espacer ses tentatives automatiques. | La première part aussitôt, la deuxième après 1 minute, la troisième après 2 minutes ; la dernière est annoncée. | V5 §12.5 | T |
| SRS-PSK-065 | **Geste prioritaire.** Une connexion ou une déconnexion demandée par l'utilisateur doit annuler la réparation automatique en cours. | Les deux ne s'exécutent jamais en même temps. | V5 §12.5 | T |
| SRS-PSK-066 | **PSK sans reçu.** Orion doit retirer du pilote, à PAR-08 ou PAR-09, un PSK `ml_kem` posé qu'aucun reçu ne porte. | Le compte part de la pose. Un certificat expiré n'empêche pas le retrait. Un PSK statique n'est pas concerné. | V5 §12.2 | T |
| SRS-PSK-067 | **Restauration reprise.** La gateway doit redemander à chaque période PAR-07 une restauration de PSK que le plan de données a refusée. | Le pair peut négocier de nouveau dès qu'elle est acceptée, sans redémarrage. | V5 §11.3 | T |
| SRS-PSK-068 | **Pas de tunnel sans négociation.** La gateway ne doit pas laisser un pair de plancher `ml_kem` ouvrir un tunnel avec sa seule clé WireGuard. | Vrai après une première admission, un démarrage, un retrait du PSK et un candidat annulé. Le pair se reconnecte en négociant. | V5 §11.1 | T |

### 4.6 ADM — Admission et enrôlement

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-ADM-001 | **Identité liée.** L'admission d'un pair Helios doit lier sa clé WireGuard, son certificat TLS et son certificat PQ. | Les trois empreintes figurent dans l'entrée du pair, sous forme canonique. | V5 §14 | T |
| SRS-ADM-002 | **Certificat déjà pris.** La gateway doit refuser d'admettre un certificat déjà lié à un autre pair. | Vrai pour l'empreinte TLS comme pour l'empreinte PQ. | V5 §20.1 | T |
| SRS-ADM-003 | **Plancher initial.** Toute nouvelle admission doit recevoir `ml_kem` comme plancher. | Une admission demandée avec un plancher inférieur est refusée. | V5 §14 | T |
| SRS-ADM-004 | **Keepalive posé.** La gateway doit poser elle-même un keepalive non nul pour tout pair négocié. | Sans valeur déclarée, PAR-05 s'applique. | V5 §12.1 | T |
| SRS-ADM-005 | **Source d'une modification.** Une modification de la table des pairs ne doit jamais partir de la vue publique expurgée. | Après une admission, les PSK des autres pairs sont intacts. | ADR-004 §4 | T I |
| SRS-ADM-006 | **Retrait effectif.** Le retrait d'un pair doit le supprimer du plan de données sans redémarrage. | Par l'API : la réponse part quand le retrait est écrit et mis en file, avant la coupure. Par le fichier : relecture toutes les PAR-49. Ensuite, aucun paquet du pair n'est relayé. Délai maximal à fixer : PERF-12. | V5 §11.1 | T C |
| SRS-ADM-007 | **Clés créées sur le poste.** Les clés privées d'un client doivent être créées sur son poste. | Aucune commande de la gateway ou de l'opérateur ne produit de clé privée de client. | V5 §15.1 | T |
| SRS-ADM-008 | **Invitation authentique.** Orion doit refuser une invitation dont la signature `CA-PQ` est invalide. | Un seul octet modifié suffit. | V5 §15.2 | T |
| SRS-ADM-009 | **Consommer avant d'émettre.** L'invitation doit être consommée et synchronisée avant l'émission d'un certificat. | Après une coupure entre les deux étapes, l'invitation est consommée et aucun second certificat n'est possible. | V5 §15.2 | T |
| SRS-ADM-010 | **Empreinte confirmée.** Orion ne doit produire aucune demande d'enrôlement avant la confirmation manuelle de l'empreinte de `CA-PQ`. | Une confirmation fausse ne crée ni clé ni demande. | V5 §15.2 | T |
| SRS-ADM-011 | **Preuve de possession.** Une demande d'enrôlement doit prouver la possession des trois clés privées. | Une preuve faite avec une autre clé est refusée. | V5 §15.2 | T |
| SRS-ADM-012 | **Profil authentique.** Orion doit refuser un document de profil qui n'est pas signé par la `CA-PQ` épinglée. | Rien n'est enregistré. | V5 §15.3 | T |
| SRS-ADM-013 | **Réadmission explicite.** Réadmettre une clé retirée doit exiger une invitation qui l'autorise explicitement. | Une invitation ordinaire est refusée pour cette clé. | V5 §15.2 | T |
| SRS-ADM-014 | **Changement d'identité.** Changer l'empreinte TLS ou PQ admise d'un pair doit valoir retrait puis réadmission. | Le slot est vidé et le pair reposé sans PSK, sauf un PSK statique neuf fourni avec la nouvelle identité. | V5 §11.1 | T |
| SRS-ADM-015 | **Pose périmée.** Une pose de PSK décidée sous une admission retirée depuis doit être refusée. | Le pair réadmis ne reçoit pas ce PSK. | V5 §11.1 | T |
| SRS-ADM-016 | **PSK d'une ancienne admission.** Une configuration construite avant le retrait d'un pair ne doit pas rétablir ses PSK. | Publiée après la réadmission, elle laisse le slot tel quel. | V5 §11.1 | T |
| SRS-ADM-017 | **Publication ancienne et PSK.** Une publication construite avant une écriture de PSK ne doit pas défaire cette écriture. | Vrai pour un commit, une libération et une préparation en cours. | V5 §11.1 point 4 | T |
| SRS-ADM-018 | **Publication ancienne et plancher.** Une publication ne doit abaisser ni un plancher ni une épingle relevés depuis sa construction. | Vrai en mémoire et dans le fichier. | V5 §11.1 point 4, §14 | T |
| SRS-ADM-019 | **PSK statique remplacé.** Un PSK statique que le pair a déjà tenu puis remplacé ne doit pas être reposé. | Le PSK en cours reste en place, quel que soit le nombre de publications. | V5 §11.1 point 4 | T |
| SRS-ADM-020 | **Purge de la table scellée.** Le retrait à chaud d'un pair, sa réadmission ou la modification d'une de ses épingles doit purger son PSK de la table scellée. | Après redémarrage, l'ancien PSK ne revient pas. | V5 §11.1 point 1 | T |
| SRS-ADM-021 | **Retrait prioritaire sur le fichier.** Le retrait d'un pair doit s'appliquer même si le fichier est verrouillé ou refusé pour une autre raison. | Le pair est retiré du fichier ; les autres entrées sont intactes. | V5 §11.2 | T |
| SRS-ADM-022 | **PQ obligatoire.** L'admission d'un pair Helios sans certificat PQ doit être refusée. | Rien n'est écrit. | V5 §14, §19 | T |
| SRS-ADM-023 | **Clé déjà prise.** La gateway doit refuser d'admettre une clé WireGuard déjà liée à un autre pair. | L'entrée existante est inchangée. | V5 §20.1 | T |
| SRS-ADM-024 | **Keepalive nul.** Un keepalive nul doit être refusé pour un pair négocié. | Vrai à l'admission et au chargement de la configuration. | V5 §12.1 | T |
| SRS-ADM-025 | **Documents sans clé privée.** Aucun document échangé pour l'enrôlement ne doit contenir une clé privée de client. | Vrai de la demande, de l'invitation et du profil ; un profil qui en contient une est refusé. | V5 §15.1 | T |
| SRS-ADM-026 | **Profil d'une autre gateway.** Orion doit refuser un profil dont la gateway n'est pas celle nommée par l'invitation. | La clé WireGuard et l'empreinte du certificat de gateway sont comparées ; rien n'est enregistré. | V5 §15.2 | T |
| SRS-ADM-027 | **Durée d'une invitation.** La durée de validité d'une invitation ne doit pas dépasser PAR-24. | Une fenêtre plus longue est refusée à l'émission et à la vérification. | V5 §15.2 | T |
| SRS-ADM-028 | **Invitation à usage unique.** Le poste opérateur doit refuser une invitation déjà consommée. | Aucun second certificat n'est émis. | V5 §15.2 | T |
| SRS-ADM-029 | **Demande liée à l'invitation.** Le poste opérateur doit refuser une demande d'enrôlement qui ne nomme pas l'invitation présentée. | La comparaison porte sur l'empreinte de l'invitation. | V5 §15.2 | T |
| SRS-ADM-030 | **Profil d'une autre demande.** Orion doit refuser un document de profil qui ne répond pas à sa propre demande. | Des certificats qui ne portent pas les clés locales sont refusés. | V5 §15.3 | T |
| SRS-ADM-031 | **Purge retentée.** Une purge manquée de la table scellée doit être retentée à chaque publication jusqu'à sa réussite. | L'échec est journalisé à chaque essai. | V5 §11.1 point 1 | T |
| SRS-ADM-032 | **Avertissement de retrait.** Un retrait qui a passé outre un verrou doit avertir l'appelant. | L'API et la commande rendent un avertissement qui nomme le fichier. | V5 §11.2 | T |
| SRS-ADM-033 | **Ancien PSK refusé par l'API.** L'API doit refuser une configuration qui fournit un PSK statique déjà remplacé. | Réponse `409`, avant toute écriture. | V5 §11.1 point 4 | T |
| SRS-ADM-034 | **Couper avant de signer.** Lors de la révocation d'un poste, Orion doit retirer son admission avant d'engager la signature de la révocation. | Le tunnel du poste est coupé même si Astra ou les clés matérielles sont indisponibles. | ADR-008 amendement du 9 novembre | T |
| SRS-ADM-035 | **Invitation expirée.** Une invitation expirée doit être refusée. | Par Orion avant de produire une demande, et par le poste opérateur avant d'émettre un certificat. | V5 §15.2 | T |
| SRS-ADM-036 | **Invitation révoquée.** Le poste opérateur doit refuser une invitation révoquée. | Aucun certificat n'est émis ; l'invitation reste révoquée. | V5 §15.2 | T |
| SRS-ADM-037 | **Secret X25519 nul.** Une preuve de possession WireGuard dont le secret X25519 est nul doit être refusée. | Une invitation qui porte un point d'ordre faible ne donne aucune preuve. | V5 §15.2 | T |
| SRS-ADM-038 | **Demandes concurrentes.** De deux demandes présentées en même temps sur une même invitation, une seule au plus doit être acceptée. | Vrai aussi pour deux processus. | V5 §15.2 | T |
| SRS-ADM-039 | **Certificats uniques au chargement.** La gateway doit refuser une configuration où deux pairs partagent un certificat TLS ou PQ. | Au démarrage comme au rechargement ; l'erreur nomme les deux pairs. | V5 §3.3 | T |
| SRS-ADM-040 | **PSK d'une autre admission au démarrage.** Au démarrage, la gateway ne doit pas donner à un pair un PSK statique enregistré pour une autre admission. | Après un retrait et une réadmission par `peer add`, ou un changement d'épingle, démon arrêté : le pair n'a ni son ancien PSK ni la clé nulle ; l'entrée n'est pas détruite ; une table de l'ancien format ne perd aucun PSK. | V5 §11.1 point 1 | T |
| SRS-ADM-041 | **Retraits simultanés.** Un retrait par l'API ne doit pas remettre un pair qu'un autre retrait par l'API a ôté. | Vrai aussi si le verrou n'est pas obtenu ou si le fichier n'est pas applicable à chaud. | V5 §11.2 | T |
| SRS-ADM-042 | **Une clé, un pair.** Une configuration qui déclare deux fois la même clé WireGuard doit être refusée, quelle que soit son écriture. | Base64 et hexadécimal désignent la même clé. | V5 §11.1 | T |
| SRS-ADM-043 | **Configuration lue avant d'écrire.** `POST /api/network` ne doit rien écrire si la configuration a changé depuis la lecture dont son corps est parti. | Réponse `409` si la version renvoyée est dépassée, `428` si elle manque. Un retrait et un changement d'interface montante changent la version. | V5 §11.2 | T |
| SRS-ADM-044 | **Admission par les feuilles.** Sur une gateway qui a un domaine de confiance, `heliosd peer add` doit tirer des deux feuilles du poste les empreintes qu'il épingle. | La ligne donnée par Orion, sans empreinte, admet le poste. Une empreinte donnée qui ne désigne pas la feuille est refusée. | OPERATOR-TOOLING, premier administrateur | T |
| SRS-ADM-045 | **Admission signée.** La gateway ne doit admettre par le guichet que sur une admission que sa `CA-PQ` a signée pour elle. | Une autre autorité, un autre domaine, une autre époque, une autre gateway, une fenêtre dépassée ou de plus de PAR-61 sont refusés ; rien n'est écrit. | ADR-010, V5 §15.5 | T |
| SRS-ADM-046 | **Guichet sans droit d'administration.** La gateway ne doit jamais accorder `admin` par le guichet. | Le pair admis n'est pas administrateur ; l'admission n'a pas de champ pour le demander. | ADR-010, V5 §15.5 | T |
| SRS-ADM-047 | **Admission à usage unique.** La gateway doit enregistrer `request_id` durablement avant d'admettre. | Après un retrait, la même admission est refusée ; un autre objet sous le même `request_id` l'est aussi. | ADR-010, V5 §15.5 | T |
| SRS-ADM-048 | **Réadmission par le guichet.** La gateway doit refuser au guichet une clé retirée sans `allow_readmission`. | Une admission ordinaire est refusée ; une admission qui autorise la réadmission aboutit. | ADR-010, V5 §15.5 | T |
| SRS-ADM-049 | **Réponse perdue.** La gateway doit rendre le même export à une admission renvoyée dont le pair est toujours admis. | La table des pairs ne change pas. | ADR-010, V5 §15.5 | T |
| SRS-ADM-050 | **Réponse signée.** Orion ne doit lire un export reçu du guichet qu'après avoir vérifié la signature de la gateway. | La clé vient d'un certificat PQ vérifié sous la `CA-PQ` du coffre ; la signature couvre l'empreinte de l'admission et les octets de l'export. | ADR-010, V5 §15.5 | T |
| SRS-ADM-051 | **Refus unique.** Le guichet doit répondre le même refus quelle qu'en soit la cause. | La réponse ne dit ni motif ni état d'admission ; le motif va au journal de la gateway. | ADR-010, V5 §15.5 | T |
| SRS-ADM-052 | **Bornes du guichet.** La gateway doit borner les connexions au guichet à PAR-63, PAR-64 et PAR-65. | Une source au-delà de son quota n'est plus servie ; un message de plus de PAR-67 est refusé ; une connexion ne dure pas plus de PAR-66. | ADR-010, V5 §15.5 | T |
| SRS-ADM-053 | **Ouverture d'un code.** La gateway ne doit ouvrir un code d'appareil que sur un dépôt que sa `CA-PQ` a signé pour elle. | Une autre gateway, un dépôt altéré, une invitation expirée ou de plus de PAR-68 sont refusés. | ADR-011, V5 §15.6 | T |
| SRS-ADM-054 | **Jeton du code.** La gateway ne doit ni garder une demande, ni rendre les demandes ou le document d'un code, sans son jeton. | Un jeton faux reçoit le refus unique ; seule l'invitation se lit sans jeton. | ADR-011, V5 §15.6 | T |
| SRS-ADM-055 | **Bornes des codes.** La gateway doit borner les codes ouverts à PAR-69 et les demandes par code à PAR-70. | Au-delà, le dépôt est refusé ; la même demande redéposée compte pour une. | ADR-011, V5 §15.6 | T |
| SRS-ADM-056 | **Réadmission hors guichet.** `heliosd peer add` et `POST /api/peers` doivent refuser une clé retirée sans demande explicite de réadmission. | Rien n'est écrit sans `--allow-readmission` ou `allow_readmission` ; Orion ne la demande que si l'invitation l'autorise. | V5 §15.2 | T |

### 4.7 PKI — Certificats, Astra et autorité opérateur

« Génération » désigne le couple indissociable formé d'un certificat TLS et d'un
certificat PQ.

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-PKI-001 | **Autorités hors ligne.** Les clés privées `CA-PQ` et `CA-TLS` ne doivent jamais être déchiffrées sur la gateway ni dans Astra. | Aucun chemin de code de ces deux programmes n'ouvre le coffre d'autorité. | ADR-008 §4 | I A |
| SRS-PKI-002 | **Coffre à clé matérielle.** L'ouverture du coffre d'autorité doit exiger une clé matérielle enregistrée, présente et vérifiée. | Sans clé, avec une clé inconnue ou sans vérification de l'utilisateur, le coffre reste fermé. | ADR-008 §4 | T C |
| SRS-PKI-003 | **Délégation étroite.** L'émetteur délégué d'Astra ne doit pouvoir émettre que la génération suivante d'un pair admis et non révoqué. | Sont refusés : une autre gateway, une génération sautée, un motif non délégable, une date hors de la fenêtre déléguée, une durée supérieure à celle déléguée. | ADR-008 §3 | T |
| SRS-PKI-004 | **Politique épinglée.** Une délégation, une campagne ou une autorisation qui porte une autre politique d'émission que celle épinglée doit être refusée. | Vrai même si sa signature est valide. | ADR-008 §3 | T |
| SRS-PKI-005 | **Renouvellement automatique.** Orion doit lancer le renouvellement de son certificat à PAR-32 de sa durée de validité. | Aucun geste de l'utilisateur ni de l'opérateur n'est demandé. | ADR-008 §5 | T C |
| SRS-PKI-006 | **Génération entière.** Un couple de certificats qui mêle deux générations doit être refusé. | Vrai pendant un recouvrement, où chaque moitié est valide seule. | ROT §3.3 | T |
| SRS-PKI-007 | **Deux générations au plus.** Une identité ne doit jamais avoir plus de deux générations acceptées à la fois. | Leur recouvrement ne dépasse pas PAR-22. | ROT §3.2, §4.1 | T |
| SRS-PKI-008 | **Compteur sans saut.** Une génération ou une époque ne doit avancer que de un à la fois. | Un saut et un recul sont refusés. Une répétition suit le tableau de SDD-MEC-14. Exceptions au seul refus du saut, pour une révocation : SRS-PKI-065 et SRS-PKI-066. | ROT §4.2 | T |
| SRS-PKI-009 | **Pas de retour par l'horloge.** Un recul de l'horloge ne doit jamais réactiver une génération retirée. | La génération retirée reste refusée après le recul. | ROT §4.2 | T |
| SRS-PKI-010 | **Certificat expiré.** Un certificat expiré doit être refusé par la négociation. | Vrai quel que soit le statut publié. | ADR-008 §6 | T |
| SRS-PKI-011 | **Récupération contrôlée.** La récupération d'une identité expirée doit exiger la preuve de l'ancienne clé privée et l'accord d'une clé matérielle active. | L'une sans l'autre est refusée. | ADR-008 §6 | T C |
| SRS-PKI-012 | **Candidat abandonné.** Un candidat non validé doit être purgé à l'échéance de son bail, de PAR-23 au plus. | Après l'échéance, le candidat est refusé et absent du registre. | ROT §7.3 | T |
| SRS-PKI-013 | **Double signature du commit.** Valider un candidat doit exiger la signature de la clé active et celle de la clé candidate. | Une seule des deux est refusée. | ROT §7.3 | T |
| SRS-PKI-014 | **Changement de `CA-PQ`.** Le remplacement de `CA-PQ` doit être signé par l'ancienne et par la nouvelle autorité. | Une seule des deux signatures est refusée. | ROT §9.1 | T |
| SRS-PKI-015 | **Annulation d'une transition.** Une transition de gateway ne doit pouvoir être annulée qu'avant sa publication. | Publiée, son annulation est refusée partout. Non publiée, la gateway et Astra l'acceptent même après son activation ; un poste, qui ne sait pas si elle l'a été, la refuse dès l'activation. | ADR-008 §8, ROT §6.3 | T |
| SRS-PKI-016 | **Transition terminée.** Une transition ne doit plus être installée à partir de sa date de fin. | Acceptée une seconde avant, refusée à la date exacte. | ROT §6.3 | T |
| SRS-PKI-017 | **Identité révoquée refusée.** La gateway doit refuser toute nouvelle négociation d'une identité révoquée dès l'enregistrement de la révocation. | Le tunnel déjà monté n'est **pas** coupé : c'est l'objet de SRS-ADM-006. En `ml_kem`, il finit au plus tard à PAR-08. | ROT §10.2 | T |
| SRS-PKI-018 | **Deux clés matérielles.** Changer une autorité, amorcer une gateway ou réadmettre sans continuité doit exiger deux clés matérielles distinctes. | La même clé présentée deux fois est refusée. | ROT §0.2 | T C |
| SRS-PKI-019 | **Durée d'une campagne.** Une campagne ne doit pas rester ouverte plus de PAR-25. | Une durée nulle ou supérieure est refusée. | ROT §0.9 | T |
| SRS-PKI-020 | **Campagne et origine publique.** L'origine publique d'Astra ne doit pas permettre d'ouvrir une campagne. | La route publique répond toujours par un refus. | ROT §12.5 | T |
| SRS-PKI-021 | **Canal d'Astra.** Le canal entre Astra et la gateway doit être un TLS 1.3 à certificats épinglés des deux côtés et échange de clés éphémère. | Sont refusés : TLS 1.2, la reprise de session, les données anticipées, une identité non épinglée. | ROT §8.3 | T C |
| SRS-PKI-022 | **Échanges dans le tunnel.** Quand un tunnel est monté, les échanges de certificats doivent y passer. | Un échec dans le tunnel est rendu comme échec, sans essai par l'origine publique. | ADR-008 §2 | T |
| SRS-PKI-023 | **Statut réservé au porteur.** Le statut public d'un certificat ne doit être rendu qu'à celui qui prouve la clé PQ correspondante. | Preuve fausse et pair inconnu reçoivent la même réponse. | ROT §8.2 | T |
| SRS-PKI-024 | **Journal chaîné.** Toute altération du journal d'audit d'Astra doit être détectée au chargement. | Une entrée modifiée ou retirée rompt la chaîne et fait refuser le démarrage. | ADR-008 §1 | T |
| SRS-PKI-025 | **Durée à l'émission.** L'émission d'un certificat PQ d'une durée supérieure à PAR-26 doit être refusée. | 825 jours acceptés, une seconde de plus refusée, par tous les outils d'émission. | V5 §3.4 | T |
| SRS-PKI-026 | **Certificat émis par `CA-PQ`.** Une nouvelle gateway doit refuser tout certificat PQ qui n'est pas émis par `CA-PQ` pour sa propre clé. | Un certificat auto-signé ou émis pour une autre clé est refusé. | ROT §13.1 | T |
| SRS-PKI-027 | **Tunnel sans Astra.** L'indisponibilité d'Astra ne doit pas couper un tunnel monté. | Astra arrêtée, le trafic continue et le PSK se renouvelle. | ADR-008 §5 | T A |
| SRS-PKI-028 | **Autorité du registre.** Dès que le registre de certificats a une fiche pour un pair, elle seule doit déterminer les certificats acceptés de ce pair. | Les épingles de `network.toml` servent en l'absence de fiche. De nouvelles épingles que la fiche contredit sont refusées, sans couper le pair. | ROT §10.2 | T |
| SRS-PKI-029 | **Registre illisible.** Un registre de certificats présent mais illisible doit empêcher le démarrage de la gateway. | L'erreur nomme le fichier ; les épingles de `network.toml` ne sont pas utilisées. | ROT §10.2 | T |
| SRS-PKI-030 | **Publiée avant l'envoi.** Une transition de gateway doit être enregistrée comme publiée avant l'envoi de son premier octet. | Si l'enregistrement échoue, rien n'est envoyé. | ROT §6.3 | T |
| SRS-PKI-031 | **Service de la nouvelle identité.** La gateway ne doit servir sa nouvelle identité qu'une fois la transition publiée et sa date d'activation passée. | Une seule des deux conditions laisse l'ancienne identité servie. | ROT §6.3 | T C |
| SRS-PKI-032 | **Transition répétée.** Une transition ou une validation déjà appliquée doit être sans effet si ses octets sont identiques. | La réponse est un succès et l'état ne change pas. Le même compteur avec d'autres octets est refusé. Les révocations suivent SRS-PKI-061 et SRS-PKI-064. | ROT §4.2 | T |
| SRS-PKI-033 | **Deux ancres au plus.** Une même autorité ne doit jamais avoir plus de deux ancres acceptées à la fois. | Trois changements successifs n'en laissent jamais trois. | ROT §9.2, §9.4 | T |
| SRS-PKI-034 | **Mise à jour de confiance entière.** Une mise à jour de confiance doit s'appliquer en entier ou pas du tout. | Un objet refusé laisse tout l'état antérieur en place. | ROT §8.1.1 | T |
| SRS-PKI-035 | **Révocation mémorisée.** Une empreinte révoquée doit rester mémorisée jusqu'à la fin de sa validité signée. | Elle est refusée pendant tout ce temps, rotations comprises. | ROT §10.2 | T |
| SRS-PKI-036 | **Bail jugé par la gateway.** La gateway doit juger le bail d'un candidat sur sa propre horloge. | Une validation reçue à l'échéance est refusée, quelle que soit la date qu'elle porte. | ROT §7.3 | T |
| SRS-PKI-037 | **Retour temporaire.** Un retour à l'ancienne identité de la gateway ne doit être possible que pendant le recouvrement. | Avant ou après, la demande est refusée. | ROT §4.4 | T |
| SRS-PKI-038 | **Candidat enregistré d'abord.** Orion doit enregistrer un candidat vérifié avant d'en envoyer la validation. | Après une coupure, le candidat est retrouvé et la validation reprise. | ROT §7.3 | T |
| SRS-PKI-039 | **Jeton étroit.** Un jeton de capacité d'Astra ne doit valoir que pour une opération, un manifeste, un coffre et un usage. | Changer un seul de ces éléments le fait refuser ; sa validité ne dépasse pas PAR-37. | ROT §8.2 | T |
| SRS-PKI-040 | **Refus indiscernables.** Le refus d'une opération inconnue et celui d'une opération expirée doivent être identiques pour l'appelant. | Même code et même corps. | ROT §8.2, §8.5.4 | T |
| SRS-PKI-041 | **Clés de secours.** Chacune des clés matérielles enregistrées doit suffire à ouvrir le coffre d'autorité. | Le coffre garde PAR-35 clés ; un retrait qui descendrait sous ce minimum est refusé. | ADR-008 §4 | T C |
| SRS-PKI-042 | **Époque consommée.** L'époque d'une transition annulée doit rester consommée. | La transition suivante porte l'époque d'après. | ADR-008 §8 | T |
| SRS-PKI-043 | **Révocation prioritaire.** Une révocation doit l'emporter sur tout candidat, toute validation et toute promotion en cours. | Quel que soit l'ordre d'arrivée, l'identité finit révoquée. | ROT §10.2 | T |
| SRS-PKI-044 | **Pas de révocation programmée.** Astra doit refuser une révocation dont la date d'effet est dans le futur. | Rien n'est enregistré ni distribué. | ROT §10.1, §10.2 | T |
| SRS-PKI-045 | **Ouverture sans pouvoir.** L'ouverture d'une campagne ne doit rien autoriser par elle-même. | Sans approbation par clé matérielle, aucun objet n'est signé. | ROT §0.9 | T |
| SRS-PKI-046 | **Point d'entrée des campagnes.** Une campagne ne doit pouvoir s'ouvrir que par la porte locale d'Astra ou par la route opérateur dans le tunnel. | Toute autre route répond par un refus. | ROT §0.9 | T |
| SRS-PKI-047 | **Registre divergent.** Astra doit refuser de démarrer sur un registre qui ne prolonge pas la dernière tête connue. | Un registre tronqué ou bifurqué est refusé. | ADR-008 §1 | T |
| SRS-PKI-048 | **Durée à la vérification.** La vérification d'un certificat PQ d'une durée supérieure à PAR-26 doit échouer. | Vrai côté gateway comme côté Orion, même si la signature est valide. | V5 §3.4 | T |
| SRS-PKI-049 | **Certificat non prolongé.** L'indisponibilité d'Astra ne doit pas prolonger la validité d'un certificat. | À son échéance, le certificat est refusé même si Astra n'a pas pu le renouveler. | ADR-008 §5 | T A |
| SRS-PKI-050 | **État local changé.** Une mise à jour de confiance doit être refusée si l'état local a changé depuis la demande. | L'état local est inchangé après le refus. | ROT §8.1.1 | T |
| SRS-PKI-051 | **Registre de révocations plein.** Une révocation qui dépasse la capacité PAR-40 doit être refusée, sauf celle de la gateway elle-même. | Aucune révocation encore utile n'est oubliée ; une révocation échue libère sa place. Liste pleine, la révocation de la gateway s'applique et le journal porte une erreur. | ROT §10.2 | T |
| SRS-PKI-052 | **Retour sans compteur.** Un retour temporaire à l'ancienne identité ne doit modifier aucun compteur. | Génération et époque sont identiques avant et après. | ROT §4.4 | T |
| SRS-PKI-053 | **Candidat confirmé.** Orion ne doit utiliser un candidat qu'après la confirmation de la gateway. | Jusque-là, l'ancienne génération est présentée. | ROT §7.3 | T |
| SRS-PKI-054 | **Compteur durable.** Une génération ou une époque doit être enregistrée durablement avant de prendre effet. | Si l'écriture échoue, l'ancienne valeur reste servie. | ROT §4.2 | T |
| SRS-PKI-055 | **Possession de la clé de gateway.** Le poste opérateur doit refuser une demande d'amorçage qui ne prouve pas la possession de la clé ML-DSA-87 de la gateway. | Changer la clé WireGuard ou le nom de serveur après la signature suffit au refus ; aucune clé matérielle n'est sollicitée. | V5 §15.4 | T |
| SRS-PKI-056 | **Champs du certificat PQ.** La vérification d'un certificat PQ doit échouer si l'un des champs listés par V5 §3.4 n'a pas la valeur attendue. | Version, série non nulle, rôle, sujet et clé WireGuard ; signature sous une ancre en vigueur. La durée relève de SRS-PKI-048. | V5 §3.4 | T |
| SRS-PKI-057 | **Ancre exigée.** Orion doit refuser, pour un profil qui a une ancre `CA-PQ`, tout certificat PQ de gateway qui ne vérifie pas sous une ancre en vigueur. | À l'import et à chaque réponse, un certificat auto-signé est refusé, même épinglé. Un profil sans ancre garde son certificat auto-signé épinglé. | V5 §3.4 | T |
| SRS-PKI-058 | **Interrogation régulière.** Orion doit demander les mises à jour de confiance à la connexion, puis toutes les PAR-58 tant que le tunnel est `up`. | Une rotation préparée pendant la session est reçue sans reconnexion. | ROT §8.1.1 | T |
| SRS-PKI-059 | **Relais borné.** Les demandes d'un poste ne doivent pas provoquer plus de PAR-59 relais vers Astra par minute. | Au-delà, le poste reçoit l'issue du dernier relais. | ROT §8.1.1 | T |
| SRS-PKI-060 | **Reçu et feuille.** Un reçu de renouvellement doit être vérifié sous la clé et l'empreinte de la seule feuille qu'il nomme. | Feuille active, ou suivante dès `activation_at`. Un couple mêlé et une identité révoquée sont refusés. | ROT §3.2, §7.3 | T |
| SRS-PKI-061 | **Révocation déjà appliquée.** Une révocation identique à une révocation déjà appliquée par Orion doit être sans effet. | Le reste de la mise à jour s'applique. Un objet différent au même compteur est refusé. Une révocation plus ancienne, bien signée et dont toutes les feuilles sont déjà révoquées, est aussi sans effet. | ROT §4.2 | T |
| SRS-PKI-062 | **Révocation de poste.** Astra ne doit offrir la révocation d'un poste qu'à ce poste. | Celle d'une gateway est offerte à tous. | ROT §10.2 | T |
| SRS-PKI-063 | **Registre supprimé.** La gateway ne doit pas démarrer sans son registre de certificats si elle en a déjà utilisé un. | L'erreur nomme le registre et son témoin. Une gateway qui n'en a jamais eu démarre. `peer add` et `init-trust-domain` refusent de même. | ROT §10.2 | T |
| SRS-PKI-064 | **Révocation répétée par Astra.** La gateway doit répondre par un succès sans effet à une révocation identique à la dernière qu'elle a appliquée. | L'état du registre est inchangé. D'autres octets au même compteur sont refusés, et une révocation refusée l'est encore à la répétition. Après un redémarrage, la répétition est refusée. | ROT §4.2 | T |
| SRS-PKI-065 | **Révocation manquée.** Orion doit appliquer une révocation bien signée même s'il n'a pas reçu les précédentes. | Son compteur prend l'époque reçue. Une signature étrangère est refusée sans changer l'état. Une révocation plus ancienne qui nomme une feuille non révoquée reste refusée. | ROT §4.2 | T |
| SRS-PKI-066 | **Numéro de la révocation de la gateway.** Astra doit faire numéroter la révocation de la gateway d'après le compteur de révocations que celle-ci annonce. | La gateway applique la révocation signée, quel que soit son nombre de rotations. Sans compteur annoncé, rien ne s'ouvre et rien n'est signé. | ROT §4.2, §10.2 | T |
| SRS-PKI-067 | **Révocation de la gateway relayée.** Astra doit garder la première révocation de la gateway et la lui renvoyer chaque minute jusqu'à ce qu'elle l'applique. | Une gateway en panne au dépôt est révoquée ensuite, sans geste. Une seconde révocation, différente, au même numéro ou à un numéro inférieur, est refusée sans changer le registre ; la même, aux octets identiques, est acceptée. Le renvoi cesse à l'expiration des feuilles nommées ou quand l'ancre qui a signé n'est plus celle d'Astra. Une révocation qui ne nomme pas la feuille TLS active de la gateway est signalée, jamais dite appliquée. | ROT §10.2 | T |

### 4.8 SEC — Secrets au repos et en mémoire

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-SEC-001 | **Secrets au repos.** Tout secret persistant de `heliosd`, d'Orion et de l'opérateur doit être scellé par le matériel ou contenu dans un coffre chiffré et authentifié. | L'inventaire de CRYPTO-SPEC §3 ne contient aucun secret en clair, hors SRS-SEC-013. | ADR-006 §2 | T I |
| SRS-SEC-002 | **Coffre altéré.** Un coffre altéré, tronqué ou destiné à un autre usage doit être refusé. | Changer un octet quelconque, tronquer à toute longueur, ou changer l'objet, le profil ou le domaine suffit. | ADR-006 §2 | T |
| SRS-SEC-003 | **Coffre trop gros.** Un coffre plus gros que PAR-27 doit être refusé avant d'être chargé en mémoire. | Un fichier creux de grande taille est refusé sans lecture. | ADR-006 §2 | T |
| SRS-SEC-004 | **Racine d'Orion.** Sous Windows, la racine des clés d'Orion doit être liée au TPM, puis à DPAPI. | Une clé TPM exportable, logicielle ou trop faible est refusée. | ADR-006 §3 | T C |
| SRS-SEC-005 | **Sans stockage protégé.** Sur une plateforme sans stockage protégé, l'enregistrement d'un secret doit échouer. | Une erreur est affichée et aucun fichier n'est écrit. | ADR-006 §3 | T |
| SRS-SEC-006 | **Profil `nomade`.** L'ouverture d'un profil `nomade` doit exiger la racine du poste et une passphrase. | L'une sans l'autre ne l'ouvre pas. | ADR-006 §3 | T C |
| SRS-SEC-007 | **Écriture atomique.** Un fichier de secret doit être remplacé atomiquement. | Après une coupure, le fichier est l'ancien ou le nouveau, entier. | ADR-006 §4 | T |
| SRS-SEC-008 | **Secrets non affichés.** Aucun secret ne doit apparaître dans un journal, un message d'erreur, un affichage de débogage ou une réponse de lecture. | Un secret reconnaissable, introduit dans chaque structure, est absent de toutes ces sorties. | ADR-006 §5 | T |
| SRS-SEC-009 | **Effacement en mémoire.** Chaque secret de CRYPTO-SPEC §3.1 doit être effacé de la mémoire à l'événement que ce tableau indique. | Le conteneur efface son tampon ; l'événement est relu dans le code pour chaque ligne. | V5 §16 | T I |
| SRS-SEC-010 | **Configuration sans secret.** En production, `network.toml` ne doit contenir ni clé privée ni PSK après une écriture par la gateway. | Exception : un PSK que l'opérateur y a mis et que la table scellée n'a pas pu recevoir (SRS-SEC-017). | ADR-006 §4 | T |
| SRS-SEC-011 | **Pas de vidage mémoire.** Un arrêt brutal de `heliosd` ne doit pas écrire le contenu de sa mémoire sur disque. | L'unité systemd porte `LimitCORE=0` et `CoredumpFilter=0` ; le processus le vérifie au lancement. | ADR-006 §6 | I C |
| SRS-SEC-012 | **Clé d'émission scellée.** La clé d'émission déléguée d'Astra doit être scellée dans l'état d'Astra. | La copie du volume d'Astra ne suffit pas à signer. Sans la clé remise par `heliosd`, Astra ne tire ni n'ouvre aucune clé d'émission. | ADR-008 §3 | T |
| SRS-SEC-013 | **Clé du canal d'Astra.** La clé du canal privé entre Astra et la gateway ne doit être lisible que par le compte de son service. | Fichier en mode `0600` ; la clé est masquée dans tout affichage. | [`astra_channel.rs`](../../crates/heliosd/src/astra_channel.rs) | T |
| SRS-SEC-014 | **Écrivains exclusifs.** Deux écrivains Helios de `network.toml`, ou de la table scellée, doivent s'exclure de leur lecture à leur écriture. | Deux modifications simultanées sont toutes deux présentes à la fin. | V5 §11.1, §11.2 | T |
| SRS-SEC-015 | **Table scellée illisible.** Quand la table des PSK statiques existe mais ne s'ouvre pas, aucun pair ne doit être posé sans PSK. | Un pair sans PSK connu reçoit une clé aléatoire que personne ne détient : il est injoignable. | V5 §11.1 point 1 | T |
| SRS-SEC-016 | **Rotation interrompue.** Une rotation d'identité interrompue doit laisser la table des PSK statiques lisible sous l'identité en vigueur. | Vrai pour une coupure entre deux écritures quelconques. | V5 §11.1 point 1, ADR-006 §4 | T |
| SRS-SEC-017 | **PSK du fichier conservé.** L'API ne doit pas retirer de `network.toml` un PSK que le fichier porte pour un pair gardé sous la même identité. | Le PSK est encore dans le fichier après une écriture de l'API. | V5 §11.1 point 1 | T |
| SRS-SEC-018 | **Erreur sans contenu.** Une erreur d'analyse d'un fichier de configuration ne doit jamais citer le contenu refusé. | Elle donne la ligne, la colonne et, si elle est connue, le nom de la clé. | ADR-006 §5 | T |
| SRS-SEC-019 | **Dérogation sans TPM.** Sous Windows, l'absence de TPM ne doit être acceptée que sur une dérogation explicite de l'utilisateur. | La dérogation reste visible dans l'interface. | ADR-006 §3 | T C |
| SRS-SEC-020 | **Droits d'un secret.** Un fichier de secret doit être créé lisible par son seul propriétaire. | Mode `0600` dès la création ; une réécriture ne l'élargit pas. | ADR-006 §4 | T |
| SRS-SEC-021 | **Canal d'Astra sans pouvoir.** La clé du canal privé d'Astra ne doit rien autoriser par elle-même. | Un objet non signé par l'autorité est refusé sur ce canal. | [`astra_channel.rs`](../../crates/heliosd/src/astra_channel.rs) | T |
| SRS-SEC-022 | **Verrou non obtenu.** Hors retrait de pair, un écrivain qui n'obtient pas le verrou en PAR-45 ne doit rien écrire. | L'opération échoue et le fichier est inchangé. | V5 §11.1, §11.2 | T |
| SRS-SEC-023 | **Identité en service.** Ni le fichier ni `POST /api/network` ne doit remplacer à chaud l'identité WireGuard de la gateway. | L'API répond `409` sans rien écrire ; un changement du fichier est signalé au journal. | V5 §11.1 | T |
| SRS-SEC-024 | **Identité non scellée.** L'API ne doit retirer du fichier la clé privée de la gateway que si le coffre rend cette même clé. | Sinon la valeur du fichier reste telle qu'écrite. | V5 §11.1 | T |

### 4.9 TPM — Démarrage mesuré et récupération

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-TPM-001 | **Scellement.** Le secret racine de la gateway doit être scellé au TPM sur les PCR 0, 4 et 7. | Il s'ouvre avec les mêmes mesures et reste fermé si l'une des trois change. | ADR-007 | T C |
| SRS-TPM-002 | **Mesure changée.** Un changement de mesure sans autorisation valide doit faire échouer le démarrage. | Le blocage réseau reste en place. | ADR-007 §2 | T C |
| SRS-TPM-003 | **Double signature.** Un artefact de rescellement ou de récupération doit être refusé si l'une de ses deux signatures manque ou est fausse. | Vrai séparément pour Ed25519 et ML-DSA-65. | ADR-002 | T |
| SRS-TPM-004 | **Compteur du TPM.** Un artefact de rescellement ou de récupération ne doit être accepté que si son compteur égale celui du TPM. | Un compteur inférieur ou supérieur est refusé. | ADR-002 amendement 2 | T C |
| SRS-TPM-005 | **Compteur illisible.** Un compteur illisible doit faire refuser l'artefact. | Aucune valeur par défaut n'est supposée. | ADR-002 amendement 2 | T |
| SRS-TPM-006 | **Fenêtre après démarrage sain.** Une fenêtre de mise à jour ne doit s'armer qu'après un descellement nominal. | Après un démarrage par billet ou par récupération, l'armement est refusé. | ADR-007 §1 | T C |
| SRS-TPM-007 | **Fenêtre expirée.** Une fenêtre non utilisée doit être effacée du TPM après son échéance. | Un passage toutes les 5 min efface une fenêtre de plus de PAR-54, sans descellement. | ADR-007 §3 | T C |
| SRS-TPM-008 | **Nouveau secret durable.** Le nouveau secret scellé doit être durable sur disque avant l'effacement de la fenêtre. | Une coupure entre les deux laisse toujours une façon d'ouvrir le secret. | ADR-007 §2 | T |
| SRS-TPM-009 | **Panne pendant la fenêtre.** Une panne pendant l'usage d'une fenêtre doit arrêter le démarrage. | Le processus sort en erreur, blocage réseau en place. | ADR-007 §2 | T |
| SRS-TPM-010 | **Séquestre.** Le séquestre de l'identité WireGuard doit être chiffré pour une clé dont la partie privée n'est jamais sur la gateway. | La gateway ne peut pas relire ce qu'elle a écrit ; l'opérateur le peut. | ADR-006 §4 | T |
| SRS-TPM-011 | **Ancien format de billet.** Un billet de rescellement d'un format antérieur doit être refusé. | Aucune période de compatibilité n'existe. | TST invariant 11 | T |
| SRS-TPM-012 | **Artefact d'une autre machine.** Un artefact de rescellement ou de récupération qui vise une autre machine ou un autre secret doit être refusé. | Vrai même si ses deux signatures sont valides. | ADR-002 | T |
| SRS-TPM-013 | **Compteur consommé d'abord.** Le compteur du TPM doit être incrémenté avant l'action que l'artefact autorise. | Après une coupure entre les deux, l'artefact est refusé. | ADR-002 amendement 2 | T C |
| SRS-TPM-014 | **Démarrage nominal sans compteur.** Un compteur illisible ne doit pas empêcher un démarrage dont les mesures sont inchangées. | Le secret s'ouvre et la gateway démarre. | ADR-002 amendement 2 | T |
| SRS-TPM-015 | **Fenêtre à usage unique.** Une fenêtre de mise à jour ne doit servir qu'une fois. | Restaurer son marqueur sur disque ne la rouvre pas. | ADR-007 §1 | T C |
| SRS-TPM-016 | **Firmware changé.** Une fenêtre de mise à jour doit être refusée si le PCR 0 ou le PCR 7 a changé depuis son armement. | Seul un changement du PCR 4 est admis. | ADR-007 §1 | T C |
| SRS-TPM-017 | **Pas de bascule vers un billet.** Une panne pendant l'usage d'une fenêtre ne doit jamais faire consommer un billet de rescellement. | Le billet est encore présent et valide ensuite. | ADR-007 §2 | T |
| SRS-TPM-018 | **Pas de secret de remplacement.** Un démarrage dont le secret ne s'ouvre pas ne doit pas créer un nouveau secret. | Les fichiers scellés sont inchangés après l'échec. | ADR-007 §2 | T C |

### 4.10 UPD — Livraison et mises à jour

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-UPD-001 | **Double signature éditeur.** La gateway doit refuser un artefact dont la signature Ed25519 ou ML-DSA-65 manque ou est fausse. | Vrai séparément pour chacune des deux. | ADR-002 §1 | T |
| SRS-UPD-002 | **Signature non transférable.** Une signature produite pour un type d'artefact ou une époque de clés ne doit pas être valable pour un autre. | Changer l'étiquette, la version de format ou l'époque suffit à la faire refuser. | ADR-002 §3 | T |
| SRS-UPD-003 | **Trousseau de production.** Un binaire de production ne doit pas pouvoir être compilé avec le trousseau éditeur de développement. | La compilation `release` échoue avec ce trousseau. | TST invariant 10 | I |
| SRS-UPD-004 | **Pas de retour de version.** Une version dont la séquence n'est pas strictement supérieure à la dernière confirmée doit être refusée. | La même séquence est refusée elle aussi. | ADR-003 §4 | T |
| SRS-UPD-005 | **Lot exact.** Un lot d'installation qui ne correspond pas exactement à son manifeste doit être refusé en entier. | Un fichier modifié, manquant, en trop, lié symboliquement ou sans destination connue suffit. | ADR-004 §7 bis | T |
| SRS-UPD-006 | **Contrôle par l'installateur.** L'installateur doit revérifier lui-même les octets et les signatures avant d'installer. | Un fichier modifié après le contrôle de la gateway est refusé. | ADR-003 §6 | T I |
| SRS-UPD-007 | **Bascule atomique.** La bascule de version doit être atomique. | À tout instant, le lien de version active désigne une version entière. | ADR-003 §6 | T C |
| SRS-UPD-008 | **Confirmation nommée.** L'activation d'une mise à jour doit exiger une confirmation qui nomme sa séquence. | Une confirmation absente ou qui nomme une autre séquence est refusée. | ADR-003 §5 | T |
| SRS-UPD-009 | **Configuration préservée.** Une installation ne doit jamais écraser une configuration existante. | Le fichier est identique octet pour octet après l'installation. | ADR-004 | T |
| SRS-UPD-010 | **Bon canal.** Un artefact d'un autre canal de diffusion doit être refusé. | Vrai même si ses deux signatures sont valides. | ADR-003 §4 | T |
| SRS-UPD-011 | **Clés éditeur hors gateway.** Aucune clé privée éditeur ne doit être présente sur une gateway. | L'inventaire des fichiers installés n'en contient aucune. | ADR-004 §7 | I |
| SRS-UPD-012 | **Lot reproductible.** Un tiers doit pouvoir reconstruire à l'identique le lot d'installation de la gateway, hors signatures. | Deux constructions depuis le même commit donnent la même liste d'empreintes. | ADR-004 « Limites connues » | T C |
| SRS-UPD-013 | **Taille du binaire.** La réception d'une mise à jour doit refuser un binaire plus gros que PAR-33. | Le refus a lieu sur la taille annoncée, puis sur les octets reçus. | ADR-003 §5 | T |
| SRS-UPD-014 | **Installateur Windows signé.** Un installateur Windows de production doit porter une signature Authenticode. | La fabrication échoue sans certificat de signature. | [ORION-DISTRIBUTION](../security/ORION-DISTRIBUTION.md) | T C |
| SRS-UPD-015 | **Installateur sans réseau.** L'installateur ne doit accéder à aucun réseau. | L'unité systemd lui retire l'accès au réseau. | ADR-003 §6 | I |
| SRS-UPD-016 | **Retour automatique.** L'installateur doit restaurer la version précédente si la nouvelle ne se déclare pas prête en PAR-46. | L'ancienne version redémarre et la séquence confirmée n'avance pas. | ADR-003 §6 | T C |
| SRS-UPD-017 | **Bonne architecture.** Un artefact construit pour une autre architecture de processeur doit être refusé. | L'architecture lue dans le binaire est comparée à celle du manifeste. | ADR-003 §4 | T |
| SRS-UPD-018 | **Clés éditeur hors CI.** Aucune clé privée éditeur ne doit être confiée à une CI hébergée. | Aucun secret de signature n'est référencé par les workflows. | ADR-004 §7 | I |
| SRS-UPD-019 | **Taille d'un fragment.** La réception d'une mise à jour doit refuser un fragment plus gros que PAR-34. | Les fragments déjà reçus sont conservés. | ADR-003 §5 | T |
| SRS-UPD-020 | **Installateur horodaté.** La signature d'un installateur Windows de production doit être horodatée. | La fabrication échoue sans adresse de service d'horodatage. | [ORION-DISTRIBUTION](../security/ORION-DISTRIBUTION.md) | T C |

### 4.11 API — Administration et autorisation

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-API-001 | **Adresse d'écoute.** L'API ne doit écouter que sur l'adresse de tunnel de la gateway. | Aucune autre adresse de la machine n'accepte de connexion sur PAR-03. | ARC « Administration API » | T |
| SRS-API-002 | **Identité par l'adresse source.** L'appelant doit être identifié par l'adresse source réelle de sa connexion. | Un en-tête de proxy falsifié ne change rien. | ADR-003 §3 | T |
| SRS-API-003 | **Adresse inconnue ou partagée.** Une requête dont l'adresse source ne désigne pas exactement un pair doit être refusée. | Réponse `401`, que l'adresse soit inconnue ou déclarée deux fois. | [SECURITY](../security/SECURITY.md) | T |
| SRS-API-004 | **Droit d'administration.** Toute route de l'ICD §5 doit exiger un pair administrateur. | Un pair ordinaire reçoit `403`, en lecture comme en écriture. | ARC « Administration API » | T |
| SRS-API-005 | **Portée d'un pair.** Un pair ordinaire ne doit pouvoir agir que sur lui-même. | Une clé d'un autre pair dans le corps d'une requête est refusée. | ARC « Administration API » | T |
| SRS-API-006 | **JSON obligatoire.** Une modification dont le corps n'est pas déclaré en JSON doit être refusée. | Réponse `415` ; un formulaire de navigateur est refusé. Exception : l'envoi binaire du test de débit. | TST invariant 8 | T |
| SRS-API-007 | **Origine du navigateur.** Une requête de navigateur dont l'origine diffère de l'hôte visé doit être refusée. | Réponse `403` ; hôte et port sont comparés exactement. | [SECURITY](../security/SECURITY.md) | T |
| SRS-API-008 | **Socket d'administration.** Le socket local ne doit servir que root et les membres du groupe `sudo`. | L'identité vient du noyau ; tout autre compte est refusé. | ADR-003 amendement du 3 octobre | T |
| SRS-API-009 | **Modification invalide.** Une configuration réseau invalide envoyée à l'API doit être refusée. | Le fichier et la configuration en vigueur sont inchangés. | ARC « Gateway startup » | T |
| SRS-API-010 | **Pas de PSK pour un pair v5.** L'API ne doit pas permettre de poser un PSK pour un pair qui négocie en v5. | `/api/provision` répond `409` et rien n'est posé. | V5 §19 | T |
| SRS-API-011 | **Corps trop grand.** L'API doit refuser une requête dont le corps dépasse la limite de sa route. | Un octet de trop reçoit `413` et ne modifie rien. Limites : ICD §5.1. | ROT §8 | T |
| SRS-API-012 | **Gateway non configurée.** Tant qu'aucune adresse de tunnel n'est configurée, l'API ne doit écouter que sur la boucle locale. | Aucune machine du réseau ne peut joindre PAR-03. | ARC « Administration API » | T |

### 4.12 ORI — Client Orion

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-ORI-001 | **Adaptateur conservé.** Orion ne doit démonter son adaptateur que sur une déconnexion explicite, un événement de SRS-ORI-014, une panne (SRS-ORI-023) ou un échec (SRS-ORI-026). | Sur un tunnel établi, après un handshake perdu, une reprise échouée ou une erreur réseau, l'adaptateur et ses routes sont en place. | ADR-001 §3 bis | T C |
| SRS-ORI-002 | **Capture complète.** Le tunnel complet par défaut doit capturer tout l'IPv4 et tout l'IPv6. | `AllowedIPs` vaut `0.0.0.0/0, ::/0`. | ADR-001 §3 bis | T C |
| SRS-ORI-003 | **Route manquante.** Orion doit signaler une route ou une adresse que le système n'a pas appliquée. | L'avertissement nomme la route ou l'adresse. | [Orion](../../apps/orion/README.md) « Ce qui passe par le tunnel » | T C |
| SRS-ORI-004 | **Pas de repli simulé.** Sans backend WireGuard réel, un Orion livré ne doit pas démarrer. | Un message d'erreur est affiché ; aucun tunnel simulé n'est proposé. | TST invariant 6 | T |
| SRS-ORI-005 | **Interface sans privilège.** Sous Windows, l'interface d'Orion doit s'exécuter sans élévation. | Une interface déjà élevée ne lance pas le moteur ; l'utilisateur n'élève que le moteur. | ADR-006 §7 | I C |
| SRS-ORI-006 | **Moteur réservé.** Le moteur élevé doit refuser tout client autre que l'interface qui l'a lancé. | Un autre processus, un autre exécutable ou un identifiant de processus réutilisé est refusé. | ADR-004 « Limites connues » | T C |
| SRS-ORI-007 | **Secrets gardés par le moteur.** Le moteur ne doit envoyer à l'interface ni clé privée ni PSK. | Aucune trame n'en contient, erreurs comprises. | ADR-006 §7 | T |
| SRS-ORI-008 | **Profil générique.** Un profil WireGuard générique ne doit jamais ouvrir de négociation Helios. | Un profil générique qui porte un bloc de négociation est refusé. | V5 §19 | T |
| SRS-ORI-009 | **Bloc de négociation perdu.** Orion doit refuser un profil Helios qui a perdu son bloc de négociation. | Il n'est pas traité comme un profil générique. | V5 §14 | T |
| SRS-ORI-010 | **Import strict.** L'import doit refuser un profil dont un champ n'est pas reconnu ou pas valide. | Sont refusés : champ inconnu, commande, plusieurs pairs, clé invalide ; toutes les fautes sont affichées ensemble. | [Orion](../../apps/orion/README.md) « Importer » | T |
| SRS-ORI-011 | **Choix du résolveur.** En tunnel complet, Orion doit appliquer le résolveur choisi par l'utilisateur, sinon celui de la gateway. | L'adaptateur porte cette liste. | ADR-001 amendement DNS | T C |
| SRS-ORI-012 | **Aucun résolveur proposé.** Quand la gateway ne propose aucun résolveur, Orion doit retirer celui de l'adaptateur. | Vrai même si l'utilisateur en avait choisi un. Sous Linux, voir SDD-LIM-11. | ADR-001 amendement DNS | T C |
| SRS-ORI-013 | **Adresse périmée.** Orion doit signaler un profil dont l'adresse diffère de celle de la gateway. | L'avertissement est affiché et le profil n'est pas modifié. | IP6 §3 bis.4 | T |
| SRS-ORI-014 | **Fermeture du profil `nomade`.** Le tunnel d'un profil `nomade` doit tomber au verrouillage de la session, à la veille et à la déconnexion distante. | L'adaptateur est démonté à chacun des trois événements. | ADR-006 §3 | T C |
| SRS-ORI-015 | **Pas de version de test livrée.** La configuration de test sans interface (`headless`) ne doit être présente dans aucun livrable. | L'option est absente de la commande de fabrication de chaque livrable. | ADR-006 amendement du 1er décembre | I |
| SRS-ORI-016 | **Un seul binaire.** Orion doit être le seul binaire livré sur un poste. | L'installateur contient un seul exécutable, opérateur compris. | [ROADMAP](../ROADMAP.md) F14 | I |
| SRS-ORI-017 | **Coffre réservé au moteur.** Sous Windows, le coffre d'Orion ne doit être accessible qu'au moteur élevé. | La lecture par le compte de l'utilisateur, sans élévation, est refusée par le système. | ADR-006 §7 | I C |
| SRS-ORI-018 | **Plancher du profil.** Orion doit refuser d'enregistrer un profil Helios dont le plancher a baissé. | L'ancien plancher reste enregistré. | V5 §14 | T |
| SRS-ORI-019 | **Validation avant enregistrement.** Orion ne doit rien enregistrer d'un profil importé avant la validation de l'utilisateur. | Fermer l'aperçu laisse la liste des profils inchangée. | [Orion](../../apps/orion/README.md) « Importer » | T |
| SRS-ORI-020 | **Panne DNS sans coupure.** Un échec de réglage du DNS ne doit pas démonter le tunnel. | Le tunnel reste monté et l'échec est affiché. | ADR-001 amendement DNS | T C |
| SRS-ORI-021 | **Résolveur retiré signalé.** Orion doit dire à l'utilisateur que la gateway ne propose aucun résolveur. | L'état affiché le mentionne. | ADR-001 amendement DNS | T C |
| SRS-ORI-022 | **Verrouillage du profil `nomade`.** Un profil `nomade` doit se verrouiller aux mêmes événements que SRS-ORI-014. | La passphrase est redemandée à la connexion suivante. | ADR-006 §3 | T C |
| SRS-ORI-023 | **Panne sans blocage.** La mort du moteur ou de l'interface d'Orion doit rendre au poste son accès réseau normal. | Après un arrêt forcé de chacun, tunnel complet monté : l'adaptateur a disparu, un nom public se résout et répond, sans geste de l'utilisateur. | ADR-001 §3 bis | T C |
| SRS-ORI-024 | **Protection dès la demande.** Orion doit bloquer hors du tunnel les flux que le profil y destine, dès la demande de connexion. | Vrai avec le port de négociation bloqué, jusqu'à l'échec affiché. Exceptions : celles de SDD-MEC-19. | ADR-001 §3 bis | T C |
| SRS-ORI-025 | **Levée en un geste.** Une déconnexion demandée par l'utilisateur doit rétablir l'accès réseau normal du poste. | Vrai pendant une connexion comme après la perte d'un tunnel. | ADR-001 §3 bis | T C |
| SRS-ORI-026 | **Rétablissement après échec.** L'échec d'une connexion demandée par l'utilisateur doit rétablir l'accès réseau normal du poste. | Au plus tard quand l'échec s'affiche, l'adaptateur est retiré, sans geste de l'utilisateur. Vrai avec un port bloqué comme avec un handshake jamais obtenu. La reprise automatique d'un tunnel établi relève de SRS-PSK-050. | ADR-001 §3 bis | T C |
| SRS-ORI-027 | **Gateway prise dans le tunnel.** Sous Linux, Orion doit faire échouer la connexion d'un tunnel partagé qui renvoie dans le tunnel les paquets destinés à la gateway. | Le noyau envoie par le tunnel toutes les adresses de la gateway : la connexion échoue sans rien lui demander, et le message nomme le réseau du profil en cause ; vrai aussi pour la reprise d'un tunnel perdu. Une adresse restée dehors suffit à se connecter. | V5 §11.4 | T |
| SRS-ORI-028 | **Identité de la gateway montrée.** L'écran des certificats d'Orion doit montrer l'identité active de la gateway dans l'état de confiance du poste. | Après un remplacement, c'est la nouvelle et non celle du profil. Si elle est révoquée ou si l'état est illisible, aucune n'est montrée et l'écran le dit. Celle du profil ne sert que si le poste n'a pas d'état ou pas l'identité protégée. | ROTATION §12.2 | T |
| SRS-ORI-029 | **Ajouter ce PC.** Orion doit ajouter ce poste par le guichet avec une seule ouverture du coffre. | Un toucher de clé ; le document signé est importé ; un refus du guichet ne livre aucun document. | ADR-010, V5 §15.5 | T C |
| SRS-ORI-030 | **Ancre par le code.** Orion ne doit prendre pour ancre la `CA-PQ` d'une invitation que si son MAC sous le code est juste. | Une autre autorité, un MAC altéré ou un code faux ne déposent aucune demande. | ADR-011, V5 §15.6 | T |
| SRS-ORI-031 | **Code utilisé deux fois.** Orion doit abandonner un code pour lequel deux demandes différentes ont un MAC juste. | Aucune n'est proposée ni autorisée. | ADR-011, V5 §15.6 | T |
| SRS-ORI-032 | **Ajouter un autre appareil.** Orion doit admettre l'appareil d'un code par une seconde ouverture du coffre, après avoir montré son nom. | Deux touchers ; le nouvel appareil reçoit le document signé sans fichier transporté. | ADR-011, V5 §15.6 | T C |

### 4.13 OPS — Exploitation et observabilité

| ID | Exigence | Critère d'acceptation | Source | Vérif. |
| --- | --- | --- | --- | --- |
| SRS-OPS-001 | **Refus expliqué.** Le journal de la gateway doit nommer le pair et la cause de chaque refus de négociation. | Une ligne par refus ; le pair n'est nommé qu'après son authentification ; aucun texte libre du pair n'est repris. | V5 §5.3 | T I |
| SRS-OPS-002 | **Mode dégradé visible.** Tout mode dégradé doit être visible dans l'état publié de la gateway. | Modes : sans pare-feu, sans IPv6, simulation, pair posé sous une clé aléatoire ou coupé au plafond. | ARC, ADR-001 §3 ter | T |
| SRS-OPS-003 | **Plancher lisible.** L'opérateur doit pouvoir lire le plancher de mode de chaque pair. | La route de négociation de l'API le donne, sans aucun PSK. | V5 §11.5 | T |
| SRS-OPS-004 | **Privilèges de `heliosd`.** `heliosd` ne doit disposer que des privilèges listés à l'ICD §2.1. | L'unité installée porte exactement cette liste. | ADR-006 §6 | I C |
| SRS-OPS-005 | **Privilèges d'Astra.** Le conteneur Astra ne doit disposer que des privilèges listés à l'ICD §2.1. | Le conteneur lancé porte exactement cette liste. | ADR-008 §1 | I C |
| SRS-OPS-006 | **Rétention du journal.** Le journal de la gateway ne doit garder ni plus de PAR-47 d'historique, ni plus de PAR-48. | Purge toutes les heures : un dépassement ne dure pas plus d'une heure. | [service de purge](../../deploy/systemd/helios-log-prune.service) | I |
| SRS-OPS-007 | **Test de débit réservé.** Le test de débit ne doit servir que les pairs admis. | Une source inconnue ne reçoit aucune réponse utile, sonde comprise. | [SPEEDTEST](../specification/SPEEDTEST.md) | T |
| SRS-OPS-008 | **Redémarrage signalé.** La gateway doit signaler qu'un redémarrage est nécessaire pour servir une nouvelle identité. | L'état des certificats le dit dès la date d'activation. | ROT §12.5 | T |
| SRS-OPS-009 | **Plancher journalisé.** Le journal doit nommer le pair à chaque élévation de plancher. | La ligne du commit nomme le pair, le mode et la génération. | V5 §11.5 | T I |
| SRS-OPS-010 | **Retrait journalisé.** Le journal doit nommer le pair et la cause de chaque retrait de PSK. | Causes : âge, volume, silence. | V5 §5.3 | T I |
| SRS-OPS-011 | **Purge isolée.** La purge du journal de la gateway ne doit pas toucher celui des autres services. | Elle ne vise que l'espace de journal `helios`. | [unité heliosd](../../deploy/systemd/heliosd.service) | I |
| SRS-OPS-012 | **Durée d'un test.** Un test de débit ne doit pas durer plus de PAR-50 par sens. | Une durée supérieure est refusée ou ramenée à cette borne. | [SPEEDTEST](../specification/SPEEDTEST.md) | T |
| SRS-OPS-013 | **Flux TCP bornés.** La gateway ne doit pas servir plus de PAR-51 flux TCP de test à la fois. | Le flux suivant est refusé. | [SPEEDTEST](../specification/SPEEDTEST.md) | T |
| SRS-OPS-014 | **Sessions UDP bornées.** La gateway ne doit pas servir plus de PAR-52 sessions UDP de test à la fois, ni plus de PAR-53 par source. | La session suivante est refusée ; une réservation non démarrée libère sa place. | [SPEEDTEST](../specification/SPEEDTEST.md) | T |

## 5. Paramètres

Seul endroit où ces valeurs sont écrites dans ce dossier. La colonne « Code »
nomme la constante qui fait foi.

| ID | Paramètre | Valeur | Code |
| --- | --- | --- | --- |
| PAR-01 | port UDP WireGuard par défaut | 51820 | `WG_LISTEN_PORT` |
| PAR-02 | port UDP de négociation par défaut | 51821 | `DEFAULT_KEY_NEGOTIATION_PORT` |
| PAR-03 | port de l'API | 8080 | `API_PORT` |
| PAR-04 | port du test de débit | 55182 | `SPEEDTEST_PORT` |
| PAR-05 | keepalive des pairs négociés | 25 s | `DEFAULT_PERSISTENT_KEEPALIVE_SECS` |
| PAR-06 | âge à partir duquel un handshake ne prouve plus rien ; à cet âge exact, il est périmé | 150 s | `HANDSHAKE_STALE_AFTER_SECS` |
| PAR-07 | période d'observation des handshakes | 10 s | `RECLAIM_POLL` |
| PAR-08 | âge de retrait d'un PSK `ml_kem` | 24 h | `NEGOTIATED_PSK_LIFETIME_SECS` |
| PAR-09 | volume de retrait d'un PSK `ml_kem` | 100 Gio | `NEGOTIATED_PSK_BYTE_LIMIT` |
| PAR-10 | silence avant récupération du slot | 300 s | `PSK_RECLAIM_AFTER_STALE_SECS` |
| PAR-11 | validité du défi | 45 s | `CHALLENGE_VALIDITY` |
| PAR-12 | seuil de renouvellement du PSK | 80 % | `PSK_RENEWAL_THRESHOLD_PERCENT` |
| PAR-13 | durée absolue d'une connexion | 90 s | `MAX_CONNECTION_LIFETIME` |
| PAR-14 | négociations simultanées | 128 | `MAX_ACTIVE_NEGOTIATIONS` |
| PAR-15 | handshakes par IPv4 ou préfixe IPv6 `/64` | 32 par 60 s | `MAX_HANDSHAKES_PER_SOURCE` |
| PAR-16 | négociations par identité | 8 par 60 s | `MAX_NEGOTIATIONS_PER_IDENTITY` |
| PAR-17 | écart d'horloge toléré | 30 s | `MAX_REQUEST_CLOCK_SKEW_SECS` |
| PAR-18 | taille d'un message de négociation | 64 Kio | `MAX_KEY_NEGOTIATION_MESSAGE_BYTES` |
| PAR-19 | repos après restauration | 10 s | `POST_INSTALL_REST` |
| PAR-20 | tentatives de négociation, espacées de 11 s | 3 | `KEY_NEGOTIATION_ATTEMPTS` |
| PAR-21 | délai maximal de la libération | 2 s | `RELEASE_TIMEOUT` |
| PAR-22 | recouvrement de deux générations | 30 jours | `MAX_OVERLAP_SECS` |
| PAR-23 | bail d'un candidat | 24 h | `MAX_STAGE_LEASE_SECS` |
| PAR-24 | validité d'une invitation | 24 h | `MAX_INVITATION_LIFETIME_SECS` |
| PAR-25 | ouverture d'une campagne | 300 s | `MAX_OPENING_WINDOW_SECS` |
| PAR-26 | durée d'un certificat PQ | 825 jours | `MAX_PQ_CERTIFICATE_LIFETIME_DAYS` |
| PAR-27 | taille d'un coffre | 256 Kio | `MAX_VAULT_BYTES` |
| PAR-28 | essais d'attribution d'adresse | 64 | `MAX_VIP_PROBES` |
| PAR-29 | MTU minimale du tunnel pour l'IPv6 | 1280 | `MTU_MIN_IPV6` |
| PAR-30 | résolveurs proposés | 3 | `CLIENT_DNS_MAX` |
| PAR-31 | délai de confirmation | 1 à 45 s | `MAX_CONFIRMATION_TIMEOUT_SECS` |
| PAR-32 | seuil de renouvellement d'un certificat | 80 % | `renewal_at` |
| PAR-33 | taille d'un binaire de mise à jour | 128 Mio | `MAX_BINARY_SIZE` |
| PAR-34 | taille d'un fragment de mise à jour | 512 Kio | `MAX_CHUNK_SIZE` |
| PAR-35 | clés matérielles du coffre d'autorité | 2 à 8 | `MAX_SLOTS` |
| PAR-36 | attente entre deux essais de renouvellement | 1, 2, 4, 8 puis 15 min | `RETRY_CEILING` |
| PAR-37 | validité d'un jeton de capacité | 300 s | `MAX_CAPABILITY_TOKEN_LIFETIME_SECS` |
| PAR-38 | objets d'une mise à jour de confiance | 64 | `MAX_TRUST_UPDATE_OBJECTS` |
| PAR-39 | taille d'un de ces objets | 60 Kio | `MAX_TRUST_UPDATE_OBJECT_BYTES` |
| PAR-40 | empreintes révoquées mémorisées | 32 | `MAX_REVOCATION_TOMBSTONES` |
| PAR-41 | révocations programmées | 8 | `MAX_SCHEDULED_REVOCATIONS` |
| PAR-42 | validité d'une demande de certificat | 24 h | `MAX_REQUEST_LIFETIME_SECS` |
| PAR-43 | validité d'une demande de récupération | 300 s | `MAX_RECOVERY_REQUEST_LIFETIME_SECS` |
| PAR-44 | cibles d'une campagne | 256 | `MAX_CAMPAIGN_TARGETS` |
| PAR-45 | attente d'un verrou de fichier | 2 s | `LOCK_WAIT` |
| PAR-46 | délai laissé à une nouvelle version pour se déclarer prête | 30 s | `HEALTH_TIMEOUT` |
| PAR-47 | ancienneté maximale du journal de la gateway | 3 jours | `helios-log-prune.service` |
| PAR-48 | taille maximale du journal de la gateway | 100 Mo | `helios-log-prune.service` |
| PAR-49 | période de relecture de `network.toml` | 2 s | `NETWORK_CONFIG_POLL_INTERVAL` |
| PAR-50 | durée d'un test de débit, par sens | 30 s | `SPEEDTEST_MAX_DURATION_SECS` |
| PAR-51 | flux TCP de test simultanés | 32 | `MAX_TCP_STREAMS` |
| PAR-52 | sessions UDP de test simultanées | 32 | `MAX_SESSIONS` |
| PAR-53 | sessions UDP de test par source | 4 | `MAX_SESSIONS_PER_SOURCE` |
| PAR-54 | durée par défaut d'une fenêtre de mise à jour TPM | 30 min | `update_window_seconds` |
| PAR-55 | âge au-delà duquel un PSK `ml_kem` ne sert plus, quoi qu'il arrive | 25 h | `PSK_CEILING_AGE` |
| PAR-56 | volume au-delà duquel un PSK `ml_kem` ne sert plus, quoi qu'il arrive | 120 Gio | `PSK_CEILING_BYTES` |
| PAR-57 | négociations simultanées par IPv4 ou préfixe IPv6 `/64` | 32 | `MAX_ACTIVE_NEGOTIATIONS_PER_SOURCE` |
| PAR-58 | période d'interrogation d'Orion pour la confiance | 6 h, moins 10 min au plus | `TrustSchedule` |
| PAR-59 | relais vers Astra par poste et par minute | 3 | `AUTHORITY_CHECKS_PER_INTERVAL` |
| PAR-60 | attente du premier handshake d'une connexion classique | 30 s | `PROVISION_HANDSHAKE_TIMEOUT` |
| PAR-61 | fenêtre d'une admission signée | 15 min au plus | `MAX_ADMISSION_LIFETIME_SECS` |
| PAR-62 | port UDP du guichet par défaut | 51822 | `DEFAULT_ENROLMENT_PORT` |
| PAR-63 | connexions au guichet par source et par minute | 30 | `MAX_DOOR_CONNECTIONS_PER_SOURCE` |
| PAR-64 | connexions simultanées au guichet, par source et en tout | 4 et 16 | `MAX_ACTIVE_DOOR_CONNECTIONS_PER_SOURCE`, `MAX_ACTIVE_DOOR_CONNECTIONS` |
| PAR-65 | connexions au guichet par minute, toutes sources | 120 | `MAX_DOOR_CONNECTIONS` |
| PAR-66 | durée d'une connexion au guichet | 30 s | `DOOR_CONNECTION_LIFETIME` |
| PAR-67 | taille d'un message du guichet | 128 Kio au plus | `MAX_ENROLMENT_DOOR_MESSAGE_BYTES` |
| PAR-68 | validité de l'invitation d'un code d'appareil | 15 min | `MAX_CODE_INVITATION_LIFETIME_SECS` |
| PAR-69 | codes d'appareil ouverts à la fois | 4 | `MAX_OPEN_CODES` |
| PAR-70 | demandes gardées par code | 4 | `MAX_REQUESTS_PER_CODE` |

## 6. Glossaire

| Terme | Sens |
| --- | --- |
| admission | décision locale qui inscrit un pair dans la table de la gateway |
| campagne | opération opérateur ouverte pour un temps court et approuvée par clé matérielle |
| candidat | PSK ou génération préparé, pas encore définitif |
| commit | acte signé qui rend un candidat définitif |
| fail-closed | en cas de doute ou de panne, bloquer |
| pair | extrémité WireGuard admise |
| plancher | mode de protection minimal accepté pour un pair, qui ne fait que monter |
| pose | écriture d'un PSK dans le plan de données WireGuard |
| PSK | clé pré-partagée WireGuard, mélangée à chaque handshake |
| slot | emplacement unique du PSK d'un pair, avec son état et sa génération |
| VIP | adresse d'un pair ou de la gateway à l'intérieur du tunnel |
| WAN, LAN, overlay | interface vers Internet, vers le réseau local, et autre réseau superposé (Tailscale, Meshnet) |
