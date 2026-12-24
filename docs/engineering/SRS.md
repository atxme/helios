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

Une phrase, un « doit », un résultat observable. Chaque exigence dérive d'au
moins une exigence système ; la correspondance est dans le
[SyRS §3](SyRS.md#3-exigences-système).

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

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-TUN-001 | Au démarrage, la gateway doit appliquer la politique de blocage avant d'ouvrir un port d'écoute, de desceller un secret du TPM ou de créer l'interface WireGuard. | ARC « Gateway startup » | T C |
| SRS-TUN-002 | L'état du tunnel doit être à tout instant l'un des cinq états `down`, `connecting`, `up`, `failed`, `captive_portal`, et n'évoluer que par les transitions de SDD-ETA-01. | ADR-001 §3 | T |
| SRS-TUN-003 | La gateway ne doit relayer du trafic entre le tunnel, le LAN et un WAN que dans l'état `up`, sauf l'ouverture de portail captif de SRS-FW-011. | ADR-001 §3, TST invariant 1 | T C |
| SRS-TUN-004 | La gateway doit passer à `up` seulement après un handshake WireGuard plus récent que PAR-06, et revenir à `connecting` quand aucun pair n'en a plus. | ADR-001 §3 | T |
| SRS-TUN-005 | La gateway doit relire l'âge des handshakes au moins toutes les PAR-07. | ADR-001 §3 | I |
| SRS-TUN-006 | Un démarrage qui échoue doit laisser la politique de blocage appliquée et tenter de retirer l'interface WireGuard laissée par une instance précédente. | ARC « Gateway startup » | T C |
| SRS-TUN-007 | À l'arrêt, la gateway doit appliquer la politique de l'état `down` avant de démonter WireGuard, même si l'une des deux opérations échoue. | ADR-003 §6 | T C |
| SRS-TUN-008 | Une seule instance réelle de `heliosd run` doit pouvoir piloter un espace de noms réseau donné. | ARC « Gateway startup » | T |
| SRS-TUN-009 | En mode réel, l'absence d'un backend noyau opérationnel doit faire échouer le démarrage, sans repli vers la simulation. | TST invariant 3 | T |
| SRS-TUN-010 | Un rechargement à chaud doit conserver la clé privée, les PSK et les planchers détenus en mémoire. | ADR-004 §4, V5 §11.1 | T |
| SRS-TUN-011 | Une configuration ou une politique refusée doit laisser en vigueur celle qui tourne, et le refus doit être journalisé. | ARC « Gateway startup » | T |
| SRS-TUN-012 | Une configuration dont la politique ne se compile pas dans tous les états doit empêcher le démarrage, en nommant la valeur fautive, avant tout descellement et tout réseau. | ARC « Gateway startup » | T |
| SRS-TUN-013 | Le préfixe IPv6 du tunnel ne doit pas pouvoir changer sans redémarrage de la gateway. | IP6 §5.4 | T |
| SRS-TUN-014 | La gateway doit déduire la MTU du tunnel de celle du transport, et utiliser cette même valeur pour l'interface et pour la borne MSS. | ARC « Backends and validation » | T C |
| SRS-TUN-015 | Un saut avant de l'horloge murale ne doit pas périmer un handshake que la gateway a vu changer ; une veille du système doit compter dans son âge. | V5 §12.4 | T |

### 4.2 FW — Pare-feu

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-FW-001 | Tout paquet entrant, sortant ou relayé qui ne correspond à aucune ouverture déclarée doit être rejeté, dans tous les états. | ADR-001 §1, FW2 | T C |
| SRS-FW-002 | Le filtrage et le NAT doivent être remplacés par une transaction noyau unique, après traduction complète de toutes les règles ; une règle intraduisible doit annuler tout l'envoi. | TST invariant 4, FW2 | T C |
| SRS-FW-003 | Un paquet que le suivi de connexion juge invalide doit être rejeté avant l'examen de toute ouverture. | FW2 « Ordre des règles conntrack » | T |
| SRS-FW-004 | Le port de l'API ne doit être joignable à distance que depuis l'interface du tunnel. | ARC « Administration API » | T C |
| SRS-FW-005 | SSH doit rester accepté sur les interfaces d'administration hors bande déclarées, dans tous les états du tunnel. | ADR-001 §3 quater | T C |
| SRS-FW-006 | La configuration doit refuser comme interface d'administration hors bande celle du tunnel ou d'un WAN, et refuser comme source SSH une adresse du réseau du tunnel. | ADR-001 §3 quater | T |
| SRS-FW-007 | La sortie Internet des clients doit être fermée par défaut et, si elle est activée, n'exister que dans l'état `up`, en IPv4 seulement, NAT compris. | FW2 « Aucun relais IPv6 » | T C |
| SRS-FW-008 | Un paquet IPv6 d'un client destiné à un WAN doit recevoir un refus explicite immédiat, dans tous les états. | SOR §3.1 | T C |
| SRS-FW-009 | Aucune règle ne doit relayer ni traduire l'IPv6 d'un client vers un WAN. | SOR §3.1 | T |
| SRS-FW-010 | Le contrôle IPv6 du lien (voisins, routeur, multicast) doit rester possible dans tous les états, avec une annonce de routeur acceptée sur les seuls WAN et aucune redirection acceptée. | FW2 « Contrôle IPv6 des liens » | T C |
| SRS-FW-011 | Dans l'état `captive_portal`, seul le HTTP/HTTPS de la gateway et des interfaces LAN vers le portail doit s'ouvrir, jamais celui des clients du tunnel. | FW2 « Rejet explicite » | T |
| SRS-FW-012 | Un contournement de tunnel partagé ne doit s'appliquer que dans l'état `up`, au trafic qui entre par une interface LAN. | FW2 « Rejet explicite » | T |
| SRS-FW-013 | Une règle qui nomme le WAN doit exister pour chaque uplink configuré. | ARC « Gateway startup » | T C |
| SRS-FW-014 | Le port WireGuard doit être ouvert sur chaque WAN, et le port de négociation sur chaque WAN et sur l'interface du tunnel, sur aucune autre interface. | ADR-005 amendement du 9 octobre | T C |
| SRS-FW-015 | Un service local déclaré ne doit ouvrir qu'une règle de sortie à quatre coordonnées (interface, source, destination, port TCP). | ADR-001 amendement du 25 novembre | T |
| SRS-FW-016 | Le canal privé d'Astra ne doit être ouvert que sur ses adresses et ports fixes. | ROT §8.3 | T C |
| SRS-FW-017 | L'exploitation sans pare-feu doit résulter d'un choix explicite de l'opérateur, jamais d'une erreur, et être visible dans l'état publié. | ADR-001 §3 ter | T C |
| SRS-FW-018 | Une adresse ou un réseau invalide doit être refusé à la compilation de la politique, avant tout envoi au noyau. | FW2 « Pipeline » | T |
| SRS-FW-019 | L'accès d'un pair d'overlay aux réseaux locaux de sa famille d'adresses doit être refusé sauf autorisation déclarée pour ce pair. | FW2 « Cartographie » | T |
| SRS-FW-020 | Un message de découverte de voisin ou de routeur dont la limite de sauts n'est pas 255 ne doit pas être accepté. | FW2 « Contrôle IPv6 des liens » | T C |

### 4.3 NET — Adressage et DNS des clients

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-NET-001 | Chaque pair admis doit posséder exactement une adresse IPv4 de tunnel, en `/32`, dans `100.64.0.0/10`. | IP6 §2.1 | T |
| SRS-NET-002 | L'adresse d'un pair doit être choisie à l'admission seulement, puis lue dans la configuration persistée ; aucun chemin ne doit la recalculer. | IP6 §3 bis.2 | T |
| SRS-NET-003 | Une adresse attribuée ne doit être ni celle de la gateway, ni une adresse réservée, ni celle d'un autre pair déclaré ou présent dans le plan de données. | IP6 §3 bis.2 | T |
| SRS-NET-004 | Une attribution qui ne trouve pas d'adresse libre en PAR-28 essais doit échouer sans rien écrire. | IP6 §3.3 | T |
| SRS-NET-005 | Réadmettre une clé déjà admise avec la même identité doit rendre les mêmes adresses, et n'ajouter que la famille manquante. | IP6 §3 bis.2 | T |
| SRS-NET-006 | Une gateway sans préfixe IPv6 doit se comporter exactement comme si l'IPv6 du tunnel n'existait pas. | IP6 §2.2 | T |
| SRS-NET-007 | Le préfixe IPv6 du tunnel doit être un ULA `fd00::/8` de longueur `/64` dont la gateway est l'hôte `::1` ; tout autre doit être refusé. | IP6 §2.4 | T |
| SRS-NET-008 | Le préfixe IPv6 doit être tiré une seule fois, sur commande explicite, puis conservé. | IP6 §2.5 | T |
| SRS-NET-009 | Un pair doit avoir au plus une adresse IPv6 de tunnel, en `/128`. | IP6 §2.3 | T |
| SRS-NET-010 | Une adresse IPv6 ne doit jamais servir à identifier un appelant. | IP6 §2.6 | T |
| SRS-NET-011 | Quand l'IPv6 configurée ne peut pas être installée, y compris parce que la MTU du tunnel est sous PAR-29, la gateway doit démarrer en IPv4 seule et publier la raison. | IP6 §6.2 | T C |
| SRS-NET-012 | La gateway doit proposer à chaque pair les résolveurs configurés, ou ceux par défaut si rien n'est configuré, et n'en proposer aucun si la sortie Internet des clients est fermée. | ADR-001 amendement DNS | T |
| SRS-NET-013 | Une liste de résolveurs doit être refusée si elle contient plus de PAR-30 adresses, un doublon, une adresse IPv6 ou une adresse non publique. | ADR-001 amendement DNS | T |
| SRS-NET-014 | Les adresses autorisées d'un pair côté gateway doivent être exactement ses adresses de tunnel, sans autre préfixe. | IP6 §6.1 | T C |
| SRS-NET-015 | Une configuration sans IPv6 doit être réécrite à l'identique, octet pour octet. | IP6 §5.1 | T |
| SRS-NET-016 | Le provisionnement doit rendre les adresses enregistrées du pair, et échouer si elles sont illisibles plutôt que d'en dériver d'autres. | IP6 §3 bis.2 | T |
| SRS-NET-017 | Une adresse IPv6 de pair doit être refusée si elle est hors du préfixe de la gateway, réservée, en double, plus large qu'un `/128`, ou déclarée sans préfixe de gateway. | IP6 §5.2 | T |

### 4.4 NEG — Protocole de négociation de clé

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-NEG-001 | En mode `ml_kem`, le premier handshake WireGuard d'une connexion doit utiliser un PSK frais issu d'un échange ML-KEM-1024. | ADR-005, V5 §1 | T C |
| SRS-NEG-002 | L'échange doit se faire sur TLS 1.3 avec authentification mutuelle, sans reprise de session ni données anticipées. | V5 §4.1 | T |
| SRS-NEG-003 | La requête, la réponse, la confirmation, le commit et la libération doivent chacun porter une signature ML-DSA-87 sous un contexte propre à leur type. | V5 §8 | T |
| SRS-NEG-004 | Une requête doit porter le défi émis par la gateway pour cette connexion ; ce défi doit être à usage unique et expirer PAR-11 après l'acceptation du flux. | V5 §6 | T |
| SRS-NEG-005 | Une requête qui ne nomme pas exactement la gateway jointe (clé WireGuard, nom de serveur, empreinte de certificat) doit être refusée avant toute pose. | V5 §7.1 | T |
| SRS-NEG-006 | Le pair d'une connexion doit être déterminé par son certificat TLS, et la clé WireGuard annoncée doit seulement lui être comparée. | V5 §3.3 | T |
| SRS-NEG-007 | Le protocole ne doit accepter que les modes `static_psk` et `ml_kem` ; toute autre valeur doit être refusée au décodage. | V5 §9, §19 | T |
| SRS-NEG-008 | La gateway ne doit jamais remplacer le mode demandé par un autre. | ADR-005 §1 | T |
| SRS-NEG-009 | Le PSK dérivé doit dépendre du défi, des nonces, de l'identifiant de transaction, de l'horodatage, du mode, du nom de serveur et des identités des deux extrémités. | V5 §10 | T |
| SRS-NEG-010 | En mode `static_psk`, le PSK ne doit pas circuler ; sa connaissance doit être prouvée par un engagement différent à chaque transaction. | V5 §9.1 | T |
| SRS-NEG-011 | Une requête dont l'horodatage s'écarte de plus de PAR-17 de l'horloge de la gateway doit être refusée. | V5 §17.2 | T |
| SRS-NEG-012 | Un message plus long que PAR-18, un champ inconnu ou dupliqué, ou une représentation non canonique doit être refusé. | V5 §5.1, §8 | T |
| SRS-NEG-013 | Une erreur renvoyée sur le port public ne doit révéler que l'un des trois codes `protocol`, `rejected`, `internal`. | V5 §5.3 | T |
| SRS-NEG-014 | Une adresse source doit être validée avant toute allocation d'état ou cryptographie pour elle. | V5 §4.5 | I C |
| SRS-NEG-015 | La gateway doit limiter les handshakes par source à PAR-15, les négociations par identité à PAR-16 et les connexions simultanées à PAR-14. | V5 §4.5 | T |
| SRS-NEG-016 | Une connexion de négociation doit prendre fin au plus tard PAR-13 après son ouverture, quel que soit son trafic. | V5 §4.5 | T |
| SRS-NEG-017 | Un échec du générateur aléatoire doit faire échouer l'opération sans produire d'octet. | V5 §4.3 | T |
| SRS-NEG-018 | Une clé ou un chiffré ML-KEM qui échoue aux contrôles d'entrée de FIPS 203 doit être refusé. | V5 §9.2 | T |
| SRS-NEG-019 | Orion doit arrêter ses tentatives après PAR-20 échecs consécutifs et afficher l'erreur. | V5 §11.4 | T |
| SRS-NEG-020 | Une connexion de négociation ne doit porter qu'un flux, un défi et une requête ; tout message répété ou hors ordre doit la fermer. | V5 §4.5, §20.1 | T I |
| SRS-NEG-021 | Le défi doit être consommé avant tout autre contrôle de la requête, même si celle-ci est ensuite refusée. | V5 §13 étape 4 | T |
| SRS-NEG-022 | Orion doit refuser, sans la corriger, une réponse dont le délai de confirmation sort de PAR-31 ou dont la durée de vie n'est pas PAR-08 en `ml_kem` et 0 en `static_psk`. | V5 §13 étape 7 | T |
| SRS-NEG-023 | Orion ne doit accepter une réponse que si le certificat PQ est celui visé par sa requête et forme, avec le certificat TLS de la connexion, une paire autorisée par le profil. | V5 §13 étape 7 | T |
| SRS-NEG-024 | Orion doit abandonner avant de signer sa requête si l'identité annoncée par la gateway diffère de celle du profil. | V5 §13 étape 3 | T |
| SRS-NEG-025 | Après l'authentification, tout refus antérieur à la pose doit répondre `rejected` sans nommer la cause, sauf l'épuisement des générations, qui répond `internal`. | V5 §5.3 | T |
| SRS-NEG-026 | Aucun effet durable ne doit précéder la réussite du dernier contrôle d'une requête : ni écriture sur disque, ni élévation de plancher, ni pose. | V5 §13 étape 4 | T |

### 4.5 PSK — Cycle de vie du slot PSK

« Pose » désigne l'écriture du PSK candidat dans le plan de données ; « commit »
désigne la signature par laquelle la gateway rend ce candidat définitif.

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-PSK-001 | La gateway doit poser le candidat avant de l'annoncer au client, et refuser la requête si la pose échoue. | V5 §13 étape 6 | T |
| SRS-PSK-002 | La gateway ne doit signer un commit qu'après avoir observé un handshake WireGuard du pair postérieur à la pose du candidat. | V5 §11.2 | T C |
| SRS-PSK-003 | Orion ne doit envoyer sa confirmation qu'après avoir observé lui-même un handshake postérieur à sa propre pose. | V5 §11.2 | T C |
| SRS-PSK-004 | Tout échec antérieur au commit doit restaurer l'état précédent du slot, tâche annulée ou connexion détruite comprises. | V5 §11.3 | T |
| SRS-PSK-005 | Après la signature du commit, aucune opération ne doit restaurer l'état précédent du slot. | V5 §11.2 | T |
| SRS-PSK-006 | Au commit, la gateway doit revérifier la validité et la non-révocation du certificat du client. | V5 §11.2 | T |
| SRS-PSK-007 | Le plancher de mode du pair doit être élevé et synchronisé sur disque avant la signature du commit. | V5 §11.2 | T |
| SRS-PSK-008 | Le plancher de mode ne doit baisser que par une modification locale de la configuration suivie d'un redémarrage. | V5 §14 | T |
| SRS-PSK-009 | Une opération décidée sur une génération périmée du slot ne doit rien écrire. | V5 §11.1 | T |
| SRS-PSK-010 | La révocation d'un pair doit l'emporter sur toute opération concurrente, et une réadmission doit repartir d'un slot vide. | V5 §11.1 | T |
| SRS-PSK-011 | Après une restauration qui suit une pose tentée, le pair doit attendre PAR-19 avant une nouvelle pose. | V5 §4.5 | T |
| SRS-PSK-012 | Un PSK négocié ne doit jamais être écrit sur disque, d'aucun des deux côtés. | V5 §12.5 | T I |
| SRS-PSK-013 | La gateway doit retirer un PSK `ml_kem` à PAR-08 d'âge ou à PAR-09 de volume, au premier atteint, sans délai de grâce. | V5 §12.3 | T |
| SRS-PSK-014 | L'âge d'un PSK ne doit être prolongé ni par un recul de l'horloge ni par une mise en veille. | V5 §12.3 | T |
| SRS-PSK-015 | La gateway doit retirer le PSK `ml_kem` d'un pair sans handshake depuis PAR-10. | V5 §12.4 | T C |
| SRS-PSK-016 | Orion doit renouveler le PSK à PAR-12 de l'une ou l'autre limite, par une transaction entièrement nouvelle. | V5 §12.3 | T C |
| SRS-PSK-017 | Le renouvellement doit passer dans le tunnel, sans repli vers le port public, sauf si la MTU du tunnel ne porte pas QUIC. | V5 §7.6 | T |
| SRS-PSK-018 | Un renouvellement qui échoue avant la preuve de handshake doit rétablir l'ancien PSK ; après cette preuve, Orion doit garder le nouveau. | V5 §12.3 | T |
| SRS-PSK-019 | Une négociation reçue par le tunnel ne doit être acceptée que pour renouveler le slot `ml_kem` déjà validé du pair propriétaire de l'adresse source. | V5 §7.6 | T |
| SRS-PSK-020 | Une libération doit être acceptée dans le tunnel seulement, et n'agir que si elle nomme la transaction validée du pair appelant. | V5 §7.5 | T C |
| SRS-PSK-021 | L'échec d'une libération ne doit pas retarder la déconnexion de plus de PAR-21. | V5 §12.2 | T |
| SRS-PSK-022 | Orion doit renégocier de lui-même quand le handshake d'un tunnel négocié dépasse PAR-06, dans la limite de PAR-20 tentatives. | V5 §12.5 | T C |
| SRS-PSK-023 | L'épuisement du compteur de générations doit produire une erreur, jamais un retour à zéro. | V5 §11.1 | T |
| SRS-PSK-024 | Un pair ne doit avoir qu'une transaction en préparation à la fois, réservée en une seule étape avec sa génération. | V5 §11.1 | T |
| SRS-PSK-025 | L'ancien PSK ne doit subsister pendant une préparation que comme donnée de restauration en mémoire, détruite à la signature du commit. | V5 §11.2, §12.2 | T |
| SRS-PSK-026 | La gateway doit relever sa référence de handshake après la pose acquittée et avant de répondre ; si ce relevé échoue, elle doit défaire la pose. | V5 §11.2 | T |
| SRS-PSK-027 | Orion ne doit accepter aucun handshake comme preuve tant que sa référence est inconnue. | V5 §11.2 | T |
| SRS-PSK-028 | Une échéance ou une récupération ne doit jamais viser un PSK en préparation. | V5 §11.1 | T |
| SRS-PSK-029 | Un PSK restauré dont l'échéance ou la récupération est déjà due doit être retiré dès la fin de la restauration, même si la connexion est détruite ; sans lecture du plan de données, seule la durée est jugée aussitôt. | V5 §11.1 | T |
| SRS-PSK-030 | Un retrait de PSK dont l'écriture échoue doit laisser le slot inchangé ; une échéance ou une récupération doit être retentée à la période PAR-07 suivante. | V5 §11.3 | T |
| SRS-PSK-031 | Si la restauration elle-même échoue, le pair doit rester réservé : aucune autre préparation ne doit être acceptée avant une restauration réussie, le commit prouvé de son propriétaire, son retrait ou un redémarrage. | V5 §11.3 | T |
| SRS-PSK-032 | Un saut de l'horloge murale, dans un sens ou dans l'autre, ne doit jamais avancer la récupération pour silence. | V5 §12.4 | T |
| SRS-PSK-033 | Le silence d'un pair doit se compter au plus tôt depuis le commit de son slot. | V5 §12.4 | T |
| SRS-PSK-034 | Pour renouveler un PSK dans le tunnel, Orion doit réinscrire le pair afin de forcer un nouveau handshake. | V5 §12.3 | T C |
| SRS-PSK-035 | Orion doit rétablir l'ancien PSK même si la tâche de renouvellement est annulée avant la preuve. | V5 §12.3 | T |
| SRS-PSK-036 | Un renouvellement manqué doit être retenté selon PAR-36, jusqu'à la limite du PSK et pas au-delà. | V5 §12.3 | T |
| SRS-PSK-037 | Un redémarrage de la gateway doit laisser tous les slots sans PSK négocié. | V5 §12.5 | I C |
| SRS-PSK-038 | Avant de changer de profil ou de reconnecter un profil sans négociation, Orion doit tenter de libérer l'ancien PSK dans l'ancien tunnel, et reprendre cette tentative si elle est interrompue. | V5 §12.2 | T |
| SRS-PSK-039 | Un PSK statique ne doit ni expirer, ni être retiré par une libération ou une récupération. | V5 §12.2 | T |
| SRS-PSK-040 | Un renouvellement demandé par l'utilisateur doit être refusé hors d'un tunnel `ml_kem` monté et pendant un autre renouvellement. | V5 §12.3 | T |
| SRS-PSK-041 | L'élévation du plancher ne doit modifier que ce plancher dans le fichier lu à cet instant ; si le fichier ne porte plus le pair avec son identité PQ, le commit doit être refusé sans écriture. | V5 §11.2 | T |
| SRS-PSK-042 | Après une restauration refusée par le plan de données, la configuration en mémoire doit porter le PSK précédent, jamais le candidat. | V5 §11.3 | T |

### 4.6 ADM — Admission et enrôlement

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-ADM-001 | L'admission d'un pair Helios doit lier sa clé publique WireGuard, son certificat TLS et son certificat PQ ; l'absence de certificat PQ doit la faire refuser. | V5 §14, §19 | T |
| SRS-ADM-002 | Une empreinte de certificat ou une clé WireGuard déjà liée à un pair doit être refusée pour un autre. | V5 §20.1 | T |
| SRS-ADM-003 | Toute nouvelle admission doit recevoir `ml_kem` comme plancher. | V5 §14 | T |
| SRS-ADM-004 | Tout pair négocié doit avoir un keepalive non nul posé par la gateway ; une valeur nulle doit être refusée à l'admission et au chargement. | V5 §12.1 | T |
| SRS-ADM-005 | Une modification de la table des pairs ne doit jamais partir de la vue publique expurgée des secrets. | ADR-004 §4 | T I |
| SRS-ADM-006 | La révocation d'un pair doit le retirer du plan de données sans redémarrage. | V5 §11.1 | T C |
| SRS-ADM-007 | Les clés privées d'un client doivent être créées sur son poste et n'apparaître dans aucun document échangé. | V5 §15.1 | T |
| SRS-ADM-008 | Une invitation doit être signée par `CA-PQ`, viser une gateway précise, expirer en PAR-24 au plus et n'être utilisable qu'une fois. | V5 §15.2 | T |
| SRS-ADM-009 | L'invitation doit être consommée et synchronisée avant l'émission d'un certificat. | V5 §15.2 | T |
| SRS-ADM-010 | Orion ne doit produire aucune demande d'enrôlement avant la confirmation manuelle de l'empreinte de `CA-PQ`. | V5 §15.2 | T |
| SRS-ADM-011 | Une demande d'enrôlement doit prouver la possession des trois clés privées et les lier à l'invitation. | V5 §15.2 | T |
| SRS-ADM-012 | Orion doit refuser un document de profil qui n'est pas signé par la `CA-PQ` épinglée, ou qui ne répond pas à sa propre demande. | V5 §15.3 | T |
| SRS-ADM-013 | Réadmettre une clé retirée doit exiger une invitation qui l'autorise explicitement. | V5 §15.2 | T |
| SRS-ADM-014 | Changer l'empreinte TLS ou PQ admise d'un pair doit valoir retrait puis réadmission : slot révoqué, pair reposé sans PSK, sauf un PSK statique neuf fourni avec la nouvelle identité. | V5 §11.1 | T |
| SRS-ADM-015 | Une pose de PSK décidée sous une admission retirée depuis doit être refusée. | V5 §11.1 | T |
| SRS-ADM-016 | Une configuration construite avant le retrait d'un pair ne doit pas rétablir ses PSK. | V5 §11.1 | T |
| SRS-ADM-017 | Une publication construite avant une écriture de PSK ne doit pas défaire cette écriture. | V5 §11.1 point 4 | T |
| SRS-ADM-018 | Une publication ne doit abaisser ni un plancher ni une épingle relevés depuis sa construction, en mémoire comme dans le fichier. | V5 §11.1 point 4, §14 | T |
| SRS-ADM-019 | Un PSK statique que le pair a déjà tenu puis remplacé ne doit pas être reposé ; l'API doit le refuser par `409` avant toute écriture. | V5 §11.1 point 4 | T |
| SRS-ADM-020 | Le retrait à chaud d'un pair, ou la modification d'une de ses épingles, doit purger son PSK de la table scellée, et retenter la purge à chaque publication tant qu'elle échoue. | V5 §11.1 point 1 | T |
| SRS-ADM-021 | La révocation d'un pair doit s'appliquer même si le fichier est verrouillé par un autre écrivain ou refusé pour une autre raison, et avertir l'appelant quand elle a passé outre un verrou. | V5 §11.2 | T |

### 4.7 PKI — Certificats, Astra et autorité opérateur

« Génération » désigne le couple indissociable formé d'un certificat TLS et d'un
certificat PQ.

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-PKI-001 | Les clés privées `CA-PQ` et `CA-TLS` ne doivent jamais être déchiffrées sur la gateway ni dans Astra. | ADR-008 §4 | I A |
| SRS-PKI-002 | Le coffre d'autorité doit exiger une clé matérielle présente et vérifiée, et garder PAR-35 clés enregistrées dont chacune suffit à l'ouvrir. | ADR-008 §4 | T C |
| SRS-PKI-003 | L'émetteur délégué d'Astra ne doit pouvoir émettre que la génération suivante d'un pair admis et non révoqué, pour une gateway, une fenêtre et une durée bornées. | ADR-008 §3 | T |
| SRS-PKI-004 | Une délégation, une campagne ou une autorisation qui porte une autre politique d'émission que celle épinglée doit être refusée, même correctement signée. | ADR-008 §3 | T |
| SRS-PKI-005 | Orion doit lancer le renouvellement de son certificat à PAR-32 de sa durée de validité, sans intervention de l'opérateur. | ADR-008 §5 | T C |
| SRS-PKI-006 | Une génération doit être acceptée entière ; un couple mêlant deux générations doit être refusé. | ROT §3.3 | T |
| SRS-PKI-007 | Une identité ne doit jamais avoir plus de deux générations acceptées à la fois, sur un recouvrement de PAR-22 au plus. | ROT §3.2, §4.1 | T |
| SRS-PKI-008 | Une génération ou une époque doit avancer exactement de un et être persistée avant de prendre effet. | ROT §4.2 | T |
| SRS-PKI-009 | Un recul de l'horloge ne doit jamais réactiver une génération retirée. | ROT §4.2 | T |
| SRS-PKI-010 | Un certificat expiré doit être refusé par la négociation, quel que soit le statut publié. | ADR-008 §6 | T |
| SRS-PKI-011 | La récupération d'une identité expirée doit exiger la preuve de l'ancienne clé privée et l'accord d'une clé matérielle active. | ADR-008 §6 | T C |
| SRS-PKI-012 | Un candidat non validé doit être purgé à l'échéance de son bail, de PAR-23 au plus. | ROT §7.3 | T |
| SRS-PKI-013 | Valider un candidat doit exiger la signature de la clé active et celle de la clé candidate. | ROT §7.3 | T |
| SRS-PKI-014 | Le remplacement de `CA-PQ` doit être signé par l'ancienne et par la nouvelle autorité. | ROT §9.1 | T |
| SRS-PKI-015 | Une transition de gateway ne doit pouvoir être annulée qu'avant sa publication et avant son activation, et son époque doit rester consommée. | ADR-008 §8 | T |
| SRS-PKI-016 | Une transition ne doit plus être installée à partir de sa date de fin. | ROT §6.3 | T |
| SRS-PKI-017 | Une révocation doit prendre effet sans délai de grâce et l'emporter sur tout candidat, validation ou promotion. | ROT §10.2 | T |
| SRS-PKI-018 | Changer une autorité, amorcer une gateway ou réadmettre sans continuité doit exiger deux clés matérielles distinctes. | ROT §0.2 | T C |
| SRS-PKI-019 | Une campagne doit s'ouvrir par un point d'entrée unique, pour PAR-25 au plus, et son ouverture ne doit rien autoriser par elle-même. | ROT §0.9 | T |
| SRS-PKI-020 | L'origine publique d'Astra ne doit pas permettre d'ouvrir une campagne. | ROT §12.5 | T |
| SRS-PKI-021 | Le canal entre Astra et la gateway doit être un TLS 1.3 à certificats mutuellement épinglés et échange de clés éphémère. | ROT §8.3 | T C |
| SRS-PKI-022 | Quand un tunnel est monté, les échanges de certificats doivent y passer, sans repli silencieux vers l'origine publique. | ADR-008 §2 | T |
| SRS-PKI-023 | Le statut public d'un certificat ne doit être rendu qu'à celui qui prouve la clé PQ correspondante. | ROT §8.2 | T |
| SRS-PKI-024 | Le journal d'audit d'Astra doit être chaîné, et un registre divergent de la dernière tête connue doit être refusé au démarrage. | ADR-008 §1 | T |
| SRS-PKI-025 | Un certificat PQ d'une durée supérieure à PAR-26 doit être refusé à l'émission et à la vérification. | V5 §3.4 | T |
| SRS-PKI-026 | Une nouvelle gateway doit refuser un certificat PQ auto-signé et n'accepter que celui émis par `CA-PQ` pour sa clé. | ROT §13.1 | T |
| SRS-PKI-027 | L'indisponibilité d'Astra ne doit ni couper un tunnel monté ni prolonger un certificat. | ADR-008 §5 | T A |
| SRS-PKI-028 | Dès que le registre de certificats a une fiche pour un pair, elle seule doit déterminer les certificats acceptés de ce pair. | ROT §10.2 | T |
| SRS-PKI-029 | Un registre de certificats présent mais illisible doit empêcher le démarrage de la gateway, sans repli vers `network.toml`. | ROT §10.2 | T |
| SRS-PKI-030 | Une transition de gateway doit être enregistrée comme publiée avant l'envoi de son premier octet. | ROT §6.3 | T |
| SRS-PKI-031 | La gateway ne doit servir sa nouvelle identité qu'après la date d'activation et si la transition est publiée. | ROT §6.3 | T C |
| SRS-PKI-032 | Une décision déjà appliquée doit être sans effet si ses octets sont identiques, et refusée comme conflit s'ils diffèrent. | ROT §4.2 | T |
| SRS-PKI-033 | Une même autorité ne doit jamais avoir plus de deux ancres acceptées à la fois. | ROT §9.2, §9.4 | T |
| SRS-PKI-034 | Une mise à jour de confiance doit s'appliquer en entier ou pas du tout, et être refusée si l'état local a changé depuis la demande. | ROT §8.1.1 | T |
| SRS-PKI-035 | Une empreinte révoquée doit rester mémorisée jusqu'à la fin de validité signée ; un registre plein doit refuser la nouvelle révocation plutôt qu'en oublier une. | ROT §10.2 | T |
| SRS-PKI-036 | La gateway doit juger le bail d'un candidat sur sa propre horloge, quelle que soit la date écrite dans la validation. | ROT §7.3 | T |
| SRS-PKI-037 | Un retour temporaire à l'ancienne identité ne doit être possible que pendant le recouvrement, sans modifier aucun compteur. | ROT §4.4 | T |
| SRS-PKI-038 | Orion doit enregistrer un candidat vérifié avant d'en envoyer la validation, et ne le rendre utilisable qu'après la confirmation de la gateway. | ROT §7.3 | T |
| SRS-PKI-039 | Un jeton de capacité d'Astra ne doit valoir que pour une opération, un manifeste, un coffre et un usage, pendant PAR-37 au plus. | ROT §8.2 | T |
| SRS-PKI-040 | Le refus d'une opération inconnue et celui d'une opération expirée doivent être indiscernables pour l'appelant. | ROT §8.2, §8.5.4 | T |

### 4.8 SEC — Secrets au repos et en mémoire

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-SEC-001 | Toute clé d'identité, tout PSK, tout profil et toute autorité persistés par `heliosd`, Orion ou l'opérateur doivent être scellés par le matériel ou contenus dans un coffre chiffré et authentifié. | ADR-006 §2 | T I |
| SRS-SEC-002 | Un coffre altéré, tronqué ou destiné à un autre objet, profil ou domaine doit être refusé. | ADR-006 §2 | T |
| SRS-SEC-003 | Un coffre plus gros que PAR-27 doit être refusé avant d'être chargé en mémoire. | ADR-006 §2 | T |
| SRS-SEC-004 | Sous Windows, la racine des clés d'Orion doit être liée au TPM puis à DPAPI ; l'absence de TPM ne doit être acceptée que sur dérogation explicite et visible. | ADR-006 §3 | T C |
| SRS-SEC-005 | Sur une plateforme sans stockage protégé, l'enregistrement d'un secret doit échouer explicitement. | ADR-006 §3 | T |
| SRS-SEC-006 | Un profil `nomade` doit exiger à la fois la racine du poste et une passphrase. | ADR-006 §3 | T C |
| SRS-SEC-007 | Un fichier de secret doit être remplacé atomiquement et créé lisible par son seul propriétaire. | ADR-006 §4 | T |
| SRS-SEC-008 | Aucun secret ne doit apparaître dans un journal, un message d'erreur, une représentation de débogage ou une réponse de lecture. | ADR-006 §5 | T |
| SRS-SEC-009 | Un secret doit être effacé de la mémoire dès qu'il n'est plus utile. | V5 §16 | I |
| SRS-SEC-010 | En production, le fichier de configuration de la gateway ne doit contenir ni clé privée ni PSK. | ADR-006 §4 | T |
| SRS-SEC-011 | Un arrêt brutal de `heliosd` ne doit pas écrire le contenu de sa mémoire sur disque. | ADR-006 §6 | I C |
| SRS-SEC-012 | La clé d'émission déléguée d'Astra doit être scellée dans l'état d'Astra. | ADR-008 §3 | I |
| SRS-SEC-013 | La clé du canal privé entre Astra et la gateway doit n'être lisible que par le compte de son service, et ne rien autoriser par elle-même. | [`astra_channel.rs`](../../crates/heliosd/src/astra_channel.rs) | T |
| SRS-SEC-014 | Deux écrivains Helios de `network.toml`, ou de la table scellée, doivent s'exclure de leur lecture à leur écriture ; hors révocation, un verrou non obtenu en PAR-45 ne doit rien écrire. | V5 §11.1, §11.2 | T |
| SRS-SEC-015 | Quand la table des PSK statiques existe mais ne s'ouvre pas, aucun pair ne doit être posé sans PSK : un pair sans PSK connu doit rester injoignable. | V5 §11.1 point 1 | T |
| SRS-SEC-016 | Une rotation d'identité interrompue à n'importe quel moment doit laisser la table des PSK statiques lisible sous l'identité en vigueur. | V5 §11.1 point 1, ADR-006 §4 | T |
| SRS-SEC-017 | L'API ne doit pas retirer de `network.toml` un PSK que le fichier porte pour un pair gardé sous la même identité. | V5 §11.1 point 1 | T |
| SRS-SEC-018 | Une erreur d'analyse d'un fichier de configuration doit donner une position et jamais le contenu refusé. | ADR-006 §5 | T |

### 4.9 TPM — Démarrage mesuré et récupération

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-TPM-001 | Le secret racine de la gateway doit être scellé au TPM sur les PCR 0, 4 et 7. | ADR-007 | T C |
| SRS-TPM-002 | Un changement de mesure sans autorisation valide doit faire échouer le démarrage, sans créer de nouveau secret. | ADR-007 §2 | T C |
| SRS-TPM-003 | Un artefact de rescellement ou de récupération doit être refusé si l'une de ses deux signatures manque, ou s'il vise une autre machine ou un autre secret. | ADR-002 | T |
| SRS-TPM-004 | Un artefact de rescellement ou de récupération ne doit être accepté que si son compteur égale celui du TPM, incrémenté avant l'action. | ADR-002 amendement 2 | T C |
| SRS-TPM-005 | Un compteur illisible doit faire refuser l'artefact sans empêcher un démarrage nominal. | ADR-002 amendement 2 | T |
| SRS-TPM-006 | Une fenêtre de mise à jour ne doit s'armer qu'après un descellement nominal, servir une seule fois et se fermer si le PCR 0 ou 7 change. | ADR-007 §1 | T C |
| SRS-TPM-007 | Une fenêtre non utilisée doit être effacée du TPM après son échéance. | ADR-007 §3 | T C |
| SRS-TPM-008 | Le nouveau secret scellé doit être durable sur disque avant l'effacement de la fenêtre. | ADR-007 §2 | T |
| SRS-TPM-009 | Une panne pendant l'usage d'une fenêtre doit arrêter le démarrage et ne jamais basculer vers un billet de rescellement. | ADR-007 §2 | T |
| SRS-TPM-010 | Le séquestre de l'identité WireGuard doit être chiffré pour une clé dont la partie privée n'est jamais sur la gateway. | ADR-006 §4 | T |
| SRS-TPM-011 | Un billet de rescellement d'un format antérieur doit être refusé, sans période de compatibilité. | TST invariant 11 | T |

### 4.10 UPD — Livraison et mises à jour

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-UPD-001 | Un artefact livré à la gateway doit être refusé si sa signature Ed25519 ou sa signature ML-DSA-65 manque ou est fausse. | ADR-002 §1 | T |
| SRS-UPD-002 | Une signature produite pour un type d'artefact ou une époque de clés ne doit pas être valable pour un autre. | ADR-002 §3 | T |
| SRS-UPD-003 | Un binaire de production ne doit pas pouvoir être compilé avec le trousseau éditeur de développement. | TST invariant 10 | I |
| SRS-UPD-004 | Une version dont le numéro de séquence n'est pas strictement supérieur au dernier confirmé doit être refusée. | ADR-003 §4 | T |
| SRS-UPD-005 | Un lot d'installation dont un fichier est modifié, manquant, en trop, lié symboliquement ou sans destination connue doit être refusé en entier. | ADR-004 §7 bis | T |
| SRS-UPD-006 | L'installateur doit revérifier lui-même les octets et les signatures, sans accès au réseau. | ADR-003 §6 | T I |
| SRS-UPD-007 | La bascule de version doit être atomique, et la version précédente doit être restaurée si la nouvelle ne se déclare pas prête. | ADR-003 §6 | T C |
| SRS-UPD-008 | L'activation d'une mise à jour doit exiger une confirmation qui nomme la séquence. | ADR-003 §5 | T |
| SRS-UPD-009 | Une installation ne doit jamais écraser la configuration existante. | ADR-004 | T |
| SRS-UPD-010 | Un artefact d'un autre canal ou d'une autre architecture doit être refusé. | ADR-003 §4 | T |
| SRS-UPD-011 | Aucune clé privée éditeur ne doit être présente sur une gateway ni dans une CI hébergée. | ADR-004 §7 | I |
| SRS-UPD-012 | Le lot d'installation de la gateway doit être reconstructible à l'identique, hors signature, par un tiers. | ADR-004 « Limites connues » | T C |
| SRS-UPD-013 | La réception d'une mise à jour doit borner la taille du binaire à PAR-33 et celle d'un fragment à PAR-34. | ADR-003 §5 | T |
| SRS-UPD-014 | Un installateur Windows de production doit être signé et horodaté. | [ORION-DISTRIBUTION](../security/ORION-DISTRIBUTION.md) | T C |

### 4.11 API — Administration et autorisation

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-API-001 | L'API doit écouter sur l'adresse de tunnel de la gateway configurée, et seulement sur la boucle locale tant qu'elle ne l'est pas. | ARC « Administration API » | T |
| SRS-API-002 | L'appelant doit être identifié par l'adresse source réelle de sa connexion, sans tenir compte d'aucun en-tête. | ADR-003 §3 | T |
| SRS-API-003 | Une adresse inconnue ou partagée par plusieurs pairs doit être refusée. | [SECURITY](../security/SECURITY.md) | T |
| SRS-API-004 | Toute lecture de l'état de la gateway et toute modification doivent exiger un pair administrateur. | ARC « Administration API » | T |
| SRS-API-005 | Un pair ordinaire ne doit atteindre que les routes qui le concernent lui-même. | ARC « Administration API » | T |
| SRS-API-006 | Une modification dont le corps n'est pas du JSON doit être refusée. | TST invariant 8 | T |
| SRS-API-007 | Une requête de navigateur dont l'origine diffère de l'hôte visé doit être refusée. | [SECURITY](../security/SECURITY.md) | T |
| SRS-API-008 | Le socket local d'administration ne doit servir que root et les membres du groupe `sudo`, identifiés par le noyau. | ADR-003 amendement du 3 octobre | T |
| SRS-API-009 | Une modification réseau invalide doit être refusée sans rien écrire ni appliquer. | ARC « Gateway startup » | T |
| SRS-API-010 | Un PSK ne doit pas pouvoir être posé par l'API pour un pair qui négocie en v5. | V5 §19 | T |
| SRS-API-011 | L'API doit borner la taille du corps de chaque requête. | ROT §8 | T |

### 4.12 ORI — Client Orion

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-ORI-001 | Orion ne doit démonter son adaptateur que sur une déconnexion explicite, jamais à la suite d'un échec. | ADR-001 §3 bis, TST invariant 5 | T C |
| SRS-ORI-002 | Le tunnel complet par défaut doit capturer tout l'IPv4 et tout l'IPv6. | ADR-001 §3 bis | T C |
| SRS-ORI-003 | Une route ou une adresse que le système n'a pas appliquée doit être signalée à l'utilisateur. | [Orion](../../apps/orion/README.md) « Ce qui passe par le tunnel » | T C |
| SRS-ORI-004 | L'indisponibilité du backend WireGuard réel doit empêcher un Orion livré de démarrer, sans repli simulé. | TST invariant 6 | T |
| SRS-ORI-005 | Sous Windows, l'interface d'Orion doit s'exécuter sans élévation, et le coffre ne doit être accessible qu'au moteur élevé. | ADR-006 §7 | I C |
| SRS-ORI-006 | Le moteur élevé doit refuser tout client autre que l'interface qui l'a lancé. | ADR-004 « Limites connues » | T C |
| SRS-ORI-007 | Aucune clé privée ni PSK ne doit traverser le canal entre le moteur et l'interface en direction de l'interface. | ADR-006 §7 | T |
| SRS-ORI-008 | Un profil WireGuard générique doit rester distinct d'un profil Helios, et ne jamais ouvrir de négociation. | V5 §19 | T |
| SRS-ORI-009 | Un profil Helios qui perd son bloc de négociation ou baisse son plancher doit être refusé. | V5 §14 | T |
| SRS-ORI-010 | L'import d'un profil doit refuser un champ inconnu, une commande, plusieurs pairs ou une clé invalide, sans rien enregistrer avant validation par l'utilisateur. | [Orion](../../apps/orion/README.md) « Importer » | T |
| SRS-ORI-011 | En tunnel complet, Orion doit appliquer le résolveur choisi par l'utilisateur, sinon celui de la gateway ; un échec DNS ne doit pas démonter le tunnel. | ADR-001 amendement DNS | T C |
| SRS-ORI-012 | Quand la gateway ne propose aucun résolveur, Orion doit retirer celui de l'adaptateur et le dire. | ADR-001 amendement DNS | T C |
| SRS-ORI-013 | Orion doit signaler un profil dont l'adresse diffère de celle de la gateway, sans le modifier. | IP6 §3 bis.4 | T |
| SRS-ORI-014 | Le tunnel d'un profil `nomade` doit tomber et le profil se verrouiller au verrouillage de la session, à la veille et à la déconnexion distante. | ADR-006 §3 | T C |
| SRS-ORI-015 | La configuration de test sans interface (`headless`) ne doit être présente dans aucun livrable. | ADR-006 amendement du 1er décembre | I |
| SRS-ORI-016 | Orion doit être le seul binaire livré sur un poste, opérateur compris. | [ROADMAP](../ROADMAP.md) F14 | I |

### 4.13 OPS — Exploitation et observabilité

| ID | Exigence | Source | Vérif. |
| --- | --- | --- | --- |
| SRS-OPS-001 | Le journal de la gateway doit nommer le pair et la cause de chaque refus de négociation, élévation de plancher et retrait de PSK. | V5 §5.3, §11.5 | T I |
| SRS-OPS-002 | Un mode dégradé (sans pare-feu, sans IPv6, simulation) doit être visible dans l'état publié. | ARC, ADR-001 §3 ter | T |
| SRS-OPS-003 | L'opérateur doit pouvoir lire le plancher de mode courant de chaque pair. | V5 §11.5 | T |
| SRS-OPS-004 | `heliosd` doit s'exécuter avec les seules capacités réseau nécessaires, sur un système de fichiers en lecture seule hors de son état. | ADR-006 §6 | I C |
| SRS-OPS-005 | Le conteneur Astra doit s'exécuter sans capacité, sans escalade possible, sous un compte dédié et sur une racine en lecture seule. | ADR-008 §1 | I C |
| SRS-OPS-006 | La rétention du journal de la gateway doit être bornée sans purger celui des autres services. | [unité heliosd](../../deploy/systemd/heliosd.service) | I |
| SRS-OPS-007 | Le test de débit doit être réservé aux pairs, borné en durée, en nombre de flux et en sessions. | [SPEEDTEST](../specification/SPEEDTEST.md) | T |
| SRS-OPS-008 | La gateway doit signaler qu'un redémarrage est nécessaire pour servir une nouvelle identité. | ROT §12.5 | T |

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
| PAR-06 | âge au-delà duquel un handshake ne prouve plus rien | 150 s | `HANDSHAKE_STALE_AFTER_SECS` |
| PAR-07 | période d'observation des handshakes | 10 s | `RECLAIM_POLL` |
| PAR-08 | durée de vie d'un PSK `ml_kem` | 24 h | `NEGOTIATED_PSK_LIFETIME_SECS` |
| PAR-09 | volume maximal sous un PSK `ml_kem` | 100 Gio | `NEGOTIATED_PSK_BYTE_LIMIT` |
| PAR-10 | silence avant récupération du slot | 300 s | `PSK_RECLAIM_AFTER_STALE_SECS` |
| PAR-11 | validité du défi | 45 s | `CHALLENGE_VALIDITY` |
| PAR-12 | seuil de renouvellement du PSK | 80 % | `PSK_RENEWAL_THRESHOLD_PERCENT` |
| PAR-13 | durée absolue d'une connexion | 90 s | `MAX_CONNECTION_LIFETIME` |
| PAR-14 | négociations simultanées | 128 | `MAX_ACTIVE_NEGOTIATIONS` |
| PAR-15 | handshakes par IPv4 ou préfixe IPv6 `/64` | 8 par 60 s | `MAX_HANDSHAKES_PER_SOURCE` |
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
