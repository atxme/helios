# ICD — Description des interfaces

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document décrit
ce qui est visible aux frontières du système : ports, routes, messages, fichiers
et commandes. Les valeurs chiffrées citées `PAR-nn` sont au
[SRS §5](SRS.md#5-paramètres).

Trois niveaux de détail coexistent volontairement. Les ports, les routes de
l'API et les fichiers d'état sont listés en entier. Les lignes de commande se
limitent aux commandes principales. Les octets signés sont dans
[CRYPTO-SPEC](CRYPTO-SPEC.md), sauf ceux des certificats, encore dans
[ROTATION](../specification/ROTATION-CERTIFICATS.md).

## 1. Vue d'ensemble

| ID | Interface | Entre | Transport |
| --- | --- | --- | --- |
| ICD-01 | tunnel WireGuard | Orion ↔ noyau de la gateway | UDP |
| ICD-02 | négociation de clé | Orion ↔ `heliosd` | QUIC / TLS 1.3 |
| ICD-03 | API d'administration | administrateur ↔ `heliosd` | HTTP dans le tunnel |
| ICD-04 | API de pair | Orion ↔ `heliosd` | HTTP dans le tunnel |
| ICD-05 | administration locale | outil `helios` ↔ `heliosd` | socket Unix |
| ICD-06 | test de débit | Orion ↔ `heliosd` | TCP et UDP dans le tunnel |
| ICD-07 | canal privé d'autorité | `heliosd` ↔ Astra | HTTPS mutuel, pont privé |
| ICD-08 | origine publique d'Astra | Orion ↔ Astra | HTTPS, terminé par le relais de l'opérateur |
| ICD-09 | moteur Orion | interface ↔ moteur | canal local |
| ICD-10 | échanges hors ligne | opérateur ↔ utilisateur, éditeur ↔ gateway | fichiers |
| ICD-11 | configuration et état | `heliosd` ↔ disque | fichiers |
| ICD-12 | installation | `heliosd` ↔ `helios-installer` | fichiers |
| ICD-13 | lignes de commande | opérateur ↔ outils | processus |

## 2. Ports et adresses

| Port | Protocole | Écoute | Joignable depuis |
| --- | --- | --- | --- |
| PAR-01 | UDP | noyau | chaque WAN |
| PAR-02 | UDP | `heliosd`, IPv4 et IPv6 | chaque WAN et le tunnel |
| PAR-62 | UDP | `heliosd`, IPv4 et IPv6, si un domaine de confiance existe et `enrolment_door` n'est pas `false` | chaque WAN |
| PAR-03 | TCP | `heliosd`, adresse de tunnel | le tunnel |
| PAR-04 | TCP et UDP | `heliosd`, adresse de tunnel | le tunnel |
| 8443 | TCP | Astra, HTTP en clair, publié sur `127.0.0.1` | la machine ; Internet seulement par un relais HTTPS que l'opérateur installe |
| 8444 | TCP | `heliosd`, pont privé | Astra |
| 8445 | TCP | Astra, pont privé | `heliosd` |

| Réseau | Usage |
| --- | --- |
| `100.64.0.0/10` | adresses IPv4 de tunnel |
| ULA `/64` choisi à l'installation | adresses IPv6 de tunnel, facultatif |
| `10.88.7.0/29` (`astra0`) | pont privé, interne : `heliosd` en `.1`, Astra en `.2` |
| `10.88.7.8/29` (`astra1`) | pont de publication : hôte en `.9`, Astra en `.10` |

### 2.1 Privilèges des services

| Privilège | `heliosd` | Conteneur Astra |
| --- | --- | --- |
| compte | root, groupe `tss` | `10001:10001` |
| capacités | `CAP_NET_ADMIN`, `CAP_NET_RAW` | aucune |
| nouveaux privilèges | interdits | interdits |
| système de fichiers | lecture seule, sauf `/var/lib/helios` et `/run/helios` | lecture seule, sauf son volume et un `/tmp` en mémoire de 16 Mo |
| familles de sockets | IPv4, IPv6, Netlink, Unix | celles du conteneur |
| dossiers personnels, modules, réglages du noyau, cgroups | inaccessibles ou en lecture seule | ceux du conteneur |
| vidage mémoire | interdit | non réglé |

Font foi : [`heliosd.service`](../../deploy/systemd/heliosd.service) et
[`compose.yaml`](../../deploy/astra/compose.yaml).

## 3. ICD-01 — Tunnel WireGuard

WireGuard standard, sans modification. Particularités :

- un PSK est présent pour chaque pair Helios ; son origine dépend du mode ;
- `AllowedIPs` d'un pair côté gateway : son `/32`, plus son `/128` s'il en a un ;
- la gateway pose elle-même le keepalive (PAR-05) ;
- côté Orion, `AllowedIPs` vaut `0.0.0.0/0, ::/0` par défaut. L'IPv6 vers
  Internet y entre et reçoit un refus immédiat de la gateway.

Un profil WireGuard générique (`classic`) utilise la même interface sans
négociation ni API Helios.

## 4. ICD-02 — Négociation de clé

Octets signés et dérivations : [CRYPTO-SPEC §5](CRYPTO-SPEC.md#5-négociation-v5).

| Élément | Valeur |
| --- | --- |
| ALPN | `helios-key-negotiation/5` |
| TLS | 1.3, authentification mutuelle, ni reprise ni données anticipées |
| flux | un seul, bidirectionnel |
| cadrage | longueur `u32` gros-boutiste, puis JSON strict |
| taille | 1 octet à PAR-18 |
| groupes de message | défi → requête → réponse → confirmation → commit |

| Message | Émetteur | Signé | Champs principaux |
| --- | --- | --- | --- |
| demande de défi | Orion | non | |
| défi | gateway | non | défi, clé WireGuard, nom de serveur, durée |
| requête | Orion | oui | défi, transaction, mode, identités des deux extrémités, nonce, horodatage, clé ML-KEM ou engagement |
| réponse | gateway | oui | transaction, défi, mode, identités, nonce, chiffré ML-KEM, délai de confirmation (PAR-31) |
| confirmation | Orion | oui | transaction, défi |
| commit | gateway | oui | transaction, défi |

Le défi n'est pas signé : une signature offrirait un calcul coûteux à un inconnu.
L'identité annoncée est vérifiée ensuite, par la réponse signée.

| Mode | Valeur | Matériel |
| --- | --- | --- |
| PSK statique | `static_psk` | engagement sur 32 octets |
| post-quantique | `ml_kem` | clé publique et chiffré ML-KEM-1024, 1568 octets chacun |

| Erreur publique | Sens |
| --- | --- |
| `protocol` | message mal formé ou hors séquence |
| `rejected` | refus, sans raison |
| `internal` | échec de la gateway |

Contextes de signature : `helios-key-negotiation-pq-request-v5`,
`…-pq-response-v5`, `…-pq-confirmation-v5`, `…-pq-commit-v5`,
`…-pq-in-tunnel-release-v5`. Dérivation du PSK :
`helios-key-negotiation-psk-v5`.

### 4.1 Guichet d'enrôlement

QUIC sur PAR-62, ALPN `helios-enrolment/1`, sans certificat client. Un flux
bidirectionnel par connexion, un message JSON strict dans chaque sens, PAR-67 au
plus.

| Demande | Réponse |
| --- | --- |
| `identity` | `identity` : `server_name`, `wireguard_public_key`, `pq_certificate` |
| `admit` : admission signée | `admitted` : `export`, `gateway_signature` |
| `code.open` : dépôt signé | `code.done` |
| `code.invitation` : `invitation_id` | `code.invitation` : invitation, MAC |
| `code.submit` : jeton, demande, MAC | `code.done` |
| `code.requests` : `invitation_id`, jeton | `code.requests` |
| `code.deliver` : document signé | `code.done` |
| `code.document` : `invitation_id`, jeton | `code.document` |
| toute demande | `refused`, sans motif |

Le transport n'authentifie personne : les octets signés sont au
[CRYPTO-SPEC §6](CRYPTO-SPEC.md#6-enrôlement). `network.toml` porte
`enrolment_port` et `enrolment_door`.

## 5. ICD-03 — API d'administration

Corps JSON. Toute modification exige `Content-Type: application/json`. Chaque
route de cette section, lecture comprise, exige un pair `admin` ou le socket
local.

| Méthode | Route | Effet |
| --- | --- | --- |
| GET | `/api/status`, `/api/health`, `/api/trust` | état, santé, trousseau éditeur ; `/api/status` porte `static_psk_table_unread` et, par pair, `psk_blocked`, absents si tout va bien |
| GET, POST | `/api/network` | configuration expurgée, avec sa version dans `ETag` ; remplacement validé, qui exige cette version dans `If-Match` : `428` si elle manque, `409` si elle est dépassée. `409` aussi si le corps porte une autre `wg_private_key` que celle en service |
| GET | `/api/key-negotiation` | négociations, planchers, slots |
| GET | `/api/key-negotiation/trust-enrolment/{public_key}` | matériel public d'un profil |
| GET | `/api/certificates`, `/api/supervision`, `/api/throughput` | domaine, historique, débit |
| GET | `/ws` | flux d'événements |
| POST | `/api/peers`, `/api/peers/revoke` | admettre, révoquer |
| POST | `/api/gateway/wireguard-key` | remplacer l'identité WireGuard de la gateway ; le corps porte la clé **privée**, que `heliosd` rescelle |
| POST | `/api/tunnel/start`, `/api/tunnel/stop` | piloter le tunnel |
| GET | `/api/firewall/rules` | règles calculées depuis la configuration, en lecture seule ; `firewall_enforced` dit si le noyau les applique, comme dans `/api/status` |
| POST | `/api/captive-portal/release`, `/api/split-tunnel` | portail, contournements |
| GET | `/api/update` | état des mises à jour |
| POST | `/api/update/stage`, `/chunk`, `/finalize`, `/activate` | déposer puis activer |
| GET, POST | `/api/certificates/gateway-renewal` | renouvellement de l'identité de la gateway |
| GET | `/api/certificates/gateway-renewal/tls` | certificat TLS candidat |
| POST | `/api/certificates/gateway-transition`, `…/abort`, `…/rollback` | transition de la gateway |
| POST | `/api/certificates/ca-transition`, `/api/certificates/client-tls-ca-transition` | transitions d'autorité |

Routes de l'espace opérateur, relayées vers Astra, sous
`/api/certificates/operator` :

| Méthode | Suffixe |
| --- | --- |
| GET | `/pending`, `/status`, `/operations/{operation}`, `/signer-requests/{operation}`, `/vaults/{fingerprint}` |
| POST | `/signer-results/{operation}`, `/vault-copy`, `/gateway-identity/publish`, `/campaigns`, `/chain/next`, `/chain/reopen`, `/chain/abandon` |

| Code | Sens |
| --- | --- |
| 400 | valeur refusée ; rien n'est écrit |
| 401 | adresse source qui ne désigne aucun pair admis |
| 403 | pair admis sans droit d'administration, ou origine de navigateur étrangère |
| 409 | conflit avec l'état courant, ou redémarrage nécessaire |
| 413 | corps trop grand |
| 415 | corps qui n'est pas du JSON |

Un succès veut dire « enregistré et mis en file », pas « appliqué »
([SDD-MEC-18](SDD.md#sdd-mec-18--de-la-commande-à-son-effet)). C'est le cas du
retrait d'un pair. Le champ `warning` est présent si le fichier a été écrit sans
son verrou.

### 5.1 Taille maximale du corps

Au-delà, la réponse est `413`.

| Routes | Limite |
| --- | --- |
| `/api/key-negotiation/release` | 32 Kio |
| `/api/key-negotiation/trust-update`, `…/certificate-renewal/request` | 32 Kio |
| `/api/key-negotiation/stage-commit`, `…/certificate-renewal/stage-commit` | 128 Kio |
| espace opérateur : `/signer-results`, `/gateway-identity/publish`, `/campaigns`, `/chain/next`, `/chain/reopen` | 64 Kio |
| espace opérateur : `/vault-copy` | `MAX_OPERATOR_VAULT_COPY_BODY_BYTES` ([`authority_routes.rs`](../../crates/astra-channel/src/authority_routes.rs)) |
| `/api/speedtest/upload` | 64 Mio |
| toutes les autres | 2 Mio, valeur par défaut du serveur HTTP |

## 6. ICD-04 — API de pair

Un pair n'agit que sur lui-même : son identité vient de son adresse de tunnel.

| Méthode | Route | Effet |
| --- | --- | --- |
| GET | `/api/client/dns` | résolveurs proposés |
| POST | `/api/key-negotiation/release` | libérer son PSK |
| POST | `/api/key-negotiation/trust-update` | lire les mises à jour de confiance |
| POST | `/api/key-negotiation/certificate-renewal/request` | demander sa génération suivante |
| GET | `/api/key-negotiation/certificate-renewal/operations/{operation}` | suivre la demande |
| POST | `/api/key-negotiation/certificate-renewal/stage-commit` | valider sa génération |
| POST | `/api/key-negotiation/stage-commit` | même effet, ancien chemin conservé |
| POST | `/api/provision` | PSK pour un pair hors v5 ; `409` pour un pair v5 |
| GET, POST | `/api/speedtest/ping`, `/download`, `/upload` | sonde et débit HTTP |

`/api/key-negotiation/stage` est retirée et répond toujours `404`.

## 7. ICD-05 — Administration locale

| Élément | Valeur |
| --- | --- |
| socket | `/run/helios/admin.sock`, mode réel seulement |
| droits du fichier | `0666` ; l'autorisation vient des identifiants fournis par le noyau |
| appelants admis | root, membres du groupe `sudo` |
| routes | celles d'ICD-03 |
| contrôle du client | socket appartenant à root, dans un répertoire que seul root peut modifier |

`helios` choisit ce socket s'il existe. `--url` ou `HELIOS_URL` imposent le TCP.

## 8. ICD-06 — Test de débit

Protocole brut version 3, sur PAR-04. Référence :
[SPEEDTEST](../specification/SPEEDTEST.md). Réservé aux adresses de pairs admis.

## 9. ICD-07 — Canal privé d'autorité

Référence : [ROTATION §8.3](../specification/ROTATION-CERTIFICATS.md). ALPN
`helios-astra-lifecycle/1`, TLS 1.3, certificats épinglés des deux côtés.

| Sens | Préfixe | Usage |
| --- | --- | --- |
| Astra → gateway | `/internal/v1/certificates/…` | dépôt, validation, révocation, état, distribution, identité de la gateway |
| gateway → Astra | `/internal/v1/client-rotation/…` | renouvellements reçus par le tunnel |
| gateway → Astra | `/internal/v1/operator/…` | espace opérateur |
| gateway → Astra | `/internal/v1/trust-update/…` | mises à jour de confiance |

## 10. ICD-08 — Origine publique d'Astra

Chemin de secours, pour un poste dont l'identité ne permet plus d'ouvrir le
tunnel. Référence : [ROTATION §8](../specification/ROTATION-CERTIFICATS.md).

| Méthode | Route | Accès |
| --- | --- | --- |
| POST | `/v1/status/challenge`, puis `/v1/status/query` | preuve par la clé PQ du certificat |
| POST | `/v1/client-rotation/challenge` | public, borné |
| POST | `/v1/client-rotation/recovery` | preuve de l'ancienne identité |
| GET | `/v1/client-rotation/recovery/{operation}` | état d'une récupération |
| POST | `/v1/client-rotation/recovery/{operation}/authorization`, `/grant`, `/commit` | étapes d'une récupération |
| GET | `/v1/operations/{operation}`, `/v1/signer-requests/{operation}`, `/v1/vaults/{fingerprint}` | opération déjà ouverte |
| POST | `/v1/signer-results/{operation}` | résultat approuvé par clé matérielle |
| POST | `/v1/campaigns` | toujours refusée |

## 11. ICD-09 — Moteur Orion

| Élément | Windows |
| --- | --- |
| canal | `\\.\pipe\orion-engine-<pid>-<32 caractères hexadécimaux>` |
| trame | un objet JSON par ligne |
| version | 4 ; une version différente est refusée à l'ouverture |
| ouverture | trame `hello` avec un jeton de session |
| tailles | ouverture 1 Kio, commande et réponse 1 Mio, événement 64 Kio |
| accès | compte appelant, processus, exécutable et heure de création vérifiés |

Le moteur est `orion.exe --engine` : c'est le même exécutable que l'interface.

## 12. ICD-10 — Échanges hors ligne

| Document | De → vers | Contenu | Protection |
| --- | --- | --- | --- |
| invitation | opérateur → utilisateur | gateway, politique, échéance | signée `CA-PQ` ; aucun secret |
| demande d'enrôlement | utilisateur → opérateur | trois clés publiques et leurs preuves | signée ; aucune clé privée |
| profil v5 | opérateur → utilisateur | certificats, adresses, état de confiance | signé `CA-PQ` ; aucune clé privée |
| mise à jour de confiance | opérateur → utilisateur | transitions signées | signée `CA-PQ` |
| profil générique | n'importe où → Orion | format wg-quick | **contient un secret** |
| manifeste applicatif | éditeur → gateway | version, séquence, canal, taille, empreinte | deux signatures |
| manifeste de lot | éditeur → gateway | liste exhaustive des fichiers | deux signatures |
| billet de rescellement, récupérations | éditeur → gateway | machine, secret visé, compteur | deux signatures |

Étiquettes des artefacts éditeur : `helios-binary-release-v1`,
`helios-bundle-v1`, `helios-tpm-reseal-v3`, `helios-firmware-recovery-v2`,
`helios-wg-recovery-v1`.

L'empreinte de `CA-PQ` se compare par un autre canal que celui du document.

## 13. ICD-11 — Configuration et état de la gateway

Sous `/var/lib/helios/` :

| Fichier | Contenu | Secret |
| --- | --- | --- |
| `network.toml` | configuration et pairs | non en production |
| `sealed.key` | secret racine scellé au TPM | scellé |
| `wg-key.sealed` | clé WireGuard | chiffré |
| `wg-key.escrow` | séquestre de cette clé | chiffré vers l'opérateur |
| `wg-key.recovery` | récupération signée, consommée une fois | chiffré |
| `static-psk.hvlt` | PSK statiques, chacun avec l'empreinte de son admission | chiffré |
| `key-negotiation-key.sealed`, `…-key-next.sealed` | clés TLS et PQ, active et suivante | chiffré |
| `key-negotiation-cert.der`, `…-cert-next.der` | certificats TLS | non |
| `key-negotiation-pq-cert.json` | certificat PQ | non |
| `key-negotiation-client-ca.der`, `…-client-pq-ca-public.bin` | ancres | non |
| `gateway-certificate-request.json`, `gateway-bootstrap-certificate-request.json` | demandes en cours | non |
| `gateway-identity-transition.json`, `gateway-identity-promotion.json` | transition de la gateway | non |
| `certificates.json` | générations et révocations | non |
| `certificates.json.witness` | témoin : un registre a servi ici | non |
| `astra-channel.json` | identité du canal privé | **oui, en clair**, `0600` (SRS-SEC-013) |
| `reseal-ticket.json`, `update-window.marker`, `anti-rollback.json` | état TPM | non |
| `updates/` | dépôt des mises à jour | non |

Champs de `network.toml` : la définition fait foi dans
[`config.rs`](../../crates/aether/src/config.rs).

| Groupe | Champs |
| --- | --- |
| interfaces | `wan_ifaces`, `lan_ifaces`, `admin_iface`, `admin_ifaces` |
| accès | `allow_ssh_from`, `allow_ssh_over_tunnel`, `allow_dhcp_on_wan`, `allow_tunnel_icmp`, `allow_gateway_egress`, `iperf_port` |
| clients | `allow_client_internet`, `client_dns`, `split_tunnel_cidrs` |
| overlays et services | `nordvpn_meshnet`, `local_services` |
| WireGuard | `wg_iface`, `wg_address`, `wg_address_v6`, `wg_listen_port`, `key_negotiation_port`, `escrow_public_key` |
| pair | `name`, `public_key`, `address`, `address_v6`, `admin`, deux empreintes de certificat, `minimum_key_negotiation_mode`, `persistent_keepalive_secs`, `admission_id` (32 caractères hexadécimaux, tiré à l'admission) |

Sous `/run/helios/` : `ready` (version et mode, écrit quand la gateway est prête),
`heliosd.<espace de noms>.lock`, `admin.sock`, et `astra/issuer-seal.key` (32 octets,
`0640`, groupe `10001`, réécrite à chaque démarrage ; absente sans secret TPM).
Astra la lit au même chemin, par un montage en lecture seule.

Index NV du TPM : `0x01804845` (fenêtre de mise à jour), `0x01804847` (compteur).

Dans le volume d'Astra (`/var/lib/astra`) : registre, journal d'audit, coffre
d'autorité chiffré, clés de l'émetteur délégué (`issuer-pq-key-<époque>.bin`,
`issuer-tls-key-<époque>.der`, chiffrées, CRYPTO-SPEC §9.1) et
`operator.sock`, porte locale des campagnes, `0600`.

## 14. ICD-12 — Installation

| Élément | Valeur |
| --- | --- |
| versions | `/opt/helios/releases/<séquence>/heliosd` |
| version active | lien `/opt/helios/current` |
| déclencheur | présence de `/var/lib/helios/updates/activate.json` |
| installateur | `/usr/libexec/helios-installer install-pending` |
| preuve de bon démarrage | `/run/helios/ready`, version attendue et mode réel |
| confirmation demandée | `INSTALLER <séquence>` |

## 15. ICD-13 — Lignes de commande

| Outil | Commandes |
| --- | --- |
| `heliosd` | `run`, `status`, `check-update`, `peer {add, list, remove}`, `show-uplink`, `show-identity` |
| `heliosd`, amorçage | `provision-tpm`, `init-ipv6-prefix`, `init-identity`, `init-key-negotiation`, `init-trust-domain`, `init-astra-channel`, `export-enrolment` |
| `heliosd tpm` | `sealing-status`, `export-firmware`, `firmware-preflight`, `restore-firmware`, `prepare-update`, `cancel-update`, `expire-window`, `update-status`, `update-readiness`, `prepare-reseal`, `counter-status` |
| `helios` | `shell`, `status`, `connect`, `disconnect`, `watch`, `doctor`, `health`, `firewall`, `certificates`, `trust`, `release`, `negotiation`, `logs`, `network`, `peer`, `profile`, `escrow`, `app-update`, `update`, `firmware`, `campaign` |
| `helios-installer` | `install-pending`, installation initiale depuis un lot |

`heliosd run --unsafe-disable-firewall` sélectionne l'exploitation sans pare-feu.
La liste complète et les options font foi dans l'aide de chaque commande.
