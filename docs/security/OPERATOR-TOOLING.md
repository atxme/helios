# Outillage d'exploitation

Ce document est le mode d'emploi du **poste opérateur**. Il ne couvre ni les
clés de l'éditeur ([PUBLISHER-SIGNING](PUBLISHER-SIGNING.md)), ni la
construction d'une release. Le raisonnement derrière ces chemins est dans
[ADR-004](../adr/ADR-004-CHAINE-DE-LIVRAISON.md).

Règle unique à retenir : **chaque secret naît là où il doit vivre**. L'identité
de la gateway naît sur la gateway, la clé du client naît sur le poste client, la
clé de séquestre naît sur le poste opérateur et n'en sort pas.

## 0. Installer la gateway

La gateway ne reçoit **que des binaires**. Elle n'a ni compilateur, ni dépôt, ni
accès au code source.

```sh
sudo ./scripts/setup-target.sh              # dépendances système, une fois
sha256sum helios-<version>-<target>.tar.gz  # comparer à l'empreinte publiée
sudo ./helios-installer bootstrap --archive helios-<version>-<target>.tar.gz
```

L'installateur vérifie la signature hybride du manifeste, puis l'empreinte de
chaque fichier, puis l'absence de tout fichier non déclaré — **avant** d'écrire
quoi que ce soit. Une installation refusée ne laisse rien derrière elle.

La comparaison manuelle de l'empreinte n'est pas une formalité : au tout premier
déploiement, `helios-installer` vient lui-même de l'archive, et rien sur la
machine ne peut encore attester de son authenticité. C'est le seul moment où la
confiance repose sur le canal de transport ; les installations suivantes sont
vérifiées par un installateur déjà installé et vérifié.

L'installateur n'active aucun service : sur une gateway neuve, l'identité
WireGuard n'existe pas encore et le kill-switch couperait l'accès.

## 1. Premier déploiement d'une gateway

Avec accès console, sur la gateway :

```sh
sudo heliosd provision-tpm     # une seule fois — scelle un secret neuf
sudo heliosd init-identity     # affiche la clé PUBLIQUE de la gateway
sudo heliosd init-ipv6-prefix  # optionnel — génère et persiste le préfixe ULA
```

`init-identity` génère la clé privée en mémoire et la scelle directement : elle
ne touche jamais le disque en clair. Elle refuse d'écraser une identité
existante — `--rotate` l'assume explicitement, en sachant que **tous** les
clients devront mettre à jour leur `peer_public_key`.

Si une table de PSK statiques (`/var/lib/helios/static-psk.hvlt`) existe,
`init-identity` la ré-enveloppe sous la nouvelle identité ; arrêter `heliosd`
avant de le lancer. Il refuse, sans rien changer, quand aucune identité
présente n'ouvre la table. Restaurer alors l'identité qui l'a scellée ; ou
abandonner ses PSK en déplaçant le fichier, puis relancer la commande et
réécrire un `preshared_key` pour chaque pair statique dans `network.toml`
avant de démarrer.

Les fichiers `network.toml.lock` et `static-psk.hvlt.lock`, à côté des
fichiers qu'ils gardent, sont les verrous des écrivains : ne pas les supprimer
ni les renommer. Une commande qui ne peut pas obtenir un verrou en deux
secondes échoue et le dit : terminer le processus qui le tient. La révocation
(`peer remove`) passe outre et le signale : vérifier ensuite `peer list`.

Une modification par l'API répond `409`, sans rien écrire, si la configuration
a changé entre-temps ou si `network.toml` porte un changement non appliqué :
recommencer. Si le refus persiste, le journal de `heliosd` dit pourquoi le
fichier n'est pas appliqué.

Une ligne `preshared_key` restée dans `network.toml` l'emporte au redémarrage
sur la table scellée, même après un autre PSK fourni par l'API : après un tel
remplacement, retirer la ligne à la main.

Si le journal dit au démarrage qu'un PSK statique « belongs to an earlier
admission », le pair a été réadmis, ou ses épingles ont changé, sans que
`heliosd` ait purgé son ancien PSK. Il ne peut pas se connecter avec : écrire un
`preshared_key` neuf pour lui dans `network.toml`, puis redémarrer. Un pair
`ml_kem` se débloque seul à sa première négociation. L'API et la console
le montrent entre-temps bloqué. Pour effacer l'ancien, retirer le pair
puis le réadmettre (`--allow-readmission`), `heliosd` en marche.

Au premier démarrage de cette version, `heliosd` réécrit `static-psk.hvlt` dans un
format qu'un binaire antérieur ne lit pas. Revenir à un tel binaire laisse les pairs
statiques bloqués, sans perte : la version récente relit la table. Pour s'en servir
quand même avec l'ancien, réécrire leur `preshared_key` suppose d'abandonner la table,
comme ci-dessus.

Ce chemin est nécessairement local. `POST /api/gateway/wireguard-key` vit
derrière `helios0`, donc derrière un tunnel qui suppose déjà une identité et un
pair administrateur : c'est un chemin de rotation, pas de bootstrap.

Avant de revenir à un binaire antérieur après un arrêt en pleine rotation
d'identité (`static-psk.hvlt.next` présent et table illisible par la nouvelle
identité), que ce binaire ne saurait pas terminer, remettre la table en place,
`heliosd` arrêté. Cette manœuvre n'a pas été essayée.

```sh
sudo mv /var/lib/helios/static-psk.hvlt.next /var/lib/helios/static-psk.hvlt
```

`init-ipv6-prefix` tire un Global ID ULA et l'écrit dans `wg_address_v6` de
`network.toml`. La commande ne change jamais un préfixe déjà présent. Le
préfixe est appliqué au démarrage : arrêter puis redémarrer `heliosd` après sa
création. Il peut aussi être déclaré manuellement dans `network.toml`.

## 2. Séquestre — avant d'en avoir besoin

Sur le poste opérateur, **jamais sur la gateway** :

```sh
helios escrow keygen --output-dir ~/helios-escrow
```

Déclarer la clé publique affichée dans `escrow_public_key` de `network.toml`.
La gateway écrit dès lors, à chaque scellement, une copie de son identité
chiffrée vers cette clé. Sans séquestre, un changement de PCR — nouveau noyau,
bootloader ou firmware — perd l'identité **définitivement**.

Le jour où c'est arrivé : récupérer `/var/lib/helios/wg-key.escrow`, puis
préparer la requête, hors ligne :

```sh
helios escrow prepare-recovery --escrow wg-key.escrow \
  --private-key ~/helios-escrow/escrow-private.key \
  --output wg-recovery-request.json
```

La commande affiche la clé **publique** de l'identité et le compteur à faire
signer ; elle n'écrit aucune clé privée. Cette clé publique doit être celle que
les clients connaissent déjà. Si elle diffère, ce séquestre n'est pas celui de
cette gateway : ne pas aller plus loin.

L'éditeur signe `wg-recovery-request.json` avec `helios-publisher wg-recovery`
([PUBLISHER-SIGNING.md](PUBLISHER-SIGNING.md)) et renvoie
`wg-recovery-authorization.json`. L'opérateur assemble alors le fichier à
déposer :

```sh
helios escrow assemble-recovery --escrow wg-key.escrow \
  --private-key ~/helios-escrow/escrow-private.key \
  --request wg-recovery-request.json \
  --authorization wg-recovery-authorization.json \
  --output wg-key.recovery
```

Cette étape rouvre le séquestre et vérifie l'autorisation avant toute écriture :
une autorisation pour une autre gateway, pour un autre compteur ou une requête
modifiée est refusée. `wg-key.recovery` contient la clé privée **en clair**.
Le poser dans `/var/lib/helios/wg-key.recovery` par l'accès hors bande, puis
redémarrer : la gateway ne le lit que si son coffre est indéchiffrable, le
rescelle et l'efface.

La même cérémonie est disponible dans Orion, sous Windows seulement, onglet
*Astra › Rotations*, au-dessus du panneau des rotations : bloc « Récupérer
l'identité de la gateway », sans tunnel. La clé de séquestre se choisit dans une
boîte native de Windows et Orion la lit elle-même ; le fichier `wg-key.recovery`
s'enregistre à l'emplacement choisi dans une boîte native, et Orion l'écrit lui-même.
Ni la clé ni le fichier ne passent par l'interface : elle n'affiche que le nom du
fichier écrit. Un refus est affiché par l'un des dix codes fermés :
`escrow_unreadable`, `legacy_escrow`, `escrow_inconsistent`, `counter_unknown`,
`authorization_invalid`, `foreign_gateway`, `request_mismatch`, `frame_malformed`,
`request_malformed` ou `platform_unsupported` (hors Windows).

## 2 bis. Mettre à jour l'OS de la gateway

`apt upgrade` ne casse rien tant que la machine tourne : les PCR ne sont
étendus qu'au démarrage. Le risque est au **redémarrage suivant**, et seulement
si la mise à jour a touché la chaîne de démarrage — noyau, `grub`, `shim`, une
base Secure Boot, un firmware. Sans précaution, PCR 4 bouge, le descellement
échoue et le démon ne démarre pas.

La fenêtre de mise à jour ([ADR-007](../adr/ADR-007-FENETRE-DE-MISE-A-JOUR.md))
porte le secret courant à travers **un** redémarrage planifié. Le secret ne
change pas, donc l'identité WireGuard, l'identité de négociation et la table des
PSK statiques sont intactes de l'autre côté : aucun client à ré-enrôler.

### En une commande, sur la gateway

`helios` est livré dans le bundle, à côté de `heliosd`. Dans la session SSH
où l'on met à jour de toute façon :

```sh
helios update
```

Elle rafraîchit les listes, annonce **quels paquets en attente déplacent quel
PCR**, met à jour, arme la fenêtre et redémarre. Le redémarrage la tue : il n'y a
rien à attendre ni à rapporter ensuite. Ce qui s'est passé est au journal du
démarrage suivant :

```sh
journalctl --namespace=helios -u heliosd -b | grep -i 'update window'
```

Le classement des paquets est ce que la commande apporte de plus qu'un
`apt upgrade` suivi d'un `prepare-update` : un `linux-image` ou un `grub-efi`
déplacent PCR 4 et sont couverts par la fenêtre ; un `fwupd` ou un
`secureboot-db` déplacent PCR 0/7, que la fenêtre lie elle-même — elle ne
s'ouvrira pas, et la gateway retombera sur billet et séquestre. Mieux vaut
l'apprendre à l'invite de confirmation que depuis une gateway qui ne redémarre
plus. Le microcode et `linux-firmware` ne sont volontairement pas signalés :
l'initrd est mesuré en PCR 8/9, que Helios ne scelle pas.

`--yes` saute la confirmation. Une fenêtre déjà armée fait refuser la commande :
c'est le signe qu'un redémarrage précédent n'a pas eu lieu.

**La capacité d'armer est vérifiée avant `apt`, jamais après.** `apt upgrade`
est le point de non-retour : le noyau remplacé, les PCR bougeront au
redémarrage suivant, fenêtre ou pas, et un redémarrage sans fenêtre perd les
coffres. La commande interroge donc `heliosd tpm update-readiness` d'abord — un
TPM injoignable ou un démarrage qui n'est pas un descellement nominal fait
**refuser la mise à jour**, avant que quoi que ce soit ne soit écrit. Si le
scellement est désactivé (`tpm.enabled = false`), il n'y a pas de secret à
perdre : la mise à jour se fait, sans fenêtre ni redémarrage imposé.

L'armement ne passe **pas** par l'API, et c'est délibéré (ADR-007) : l'API vit
derrière le tunnel que la fenêtre existe précisément pour préserver, et une
fenêtre déclenchable à distance est une exposition déclenchable à distance.
`helios` lance donc `heliosd tpm` en sous-processus sous `sudo`.

### À la main

```sh
sudo apt update && sudo apt upgrade      # ne redémarrez pas encore
sudo heliosd tpm prepare-update --reboot
```

`--reboot` enchaîne le redémarrage, ce qui réduit la fenêtre à quelques
secondes — c'est le seul mode admis en exploitation. Sans lui, la fenêtre reste
ouverte jusqu'à son échéance (trente minutes) et le redémarrage est à votre
main ; cette variante sert aux essais contrôlés.

Au retour, le journal doit contenir :

```
update window consumed: the PCRs moved (OS upgrade) and the same secret
was resealed on the new state — vaults intact
```

Si la mise à jour n'a finalement rien déplacé, le descellement est nominal et la
fenêtre est révoquée automatiquement — rien à faire.

Pour annuler avant le redémarrage : `sudo heliosd tpm cancel-update`. Pour
savoir où on en est : `sudo heliosd tpm update-status`.

L'absence d'index NV — l'état ordinaire d'une gateway sans fenêtre armée — est
demandée par `TPM2_GetCapability`, qui répond « aucun » sans échouer. Une
version antérieure la déduisait de l'échec d'un `TPM2_NV_ReadPublic`, ce qui
faisait afficher `WARNING:esys:` / `ERROR:esys:` (`0x18b`) à chaque
interrogation : des lignes lues comme un diagnostic de panne alors qu'elles
disaient que tout allait bien. Si vous en revoyez, elles portent sur autre
chose.

**Ce que la fenêtre ne couvre pas.** Une mise à jour de firmware ou de la base
Secure Boot déplace PCR 0 ou 7 : la fenêtre ne s'ouvre pas, et on retombe sur
billet de rescellement et séquestre (§2). Et pendant qu'une fenêtre est ouverte,
quelqu'un qui a l'accès physique à la machine et démarre un autre OS signé peut
lire le secret sans que cette lecture soit détectable — d'où `--reboot`, qui
réduit cette exposition au redémarrage lui-même.

## 3. Premier pair administrateur

Il faut un chemin local, sinon rien ne peut démarrer : aucune mutation distante
n'est autorisée tant qu'aucun administrateur n'est déclaré (ADR-003 §3).

```sh
sudo /opt/helios/current/heliosd peer add --name poste-admin --public-key <clé publique> --admin
sudo systemctl restart heliosd     # la config locale est relue au démarrage
```

## 4. Admission courante, dans le tunnel

```sh
helios peer list
helios peer add --name portable --public-key <clé publique du client>
helios peer revoke --name portable
```

La VIP n'est pas un choix : elle est dérivée de la clé publique, donc identique
côté gateway et côté client. Ne pas éditer `peers` à la main dans
`network.toml`, et ne jamais construire un `POST /api/network` à partir de
`GET /api/network` : la vue de lecture est expurgée des PSK, et la reposter les
effacerait pour **tous** les pairs — chacun d'eux perdrait ses handshakes, sans
canal de rattrapage.

Retirer un pair n'est pas une révocation cryptographique : il tombe à son
prochain handshake, il n'existe pas de liste de révocation.

## 5. PKI et key-negotiation

> **État actuel.** Les commandes de cette section décrivent le chemin encore
> servi. La cible acceptée par
> [ADR-008](../adr/ADR-008-ASTRA-AUTORITE-CERTIFICATS.md) déplace le cycle de
> vie vers Astra, conserve les CA maîtresses chiffrées et les ouvre localement
> avec Orion et une clé de sécurité. Ce lot est livré
> ([DEPLOIEMENT-ASTRA](../DEPLOIEMENT-ASTRA.md)) ; les commandes ci-dessous
> restent celles des scripts d'installation et d'un domaine qui n'est pas passé
> sous Astra.

Créer l’autorité cliente sur le poste opérateur, jamais sur la gateway :

```sh
helios key-nego init-client-ca \
  --name helios-orion-clients --output-dir ~/.helios/certs/internal-ca
```

**Un seul emplacement, une seule autorité.** `~/.helios/certs/internal-ca` est
celui qu’emploient `target-bootstrap.sh` et `key-negotiation-setup.sh` ; c’est
aussi celui qu’il faut sauvegarder. Une gateway ne fait confiance qu’à
l’autorité dont elle détient les parties publiques : en créer une seconde
ailleurs ne donne pas une PKI neuve, ça donne une PKI qui ne signe plus rien
d’acceptable pour cette gateway. Les scripts reprennent une autorité laissée
par un workflow antérieur (`./orion-client-ca`, `~/.helios/orion-client-ca`)
plutôt que d’en fabriquer une autre, et retirent celle qu’ils viennent de créer
si la gateway la refuse.

La commande crée simultanément l'autorité TLS et l'autorité ML-DSA-65. Copier
seulement leurs parties publiques `orion-client-ca.der` et
`orion-client-pq-ca-public.bin` sur la gateway, puis créer les identités serveur
localement. Les clés privées TLS et PQ naissent en mémoire et sont scellées au
TPM :

```sh
sudo heliosd init-key-negotiation \
  --server-name vpn.example.net \
  --client-ca ./orion-client-ca/orion-client-ca.der \
  --client-pq-ca ./orion-client-ca/orion-client-pq-ca-public.bin
```

Récupérer les deux certificats publics indiqués par la commande. Le certificat
PQ JSON est épinglé dans le profil Orion. Émettre ensuite les deux certificats
du client, liés à sa même clé publique WireGuard. Cette commande est absente des
binaires livrés : seule la feature `laboratory` la construit.

```sh
cargo run -p helios --features laboratory -- key-nego issue-client \
  --name portable \
  --wireguard-public-key <clé publique WireGuard> \
  --ca-certificate ./orion-client-ca/orion-client-ca.der \
  --ca-private-key ./orion-client-ca/orion-client-ca-key.der \
  --ca-pq-private-key ./orion-client-ca/orion-client-pq-ca-private.bin \
  --output-dir ./portable-key-nego

helios peer add --name portable \
  --public-key <clé publique WireGuard> \
  --key-negotiation-certificate-sha256 <empreinte TLS affichée> \
  --key-negotiation-pq-certificate-sha256 <empreinte PQ affichée> \
  --minimum-mode ml-kem
```

Les empreintes peuvent aussi venir des feuilles elles-mêmes :
`--certificate ./portable-key-nego/orion-client-cert.der` et
`--pq-certificate ./portable-key-nego/orion-client-pq-cert.json` suffisent,
`peer add` en calcule les empreintes canoniques. Données en plus, les deux
formes doivent concorder : une empreinte qui désigne une autre feuille est
refusée plutôt qu'enregistrée.

Sans `--minimum-mode`, la présence de l'empreinte PQ choisit déjà `ml-kem`.
L'option explicite rend la politique visible dans les scripts. Une
renégociation réseau vers `static_psk` sera ensuite refusée.

Ces commandes sont un outillage de **laboratoire**, lié à la CA sur fichier :
`issue-client` fabrique les clés privées du client sur le poste opérateur. Elles
restent utiles pour inspecter la PKI ou sonder une gateway ; un vrai client
s'enrôle par une invitation v5 (section 6), dont les clés ne quittent jamais le
poste.

Les deux clés clientes que `issue-client` produit en `0600` ne servent qu'aux
sondes ci-dessous, et s'effacent ensuite du poste opérateur. Pour
valider mTLS, ML-DSA et les messages sans modifier durablement un slot :

```sh
helios key-nego probe \
  --endpoint vpn.example.net:51821 \
  --server-name vpn.example.net \
  --gateway-certificate key-negotiation-cert.der \
  --gateway-pq-certificate key-negotiation-pq-cert.json \
  --client-certificate portable-key-nego/orion-client-cert.der \
  --client-private-key portable-key-nego/orion-client-key.der \
  --client-pq-certificate portable-key-nego/orion-client-pq-cert.json \
  --client-pq-private-key portable-key-nego/orion-client-pq-private.bin \
  --client-wg-private-key-file ./portable-wg-private-key \
  --gateway-wg-public-key <clé publique WireGuard Helios> \
  --mode ml-kem
```

Le probe ferme volontairement la transaction sans confirmation ; Helios
restaure donc le slot précédent.

## 6. Profil client

### Enrôlement v5 — aucune clé privée ne voyage

Un client Helios s'enrôle sans qu'aucune clé privée quitte son poste
([NEGOCIATION-DE-CLE-V5 §15](../specification/NEGOCIATION-DE-CLE-V5.md#15-enrôlement)).
Prérequis : un domaine de confiance (« Créer le domaine » dans Orion, onglet
*Astra*, « Coffre et clés », puis `heliosd init-trust-domain`), donc une leaf PQ gateway émise sous `CA-PQ`, et
un credential opérateur matériel enregistré dans le coffre.

Le côté opérateur se joue **dans Orion**, onglet *Astra*, sous-onglet
« Enrôlement » (l'onglet d'ouverture). Il n'existe plus de commande pour ce
parcours : `astra-signer` et `helios enroll document` sont retirés au lot 7 de
F14. Le parcours dans Orion est à valider en recette sous Windows.

1. **Invitation** — « Inviter un poste… ». L'opérateur saisit le nom du poste,
   la durée (24 h au plus) et, pour réadmettre une clé retirée, coche
   « Autoriser la réadmission d'une clé déjà enrôlée » (deux credentials
   distincts). La feuille PQ de la gateway est lue sur la gateway connectée ;
   sans gateway qui réponde, l'opérateur fournit le fichier de la feuille.
   Orion la vérifie sous `CA-PQ` contre le relais du domaine **avant** toute clé.
   Un toucher (deux en réadmission, le second sur un credential distinct)
   signe l'invitation, enregistrée en `<nom>.helios-invite`, et Orion affiche
   l'empreinte `CA-PQ` en groupes de quatre, à lire au client par un autre
   canal. L'invitation est publique ; sa clé de preuve reste dans le registre
   `~/.helios/enrollment-invitations` (`HELIOS_ENROLLMENT_REGISTRY` le déplace).

2. **Demande** — sur le poste client, écran *Profils* → « Importer une
   invitation ». Orion affiche la gateway, l'échéance et l'empreinte ;
   l'utilisateur recopie celle que l'opérateur lui **lit par un autre canal**.
   Tant qu'elles diffèrent, rien n'est généré. Orion crée alors ses trois paires
   — WireGuard, TLS, ML-DSA-87 —, les scelle comme demande en attente et
   seulement ensuite offre le fichier `.helios-request`. Il ne contient aucun
   secret.

3. **Acceptation** — « Accepter une demande… », en un seul geste. L'opérateur
   choisit le `.helios-request`, l'adresse publique de la gateway et, en option,
   les routes autorisées et la cible SSH. Avant tout toucher, Orion refuse une
   invitation inconnue, consommée ou expirée, un relais sans `CA-TLS`, et une
   gateway connectée dont l'identité diffère de celle que l'invitation épingle.
   Puis, avec un toucher : l'invitation est consommée **avant** toute
   émission (un échec ultérieur n'est jamais rattrapé par une réémission),
   les feuilles TLS et PQ sont émises et l'acceptation est conservée
   (`<id>.accepted.json`) ; Orion admet le pair par l'API d'administration dans
   le tunnel, avec `admin: false` et le plancher ML-KEM ; enfin le document
   `.orion` est signé sous `CA-PQ` avec **la même ouverture de clé**.

   Si aucune gateway ne répond, ou si elle refuse l'admission, le geste s'arrête
   après les feuilles. Les artefacts sont alors les deux feuilles (la feuille
   `.der` est remise en octets bruts) et `admission.txt`, dont les trois lignes
   sont : `sudo /opt/helios/current/heliosd peer add … --minimum-mode ml-kem` ;
   `sudo /opt/helios/current/heliosd export-enrolment --public-key <clé> > <nom>.enrolment.json` ; et
   « Ajouter --admin à la première ligne pour le premier administrateur, puis
   « Reprendre » avec ce fichier. ». Le premier administrateur sans tunnel est
   décrit à la suite de la reprise (étape 4).

4. **Reprise** — « Reprendre » dans la liste des invitations. Orion ne réémet
   jamais les feuilles : il revérifie la gateway, saute l'admission si le pair
   est déjà admis, et demande **une** clé pour signer le document. Une acceptation
   faite par la CLI (aucun `.accepted.json` ici) est refusée : ses feuilles ne
   sont pas sur ce poste.

   Sans tunnel, « Reprendre » demande le fichier d'export de la gateway, dans le
   champ « Export d'enrôlement de la gateway », avec la phrase « Sans tunnel : le
   fichier de `heliosd export-enrolment`. ». Tunnel monté, ce fichier est ignoré :
   la gateway connectée fait foi.

**Premier administrateur, sans tunnel.** Le premier pair administrateur n'a pas
encore de tunnel vers la gateway, donc aucune admission ne passe par l'API
d'administration. Le parcours se fait en trois temps :

1. Accepter la demande du poste (étape 3) : Orion écrit les feuilles et
   `admission.txt`, puis s'arrête. La réponse est une invitation « consommée »
   avec « Reprendre ».
2. Copier sur la gateway les deux feuilles écrites à côté d'`admission.txt`,
   `<id>-client-cert.der` et `<id>-client-pq-cert.json` (`<id>` est l'identifiant
   hexadécimal de la demande), dans le répertoire où l'on lance la commande :
   la ligne les nomme par chemin relatif. Puis, en console sur la gateway, lancer
   la **première ligne** d'`admission.txt`, avec `--admin` ajouté à la fin, puis la
   deuxième. La première ligne d'`admission.txt` est, pour un poste nommé
   `poste-admin` :

   ```sh
   sudo /opt/helios/current/heliosd peer add --name poste-admin --public-key <clé> \
     --certificate <id>-client-cert.der --pq-certificate <id>-client-pq-cert.json \
     --minimum-mode ml-kem --admin
   sudo /opt/helios/current/heliosd export-enrolment --public-key <clé> > poste-admin.enrolment.json
   ```

   Sans les deux feuilles, `peer add` refuse sur une gateway qui a un domaine de
   confiance, et `export-enrolment` échoue faute de feuilles. `heliosd` doit
   tourner : c'est lui qui prend l'admission, en deux secondes environ. Avant,
   `export-enrolment` échoue ; il suffit de le relancer.

   `export-enrolment` imprime un JSON de format `helios-enrolment-export-v1`, sans
   démon ni réseau. Il refuse un pair absent de `network.toml` (« admit it first,
   with `heliosd peer add` ») et une gateway sans domaine de confiance. Le fichier
   est public : il ne contient aucun secret.
3. Sur le poste, « Reprendre » (étape 4) avec `poste-admin.enrolment.json`. Le
   champ « Adresse publique de la gateway » est obligatoire : sans lui le bouton
   « Reprendre l’enrôlement » reste inactif.

   Le fichier est copié sur le poste par `scp`, pas par une redirection
   PowerShell : PowerShell 5.1 écrit en UTF-16, et Orion le refuse comme n'étant
   pas un export.

Avant toute clé, Orion contrôle que ce fichier désigne la même gateway que
l'invitation (clé WireGuard, nom de service et feuille PQ, par l'épingle de
l'invitation), le même pair que la demande acceptée, et le même domaine et la
même `CA-PQ` que le relais du domaine. Il compare ensuite au relais, à côté du
coffre, chaque valeur du bloc de confiance que le relais porte : RP ID,
certificat CA-TLS client, époques de `CA-PQ` et de `CA-TLS`, clé de service
Astra et son époque, origine d'Astra. Sans relais lisible, la reprise hors ligne
est refusée. La feuille PQ est vérifiée sous `CA-PQ` et son empreinte
recalculée. Le document est construit avant la clé : un fichier qu'Orion ne
saurait pas lire ne coûte aucune signature.

**Ce que le fichier peut tromper.** Hors ligne, un fichier ne lie que ce que le
relais et l'invitation portent. La feuille PQ et la clé WireGuard de la gateway
sont liées par `CA-PQ` et par l'épingle de l'invitation, et le bloc de confiance
est comparé au relais : un fichier qui substitue l'une de ces valeurs est
refusé. Restent **non liées** les valeurs que le relais ne porte pas :
`astra_policy_fingerprint`, `active_gateway_identity_epoch`,
`gateway_decision_epoch`, `client_generation`, les adresses du pair (`address`,
`address_v6`), le certificat TLS de négociation, son port et `heliosd_url`. Un
fichier faux sur ces valeurs ne donne pas accès à la gateway, mais peut laisser
un poste mal configuré sans message. Cette limite est acceptée ; la lier
demanderait que le relais porte ces valeurs.

5. **Import** — Orion, sur le poste client, vérifie la signature sous la `CA-PQ`
   épinglée à l'étape 2, la liaison à sa demande en attente, les feuilles contre
   ses clés locales et la gateway contre l'invitation ; il scelle alors
   l'identité. La demande en attente, seule copie durable de la clé privée
   WireGuard jusque-là, n'est détruite qu'à l'enregistrement du profil :
   réimporter le même document après un redémarrage le complète de nouveau. Un
   document qu'aucune demande de ce poste n'attend s'affiche en brouillon non
   connectable.

La liste des invitations montre pour chacune l'état, l'échéance et si le pair est
admis. « Révoquer » (sans clé, invitations émises seulement, avec confirmation)
annule une invitation et détruit sa clé de preuve. Côté client, « Abandonner »
détruit une demande en attente et ses clés.

**Prérequis non vérifiable dans ce dépôt : le drapeau `admin` du poste
opérateur.** L'admission passe par l'API d'administration, qui n'accepte que le
pair d'un administrateur. Si le pair du poste opérateur ne porte pas `admin`,
la gateway répond 401 ou 403 et Orion affiche le refus `GatewayForbidden` (« le
pair de ce poste doit porter le drapeau `admin` ») : le geste s'arrête alors
après les feuilles et se termine avec `admission.txt` (étape 3). Ce que la
gateway accorde réellement se constate en recette (MANUAL-TESTING).

**Retrait au lot 7.** `astra-signer enroll …` et `helios enroll document` ont
été retirés. Le brouillon de l'enrôlement reste assemblé par
`orion_core::enrollment_draft`, que consomme Orion. L'ancien `helios enroll`,
qui émettait les clés du client sur le poste opérateur et les livrait dans le
profil, n'existe plus ; Orion refuse un document v1 Helios.
`scripts/provision-client.sh` refuse pour la même raison, et
`scripts/key-negotiation-setup.sh` ne prépare plus que la gateway.

### Profil WireGuard classique

`profile emit` **réémet** l'invitation d'un client WireGuard classique déjà
admis ; il n'admet personne et ne porte pas de bloc de négociation. Le client
détient sa clé et communique sa moitié publique (visible dans Orion, écran
*Profils*) :

```sh
helios profile emit --name portable \
  --endpoint vpn.example.net:51820 \
  --public-key <clé publique du client> \
  --output portable.json
```

Le fichier produit ne contient **aucun** secret : il porte l'endpoint, la clé
publique de la gateway, la VIP attribuée et l'URL interne de l'API. Orion
l'importe et complète avec la clé privée du profil local de même nom.

La commande réutilise l'adresse persistée du pair ; une clé inconnue est
refusée avec les commandes d'admission, et changer de clé pour un nom existant
exige une révocation explicite. Le mode assisté (`--with-private-key`) et
`--admin` ont été retirés le 18 octobre 2026 : le premier générait une paire que
la gateway n'avait jamais admise ; le second choisissait un rôle à une admission
qui n'a plus lieu.

## Approbations depuis Orion (F14, lot 4)

Orion approuve lui-même ; ni compagnon de renouvellement ni commande à recopier.
Tout le parcours est **à valider en recette sous Windows** (MANUAL-TESTING,
« E. Lot 4 »). Le raisonnement et les invariants sont dans l'amendement du
31 octobre 2026 de [ADR-008](../adr/ADR-008-ASTRA-AUTORITE-CERTIFICATS.md).

* **Renouvellement ordinaire.** Écran *Certificats* : la demande se lit toute
  seule, « Approuver avec la clé » joue l'assertion dans l'IHM non élevée, dialogue
  rattaché à la fenêtre. La clé de l'opérateur se branche **sur le poste qui a
  ouvert l'opération** (aucun autre poste ne peut l'approuver). Le PIN ne
  traverse plus l'IPC vers le moteur. Une clé absente, un geste annulé ou un PIN
  faux se réessaient sans relire ; un dépôt qui échoue consomme la demande, et
  l'opérateur la relit.
* **Récupération d'une identité expirée.** Sur le poste de l'opérateur : Astra ›
  Approbations › « Approuver une récupération », avec l'identifiant d'opération
  affiché par le poste expiré. Cet Orion n'achève pas la récupération (il ne
  l'a pas ouverte depuis *Certificats*) ; le poste expiré reprend de son côté.
* **Délégation de l'émetteur d'Astra.** Astra › Approbations. En campagne
  (`issuer_delegation`) : fichier de demande de `astra issuer request`, une seule
  clé, dépôt sur l'origine ; depuis le lot 5b Astra en marche adopte la délégation
  sans redémarrage (amendement du 8 novembre 2026). Hors campagne, dernier
  recours : seulement si le relais ne nomme aucune origine Astra ; avertissement
  « Rien ne rattache ce fichier à Astra… », aucun dépôt, `issuer-authorization.json`
  à installer sur l'hôte d'Astra par `astra issuer install`. Une CA-TLS expirée,
  trop proche de l'expiration ou qui n'est pas une autorité est refusée avant la
  clé.
* **Rotations (amendement du 8 novembre 2026, F14 lot 5b).** Les rotations de
  CA-PQ et de CA TLS, « Terminer », la reprise, le renouvellement de la
  délégation et l'envoi de la copie du coffre se jouent dans Orion (onglet
  *Astra* › *Rotations*), sans commande ni fichier. `astra-signer` est retiré au lot 7. Voir
  `RENOUVELLEMENT-CERTIFICATS.md`.
* **Hors périmètre.** `approve-campaign` hors ligne n'est pas porté : aucun
  composant du dépôt ne lit un fichier `CampaignApproval`. L'approbation de
  `approve` par fichier, hors tunnel, et le transport HTTPS public
  (`--authority-url`) de `recover` et des campagnes ne sont pas portés non plus ;
  Orion passe par le tunnel. Les campagnes se lancent et s'approuvent dans
  *Approbations* ; la révocation d'un poste dans *Postes* ; l'identité de la
  gateway et les rotations dans *Rotations* ; l'amorçage de la gateway par « Amorcer
  la gateway… » dans *Domaine*. `astra-signer` est retiré au lot 7.

## Ce que cet outillage ne fait pas

* Il ne construit ni ne signe de release — c'est le poste éditeur.
* Il ne révoque rien cryptographiquement.
* Il ne remplace pas la recette matérielle : le scellement TPM réel et
  l'ouverture d'un séquestre produit par une vraie gateway ne sont pas
  observables en WSL2 ([TESTING](../testing/TESTING.md)).
