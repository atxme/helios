# Terminal Helios et maintenance

## Administration interactive

L'exécutable opérateur s'appelle `helios`. Sans sous-commande, ou avec `shell`,
il ouvre un terminal avec un écran d'accueil Helios, une zone de saisie `❯`
encadrée de séparateurs et des raccourcis visibles. Taper `/` ouvre immédiatement
le menu des commandes et de leurs descriptions ; la liste se filtre pendant la
saisie. Les flèches ↑/↓ parcourent le menu, Tab ou Entrée insère la suggestion,
Échap ferme le menu. Une suggestion n'exécute aucune action : valider ensuite
la commande complète avec Entrée. Les sous-commandes (`/peer `, `/firmware `)
et les options (`/peer add --`) sont proposées au même endroit. Une commande
complète tapée directement s'exécute avec Entrée.

Hors du menu, Tab complète la saisie et ↑/↓ parcourt l'historique en mémoire
pour la session. Le menu défile pour garder la sélection visible et adapte sa
largeur au terminal. `NO_COLOR=1 helios` désactive les couleurs.

Sous la saisie, une ligne d'état rappelle l'API active, l'état du tunnel, la
version de `heliosd` et le mode dry-run. Elle est relue sur `/api/status` au
démarrage, après `/use` et après chaque commande, avec un délai de 2 s : une
API muette s'affiche `○ no API answer (tunnel only)`, une réponse illisible
`○ incompatible API response`, sans bloquer la saisie. Chaque commande
s'affiche dans un bloc ouvert par `⏺ <commande>` et fermé par `⎿ ✓ <durée>`, ou
par `⎿ ✗ <erreur>` en rouge, sans troncature. L'en-tête nomme la commande sans recopier les
valeurs des arguments, qui peuvent contenir des clés. Le cadre de saisie ne
s'accumule pas : une commande validée reste affichée `❯ <commande>`, une ligne
vide, Ctrl-C ou Ctrl-D ne laissent aucune trace. Un terminal
sans édition (`TERM=dumb`,
`cons25` ou `emacs`) est refusé ; les commandes scriptées restent disponibles.
Exemple :

```text
❯ /status
❯ /peer list
❯ /network show
❯ /profile check "profils/client.orion"
❯ /firmware list --ssh-target admin@gateway
❯ /help
❯ /quit
```

Toutes les commandes de l'interface scriptée sont accessibles, avec ou sans
`/` initial. `/help firmware` affiche une aide ciblée. `/use http://gateway:8080`
change l'API active ; `--url` peut la remplacer pour une commande. `/clear`
efface l'écran et réaffiche l'accueil avec l'API active. Les arguments
entre guillemets sont acceptés, sans expansion de variables ni exécution de
shell. Ctrl-C efface la saisie ; sur une ligne vide, il demande confirmation
et un second Ctrl-C ferme le terminal. Pendant une commande, il l'abandonne et
rend la main (une requête déjà partie peut aboutir sur la gateway). Ctrl-D ou `/quit`
ferme le terminal. Une erreur de commande rend la main. L'historique n'est
jamais écrit sur disque ; les commandes `campaign`, susceptibles de contenir
une clé privée, en sont exclues. Aucune IA n'est intégrée.

L'outil s'appelle `helios` partout : package Cargo, répertoire `tools/helios`,
exécutable `/usr/local/bin/helios` (`scripts/wsl-cargo run -p helios -- status`).
L'ancien nom `helios-ctl` est retiré : un bundle qui le contiendrait encore est
refusé, et l'installation d'un bundle portant `helios` supprime
`/usr/local/bin/helios-ctl` s'il existe. Seul le répertoire de données de la CA
cliente opérateur garde l'ancien nom (`~/.local/share/helios-ctl` sous Linux) :
le renommer rendrait introuvable une CA déjà épinglée par la gateway.

Commandes d'inspection, en lecture seule, servies par l'API (aucun secret) :

| Commande | Contenu |
|---|---|
| `/doctor` | contrôle en une passe : API, tunnel, mode, TPM, mémoire, température, pare-feu, certificats, release ; échoue si un point est en échec |
| `/health` | uptime, charge, mémoire disponible, température, posture TPM |
| `/firewall` | jeu de règles nftables rendu pour l'état courant du tunnel |
| `/certificates` | domaine de confiance Astra : CA, identité de la gateway, émetteur, certificats clients |
| `/trust` | clés éditeur et algorithmes exigés pour une mise à jour applicative |
| `/release` | version active, releases préparées, activation en attente |
| `/negotiation` | matériel public de la négociation de clé épinglé par les profils Orion |
| `/logs [-n N] [--follow]` | journal de heliosd sur la machine locale (`journalctl --namespace=helios`) |

## Cible de la maintenance

`--url` cible seulement l'API. Sans `--url` ni `HELIOS_URL`, `helios` utilise
le socket d'administration locale `/run/helios/admin.sock` s'il existe (ADR-003,
amendement du 3 octobre 2026) : sur la gateway, toutes les commandes répondent,
pour root et les membres du groupe `sudo`, sans tunnel. L'accueil affiche
`local socket /run/helios/admin.sock` et la ligne d'état `local`. Un socket qui
n'appartient pas à root, ou dont le répertoire est inscriptible par d'autres,
est refusé : jamais de repli silencieux vers le TCP. Sans socket, `helios` vise
`http://100.64.0.1:8080` (`aether::DEFAULT_WG_API_URL`), l'API dans le tunnel ;
un daemon en simulation (`heliosd run --dev`) écoute sur `http://127.0.0.1:8080`,
à passer avec `--url`. Le port TCP de l'API reste fermé à toute interface autre
que celle du tunnel, boucle locale comprise. Les campagnes opérateur Astra, liées
à une identité WireGuard, refusent le socket local (403) : elles passent par le
tunnel. `update` et `update --check` agissent sur la machine
qui exécute le terminal. `firmware list` est local par défaut ; `--ssh-target`
le dirige vers une gateway. L'inventaire utilise les métadonnées déjà présentes,
sans rafraîchissement ni installation. Un échec d'inventaire est une erreur,
jamais une liste vide ; le code 2 documenté de fwupd signifie aucune action.

```sh
# Sur la gateway : contrôles passifs
helios update --check
helios firmware list
```

Le contrôle passif lit `heliosd tpm sealing-status`, simule APT et lit fwupd.
Il ne descelle aucun secret, ne consomme aucun billet et n'arme aucune fenêtre.
Un binaire sans TPM qui trouve une identité scellée refuse de déclarer la
maintenance sûre. L'outil et le daemon doivent être livrés ensemble.

`helios update` conserve le parcours APT de l'[ADR-007](adr/ADR-007-FENETRE-DE-MISE-A-JOUR.md).
Les paquets Secure Boot classés PCR 0/7 sont refusés si le TPM est actif : ils
ne sont pas couverts par la fenêtre OS. Mettre à jour le paquet `fwupd` ne
flashe pas les firmwares proposés par celui-ci.

## Billet de rescellement et récupération WireGuard

Le compteur anti-rejeu est le compteur NV du TPM (index `0x01804847`). Il sert aux
billets de rescellement, aux restaurations firmware et aux récupérations
WireGuard. Un artefact n'est valide que si son `counter` est **égal** à la valeur
courante du compteur, et la gateway l'incrémente **avant** d'agir : un artefact ne
sert qu'une fois. Le compteur se lit sans le modifier :

```sh
sudo heliosd tpm counter-status
cat /var/lib/helios/anti-rollback.json
```

`heliosd` écrit `anti-rollback.json` à chaque démarrage, avec la valeur
(`{"counter": N}`) ou la cause de son indisponibilité (`{"counter": null,
"error": …}`). Ce fichier est informatif : la gateway ne le lit jamais comme
autorité. Un compteur illisible fait refuser les trois artefacts, sans empêcher
`heliosd` de démarrer.

**Billet après un changement de PCR.** Le descellement échoue. Un billet valide
pour la valeur courante autorise la gateway à sceller un **nouveau** secret sur
les PCR courants ; les coffres existants sont alors perdus. Le fichier de
récupération WireGuard (`C+1`, ci-dessous) devient donc nécessaire dès qu'un
séquestre est configuré.

```sh
# Sur la gateway : la requête publique (compteur C et ancre du blob scellé)
sudo heliosd tpm prepare-reseal > reseal-request.json
```

L'éditeur signe cette requête avec `helios-publisher reseal-ticket` (voir
[PUBLISHER-SIGNING.md](security/PUBLISHER-SIGNING.md)), et le billet est déposé
dans `/var/lib/helios/reseal-ticket.json`. Au démarrage, le billet est consommé :
le compteur passe de `C` à `C+1`.

**Récupération WireGuard, sans billet ou après un billet.** Si le coffre est
indéchiffrable (après un billet, il l'est toujours), la gateway n'a plus sa clé :
le poste opérateur fait la préparation hors ligne, avec le séquestre
`wg-key.escrow` et la clé privée de séquestre :

```sh
helios escrow prepare-recovery --escrow wg-key.escrow \
  --private-key ~/helios-escrow/escrow-private.key \
  --output wg-recovery-request.json
```

La commande affiche la clé publique de l'identité et le compteur à signer, par
défaut celui du séquestre plus un. Ce défaut vaut dès qu'un billet a été consommé
depuis l'écriture du séquestre, y compris quand le billet et la récupération sont
consommés à deux démarrages différents. Sans billet consommé depuis (coffre perdu
simplement), le compteur à passer est le compteur courant `C`. Dans les deux cas,
la valeur à préférer est celle lue sur la gateway (`heliosd tpm counter-status`
ou `anti-rollback.json`), à passer avec `--counter` ; dans Orion, la même valeur va
dans le champ facultatif « Valeur du compteur (lue sur la gateway) ». L'éditeur
signe `wg-recovery-request.json` avec `helios-publisher wg-recovery`, puis
l'opérateur assemble le fichier à déposer :

```sh
helios escrow assemble-recovery --escrow wg-key.escrow \
  --private-key ~/helios-escrow/escrow-private.key \
  --request wg-recovery-request.json \
  --authorization wg-recovery-authorization.json \
  --output wg-key.recovery
```

Cette étape refuse une autorisation pour une autre gateway ou un autre compteur
avant toute écriture. Le fichier `wg-key.recovery` porte la clé privée en clair :
le déposer dans `/var/lib/helios/wg-key.recovery`, par l'accès hors bande, puis
redémarrer. La gateway ne lit ce fichier que si son coffre est indéchiffrable ;
elle le rescelle, puis l'efface. Dans Orion (Windows seulement), la clé de
séquestre se choisit dans une boîte native et le fichier s'enregistre par une
boîte native : ni l'une ni l'autre ne passe par l'interface.

Le séquestre peut être en retard sur le TPM : il ne porte que la valeur du
dernier démarrage qui a ouvert le coffre. Avant de signer, vérifier la valeur sur
la gateway (`anti-rollback.json`) si elle est joignable.

**Ordre dans un même démarrage.** Quand un billet et une récupération sont
consommés au même démarrage, le billet vise `C` et la récupération `C+1`. Le
billet est consommé d'abord (`C` → `C+1`), la récupération ensuite (`C+1` → `C+2`).
L'éditeur signe donc le billet pour `C` et le fichier de récupération pour `C+1`.
La même règle vaut quand les deux sont consommés à des démarrages différents : le
compteur a avancé d'autant, et la valeur lue sur la gateway fait foi.

## Passage au compteur NV

Une gateway déployée avant F5 n'a pas encore de compteur NV, et son séquestre est
au format HESC v1 : il ne porte ni compteur ni clé publique, aucune requête de
récupération ne peut en être tirée. Le passage se fait ainsi.

1. Installer le `heliosd` de F5 et le redémarrer **une fois, sur des PCR
   inchangés**. Ce démarrage définit le compteur (`observe_counter` : définition
   si absent, puis lecture, publiée dans `anti-rollback.json`). Le coffre
   s'ouvrant normalement, il réécrit aussi `wg-key.escrow` au format HESC v2, avec
   le compteur lu à cet instant. La déclaration `escrow_public_key` doit être en
   place, sans quoi aucun séquestre n'est écrit.
2. Vérifier `anti-rollback.json` : il doit porter `{"counter": N}`, sans `error`.
   Récupérer ensuite le nouveau `wg-key.escrow` et le conserver hors de la gateway.

Garde-fous :

* ne jamais combiner ce premier démarrage de F5 avec une mise à jour qui déplace
  les PCR (noyau, bootloader, firmware), sauf fenêtre de mise à jour armée
  ([ADR-007](adr/ADR-007-FENETRE-DE-MISE-A-JOUR.md)). Sinon le coffre est perdu,
  le séquestre est encore au format v1, et aucun outil ne peut récupérer la clé ;
* si `anti-rollback.json` porte une `error`, ne jamais installer de mise à jour
  qui déplace les PCR sans fenêtre armée ;
* l'accès Tailscale n'est pas affecté pendant tout le passage.

## Firmware : préparation, installation et redémarrage

Le parcours s'exécute **depuis un poste opérateur Linux distinct**. Cela conserve
la clé de récupération et le journal quand la gateway redémarre ou devient
injoignable. La gateway doit disposer de fwupdmgr 2.0.20 ou supérieur, de systemd, du nouveau `heliosd`
installé dans `/opt/helios/current/heliosd` et d'un SSH joignable indépendamment
du tunnel qu'elle fournit. Configurer au préalable la clé SSH, `known_hosts`
et les autorisations `sudo -n` pour les commandes nécessaires. Helios conserve
la vérification stricte de la clé hôte. Prévoir un accès console et une fenêtre
d'interruption de service pour une gateway principale.
La version du client fwupd est contrôlée avant préparation et avant arrêt du
service : ce minimum correspond au contrat vérifié d'installation par
périphérique et version, pas à une installation de fichier firmware.

Sur une gateway avec TPM, utiliser la clé de séquestre de l'opérateur, conservée
hors gateway. Si elle n'existe pas, `helios escrow keygen --output-dir cles`
la crée sur le poste opérateur. La préparation dérive sa moitié publique,
exporte une copie **chiffrée du secret racine existant**, puis vérifie qu'elle
s'ouvre et correspond à l'engagement de la requête. Aucune copie du secret en
clair n'est écrite sur disque. Cette sauvegarde préserve les coffres WireGuard,
identité de négociation et PSK statiques, sans persister les PSK négociés.

```sh
helios firmware list --ssh-target admin@gateway
helios firmware prepare --ssh-target admin@gateway \
  --device 5bc922b7bd1adb5b6f99592611404036bd9f42d0 --target-version 2023 \
  --plan maintenance.json --private-key cles/escrow-private.key
```

La préparation écrit `maintenance.json` (sauvegarde chiffrée et progression)
et `maintenance.request.json` (requête publique). Elle n'installe rien et ne
redémarre pas. Elle exige un descellement nominal ; une fenêtre OS ou un billet
en attente est refusé. L'index NV résiduel est révoqué avant export.

Faire signer la requête par l'éditeur **hors gateway**, avec une époque du
trousseau public compilé dans les outils livrés :

```sh
helios-publisher firmware-recovery --request maintenance.request.json \
  --key-epoch 1 --ed25519-private-key ed25519-private.pk8 \
  --ml-dsa-65-private-key ml-dsa-65-private.bin --keyring publisher-keyring.json \
  --output maintenance.authorization.json

helios firmware update --plan maintenance.json \
  --authorization maintenance.authorization.json --private-key cles/escrow-private.key
```

Après confirmation, Helios vérifie à nouveau machine, démarrage, capacités TPM,
version proposée et autorisation, puis arrête le service. fwupd installe le
**périphérique et la version préparés**, avec ses contrôles de sécurité et sans
redémarrage automatique. Helios enregistre ensuite l'intention de redémarrer,
ordonne le redémarrage et attend un nouveau `boot_id` de la même machine.
Une coupure SSH seule ne prouve pas qu'elle a redémarré.

Après reconnexion et vérification de la version fwupd attendue sans erreur,
le secret est transmis uniquement par l'entrée standard du
canal SSH authentifié. `heliosd tpm restore-firmware` vérifie les deux signatures,
l'ancre de l'ancien blob, l'engagement du secret et le compteur ; il rescelle
**le même secret** sur PCR 0/4/7 courants. Le service est démarré après restauration.
La maintenance n'est terminée que si fwupd annonce la version attendue sans
`UpdateError` ni état en attente ou en échec, si le service est actif et si sa disponibilité réelle, avec
pare-feu appliqué, appartient au même PID et au même démarrage. Cela ne prouve
pas encore un handshake d'un client : vérifier également la connexion Orion
sur la cible avant de clôturer la fenêtre d'exploitation.

Une gateway sans TPM utilise le même journal et les mêmes contrôles de
redémarrage ; les options de clé et d'autorisation sont alors omises.
`--yes` supprime seulement la confirmation initiale. `--timeout` borne l'attente
de retour (300 secondes par défaut, 10 à 3600). Les commandes distantes de contrôle et récupération sont bornées à 30 secondes,
auxquelles s'ajoute la connexion SSH ; un délai dépassé ne réinstalle rien.
Le flash lui-même conserve les délais de fwupd : Helios ne tue pas une écriture
firmware sur un délai arbitraire.

## Reprise après interruption

```sh
helios firmware status --plan maintenance.json
helios firmware resume --plan maintenance.json \
  --authorization maintenance.authorization.json --private-key cles/escrow-private.key
```

Le plan est exclusif, enregistré atomiquement en 0600 et synchronisé sur disque.
Une reprise ne relance **jamais** l'installateur. Si l'interruption survient
pendant le flash, Helios refuse de deviner son résultat : inspecter l'état
fwupd et confirmer explicitement `resume --confirm-installed` une fois
l'installation du périphérique et de la version terminée. Une seconde
confirmation interactive est exigée. Ne pas utiliser cette option pour masquer
un flash en échec.

Après une demande de reboot dont la réponse a été perdue, la reprise attend un
nouveau démarrage sans ordonner des reboots successifs. Si la machine n'a pas
redémarré, l'opérateur le fait depuis SSH ou la console. Si le bootloader est
révoqué par dbx ou si le firmware empêche Linux de démarrer, SSH et Helios ne
peuvent pas réparer ce démarrage : utiliser la console et un média compatible.
Le plan, la sauvegarde et la clé opérateur restent nécessaires.

Le compteur est avancé **avant** le remplacement du blob. Une coupure entre ces
écritures consomme l'autorisation sans perdre la sauvegarde : l'éditeur doit
signer la même requête pour la valeur suivante (`counter` égal au compteur
courant, soit la valeur de l'autorisation consommée plus un), l'opérateur reprend
avec cette nouvelle autorisation. Les autres champs doivent
rester identiques. Une réponse perdue après restauration est récupérable avec
l'autorisation initiale : le descellement nominal vérifie que le même secret
est déjà présent, sans rejouer le rescellement.

La confidentialité HESC v1 utilise X25519, HKDF-SHA256 et AES-256-GCM ; elle
n'est pas post-quantique. Les signatures de restauration sont hybrides.
Les buffers sensibles sont effacés, le processus de récupération refuse les
core dumps et le frame de transfert utilise `LockedSecret`. Si le système
refuse le verrouillage mémoire, le terminal le signale ; le chiffrement des
volumes/swap du poste opérateur reste nécessaire (ADR-006). Limiter la durée
de conservation de la sauvegarde : elle donne accès à tous les coffres de ce
secret lorsqu'elle est associée à la clé opérateur.

## Validation avant production

Les tests automatiques couvrent signatures, contexte, mauvais secret, compteur,
conservation des coffres, erreurs TPM, journal, erreurs de restauration,
changement de machine, version inattendue et perte de réponse au reboot.
Ils ne prouvent ni les PCR réels ni la compatibilité du bootloader avec dbx.
Sur une gateway de laboratoire avec console : jouer préparation, interruption
SSH à chaque étape, reboot, restauration, ouverture des coffres et connexion
Orion sans ré-enrôlement, puis vérifier l'absence d'une fenêtre NV résiduelle.
Voir [TESTING.md](testing/TESTING.md). Ne pas commencer cette recette sur la
gateway principale de production.

## Vérifier un bundle

Un bundle gateway signé se vérifie contre le commit qu'il nomme. La commande
reconstruit ce commit dans le conteneur de build, puis compare chaque fichier
(chemin, taille, mode et SHA-256) :

```sh
cargo xtask verify --bundle <répertoire signé ou archive .tar.gz> --keyring <trousseau public>
```

* `--bundle` accepte le répertoire produit par `cargo xtask bundle` et signé,
  ou l'archive `.tar.gz` produite par `cargo xtask pack`.
* `--keyring` est le trousseau **public** de l'éditeur. Un trousseau qui
  contiendrait une clé privée ne doit pas servir. C'est aussi une entrée du
  build : il doit être le trousseau public compilé dans le bundle publié.
  Les trousseaux des époques passées ne sont pas archivés : un bundle dont le
  trousseau n'est plus disponible ne peut plus être vérifié. Un autre trousseau,
  même s'il vérifie encore la signature, ne change que les binaires.
* La signature du manifeste est vérifiée en premier. Un manifeste non signé ou
  mal signé est refusé avant tout build.
* La comparaison porte sur les fichiers du bundle, `manifest.json` exclu.
  L'archive `.tar.gz` n'y figure pas : elle change d'une publication à l'autre.
* `verify` ne touche ni à `target/bundle/` ni aux fichiers suivis ; un worktree
  git temporaire est créé puis retiré (`git worktree prune` s'il reste après une
  interruption). Il se lance depuis un clone qui contient le commit nommé.

Le succès affiche `==> The bundle matches the commit it names, file for file`
et sort avec le code 0. Tout autre résultat sort avec le code 1 :

* **Commit absent** du dépôt local : le message demande de lancer `git fetch`,
  puis de relancer la vérification.
* **Commit `-dirty`** ou cible autre que `x86_64-unknown-linux-gnu` : refusé,
  car le commit ne peut pas être reconstruit à l'identique.
* **Signature invalide** ou trousseau illisible : refus avant la reconstruction.
* **Différences** : chaque fichier manquant, en trop ou différent est affiché,
  avec les deux empreintes et la liste (manifeste signé ou fichiers sur disque)
  où elle a été trouvée, puis la commande échoue. Si seuls des exécutables
  (`heliosd`, `helios`, `helios-installer`) diffèrent, écarter d'abord un
  `--keyring` différent de celui compilé dans le bundle ; sinon le bundle n'est
  pas celui que produit le commit qu'il nomme.
* **Docker indisponible** : la reconstruction ne peut pas démarrer.

### Prérequis Docker

La livraison (`cargo xtask bundle`, `cargo xtask app` et `verify`) compile dans
un conteneur. Il faut un démon Docker local, en mode *rootful*, et l'utilisateur
dans le groupe `docker` ; Docker sans démon root et podman ne sont pas pris en
charge.

Le greffon **Buildx** est exigé, sans quoi `docker build` retombe sur le
constructeur historique, déprécié. `xtask`, `deploy.sh`, `deploy-app.sh` et
`release.py` le vérifient et s'arrêtent en le nommant.

```sh
sudo apt-get install docker-buildx      # paquets Debian/Ubuntu (docker.io)
sudo apt-get install docker-buildx-plugin   # dépôt officiel de Docker
docker buildx version
```

Une session ouverte avant l'ajout au groupe `docker` n'en hérite pas : la
rouvrir (sous WSL, `wsl --shutdown` depuis Windows). Ne faire tourner qu'un
démon : le snap `docker` et le paquet `docker.io` ont chacun leurs images, leurs
volumes et leurs caches, et se disputent `/var/run/docker.sock`.

L'image `helios-build:<12 premiers hex du SHA-256 de tools/build-env/Dockerfile>`
est construite au premier usage, puis réutilisée tant que le Dockerfile ne
change pas. Le cache Cargo et la cible de build vivent dans les volumes Docker
`helios-build-cargo` et `helios-build-target`. `scripts/clean-wsl-targets` les
supprime avec les cibles locales. Il ne touche pas au cache de BuildKit
(couches et caches `RUN --mount`), que `docker buildx du` mesure.

### `--build-natif`

`scripts/deploy.sh --build-natif` et `scripts/deploy-app.sh --build-natif`
lancent `cargo xtask bundle --native` et `cargo xtask app --native` sur ce poste,
sans conteneur. Le build utilise alors la toolchain et les bibliothèques de
l'hôte. Il n'offre **aucune garantie de reproductibilité** : un bundle ainsi
produit peut ne pas passer `cargo xtask verify`. À réserver au développement ;
pour une livraison, garder le build conteneur par défaut.

### Monter de toolchain

1. Changer les `ARG` de `tools/build-env/Dockerfile` : `RUST_VERSION`,
   `NODE_VERSION` et `NODE_SHA256`, et si besoin `DEBIAN_DIGEST`, `SNAPSHOT`,
   `RUSTUP_VERSION` et `RUSTUP_INIT_SHA256`. Le Dockerfile indique où trouver
   chaque valeur.
2. Lancer `python3 scripts/toolchain_pins.py`. Il liste chaque épingle qui ne
   concorde pas avec le Dockerfile, et sort avec le code 1 tant qu'il en reste.
   Les épingles qu'il contrôle sont `rust-version` dans `Cargo.toml`, `RUST_MIN`
   dans `scripts/setup-dev.sh`, `dtolnay/rust-toolchain@` et `node-version` dans
   les workflows. Les modifier jusqu'au message « Versions de toolchain
   concordantes ».
3. Le changement de Dockerfile donne une nouvelle étiquette d'image : la
   prochaine construction reconstruit l'image.
