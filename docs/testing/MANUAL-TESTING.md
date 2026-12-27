# Tests manuels des binaires et des interfaces

Ce guide complète la campagne automatisée de `scripts/regression.sh`. Les essais
du plan de données réel doivent se faire sur une machine Linux isolée avec un
accès console : le kill-switch modifie le routage et le pare-feu.

## Prérequis

- Rust stable et Cargo ;
- Node.js `^22.22.2`, `^24.15.0` ou `>=26.0.0`, avec npm ;
- `wireguard-tools` pour générer des clés de test ;
- pour Orion sous Linux : WebKitGTK 4.1, GTK 3, librsvg, patchelf et
  Ayatana AppIndicator.

Sur Ubuntu/Debian :

```sh
sudo apt install wireguard-tools libwebkit2gtk-4.1-dev libgtk-3-dev \
  librsvg2-dev patchelf libayatana-appindicator3-dev
```

Commencer par vérifier l'ensemble du dépôt :

```sh
bash scripts/regression.sh
```

Cette commande inclut désormais `npm audit` et refuse toute vulnérabilité npm
de niveau modéré ou supérieur.

Installer aussi `cargo-audit` une fois (`cargo install cargo-audit --locked`) :
la campagne refuse les avis de sécurité Rust connus.

## Helios et son IHM en simulation

### 1. Préparer une configuration jetable

Ne pas réutiliser une identité de production. Depuis la racine du dépôt :

```sh
cp config/network.toml /tmp/helios-manual.toml
wg genkey
```

Copier la clé affichée dans `wg_private_key` du fichier temporaire. Les
interfaces indiquées peuvent rester fictives en `--dev`. La variable
`HELIOS_NETWORK_CONFIG` isole cette configuration de
`/var/lib/helios/network.toml`.

### 2. Tester les binaires sans interface web

Terminal 1 :

```sh
HELIOS_NETWORK_CONFIG=/tmp/helios-manual.toml \
  RUST_LOG=heliosd=debug cargo run -p heliosd -- run --dev
```

Terminal 2 :

```sh
cargo run -p helios -- status
cargo run -p helios -- network show
cargo run -p helios -- scenario nominal
cargo run -p helios -- scenario flap
cargo run -p helios -- watch
```

En simulation, une montée atteint `connecting`, pas `up` : aucun faux handshake
n'est inventé. Le retour à `down` doit réengager le kill-switch. `watch` doit
afficher les changements d'état et les journaux jusqu'à `Ctrl-C`.

Pour viser une autre instance :

```sh
HELIOS_URL=http://ADRESSE:8080 cargo run -p helios -- status
```

### 3. Tester l'IHM Helios avec rechargement à chaud

Conserver `heliosd` du terminal 1, puis lancer :

```sh
npm ci --prefix web
npm run dev --prefix web -- --host 127.0.0.1
```

Ouvrir `http://127.0.0.1:5173`. Vérifier :

1. l'état initial `down` et le kill-switch engagé ;
2. **Monter l'interface**, puis l'état `connecting` ;
3. l'arrivée des événements dans le terminal de l'IHM ;
4. l'enregistrement puis la suppression de CIDR de split-tunneling ;
5. **Arrêter l'interface**, puis le retour à `down`.

#### IPv6 du tunnel

La console lit l'état IPv6 dans `GET /api/status` (`ipv6`) et la VIP IPv6 de
chaque client dans `peers[].address_v6` de la même réponse
([ADRESSAGE-IPV6.md](../specification/ADRESSAGE-IPV6.md) §5.1, §6.2). L'état
est celui du dernier montage de l'interface : remonter l'interface après chaque
changement ci-dessous.

1. **Sans `wg_address_v6`.** Page **Système**, carte « Configuration » : la
   ligne « IPv6 tunnel » vaut `non configurée`, sans aucun avertissement. Page
   **Clients** : chaque ligne ne montre que la VIP IPv4 et l'endpoint, comme
   avant.
2. **Installée.** Décommenter `wg_address_v6` dans le fichier temporaire avec
   un préfixe tiré au hasard, redémarrer `heliosd`, monter l'interface : la
   ligne vaut `installée`. Admettre un client depuis la console : sa ligne
   porte, sous la VIP IPv4, une VIP IPv6 `…/128` en police à chasse fixe ; au
   survol, « VIP IPv6 du client, dans ses AllowedIPs. ». Une VIP IPv6 ou un
   endpoint `[v6]:port` trop long pour la colonne passe à la ligne au lieu
   d'être tronqué par des points de suspension.
3. **Indisponible.** Sans toucher aux sysctl de la machine, faire lire à
   `heliosd` un faux répertoire de réglages noyau :

   ```sh
   mkdir -p /tmp/helios-ipv6/all /tmp/helios-ipv6/default
   echo 1 > /tmp/helios-ipv6/all/disable_ipv6
   echo 0 > /tmp/helios-ipv6/default/disable_ipv6
   HELIOS_IPV6_CONF_PATH=/tmp/helios-ipv6 \
   HELIOS_NETWORK_CONFIG=/tmp/helios-manual.toml target/debug/heliosd run --dev
   ```

   Après montage, la ligne vaut `indisponible`, et un encadré d'avertissement
   (registre `caution`, celui des autres postures réduites) s'affiche sous les
   lignes : « IPv6 indisponible — passerelle en IPv4 seule », puis « Le noyau a
   désactivé IPv6 (net.ipv6.conf.all.disable_ipv6 = 1). » et le rappel que
   WireGuard jette le trafic IPv6 des clients. Page **Clients**, la VIP IPv6
   passe en gris ; au survol, « IPv6 indisponible sur la passerelle : cette VIP
   n’est pas dans les AllowedIPs du client, son trafic IPv6 est jeté. ». Avec
   un répertoire vide (`HELIOS_IPV6_CONF_PATH=/tmp/helios-ipv6-vide`), la
   raison devient « Le noyau n’a pas de pile IPv6 (…/all/disable_ipv6 n’existe
   pas). ». Les raisons `tunnel_mtu_too_small` et `address_refused` ne se
   provoquent que sur une cible réelle (MTU d'uplink, refus du noyau) ; une
   raison inconnue de la console s'affiche « Raison non reconnue par cette
   interface ; le journal de heliosd la donne en clair. », toujours dans
   l'encadré d'avertissement.
4. **Split-tunneling.** Le champ propose `fd12:3456:789a::/48` en exemple à
   côté des CIDR IPv4. Il ne valide rien lui-même : un CIDR IPv6 est transmis
   tel quel, comme un IPv4, et un refus s'affiche de la même manière
   (« Échec de la mise à jour. »).

### 4. Tester l'IHM réellement embarquée dans `heliosd`

```sh
npm run build --prefix web
cargo build -p heliosd --features embed-ui
HELIOS_NETWORK_CONFIG=/tmp/helios-manual.toml \
  target/debug/heliosd run --dev
```

Ouvrir `http://127.0.0.1:8080`, sans lancer Vite. Si l'écran s'affiche et que
`/api/status` répond, les fichiers React sont bien présents dans le binaire.

Contrôle rapide :

```sh
curl --fail http://127.0.0.1:8080/api/status
curl --fail http://127.0.0.1:8080/
```

### 5. Contrôler le contrat de sécurité HTTP

```sh
curl --fail http://127.0.0.1:8080/api/network
curl --fail http://127.0.0.1:8080/api/trust

# Doit répondre 415 et ne déclencher aucune commande.
curl --include --request POST http://127.0.0.1:8080/api/tunnel/start

# Doit répondre 200.
curl --fail --request POST --header 'Content-Type: application/json' \
  --data '{}' http://127.0.0.1:8080/api/tunnel/start
```

Vérifier qu’aucune valeur de `wg_private_key` ou `preshared_key` n’apparaît dans
la première réponse et qu’aucun en-tête `Access-Control-Allow-Origin: *` n’est
présent.

## Billets éditeur hybrides

Exercer le cycle dans un répertoire jetable, jamais avec une clé de production :

```sh
tmp_keys=$(mktemp -d)
cargo run -p helios-publisher -- keygen --key-epoch 99 --output-dir "$tmp_keys/keys"
printf '{"counter":1,"sealed_blob_anchor":"%064d"}\n' 0 > "$tmp_keys/request.json"
cargo run -p helios-publisher -- reseal-ticket \
  --request "$tmp_keys/request.json" \
  --key-epoch 99 \
  --ed25519-private-key "$tmp_keys/keys/ed25519-private.pk8" \
  --ml-dsa-65-private-key "$tmp_keys/keys/ml-dsa-65-private.bin" \
  --keyring "$tmp_keys/keys/publisher-keyring.json" \
  --output "$tmp_keys/ticket.json"
```

Le billet doit contenir exactement une signature `ed25519` et une
`ml-dsa-65`. Une deuxième commande vers le même `--output` doit échouer. Le
guide de production est [PUBLISHER-SIGNING.md](../security/PUBLISHER-SIGNING.md).

## Q. F5 : compteur NV et récupération signée

Recette sur TPM réel, à faire sur une machine **jetable** : elle supprime et
recrée l'index du compteur de production `0x01804847`. Les tests automatisés
ne la remplacent pas (voir [TESTING.md](TESTING.md)). Chaque étape indique le
résultat attendu. La gateway doit rester joignable, par Tailscale ou par la
console, tout au long de la recette.

1. **Création.** Après provisionnement, `sudo heliosd tpm counter-status`
   affiche une valeur `C`, et `/var/lib/helios/anti-rollback.json` porte la même
   valeur, sans erreur.
2. **Persistance.** Redémarrer la machine. `counter-status` affiche encore `C`,
   ou la valeur attendue si un démarrage a consommé un artefact.
3. **Pas de recul.** Relever `C`, puis supprimer l'index avec
   `tpm2_nvundefine 0x01804847`. Redémarrer : `heliosd` recrée le compteur, et
   la valeur lue doit être **supérieure ou égale** à `C`. Cette propriété n'est
   pas encore établie sur TPM réel ; c'est ce que l'essai doit confirmer.
4. **Mise à jour qui déplace les PCR**, sans fenêtre armée :
   - `sudo heliosd tpm prepare-reseal > reseal-request.json`, puis
     `helios-publisher reseal-ticket` pour cette requête : le billet vise `C` ;
   - installer la mise à jour et redémarrer : le descellement échoue, le billet
     est consommé, et le compteur passe de `C` à `C+1` ;
   - si le coffre reste indéchiffrable, `helios escrow prepare-recovery` (son
     `--counter` vaut `C+1` par défaut, d'après le séquestre), puis
     `helios-publisher wg-recovery`, puis `helios escrow assemble-recovery`. Déposer
     `wg-key.recovery` : au démarrage suivant, la gateway le consomme et le
     compteur passe à `C+2`.
   - Rejouer ensuite le même fichier doit être refusé, sans modifier le
     compteur.

Un artefact signé pour une autre valeur, ou déjà consommé, est refusé sans
modifier le compteur. La procédure opérateur est dans
[MAINTENANCE.md](../MAINTENANCE.md).

## R. F14-a : installer une rotation en retard

Recette sur cible, pas depuis WSL2 : une gateway Linux réelle, Astra du domaine
et Orion sur un domaine jetable. La gateway doit rester joignable par la console
pendant toute la recette, car le tunnel est coupé aux étapes 2 et 3. « Modifier »
règle « Préparation (jours) » et « Recouvrement (jours) » à 1, le minimum : moins
est refusé (« Préparation : 1 jour au moins »). Ainsi `activation_at` tombe
24 heures après la signature, et `not_after` 48 heures après. Chaque étape
indique le résultat attendu.

1. **Signer, sans installer.** Onglet *Rotations*, « Remplacer la CA-PQ ».
   « Modifier » : préparation et recouvrement à 1. « Clé 1 » et « Clé 2 »
   validées, puis « Approuver ». Attendu : la rotation est signée, la ligne
   affiche « Signée » et « À installer avant le … ». Noter l'heure de signature.
2. **Faire échouer l'installation sur la gateway.** Orion installe sur la
   gateway dans la même boucle, aussitôt après l'acceptation d'Astra : le tunnel
   ne peut pas être coupé entre les deux, et le couper avant « Approuver »
   empêche le dépôt d'atteindre Astra (le journal reste « Signée » et finit
   effacé). Il faut donc qu'Astra accepte et que la gateway n'enregistre pas.
   Depuis la console de la gateway, avant « Approuver », rendre le registre de
   certificats non modifiable :
   `sudo chattr +i /var/lib/helios/certificates.json` (chemin par défaut de
   `CertificateRegistry::path()`, ou la valeur de `HELIOS_CERTIFICATE_REGISTRY`
   si elle est posée). Puis « Approuver ».
   Attendu : Astra accepte, l'installation échoue à l'écriture, rien n'est
   « Installée ». La ligne « Reprendre une rotation » affiche « CA-PQ ·
   Appliquée » et « installation avant le … ». À confirmer sur cible. Une
   tentative ratée coûte une fenêtre entière (environ 48 heures à 1 et 1) : tant
   que la rotation est sur la gateway, aucune nouvelle rotation CA-PQ ne s'ouvre
   avant `not_after` et « Terminer la rotation CA-PQ ».
3. **Dépasser `activation_at`.** Registre toujours verrouillé, attendre plus de
   24 heures et moins de 48 heures après la signature. Attendu : la ligne
   affiche « CA-PQ · Appliquée · Installation en retard : possible jusqu’au … »,
   avertissement, rien de bloquant. Aucune clé n'est demandée.
4. **Lever l'obstacle avant `not_after`.** Sur la gateway,
   `sudo chattr -i /var/lib/helios/certificates.json`, puis reconnecter le
   profil, sans autre geste. Attendu : la reprise est automatique et sans clé ;
   la ligne « Reprendre une rotation » disparaît, et « Remplacer la CA-PQ »
   affiche « Recouvrement CA-PQ en cours ». La rotation ne se termine qu'à
   `not_after`, par « Terminer la rotation CA-PQ » ; d'ici là, rien de plus à
   faire. Le journal de `heliosd` sur la gateway porte un avertissement
   « installed late », avec `not_after`.
5. **CA TLS et redémarrage de `heliosd`.** Refaire les étapes 1 à 4 avec
   « Remplacer la CA TLS » (« Validité CA TLS (jours) » derrière « Modifier »).
   Après « Installée », la racine suivante n'est offerte qu'après un redémarrage
   de `heliosd` : `sudo systemctl restart heliosd` sur la gateway. Rien ne le
   redémarre seul. Attendu : le journal de `heliosd` porte l'avertissement
   « installed late » de la CA TLS, qui rappelle ce redémarrage ; l'effet sur un
   poste dont la feuille est sous la nouvelle CA est à constater après
   redémarrage (à confirmer sur cible). Comme pour la CA-PQ, « Terminer la
   rotation CA TLS » n'est offert qu'à `not_after` (étape 48 de la recette du
   lot 5b).
6. **Après `not_after`.** Une nouvelle rotation CA-PQ ne s'ouvre qu'une fois
   celle de l'étape 4 finie (`not_after`, puis « Terminer la rotation
   CA-PQ »). La refaire à 1 et 1 (étape 1) avec la même condition qu'à
   l'étape 2 (registre verrouillé avant « Approuver »), attendre plus de
   48 heures. Attendu, tunnel coupé : « Délai d’installation passé : à vérifier
   à la connexion ». Tunnel monté : état bloquant « Délai dépassé le
   `not_after`. Intervention manuelle requise. », aucune réparation proposée,
   rien effacé. C'est la limite connue, voir étape 55 de la recette du lot 5b.
   Lever ensuite le verrou (`chattr -i`).

La gateway doit être à jour avant Orion : une gateway plus ancienne répond `409`,
et le journal reprend après la mise à jour (étape 56 de la recette du lot 5b).

## S. Renouvellement sur lien étroit

Recette sur un lien dont la MTU ne porte pas QUIC dans le tunnel : WSL2 à 1280
par défaut, ou une MTU de lien abaissée sous Windows (un lien sous 1308 octets
donne une MTU de tunnel sous 1228). Orion sur un profil `ml_kem` monté, gateway
joignable pendant toute la recette. Le renouvellement passe par le port public,
et l'adaptateur ne doit jamais être démonté. Chaque étape indique le résultat
attendu. Sous Windows, la socket de ce port est épinglée hors du tunnel. Sous
Linux elle ne l'est pas : le profil doit laisser l'adresse publique de la
gateway hors d'`AllowedIPs` (le profil du banc headless, restreint à
`100.64.0.1/32`, convient), sinon la renégociation traverse le tunnel et
bute sur la même MTU. Orion n'est pas livré sous Linux ; ce cas ne sert qu'au
banc.

1. **Renouvellement manuel sur lien étroit.** Vérifier la MTU du lien, puis
   « Renouveler la clé post-quantique ». Attendu : le journal d'Orion affiche
   « renouvellement de la clé post-quantique … par le port public … la MTU du
   tunnel (1200) ne laisse pas passer la négociation dans le tunnel (1228
   requis) » (valeurs pour un lien à 1280 ; elles suivent la MTU relevée).
   L'état passe à `Connecting`, puis revient à `Up`.
2. **Adaptateur gardé monté.** Pendant l'étape 1, le journal ne signale aucun
   démontage de l'adaptateur (ni désactivation ni arrêt de l'interface).
   Attendu : la coupure dure quelques secondes, et l'interface reste présente
   pendant toute la reprise. Contrôle positif : relever l'index de l'interface
   avant et après (`ip -o link show orion0` sous Linux, `Get-NetAdapter` sous
   Windows, colonne `ifIndex`) ; il doit être identique.
3. **PSK commun.** Sur la gateway, comparer l'empreinte du PSK du pair avant et
   après (`sudo wg show helios0 preshared-keys | awk '$1=="<clé publique du poste>"{print $2}' | sha256sum`, sans afficher la
   valeur, comme le fait `target_campaign.py`) : elle doit avoir changé. Le
   tunnel repasse à `Up` avec un handshake récent : c'est ce qui n'arrive qu'avec
   un PSK commun aux deux bouts. La valeur côté Orion n'est pas affichée ; ne
   pas la chercher ailleurs.
4. **Lien à 1500.** Rétablir la MTU à 1500 et renouveler à nouveau. Attendu :
   le journal ne mentionne pas le port public ; le renouvellement passe dans le
   tunnel comme avant.

## Orion et son IHM Tauri

Un navigateur lancé avec `npm run dev` ne suffit pas pour Orion : les actions
de connexion passent par les commandes IPC Tauri. Tester l'application complète :

```sh
npm ci --prefix apps/orion
cd apps/orion
ORION_CONFIG=/tmp/orion-manual/profiles.toml npm run tauri dev
```

`ORION_CONFIG` empêche le test de modifier les profils habituels. Elle n'est
lue qu'en build de développement (`cfg(debug_assertions)`) : un binaire de
release l'ignore, et sous Windows le moteur élevé ne reçoit aucun chemin de
l'IHM (voir « Séparation des privilèges (F11) »).

### Accessibilité et interactions

Sur Windows et Linux cible, vérifier au clavier et avec le lecteur d’écran
disponible sur la plateforme :

1. parcourir Connexion, Profils et Journal sans souris ; chaque contrôle actif
   doit recevoir un focus nettement visible ;
2. changer d’onglet avec les flèches, puis confirmer que son panneau est
   annoncé avec le bon intitulé ;
3. provoquer une erreur de connexion et confirmer son annonce immédiate, puis
   fermer l’alerte avec son bouton nommé ;
4. afficher et masquer chaque secret ; le nom accessible doit décrire l’action
   à venir et aucun secret ne doit être annoncé tant qu’il reste masqué ;
5. ouvrir la suppression d’un profil, annuler une première fois, puis confirmer
   que la boîte de dialogue décrit l’effet et précise que le pair distant reste
   admis ;
6. activer la réduction des animations dans l’OS et vérifier que le halo et
   l’orbite ne produisent plus d’animation perceptible ;
7. agrandir le texte à 200 % et vérifier que chaque vue reste défilable sans
   masquer les actions Enregistrer, Connecter ou Déconnecter.

Les couleurs ne doivent jamais être le seul signal : la posture comporte un
libellé et une icône, le journal un liseré et un niveau, et les erreurs un rôle
d’alerte. Les contrôles matériels, WireGuard et packaging restent à exécuter
séparément selon la plateforme.

### Installateurs Orion

Sur le poste de build **Windows**, une seule commande :

```powershell
$env:HELIOS_PUBLISHER_KEYRING_PATH = "C:\chemin\publisher-keyring.json"
$env:ORION_SIGNING_CERT_SHA1 = "EMPREINTE_SHA1_SANS_SEPARATEURS"
$env:ORION_TIMESTAMP_URL = "http://timestamp.digicert.com"
cargo xtask orion-msi
```

C'est la **même** commande que joue la CI de release : les features y sont
tenues en un seul endroit (`ORION_FEATURES`), donc un installateur bâti ici et
un installateur bâti par la CI portent les mêmes drapeaux. Il n'en reste
qu'une, `wireguard` (backend réel ; sans elle Orion refuse de démarrer plutôt
que de simuler). La négociation PQC, elle, n'est plus une option de
compilation : tout Orion la porte, parce qu'un binaire d'apparence normale qui
importe un profil épinglé puis échoue à se connecter est indiscernable, pour
l'utilisateur, d'une gateway en panne.

Tous les prérequis sont vérifiés **avant** la compilation : trousseau éditeur,
certificat de signature, horodateur. Un build qui tourne plusieurs minutes puis
s'arrête sur une variable manquante est exactement ce que cette commande évite.

Pour un installateur de test, sans certificat Authenticode :

```powershell
cargo xtask orion-msi --unsigned
```

Ce chemin est bruyant par construction : chaque artefact est annoncé comme non
signé. Il sert à éprouver l'installation et la négociation, jamais à
distribuer — Windows affichera un avertissement SmartScreen.

Options : `--with-nsis` pour produire aussi le NSIS, `--skip-npm-ci` quand
`node_modules` est déjà installé. La commande termine en affichant le chemin et
l'empreinte SHA-256 de chaque artefact — la valeur à comparer après transfert.

Sur une machine qui n'est pas Windows, la commande **refuse immédiatement** en
expliquant pourquoi : WiX et l'éditeur de liens MSVC n'ont pas d'équivalent
croisé. Ce qui reste vérifiable ailleurs, c'est la compilation :

```sh
HELIOS_PUBLISHER_KEYRING_PATH=... cargo build -p orion --features wireguard
```

Après installation sur une machine propre :

1. vérifier `signtool verify /pa /tw` sur l'exécutable et l'installateur ;
2. vérifier la demande UAC au lancement ;
3. importer un profil `.orion` par double-clic quand Orion est arrêté ;
4. recommencer avec Orion ouvert et confirmer qu'une seule fenêtre subsiste ;
5. pour une invitation sans clé privée, confirmer la reprise de la clé du
   profil local qui détient la **clé admise** — quel que soit son nom — et,
   si aucun profil local ne la détient, l'affichage du brouillon accompagné
   du message nommant cette clé ;
6. connecter réellement le tunnel et contrôler handshake, routes et retrait
   après déconnexion ;
7. dans l'Explorateur, vérifier que les `.orion` portent l'icône de document —
   feuille à coin plié — et non celle de l'application, en thème clair comme en
   thème sombre, en affichage « Grandes icônes » comme en « Détails » ;
8. fermer la fenêtre, puis conduire le tunnel depuis la zone de notification :
   la pastille et la ligne d'état suivent l'état, cocher un profil connecte, le
   décocher déconnecte, « Importer un profil… » ouvre le sélecteur de fichier de
   l'écran *Profils*, et « À propos » annonce la version, le backend et le
   chemin du journal. Enregistrer, supprimer puis renommer un profil pendant que
   le menu existe : la liste doit suivre sans redémarrage.

### Séparation des privilèges (F11)

Recette de la séparation de `orion.exe` en une IHM non élevée et un moteur élevé
([spec](../superpowers/specs/2026-10-24-separation-privileges-windows-design.md)
§13, [ADR-004](../adr/ADR-004-CHAINE-DE-LIVRAISON.md) §9,
[ADR-006](../adr/ADR-006-SECRETS-AU-REPOS.md) §7). Elle se déroule sur un
Windows réel, avec le TPM et le paquet de **release** produit par
`cargo xtask orion-msi`, installé pour la machine (sous `Program Files`).

**Rien de ce qui suit n'a été observé sous Windows à ce jour.** Chaque
« attendu » décrit ce que le code de la branche produit ; il est **à valider en
recette**, jamais acquis. Les tests Windows de la branche
(`cargo test -p orion --features wireguard` et
`cargo test -p orion-core --features wireguard`, depuis un dépôt cloné sous
Windows) sont à lancer avant, et leur résultat est à noter ici.

Repères communs :

- le journal de l'IHM est `orion-ui.log`, dans
  `%APPDATA%\helios\orion\config` ; celui du moteur est `orion.log`, sous la
  racine protégée `%ProgramData%\helios\orion\<SID>\` (lisible depuis un
  terminal administrateur seulement) ;
- le moteur est le processus `orion.exe` dont la ligne de commande commence par
  `--engine` ; dans le Gestionnaire des tâches (onglet Détails, colonne
  « Élévation »), l'IHM doit être **non élevée** et le moteur **élevé** ;
- codes de sortie du moteur (`crates/orion-engine/src/lifecycle.rs`) : 0 pour un
  arrêt demandé, 1 pour toute autre fin de session ou échec de démarrage,
  2 pour des arguments illisibles, **3** pour une racine protégée refusée,
  **4** pour une installation modifiable, **5** pour un moteur élevé sous un
  autre compte que l'IHM ;
- aucun journal **d'Orion** (`orion.log`, `orion-ui.log`) ne doit contenir de
  clé privée, de PSK, de PIN ni de jeton ; les journaux système qui
  enregistrent la ligne de commande des processus (événement 4688, Sysmon, EDR)
  contiennent, eux, le jeton de session du moteur, qui n'est pas un secret
  (ADR-004, Limites connues).

**1. Lancement.** Lancer Orion depuis l'icône, avec un compte standard.
Attendu : un seul UAC, puis la fenêtre ; deux processus `orion.exe` (IHM non
élevée, moteur élevé caché) ; au premier démarrage, `%ProgramData%\helios`,
`orion` et `<SID>` existent, `icacls` n'y liste que Administrateurs et SYSTEM
(héritage désactivé), `vault\` et `identities\` en héritent ; le début de
`orion.log` montre `randomness provider` ; le journal du moteur contient
`propriétés de la clé TPM` avec `portee = Machine` et `acces = AdminsOnly`, et
`bootstrap.toml` porte `key_slot = "Helios Orion device root v2 <SID>"`. Au
premier démarrage, la fenêtre peut tarder après l'UAC (génération de la clé RSA
sur le TPM, migration) : l'IHM attend le tube du moteur tant que celui-ci vit,
au plus 120 s (`ENGINE_START_TIMEOUT`), et noter la durée observée ; un moteur
qui s'arrête pendant cette attente est signalé aussitôt avec son code. Points
de vigilance : le retour de `GetProcessId` sur le processus d'un `runas` ; un
second lancement pendant l'UAC du premier (son rappel attend la fin de `setup` :
ses chemins de profil sont ignorés et journalisés, aucune fenêtre n'apparaît
avant la fin de l'UAC).

**2. Connexion, renouvellement, déconnexion.** Connecter un profil ML-KEM,
renouveler la clé, déconnecter. Attendu : mêmes états qu'avant F11 ; l'adaptateur
`orion0` apparaît à la connexion et disparaît à la déconnexion.

**3. Fermer la fenêtre, la rouvrir.** Fermer la fenêtre pendant une connexion,
puis rouvrir depuis l'icône de la zone de notification. Attendu : le tunnel n'a
pas bougé, aucun nouvel UAC.

**4. Quitter.** « Quitter » depuis l'icône. Attendu : plus aucun processus
`orion.exe`, plus d'adaptateur `orion0` ; l'attente du moteur est bornée à 10 s
(`SHUTDOWN_GRACE`), au-delà de quoi `orion-ui.log` contient « arrêt du moteur non
terminé après 10 s : Orion sort quand même ». Le journal du moteur se termine par
`moteur d'Orion arrêté` avec `event=ShutdownRequested` et `code=0`. Point de
vigilance : `ExitRequested` puis `Exit` ne doivent produire qu'un seul démontage
(une seule attente).

**5. Tuer l'IHM.** Terminer le processus de l'IHM (non élevé) depuis le
Gestionnaire des tâches. Attendu : le moteur démonte le tunnel puis s'arrête ;
plus d'adaptateur ; `orion.log` contient `moteur d'Orion arrêté` avec
`event=ParentExited` (ou `ClientLeft`) et `code=1`.

**6. Tuer le moteur.** Terminer le processus élevé. Attendu : l'IHM affiche
« Le moteur d'Orion s'est arrêté : Orion va se fermer. » puis se ferme ; le
lancement suivant supprime l'adaptateur orphelin (nettoyage à l'ouverture du
moteur). Panne volontaire d'une commande du moteur (panique) : la session et
l'IHM se terminent, jamais de moteur qui continue seul (*fail-closed*).

**7. Refuser l'UAC.** Attendu : message « Orion a besoin de l'autorisation
administrateur pour monter le tunnel. » (erreur Win32 1223), aucun processus
`orion.exe` restant.

**8. Moteur lancé à la main, sans IHM.** Depuis un terminal administrateur,
lancer `orion.exe --engine` sans IHM. Attendu : sans les quatre options
(`--pipe`, `--ui-pid`, `--ui-created`, `--token`), sortie immédiate avec le
code 2 ; avec des options bien formées mais sans IHM correspondante, le moteur
s'arrête seul (processus parent absent, ou aucun client dans les 10 s de
`CONNECT_TIMEOUT`) avec le code 1. Lancé sans élévation : « le moteur d'Orion
doit être élevé. » sur stderr, code 1, et `orion-ui.log` n'est pas tronqué.
Aucun adaptateur `orion0` ne doit rester.

**9. Tube ouvert par un tiers.** Depuis un programme lancé sous le même compte
(une autre image que `orion.exe`), ouvrir `\\.\pipe\orion-engine-<pid>-<nonce>`
pendant le démarrage du moteur, avant l'IHM. Attendu : le tiers est refusé
(PID, image ou heure de création du client différents, ou jeton de session
absent), et le moteur s'arrête (`ClientRefused` ou `HelloRefused`, code 1, visible
dans `orion.log`) ; l'IHM affiche alors le message d'arrêt du moteur. Le tube est
créé en instance unique et n'accepte aucun client distant.

**10. Cérémonie YubiKey depuis l'IHM.** Récupération ou campagne de certificats
depuis Orion, **sans** `helios-astra-helper` installé (il n'est plus livré).
Attendu : la boîte WebAuthn de Windows apparaît au premier plan, rattachée à la
fenêtre Orion, et la cérémonie aboutit. Point de vigilance : le dialogue est
ouvert depuis un fil qui n'est pas celui de l'IHM ; aucun transfert de premier
plan n'est fait.

**11. Terminal SSH.** L'action d'ouverture d'un terminal SSH d'Orion. Attendu : le
shell ouvert est **non élevé** (`whoami /groups` n'indique pas
« Mandatory Label\High Mandatory Level »). Si l'IHM était lancée élevée, le
lancement est refusé.

**12. Mise à jour d'une installation existante.** Installer la version
précédente, créer un profil et une identité, noter le SHA-256 de `registry.hvlt`
et de chaque `profiles\*.hvlt` de `%APPDATA%\helios\orion\config`, puis
installer cette version et lancer Orion.

- Attendu : le journal du moteur contient « coffre repris sous la racine
  protégée » (nombres de profils et d'identités) puis « ancien coffre nettoyé
  sous l'identité de l'utilisateur » ; sous `...\<SID>\vault\`, les SHA-256 sont
  identiques, `.relocated` existe, `bootstrap.toml` porte la clé
  `Helios Orion device root v2 <SID>` et le même `install_id` ; profils et
  identités sont intacts, sans réenrôlement ; l'ancien coffre a disparu
  (`device-root`, `registry.hvlt`, `profiles\`, `profiles.toml`, magasins) mais
  `orion.log` et `orion-ui.log` restent ; l'ancienne clé TPM `v1` n'existe plus.
  Un second démarrage ne migre rien.
- Échec simulé (dossier neuf non écrivable, identité copiée corrompue) :
  message « La migration du coffre a échoué : l'ancien coffre est conservé.
  Cause : … », ancien coffre intact (mêmes SHA-256), aucun `device-root` sous le
  nouveau `vault\`, aucun `.relocating` restant.
- Reprise après arrêt brutal : un `.relocating` factice laissé sous la racine est
  supprimé et la migration aboutit.
- Un lien (jonction) planté dans l'ancien dossier est ignoré avec un
  avertissement (« lien ignoré dans l'ancien coffre ») ; un lien sur une entrée
  du coffre lui-même fait échouer la migration.
- Élévation par les identifiants d'un **autre** administrateur : vérifiée à
  l'étape 15.
- À valider : que le moteur élevé puisse ouvrir le jeton de l'IHM (nettoyage
  sous ce jeton) ; sinon « ancien coffre conservé : suppression impossible sans
  les droits de l'utilisateur » et l'ancien coffre ainsi que la clé `v1` restent.
- **Installation modifiable.** Copier le dossier d'installation de la release
  (`orion.exe`, `wireguard.dll`, ressources) dans un dossier que l'utilisateur
  peut modifier, et lancer `orion.exe` de là. Attendu : la boîte d'erreur
  affiche « Orion est installé dans un dossier modifiable sans droits
  administrateur : démarrage refusé. » **avant toute invite UAC**. Depuis un
  terminal administrateur, `orion.exe --engine …` lancé de ce dossier sort avec
  le code **4** et écrit le même message sur stderr, sans créer de fichier sous
  la racine protégée. Une installation sous `Program Files` démarre sans ce
  message. Constater aussi que le MSI s'installe bien pour la machine (sous
  `Program Files`, `HKLM`) : seul le `installMode` du NSIS est vérifié dans le
  dépôt.
- **Installation atteinte par un lien.** Avec `mklink /J`, une jonction placée
  dans un dossier modifiable et pointant vers le dossier d'installation protégé,
  ou un lien symbolique vers `orion.exe` : le démarrage est refusé de la même
  façon (message, avant l'UAC, code 4 côté moteur). Limite connue, non
  contrôlée : une jonction placée sur un ancêtre au-delà du dossier parent n'est
  pas détectée (ADR-004, Limites connues).

**13. Depuis un programme non élevé du même compte.** Lister et lire
`%ProgramData%\helios\orion\<SID>\vault` ; tenter d'ouvrir la clé machine
`Helios Orion device root v2 <SID>` du *Microsoft Platform Crypto Provider*
(par `NCryptOpenKey` avec `NCRYPT_MACHINE_KEY_FLAG`, depuis un petit programme
de test). Attendu : accès refusé au dossier ; clé inutilisable ;
rien n'est écrit dans le dossier protégé. Aucun secret ni racine dans le
journal.

**14. Dossier de coffre élargi.** Avec un terminal administrateur, donner à
l'utilisateur un droit sur `%ProgramData%\helios\orion\<SID>` (ou pré-créer ce
dossier depuis un compte standard, ou le remplacer par une jonction), puis lancer
Orion. Attendu : l'IHM affiche « Le dossier protégé d'Orion est accessible à un
compte non administrateur : démarrage refusé. » ; le moteur sort avec le code
**3**, et `orion-ui.log` contient `code=Some(3)` ; rien n'est écrit sous la
racine refusée (ni coffre, ni journal). Un dossier `ProgramData\helios` créé par
un compte non administrateur est refusé de même (propriétaire).

**15. Élévation par les identifiants d'un autre administrateur.** Ouvrir une
session avec un compte **standard**, lancer Orion et saisir à l'UAC les
identifiants d'un administrateur. Avant l'UAC, l'IHM accorde aux
Administrateurs `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` sur son
processus et `TOKEN_QUERY` sur son jeton. Constater laquelle des deux branches
se produit, **à valider en recette** :

- *Accès accordé* (attendu) : la fenêtre s'ouvre, le moteur tourne sous le
  compte administrateur (Gestionnaire des tâches, colonne « Nom d'utilisateur ») ;
  le journal du moteur contient « l'ancien coffre appartient au compte de l'IHM,
  inaccessible au moteur élevé sous un autre compte », rien n'est migré ni lu,
  et le coffre créé est lié à ce compte (un autre administrateur ne pourra pas
  l'ouvrir la fois suivante). Connexion et déconnexion fonctionnent ; quitter
  ne laisse aucun processus `orion.exe`. Depuis un terminal administrateur,
  vérifier la DACL du processus de l'IHM (par exemple avec Process Explorer,
  onglet Sécurité, ou `Get-NtProcess`/`Get-NtToken` de NtObjectManager) : une
  entrée Administrateurs avec seulement `Synchronize` et `Query limited
  information` sur le processus, `Query` sur le jeton, les entrées d'origine
  intactes.
- *Accès refusé* (repli) : le moteur sort avec le code **5**, `orion-ui.log`
  contient `code=Some(5)` et l'IHM affiche « Orion doit être autorisé avec le
  compte de la session ouverte : l'élévation avec les identifiants d'un autre
  administrateur n'est pas prise en charge. » ; rien n'est créé sous
  `%ProgramData%\helios\orion\` pour ce compte, et aucun processus `orion.exe`
  ne reste. `orion-ui.log` contient alors, s'il a échoué, « droits des
  administrateurs sur le processus de l'IHM non accordés » ou « … sur le jeton
  de l'IHM non accordés », avec la cause.

Points de vigilance supplémentaires, à constater pendant la recette :

- **Clé TPM machine** : que le *Microsoft Platform Crypto Provider* accepte un
  descripteur posé sur une clé machine avant finalisation (« restricting the
  machine key failed » sinon, et Orion ne démarre plus sous Windows) ; qu'il ne
  normalise ni le propriétaire ni le drapeau protégé (sinon `acces = Wider` ou
  `Unreadable` et le démarrage est refusé, ce qui est correct mais bloquant sur
  ce matériel). Le journal du moteur indique ce qui est lu.
- **Échec du moteur avant son journal** : l'IHM ne reçoit alors que le code de
  sortie ; vérifier que « Le moteur d'Orion s'est arrêté avant de répondre (code
  N). » s'affiche avec le bon code.
- **COM** : `ShellExecuteExW` est appelé sur le fil de `setup`, qui suppose COM
  initialisé (WebView2 le fait) ; à confirmer.
- **Journal de l'IHM** : un second lancement tronque `orion-ui.log` de
  l'instance qui tourne (comportement hérité de `orion.log`).

### Négociation de clé PQC, de bout en bout

Prérequis : la gateway tourne un `heliosd` bâti avec `key-negotiation` (c'est le
cas depuis que `cargo xtask bundle` l'inclut ; `./scripts/deploy.sh` la met à
jour), et les deux ports UDP sont redirigés par la box — 51820 pour WireGuard,
51821 pour la négociation.

Depuis le poste opérateur, une seule commande prépare la gateway :

```sh
./scripts/key-negotiation-setup.sh operator@gateway.example.net
```

Elle crée la CA opérateur si besoin, fait naître l'identité de négociation
**sur** la gateway (scellée au TPM) et ouvre le port dans son `network.toml`.
Elle n'enrôle plus de client : le poste s'enrôle en v5, sans qu'aucune clé
privée voyage ([parcours](#enrôlement-v5-de-bout-en-bout-vm-windows)). Les
anciennes options `--nom` et `--public-key` sont refusées en renvoyant vers
[OPERATOR-TOOLING §6](../security/OPERATOR-TOOLING.md#6-profil-client).

Tout passe par SSH, **jamais par l'API de contrôle** : celle-ci vit derrière le
tunnel, et l'exiger reviendrait à faire dépendre d'une première connexion la
négociation qui protège précisément la première connexion. C'est aussi pourquoi
l'admission emprunte la console (`heliosd peer add`) plutôt que `POST
/api/peers`, réservé à un pair admin déjà connecté.

Sur le poste Windows :

1. importer le `.orion` signé issu de l'enrôlement v5 ; l'écran *Profils* doit
   annoncer **identité protégée · scellée** ;
2. comparer l'empreinte PQ affichée avec celle qu'a imprimée
   `heliosd init-key-negotiation` — c'est ce qui rattache le profil à cette
   gateway et rien d'autre ;
3. connecter : la négociation doit aboutir sur la seule identité scellée au
   compte Windows, le document ne portant aucune clé privée ;
4. l'écran *Connexion* doit afficher `négociation ML-KEM-1024` puis, une fois le
   handshake obtenu, la puce `PSK PQC · ML-KEM-1024` ;
5. côté gateway, `helios peer list` doit montrer le plancher monté à
   `ml_kem` pour ce pair ;
6. rejouer une connexion après avoir forcé un mode sous le plancher (par
   exemple `static_psk`) dans l'écran *Profils* : le mode doit être
   **indisponible**, le plancher ayant monté ;
7. toujours dans *Profils*, éprouver l'édition du bloc : coller un certificat
   PQ tronqué doit afficher l'empreinte « illisible », signaler le bloc en
   erreur et désactiver *Enregistrer* ; le *Plancher* ne doit proposer que
   des valeurs supérieures ou égales à celle du profil chargé.

#### La campagne automatique

Ce qui précède se joue à la main une fois ; la campagne se rejoue à chaque
build. Depuis le poste Windows enrôlé, à la racine du dépôt :

```powershell
pwsh scripts/campaign-windows.ps1 -Profile poste-windows
pwsh scripts/campaign-windows.ps1 -Profile poste-windows -Soak   # + scénarios lents
```

Ou directement l'outil, si l'on ne veut qu'une famille :

```powershell
cargo run -p helios -- campaign --only negociation-de-cle
cargo run -p helios -- campaign --only negociation-de-cle --profile poste-windows --soak
```

Trois familles, par ce qu'elles exigent :

| famille | exige | ce qu'elle prend |
|---|---|---|
| crypto | rien | ML-KEM aller-retour, secret implicite d'une clé étrangère, PSK lié à la transcription, dérivation refusée hors ML-KEM, signature ML-DSA-65 altérée, certificat épinglé (clé, nom, rôle, date) |
| profil | le profil enrôlé + l'identité scellée | bloc valide face à sa gateway, identité scellée émise pour **cette** clé WireGuard, plancher tenu avant tout réseau |
| gateway | la gateway joignable | négociation nominale, PSK frais à chaque fois, abandon qui libère le pair, **lien de vivacité maintenu 40 s** (`--soak`) |

La famille crypto tourne aussi dans `cargo test` : une primitive cassée est
prise par la régression, sans attendre que quelqu'un lance la campagne. Les
deux autres ne peuvent pas l'être — DPAPI et la gateway n'existent pas sous
WSL2 — et c'est précisément le trou que cette campagne comble.

**La famille gateway négocie pour de vrai** : la gateway pose puis retire un
PSK sur le plan de données. Un Orion connecté avec le même profil perd son
tunnel. À jouer quand le poste ne sert pas.

Contrôles négatifs, qui valent plus que le chemin nominal :

- copier le dossier `identities` scellé vers un autre compte Windows : le
  descellement doit échouer et la connexion être refusée avant WireGuard ;
- couper la redirection UDP 51821 : la connexion doit échouer explicitement,
  sans repli silencieux vers un premier handshake nu ;
- sur la gateway, `sudo ss -lun | grep 51821` doit montrer le port ouvert
  seulement quand `key_negotiation_port` est déclaré.

Sur une cible Debian, installer le `.deb`, puis vérifier :

```sh
getcap /usr/bin/orion
/usr/bin/orion
```

La première commande doit annoncer `cap_net_admin=ep`. La seconde doit ouvrir
WebKitGTK sans dépendre de `LD_LIBRARY_PATH`; si une distribution supportée
échoue précisément après `setcap`, conserver les traces du chargeur et appliquer
la décision ADR-004 de basculer le privilège réseau vers polkit.

### Le chemin court : un profil venu d'une vraie gateway

`bash scripts/lab.sh --keep` monte une gateway de développement, admet un client
et émet son profil d'invitation `lab.invitation.orion`. Le profil assisté
`lab-poste.orion`, qui portait tout ce qu'il fallait pour un Orion neuf, n'est
plus produit depuis le 18 octobre 2026 : son émission admet un nouveau pair
sans certificats de négociation, ce que le plancher `ml_kem` refuse
([TESTING](TESTING.md#banc-de-développement)) ; l'option a été retirée depuis
(ADR-004 §6, amendement du 18 octobre 2026). Un Orion neuf s'enrôle en v5 :
[parcours ci-dessous](#enrôlement-v5-de-bout-en-bout-vm-windows).

Vérifier ensuite, dans l'onglet **Profils** :

- la **clé publique du client** s'affiche en lecture seule et correspond à celle
  que `helios peer list` montre côté gateway — c'est la valeur que
  l'utilisateur transmet à l'opérateur ;
- importer `lab.invitation.orion` (sans clé privée) alors qu'un profil `lab`
  existe déjà localement : la clé privée locale doit être reprise
  silencieusement, sans que l'utilisateur ait à la ressaisir ;
- importer ce même fichier d'invitation en ayant renommé le profil local :
  la clé doit être reprise quand même, la correspondance se faisant sur la
  clé admise ;
- importer une invitation dont **aucun** profil local ne détient la clé : le
  brouillon doit s'afficher, le champ *Clé privée* rester vide et le message
  nommer la clé attendue, sans qu'aucun profil enregistré ne soit modifié.

### Enrôlement v5 de bout en bout (VM Windows)

Ce parcours est le seul qui exerce DPAPI réel, une YubiKey réelle, WebAuthn dans
l'IHM non élevée, l'API d'administration d'une vraie gateway et le téléchargement
dans WebView2 : aucun n'est joignable depuis WSL2 ni la CI. Tout ce qui suit est
**à valider en recette** : rien n'en a été constaté sous Windows à ce jour.

Il se joue depuis Orion seul, côté opérateur comme côté client. Prérequis : une
gateway dotée d'un domaine de confiance (`heliosd init-trust-domain`), un coffre
opérateur avec au moins un credential enregistré (deux distincts pour le cas de
réadmission), Orion installé sur une VM Windows 11 pour l'opérateur et sur une
seconde pour le client (ou deux comptes). Le parcours est décrit dans
[OPERATOR-TOOLING §6](../security/OPERATOR-TOOLING.md#6-profil-client).

**A. Lot 1 : espace opérateur (sans enrôlement)**

1. Orion, onglet *Astra* : six sous-onglets, « Enrôlement » ouvert par défaut
   (« Gateways » n'affiche qu'un texte d'attente). Aucune clé n'est demandée à
   l'ouverture.
2. « Coffre et clés » : l'état du coffre (chemin, key-slots) s'affiche sans
   toucher. Avec un coffre absent ou illisible, un message en français le dit,
   et rien ne plante.
3. « Vérifier une clé » : la YubiKey demande un toucher ; la clé enrôlée est
   reconnue. Avec une clé non enrôlée, le refus est clair (clé non enrôlée) ;
   en refusant le toucher, le refus est « clé déclinée ». Dans les deux cas
   le coffre est inchangé.
4. « Domaine » : le domaine de confiance affiché (identifiant, empreinte
   `CA-PQ`) est celui du relais de la gateway.

**B. Lot 2 : enrôlement**

5. Orion opérateur, « Enrôlement » → « Inviter un poste… » : nom, durée par
   défaut 24 h. Gateway connectée : la feuille PQ est lue d'elle, aucun fichier
   à fournir. Un toucher ; enregistrer `poste.helios-invite` ; noter l'empreinte
   affichée. Gateway déconnectée : le formulaire demande le fichier de la feuille
   PQ (une feuille qui ne vérifie pas sous `CA-PQ` est refusée avant tout
   toucher).
6. Orion client, *Profils* → « Importer une invitation ». Vérifier que la gateway
   et l'échéance sont celles attendues et que « Créer la demande » reste grisé
   tant que l'empreinte recopiée diffère — un seul caractère faux suffit.
   Espaces et casse ne comptent pas.
7. Saisir l'empreinte juste et un nom, « Créer la demande ». « Enregistrer la
   demande » doit proposer un fichier `.helios-request` ; s'il ne se passe rien
   dans WebView2, le bouton de copie reste le recours, à signaler. La demande
   apparaît sous « Demandes en attente » et survit à un redémarrage d'Orion.
8. Inspecter, depuis un terminal administrateur,
   `%ProgramData%\helios\orion\<SID>\identities` (sous Linux, le dossier de
   données par défaut ; `ORION_IDENTITY_DIR` n'est lue qu'en build de
   développement) : aucune clé privée en clair, les fichiers de la
   demande en attente sont des blobs DPAPI. Les rouvrir sous un
   autre compte Windows doit échouer.
9. Orion opérateur, « Accepter une demande… » : choisir le `.helios-request`,
   renseigner l'adresse publique de la gateway, « Vérifier et accepter ». Pour
   le cas nominal (gateway connectée, pair opérateur `admin`, voir l'étape 13) :
   **un seul toucher** enchaîne consommation de l'invitation, émission des
   feuilles, admission du pair et signature ; l'IHM propose le `.orion`.
   Constater sur la gateway que le pair du client est admis, sans `admin`, avec
   le plancher ML-KEM.
10. Orion client, « Importer » le `.orion` signé : le profil devient
    connectable. Fermer Orion **sans enregistrer**, le rouvrir et réimporter le
    même document : il doit se compléter de nouveau. « Enregistrer » ensuite :
    la demande disparaît de la liste, et la connexion ML-KEM aboutit.
11. **Gateway injoignable** (arrêter `heliosd` ou déconnecter le profil
    opérateur), puis refaire une invitation et « Accepter une demande… » : le
    geste s'arrête après les feuilles avec une phrase qui renvoie à
    `admission.txt`. Les artefacts proposés sont les deux feuilles et
    `admission.txt`. Vérifier que la feuille `.der` téléchargée est du DER brut
    (`openssl x509 -inform der -in <id>-client-cert.der -noout -subject`), pas du
    texte base64. Rétablir la gateway, coller la ligne `heliosd peer add …` de
    `admission.txt` en console sur la gateway, constater que le pair est admis.
12. **Reprise** : dans la liste des invitations, « Reprendre » sur l'invitation
    de l'étape 11. Orion revérifie la gateway, saute l'admission si le pair est
    déjà admis (cas après l'étape 11), demande **une** seule clé et produit le
    `.orion` ; aucune feuille n'est réémise (comparer leurs empreintes à celles
    de l'étape 11). Importer le `.orion` côté client comme à l'étape 10. Refaire
    « Reprendre » sans collage préalable de la ligne : Orion admet alors le pair
    lui-même.
13. **Drapeau `admin` du poste opérateur** — non vérifiable dans le dépôt : ce
    que la gateway exige exactement de ce pair se constate en recette. Observer
    avant d'accepter la demande (étape 9), en console sur la gateway, la liste
    des pairs (`helios peer list`, qui marque les pairs administrateurs) : le pair
    du poste opérateur doit porter `admin`. Preuve par l'absurde : avec un pair
    opérateur **sans** `admin`, « Accepter une demande… » doit s'arrêter après
    les feuilles et Orion afficher la phrase du refus `GatewayForbidden`
    (« le pair de ce poste doit porter le drapeau `admin` … admission.txt »),
    puis se terminer comme à l'étape 11.

À vérifier aussi, chacun refusé en clair et sans effet :

- réutiliser l'invitation consommée pour une seconde demande : refus « déjà
  consommée » avant tout toucher, qui oriente vers « Reprendre » ;
- une invitation expirée ou inconnue de ce poste : refus nommé, rien consommé ;
- « Reprendre » sur une acceptation faite par l'ancien `astra-signer enroll
  accept` (retiré au lot 7) : refus « acceptée hors d'Orion » ;
- gateway connectée dont l'identité diffère de celle épinglée par l'invitation :
  refus avant tout toucher, invitation intacte ;
- « Révoquer » une invitation émise : confirmation demandée, aucun toucher,
  puis l'acceptation de sa demande est refusée ;
- une réadmission avec un seul credential, ou deux fois le même : refusée
  (clé répétée) ;
- importer le `.orion` d'un autre poste : brouillon non connectable ;
- importer un ancien document v1 Helios portant une clé privée : refus qui
  renvoie vers une invitation v5 ;
- « Abandonner » une demande, puis importer son document signé : brouillon non
  connectable, plus aucune clé de cette demande sur le disque.

**C. Lot 3 : coffre, clés et domaine**

Rien de ce qui suit n'a été constaté sous Windows : la création, l'ajout, le
retrait et la finalisation passent par WebAuthn, et le sélecteur de fichier est
une boîte Windows ; tout cela est **non vérifié sous WSL2 et à jouer sur
Windows**. Jouer le parcours sur un **coffre d'essai**, jamais sur le coffre du
domaine réel : onglet *Astra*, « Coffre et clés », « Changer… », choisir un
dossier vide. Le fichier choisi s'appelle obligatoirement `authority-vault.json`.
Prévoir deux YubiKey, et une troisième si possible.

14. Dans le dossier vide, aucun coffre : le panneau propose « Créer un domaine ».
    Le nom de domaine (RP ID) est prérempli depuis le profil sélectionné s'il y en
    a un, et l'origine suit (`https://` + le nom). Une origine tapée à la main
    n'est plus réécrite. Renseigner le domaine d'essai, laisser « Clé principale »
    et « Clé de récupération » comme libellés, puis « Créer le domaine ».
15. **Compter les dialogues Windows : 4 attendus**, deux par clé, dans cet ordre.
    Clé 1 : la création du credential (enregistrement), puis l'obtention de son
    secret de key-slot (dérivation) ; clé 2 : les mêmes deux dialogues, après
    avoir débranché la première : Orion affiche alors « Débrancher la clé précédente.
    Brancher la nouvelle clé (2 sur 2), pour l’enregistrer dans le coffre. » Un nombre différent est
    une anomalie à consigner. Le coffre est écrit et le relais public à côté
    (`astra-domain.json`) ; le panneau liste deux clés. L'écran de fin montre
    l'empreinte du coffre et celle de `CA-PQ`, groupées par quatre, le rappel
    « Sauvegardez le coffre » et les étapes suivantes (déploiement, amorçage par « Amorcer la gateway… » (*Domaine*), « Finaliser le domaine »).
16. « Ajouter une clé » (libellé, rôle) avec la troisième YubiKey : **3 dialogues**
    attendus (une clé déjà enrôlée ouvre le coffre ; la nouvelle s'enregistre
    puis dérive son secret). Sans troisième clé, ajouter une seconde fois une
    des deux clés existantes doit être refusé. Le compteur « n sur 8 emplacements
    utilisés » monte.
17. « Renommer » une clé : le champ s'édite en place, Entrée enregistre, Échap
    annule. Aucun toucher n'est demandé.
18. « Marquer perdue » sur une clé : refusé tant que le relais ne nomme pas la
    gateway (« La gateway n’est pas encore dans le relais. ») ; sinon un toucher,
    la clé passe à « perdue » et le document de credentials est réémis. Puis
    « Réactiver » : retour à l'état actif. Une clé « révoquée » s'affiche
    « révoquée » et n'offre plus ce geste.
19. « Retirer » : la confirmation rappelle que le retrait est définitif,
    qu'une sauvegarde antérieure du coffre reste ouvrable par cette clé, et
    demande de présenter une autre clé que celle visée. D'abord **présenter la
    clé visée** : elle est hors de la liste que Windows demande, donc le dialogue
    ne l'accepte pas (sans lui demander son PIN : à constater) et la cérémonie
    s'arrête sur « Aucune clé n’a répondu, ou le geste a été refusé. » ; rien
    n'est écrit. Recommencer avec une autre clé : **1 dialogue**, le retrait
    réussit. Avec deux clés restantes, « Retirer » est grisé (« Le coffre doit
    garder au moins deux clés. »).
20. **Emplacement introuvable** : placer un coffre d'essai sur un support amovible,
    le choisir par « Changer… », puis débrancher le support et rouvrir le
    panneau. Attendu : « Emplacement introuvable », sans formulaire de création
    (pas de second coffre créé par erreur) ; rebrancher rétablit l'état.
21. **Finaliser**, sur le coffre d'essai. La gateway connectée a sa feuille sous
    le `CA-PQ` du domaine réel, pas sous celui du coffre d'essai : « Domaine »,
    « Reprendre la gateway connectée » doit donc **échouer** sur « la feuille de
    la gateway ne vérifie pas sous le CA-PQ du domaine : … », relais inchangé
    (sans profil connecté : « Connectez d'abord le profil de la gateway… »). La
    reprise réussie ne se constate que sur le coffre du domaine réel, en
    réparation d'un relais qui a perdu l'identité. Ce qui se joue ici :
    « Modifier », saisir la clé WireGuard et le nom de service de la gateway
    (puis les autres valeurs) ; « Enregistrer » ouvre la confirmation
    « Enregistrer dans le relais », qui montre « avant → après » (« Confirmer »
    écrit, « Annuler » abandonne). Puis « Finaliser le domaine » : un toucher,
    `CA-TLS` du domaine d'essai émise (`ca-tls.pem` à enregistrer, à ne déployer
    nulle part) et document de credentials écrit à côté du coffre d'essai. Une
    fois le domaine complet (`CA-TLS` et credentials en place), le bouton
    « Finaliser le domaine » disparaît.
22. **Retour** : « Emplacement par défaut » rend l'emplacement habituel
    (`%APPDATA%\astra\`) ; le coffre d'essai reste intact dans son dossier.

À vérifier aussi : un coffre existant à l'emplacement choisi refuse la création
(« Un coffre existe déjà à cet emplacement… ») ; un nom de domaine dont le
dernier label est numérique est refusé ; l'annulation du sélecteur de fichier ne
change rien ; le sélecteur ne s'ouvre qu'une fois à la fois. Sur un poste neuf
(`%APPDATA%\astra\` absent), l'emplacement par défaut propose « Créer un
domaine », jamais « Emplacement introuvable », et le dossier est créé ; un réglage
`%APPDATA%\helios\orion-operator.json` rendu illisible s'affiche en erreur avec
« Changer… » et « Emplacement par défaut », qui en sortent ; après « Changer… »,
le support du coffre choisi s'éjecte encore (Orion n'y garde pas son dossier
courant).

**D. F14 lot 6a : amorcer la gateway**

Rien de ce qui suit n'a été constaté sous Windows : les deux ouvertures du coffre
passent par WebAuthn et le sélecteur de fichier est une boîte Windows ; tout cela
est **non vérifié sous WSL2 et à jouer sur Windows**. Jouer le parcours sur un
**coffre d'essai** (onglet *Astra*, « Coffre et clés », « Changer… »), jamais sur
le coffre du domaine réel, avec deux YubiKey et un fichier de demande
d'amorçage de gateway (`gateway-bootstrap-request.json`, rapatrié par
`deploy.sh` ou copié d'une gateway d'essai).

23. Onglet *Astra*, « Domaine », sur un coffre d'essai à deux clés actives et
    domaine neuf : « Amorcer la gateway… » est le bouton principal, « Finaliser le
    domaine » grisé avec « Amorcer d’abord la gateway (« Amorcer la gateway… »). ».
    Choisir la demande valide. Orion montre le manifeste (coffre, gateway, identité
    WireGuard, demande, époque `1`, validité de la feuille, approbations « deux
    clés distinctes », émettre la CA-TLS, signer le document de credentials). Avec
    moins de deux clés actives, le bouton est grisé : « Il faut deux clés actives
    pour amorcer la gateway. »
24. « Amorcer avec les deux clés » : **2 dialogues Windows attendus**, un par
    ouverture du coffre. Orion affiche « Brancher une clé du coffre (1 sur 2), pour
    ouvrir le coffre. », puis « Débrancher la clé précédente. Brancher une autre clé
    du coffre (2 sur 2), pour approuver l’amorçage. » Un nombre différent est une
    anomalie à consigner.
25. À la fin : « Enregistrer gateway-bootstrap-certificate.json », avec
    « empreinte : … » sous le bouton, et « Enregistrer ca-tls.pem » (domaine neuf),
    et « Portez la feuille sur la gateway… ». Enregistrer les deux fichiers : la feuille est aussi écrite à côté
    du coffre, sous ce nom. Le relais nomme maintenant la gateway ; le document de
    credentials est à côté du coffre ; « Finaliser le domaine » n'est plus proposé.
26. **Demande altérée** : modifier un caractère de la demande, la choisir.
    Attendu : « Ce fichier n’est pas une demande d’amorçage de gateway valide, ou sa
    signature ne se vérifie pas. Rien n’a été signé. », **avant toute clé** (aucun
    dialogue Windows).
27. **Même clé deux fois** : refaire le geste en présentant la même YubiKey aux deux
    ouvertures. Attendu : refus (clé répétée), rien d'écrit.
28. **Demande d'une autre gateway** : sur le coffre amorcé, choisir la demande d'une
    gateway différente. Attendu : « Le domaine nomme déjà une autre gateway : en
    changer est une transition de gateway. Rien n’a été écrit. », sans clé.
29. **Second amorçage** (même gateway, domaine complet) : le bouton reste
    disponible ; le manifeste n'annonce ni CA-TLS ni document de credentials ; deux
    dialogues ; seule la feuille est réécrite.

**E. Lot 4 : approbations dans Orion**

Rien de ce qui suit n'a été constaté sous Windows : le dialogue WebAuthn rattaché
à la fenêtre d'Orion, la récupération depuis un second poste et la délégation
suivie du redémarrage d'Astra sont **non vérifiables sous WSL2 et à jouer sur
Windows**. Tout est **à valider en recette**. Prérequis : un domaine d'essai avec
Astra déployé sur une gateway d'essai (jamais le domaine réel), un poste client
Orion connecté, un second poste Orion pour l'opérateur, et au moins une YubiKey
enrôlée dans le coffre d'essai.

30. **Renouvellement approuvé depuis *Certificats*.** Sur le poste client, ouvrir
    *Certificats* : « Renouveler maintenant ». Attendu : la demande s'affiche
    d'elle-même (pair, génération, empreinte, expiration, nombre de clés
    éligibles), sans bouton « Lire la demande d'approbation », sans compagnon
    lancé, sans ligne de commande ni champ PIN. Brancher la clé, « Approuver avec
    la clé » : le dialogue Windows s'ouvre **au-dessus de la fenêtre d'Orion**
    (et non derrière, ni dans une autre session). Le PIN est demandé par ce
    dialogue seulement. Le poste committe et la génération avance.
31. **Échec puis nouvel essai.** Relancer un renouvellement, puis : présenter une
    clé absente, annuler le dialogue, saisir un faux PIN. Attendu à chaque fois :
    un refus lisible, la demande reste affichée, « Approuver avec la clé » redevient
    actif et « Relire la demande » est proposé à côté ; réessayer est un clic, et
    la relecture n'est nécessaire que si l'essai est refusé (demande consommée
    ou expirée). Laisser ensuite la demande expirer et relire. Couper le tunnel entre l'assertion et le dépôt : le dépôt
    échoue, la demande est consommée, l'opérateur la relit (comportement à
    consigner).
32. **Récupération approuvée depuis un second poste.** Sur le poste client, laisser
    sa feuille expirer, puis « Récupérer le certificat expiré » : l'identifiant
    d'opération s'affiche avec « Sur le poste de l'opérateur : Astra ›
    Approbations › « Approuver une récupération »… », **aucune commande
    `astra-signer`**. Sur le second poste (celui de l'opérateur), onglet *Astra* ›
    *Approbations* › « Approuver une récupération » : saisir l'identifiant
    (espaces de bord et majuscules acceptés ; « Ouvrir la cérémonie » reste grisé
    sur une valeur qui n'a pas 32 caractères hexadécimaux), puis un toucher.
    Attendu : « Récupération approuvée. Le poste concerné reprend de son côté. »,
    **sans** finalisation locale sur le poste de l'opérateur. Relancer ensuite
    « Récupérer le certificat expiré » sur le poste client : il installe sa
    nouvelle génération. Un identifiant inconnu ou expiré : refus sans toucher.
    Variante : ouvrir la récupération depuis *Certificats* du poste de
    l'opérateur lui-même (« Approuver ici avec la clé ») : cette fois la
    finalisation locale s'enchaîne. Recharger l'IHM en pleine cérémonie fait
    perdre ce lien : la finalisation ne s'enchaîne pas (échec fermé).
33. **Délégation en campagne, puis redémarrage d'Astra.** Sur la gateway d'essai,
    `astra issuer request --reason … --requested-by …` (conserver la demande et
    l'identifiant d'opération). Sur le poste de l'opérateur, *Approbations* : la
    campagne `issuer_delegation` est ouvrable (les autres portées d'ancre, de
    révocation, de gateway et d'amorçage restent « pas encore disponible »).
    « Ouvrir la cérémonie » demande le fichier de demande. Attendu : manifeste
    complet (domaine, époque, validité, durée de leaf, empreintes de la clé PQ et
    du `SubjectPublicKeyInfo`, campagne avec motif et demandeur), puis **une seule
    clé** : deux dialogues Windows, et une autre clé présentée au second est
    refusée (`KeyDeclined`). Fin : « Délégation enregistrée par Astra. Redémarrer
    Astra pour qu'il émette sous elle. » Redémarrer Astra et constater qu'il émet
    sous la nouvelle délégation. *(Texte du lot 4 ; depuis le lot 5b, Astra
    adopte la délégation sans redémarrage et le message n'existe plus : voir
    l'étape 49.)* Refus à constater **sans aucun dialogue** : une
    demande modifiée (« La campagne ne nomme pas cette demande… »), un fichier
    illisible, une CA-TLS expirée ou proche de l'expiration (« La CA-TLS du
    domaine expire avant la fin de cette délégation… »). Le refus d'une campagne d'une
    autre famille n'est pas atteignable depuis l'IHM : il est couvert par les
    tests Rust.
34. **Délégation hors campagne, domaine sans origine.** Sur un coffre d'essai dont
    le relais ne nomme aucune origine Astra : le bloc « Signer une délégation sans
    campagne… » est offert, avec l'avertissement « Rien ne rattache ce fichier à
    Astra : il vaut ce que vaut son transport. » avant le choix du fichier. La
    cérémonie ne dépose rien et remet `issuer-authorization.json`, avec la
    consigne `astra issuer install --authorization <fichier>` à jouer sur l'hôte
    d'Astra. Sur un domaine dont le relais **nomme** une origine, le bloc dit
    qu'une délégation passe par une campagne et ne propose pas le bouton.

**F. Lot 5a : la porte unique d'Astra**

Rien de ce qui suit n'a été constaté sur une vraie gateway : le socket local
dans le conteneur, le verrou du volume entre deux conteneurs, le relais du
tunnel par le veth et l'approbation dans Orion sont **non vérifiables sous
WSL2**, où seuls les tests Rust les exercent (`crates/astra/tests/cli.rs`,
`crates/astra/src/door/tests.rs`, `crates/helios-api/src/security_tests.rs`).
Tout est **à valider en recette**. Prérequis : la gateway et le domaine d'essai
de « E », Astra déployé par `deploy.sh` (donc `ASTRA_GATEWAY_CHANNEL` et
`ASTRA_PRIVATE_BIND` renseignés), un poste opérateur Orion pair
**administrateur** du tunnel, un second pair **non administrateur**, et un
client admis à révoquer. Sur la gateway, depuis `~/astra-build`, on note :

```sh
astra_exec='sudo docker compose -f deploy/astra/compose.yaml
  --env-file /var/lib/helios/astra-compose.env exec -T astra /usr/local/bin/astra'
```

35. **Console, service en marche puis arrêté.** `$astra_exec campaign open
    --scope fleet-leafs --reason "recette 5a" --requested-by "prénom.nom"`.
    Attendu : l'identifiant d'opération sur la sortie standard, l'empreinte et
    le bloc
    « approuver dans Orion : Astra › Approbations », avec l'autorité et l'opération, sur l'erreur standard. La même commande une seconde fois, tant que la première
    attend : refus « une opération de la même famille attend déjà l'opérateur
    (…) », rien d'ouvert. Puis `sudo docker compose … stop astra` : le journal
    dit « Astra's door closed » et `operator.sock` disparaît du volume. Lancer
    alors la même commande dans un conteneur jetable monté sur le volume
    (`sudo docker run --rm --network none -v <volume>:/var/lib/astra
    helios/astra:latest campaign open …`, le nom du volume se lit par `docker
    inspect` sur le conteneur arrêté). Attendu : « le service Astra ne tourne
    pas : rien n'a été ouvert », code de sortie non nul, aucun fichier nouveau
    dans le volume. Variante : pendant qu'Astra tourne, un second `astra run`
    dans un conteneur jetable sur le même volume refuse de démarrer (« un autre
    processus tient /var/lib/astra : rien n'a démarré »). Redémarrer Astra.
36. **Ouverture par le tunnel, approuvée dans Orion.** Depuis le poste
    administrateur, tunnel monté :
    `curl --fail --request POST --header 'Content-Type: application/json'
    --data '{"action":"fleet_leafs","reason":"recette 5a","requested_by":"prénom.nom"}'
    http://<VIP de la gateway>:8080/api/certificates/operator/campaigns`.
    Attendu : `200` et un JSON avec `operation_id`, `campaign_fingerprint`,
    `scope` `fleet_leafs`, `target_count`, `expires_at`, sans aucun jeton.
    Dans Orion, onglet *Astra* › *Approbations* : la campagne apparaît, avec la
    même empreinte, et s'approuve par le chemin du lot 4. Une seconde
    ouverture identique pendant que la première attend : `403`, sans détail ;
    le journal d'Astra porte la phrase « une opération de la même famille
    attend déjà l'opérateur ».
37. **Pair non administrateur.** La même requête depuis le second pair.
    Attendu : `403`, sans détail ; le refus figure au journal de `heliosd`, et
    **rien** n'apparaît au journal d'Astra (la gateway refuse avant tout
    relais). Une requête portant un en-tête `Origin` différent de l'hôte, depuis
    le poste administrateur : `403` également.
38. **Révocation d'un client par le tunnel.** Depuis le poste administrateur,
    même requête avec `"action":"client_revocation","peer":"<clé WireGuard du
    client>"`. Attendu : `operation_id` et `revocation_expiries` dont
    `pq_not_after` et `tls_not_after` valent l'échéance de la génération
    active du client. Sur le poste opérateur, approuver la révocation dans
    Orion (*Approbations* pour une campagne ouverte à la console), sans rien retaper. Attendu : la révocation aboutit
    et le client est révoqué (écran *Certificats* de la gateway). Une révocation du **même** client rouverte pendant que la
    première attend : refusée ; celle d'un **autre** client : acceptée.
    Variantes : `"action":"gateway_identity"` ou une `peer` sur
    `fleet_leafs` : `400`, rien de relayé à la porte.
39. **Le demandeur porte le pair.** Dans *Approbations* (ou par `curl
    http://<VIP de la gateway>:8080/api/certificates/operator/pending`), la
    campagne de l'étape 36 affiche `requested_by` sous la forme
    `prénom.nom — pair wireguard:<clé publique du poste administrateur>`. Celle
    de l'étape 35, ouverte par la console, affiche le texte tel quel.
40. **Une écriture visible sans redémarrage.** Sur un domaine d'essai amorcé
    **sans** `--ca-tls-fingerprint` : `$astra_exec pin-ca-tls --fingerprint
    <sha256 de ca-tls.pem>`, service en marche. Puis, sans redémarrer Astra,
    `$astra_exec campaign open --scope trust-authorities --reason …
    --requested-by …`. Attendu : la campagne vise **deux** cibles, CA-PQ et
    CA-TLS (`target_count` `2` dans `pending`, deux lignes dans le manifeste
    d'Orion). Variante, chemin de `deploy.sh` : service arrêté, `pin-ca-tls`
    dans un conteneur jetable écrit localement et réussit ; `astra status`,
    service arrêté, lit le registre sans le modifier (la date de modification
    de `registry.json` ne bouge pas).

**G. Lot 5b : les rotations dans Orion**

Rien de ce qui suit ne se valide sous WSL2 : la cérémonie touche de vraies clés,
le tunnel monte vers une vraie gateway et Astra tourne dans son conteneur. Les
tests Rust et Vitest couvrent la logique ; **la cible et Windows sont requis**
pour la recette. Les étapes marquées **[cible seulement]** dépendent de ce que
WSL2 ne reproduit pas : dialogue WebAuthn de Windows, lecture HID de la clé,
`flock` du volume d'Astra entre deux conteneurs, coupure réelle du tunnel. Le 5a
(« F ») n'a pas encore été joué sur cible : le jouer d'abord. Prérequis : la
gateway et le domaine d'essai de « E » et « F », un poste Orion pair
**administrateur** du tunnel, **deux clés de sécurité distinctes** enregistrées
dans le coffre, Astra déployé avec son canal privé, et le `astra_exec` de « F ».
Chaque étape : action, puis état attendu. Onglet *Astra* › *Rotations*.

41. **Liste et prérequis.** Ouvrir l'onglet. Attendu : les lignes dans l'ordre
    Terminer, Reprendre (si besoin), Renouveler les postes, Remplacer la CA-PQ,
    Remplacer la CA TLS, Renouveler la délégation ; une ligne « À faire » passe en
    tête. Tunnel coupé : « Tunnel connecté » rouge et aucune ouverture possible ;
    poste non administrateur : « Administrateur du tunnel » rouge ; service Astra
    arrêté : « Service Astra » rouge (« Démarrer Astra »). « Vérifier » rejoue
    tout. Aucune campagne n'apparaît dans `pending` tant qu'une ligne est rouge.
42. **Renouveler les postes.** « Renouveler » › « Approuver ». Attendu : la
    campagne s'ouvre à ce clic (et non avant), le manifeste vérifié s'affiche, un
    toucher par clé de la campagne ; les postes couverts qui envoient leur demande
    dans les 300 s sont renouvelés sans rien redemander. Un second clic ne rouvre
    pas une deuxième opération (`AlreadyOpen` repris).
43. **Partir d'une gateway sans copie du coffre.** Ouvrir « Remplacer la CA-PQ »
    (le prérequis n'existe que sur les lignes de CA et de délégation). Retirer
    `authority-vault.json` du volume d'Astra et redémarrer Astra (essai jetable).
    Attendu : prérequis « Copie du coffre » rouge, « Absente » ; « Envoyer » le
    passe au vert sans clé ni redémarrage, et l'empreinte relue est celle du coffre
    local. Un coffre ancien donne « Ancienne ». **[cible seulement]** (volume réel).
44. **Remplacer la CA-PQ, de bout en bout.** « Remplacer la CA-PQ ». Attendu :
    « Clé 1 » à « À valider » puis « ✓ Validée » avec son libellé ; « Clé 2 » de même ;
    « Approuver » ouvre la campagne ; quatre touchers au total (la clé 1 revient
    après la clé 2) ; l'empreinte de l'ancre **entrante** s'affiche juste après la
    signature, puis sur la ligne pendant tout le recouvrement. Suivi : signée,
    déposée, installée sur la gateway, copie du coffre envoyée. **[cible
    seulement]** (clés réelles, WebAuthn).
45. **Clé répétée, clé hors du coffre.** À l'étape de validation, toucher deux
    fois la même clé : refus « Même clé que la clé 1 ». Une clé non enregistrée :
    refus « Clé absente du coffre ». Une clé marquée perdue : refus « Clé
    marquée perdue ou révoquée ». Dans les trois cas on peut réessayer, et rien
    n'est ouvert. **[cible seulement]** (clés réelles).
46. **Recouvrement CA-PQ : gestes désactivés.** Pendant le recouvrement de
    l'étape 44. Attendu : « Renouveler les postes », chaque lancement de
    *Approbations*, la récupération et « Renouveler la délégation » sont
    désactivés, la raison affichée (« Recouvrement CA-PQ en cours » ; sur la
    délégation, « Le coffre a une époque d'avance », qui passe en premier) ; les deux
    « Remplacer » aussi (une seule rotation de CA à la fois). Le renouvellement
    d'une feuille cliente par le moteur d'Orion (« Renouveler maintenant » sur un
    poste) reste à constater : attendu qu'il aboutisse, **non exercé côté Astra**.
47. **Remplacer la CA TLS.** Même déroulé qu'à l'étape 44 (durée de validité par
    défaut 1825 jours, derrière « Modifier »). Attendu : la ligne affiche la fin
    de recouvrement ; la route `client-tls-ca-transition` de la gateway accepte
    l'objet ; un second essai identique répond `already_present` sans effet.
48. **Terminer la rotation CA TLS.** À `not_after` (réduire le recouvrement pour
    l'essai), ouvrir l'onglet. Attendu : « Terminer » en tête, « À faire » ; un
    toucher d'une clé ; la rotation se referme, le coffre émet sous la nouvelle
    époque. Rouvrir l'onglet : la ligne a disparu. Variante, horloge du poste en
    retard sur la gateway : « Terminer » trop tôt répond « Recouvrement jusqu'au
    … . Rien n'a été modifié. ». Astra arrêté, « Terminer » reste possible
    (seuls le tunnel et le coffre sont demandés).
49. **Renouveler la délégation, puis un poste.** Après une rotation (CA-PQ à
    `not_after`, CA TLS après « Terminer »), la ligne passe « À faire » ; pendant
    un recouvrement elle est désactivée (« Le coffre a une époque d'avance »).
    « Renouveler » : une seule clé. Attendu : aucune étape fichier, Astra adopte
    **sans redémarrage** (journal : « delegation adopted »). Puis renouveler un
    poste : la feuille est émise sous la nouvelle délégation.
50. **Couper Orion à chaque étape.** Rotation CA-PQ ; fermer Orion de force
    (a) après la signature avant le dépôt, (b) après le dépôt, (c) après
    l'application locale, (d) après l'installation sur la gateway. Rouvrir Orion,
    tunnel monté. Attendu : la reprise est **automatique et sans clé**, la ligne
    « Reprendre » (ou le badge) montre la date limite d'installation tant que la
    gateway n'a pas la transition ; aucune clé n'est redemandée, la rotation va au
    bout, le coffre en place n'a bougé qu'après l'acceptation d'Astra.
51. **Coupure du tunnel pendant le dépôt, puis à l'installation.** Couper le
    tunnel (a) pendant le dépôt, (b) pendant l'installation sur la gateway.
    Attendu : un message d'échec sans perte ; à la remontée du tunnel la reprise
    rejoue le même dépôt (résultat identique traité comme le même par Astra) ou
    l'installation (`already_present` au rejeu). **[cible seulement]**.
52. **Campagne expirée, journal non accepté.** Signer, couper Orion avant le
    dépôt, attendre plus de 300 s (ou redémarrer Astra, qui perd l'opération).
    Rouvrir, tunnel monté, moins de 40 s après l'expiration : « Campagne à peine
    close. Rotation conservée : reprendre après … », rien d'effacé. Plus tard :
    Astra ne tient pas la transition, le journal
    est effacé, le coffre n'a pas bougé, l'écran dit « Rotation expirée.
    Recommencer » ; refaire les quatre touchers. Variante : Astra tient une
    **autre** transition : refus (conflit de domaine), rien n'est effacé.
53. **Reprise avec un profil sur la gateway d'un autre domaine.** Rotation
    interrompue du domaine A, puis connecter le profil du domaine B. Attendu :
    aucune reprise automatique ni manuelle (la clé WireGuard de la gateway du relais
    n'est pas celle du pair connecté) ; rien n'est effacé ; reconnecter le profil
    de A reprend seule.
54. **Reprise derrière l'écran de l'opérateur.** Pendant sa propre rotation, couper
    le tunnel : l'écran se termine en échec. Remonter le tunnel. Attendu : la
    reprise attend la fermeture de cet écran ; un clic pour fermer cet écran, sans clé,
    la lance une fois.
55. **Délai dépassé (limite connue, après `not_after`).** Rotation signée avec
    1 jour de préparation et 1 jour de recouvrement, ne pas installer, attendre
    `not_after`. Attendu, tunnel coupé : avertissement « Délai d’installation
    passé : à vérifier à la connexion », rien de bloquant. Tunnel monté, la reprise
    lit la gateway : état bloquant « Délai dépassé le `not_after`. Intervention
    manuelle requise. » ; aucune réparation proposée, rien effacé. Une installation
    avant `not_after` passe : voir « R. F14-a ». `ROADMAP.md`, F14-a.
56. **Gateway plus ancienne.** Contre une gateway sans les nouveaux champs :
    attendu un message qui demande la mise à jour de la gateway (et, pour la CA TLS,
    rappelle le cas d'une gateway sans CA TLS), journal conservé, jamais « Délai
    dépassé » ; le même journal reprend après la mise à jour.
57. **Expiration d'inactivité à l'étape des clés.** Valider la clé 1, ne rien
    faire cinq minutes. Attendu : les ouvertures gardées en mémoire sont
    effacées, la validation est à refaire, aucune campagne n'a été ouverte.
58. **Retrait d'une clé pendant qu'un coffre scellé attend.** Rotation en pause
    après l'acceptation (coffre suivant scellé dans le journal, non appliqué). Dans
    *Coffre*, marquer perdue, retirer ou renommer une clé. Attendu : refus tant que
    le coffre scellé attend d'écraser celui en place ; hors cet état (journal
    appliqué), le geste passe. Une clé volée reste révocable au « Délai dépassé »
    (étape 55, après `not_after`).
59. **Copie du coffre pendant une opération ouverte (409).** Ouvrir une rotation de
    CA et laisser la campagne attendre l'opérateur (elle nomme le coffre). Depuis
    un autre poste administrateur, `curl --request POST … /api/certificates/operator/vault-copy`
    avec un coffre **différent** du domaine. Attendu : `409`, rien d'écrit, le
    téléchargement de la campagne en cours reste possible. Le même corps une fois
    la campagne expirée (300 s) : `200`. Un coffre **identique** passe pendant la
    campagne. Un coffre d'un autre domaine : `403`. Plus de 128 Kio : `413`.
60. **Copie du coffre par un administrateur du tunnel (limite).** Remplacer la copie
    par un autre coffre du même domaine. Attendu : acceptée, la copie précédente
    est gardée à côté, l'empreinte et l'opérateur sont au journal d'Astra ; elle
    ne peut ni ouvrir le coffre ni signer. `ROADMAP.md`, F14-f.
61. **Ancien enregistrement `astra-signer`, adopté puis terminé.** **[cible]** (fichier
    laissé par l'ancien `astra-signer`, retiré au lot 7). Remettre en place un
    `astra-prepared.json` (rotation CA TLS) ou un journal `rotate-ca-pq` (historique),
    laissé avant la fin, puis ouvrir Orion. Attendu :
    la ligne « Reprendre » apparaît sans clé ; un journal CA-PQ ancien lit **d'abord
    Astra** : s'il tient l'ancre du journal, la rotation continue ; sinon conflit de
    domaine et rien ne bouge. Après adoption l'enregistrement n'est plus rejoué à
    chaque montée de tunnel. La rotation va au bout, sans clé redemandée.
62. **Windows, WebAuthn, HID, `flock`.** **[cible seulement]** Contrôler sur
    Windows : le dialogue de clé s'ouvre au-dessus d'Orion, sans champ PIN ;
    avec une clé HID sous Linux le champ PIN reste et n'atteint jamais le moteur ;
    deux `astra run` sur un même volume : le second refuse (`flock`). Une clé
    débranchée en plein dialogue : aucune limite de temps (limite connue, seul un
    redémarrage d'Orion y met fin, `ROADMAP.md` F14-d).
63. **Sans `astra-signer`.** Le recours en ligne de commande est retiré au lot 7 : la
    rotation de « G » se joue entièrement dans Orion. Attendu : aucune commande
    `astra-signer` n'est lancée pendant tout « G », et l'enregistrement de l'étape 61
    est repris par Orion.
64. **Marquer une clé perdue atteint Astra.** Hors recouvrement, tunnel monté,
    *Coffre et clés* : la ligne « Copie du coffre » du bloc *Astra* est verte ;
    noter le champ `credential_registry_epoch` de la route `operator/status`
    d'Astra. « Marquer perdue » sur la clé 2, un toucher de la clé 1. Attendu :
    sous le geste, « Envoi de la copie du coffre à Astra… » puis « Copie du
    coffre et document de credentials envoyés à Astra » ; « Copie du coffre »
    reste verte et l'époque servie a monté, sans redémarrage d'Astra. Puis
    lancer une campagne de renouvellement et la faire approuver par la clé 2 :
    refusée par Astra. « Réactiver » la clé 2 : même envoi, la clé 2 approuve de
    nouveau. Aucun code PIN ni octet du coffre dans la console de la WebView ni
    au journal d'Orion. **[cible seulement]** (clés réelles).
65. **Changement de clé sans tunnel, puis renvoi.** Tunnel coupé, « Marquer
    perdue » (ou ajouter, ou retirer une clé). Attendu : « Copie non envoyée à
    Astra : … » avec « Réessayer l'envoi » ; le geste lui-même est fait.
    Remonter le tunnel : « Copie du coffre » est rouge (« Document ancien »
    après un marquage, « Ancienne » après un ajout ou un retrait) ; « Envoyer »
    ou « Réessayer l'envoi » la passe au vert, et l'étape 64 se vérifie de même.
66. **Changement de clé pendant une opération ouverte, puis pendant un
    recouvrement.** (a) Une campagne attend l'opérateur : ajouter ou retirer une
    clé (le coffre change). Attendu : « Copie retenue par une opération en cours
    · à renvoyer ensuite » ; après l'expiration de la campagne, « Envoyer » dans
    *Coffre et clés* passe. Un marquage, qui laisse le coffre identique, passe
    même pendant la campagne. (b) Pendant le recouvrement CA-PQ de l'étape 44 :
    « Marquer perdue ». Attendu : « Copie envoyée · document de credentials en
    attente (rotation en cours) », « Copie du coffre » verte pendant le
    recouvrement (limite connue : Astra admet encore la clé). Après
    `not_after` : « Document ancien », « Envoyer » porte le document, et la clé
    est refusée.

**H. Lot 5c : révoquer un poste depuis Orion**

Les tests Rust et Vitest couvrent la logique (`apps/orion/src/views/astra/peerRows.test.ts`,
`PeersPanel.test.tsx`, `crates/astra/src/door/tests/overlap_revocation.rs`). Les
étapes marquées **[cible]** dépendent de ce que WSL2 ne reproduit pas : vraies clés
de sécurité, Windows, gateway cible, et `helios peer revoke` joint par le lien
Tailscale. Prérequis : le domaine d'essai de « G », un poste Orion pair
**administrateur** du tunnel, deux clés enregistrées dans le coffre, Astra déployé
avec son canal privé. Onglet *Astra* › *Postes*. Chaque étape : action, puis état
attendu.

67. **Liste et états.** Ouvrir l'onglet. Attendu : une ligne par poste du domaine,
    avec son état et son échéance. Le poste où tourne Orion porte « Ce poste »,
    sans bouton, avec « Se coupe sur la gateway : helios peer revoke `<nom>`. ». Un
    poste révoqué est grisé. ↻ relit l'onglet.
68. **Nom qui ne désigne pas la clé.** Sur un poste dont le nom ne désigne pas sa clé
    à la gateway (essai : un poste renommé à la gateway), « Révoquer » puis
    confirmer. Attendu : « Ce nom ne désigne pas ce poste sur la gateway. Rien n'a
    été coupé. » ; le poste reste admis.
69. **Révocation d'un poste client.** « Révoquer » sur PORTABLE, motif « Plus
    utilisé », confirmer. Attendu : le poste disparaît de l'admission (`/api/network`)
    avant tout toucher de clé ; un toucher par clé demandée, avec son libellé ;
    signature, dépôt ; la ligne passe « Révoqué ». **[cible]** (clés réelles).
70. **Astra arrêté après la coupure.** Arrêter Astra après la coupure, avant le
    dépôt. Attendu : « Astra injoignable. Le poste est coupé ; la révocation reste à
    signer. » ; la ligne « Coupé, révocation à signer » avec « Reprendre ». **[cible]**.
71. **Reprise sans clé.** Redémarrer Astra, puis « Reprendre ». Attendu : une
    décision déjà signée est déposée sans toucher de clé ; sinon une campagne
    s'ouvre et ses clés sont demandées. La ligne passe « Révoqué ». **[cible]** (clés réelles).
72. **Relais rejoué.** Le dépôt accepté, couper seulement le canal privé d'Astra vers la
    gateway (l'adresse `gateway_channel` ; l'accès d'Orion à `/api` reste ouvert).
    Attendu : le poste n'est plus admis, et la ligne passe « Révoqué, gateway pas encore
    informée ». Rétablir le canal. Au balayage suivant d'Astra (toutes les 60 s), la ligne
    passe « Révoqué » ; le journal d'Astra porte `peer sweep: a recorded revocation the
    gateway lacked is applied on it`. **[cible]** (veth, gateway cible).
73. **Auto-révocation refusée.** Sur le poste Orion : aucun bouton « Révoquer » sur
    sa ligne. Sur la gateway, par le lien Tailscale : `helios peer revoke <nom>`.
    Attendu : le poste est coupé ; sur un autre poste administrateur, sa ligne
    affiche « Coupé, révocation à signer ». **[cible]** (Tailscale, gateway cible).
74. **Révocation pendant un recouvrement CA-PQ.** Pendant le recouvrement de l'étape
    44 de « G », révoquer PORTABLE. Attendu : la coupure se fait, puis la signature
    sous la clé sortante ; Astra accepte, et la ligne passe « Révoqué ». « Reprendre »
    reste disponible pendant le recouvrement. **[cible]** (clés réelles).
75. **Recours refusé pendant un recouvrement.** Sur le poste de l'opérateur,
    révoquer depuis Orion (*Postes*, « Révoquer ») pendant le même recouvrement.
    Attendu : la signature passe sous la clé sortante, sans recours en ligne de commande. **[cible]**
    (coffre et clés réelles).
76. **Marge d'une heure.** Avec une horloge d'essai, ouvrir une révocation à moins
    d'une heure de `not_after` de la clé sortante. Attendu : la coupure se fait, la
    signature est refusée, « Révocation possible après … » avec la date et l'heure.
    Une rotation dont l'ancre n'est pas détenue par ce coffre refuse avec « Astra vérifie
    sous une ancre que ce coffre ne détient pas ». **[cible]** (clés réelles).
77. **Avertissement avant « Remplacer la CA-PQ ».** Pendant un recouvrement, « Renouveler
    les postes » est désactivé, avec « Recouvrement CA-PQ en cours ». Ouvrir « Remplacer
    la CA-PQ » avec un poste dont l'échéance tombe dans la fenêtre prévue : une ligne
    « `<nom>` expire le JJ/MM/AAAA, pendant le changement. » s'affiche, sans bloquer.
78. **Poste inconnu d'Astra.** Un poste admis à la gateway qu'Astra n'a jamais lu.
    Attendu : la révocation de ce poste aboutit, Astra l'ayant inscrit à l'ouverture.
    **[cible]** (gateway cible).

**I. Lot 6b : l'identité de la gateway depuis Orion**

Les tests Rust et Vitest couvrent la logique (`apps/orion/src/views/astra/gatewayRows.test.ts`,
`GatewayIdentityBlock.test.tsx`, `apps/orion/src-tauri/src/operator/ceremony/gateway/tests.rs`,
`crates/astra/src/door/tests/gateway_identity_tunnel.rs`,
`crates/astra-operator/src/operations/gateway_revocation/tests.rs`). Les étapes
marquées **[cible]** demandent de vraies clés, une gateway cible ou le redémarrage
de `heliosd` : WSL2 ne les joue pas. Les autres ne touchent aucune clé et ne
redémarrent rien ; elles se jouent avec le tunnel monté vers une gateway et Astra
en marche. Prérequis : un poste Orion pair **administrateur** du tunnel, deux clés
enregistrées dans le coffre, Astra déployé avec son canal privé. Onglet *Astra* ›
*Rotations*, bloc « Identité de la gateway ». Chaque étape : action, puis état
attendu.

79. **Bloc, états et prérequis.** Ouvrir l'onglet. Attendu : le bloc « Identité de la
    gateway » est en tête, avec son état (« Échéance le … », ou « À faire » si une
    feuille expire dans moins de 30 jours) et les boutons de cet état. « Renouveler
    l'identité de la gateway » ouvre le panneau « Prérequis » : « Tunnel connecté »,
    « Administrateur du tunnel », « Service Astra », « Coffre présent », « Domaine
    concordant ». Aucune clé n'est demandée.
80. **Tunnel coupé.** Couper le tunnel, puis « Renouveler l'identité de la gateway ».
    Attendu : « Tunnel connecté » en rouge ; aucune case ni « Continuer ». Rétablir le
    tunnel.
81. **Options et termes.** Prérequis verts. Cocher « La clé de la gateway est perdue ».
    Attendu : « Aucune preuve de continuité. Réservé à une clé disparue. » ; « Continuer »
    reste désactivé tant que « Je confirme la perte de la clé » n'est pas coché. Attendu
    aussi : les champs « Préparation (jours) », « Recouvrement (jours) » et « Validité
    (jours) », valant 7, 7 et 365 jours.
    Décocher, sans cliquer « Continuer ».
82. **Renouvellement complet.** **[cible]** (clés réelles, gateway cible). Options
    décochées, « Continuer ». Attendu : la campagne s'ouvre à ce clic ; le manifeste
    s'affiche ; un « Approuver avec la clé » par clé demandée. À la fin, la ligne passe à
    « Bascule le JJ/MM/AAAA » et ne propose plus que « Révoquer la gateway ».
83. **Remplacement aussi de la feuille TLS.** **[cible]** (clés réelles, gateway cible).
    Même déroulé, avec « Remplacer aussi la feuille TLS ». Attendu : la feuille TLS
    candidate est vérifiée avant la première clé.
84. **Clé perdue.** **[cible]** (clés réelles, gateway cible). Cocher « La clé de la
    gateway est perdue » et « Je confirme la perte de la clé », puis « Continuer ».
    Attendu : la campagne porte le libellé « Récupération de la clé de la gateway ».
85. **Annulation avant publication.** **[cible]** (clés réelles, gateway cible). Ligne
    « Installée, publication à faire ». « Annuler », puis « Confirmer l’annulation ».
    Attendu : « L'époque reste consommée. » ; un toucher par clé ; la ligne revient à son
    état sans transition en attente. Refaire l'essai après une publication refusée par
    Astra, donc avec la décision de renouvellement encore en attente (installée, non
    publiée) : l'annulation s'ouvre et remplace cette décision.
86. **Pas d'annulation après publication.** **[cible]** (gateway cible). Sur la ligne
    « Bascule le … » : aucun bouton « Annuler ».
87. **Reprise sans clé.** **[cible]** (clés réelles, gateway cible). Fermer Orion après
    la signature, avant l'installation de la décision ; rouvrir. Attendu : « Décision à
    reprendre » ; « Reprendre » dépose, installe et publie sans toucher de clé, puis la
    ligne passe à « Bascule le … ». Fermée entre l'installation et la publication, la
    ligne lit « Installée, publication à faire » et « Reprendre » publie.
88. **Bornes du retour arrière.** **[cible]** (gateway cible). Pendant « Recouvrement
    jusqu'au … », « Revenir à l'ancienne identité ». Durée 0 : « Durée : de 1 à 168
    heures ». Motif vide, puis un motif de 201 caractères : « Motif : de 1 à 200
    caractères ». Aucun appel, aucune clé.
89. **Retour arrière.** **[cible]** (clés réelles, gateway cible). Durée 24 par défaut,
    motif renseigné, « Lancer le retour arrière », un toucher par clé. Attendu : la ligne
    affiche « Retour arrière jusqu'au … ».
90. **Redémarrage de heliosd.** **[cible]** (redémarrage de `heliosd`). Attendu : la
    ligne affiche « Redémarrer heliosd sur la gateway. » et « Détail technique : … ».
    Orion ne redémarre rien : redémarrer `heliosd` sur la gateway, puis ↻. Attendu : la
    phrase disparaît.
91. **Révocation avec remplaçant.** **[cible]** (clés réelles, gateway cible). « Révoquer
    la gateway », motif, « Avec remplaçant ». Attendu : « Deux séries de touches : le
    remplaçant, puis la révocation. » ; la première série porte le libellé « Identité de
    remplacement de la gateway, avant sa révocation » ; la seconde affiche
    « empreinte du remplaçant ».
92. **Révocation avec remplaçant refusée pendant une transition ou un recouvrement.**
    **[cible]** (gateway cible). Sur la ligne « Bascule le … » ou « Recouvrement jusqu'au
    … », « Révoquer la gateway », un motif. Attendu : « Avec remplaçant » est
    désactivé, avec « Une transition est en cours : le remplaçant n'est possible qu'après
    sa fin. » ; aucun des deux choix n'est présélectionné et rien n'est lancé ; « Sans
    remplaçant » garde sa seconde confirmation. Pendant un recouvrement `CA-PQ` (hors de
    ces deux lignes), « Avec remplaçant ». Attendu, avant toute clé : « le
    remplacement de la gateway est possible après le … » ou « … attend la fin du
    recouvrement de CA-PQ » ; et « La révocation sans remplaçant reste possible. ».
93. **Révocation sans remplaçant.** **[cible]** (clés réelles, gateway cible). « Sans
    remplaçant » ; la confirmation « La gateway ne servira plus. Le domaine devra être
    reconstruit. » ; cocher « Je confirme la révocation sans remplaçant », puis « Révoquer
    la gateway ». Attendu : une série de touches. Ensuite, la ligne affiche « Révoquée » avec
    « La gateway ne sert plus. Le domaine doit être reconstruit. » (étape 107).
94. **Révocation à signer.** **[cible]** (clés réelles, gateway cible). Fermer Orion après
    le dépôt du remplaçant, avant la seconde série ; rouvrir. Attendu : « Révocation à
    signer » avec « Le remplaçant est déposé ; la révocation reste à signer. Rien n'a été
    révoqué. » ; « Révoquer la gateway » et « Jeter la décision en attente » ; pas de
    « Reprendre ».
95. **Reprise sans clé après une réponse perdue.** **[cible]** (Astra arrêté, gateway
    cible). Campagne de révocation expirée sans réponse. « Reprendre ». Attendu : sans
    clé, le remplaçant est installé si la gateway a appliqué la révocation ; sinon la
    ligne passe « Révocation sans réponse » et le remplaçant ne se jette pas.
96. **Jeter un remplaçant seul.** **[cible]** (clés réelles, gateway cible). Dans
    « Révocation à signer » avec son remplaçant déposé, « Jeter la décision en attente »,
    puis la confirmation « La décision signée sera perdue. L'époque reste consommée. ».
    Attendu : aucune clé demandée ; la ligne revient à son état sans registre. Le
    remplaçant déjà déposé chez Astra n'est pas annulé : le journal d'Astra le montre
    encore.
97. **Jeter refusé tant qu'un travail reste.** **[cible]** (clés réelles, gateway cible).
    Une décision installée sur la gateway, non publiée (fermer Orion avant la
    publication, comme à l'étape 87). « Jeter la décision en attente », puis confirmer.
    Attendu : « la décision est installée sur la gateway mais pas encore publiée : la
    reprendre pour la publier. Rien n'a été jeté. » ; le registre est conservé ; « Reprendre »
    publie sans clé.
98. **Dépôt de la révocation refusé par Astra.** **[cible]** (Astra en refus, gateway
    cible ; la campagne est refusée par Astra, par exemple 409). Attendu : la ligne passe
    « Révocation à signer » avec « Le remplaçant est déposé ; la révocation reste à signer.
    Rien n'a été révoqué. ». « Révoquer la gateway » ouvre une nouvelle révocation ; sans
    remplaçant, le registre est effacé. Un dépôt sans réponse (429, 500, 503) ne fait
    rien perdre : « Reprendre » le redépose.
99. **Pas de « Tout renouveler » dans Orion.** Attendu : aucune ligne « Tout renouveler »
    dans l'onglet ; le plan se joue sur la console d'Astra (`astra chain open`, voir
    RENOUVELLEMENT-CERTIFICATS.md, §10).

**J. Lot 6c : suivis de l'identité de la gateway**

Les tests Rust et Vitest couvrent la logique (`apps/orion/src/views/astra/gatewayRows.test.ts`,
`GatewayIdentityBlock.test.tsx`, `OperatorCeremony.reuse.test.tsx`,
`apps/orion/src-tauri/src/operator/ceremony/gateway/tests.rs`,
`crates/astra-operator/src/operations/gateway_revocation/tests.rs`,
`crates/astra-operator/src/operations/gateway_identity/tests.rs`). Les étapes marquées
**[cible]** demandent de vraies clés, une gateway cible ou un refus réel d'Astra. Les
autres se jouent sans clé, avec le tunnel monté vers une gateway et Astra en marche. Mêmes
prérequis que la section I. Chaque étape : action, puis état attendu.

100. **Durées réglables, valeurs par défaut.** Ouvrir « Renouveler l'identité de la gateway ».
    Attendu : trois champs, « Préparation (jours) » à 7, « Recouvrement (jours) » à 7 et
    « Validité (jours) » à 365, avec « De 1 à 3650 jours. » sous les deux
    premiers champs et « De 1 à 825 jours. » sous la validité. Aucune clé n'est
    demandée.
101. **Durées hors bornes.** Mettre 0 dans « Préparation (jours) », puis « Continuer ».
    Attendu : « Préparation : de 1 à 3650 jours » ; aucune campagne ouverte (le journal
    d'Astra n'a rien de nouveau). Essayer aussi 826 dans « Validité (jours) »
    (« Validité : de 1 à 825 jours ») et 7,5 dans « Recouvrement (jours) » (même
    message que la préparation, avec son nom de champ). Remettre 7, 7 et 365.
102. **Durées réglées.** **[cible]** (clés réelles, gateway cible). Préparation 2,
    recouvrement 10, validité 30 ; « Continuer », un toucher par clé. Attendu : la ligne
    affiche « Bascule le JJ/MM/AAAA », à deux jours de la signature ; la fin du recouvrement
    tombe dix jours après l'activation.
103. **Demande reprise.** **[cible]** (gateway cible). Ouvrir un renouvellement avec des
    options données, puis l'annuler avant la première clé. Ouvrir à nouveau avec les mêmes
    options. Attendu : « Demande déjà préparée par la gateway pour cette époque : elle est
    reprise, sans nouvelle clé. », avant toute demande de clé.
104. **Demande reprise sur une révocation avec remplaçant.** **[cible]** (gateway cible).
    Même essai avec « Révoquer la gateway », motif, « Avec remplaçant », annulé avant la
    première clé puis relancé. Attendu : la même phrase, avant la première clé de la série du
    remplaçant.
105. **Gateway révoquée, remplaçant à installer.** **[cible]** (clés réelles, gateway cible).
    Fermer Orion après que la révocation a été acceptée par Astra, avant l'installation du
    remplaçant ; rouvrir. Attendu : « Révoquée, remplaçant à installer » ; seul « Reprendre »
    est proposé. « Reprendre » installe le remplaçant sans clé ; la ligne n'affiche plus
    « Révoquée ».
106. **Gateway révoquée, remplaçant attendu.** **[cible]** (gateway révoquée sans remplaçant
    dans le registre, par exemple une révocation faite en ligne de commande avec un
    remplaçant). Attendu : « Révoquée, remplaçant attendu » avec « Le remplaçant nommé par
    la révocation n'est pas sur ce poste. » ; aucun bouton « Renouveler », « Annuler »,
    « Revenir à l'ancienne identité » ni « Révoquer la gateway ». Sur la console web,
    « Révoquée » avec « remplaçant attendu ».
107. **Gateway révoquée, sans remplaçant.** **[cible]** (gateway cible, après l'étape 93).
    Attendu : « Révoquée » avec « La gateway ne sert plus. Le domaine doit être
    reconstruit. », sans bouton. Sur la console web (*Sécurité → Certificats*) : « Révoquée »
    avec « domaine à reconstruire ».
108. **Impasse A : abandon du registre.** **[cible]** (gateway révoquée avec un remplaçant
    différent de celui du registre, par exemple après une révocation faite en ligne de
    commande ; gateway cible). Attendu : la ligne affiche « Révoquée, remplaçant attendu »
    avec « Abandonner la décision ». Ouvrir ce geste : sans case cochée, le bouton est
    désactivé ; la confirmation dit « La révocation est appliquée ; le remplaçant ne sera
    jamais installé. La gateway ne servira plus et le domaine devra être reconstruit. ».
    Cocher « Je confirme l'abandon de la décision », puis confirmer. Attendu : le registre
    disparaît ; la ligne reste « Révoquée, remplaçant attendu », sans bouton.
109. **Impasse A : pas de « Reprendre ».** **[cible]** (même gateway qu'à l'étape 108, avant
    l'abandon). Attendu : la ligne ne propose que « Abandonner la décision ». La reprise, si
    elle est appelée par le tunnel, refuse avec « la gateway est révoquée mais n'attend pas ce
    remplaçant : il ne s'installera pas. « Abandonner la décision » retire le registre ; le
    domaine devra être reconstruit. » et le registre est conservé.
110. **Impasse B avant activation.** **[cible]** (Astra refusant la publication, gateway
    cible, avant `activation_at`). Attendu : la ligne affiche « Installée, publication à
    faire » et « La publication est refusée : annuler la transition. » ;
    boutons « Annuler » et « Reprendre », sans « Abandonner la décision ».
111. **Impasse B après activation.** **[cible]** (Astra refusant la publication, gateway dont
    l'horloge a atteint `activation_at`). Attendu : « Annuler », « Reprendre » et
    « Abandonner la décision » ; la confirmation de ce dernier dit « La transition reste
    installée sur la gateway, sans publication. La gateway garde son identité actuelle,
    mais ne peut en préparer aucune autre tant que celle-ci n'est pas annulée, ou la
    gateway révoquée sans remplaçant. ». Cocher la case, confirmer.
    Attendu : le registre disparaît, et la ligne propose « Annuler » et « Révoquer la
    gateway », sans remplaçant seulement : « Avec remplaçant »
    est désactivé, avec « Une transition est en cours : le remplaçant n'est possible qu'après sa
    fin. ». Cette révocation retire la transition installée (étape 93).
112. **Sonde sur refus tardif d'une révocation.** **[cible]** (Astra et gateway cibles ; une
    réponse de dépôt perdue, puis un refus d'Astra au second dépôt, 403 ou 409). « Reprendre ».
    Attendu, selon la vue de la gateway :
    - révoquée avec le remplaçant du registre : le remplaçant s'installe, sans clé ;
    - révoquée avec un autre remplaçant : la ligne passe à l'impasse A, avec « Abandonner la
      décision » (étape 108) ;
    - non révoquée : la ligne passe « Révocation sans réponse » ;
    - gateway injoignable : le registre est gardé, la ligne ne change pas.
113. **Jet ordinaire inchangé.** Sur une décision installée et non publiée (étape 97),
    « Jeter la décision en attente » reste refusé avec « Rien n'a été jeté. ». « Abandonner la
    décision » n'apparaît que sur une gateway révoquée avec un registre (étapes 106 et 108) et
    dans l'impasse B (étapes 110-111).

**K. F14-g : « Tout renouveler » depuis Orion**

Les tests Rust et Vitest couvrent la logique (`apps/orion/src/views/astra/chainRow.test.ts`,
`RenewAllBlock.test.tsx`, `crates/astra/src/door/tests.rs`, `crates/astra-operator/tests/tunnel.rs`,
`crates/helios-api/src/certificates/tests/operator_contract_tests.rs`). Les étapes marquées
**[cible]** demandent de vraies clés, une gateway cible ou un refus réel d'Astra. Les
autres se jouent avec Astra en marche et le tunnel monté, sans clé ; les commandes
`astra chain` se lancent dans le conteneur Astra. Mêmes prérequis que la section I, avec
deux clés dans le coffre pour les étapes **[cible]**. Onglet *Astra* › *Rotations*, bloc
« Tout renouveler », en tête. Chaque étape : action, puis état attendu.

114. **Sans plan, « Commencer » désactivé.** Couper le tunnel, puis ouvrir l'onglet.
    Attendu : « Tout renouveler », le texte « Quatre étapes, une cérémonie chacune :
    délégation de l'émetteur, CA TLS cliente, identité de la gateway, postes. CA-PQ n'en fait
    pas partie. Chaque cérémonie demande ses clés. », le champ « Motif » valant « Tout
    renouveler », et « Commencer » désactivé, avec la raison en clair au-dessus du bouton
    (« Tunnel connecté »). Rétablir le tunnel.
115. **Plan ouvert à la console, campagne non tenue par Orion.** Dans le conteneur Astra :
    `astra chain open --reason "essai F14-g" --requested-by "essai" --issuer-request-out
    demande.json`. Ouvrir l'onglet. Attendu : « Étape 1 sur 4 : Délégation de
    l'émetteur · opération ouverte jusqu’au … » avec « Campagne de l'étape perdue par Orion :
    rouvrir l'étape après … » ; seul « Abandonner le plan » est proposé.
116. **Abandon, puis « Commencer » bloqué.** Suite de 115 : « Abandonner le plan », lire
    « Ce qui est déjà approuvé garde son effet. », puis « Confirmer l'abandon du plan ».
    Attendu : « Tout renouveler » sans plan ; « Commencer » désactivé avec « Une opération
    Délégation de l'émetteur est déjà ouverte » jusqu'à l'échéance de la campagne d'essai,
    puis actif. `astra chain status` ne montre plus de plan.
117. **« Continuer » bloqué par un contrôle.** Refaire 115 sans abandonner, mais seulement
    après l'échéance de la campagne de délégation d'essai ouverte à l'étape 116 (l'abandon ne
    la ferme pas : tant qu'elle court, `astra chain open` est refusé), puis attendre
    l'échéance affichée. Attendu : « Étape 1 sur 4 : Délégation de l'émetteur · campagne
    close », avec « Continuer », « Rouvrir l'étape » et « Abandonner le plan ». « Continuer »
    ouvre le panneau de la CA TLS sous la ligne, qui affiche sa raison (par exemple « Deux clés
    enregistrées » si le coffre n'en compte pas deux) et aucun bouton d'ouverture. Aucun appel
    à Astra : `astra chain status` reste sur l'étape 1. Abandonner ensuite le plan pour
    nettoyer.
118. **Campagne expirée, puis « Rouvrir l'étape ».** **[cible]** (une clé pour la cérémonie).
    « Commencer » avec un motif, puis fermer la cérémonie sans approuver. Attendre l'échéance.
    Attendu : « campagne close », comme à l'étape 117. « Rouvrir l'étape » : la cérémonie
    `authorize_issuer` s'ouvre avec une nouvelle demande, qui porte une autre clé que celle de
    la campagne expirée (« nouvelle clé » : même époque d'émetteur). Approuver la délégation :
    la ligne reste sur « Étape 1 sur 4 » avec « campagne close », « Continuer » et « Rouvrir
    l'étape ». Le plan ne passe à l'étape 2 qu'au « Continuer ».
119. **« Rouvrir l'étape » refusé, effet visible.** **[cible]** (suite de 118). Sur l'étape 1
    approuvée et encore courante, cliquer « Rouvrir l'étape ». Attendu : « l'étape a pris effet :
    continuer le plan », affiché tel quel, avec « Relire plus tard ». Le plan ne change pas ;
    « Continuer » le fait avancer.
120. **Plan avancé à la console, puis clic dans Orion.** **[cible]** (une étape approuvée).
    Pendant qu'Orion affiche l'étape courante close, avancer le plan avec `astra chain next`
    dans le conteneur. Attendu : après relecture, la ligne affiche l'étape suivante. Un clic
    dont le plan a bougé entre la lecture et l'appel est refusé avec « le plan n'est plus sur
    cette étape : relire le plan ».
121. **Orion fermé pendant l'étape gateway.** **[cible]** (clés réelles, gateway cible). À
    l'étape 3, « Identité de la gateway », fermer Orion pendant sa cérémonie, après
    « Continuer ». Rouvrir Orion. Attendu : « Campagne de l'étape perdue par Orion : rouvrir l'étape après … » et
    seul « Abandonner le plan ». Après l'échéance : « Rouvrir l'étape » ouvre le bloc de la
    gateway (« Remplacer aussi la feuille TLS », durées, « Renouveler l'identité de la
    gateway ») ; la nouvelle campagne et sa cérémonie suivent.
122. **Étape du parc sans cérémonie réussie.** **[cible]** (clés réelles). Amener le plan à
    l'étape 4, « Postes », puis fermer la cérémonie des postes sans l'approuver. Attendre
    l'échéance. Attendu : « Étape 4 sur 4 : Postes · campagne close » avec « Rouvrir
    l'étape », « Terminer le plan » et « Abandonner le plan », et la phrase « Orion ne peut
    pas savoir si les postes ont été autorisés : rouvrir l'étape si la cérémonie n'a pas
    abouti. ». Pas de « Continuer ». « Terminer le plan » affiche « Parc autorisé ; chaque
    poste se renouvelle à sa prochaine connexion. ».
123. **Étape du parc avec cérémonie réussie.** **[cible]** (clés réelles). Comme à l'étape 122,
    mais approuver la campagne des postes jusqu'à la fin de la cérémonie. Attendu : la ligne
    propose « Continuer » et « Abandonner le plan », sans la phrase d'avertissement. « Continuer »
    termine le plan, avec le même message.
124. **Plan complet.** **[cible]** (clés réelles, gateway cible). « Commencer » avec un motif, puis
    chaque cérémonie approuvée dans l'ordre, « Continuer » entre les étapes après chacune. Attendu :
    « Étape k sur 4 » progresse ; la ligne ne lance jamais l'étape suivante seule ; à la fin, le
    message « Parc autorisé ; … » s'affiche, et la ligne revient à « Tout renouveler » sans plan.

**L. F14-e : « Remplacer la CA-PQ sans campagne » depuis Orion**

Les étapes marquées **[cible]** demandent de vraies clés, une gateway cible ou un vrai
journal d'un ancien `astra-signer`. Les autres se jouent sans clé, tunnel monté. Onglet *Astra* ›
*Rotations*, sur un domaine dont le relais nomme ou non une origine Astra. Chaque étape :
action, puis état attendu.

125. **Domaine sans origine : la ligne remplace « Remplacer la CA-PQ ».** Ouvrir *Rotations*
    sur un domaine dont le relais ne nomme aucune origine. Attendu : « Remplacer la CA-PQ
    sans campagne » (bouton « Remplacer ») est offert à la place de « Remplacer la CA-PQ ».
    Ouvrir la ligne : l'avertissement « Aucune autorité ne vérifie ce remplacement : le coffre
    avance sur votre seul geste. À réserver à un domaine sans Astra. » s'affiche avant les
    clés. Annuler sans valider de clé.
126. **Remplacement complet.** **[cible]** (deux clés, gateway cible). Suivre la cérémonie :
    durées, « Clé 1 » et « Clé 2 » validées, signature, sans toucher d'approbation. Attendu :
    l'écran final montre « Empreinte entrante » en groupes ; comparer cette empreinte à la CA-PQ
    suivante de la gateway (écran *Certificats*), et à celle créée. Jusqu'à `activation_at`, la
    nouvelle ancre est la CA-PQ suivante de la gateway, non sa courante ; elle devient la
    courante à `activation_at`. Le coffre garde la
    CA-PQ sortante : « Terminer la rotation CA-PQ » n'est offert qu'après `not_after`, et
    relancer « Remplacer la CA-PQ sans campagne » est refusé d'ici là.
127. **Tunnel coupé après la signature.** **[cible]** (deux clés). Pendant la cérémonie, couper
    le tunnel après la signature, avant la pose. Attendu : la pose échoue, et
    `ca-pq-transition.json` est offert au téléchargement, et la ligne « Reprendre » porte
    « Télécharger la transition », y compris après un redémarrage d'Orion et tunnel coupé. Rétablir le tunnel, puis
    « Reprendre ». Attendu : la rotation finit sans demander de clé, sans passer par Astra ; la
    gateway montre la nouvelle ancre, et le fichier n'est plus offert. (Recours : installer le
    fichier à la main avec `heliosd install-ca-transition`.)
128. **Domaine avec origine : la ligne est absente.** Sur un domaine dont le relais nomme une
    origine Astra, ouvrir *Rotations*. Attendu : « Remplacer la CA-PQ sans campagne »
    n'apparaît pas ; « Remplacer la CA-PQ » reste la seule ligne. Même résultat si le relais est
    illisible.
129. **Journal d'un ancien `astra-signer` hors campagne, puis « Reprendre ».** **[cible]**
    (un journal réel, laissé par l'ancien `astra-signer rotate-ca-pq`, retiré au lot 7).
    Dans un domaine sans origine, remettre en place ce journal, interrompu après l'écriture
    de son journal et avant la pose.
    Attendu : « Reprendre » finit la rotation sans demander de clé ni passer par Astra, et
    installe la transition par le tunnel. Variante : donner une origine au relais avant la
    reprise. Attendu : la ligne lit « Domaine en désaccord. Intervention manuelle requise. », sans rien poser ; et
    avant cela, ajouter une origine pendant le journal est refusé.

**M. F14-f : copie du coffre depuis Orion**

Les tests Rust et Vitest couvrent la logique (`apps/orion/src/views/astra/VaultCopy.test.tsx`,
`VaultPanel.test.tsx`, `rotationRows.test.ts`, et les tests inline de
`apps/orion/src-tauri/src/operator/rotations.rs` et de
`crates/astra-operator/src/rotation_journal.rs`). Les étapes marquées **[cible]**
demandent deux postes qui tiennent le même domaine, Astra en marche, et une vraie
copie refusée en `412`. Les autres se jouent avec le tunnel monté, sans clé, sur un
seul poste. Onglet *Astra* › *Coffre et clés*, sauf mention contraire. Chaque étape :
action, puis état attendu.

130. **Export du coffre.** Cliquer « Exporter le coffre ». Attendu : la boîte d'enregistrement
    (titre « Exporter le coffre opérateur ») propose `authority-vault-AAAA-MM-JJ.json`, à la date du jour. Enregistrer :
    « Coffre exporté ». Le fichier a les mêmes octets que `authority-vault.json` au chemin
    affiché sous « Coffre opérateur » (comparer les empreintes, par exemple avec
    `Get-FileHash`). Refaire l'export tunnel coupé : même résultat, sans clé demandée.
131. **Export refusé sur le coffre lui-même.** Exporter en visant le chemin du coffre affiché.
    Windows demande de remplacer le fichier : confirmer. Attendu : « le coffre ne peut pas
    être exporté sur lui-même » ; le fichier du coffre n'a pas changé. Refaire en visant
    `astra-rotation-journal.json` (ou `astra-credentials.json`, `astra-domain.json`) dans le
    même dossier, s'il existe : « ce fichier est conservé à côté du coffre : choisir un autre
    nom » ; le fichier n'a pas changé. Viser un fichier d'export existant d'un autre nom :
    Windows demande avant de le remplacer.
132. **[cible] Poste en retard : envoi refusé.** Poste A : tenir le coffre à jour. Poste B :
    tenir un coffre plus ancien, du même domaine, tunnel monté. Sur A, un geste qui envoie le
    coffre à Astra en l'écrivant (par exemple renommer une clé, puis « Envoyer » ; « Marquer
    perdue » n'écrit pas le coffre et n'avance pas sa révision). Sur B,
    ouvrir *Coffre et clés*. Attendu : la ligne « Copie du coffre » affiche « Plus récente sur
    Astra ». Cliquer « Envoyer » : l'alerte dit « Astra tient un coffre plus récent que celui de
    ce poste, ou qui a divergé. Récupérez le coffre à jour sur le poste qui le tient. », avec
    « Remplacer quand même » et l'avertissement « La copie d’Astra sera remplacée par ce
    coffre. À ne faire que si vous savez que la copie d’Astra est fausse. ». Sur A, la ligne
    « Copie du coffre » reste à jour : Astra tient encore sa copie.
133. **[cible] « Remplacer quand même ».** Suite de 132, sur B. Cliquer « Remplacer quand
    même ». Attendu : la copie est acceptée, et la ligne « Copie du coffre » de B redevient à
    jour, sans détail ; l'alerte disparaît. Sur A, la ligne passe à « Ancienne » : Astra tient
    maintenant la copie de B. La copie remplacée reste la génération précédente, gardée sur la
    gateway.
134. **Remplacement non proposé pendant une reprise.** **[cible]** (rotation interrompue sur B,
    « Reprendre » offert). Ouvrir *Coffre et clés* après un envoi refusé. Attendu : le refus
    s'affiche, sans « Remplacer quand même ». Ouvrir *Rotations* : le refus s'affiche seul,
    sans bouton. « Reprendre » finit la rotation sans demander de clé.
135. **[cible] Fin de rotation avec copie en retard.** Sur B, mener à son terme une rotation
    depuis *Rotations* (par exemple la CA TLS) alors qu'Astra tient un coffre plus
    récent. Attendu : la rotation est finie ; la ligne « Copie du coffre » reste « À faire »
    avec « Plus récente sur Astra » ; aucun nouvel envoi n'est tenté seul.
136. **Écriture du relais gardée.** Créer un coffre scellé en attente comme à l'étape 129 (un
    journal portant un coffre suivant, interrompu après son écriture). Dans *Astra* ›
    *Coffre et clés*, bloc du domaine : « Modifier », changer une valeur, « Enregistrer »,
    « Confirmer ». Attendu : « une rotation porte un coffre qui remplacera celui-ci : la
    mener à son terme dans Orion avant de changer les clés ou leurs noms. Rien n'a été
    modifié. ». Le relais n'a pas changé. Une fois la rotation menée à son
    terme, refaire le geste : il passe.
137. **Export puis recouvrement d'un poste en retard.** **[cible]** (suite de 132). Sur A,
    « Exporter le coffre » : « Coffre exporté ». Copier le fichier sur B dans un dossier à lui
    et le renommer `authority-vault.json`. Copier aussi `astra-credentials.json` depuis le dossier
    du coffre de A dans ce même dossier sur B (l'export ne le porte pas). Sur B, « Changer… » sous
    « Coffre opérateur », puis choisir ce fichier. Attendu : l'empreinte affichée de B est celle
    de A, et la ligne « Copie du coffre » de B est à jour, sans détail, comme sur A.
138. **[cible] Geste sur les clés sur le poste en retard.** Suite de 132, sur B, tunnel
    monté, avec un coffre plus ancien que celui d'Astra. Faire le même geste sur une clé que
    sur A (« Marquer perdue »). Attendu : le refus « Astra tient un coffre plus récent que
    celui de ce poste, ou qui a divergé. Récupérez le coffre à jour sur le poste qui le tient. »
    s'affiche sous le geste, avec « Remplacer quand même » et l'avertissement « La copie
    d’Astra sera remplacée par ce coffre. À ne faire que si vous savez que la copie d’Astra
    est fausse. ». Ouvrir ensuite *Rotations* : le refus seul, sans bouton.

**N. Lot 7 : retrait d'`astra-signer`, premier administrateur sans tunnel**

Le premier administrateur n'a pas de tunnel avant son admission : la gateway est
jouée en console, et le poste client est un vrai poste Windows. Chaque étape :
action, puis état attendu. Les écrans sont nommés à chaque étape.

139. **[cible] Premier administrateur sans tunnel, de bout en bout.** Dans l'ordre :
    1. Opérateur, *Astra* › *Enrôlement*, « Inviter un poste… » : nom du poste, durée,
       puis le champ « Feuille PQ de la gateway ». Sans gateway qui réponde, ce champ
       reçoit `/var/lib/helios/key-negotiation-pq-cert.json`, copié depuis la gateway
       (le chemin de la feuille PQ). « Signer l’invitation » : le fichier
       `<nom>.helios-invite` est enregistré, avec l'empreinte `CA-PQ`.
    2. Poste client, *Profils* › « Importer une invitation » : choisir `<nom>.helios-invite`.
       La boîte affiche la gateway, l'échéance et l'empreinte CA-PQ de l'invitation. Le
       client se fait lire cette empreinte par l'opérateur, par un autre canal que celui
       qui a apporté le fichier, et la recopie dans « Empreinte lue par l’opérateur » ;
       rien n'est généré tant qu'elle ne correspond pas. Renseigner « Nom du poste », puis
       « Créer la demande ». Attendu : « Demande créée. » et « Enregistrer la demande »
       écrit `<nom>.helios-request`.
    3. Transporter `<nom>.helios-request` à l'opérateur (fichier public).
    4. Opérateur, *Astra* › *Enrôlement*, « Accepter une demande… » : champ « Fichier de
       demande » = ce fichier, « Adresse publique de la gateway », « Vérifier et
       accepter ». Attendu : les deux feuilles et `admission.txt` (trois lignes) ; la
       demande passe « consommée », avec « Reprendre ».
    5. Gateway, en console : copier les deux feuilles nommées par `admission.txt` dans le
       répertoire de la commande ; lancer la première ligne avec `--admin` ajouté, puis la
       deuxième (`heliosd export-enrolment …`). Attendu : `heliosd` affiche le JSON ou écrit
       le fichier, sans erreur.
    6. Opérateur, « Reprendre » sur la ligne : « Adresse publique de la gateway » (obligatoire),
       champ « Export d'enrôlement de la gateway » = le fichier d'export, « Reprendre
       l’enrôlement ». Sans tunnel, la phrase du champ est « Sans tunnel : le fichier de
       `heliosd export-enrolment`. ». Attendu : une clé signe le document, qui se
       télécharge.
    7. Poste client, *Profils* : importer le document signé. Attendu : profil importé.
    8. Monter le tunnel. Attendu : le poste se connecte.
140. **Export d'une autre gateway refusé avant toute clé.** Dans « Reprendre », donner le
    fichier d'export d'une autre gateway (adresse et endpoint renseignés). Attendu : refus
    nommé, avant tout toucher ; la demande reste « consommée » avec « Reprendre » disponible,
    aucune clé n'est touchée.
141. **Export d'un autre pair refusé avant toute clé.** Sur la bonne gateway, exporter la
    clé d'un autre poste (`heliosd export-enrolment --public-key <autre clé>`) et le
    donner à « Reprendre ». Attendu : refus nommé, avant tout toucher ; la demande reste
    « consommée » avec « Reprendre », aucune clé n'est touchée.
142. **`heliosd export-enrolment` avant `heliosd peer add` refusé.** Sur la gateway, exporter
    pour une clé qui n'est pas dans `network.toml`. Attendu : refus « admit it first, with
    `heliosd peer add` » ; aucune admission vide. Avec la redirection `> <nom>.enrolment.json`,
    le shell crée un fichier vide, que « Reprendre » refuse.
143. **Reprise en ligne inchangée, fichier choisi.** Tunnel monté, avec un fichier d'export
    choisi dans « Reprendre ». Attendu : la gateway connectée fait foi, le fichier est
    ignoré, et le document est produit comme avant le lot 7.
144. **Fichier qui n'est pas un export.** Dans « Reprendre » sans tunnel, choisir : (a) un
    fichier UTF-16 enregistré par le Bloc-notes Windows (lu par `readFileText`), (b) un JSON
    d'un autre `format` que `helios-enrolment-export-v1`. Attendu : « Ce fichier n'est pas un
    export d'enrôlement de `heliosd export-enrolment`. », avant toute clé.

**O. F6 : profil nomade**

Le code Windows du profil `nomade` (surveillance de verrouillage, `CryptProtectMemory`,
boîtes natives, `AllowSetForegroundWindow`) n'a jamais été compilé localement : cette
recette est sa première exécution sur cible, **à éprouver sur cible**. Les boîtes sont
celles de Windows ; leurs légendes sont distinctes d'un geste à l'autre. Un profil
`service` existant sert de point de départ.

145. **[cible] Les quatre gestes.** Dans *Profils* :
    1. Nouveau profil, choix « Nomade » : l'infobulle ⓘ à côté du choix commence par « Le
       profil nomade protège un portable volé éteint ». Enregistrer : deux boîtes, nouvelle passphrase puis
       confirmation. Attendu : le profil est enregistré, et la liste affiche « Nomade ».
    2. Sur un profil `service`, « Passer en nomade » : nouvelle passphrase, confirmation.
       Attendu : le badge passe à « Nomade ».
    3. Sur ce profil nomade, « Changer la passphrase » : passphrase actuelle, nouvelle,
       confirmation. Attendu : la nouvelle passphrase ouvre le profil à la connexion suivante,
       l'ancienne est refusée.
    4. « Repasser en service » : passphrase actuelle. Attendu : le badge repasse à
       « Service », et la connexion ne demande plus de passphrase.
146. **[cible] Refus de la politique et confirmation qui diffère.** Dans « Passer en nomade »,
    saisir une passphrase refusée par la politique. Attendu : la boîte se rouvre avec la
    raison. Puis saisir deux passphrases différentes. Attendu : « Les deux saisies
    diffèrent », le geste est abandonné, le profil reste `service`.
147. **[cible] Annulation.** Fermer chaque boîte, dans chacun des gestes et à la connexion.
    Attendu : le geste s'arrête sans erreur bruyante ; à la connexion, « Saisie annulée. »
    s'affiche en notice neutre, et le profil reste verrouillé.
148. **[cible] Mauvaise passphrase.** Connecter un profil `nomade` verrouillé, avec une
    passphrase fausse. Attendu : « Passphrase incorrecte, ou profil altéré. », sans
    distinction entre les deux causes, et le profil reste verrouillé.
149. **[cible] Première connexion après le lancement.** Lancer Orion : aucune boîte.
    Connecter le profil `nomade` : la boîte native s'affiche au premier plan, avec la bonne
    passphrase le tunnel monte. Une seconde connexion dans la même session ne redemande rien.
150. **[cible] Verrouillage de session.** Tunnel `nomade` monté, Windows + L. Attendu : le
    tunnel tombe, le profil redevient « Nomade · verrouillé » ; après la reconnexion, la
    connexion redemande la passphrase.
151. **[cible] Veille et hibernation.** Même vérification, une fois la veille, puis une fois
    l'hibernation, chacune suivie d'une reprise. Attendu : tunnel fermé, profil verrouillé,
    nouvelle saisie.
152. **[cible] Déconnexion RDP.** Tunnel `nomade` monté sur le poste ; ouvrir une session RDP
    sur ce poste depuis un autre, puis la fermer (ou changer d'utilisateur). Attendu : le
    tunnel tombe, le profil est verrouillé, une nouvelle connexion redemande la passphrase.
153. **[cible] Fermeture d'Orion.** Tunnel `nomade` monté, « Quitter » dans la zone de
    notification. Attendu : tunnel fermé. Relancer Orion, connecter : la passphrase est
    redemandée.
154. **[cible] Moteur tué.** Tunnel `nomade` monté, terminer le processus moteur (élevé)
    dans le Gestionnaire des tâches. Attendu : le tunnel tombe, et l'adaptateur WireGuard-NT
    disparaît avec lui.
155. **[cible] Échec simulé du verrouillage mémoire.** Aucun point d'injection n'existe dans
    la version livrée : cette étape exige une build de test qui fait échouer `VirtualLock`,
    à définir avant la campagne. Attendu : le déverrouillage est refusé (ADR-006 §5), et la
    posture le dit.
156. **[cible] Échec de déconnexion pendant un verrouillage.** Lorsque la déconnexion échoue
    au moment d'un verrouillage, l'échec arrive dans la fenêtre d'Orion comme tout événement
    du moteur (état « Échec », ligne d'erreur), et dans le journal du moteur. Attendu :
    la fenêtre affiche l'échec ; la liste des profils montre le profil « Nomade ·
    verrouillé » sans qu'aucune action soit nécessaire.
157. **[cible] Passphrase absente des commandes et de la mémoire JavaScript.** Dans une build
    de test, ouvrir les outils de développement de la WebView pendant chacun des gestes, et
    observer les commandes Tauri et les charges JSON. Attendu : aucune passphrase, ni clé qui
    en dérive, n'apparaît dans une commande, une charge ou une chaîne JavaScript.

**P. F7 : DNS des postes**

Le DNS d'un poste en tunnel complet passe par le tunnel (ADR-001, amendement « DNS
des postes »). Le code Windows (`defguard_wireguard_rs` : règle NRPT `.` et DNS de
l'adaptateur) n'a jamais été exécuté sur cible : cette recette est sa première
exécution. Sous WSL, seuls les tests unitaires et le banc netns (côté passerelle)
l'exercent ; rien de ceci n'a encore été observé sur cible.

Prérequis : une passerelle dont `network.toml` laisse `client_dns` absent et
`allow_client_internet = true`, et un poste Windows avec Orion compilé avec
`--features wireguard`. Les adresses attendues sont celles de la passerelle :
par défaut `86.54.11.100` et `86.54.11.200`.

158. **[cible] DNS du défaut appliqué.** Profil `helios` en tunnel complet
    (`0.0.0.0/0, ::/0`), connecté. Dans PowerShell (administrateur) :

    ```powershell
    Get-DnsClientNrptPolicy | Format-List Namespace, NameServers
    Get-DnsClientServerAddress -InterfaceAlias orion0 -AddressFamily IPv4
    ```

    Attendu : une règle `Namespace : .` dont `NameServers` liste `86.54.11.100` et
    `86.54.11.200`, et ces mêmes adresses sur l'adaptateur `orion0`. Le panneau de
    posture affiche la ligne « DNS » avec ces serveurs. L'origine est « DNS4EU par
    défaut » au montage, puis « passerelle » une fois la proposition lue (quelques
    secondes après la connexion).
159. **[cible] Résolution par le tunnel.** Même session :

    ```powershell
    Resolve-DnsName example.com
    ```

    Attendu : une réponse de type `A` (et `AAAA` si la zone en publie une). Aucune
    erreur « DNS name does not exist » ni délai de plus de quelques secondes.
160. **[cible] Aucun port 53 sur la carte physique.** Capturer sur la carte physique
    (non `orion0`) pendant `Resolve-DnsName example.com` : Wireshark avec le filtre
    d'affichage `udp.port == 53 || tcp.port == 53`, ou `pktmon` (vérifier la syntaxe
    avec `pktmon --help` sur la version de Windows). Attendu : aucun paquet sur le
    port 53 ; le trafic sortant vers la gateway est un flux WireGuard (UDP, port de
    `wg_listen_port`).
161. **[cible] Arrêt brutal d'Orion.** Tunnel monté, arrêter Orion sans passer par
    « Quitter » :

    ```powershell
    Stop-Process -Name orion -Force
    Get-DnsClientNrptPolicy | Format-List Namespace, NameServers
    Resolve-DnsName example.com
    ```

    Le tunnel ne doit pas être resté monté (`Get-NetAdapter -Name orion0` ne
    répond plus, ou son état est « Disabled » ; sinon l'arrêt ne prouve rien et
    l'étape est à refaire). Attendu : la règle NRPT peut subsister, pointant vers
    les résolveurs publics ; `Resolve-DnsName example.com` **répond quand même**.
    Un poste qui ne résout plus rien après un crash d'Orion est un échec.
162. **[cible] Profil « Helios seul » sans règle.** Profil Helios dont la capture
    n'est pas `0.0.0.0/0` (par exemple `100.64.0.0/10` seul), connecté. Attendu :
    `Get-DnsClientNrptPolicy` ne contient aucune règle `.` ; le panneau de posture
    affiche « DNS local : le profil ne capture pas tout le trafic ». Un remplacement
    « Personnalisé » saisi sur ce profil affiche, sous le champ DNS, la mention
    « non appliqué : le profil ne capture pas tout le trafic » ; l'enregistrement
    reste possible.
163. **[cible] La passerelle ne propose pas de DNS.** Sur la passerelle, mettre
    `client_dns = []` dans `network.toml`, puis recharger sa configuration : le
    rechargement à chaud de `heliosd` suffit (la route lit la configuration réseau
    courante), puis reconnecter Orion. Reconnecter le profil `helios` en tunnel complet.
    Attendu : aucune règle `.` dans `Get-DnsClientNrptPolicy` ; le panneau de posture
    affiche « DNS local : la passerelle ne propose pas de DNS par le tunnel ». La
    résolution fonctionne par le DNS local. Remettre `client_dns` absent ensuite.
164. **[cible] Endpoint en FQDN : retour seul après une coupure du tunnel.** Profil
    `helios` dont l'endpoint WireGuard est un FQDN (et non une adresse), en tunnel
    complet, connecté. Redémarrer `heliosd` sur la passerelle (ou mettre le poste
    en veille plus de 300 s). Attendu : le tunnel revient seul, sans reconnexion
    manuelle ; le journal d'Orion montre la renégociation. Si la résolution du nom
    échoue pendant la coupure, le journal indique « dernières adresses connues
    réutilisées ». Cette étape valide aussi l'hypothèse que la règle NRPT `.` ne
    retombe pas sur le DNS de l'adaptateur : si la résolution du nom réussissait
    par le DNS local pendant la coupure, aucun échec ne serait journalisé, et
    l'hypothèse serait à réviser.

### Le chemin manuel

Dans un autre terminal, générer deux identités de test :

```sh
client_private=$(wg genkey)
client_public=$(printf '%s\n' "$client_private" | wg pubkey)
gateway_private=$(wg genkey)
gateway_public=$(printf '%s\n' "$gateway_private" | wg pubkey)
printf 'client privé: %s\nclient public: %s\ngateway public: %s\n' \
  "$client_private" "$client_public" "$gateway_public"
```

Dans l’onglet **Profils**, utiliser **Importer** avec un fichier WireGuard
`site-labo.conf` contenant :

```ini
[Interface]
PrivateKey = <client_private>
Address = 100.64.1.2/32

[Peer]
PublicKey = <gateway_public>
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 127.0.0.1:51820
PersistentKeepalive = 25
```

Remplacer les valeurs entre chevrons par les clés générées. Vérifier que le
profil importé est présenté comme un brouillon, puis l’enregistrer. Réimporter
le même fichier doit avertir que l’enregistrement remplacera le profil
existant. Un fichier contenant un second `[Peer]` doit être refusé explicitement
et ne doit modifier aucun profil enregistré. Un `DNS = 100.64.0.1` (adresse CGNAT,
non publique) n'est pas refusé : l'import avertit que cette adresse n'est pas
appliquée, et le profil n'a pas de DNS.

Le même fichier avec `AllowedIPs = 0.0.0.0/0` seul (l’ancien tunnel complet)
doit s’importer tel quel : sous « Avancé », le choix « Personnalisé » est actif
et l’avertissement « Tunnel complet IPv4 seulement : le trafic IPv6 sort en
clair » est affiché. Une fois enregistré puis rouvert, le profil reste
`0.0.0.0/0`, l’écran indique « Profil à jour » malgré l’avertissement, et le
panneau de posture affiche la ligne « trafic via le tunnel » en ambre. Choisir
« Tout » puis enregistrer écrit `0.0.0.0/0, ::/0` et fait disparaître les deux
avertissements.

Le même profil peut toujours être créé à la main avec :

- endpoint : `127.0.0.1:51820` ;
- clé privée : `client_private` ;
- clé publique de gateway : `gateway_public` ;
- adresse : `100.64.1.2/32` ;
- AllowedIPs : `0.0.0.0/0, ::/0` ;
- keepalive : `25`.

Le backend par défaut est simulé. Vérifier que le profil peut être enregistré
et sélectionné, que **Connecter** mène à `up`, que l'indicateur d'adaptateur est
monté, puis que **Déconnecter** revient à `down` et démonte l'adaptateur.

Inspecter aussi la configuration Tauri générée : la CSP doit être présente,
`freezePrototype` actif et la capability limitée à `core:default` pour la
fenêtre `main`.

Pour tester le paquet réellement distribué :

```sh
cd apps/orion
npm run tauri build
```

Le binaire est produit dans `target/release/orion` et les installateurs dans
`target/release/bundle/` à la racine du workspace.

### Capture réellement appliquée (VM Windows)

Ce contrôle exige une VM Windows dual-stack et un Orion compilé avec
`--features wireguard` : ni WSL ni le backend simulé ne l'exercent. Il vérifie
que `::/0`, retiré silencieusement par `defguard_wireguard_rs` quand
l'adaptateur ne porte pas l'IPv6, est signalé au lieu d'être tu.

1. **Cas nominal.** Connecter un profil `0.0.0.0/0, ::/0`. Le journal doit
   afficher « AllowedIPs appliqués vérifiés sur l'adaptateur », aucune erreur
   ne doit apparaître et la ligne « trafic via le tunnel » du panneau de
   posture doit rester neutre. `Get-NetRoute -InterfaceAlias orion0` doit
   lister `0.0.0.0/0` et `::/0`. Une alerte ici serait un faux positif à
   corriger avant tout le reste.
2. **IPv6 indisponible sur l'adaptateur.** Déconnecter, poser
   `DisabledComponents = 0xFF` (DWORD) sous
   `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`, redémarrer,
   puis connecter le même profil. Attendu : le tunnel monte en IPv4, l'erreur
   « AllowedIPs non appliqués par le pilote : ::/0 — ce trafic n'est pas capté
   par le tunnel et peut sortir en clair par l'interface physique » s'affiche
   dans le bandeau et le journal, et la ligne « trafic via le tunnel » passe
   en ambre : « ::/0 non appliqué par le pilote — hors tunnel ».
   `Get-NetRoute -InterfaceAlias orion0 -AddressFamily IPv6` ne liste rien.
   Ce réglage retire l'IPv6 de toutes les interfaces : il éprouve la
   détection, pas la fuite. Remettre la valeur d'origine et redémarrer.
3. **La fuite elle-même** — IPv6 présent sur l'interface physique, absent de
   l'adaptateur. Il faut que l'adaptateur soit **reconfiguré** après
   `Disable-NetAdapterBinding -Name orion0 -ComponentID ms_tcpip6` : le
   backend relit à chaque configuration, mais ne recrée l'adaptateur qu'au
   premier montage. C'est le cas du remontage post-quantique d'un profil
   portant `heliosd_url` sans bloc de négociation : désactiver la liaison
   entre le montage et le premier handshake (UDP 51820 bloqué le temps de la
   commande), puis débloquer. Attendu : l'alerte de l'étape 2 après le
   remontage, et `curl.exe -6 https://ifconfig.co` qui répond depuis
   l'adresse IPv6 de l'interface physique — la fuite que l'alerte nomme.
4. **Persistance.** Faire tomber le tunnel en échec, adaptateur monté : la
   ligne ambre doit rester, les routes n'ayant pas changé. **Déconnecter**
   doit la faire disparaître.

Rien de ceci n'a encore été observé sur cible : ni l'effet de
`DisabledComponents` ou de `Disable-NetAdapterBinding` sur un adaptateur
WireGuard-NT, ni la présence des routes juste après la remise en service de
l'adaptateur.
L'étape 1 est celle qui écarte un faux positif, l'étape 2 celle qui prouve la
détection.

### Trafic pendant et après une connexion qui échoue (VM Windows)

**Automatisé.** Les étapes 1 à 6 sont jouées par les essais `real_driver` d'`orion-core`,
avec le vrai pilote : la CI `orion-windows` les lance sous Windows avec de vraies
connexions vers Internet, et `scripts/orion-driver-trial.sh` sous Linux, dans des espaces
réseau isolés, à lancer soi-même : aucune CI ne le joue. Deux essais de plus reconfigurent
dix fois un tunnel complet monté et montent trente adaptateurs de suite, sur les deux systèmes. Sous Linux s'ajoutent un poste
sans IPv6 et un lien dont la MTU baisse. L'étape 4 remplace l'attente du handshake périmé
par une reprise lancée directement. Ces essais relèvent toutes les 2 ms l'adresse source
choisie en IPv4 : un trou plus court, et l'IPv6, leur échappent. Restent la capture de
paquets et l'étape 7 ; ce qui suit ne sert qu'à rejouer un cas à la main.

**[cible]** Règles de l'ADR-001 §3 bis, essai VTP-SYS-12. Prérequis : un profil Helios en
tunnel complet, un second en tunnel partiel, Wireshark sur l'interface physique, et une
gateway dont on peut bloquer le port de négociation (UDP 51821) puis le port WireGuard
(UDP 51820).

1. **Port de négociation bloqué, tunnel complet.** Lancer `ping -t 1.1.1.1`, puis
   **Connecter**. Attendu : `orion0` apparaît aussitôt, le ping s'arrête, et la capture ne
   montre vers Internet que les paquets destinés à la gateway. Au bout des trois essais,
   l'échec s'affiche, `orion0` a disparu et le ping reprend sans aucun geste.
2. **Port WireGuard bloqué.** Débloquer 51821, bloquer 51820. Même attendu : l'échec vient
   après la pose de la clé, et l'accès revient aussi.
3. **Connexion normale.** Tout débloquer, garder le ping et la capture, **Connecter**.
   Attendu : `up`. Chercher dans la capture un ping sorti par l'interface physique entre la
   demande et `up`, surtout au moment où la vraie clé est posée : il ne doit y en avoir
   aucun. S'il y en a, les compter et ouvrir un écart.
4. **Tunnel perdu.** Tunnel `up`, bloquer les deux ports. Attendu : après la perte puis les
   reprises automatiques, l'état passe à « Échec », `orion0` reste et le ping ne sort pas.
   « Démonter l'adaptateur WireGuard » rend l'accès.
5. **Tunnel partiel.** Refaire l'étape 1 avec le second profil. Attendu : Internet marche
   tout du long ; seules les adresses du réseau distant sont bloquées pendant les essais.
6. **Profil classique.** Avec un profil WireGuard ordinaire et 51820 bloqué. Attendu : échec
   au bout de 30 secondes et accès rendu.
7. **Zone de notification.** Après l'échec de l'étape 1, cliquer sur le profil dans le menu.
   Attendu : une nouvelle connexion démarre.

### Endpoint en FQDN double pile : repli IPv4 visible (VM Windows)

Ce contrôle exige une VM Windows disposant d'une route IPv6 par défaut et un
Orion compilé avec `--features wireguard`. Sous WSL, seuls l'ordre des
candidats et la course échelonnée sont exercés, avec des connecteurs simulés
(`scripts/wsl-cargo test -p orion-core endpoint_resolution`) : ni une vraie
résolution `A`/`AAAA`, ni un chemin IPv6 cassé, ni WireGuard-NT.

Ce qu'il vérifie : le nom de la gateway est résolu **une seule fois** par
tentative, les candidats sont essayés selon RFC 8305 (famille triée en tête par
le résolveur, puis l'autre 250 ms plus tard, ou aussitôt après un échec), et le
tunnel WireGuard est posé sur l'adresse **littérale** qui a négocié, jamais sur
une seconde résolution.

1. **Préparer le nom.** Profil Helios dont l'endpoint WireGuard et l'endpoint
   de négociation nomment le même FQDN (ports 51820 et 51821). Dans
   `C:\Windows\System32\drivers\etc\hosts`, faire porter à ce nom l'IPv4 réelle
   de la gateway **et** une IPv6 qui ne répond pas, par exemple
   `2001:db8::dead`. Vérifier avec `Resolve-DnsName <fqdn>` que les deux
   réponses reviennent, et avec
   `[System.Net.Dns]::GetHostAddresses('<fqdn>')` (ordre de `getaddrinfo`)
   que Windows trie bien l'IPv6 en tête. Sans route IPv6 par défaut, Windows trie
   l'IPv4 en tête (RFC 6724) : le journal affiche alors l'IPv4 retenue sans
   candidat écarté, ce qui est le comportement attendu mais pas le cas testé.
2. **Connecter.** Le tunnel doit monter en IPv4 avec ~250 ms de retard au
   plus, sans attendre les 10 s du délai de connexion QUIC. Le journal doit
   afficher, en avertissement :
   « négociation 1/3 : endpoint `<fqdn>:51821` : IPv4 `<ip>:51821` retenu après
   IPv6 [2001:db8::dead]:51821 sans réponse, tentative annulée » (ou « en
   échec (…) » si Windows refuse l'envoi d'emblée), puis « endpoint WireGuard
   `<fqdn>:51820` : IPv4 `<ip>:51820` (l'adresse qui a négocié) » et
   « pair configuré vers `<ip>:51820` ». `orion.log` montre les deux lignes
   « endpoint candidate: attempt started », la seconde 250 ms après la
   première.
3. **Profil intact.** L'endpoint affiché par le profil reste `<fqdn>:51820` :
   seule la copie remise au plan de données porte le littéral. Une
   reconnexion doit refaire la résolution (les lignes de l'étape 2
   réapparaissent).
4. **Aucune transaction orpheline.** Côté gateway,
   `journalctl -u heliosd --since -5min` ne doit montrer qu'une seule requête
   de négociation pour la tentative. Si la gateway écoute aussi en IPv6 et que
   les deux candidats l'atteignent, la connexion perdante apparaît au plus
   comme « quic: key-negotiation connection rejected » sans transaction
   préparée : elle est abandonnée avant la requête signée.
5. **Tous les candidats injoignables.** Remplacer l'IPv4 par une adresse
   muette (`192.0.2.1`). Attendu : « négociation 1/3 : échec — no address of
   `<fqdn>:51821` answered — [2001:db8::dead]:51821 (IPv6): … ;
   192.0.2.1:51821 (IPv4): … », les trois tentatives habituelles, puis l'échec
   final. L'adaptateur, monté dès la demande, est retiré (ADR-001 §3 bis).
6. **Profil classique.** Sans bloc de négociation, l'endpoint WireGuard est le
   premier candidat de l'ordre RFC 8305 : il n'y a pas de course possible,
   WireGuard n'acceptant qu'un endpoint par pair. Le journal affiche
   « endpoint WireGuard `<fqdn>:51820` : IPv6 … (premier candidat de sa
   résolution) ». Avec l'IPv6 muette de l'étape 1, ce tunnel ne monte pas :
   c'est la limite connue du profil classique, nommée par le journal.

Restaurer le fichier `hosts` à la fin.

### Profil dual-stack : deux adresses sur l'adaptateur (VM Windows)

Ce contrôle exige une gateway dotée d'un préfixe IPv6 de tunnel
(`wg_address_v6`, IPv6 installée : `helios status` affiche `installed`) et
`allow_tunnel_icmp = true`, un pair admis ou réadmis depuis (il porte
`address_v6` dans `network.toml`), une VM Windows dual-stack et un Orion
compilé avec `--features wireguard`. Sous WSL, seuls l'import, la validation,
le scellement, la liste d'adresses remise à `defguard`, la comparaison de
relecture et l'écran sont exercés (`scripts/wsl-cargo test -p orion-core`,
`--features wireguard backend::wireguard`, `npm run test:unit`).

1. **Émission.** `helios profile emit --name <pair> …` puis
   `helios profile check <fichier>` : la ligne « adresse IPv6 » donne le
   `/128` du pair. Pour un pair sans IPv6, le document ne contient **pas** la
   clé : `Select-String address_v6 <fichier>` ne trouve rien.
2. **Import.** L'écran Profils montre « Adresse virtuelle IPv6 » remplie à
   côté de l'adresse virtuelle ; la ligne « adresse » du panneau de posture
   affiche les deux, IPv4 d'abord.
3. **Connexion.** `Get-NetIPAddress -InterfaceAlias orion0` liste la VIP IPv4
   en `/32` et la VIP IPv6 en `/128`. Le journal affiche « AllowedIPs et
   adresses appliqués vérifiés sur l'adaptateur », sans avertissement.
4. **Joindre la gateway en IPv6.** `ping -6 <préfixe>::1` répond (ICMPv6 ouvert
   sur l'interface du tunnel par `allow_tunnel_icmp`), comme
   `ping 100.64.0.1`. `heliosd_url` reste l'URL IPv4 de la gateway.
5. **« Helios seul ».** Sous « Avancé », le choix écrit
   `<VIP gateway>/32, <préfixe>::1/128`. Après reconnexion, le `ping -6` de
   l'étape 4 répond toujours. Le même choix sur un profil sans IPv6 écrit la
   seule VIP IPv4, comme avant.
6. **Adaptateur sans IPv6.** Avec `DisabledComponents = 0xFF` comme dans
   « Capture réellement appliquée », connecter le profil dual-stack. Attendu,
   en plus de l'erreur `::/0` de ce contrôle : l'avertissement « adresse non
   posée par le pilote sur l'adaptateur : `<VIP IPv6>/128` — le tunnel ne porte
   pas cette famille d'adresses », et la ligne « adresse » en ambre
   (« … — `<VIP IPv6>/128` non posée par le pilote »). Le tunnel IPv4 fonctionne.
   Remettre la valeur d'origine et redémarrer.
7. **Profil périmé.** Sur un profil portant `heliosd_url` sans bloc de
   négociation (chemin de provisioning après montage), remplacer la VIP IPv6
   par une autre adresse du préfixe, puis connecter. Attendu, en
   avertissement : « Profil périmé : la gateway a enregistré … pour ce poste,
   le profil déclare … » ; le profil enregistré n'est pas modifié.
8. **Orion antérieur.** Importer le document de l'étape 1 dans un Orion
   antérieur à `address_v6` : l'import est **refusé**. Le message est celui
   de cette version, hors de notre contrôle — attendu de la forme « document
   JSON Orion invalide : unknown field `address_v6`, … ». Le document d'un
   pair sans IPv6 s'y importe et s'y connecte en IPv4. Un profil scellé avec
   une `address_v6` (version de manifeste 8) n'est pas lisible non plus par
   cet Orion ; sans elle, il reste scellé dans l'encodage précédent.

Rien de ceci n'a encore été observé sur cible, en particulier la relecture
des adresses unicast de WireGuard-NT (`GetUnicastIpAddressTable`) et l'état de
l'adresse IPv6 juste après la remise en service de l'adaptateur.

### Sortie Internet IPv6 refusée (gateway Linux et client dual-stack)

Critère 4 de [SORTIE-IPV6.md](../specification/SORTIE-IPV6.md) (V1, rejet
explicite). Ce contrôle exige la gateway du contrôle précédent (IPv6 de tunnel
`installed`, pair portant `address_v6`), `heliosd` compilé avec
`--features netlink`, et un client dual-stack connecté en tunnel complet
(`0.0.0.0/0, ::/0`) : la VM Windows ci-dessus, ou un poste Linux. Le WAN de la
gateway peut avoir ou non de l'IPv6 : le rejet ne dépend pas de lui. Sous WSL,
seuls le rendu, l'ordre et les octets Netlink sont exercés
(`scripts/wsl-cargo test -p helios-firewall --features netlink`) : ni le
noyau, ni l'ICMPv6 réellement émis, ni le comportement des applications.

1. **Règles, tunnel `Down`.** Avant de connecter le client :

   ```sh
   sudo nft list chain inet helios forward
   ```

   Les dernières règles de la chaîne, une par uplink, sont
   `meta nfproto ipv6 iifname "helios0" oifname "<wan>" reject with icmpx admin-prohibited`
   (selon la version de `nft`, `reject with icmpx type admin-prohibited`). Elles
   suivent `ct state invalid counter drop` et
   `ct state established,related accept`. Noter si `nft` affiche la garde
   `meta nfproto ipv6` avant ou après les interfaces : le batch la place en
   tête.
2. **Règles, tunnel `Up`.** Connecter le client et relire la chaîne : les
   mêmes règles sont toujours les dernières, après la règle IPv4
   `meta nfproto ipv4 iifname "helios0" oifname "<wan>" accept` si
   `allow_client_internet` est actif. Aucune règle `accept` ne porte
   `meta nfproto ipv6` ni `ip6`, hors contournement `split_tunnel_cidrs` IPv6
   explicitement configuré, qui porte alors `iifname "<lan>"` — une règle par
   interface LAN, aucune sans interface LAN, jamais `helios0` ni un WAN
   (FIREWALL-V2).
3. **Échec immédiat.** Sur la gateway, `sudo tcpdump -ni helios0 icmp6`. Depuis
   le client :

   ```sh
   curl -6 -sS -o /dev/null -m 10 -w '%{time_total}\n' https://ipv6.google.com/
   ```

   (Windows : `curl.exe -6 …`). Attendu : un échec en bien moins d'une seconde,
   pas au bout des 10 s de `-m 10` ; sous Linux, l'erreur attendue est
   `Permission denied` (EACCES, la traduction noyau d'« administratively
   prohibited »), à confirmer. `tcpdump` montre un
   `destination unreachable … unreachable prohibited` (ICMPv6 type 1 code 1)
   de la gateway vers la VIP IPv6 du client.
4. **Repli dual-stack sans délai.** Dans un navigateur du client, charger un
   site publié en A et AAAA (par exemple `https://www.wikipedia.org/`), cache
   vidé. Attendu : chargement sans délai visible ; les outils de
   développement montrent une connexion en IPv4.
5. **La gateway reste joignable en IPv6.** `ping -6 <préfixe>::1` répond
   toujours (règles `input`, `allow_tunnel_icmp`) : le rejet ne concerne que
   le trafic vers un WAN.
6. **Débit des réponses.** Relever `sysctl net.ipv6.icmp.ratelimit` (défaut
   attendu 1000 ms) ; une rafale (`for i in $(seq 50); do curl -6 -s -m 2 …;
   done`) doit rester bornée côté `tcpdump` par cette limite noyau, aucune
   limite n'existant dans le ruleset (SORTIE-IPV6 §4.2).

Rien de ceci n'a encore été observé sur cible.

## Test réel WireGuard sur Linux

Effectuer ce scénario uniquement sur une gateway de laboratoire :

```sh
npm run build --prefix web
cargo build --release -p heliosd --features netlink,wireguard,tpm,embed-ui
cd apps/orion
npm run tauri build -- --features wireguard
```

Configurer `/var/lib/helios/network.toml` avec de vraies interfaces, une
identité gateway, la clé publique d'un client de test et sa VIP. Démarrer
`heliosd` avec les droits réseau/TPM requis, puis Orion avec le backend réel.

Contrôler sur la gateway :

```sh
sudo wg show helios0
ip address show dev helios0
sudo nft list table inet helios
ss -lun | grep 51820
```

La recette de sécurité attendue est :

1. au démarrage, politiques nftables à `drop` et aucun transfert LAN ;
2. après la commande de montée mais avant handshake, état `connecting` et
   trafic toujours bloqué ;
3. après handshake Orion, état `up` et compteurs WireGuard croissants ;
4. après expiration du handshake ou coupure du pair, retour fail-closed ;
5. après déconnexion explicite, interface client démontée et routes capturées
   supprimées ;
6. API et IHM Helios injoignables depuis le WAN, mais joignables depuis le
   tunnel sur l'adresse `wg_address`.
7. un Orion compilé avec `wireguard` refuse de démarrer si le backend réel est
   absent ou non initialisable ; aucun repli dry-run n’est acceptable.

Le provisioning ML-KEM peut être testé au niveau protocole, mais son PSK ne doit
pas être considéré comme installé automatiquement tant que le câblage atomique
du plan de données gateway n'est pas terminé.

## Le speedtest ne répond pas

Orion affiche « aucune réponse de la gateway sur le port 55182 » : les paquets
partent dans le tunnel et rien ne revient. Deux causes, deux vérifications sur
la gateway.

```sh
# 1. heliosd écoute-t-il, et sur la bonne adresse ?
ss -lntup | grep 55182  # attendu : 100.64.0.1:55182, pas 127.0.0.1:55182
journalctl --namespace=helios -u heliosd | grep 'raw speedtest'

# 2. le pare-feu ouvre-t-il le port sur l'interface du tunnel ?
nft list chain inet helios input | grep 55182
# attendu : deux règles `iifname "helios0" ... dport 55182 accept`
```

Une écoute sur `127.0.0.1` signifie que la gateway a démarré sans identité
WireGuard : l'adresse du tunnel n'existait pas, et le service s'est replié sur
la boucle locale jusqu'au prochain démarrage.

À ne pas confondre avec un port **occupé** : là, Orion dit que la gateway ne
sert pas le speedtest (un refus, `os error 10054`), et
`ss -lntup | grep 55182` nomme le programme fautif. Le service Helios utilise
`55182`, dans la plage privée/dynamique, afin de rester distinct de WireGuard
(`51820`), de la négociation de clé (`51821`) et d'iperf3 (`5201`). Le silence
est un problème de joignabilité, le refus un problème d'occupation.

## Recouper le speedtest avec `iperf3`

Le speedtest intégré mesure le plan de données WireGuard avec ses propres
sockets. Pour savoir si ses chiffres sont justes, il faut une seconde mesure
qui ne partage aucun code avec lui — `iperf3` est la référence.

### Ouvrir le port

Rien n'est ouvert par défaut : un `iperf3` joignable en permanence est une
surface joignable en permanence. Dans `/var/lib/helios/network.toml` :

```toml
iperf_port = 5202
```

Le fichier est relu à chaud, donc le pare-feu se reconstruit sans redémarrer
`heliosd`. Le port s'ouvre **dans les deux sens** sur l'interface du tunnel, et
c'est la moitié `output` qui compte : la gateway en rôle client ouvre un flux
sortant *neuf* sur `helios0`, que la politique `drop` prend si la chaîne
`output` ne l'accepte pas. Le symptôme est un `iperf3 -c` figé sur
« Connecting to host », qui se lit comme un serveur en face qui n'écoute pas.

Le port est fermé tant que `wireguard_ready()` est faux : une règle portant sur
une interface qui ne peut pas exister ne vaut rien.

Vérifier après rechargement :

```sh
sudo nft list chain inet helios input  | grep 5202
sudo nft list chain inet helios output | grep 5202
```

Quatre lignes attendues — TCP et UDP, `iifname` et `oifname`.

### Serveur sur la gateway

```sh
sudo apt-get install -y iperf3      # exige allow_gateway_egress
iperf3 --server --port 5202 --bind 100.64.0.1
```

`--bind` sur la VIP est délibéré : sans lui `iperf3` écoute sur `0.0.0.0`,
donc aussi sur le WAN. Le pare-feu le refuserait de toute façon, mais un
service qui n'écoute pas là où il ne doit pas est une défense de moins à
solliciter.

Depuis le client, tunnel monté :

```sh
iperf3 -c 100.64.0.1 -p 5202          # descendant : -R
iperf3 -c 100.64.0.1 -p 5202 -u -b 0  # UDP
```

### Serveur sur le client

C'est le sens le plus courant — on est déjà assis devant cette machine. Sous
Windows, ouvrir aussi le pare-feu Windows sur 5202, que ce port soit atteint
par l'adaptateur WireGuard :

```powershell
New-NetFirewallRule -DisplayName "iperf3 Helios" -Direction Inbound `
  -Protocol TCP -LocalPort 5202 -Action Allow -Profile Any
New-NetFirewallRule -DisplayName "iperf3 Helios UDP" -Direction Inbound `
  -Protocol UDP -LocalPort 5202 -Action Allow -Profile Any
iperf3.exe --server --port 5202
```

Puis, depuis la gateway, vers la VIP du client :

```sh
iperf3 -c 100.64.1.2 -p 5202
```

### Lire le résultat

Comparer au speedtest d'Orion, qui mesure la même chose par un autre chemin :

* **débit TCP proche** des deux côtés — le speedtest est juste. Comparer à
  `iperf3 -c <VIP> -p 5202 -P 4 -O 2` (et `-R` pour le descendant), ligne
  `receiver` : comme elle, le speedtest compte les octets **reçus** (en
  montant, c'est la gateway qui les rend à Orion) sur quatre flux, et laisse
  hors du calcul la mise en régime de TCP, au plus 2 s par jambe ;
* **perte UDP proche de zéro** sous `iperf3 -u -b <débit TCP>` — c'est la même
  question que pose la jambe de qualité, cadencée à 85 % du débit TCP ;
* un `iperf3 -u -b 0` renvoie une perte énorme, et c'est **normal** : sans
  `-b`, `iperf3` émet à fond, et la perte mesure alors l'écart entre son
  émetteur et le lien, pas le lien. C'est exactement le défaut que la cadence
  corrige côté Helios ; ne pas comparer ce chiffre-là à celui d'Orion.

### Refermer

Retirer `iperf_port` de `network.toml` une fois la mesure faite. Le pare-feu
se referme au rechargement, sans redémarrage.
