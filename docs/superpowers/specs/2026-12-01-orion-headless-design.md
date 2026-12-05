# Orion headless : piloter le poste depuis une campagne Python

Statut : **proposition**, 1er décembre 2026. Choix de l'opérateur du même jour :
le canal du moteur servi sur stdin/stdout (approche A), le côté poste d'abord,
un coffre de test éphémère par défaut et persistant sur option.

## 1. Besoin

Les tests unitaires couvrent environ 85 % du code, mais ils ne prouvent pas ce
que fait le vrai logiciel sur le vrai réseau. Le cas qui le montre : la campagne
sur cible déclare « hors portée » le scénario « PSK réellement posé dans le slot
WireGuard » (`scripts/target_campaign.py`), parce que seul l'adaptateur d'Orion
pose le PSK côté client et qu'aucun Orion ne tourne pendant une campagne.

L'opérateur veut qu'une campagne Python agisse **directement sur Orion** : les
mêmes gestes que la fenêtre, le même code, le vrai WireGuard, la vraie gateway,
et qu'elle vérifie le résultat sur le plan de données des deux côtés.

Critère de réussite : le scénario du slot PSK passe de « hors portée » à
« réussi » ou « échec » sur une vraie gateway, depuis la machine de dev montée
en client, sans clic humain pendant la campagne.

## 2. Périmètre

Dans le lot :

- un mode `orion --headless` sous Linux, sans fenêtre, qui sert le canal du
  moteur sur stdin/stdout ;
- un coffre de test pour ce mode ;
- une bibliothèque Python qui parle ce canal ;
- le scénario du slot PSK dans `target_campaign.py`, plus le renouvellement du
  PSK dans le tunnel.

Hors périmètre :

- **les gestes opérateur** (cérémonies Astra, rotations, révocations,
  approbations) : ils exigent le toucher d'une clé FIDO2. Leur automatisation
  demanderait un authentificateur de test, à cloisonner hors de tout Orion
  livré. Lot ultérieur ; ce lot ne ferme rien qui l'empêcherait ;
- **Windows** : le mode headless n'existe pas sous Windows (§5.1) ;
- un client Linux sans interface pour la production (service systemd,
  reconnexion, stockage protégé) : c'est F12 et au-delà ;
- les profils `nomade` : ils demandent une passphrase et la surveillance du
  verrouillage de session, absentes ici ;
- toute nouvelle commande du moteur : la campagne n'a que les gestes de la
  fenêtre.

## 3. Constat dans le code

- **Le canal existe** (`crates/orion-engine`, F11). La fenêtre ne fait rien
  elle-même : elle envoie au moteur des `EngineCommand` (`Connect`,
  `Disconnect`, `RenewPsk`, `GetState`, `ImportProfile`, `SaveProfile`,
  `SelectProfile`, `BeginEnrollment`, `ExportPendingRequest`, les certificats du
  poste…) et reçoit des `EngineReply` et des `ClientEvent`. Une trame JSON par
  ligne, bornée (`wire.rs`, `limits`), `PROTOCOL_VERSION = 4`. La session
  s'ouvre par `Hello { protocol_version, token }`.
- **Le service est indépendant du transport** : `serve` et `serve_until`
  (`serve.rs`) prennent n'importe quel `AsyncRead + AsyncWrite`. Sous Windows,
  c'est un tube nommé (`engine_host.rs`) ; hors Windows, la fenêtre ouvre le
  moteur dans son propre processus (`client::in_process`, un `duplex`).
- **Le binaire sait s'aiguiller avant toute fenêtre** : `main` lit
  `EngineArgs::parse` et part sur `engine_host::run` pour `--engine`, sans
  Tauri.
- **Hors Windows, Orion ne garde aucun secret, et c'est voulu** (ADR-006 §3) :
  - la racine du coffre passe par DPAPI (`vault/windows/dpapi.rs`), qui répond
    `NoHardwareRoot` hors Windows ;
  - l'identité de négociation (`identity_store.rs`, `seal`/`unseal`) répond
    `UnsupportedPlatform` ;
  - le contrôle du chiffrement de volume (`bitlocker.rs`) répond
    `Indeterminate`, que le coffre refuse.
  Un Orion Linux ne peut donc aujourd'hui ni enregistrer un profil ni se
  connecter.
- **L'identité post-quantique s'obtient par l'enrôlement** : `BeginEnrollment`
  crée la clé privée dans le magasin d'identités (`ProtectedIdentityStore`, via
  `protected_store` dans `service/enrollment.rs`), `ExportPendingRequest` sort la demande, un
  opérateur la signe avec une clé FIDO2, et `ImportProfile` du document signé
  termine. Ce toucher n'est pas automatisable : l'identité de test doit survivre
  d'une campagne à l'autre.
- **Le moteur hors Windows** s'ouvre avec `EnginePaths::for_current_user()` et
  `UnavailablePassphraseSource` (`main.rs`).

## 4. Approches

**Transport.**

- **A. Le canal du moteur sur stdin/stdout (retenu).** Python lance Orion en
  sous-processus et lui parle comme la fenêtre. Aucune surface de commandes
  nouvelle, aucun port, et chaque campagne éprouve aussi le protocole de la
  fenêtre Windows. Coût : le Python suit `PROTOCOL_VERSION`.
- B. Une ligne de commande (`orion --headless connect`…) avec un processus de
  fond. Deuxième surface à maintenir, qui peut diverger du canal. Écartée.
- C. Le canal sur un socket Unix. Utile pour plusieurs clients, mais il faut
  alors contrôler qui s'y connecte ; rien ne le demande. Écartée.

**Coffre.**

- **Coffre de test, éphémère par défaut, persistant sur option (retenu).**
  Éphémère : racine aléatoire en mémoire, dossier effacé à la sortie.
  Persistant : racine lue dans un fichier que la campagne détient, pour garder
  l'identité enrôlée une fois.
- Headless sous Windows seulement (DPAPI et TPM réels). Fidèle, mais toute
  l'infrastructure de campagne est sous Linux. Écartée.
- F12 (`libsecret`) d'abord. Demande une session de bureau, absente en headless
  et sous WSL2. Écartée.
- Une commande d'import d'identité brute, réservée aux tests. Ce serait un geste
  que la fenêtre n'a pas : on ne testerait plus ce que fait l'utilisateur.
  Écartée.

## 5. Conception

### 5.1 Aiguillage `--headless`

- `orion --headless [options]` est reconnu dans `main` du binaire `orion`
  existant, au même endroit que `--engine`, par un parseur à part
  (`HeadlessArgs`), testé sous Linux. Il passe **avant** le serveur de
  développement Vite et avant `init_logging`. Le mode ne crée aucune fenêtre et
  ne démarre aucun runtime Tauri ; le binaire reste lié aux bibliothèques de
  Tauri, déjà nécessaires pour construire `orion` sous WSL2. Pas de binaire à
  part : la règle « Orion seul binaire client » tient.
- **Deux verrous contre un mode headless livré** :
  - une feature Cargo `headless` du crate `orion`, absente par défaut. Sans
    elle, `--headless` est refusé avec un message nommé et le code
    `BAD_ARGUMENTS` ;
  - un `compile_error!` si `headless` est activé pour `target_os = "windows"`.
  L'Orion livré est la build Windows (`cargo xtask orion-msi`) : il ne contient
  jamais ce mode.
- Options :
  - `--vault-dir <dossier>` et `--vault-key <fichier>`, toujours ensemble : coffre
    de test persistant (§5.3). Sans elles, coffre éphémère ;
  - `--dry-run` : backend simulé, sans WireGuard ni privilège. Sans ce drapeau,
    le backend réel est exigé, comme aujourd'hui : une build sans la feature
    `wireguard` est refusée au démarrage au lieu de retomber en simulation.
- Le backend réel demande `CAP_NET_ADMIN`. Orion ne s'élève pas et tourne sous
  l'utilisateur courant : la campagne pose `setcap cap_net_admin+ep` sur le
  binaire d'essai après chaque build (une rebuild perd la capacité), comme pour
  `heliosd`, et la règle sudo de `--bootstrap` s'étend à ce `setcap`. La
  campagne lit les slots par `wg`, déjà dans la règle sudo. La régression
  n'utilise que `--dry-run`, sans capacité.
- **À confirmer sur cible** : que l'application des DNS par l'adaptateur Linux
  (`WGApi`, `DnsCheck`) suffise avec `CAP_NET_ADMIN`. Si elle exige davantage,
  l'événement `Dns` le dira en échec ; le scénario du slot PSK n'en dépend pas
  et ne l'évalue pas.

### 5.2 Transport

- Le moteur s'ouvre par un constructeur à part, `EngineService::open_headless`
  (feature `headless`, hors Windows), qui reçoit le coffre de test (§5.3), le
  backend choisi et `UnavailablePassphraseSource`. `EngineService::open`, la
  fenêtre et `engine_host` ne changent pas ; la feature se relaie
  `orion → orion-engine → orion-core`. La surveillance de verrouillage reste
  désactivée : un profil `nomade` est refusé, comme dans la fenêtre Linux.
- `serve_until` est appelé sur stdin (lecture) et stdout (écriture), joints en
  un flux. Le reste est inchangé : `Hello`, puis `Request`/`Reply` par `id`, et
  les `Event` poussés.
- **Jeton** : le parent tire 32 octets et les passe dans la variable
  d'environnement `ORION_HEADLESS_TOKEN` (64 chiffres hexadécimaux,
  `SessionToken::parse`). Orion la lit dans `main`, avant tout runtime ou
  thread, et ne la retire pas : `/proc/<pid>/environ` la garderait de toute
  façon, et la retirer coûterait un `unsafe` pour rien. Sans jeton valide, refus
  au démarrage. Le tube n'appartient qu'au parent ; le jeton garde la forme du
  protocole et refuse un flux branché par erreur.
- **stdout ne porte que des trames.** Le journal va dans un fichier : celui du
  coffre de test, ou `--log <fichier>`. Les erreurs de démarrage, avant le
  journal, vont sur stderr avec un code de sortie nommé.
- **Fin de session** : fin de stdin, `SIGTERM` ou `SIGINT`. Dans les trois cas,
  Orion fait ce que fait la fermeture de la fenêtre : il démonte le tunnel
  (`take_tunnel_down`), ferme le coffre, efface le coffre éphémère, puis sort
  avec 0. Une trame illisible ou trop grande ferme la session de la même façon,
  avec un code non nul.
- Une seule session par processus. Une seconde `Hello` est refusée, comme
  aujourd'hui.

### 5.3 Coffre de test

Il remplace la racine DPAPI et le scellement DPAPI de l'identité, dans ce mode
seulement. Rien ne change sous Windows ni pour la fenêtre Linux.

- **Emplacements** : tout `EnginePaths` (`root`, `vault`, `config`,
  `identities`, `log`) vit sous le dossier du coffre de test, `--vault-dir` ou
  le dossier éphémère ; `user_sid` et `user_process` valent `None`. Rien ne se
  lit ni ne s'écrit dans le `~/.config` de l'utilisateur.
  `relocate_legacy_vault` n'est pas appelé, et `LocalSettings` (`danger_*`)
  n'est pas lu : le coffre de test fixe lui-même ses deux dérogations.

- **Racine** : un fournisseur `TestRootKeyProvider` (`RootKeyProvider`) dans
  `orion-core`, compilé seulement avec la feature `headless` hors Windows.
  - Éphémère : 32 octets tirés par `aether::random` au démarrage, gardés en
    mémoire (`Zeroizing`), jamais écrits. Le coffre vit dans un dossier créé en
    0700 sous `$XDG_RUNTIME_DIR` (à défaut, le dossier temporaire du système),
    effacé à la sortie. Un arrêt brutal laisse des fichiers scellés sous une
    clé morte : illisibles.
  - Persistant : `--vault-key` est un fichier de 32 octets bruts, au
    propriétaire de l'utilisateur courant, en mode 0600 exact, sans lien
    symbolique. Sinon refus nommé, avant toute lecture du coffre.
    `--vault-dir` existe, appartient à l'utilisateur courant et est en 0700. Si
    le fichier de clé manque, Orion ne le crée pas : la campagne le crée une
    fois (§5.5), pour qu'une faute de frappe ne fabrique pas un second coffre.
  - `hardware_backed()` répond `false`. `VaultPosture` ne gagne aucun champ :
    elle dit ce qui est vrai (pas de racine matérielle, les deux dérogations
    posées), et c'est l'avertissement du journal qui nomme le coffre de test.
    Le protocole reste en version 4.
- **Identité** : le scellement de test est installé une fois pour le processus
  (`install_test_sealing`, comme `protected_root::install`), et les fonctions
  `seal`/`unseal` hors Windows s'en servent quand il est installé. Il couvre
  ainsi **toutes** les constructions du magasin, y compris celles d'`orion-core`
  par `for_current_user` (renouvellement, récupération, mise à jour de
  confiance). En mode test, `seal`/`unseal` chiffrent en AES-256-GCM (le conteneur
  `aether-vault`, comme le coffre) sous une clé dérivée de la racine de test,
  avec une étiquette de domaine propre à l'identité. Le format des fichiers
  scellés de Windows est inchangé.
- **Volume** : le coffre de test se déclare sur volume non chiffré
  (`allowing_unencrypted_volume(true)`) et sans racine matérielle
  (`allowing_software_keystore(true)`), puisque c'est sa nature.
- **Avertissement à chaque démarrage**, au niveau `WARN`, comme les modes
  `danger_*` : « COFFRE DE TEST : aucune protection des secrets ; machine
  d'essai seulement », avec le chemin du coffre persistant s'il y en a un.

### 5.4 Bibliothèque Python

`scripts/orion_headless.py`, sans dépendance hors de la bibliothèque standard :

- `OrionHeadless(binary, vault_dir=None, vault_key=None, dry_run=False,
  log=None)`, gestionnaire de contexte. Il tire le jeton, lance le
  sous-processus, envoie `Hello` et vérifie la version.
- `call(command: dict, timeout) -> dict` : envoie une `Request`, attend la
  `Reply` de même `id`. Une erreur du moteur lève `EngineError(message)`.
  Pendant l'attente, les événements reçus sont mis en file.
- `wait_event(predicate, timeout) -> dict` : consomme la file jusqu'au premier
  événement qui répond `True`, ou lève `TimeoutError` en listant les types
  d'événements vus.
- `close()` : ferme stdin, attend la sortie (délai borné), puis `SIGTERM`, puis
  `SIGKILL`. Le code de sortie est rendu.
- Les limites de taille des trames reprennent `limits`. `PROTOCOL_VERSION` est
  une constante du module, et un test vérifie qu'elle égale celle de
  `wire.rs`.
- **Rien de secret dans les journaux** : la bibliothèque ne journalise que le
  nom de la commande, l'`id`, la durée et le type d'événement, jamais les
  contenus.

### 5.5 Campagne

- **Préparation unique** (TESTING.md) : sur la machine de dev, créer le dossier
  du coffre (0700) et le fichier de clé (32 octets, 0600). Lancer un Orion
  headless persistant et enrôler le poste de test par le canal :
  `BeginEnrollment` avec l'invitation, `ExportPendingRequest`, signature par un
  opérateur dans l'Orion Windows (toucher réel), puis `ImportProfile` du
  document signé. Un petit script, `scripts/orion_headless_enroll.py`, guide ces
  étapes et s'arrête pendant la signature.
- **Scénario « PSK réellement posé dans le slot WireGuard »** dans
  `target_campaign.py` :
  1. sans coffre de test configuré, il reste « hors portée », avec la raison ;
  2. lancer Orion headless (coffre persistant, backend réel) ; `SelectProfile`,
     `Connect` ; attendre l'état `Up` et l'événement `Protection` avec un PSK
     `MlKem`. Une protection `Static` ou `None` est un **échec**, pas un délai
     dépassé ; un tunnel qui ne monte pas dans le délai aussi ;
  3. lire le slot PSK du pair côté client (`wg show <iface> preshared-keys`) et
     côté gateway (SSH, même commande) : les deux sont renseignés et égaux. On
     compare des empreintes SHA-256 calculées de chaque côté : aucun PSK
     n'apparaît dans le rapport ni dans les journaux ;
  4. `RenewPsk`, dont la réponse `Unit` dit que le renouvellement a démarré ;
     attendre `Renewal { in_flight: false }`, qui en marque la fin quel qu'en
     soit l'issue ; la réussite se lit sur le plan de données : les deux slots
     ont changé et restent égaux. Aucun événement nouveau ;
  5. `Disconnect`, puis vérifier que l'interface cliente a disparu ; fermer la
     session et vérifier le code de sortie 0.
- L'identité et la clé WireGuard de test sont propres à la machine d'essai : un
  pair à part dans `network.toml`, jamais utilisé par un Orion de la fenêtre.
  Deux clients ne se disputent donc pas le même slot.

## 6. Sécurité

- **Le coffre de test ne protège rien** : en persistant, la clé est sur le même
  disque que le coffre. C'est assumé et dit à chaque démarrage. Il n'existe que
  dans une build `headless`, Linux, jamais livrée (§5.1). L'identité de test est
  une vraie identité du domaine : elle se révoque comme une autre si la machine
  d'essai est perdue, et la recette le rappelle.
- **Aucune élévation dans Orion** : la capacité réseau est posée de l'extérieur,
  sur le seul binaire d'essai.
- **Aucun port ouvert** : seul le parent tient les tubes. Le jeton quitte
  l'environnement dès sa lecture ; un processus du même utilisateur qui le lit
  avant ne gagne rien que le parent n'ait déjà (même compte, mêmes droits).
- **Les trames peuvent porter des secrets** (clé privée adoptée, PSK proposé).
  Elles ne transitent que par les tubes ; la bibliothèque ne les journalise
  pas ; le journal d'Orion garde ses règles actuelles.
- **Rien ne change pour la fenêtre et pour Windows** : les seams du §5.3 sont
  sous la feature `headless`, et les tests existants de la fenêtre restent
  inchangés.
- ADR-006 reçoit un amendement daté : le coffre de test, sa portée, et pourquoi
  il ne contredit pas §3 (aucun secret de production, build jamais livrée).

## 7. Tests

Rust, sous WSL2 et dans la régression :

- `HeadlessArgs` : options seules et combinées, `--vault-dir` sans
  `--vault-key` refusé, mode inconnu refusé, refus sans la feature.
- `TestRootKeyProvider` : éphémère, deux démarrages donnent deux racines ;
  fichier de clé de mauvaise taille, en 0640, d'un autre propriétaire, ou lien
  symbolique : refus nommé ; dossier en 0755 refusé.
- Identité : un aller-retour `seal`/`unseal` sous la racine de test ; une autre
  racine n'ouvre pas ; le format Windows n'est pas touché.
- Session headless de bout en bout sur `duplex`, backend simulé : `Hello` avec
  mauvais jeton refusé ; `GetState` ; `SaveProfile` puis `Connect` ; un
  événement d'état arrive ; la fin de stdin démonte le tunnel simulé et efface
  le coffre éphémère.

Python :

- la bibliothèque contre `orion --headless --dry-run` : `Hello`, `call`,
  `wait_event`, délai dépassé, erreur du moteur, fermeture propre. Joué par
  `scripts/regression.sh` (binaire `headless` construit en debug) ;
- l'égalité de `PROTOCOL_VERSION` entre Python et Rust.

Sur cible : le scénario du §5.5, joué par `target_campaign.py`.

## 8. Documentation

- `docs/testing/TESTING.md` : « Limite connue : le slot PSK côté client »
  devient la description du mode headless, de sa préparation unique et du
  scénario.
- ADR-006 : amendement daté du coffre de test (§6).
- `docs/ROADMAP.md` : la ligne « mode headless d'Orion » de l'outillage (§3).
- Commentaire en tête de `main.rs` : le troisième aiguillage.

## 9. Laissé au réalisateur

- Le nom exact de la feature (`headless`) et du type d'arguments, s'il existe un
  meilleur voisin dans `orion_engine::lifecycle`.
- Comment joindre stdin et stdout en un seul flux pour `serve_until`
  (`tokio::io::join` ou équivalent).
- L'étiquette de domaine de la dérivation de clé d'identité, et la façon de
  passer la racine de test à `ProtectedIdentityStore` sans toucher au chemin
  Windows.
- Les noms des codes de sortie nouveaux, à côté de ceux de `lifecycle`.
- Le découpage des événements à attendre pour « négociation faite » et
  « renouvellement réussi », d'après les `ClientEvent` existants.
