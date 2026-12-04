# Orion headless sous Windows : qualifier le moteur réel

Statut : **proposition**, 4 décembre 2026. Choix de l'opérateur du même jour :
qualifier le **moteur** (pas la fenêtre), sur l'installation et le coffre réels
du poste, avec un profil d'essai à part ; un **relais headless** dans une build
d'essai qui lance le moteur élevé comme la fenêtre (approche 1).

## 1. Besoin

Le mode headless Linux (spec du 1er décembre 2026) a qualifié la négociation et
le slot PSK contre la vraie gateway, et `coverage.sh --e2e` a montré ce que
seules ces sessions atteignent. Mais tout le code propre à Windows reste hors
de portée : WireGuard-NT, le coffre sous `%ProgramData%` scellé par DPAPI et la
clé TPM de la machine, le moteur élevé de F11 et sa frontière (lancement,
tube nommé, admission). Les tests unitaires lancés depuis WSL ne le compilent
même pas, et la campagne Windows existante (`scripts/campaign-windows.ps1`) lit
encore `profiles.toml`, que la migration du coffre a supprimé : sa partie
gateway ne trouve plus de profil.

L'opérateur veut des **tests de niveau système, façon IVQ** : un pilote Python
joue des scénarios de bout en bout sur le moteur réel et observe le résultat de
l'extérieur, plus haut que les tests unitaires, avec une couverture qui inclut
le code Windows.

**Quand** (opérateur) : ces campagnes qualifient une version avant sa
livraison. L'opérateur est devant le poste, a quitté son Orion quotidien et
accepte que son tunnel soit coupé pendant le passage.

**Pourquoi le moteur et pas la fenêtre** (décision de l'opérateur) : toute la
sécurité (crypto, coffre, TPM, WireGuard-NT, négociation) est dans le moteur.
Un défaut de la fenêtre ne met pas la sécurité en cause.

Critère de réussite : depuis WSL, une commande joue sur le poste Windows le
scénario « tunnel, ML-KEM, PSK posé, renouvellement, déconnexion » contre la
gateway réelle, avec le moteur élevé réel, et produit un rapport de couverture
Windows de ces sessions.

## 2. Périmètre

Dans le lot :

- un relais `orion.exe --headless` (build d'essai Windows) qui lance le moteur
  élevé comme la fenêtre et relaie le canal sur stdin/stdout ;
- la compilation de cette build d'essai dans le dépôt Windows, pilotée depuis
  WSL ;
- le scénario Windows dans la campagne Python, piloté depuis WSL ;
- la couverture des sessions Windows (build instrumentée).

Hors périmètre :

- **la fenêtre** (Tauri, WebView) et **le MSI** : le relais n'est jamais livré ;
- **les gestes opérateur** à toucher FIDO2 : même raison que sous Linux ;
- **une VM Windows dédiée** : écartée pour l'instant, voir §4 ;
- **toute modification de l'admission du moteur** : elle est la frontière que
  l'on qualifie, pas un obstacle à contourner.

Anti-objectifs (ce qui ferait échouer le lot même s'il « marche ») :

- un moteur différent de celui que lance la fenêtre (autre chemin de démarrage,
  admission assouplie, coffre de test à la place du vrai) ;
- un relais présent dans une build release ou dans le MSI ;
- une campagne qui écrit dans le profil `poste-windows` ou qui démarre alors
  que l'Orion quotidien tourne encore.

## 3. Ce que le code fait aujourd'hui

- **Moteur élevé (F11).** La fenêtre (`asInvoker`) lance
  `orion.exe --engine --pipe … --ui-pid … --ui-created-at … --token …` par
  `ShellExecuteExW` avec le verbe `runas` (`engine_launch.rs`). Le moteur crée le
  tube, n'admet que le processus qui l'a lancé (PID, heure de création, **même
  image** que lui ; `orion_engine::pipe`), puis sert le protocole du moteur
  (`serve.rs`) : `Hello` avec le jeton, puis requêtes, réponses et événements.
- **Garde-fous du moteur** : il refuse de s'élever depuis un dossier qu'un
  non-administrateur peut modifier (`EXECUTABLE_DIR_WRITABLE`, code 4) et refuse
  une racine protégée atteignable par un non-administrateur
  (`PROTECTED_ROOT_REFUSED`, code 3). **En build debug, le contrôle du dossier
  d'exécution est sauté** (`engine_host.rs`, `engine_launch.rs`) et
  `wireguard-amd64.dll` est retrouvée dans `resources-windows/binaries` de
  l'espace de travail : un `orion.exe` debug tourne élevé depuis
  `target\debug`. C'est ainsi que l'opérateur fait tourner son Orion
  quotidien (build debug de son dépôt Windows).
- **Poste de l'opérateur** (relevé le 4 décembre 2026) : dépôt Windows
  `C:\Users\Christophe\StudioProjects\helios`, Rust 1.99 MSVC avec
  `llvm-tools`, **sans `cargo-llvm-cov`** ; Python 3.11 Windows présent ;
  l'installation `C:\Program Files\Orion` date de septembre (avant F11) et
  ne sert pas.
- **Coffre** : `EnginePaths::establish_for(&sid)` sous
  `%ProgramData%\helios\orion\<SID>`, indépendant du dossier d'installation. Une
  build d'essai installée ailleurs ouvre donc **le même coffre** que l'Orion
  quotidien : c'est le choix de l'opérateur (même coffre, profil d'essai à
  part).
- **Adaptateur** : nom fixe `orion0` (`net_pin::TUNNEL_IFNAME`).
- **Headless Linux** : `HeadlessArgs`, jeton dans `ORION_HEADLESS_TOKEN`,
  `run_session` sert le même protocole sur stdin/stdout ; la bibliothèque
  `scripts/orion_headless.py` le parle. Tout ce code est `not(windows)` ; un
  `compile_error!` refuse la feature `headless` en **release** Windows ; une
  build **debug** Windows avec la feature compile (pour la CI) et refuse
  `--headless` comme absent.

## 4. Approches

- **1. Relais headless dans une build d'essai (retenue).** `orion.exe
  --headless` lance le moteur exactement comme la fenêtre, puis relaie les
  octets entre stdin/stdout et le tube. Qualifie le moteur réel **et** la
  frontière F11 ; la bibliothèque Python sert telle quelle ; la build peut être
  instrumentée. Coût : un accord UAC par session.
- 2. Moteur dans le processus, comme sous Linux, lancé en administrateur.
  Plus simple, sans UAC, mais saute la frontière F11 (lancement, tube,
  admission), qui est du code de sécurité. Écartée.
- 3. Relais livré dans le MSI. Qualifie le binaire livré, mais sans couverture
  possible, et ajoute au produit un canal de pilotage par script du moteur :
  décision de sécurité (ADR). Écartée pour ce lot.
- Pilote Python branché directement sur le tube : impossible sans affaiblir
  l'admission (même image exigée). Écartée.
- VM Windows dédiée (TPM virtuel) : rejouable sans risque pour le poste, mais à
  préparer et à tenir. Écartée pour l'instant par l'opérateur ; rien dans ce
  lot ne l'empêche plus tard.

## 5. Conception

### 5.1 Le relais

- Même aiguillage que Linux : `HeadlessArgs::parse` reconnaît `--headless`, le
  jeton est lu dans `ORION_HEADLESS_TOKEN`. Sous Windows, seules les options
  utiles au relais sont acceptées (pas de `--vault-dir`, pas de `--dry-run` :
  le moteur réel n'a ni coffre de test ni backend simulé) ; toute autre option
  est refusée avec `BAD_ARGUMENTS`.
- Le relais lance le moteur **par le même code que la fenêtre** (`engine_launch`
  : `runas`, nom du tube, PID et heure de création du lanceur), en lui passant
  **le jeton reçu du pilote**. Il ouvre le tube avec les mêmes contrôles que la
  fenêtre (le moteur est bien le processus lancé), puis copie les octets dans
  les deux sens sans les interpréter : le `Hello` du pilote atteint le moteur
  tel quel, et c'est le moteur qui vérifie le jeton. Le relais n'a donc aucune
  logique de protocole à tenir à jour.
  - Conséquence assumée : le jeton apparaît sur la ligne de commande du moteur,
    exactement comme lorsque la fenêtre le lance.
- Fin de session : stdin fermé → le relais ferme le tube ; le moteur suit son
  cycle de vie actuel (déconnexion, sortie). Le relais attend la sortie du
  moteur et rend un code : celui du moteur si le canal s'est fermé proprement,
  sinon `HEADLESS_SESSION_BROKEN` (71). Refus UAC, moteur sorti avant le tube,
  élévation sous un autre compte : les codes et messages existants de
  `engine_launch`, sur stderr.
- **Un seul moteur à la fois.** Le relais refuse de démarrer si un autre
  `orion.exe --engine` tourne pour cette session Windows (l'Orion quotidien
  doit être quitté), avec un message qui le dit. Deux moteurs sur le même
  coffre et le même nom d'adaptateur ne sont pas un cas pris en charge. Le
  tunnel quotidien est donc coupé pendant une campagne : accepté par
  l'opérateur, la campagne qualifiant une version à livrer.
- **Verrous inchangés dans leur principe** : le relais n'existe que dans une
  build **debug** avec la feature `headless` ; le `compile_error!` release
  reste. Le code Windows du relais est `cfg(all(windows, feature = "headless"))`.

### 5.2 Build d'essai

- Pas d'installation : la build debug tourne depuis le `target\debug` du dépôt
  Windows, comme l'Orion quotidien de l'opérateur (§3). *Choix du rédacteur* :
  un dossier réservé aux administrateurs n'ajouterait rien, le contrôle qu'il
  servirait est sauté en debug, et le relais n'existe qu'en debug.
  - Limite assumée : les contrôles propres à la release (dossier d'exécution
    protégé) ne sont pas qualifiés par ces campagnes ; ils restent couverts
    par leurs tests unitaires et par la recette du MSI.
- Le pilote, depuis WSL, compile dans le dépôt Windows
  (`cargo build -p orion --features headless,wireguard`, par `cmd.exe`) et
  **refuse de continuer si le `HEAD` de ce dépôt n'est pas le commit à
  qualifier** ou s'il porte des modifications suivies : on qualifie une
  version précise. Il ne modifie jamais ce dépôt (ni `fetch`, ni `checkout`).
  *Choix du rédacteur.*
- `cargo-llvm-cov` manque sous Windows : la commande le vérifie et, s'il
  manque, s'arrête en donnant la commande d'installation
  (`cargo install cargo-llvm-cov --locked`).

### 5.3 Pilote et scénario

- Le pilote reste en Python dans WSL et réutilise `scripts/orion_headless.py`.
  WSL lance `orion.exe` (chemin Windows) par l'interopérabilité ; stdin/stdout
  passent.
- **Profil d'essai** `poste-essai-windows`, enrôlé une fois dans Astra depuis
  la fenêtre (geste FIDO2 humain), dans le coffre réel. Les campagnes n'agissent
  que sur lui : clé et adresse de tunnel distinctes de `poste-windows`, donc
  renouveler son PSK ne coupe pas le tunnel quotidien. Le nom du profil est
  passé au pilote, jamais deviné.
- Scénario, aligné sur la catégorie `orion` Linux : `select_profile`, `connect`,
  attente de `Up` et de la protection ML-KEM, slot PSK de la gateway posé pour
  la clé publique du profil (par ssh, comme aujourd'hui), `renew_psk`, slot de
  la gateway changé, **trafic dans le tunnel après renouvellement**, puis
  `disconnect` et adaptateur `orion0` absent.
  - Côté client, WireGuard-NT n'a pas de `wg show` utilisable depuis WSL. La
    preuve retenue est en boîte noire : après renouvellement, un échange dans le
    tunnel (requête à l'API interne de la gateway, `100.64.0.1`) n'aboutit que
    si les deux PSK sont égaux. *Choix du rédacteur.*
  - Cette requête part **du côté Windows** (`curl.exe` ou PowerShell lancé par
    l'interopérabilité), pas de WSL : le trafic de WSL2 passe par le NAT de
    Windows et rien ne garantit qu'il emprunte `orion0`. La poignée de main
    récente du pair côté gateway (`wg show … latest-handshakes`, par ssh)
    complète la preuve. *Choix du rédacteur.*
- **Une seule session moteur par campagne** : toutes les étapes du scénario
  passent dans la même session, pour un seul accord UAC, cliqué par
  l'opérateur présent. *Choix du rédacteur.*
- **Refus ou délai de l'UAC = échec** de la campagne, avec un message qui le
  nomme ; jamais un scénario sauté. *Choix du rédacteur.*
- Le profil d'essai s'obtient par l'enrôlement v5 normal (invitation Astra,
  demande, document signé) : c'est lui qui crée le pair et l'adresse de tunnel
  côté gateway. Le coffre tient déjà plusieurs profils ; `poste-windows` n'est
  pas touché.
- Prérequis vérifiés avant toute session, avec un message précis : build
  d'essai installée, profil d'essai présent, Orion quotidien quitté.

### 5.4 Couverture

- Build instrumentée (`cargo llvm-cov` sous Windows), dans le même dépôt (§5.2).
- **Risque à lever en premier** : l'élévation par `runas` ne transmet pas
  l'environnement du lanceur ; `LLVM_PROFILE_FILE` ne parvient donc pas au
  moteur. Le rédacteur du plan commence par un essai qui fixe la voie (par
  exemple le dossier de travail donné au moteur par `ShellExecuteExW`, où le
  runtime écrit `default_%m.profraw` par défaut, ou l'appel au runtime de
  profilage au démarrage d'une build instrumentée). Aucun argument nouveau du
  moteur (`EngineArgs` est fermé à quatre options).
- Le rapport Windows reprend la forme de `coverage.sh --e2e` : tests unitaires
  Windows des crates Orion, sessions, fusion, et `summary.txt` par crate et par
  fichier.

## 6. Contraintes

- Le moteur qualifié est celui que lance la fenêtre : mêmes arguments, même
  admission, même coffre, même backend.
- Aucune build release ni MSI ne contient le relais.
- Aucun secret affiché (jeton, PSK, clés) dans les journaux du pilote ou du
  relais.
- Règles du dépôt : régression locale avant fusion, aucun déclencheur CI
  nouveau sans accord, fusion par `scripts/version.py merge`.

## 7. Laissé au rédacteur du plan

- le découpage entre `engine_launch` (partagé avec la fenêtre) et le relais ;
- le mécanisme de détection d'un autre moteur ;
- la voie de couverture (§5.4), après l'essai ;
- le nom et la forme de la commande (script frère de `coverage.sh --e2e`, ou
  option) ;
- l'intégration dans `target_campaign.py` (catégorie à part, par exemple
  `orion-windows`) ou un script frère.
