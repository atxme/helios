# ECARTS — Registre des écarts

Statut : non normatif, voir [README §1](README.md#1-statut). Ce registre liste ce
que le logiciel ne tient pas encore ; les textes à changer sont dans
[SPEC-A-CORRIGER](SPEC-A-CORRIGER.md). Il reste en place après la disparition de
[REPRISE](REPRISE.md), qui ne garde que les contradictions entre anciens documents.

## 1. Règles

- **Priorité** : `P0`, une garantie de sécurité annoncée peut être fausse sans que
  l'exploitant le sache ; `P1`, une exigence importante n'est pas tenue ou une
  réponse trompe l'administrateur ; `P2`, le reste.
- **Livraison** : un `P0` bloque ; un `P1` bloque sauf acceptation écrite du
  responsable ; un `P2` ne bloque pas. Cette règle est **proposée** : elle ne vaut
  qu'une fois validée par le responsable.
- **Décision** : elle revient au responsable du projet pour tous les écarts. Une
  recommandation n'est pas une décision.
- Un écart est soldé quand la preuve demandée existe et qu'elle est consignée au
  [VTR](VTR.md). Il passe alors au §4 ; son numéro n'est pas réutilisé.
- Une exigence contredite par un écart ouvert est « non conforme » dans la
  [RTM](RTM.md), même si tous ses tests passent.

## 2. Vue d'ensemble

État : `à décider` ; `correction annoncée` quand la campagne formelle en propose une ;
`décidé, à corriger` ou `décidé en partie` quand le responsable a tranché. La décision
est au §3.

| ID | Priorité | Écart | Exigences | Conséquence | État |
| --- | --- | --- | --- | --- | --- |
| ECA-04 | P1 | certificat PQ trop long accepté | SRS-PKI-048 | une identité peut durer plus que prévu | décidé, à corriger |
| ECA-09 | P1 | clé d'émission d'Astra en clair | SRS-SEC-012, SYS-20 | une copie du volume permet de renouveler des postes admis | à décider |
| ECA-10 | P1 | route de pare-feu sans effet | aucune | l'administrateur croit sa règle appliquée | à décider |
| ECA-37 | P1 | trafic en clair pendant la première négociation | SYS-12, SRS-ORI-024 | bloquer le port de négociation suffit à laisser le poste en clair ; l'échec est affiché | décidé, à corriger |
| ECA-44 | P1 | renouvellement de certificat bloqué après une validation perdue | SRS-PKI-012 | tous les renouvellements suivants échouent, jusqu'à l'expiration du certificat du poste | correction annoncée |
| ECA-45 | P1 | rotation de gateway après un abandon | SRS-PKI-042 | aucun poste ne peut suivre la rotation suivante | décidé, à corriger |
| ECA-46 | P1 | retrait par l'API annoncé avant d'être appliqué | SRS-ADM-006 | un échec de l'orchestrateur laisse le pair actif après une réponse de succès | correction annoncée |
| ECA-14 | P2 | nom de test trompeur | aucune | un relecteur peut croire l'inverse du comportement | à décider |
| ECA-16 | P2 | réamorçage du générateur | SRS-NEG-046 | aucun effet connu | à décider |
| ECA-17 | P2 | aléa TLS du port public | SRS-NEG-046 | aucun effet connu | à décider |
| ECA-18 | P2 | deux copies d'AWS-LC | SRS-NEG-048 | la bannière nomme la mauvaise version | à décider |
| ECA-19 | P2 | version minimale de Rust non imposée | aucune | compilation possible avec une chaîne trop ancienne | à décider |
| ECA-21 | P2 | champs de version absents de la récupération | aucune | aucun effet connu | à décider |
| ECA-22 | P2 | empreinte de fragment | aucune | une seconde implémentation serait incompatible | à décider |
| ECA-23 | P2 | signature du document hors ligne | aucune | une seconde implémentation serait incompatible | à décider |
| ECA-35 | P2 | révocation programmée non disponible | SRS-PKI-044 | il faut révoquer au moment voulu, pas à l'avance | à décider |
| ECA-38 | P2 | révocation répétée refusée par la gateway | aucune | l'identité reste révoquée, mais l'approbation d'Astra peut rester en attente | décidé, à corriger |
| ECA-43 | P2 | Internet reste coupé après une connexion échouée | SRS-ORI-026 | en tunnel complet, l'utilisateur doit cliquer sur « Déconnecter » pour retrouver son accès | décidé, à corriger |
| ECA-47 | P2 | corps d'API préparé avant un retrait | aucune | le pair retiré est réadmis ; une interface montante peut reprendre son ancienne valeur | décidé, à corriger |
| ECA-48 | P2 | épingles contredites par retrait puis réadmission | aucune | l'ancien certificat reste accepté ; l'API refuse ensuite toute modification | correction annoncée |
| ECA-49 | P2 | révocation dont l'époque saute | aucune | le poste rejette toute la mise à jour de confiance | décidé, à corriger |
| ECA-50 | P2 | rotation de la clé de service d'Astra non réalisée | aucune | une clé compromise impose un réenrôlement | décidé, à corriger |
| ECA-51 | P2 | alerte de redémarrage qui disparaît | SRS-OPS-008 | la gateway signe avec une feuille retirée sans le dire | correction annoncée |
| ECA-52 | P2 | PSK sans suivi après certains échecs | SRS-PSK-053 | cas rares : le PSK reste dans l'interface au-delà de sa limite | correction annoncée |
| ECA-54 | P1 | registre de certificats supprimé | aucune | un certificat révoqué peut être accepté de nouveau | décidé, à corriger |

## 3. Détail

ECA-24 à ECA-34, ECA-41 et ECA-44 à ECA-54 viennent de la campagne formelle, qui suit aussi ECA-04 :
`formal/governance/corrections/fixes.yaml`, branche
`docs/verification-formelle-v5`, relevé le 25 décembre 2026. La table des
identifiants, et qui corrige quoi, sont dans
[FORMAL-MAPPING §8](FORMAL-MAPPING.md#8-écarts).

| ID | Constat | Choix à faire | Preuve attendue |
| --- | --- | --- | --- |
| ECA-04 | V5 §3.4 borne un certificat PQ à 825 jours. L'émission l'applique partout ; la vérification, non. V5 le reconnaît (D-65). | **décidé le 23 décembre 2026 (DEC-23) :** refuser à la vérification au-delà de 825 jours. Reste à confirmer que la règle vaut pour la gateway comme pour le client, et à compter d'abord les certificats déployés qui la dépassent | test de refus à la vérification, des deux côtés |
| ECA-09 | ADR-008 §3 dit la clé d'émission d'Astra « scellée ». Le code l'écrit en clair dans un fichier privé `0600` du volume (`door/issuer.rs`), en appelant cela « seal ». Qui copie ce volume, sauvegarde comprise, obtient la délégation jusqu'à son échéance. | chiffrer cette clé, ou écrire dans l'ADR qu'elle ne l'est pas | signature impossible à partir d'une copie du volume, ou risque accepté par écrit |
| ECA-10 | `POST /api/firewall/rules` répond avec succès et journalise « Custom nftables rules applied », mais n'applique rien. Le pare-feu n'est pas affaibli ; l'administrateur est trompé. | retirer la route, ou la faire échouer explicitement | la route est absente ou répond par une erreur |
| ECA-14 | Le test `undelivered_commit_restores_the_previous_slot` vérifie aujourd'hui l'inverse de son nom : après la signature du commit, rien n'est restauré. Le nom date de la v4. | renommer le test | test renommé |
| ECA-16 | V5 §4.3 exige un réamorçage du générateur avant chaque clé privée. Le code ajoute une entrée supplémentaire, ce qui ne force pas ce réamorçage. Limite reconnue dans `aether::random` et TESTING, pas dans la spécification. | assouplir la règle avec sa justification, ou changer d'interface de bibliothèque | règle ou code aligné |
| ECA-17 | V5 §4.3 place les clés TLS sous le générateur d'AWS-LC. Les secrets de session TLS du port public viennent de `ring`. Même statut que ECA-16. | passer QUIC sur AWS-LC, ou restreindre la règle | règle ou code aligné |
| ECA-18 | `Cargo.lock` contient deux AWS-LC : `aws-lc-sys` 0.47.0 sous `aws-lc-rs`, et 0.45.0 que `aether` appelle directement pour l'aléa **secret**. Les tirages secrets et publics viennent donc de deux copies de la bibliothèque, alors que `aether::random` affirme un moteur unique. La bannière de démarrage nomme la version d'`aws-lc-rs`, pas celle qui tire les secrets. Aucune faiblesse connue n'en découle. | aligner `aws-lc-sys` sur la version d'`aws-lc-rs`, et le contrôler en CI | une seule version dans `Cargo.lock` |
| ECA-19 | La version minimale de Rust, 1.100, est déclarée à la racine de `Cargo.toml`, mais aucun crate n'en hérite (`rust-version.workspace`). Cargo ne l'impose donc pas : une chaîne plus ancienne compile sans avertissement. La CI, elle, est épinglée. | faire hériter les crates | refus de Cargo avec une version plus ancienne |
| ECA-21 | ROTATION §7.5 place `format_version` et `protocol_version` dans la demande de récupération d'une identité expirée. Le code n'a pas ces champs et ne les signe pas ; seul le domaine `…-v5` distingue la version. | ajouter les champs au prochain format, ou corriger ROTATION | texte et octets identiques |
| ECA-22 | ROTATION §8.1.1 calcule l'empreinte d'un fragment sur les objets complets. Le code hache leurs empreintes. La liaison aux objets est équivalente, les octets diffèrent. | corriger ROTATION | texte et octets identiques |
| ECA-23 | ROTATION §8.4 fait signer le document hors ligne sous une forme JCS. Le code signe une forme binaire à empreintes. | corriger ROTATION | texte et octets identiques |
| ECA-35 | Le format signé prévoit une révocation à effet futur. Astra la refuse, et la gateway appliquerait aussitôt celle qu'elle recevrait. Seul Orion sait la retenir, pour une gateway. | réaliser la conception de SDD-MEC-14, ou retirer la fonction | test de retenue, d'échéance et de redémarrage sur la gateway |
| ECA-37 | ADR-001 §3 bis, avant son amendement, disait l'adaptateur créé à la connexion et jamais démonté sur échec, pour qu'un attaquant qui bloque l'UDP n'obtienne aucun octet en clair. Pour un profil Helios, Orion ne le monte qu'après la réponse de la gateway, à la pose du PSK candidat (`negotiation.rs`). Pendant ces essais, puis après leur échec, le trafic part en clair. | **décidé le 24 décembre 2026 :** les flux destinés au tunnel sont bloqués dès la demande de connexion, donc tout Internet en tunnel complet ; ils sont rétablis si elle échoue. Conception : SDD-MEC-19 | capture sur l'interface physique, sous Windows, port de négociation bloqué |
| ECA-38 | ROTATION §4.2 rend sans effet la répétition d'une décision aux octets identiques. Orion l'applique depuis D-115 (SRS-PKI-061). La gateway refuse encore la répétition (D-123) : après une réponse perdue, l'approbation d'Astra n'est jamais consommée. | **décidé le 25 décembre 2026 :** aligner la gateway : elle garde en mémoire l'empreinte de la dernière révocation appliquée, et répond au même envoi par un succès sans effet. Rien n'est écrit sur disque ; après un redémarrage, la répétition est de nouveau refusée | règle écrite et test de répétition identique |
| ECA-43 | Quand une connexion demandée échoue après la pose du PSK, Orion garde exprès l'adaptateur monté (`negotiation.rs`, fonction `connect_with_key_negotiation`). Deux tests verrouillent ce choix : `adapter_stays_mounted_after_failure` et `failed_handshake_keeps_the_adapter_until_explicit_disconnect`. C'était la règle de l'ADR-001 ; elle a changé. | **décidé le 24 décembre 2026 :** rétablir l'accès dès l'échec affiché. À livrer avec ECA-37 (SDD-MEC-19) | test d'un échec avant et après la pose ; les deux tests cités sont à réécrire |
| ECA-44 | (D-156, D-157) Orion ne purge pas un candidat dont le bail est échu : tout nouveau grant est refusé, récupération comprise, même après redémarrage. Reproduit par la campagne. Une validation renvoyée après une réponse perdue est signée de nouveau, donc refusée. | la campagne propose de remplacer le candidat échu sur présentation d'un grant vérifié, et de renvoyer la validation à l'identique | validation perdue, bail échu, renouvellement suivant réussi |
| ECA-45 | (D-136, D-139) Astra oublie un abandon après deux secondes : la transition abandonnée redevient publiable. L'abandon n'est jamais servi aux postes, contre ROTATION §6.3. Une remplaçante peut porter la même époque, contre SRS-PKI-042. | **décidé le 25 décembre 2026 :** appliquer ROTATION §6.3 et ADR-008 §8 : l'époque est consommée, et le poste accepte l'abandon signé sans détenir la transition annulée | abandon, puis rotation suivante suivie par un poste |
| ECA-46 | (D-125) Le retrait par l'API répond `200` après deux contrôles. Si l'orchestrateur échoue ensuite, le pair reste actif (par lecture). Un pair admis au fichier mais pas encore appliqué reçoit `404`. | dire l'échec à l'appelant, comme la commande locale | orchestrateur en échec : la réponse ou l'état le dit |
| ECA-47 | (D-126, D-131) Un corps de `POST /api/network` préparé avant un retrait réadmet le pair. Une requête construite avant un changement de `wan_iface` rétablit l'ancienne valeur. | **décidé le 25 décembre 2026 :** `GET` rend un jeton de version et `POST` l'exige ; il couvre aussi les interfaces montantes. Un script qui modifie le réseau par l'API doit donc lire avant d'écrire | requête préparée avant le changement : `409` |
| ECA-48 | (D-127) Retirer un pair puis le rajouter avec d'autres épingles garde la fiche du registre. Des épingles refusées restent au fichier, et toute modification par l'API répond `409`. | contrôler aussi les pairs ajoutés ; dire au journal comment débloquer | réadmission sous d'autres épingles refusée |
| ECA-49 | (D-130, D-138) Un poste qui n'a jamais vu l'époque 1 refuse l'époque 2 et rejette tout le lot. Une seconde révocation des mêmes feuilles rend la première méconnaissable. | **décidé le 25 décembre 2026 :** accepter une révocation bien signée d'époque supérieure ; tenir pour sans effet celle dont toutes les feuilles sont déjà révoquées | poste neuf devant la seule époque 2 |
| ECA-50 | (D-143) ROTATION §12.1 déclare cette rotation obligatoire. Rien ne la produit ni ne la distribue. | **décidé le 25 décembre 2026 :** la reporter, et l'écrire dans ROTATION §12.5. D'ici là, une clé compromise impose un réenrôlement | selon la décision |
| ECA-51 | (D-158) Après la promotion, un démon lancé avant `activation_at` signe avec la feuille retirée et n'affiche plus d'alerte. | comparer les feuilles servies à celles qu'un démarrage servirait | alerte encore présente après `not_after` |
| ECA-52 | (D-153) Quand la restauration d'une première négociation est refusée, un PSK `ml_kem` reste sans échéance côté Orion. Les deux autres cas, D-154 et D-155, sont corrigés en Orion 7.9.3. | correction proposée par la campagne | un essai de restauration refusée |
| ECA-54 | ROTATION §10.2 fait revenir la gateway aux empreintes de `network.toml` quand le registre est absent. Un registre effacé par erreur ou exprès a le même effet : les révocations sont oubliées. | **décidé le 25 décembre 2026 :** refuser de démarrer si un registre a déjà existé, comme pour un registre illisible. Une gateway qui n'en a jamais eu démarre comme aujourd'hui | registre effacé : refus nommé ; installation sans registre : démarrage |

## 4. Écarts soldés

| ID | Constat | Résolution |
| --- | --- | --- |
| ECA-20 | Sans `--dev`, `heliosd run` passait seul en simulation sous WSL2 quand le module WireGuard n'y était pas chargé, contre SRS-TUN-009. | détection retirée : `--dev` est obligatoire partout |
| ECA-24 | (D-81) Une requête d'API construite avant un retrait pouvait réécrire le pair retiré et le réadmettre. | **décidé et corrigé le 24 décembre 2026 :** une modification est refusée (`409`) si la configuration ou le fichier a changé depuis ; un retrait ne l'est jamais pour cela (V5 §11.2). Preuves : `an_admission_does_not_undo_a_removal_applied_meanwhile`, `an_admission_does_not_undo_a_removal_not_read_yet`, `the_watcher_waits_once_for_the_writer_that_holds_the_file` |
| ECA-25 | (D-93) La table scellée ne disait pas à quelle admission un PSK appartient : un pair retiré démon arrêté, puis réadmis, retrouvait son ancien PSK ; une épingle ajoutée le faisait revenir au redémarrage. | **décidé et corrigé le 24 décembre 2026 :** chaque entrée porte l'empreinte de son admission, et un PSK d'une autre admission n'est jamais rendu, sans être détruit (V5 §11.1, SRS-ADM-040). Reste indétectable un pair réécrit à la main tel qu'il était. Preuves : `a_start_never_gives_a_psk_to_another_admission`, `a_readmission_while_the_daemon_was_stopped_does_not_give_the_old_psk_back`, `a_removal_and_readmission_read_at_once_drop_the_old_psk` |
| ECA-26 | (D-78) Changer les épingles d'un pair qui a une fiche au registre le coupait, sans révoquer son ancien certificat. | **décidé et corrigé le 24 décembre 2026 :** le changement est refusé ; il faut renouveler le certificat, ou révoquer, retirer et réadmettre (V5 §11.1). Preuves : `a_config_reload_with_pins_the_registry_contradicts_is_refused`, `new_pins_the_registry_contradicts_are_refused_and_the_rest_applied` |
| ECA-27 | (D-66) Orion acceptait un certificat de gateway auto-signé même si le profil a une ancre `CA-PQ`. | **décidé et corrigé le 24 décembre 2026 :** V5 §3.4 vaut partout, ROTATION est alignée (SRS-PKI-057). Preuves : `a_self_signed_gateway_leaf_is_refused_with_an_anchor`, `a_self_signed_gateway_leaf_is_refused_with_a_trust_block` |
| ECA-28 | (D-70) V5 §13 annonçait six négociations au plus par minute côté Orion. Le code peut en faire davantage. | **décidé et corrigé le 24 décembre 2026 :** le texte ne promet plus de nombre par minute ; la gateway seule limite le débit (V5 §4.5 et §13). La limite par adresse passe de 8 à 32 par minute, pour les postes d'un même site, et une adresse ne tient pas plus de 32 connexions à la fois (SRS-NEG-052). Preuves : `ten_peers_behind_one_address_can_each_make_three_attempts`, `a_source_holding_its_share_of_connections_is_refused_until_one_ends` |
| ECA-29 | (D-100) `peer remove` peut annoncer un retrait que le démon refuse d'appliquer à chaud : le pair reste admis jusqu'au redémarrage. | corrigé le 24 ou le 25 décembre 2026 : la commande interroge le démon et échoue en disant pourquoi si le retrait n'est pas appliqué. Preuve : `peer_remove_reports_a_prefix_change_the_running_daemon_refuses`. Reste ECA-46, côté API |
| ECA-30 | (D-101, D-108) Des erreurs de validation citent encore la valeur refusée. Une clé publique mal formée passe la validation et fait échouer la pose de tous les pairs. Un PSK statique qui ne fait pas 32 octets passe aussi, alors que V5 §9.1 le veut refusé au chargement (constaté par lecture). | corrigé le 24 ou le 25 décembre 2026 : clés et PSK mal formés refusés au chargement ; les erreurs ne citent plus la valeur (SRS-NEG-050, SRS-SEC-008, SRS-API-009) |
| ECA-31 | (D-104, D-110) Hors de l'état `up`, Orion garde le PSK et son reçu au-delà de 24 heures. Dans l'état `up`, il efface sa copie, mais le pilote WireGuard garde le PSK jusqu'au remplacement ou au démontage ; la gateway l'ayant retiré, il n'ouvre plus de session. | corrigé le 24 ou le 25 décembre 2026 : Orion retire le PSK à sa limite dans tous les états du tunnel, pilote compris. Reste ECA-52 |
| ECA-32 | (D-105) Après un recul d'horloge, un saut avant dans les 10 s peut faire tomber le tunnel jusqu'au handshake suivant. | corrigé le 24 ou le 25 décembre 2026 : soldé par le texte : V5 §12.4 dit la limite, et SRS-TUN-015 l'admet |
| ECA-33 | (D-107) L'état « pair posé sous clé aléatoire » n'apparaît que dans le journal ; deux scripts écrivent `network.toml` sans verrou. | corrigé le 24 ou le 25 décembre 2026 : `GET /api/status` publie la table non lue et chaque pair bloqué ; les deux scripts prennent le verrou (SRS-OPS-002, SRS-SEC-014) |
| ECA-39 | Un retrait refusé par le noyau laisse la clé en service jusqu'à un essai réussi, sans borne. | corrigé le 24 ou le 25 décembre 2026 : (D-112) au plafond, le pare-feu coupe tout le trafic du pair (V5 §12.3, SRS-PSK-058). La coupure tient tant que `heliosd` fonctionne. À constater sur un vrai noyau : VTP-SYS-04 |
| ECA-40 | V5 §11.2 refuse le commit si le fichier ne porte plus le pair avec son identité PQ. Le code (`raise_peer_floor`) vérifie qu'une identité PQ est présente, pas que c'est celle qui négocie. La fenêtre est celle de la relecture du fichier, PAR-49. | corrigé le 24 ou le 25 décembre 2026 : (D-113) les deux épingles du fichier sont comparées avant d'élever le plancher (SRS-PSK-057) |
| ECA-41 | (D-109) Orion compte un âge nul pour un handshake daté après l'heure courante (`controller.rs`, fonction `poll_handshake`). Si l'horloge du poste recule d'une heure, un handshake reste « frais » une heure de trop. La gateway, elle, ne tient jamais une date future pour fraîche. Constaté par lecture, non reproduit. | corrigé le 24 ou le 25 décembre 2026 : un handshake daté de plus de 150 secondes dans le futur n'est plus frais (V5 §12.4, SRS-PSK-022) |
| ECA-42 | V5 §13 étape 9 réserve `up` au commit vérifié. La surveillance d'Orion passe de `connecting` à `up` sur un simple handshake récent (`controller.rs`, fonction `poll_handshake`), y compris entre la preuve et le commit d'une négociation. Constaté par lecture, non reproduit. | corrigé le 24 ou le 25 décembre 2026 : (D-114) `up` attend un commit vérifié (SRS-PSK-059) |
| ECA-34 | (D-71) Les tests du magasin d'identité réel d'Orion n'avaient jamais tourné sous Windows. | exécutés par la CI Windows, neuf tests `sealed_store` passés (VTR-22) |
| ECA-36 | Si le moteur ou l'interface d'Orion meurt, l'adaptateur disparaît et le trafic du poste repart en clair. | **risque accepté par le responsable le 24 décembre 2026** : un Orion en panne ne doit jamais couper le poste (ADR-001 §3 bis, SEC-RIS-01). L'accès rétabli reste à constater sur cible (SRS-ORI-023) |
| ECA-53 | V5 §12.2 vidait un slot par une clé nulle : un pair `ml_kem` sans PSK négocié restait joignable avec sa seule clé WireGuard, après un redémarrage, un retrait à 24 h ou une première admission. | corrigé le 25 décembre 2026, par décision du responsable : clé aléatoire que personne ne détient (V5 §11.1, SRS-PSK-068). Constaté avec WireGuard du noyau sur le banc réseau (VTR-28). La reconnexion d'un vrai poste reste à essayer sur la gateway |
| ECA-10 | `POST /api/firewall/rules` répondait avec succès et journalisait « Custom nftables rules applied », sans rien appliquer. | corrigé le 25 décembre 2026, par décision du responsable : la route est retirée et répond `405`. Les règles viennent de la seule configuration ; `GET` les montre toujours |
| ECA-09 | ADR-008 §3 dit la clé d'émission d'Astra « scellée » ; le code l'écrivait en clair dans le volume. | corrigé le 25 décembre 2026, par décision du responsable : clé chiffrée sous une clé que `heliosd` dérive du TPM et remet en mémoire. Les fichiers en clair sont chiffrés au premier démarrage. Les copies du volume faites avant gardent l'ancienne clé : tirer une nouvelle délégation |
