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
| ECA-29 | P0 | retrait annoncé mais pas appliqué | SRS-ADM-006 | l'exploitant croit l'accès coupé alors qu'il ne l'est pas | correction annoncée |
| ECA-04 | P1 | certificat PQ trop long accepté | SRS-PKI-048 | une identité peut durer plus que prévu | décidé, à corriger |
| ECA-09 | P1 | clé d'émission d'Astra en clair | SRS-SEC-012, SYS-20 | une copie du volume permet de renouveler des postes admis | à décider |
| ECA-10 | P1 | route de pare-feu sans effet | aucune | l'administrateur croit sa règle appliquée | à décider |
| ECA-30 | P1 | validation de configuration incomplète | SRS-SEC-008, SRS-API-009, SRS-NEG-050 | une seule clé mal formée empêche la pose de tous les pairs | correction annoncée |
| ECA-37 | P1 | trafic en clair pendant la première négociation | SYS-12, SRS-ORI-024 | bloquer le port de négociation suffit à laisser le poste en clair ; l'échec est affiché | décidé, à corriger |
| ECA-14 | P2 | nom de test trompeur | aucune | un relecteur peut croire l'inverse du comportement | à décider |
| ECA-16 | P2 | réamorçage du générateur | SRS-NEG-046 | aucun effet connu | à décider |
| ECA-17 | P2 | aléa TLS du port public | SRS-NEG-046 | aucun effet connu | à décider |
| ECA-18 | P2 | deux copies d'AWS-LC | SRS-NEG-048 | la bannière nomme la mauvaise version | à décider |
| ECA-19 | P2 | version minimale de Rust non imposée | aucune | compilation possible avec une chaîne trop ancienne | à décider |
| ECA-21 | P2 | champs de version absents de la récupération | aucune | aucun effet connu | à décider |
| ECA-22 | P2 | empreinte de fragment | aucune | une seconde implémentation serait incompatible | à décider |
| ECA-23 | P2 | signature du document hors ligne | aucune | une seconde implémentation serait incompatible | à décider |
| ECA-31 | P2 | PSK gardé par Orion au-delà de sa limite | SRS-PSK-053, SRS-SEC-009 | un secret périmé reste en mémoire hors tunnel monté | correction annoncée |
| ECA-32 | P2 | double saut d'horloge | SRS-TUN-015 | coupure jusqu'au handshake suivant | correction annoncée |
| ECA-33 | P2 | état peu visible, scripts sans verrou | SRS-SEC-014, SRS-OPS-002 | diagnostic difficile ; modification perdue possible | correction annoncée |
| ECA-35 | P2 | révocation programmée non disponible | SRS-PKI-044 | il faut révoquer au moment voulu, pas à l'avance | à décider |
| ECA-38 | P2 | révocation répétée refusée au lieu d'être sans effet | aucune | aucun effet connu : l'identité reste révoquée | à décider |
| ECA-40 | P2 | identité PQ remplacée non comparée au commit | SRS-PSK-057 | un plancher peut être relevé sur la nouvelle identité du pair | à décider |
| ECA-39 | P2 | PSK encore en service si chaque retrait est refusé | SYS-04, SRS-PSK-058 | sans borne tant que le noyau refuse le retrait ; aucun cas observé | décidé, à corriger |
| ECA-41 | P2 | handshake daté du futur tenu pour frais par Orion | SRS-PSK-022 | après un recul de l'horloge du poste, un tunnel mort reste affiché `up` et n'est pas renégocié | à décider |
| ECA-42 | P2 | tunnel affiché `up` avant le commit | SRS-PSK-059 | l'interface peut annoncer un succès quelques secondes avant un échec | à décider |
| ECA-43 | P2 | Internet reste coupé après une connexion échouée | SRS-ORI-026 | en tunnel complet, l'utilisateur doit cliquer sur « Déconnecter » pour retrouver son accès | décidé, à corriger |

## 3. Détail

ECA-24 à ECA-34 et ECA-41 viennent de la campagne formelle, qui suit aussi ECA-04 :
`formal/governance/corrections/fixes.yaml`, branche
`docs/verification-formelle-v5`, relevé le 24 décembre 2026. La table des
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
| ECA-29 | (D-100) `peer remove` peut annoncer un retrait que le démon refuse d'appliquer à chaud : le pair reste admis jusqu'au redémarrage. | correction prévue | essai où le démon refuse la configuration ; la commande échoue et le dit |
| ECA-30 | (D-101, D-108) Des erreurs de validation citent encore la valeur refusée. Une clé publique mal formée passe la validation et fait échouer la pose de tous les pairs. Un PSK statique qui ne fait pas 32 octets passe aussi, alors que V5 §9.1 le veut refusé au chargement (constaté par lecture). | correction prévue | test avec une clé mal formée ; message sans la valeur |
| ECA-31 | (D-104, D-110) Hors de l'état `up`, Orion garde le PSK et son reçu au-delà de 24 heures. Dans l'état `up`, il efface sa copie, mais le pilote WireGuard garde le PSK jusqu'au remplacement ou au démontage ; la gateway l'ayant retiré, il n'ouvre plus de session. | correction proposée | test hors de l'état `up`, au-delà de 24 h |
| ECA-32 | (D-105) Après un recul d'horloge, un saut avant dans les 10 s peut faire tomber le tunnel jusqu'au handshake suivant. | la campagne propose de dire la limite dans V5 §12.4 | test du recul suivi d'un saut avant |
| ECA-33 | (D-107) L'état « pair posé sous clé aléatoire » n'apparaît que dans le journal ; deux scripts écrivent `network.toml` sans verrou. | correction proposée | état publié ; verrou pris par les deux scripts |
| ECA-35 | Le format signé prévoit une révocation à effet futur. Astra la refuse, et la gateway appliquerait aussitôt celle qu'elle recevrait. Seul Orion sait la retenir, pour une gateway. | réaliser la conception de SDD-MEC-14, ou retirer la fonction | test de retenue, d'échéance et de redémarrage sur la gateway |
| ECA-37 | ADR-001 §3 bis, avant son amendement, disait l'adaptateur créé à la connexion et jamais démonté sur échec, pour qu'un attaquant qui bloque l'UDP n'obtienne aucun octet en clair. Pour un profil Helios, Orion ne le monte qu'après la réponse de la gateway, à la pose du PSK candidat (`negotiation.rs`). Pendant ces essais, puis après leur échec, le trafic part en clair. | **décidé le 24 décembre 2026 :** les flux destinés au tunnel sont bloqués dès la demande de connexion, donc tout Internet en tunnel complet ; ils sont rétablis si elle échoue. Conception : SDD-MEC-19 | capture sur l'interface physique, sous Windows, port de négociation bloqué |
| ECA-38 | ROTATION §4.2 rend sans effet la répétition d'une décision aux octets identiques. La gateway et Orion refusent une révocation répétée, même identique. | aligner le code, ou écrire l'exception dans ROTATION | règle écrite et test de répétition identique |
| ECA-39 | Un retrait refusé par le noyau laisse la clé en service jusqu'à un essai réussi, sans borne. | **décidé le 24 décembre 2026 :** le retrait reste à 24 h et 100 Gio, comme V5 ; le plafond strict monte à 25 h et 120 Gio, ce qui rend le délai de détection conforme. Reste le retrait refusé, **sans urgence** : bloquer le pair au plafond (SDD-MEC-12) | essai avec chaque retrait refusé, jusqu'au plafond |
| ECA-40 | V5 §11.2 refuse le commit si le fichier ne porte plus le pair avec son identité PQ. Le code (`raise_peer_floor`) vérifie qu'une identité PQ est présente, pas que c'est celle qui négocie. La fenêtre est celle de la relecture du fichier, PAR-49. | comparer l'empreinte, ou écrire que la présence suffit | test avec une identité remplacée dans le fichier pendant la confirmation |
| ECA-41 | (D-109) Orion compte un âge nul pour un handshake daté après l'heure courante (`controller.rs`, fonction `poll_handshake`). Si l'horloge du poste recule d'une heure, un handshake reste « frais » une heure de trop. La gateway, elle, ne tient jamais une date future pour fraîche. Constaté par lecture, non reproduit. | aligner Orion sur la gateway (V5 §12.4), ou écrire la limite | test avec une horloge reculée |
| ECA-42 | V5 §13 étape 9 réserve `up` au commit vérifié. La surveillance d'Orion passe de `connecting` à `up` sur un simple handshake récent (`controller.rs`, fonction `poll_handshake`), y compris entre la preuve et le commit d'une négociation. Constaté par lecture, non reproduit. | attendre le reçu pour un profil Helios | test : handshake récent, commit retenu |
| ECA-43 | Quand une connexion demandée échoue après la pose du PSK, Orion garde exprès l'adaptateur monté (`negotiation.rs`, fonction `connect_with_key_negotiation`). Deux tests verrouillent ce choix : `adapter_stays_mounted_after_failure` et `failed_handshake_keeps_the_adapter_until_explicit_disconnect`. C'était la règle de l'ADR-001 ; elle a changé. | **décidé le 24 décembre 2026 :** rétablir l'accès dès l'échec affiché. À livrer avec ECA-37 (SDD-MEC-19) | test d'un échec avant et après la pose ; les deux tests cités sont à réécrire |

## 4. Écarts soldés

| ID | Constat | Résolution |
| --- | --- | --- |
| ECA-20 | Sans `--dev`, `heliosd run` passait seul en simulation sous WSL2 quand le module WireGuard n'y était pas chargé, contre SRS-TUN-009. | détection retirée : `--dev` est obligatoire partout |
| ECA-24 | (D-81) Une requête d'API construite avant un retrait pouvait réécrire le pair retiré et le réadmettre. | **décidé et corrigé le 24 décembre 2026 :** une modification est refusée (`409`) si la configuration ou le fichier a changé depuis ; un retrait ne l'est jamais pour cela (V5 §11.2). Preuves : `an_admission_does_not_undo_a_removal_applied_meanwhile`, `an_admission_does_not_undo_a_removal_not_read_yet`, `the_watcher_waits_once_for_the_writer_that_holds_the_file` |
| ECA-25 | (D-93) La table scellée ne disait pas à quelle admission un PSK appartient : un pair retiré démon arrêté, puis réadmis, retrouvait son ancien PSK ; une épingle ajoutée le faisait revenir au redémarrage. | **décidé et corrigé le 24 décembre 2026 :** chaque entrée porte l'empreinte de son admission, et un PSK d'une autre admission n'est jamais rendu, sans être détruit (V5 §11.1, SRS-ADM-040). Reste indétectable un pair réécrit à la main tel qu'il était. Preuves : `a_start_never_gives_a_psk_to_another_admission`, `a_readmission_while_the_daemon_was_stopped_does_not_give_the_old_psk_back`, `a_removal_and_readmission_read_at_once_drop_the_old_psk` |
| ECA-26 | (D-78) Changer les épingles d'un pair qui a une fiche au registre le coupait, sans révoquer son ancien certificat. | **décidé et corrigé le 24 décembre 2026 :** le changement est refusé ; il faut renouveler le certificat, ou révoquer, retirer et réadmettre (V5 §11.1). Preuves : `a_config_reload_with_pins_the_registry_contradicts_is_refused`, `new_pins_the_registry_contradicts_are_refused_and_the_rest_applied` |
| ECA-27 | (D-66) Orion acceptait un certificat de gateway auto-signé même si le profil a une ancre `CA-PQ`. | **décidé et corrigé le 24 décembre 2026 :** V5 §3.4 vaut partout, ROTATION est alignée (SRS-PKI-057). Preuves : `a_self_signed_gateway_leaf_is_refused_with_an_anchor`, `a_self_signed_gateway_leaf_is_refused_with_a_trust_block` |
| ECA-28 | (D-70) V5 §13 annonçait six négociations au plus par minute côté Orion. Le code peut en faire davantage. | **décidé et corrigé le 24 décembre 2026 :** le texte ne promet plus de nombre par minute ; la gateway seule limite le débit (V5 §4.5 et §13). La limite par adresse passe de 8 à 32 par minute, pour les postes d'un même site, et une adresse ne tient pas plus de 32 connexions à la fois (SRS-NEG-052). Preuves : `ten_peers_behind_one_address_can_each_make_three_attempts`, `a_source_holding_its_share_of_connections_is_refused_until_one_ends` |
| ECA-34 | (D-71) Les tests du magasin d'identité réel d'Orion n'avaient jamais tourné sous Windows. | exécutés par la CI Windows, neuf tests `sealed_store` passés (VTR-22) |
| ECA-36 | Si le moteur ou l'interface d'Orion meurt, l'adaptateur disparaît et le trafic du poste repart en clair. | **risque accepté par le responsable le 24 décembre 2026** : un Orion en panne ne doit jamais couper le poste (ADR-001 §3 bis, SEC-RIS-01). L'accès rétabli reste à constater sur cible (SRS-ORI-023) |
