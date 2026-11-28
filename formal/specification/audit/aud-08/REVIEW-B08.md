---
task: AUD-08
batch: B08   # partie Orion, enrôlement et admission, relecture indépendante
reviewed_commit: 9d997256   # tête du producteur ; code identique à la baseline fced071d
artifact: formal/specification/audit/aud-08/{code-map-orion.yaml, AUD-08-orion.md, check_code_map.py}
method: lecture seule (aucun cargo, build, test, outil de preuve ; aucun comportement d'exécution affirmé)
verdict: accepté sous corrections listées   # 5 corrections bloquantes (B-1 à B-5) conditionnent l'usage de la carte pour le commit, le plancher et les points d'annulation
---

# REVIEW-B08 : relecture de la carte du code Orion, enrôlement et admission, et de ses écarts D-31 à D-48

Préfixes : `K/` = `crates/orion-core/src/`, `B/` = `crates/orion-core/src/backend/`, `A/` = `crates/aether-key-negotiation/src/`, `E/` = `crates/orion-engine/src/`, `N/` = `crates/aether/src/`, `P/` = `crates/helios-provisioning/src/`, `S/` = `crates/astra-operator/src/`.
`§x:n-m` = `docs/specification/NEGOCIATION-DE-CLE-V5.md`, lignes `n-m`. Tout est constat de lecture ; une correspondance de trace n'établit pas la conformité du Rust.

## 1. Méthode et graines

- Code relu en entier : `A/client.rs` (20-297), `B/negotiation.rs` (15-520), `B/slot_renewal.rs` (1-228), `B/renewal.rs` (1-140), `B/controller.rs` (55-170, 290-345, 418-875), `B/wireguard.rs` (805-1075), `K/key_negotiation.rs` (60-98, 195-640, 696-800), `E/service/connection.rs` (30-400), `K/enrollment.rs` (57-72, 224-335), `S/signing/enrollment.rs` (160-271), `S/enrollment.rs` (280-350, 536-575), `P/admission.rs` (125-250, 318-395), `K/config.rs` (40-70, 296-322, 700-735, 940-998), `K/profile_import/json.rs` (100-275). Relu pour trancher : `N/key_negotiation/messages.rs` (175-205, 323-376, 555-700), `N/key_negotiation/mod.rs` (88-125), `N/key_negotiation/pq.rs` (60-135), `N/config.rs` (1000-1082), `N/certificates/x509.rs` (183-330), `K/trust_update.rs` (263-425), `K/certificates.rs` (660-730), `E/service/certificates.rs` (89-235), `E/service/lock.rs` (145-157), `E/service.rs` (608-632), `K/provisioning.rs` (1-60, 100-200), `crates/helios-api/src/lib.rs:390`, `crates/helios-api/src/provision.rs` (1-40), `crates/heliosd/src/commands/peer.rs` (55-110, 176-219), `P/certificates/staging.rs` (570-600), `AUD-08-gateway.md` (D-01 à D-30, lignes 283-313).
- Contrat lu directement : §3.3 (470-486), §4.5 (733-790), §7.2 (1024-1035), §7.4-§7.6 (1053-1193), §9.2 (1421-1435), §11.2 (1596-1610), §11.4-§11.5 (1653-1691), §12.1-§12.3 (1743-2010), §12.5 (2120-2175), §13 (2205-2345), §14 (2340-2385), §15.2 (2409-2530), §16 (2622-2640), §19 (2779-2795).
- Échantillons : `random.seed(20261204)` avant chaque tirage `random.sample` (30 `functions`, 20 `tests`, 15 `discarded_awaits`) ; scripts et sorties dans le répertoire jetable `scratchpad/review-aud08-b08/`.
- Recomptage des `.await`, `select!`, `timeout` entre la pose locale (`B/negotiation.rs:450`) et le commit, sur `commit_negotiated_slot`, `NegotiatedKey::confirm`, `ClientSession::confirm`, `renew_slot`, `run_renewal`, `settle_renewal`, comparé aux 65 `await_points`.

## 2. Script `check_code_map.py`

Reproduit : carte Orion `functions=251 states=4 transitions=24 await_points=65 discarded=30 tests=158 anchors_checked=468`, `ERRORS: 0`, TOTAL 95 / 65 / 30 ; sans argument (gateway) `functions=128 ... anchors_checked=644`, `ERRORS: 0`. Identique aux sorties collées dans `AUD-08-orion.md` §15.

**Diff du script** (`9e32a820..9d997256`, lu en entier) : aucune vérification affaiblie. Le fichier gateway reste la valeur par défaut ; `PART` et `REQUIRED` ajoutent des sections exigées pour `orion` ; `anchor_prefixes` et `PRE_RE` généralisent les préfixes `H/A/W/O` en `K/B/A/E/N/P/S` ; `REPORT` choisit le rapport par le nom de la carte ; le compte `states` accepte `tunnel_state`.
**Altérations testées sur copie** (script copié avec `D` redirigé vers un répertoire jetable, dépôt inchangé), toutes détectées : (A) un `await_points` retiré donne `await neither in await_points nor in discarded_awaits: K/key_negotiation.rs:717` ; (B) une plage de fonction décalée de 40 lignes donne `F-ok-selection: signature not in lines 235-237` ; (C) un `await_points.line` décalé d'une ligne donne deux erreurs (`has no await/select!/timeout` et `await neither in...`) ; (D) un `discarded_awaits` retiré donne `await neither ... : B/negotiation.rs:374`.
**Limites relevées (mineur)** : (a) un argument de chemin est remplacé par `D + basename` (`MAPFILE.split("/")[-1]`), donc un fichier passé hors du dossier est ignoré en silence au profit de celui du dépôt ; un nom ne contenant pas `code-map-` produit un rapport introuvable et le contrôle des ancres du `.md` est alors sauté sans message ; (b) le recomptage des `await` ne porte que sur `meta.files_read` choisi par le producteur : `endpoint_resolution`, `net_pin`, `identity_store`, `certificate_renewal` n'y figurent pas ; (c) `AWAIT` compte par ligne : deux `.await` sur une ligne n'en font qu'un ; (d) `exercises` n'est vérifié que par existence de l'id (voir §6) ; (e) les ancres du `.md` ne sont vérifiées que dans les bornes du fichier, pas pour leur contenu.

## 3. Écarts D-31 à D-48 (verdicts)

Verdicts : `confirmé par lecture` (C), `mal lu côté code` (MC), `mal lu côté contrat` (MK), `exagéré` (E), `nature à requalifier` (R), `non vérifiable par lecture seule` (NV).

| Id | Verdict | Code et contrat relus | Constat de lecture | Correction attendue du texte |
| --- | --- | --- | --- | --- |
| D-31 | **MK** (partiel) | `B/negotiation.rs:31,40,155-157,270-272` ; §11.4:1660-1661, §12.5:2155-2164, §4.5:751 | code : 3 tentatives, 11 s entre deux seulement ; §12.5:2159-2161 « n'est pas celui de deux secondes que cette section nommait à l'origine ... onze secondes » amende expressément §11.4 | Remplacer « le contrat porte les deux valeurs » par : §12.5 amende §11.4, le code est conforme à §12.5, §11.4:1660 est périmé (Q-02) ; pas un écart du code, une incohérence rédactionnelle |
| D-32 | **C** | `A/client.rs:56-77`, `K/key_negotiation.rs:230-250`, `B/negotiation.rs:475,226-254` ; §12.1:1745, §13:2338, §7.4:1064-1065 | ordre : lecture du commit sous 5 s (56-61) ; appariement des seuls identifiants (62-75) ; `connection.close` (76) ; retour `Ok` ; `commit.verify` (K:242-244) ; `?` (negotiation.rs:475) ; reçu (226-235) ; `Protection` (241) ; `Up` (254). Si `verify` échoue après la fermeture : `confirm` renvoie `Err`, pas de reçu, pas d'événement `Protection`, pas de `Up`, journal « non confirmée ... La gateway a restauré son slot » (262-268) alors que la gateway a signé (cas voisin de §11.5), nouvelle tentative après 11 s | Ajouter §7.4:1064-1065 aux clauses ; dire la suite d'un `verify` en échec (ci-contre) ; la fermeture est bien sans effet sur le slot (§12.1:1749) |
| D-33 | **C** | `B/mod.rs:124`, `B/wireguard.rs:1061-1072`, `B/negotiation.rs:484-495` ; §13:2324-2326, §11.2:1601-1606 | type `Option<Duration>` ; valeur = `SystemTime::now().duration_since(last).ok()` (mural) ; test `Some(age) if age <= prepared_at.elapsed()` (`Instant` monotone) ; erreur de lecture ou époque ≡ `None`. Un recul d'horloge murale après le handshake diminue `age` et peut admettre un handshake antérieur à `prepared_at` : faux positif, l'inverse de §11.2:1605 | Clause primaire : §13:2325 (« séquence ... progressé depuis la pose »). §11.2:1601-1606 décrit le contrôleur gateway ; « transposé au client » est une inférence à dire comme telle |
| D-34 | **C** (portée réduite) | `B/negotiation.rs:187,450,454`, `B/wireguard.rs:868-872,889` ; §13:2325, §12.3:1959-1976 | `prepared_at` pris à la ligne 187, avant la construction du profil et `up`. Adaptateur déjà monté (tentatives 2-3, réparation par handshake vieilli) : `up` prend la branche « déjà montée — reconfiguration » (868-872) ; §12.3:1965 dit que changer la configuration d'un pair ne réinitialise pas sa session. Un handshake antérieur à `prepared_at` est exclu par la comparaison ; un handshake sous ancien PSK tombé entre 187 et `configure_interface` (889) satisfait la condition, pour peu que la gateway l'accepte, ce qui exclut le cas où elle a déjà posé le candidat (réponse après pose, §13:2294) ; renouvellement : `rekey_peer` retire puis réinscrit le pair (990-993) | Dire que l'intervalle est borné par l'ordre gateway-pose puis réponse, que la condition ne porte pas le PSK, et que l'effet de `configure_interface` sur la session reste NV |
| D-35 | **C** | `B/controller.rs:313-331`, `B/negotiation.rs:226-236`, `B/slot_renewal.rs:142-147`, `B/renewal.rs:29-67` ; §12.3:1901-1903, `N/key_negotiation/mod.rs:96-121` | `InstalledNegotiation::new` appelle `Instant::now()` et `SystemTime::now()` au retour du commit ; octets lus ligne 226. 80 % de 86400 = 69120 s, 80 GiB ; échéance = `max(monotone, murale)` (65), donc l'échéance la plus proche : conforme sur ce point | Écart borné par l'attente du handshake (≤ 45 s) plus l'aller-retour du commit ; le texte peut préciser que `std::time::Instant` n'inclut pas toujours la suspension, compensé par l'horloge murale |
| D-36 | **C** | `B/controller.rs:739-767`, `B/renewal.rs:55-93`, recherche `psk_lifetime|NEGOTIATED_PSK|zeroi` sur `K/` et `E/` ; §12.2:1828, §12.3:1929-1932 | aucun code Orion n'efface le reçu ni le PSK à 100 % : seul `provisioning.rs:150` (hérité) lit la durée ; `RenewalClock::due` reste vrai après 100 %, `next_attempt` plafonne à 15 min, relances non bornées ; la reprise passe par le handshake vieilli (`B/controller.rs:700-733`). `psk_lifetime_secs` est validé dans `N/messages.rs:595-604`, hors des crates cherchés par le producteur | Préciser deux volets : zéroïsation à l'échéance (porteur absent) et arrêt des relances à 100 % (absent) ; citer `messages.rs:595-604` comme porteur de la vérification de la valeur signée |
| D-37 | **C** | `E/service.rs:608-632`, `E/command.rs:163-266`, `E/service/certificates.rs:89-181`, `E/service/connection.rs:275-290` ; §12.3:1909-1914 | seuls appelants de `controller.connect` : `start_connection` (commande `Connect`) et `renegotiate_on_stale_handshake` ; seul appelant de `renew_now` : `RenewPsk` ; aucune commande ni écouteur de changement de réseau, d'incident opérateur ; la rotation de certificat client s'achève par un journal (certificates.rs:152-160), sans renégociation de PSK ; `lock_watch.rs` ne traite que verrouillage et suspension | Étendre la recherche citée (certificates.rs et lock_watch.rs sont désormais lus) ; trois déclencheurs sur quatre sans porteur ; « reconnexion utilisateur » a le sien |
| D-38 | **C** | `B/negotiation.rs:257-273,282-290` ; §11.5:1668-1691 | le message « La gateway a restauré son slot précédent » vaut pour toute erreur de `commit_negotiated_slot` : vrai pour `up` et pour l'absence de handshake, faux pour un commit perdu ou invalide ; texte final (285-289) identique | RAS ; nature : message inexact, pas une clause |
| D-39 | **C**, nature **R** : écart | `B/slot_renewal.rs:124-141,59-98`, `B/tests.rs:964-981` ; §11.5:1677,1688-1691, §12.3:1988-2000 | §11.5 : après perte du commit Orion garde « nouveau PSK, posé à l'étape 7 », les deux PSK sont identiques et le tunnel fonctionne ; il renégocie. Code : `confirm().await?` (140) renvoie `Err`, `RestorePrevious` armée n'est pas désarmée et réinscrit l'**ancien** PSK : Orion repasse à l'ancien alors que la gateway a pu committer le nouveau ; le tunnel tombe jusqu'au handshake vieilli (150 s). Le test fixe ce comportement avec une erreur `"lost"`. Sur le cas « pas de handshake » la restauration est conforme à §12.3:1988-1992 ; le texte §12.3:1994-2000 ne porte que sur l'échec de réinscription | Requalifier en **écart** pour le seul cas de `confirm` en échec (commit perdu, invalide, rejeté) ; remplacer « le texte du §12.3 suppose un rollback gateway » par la citation de §11.5:1677,1688 ; citer le commentaire `B/slot_renewal.rs:38-41` (prémisse « la gateway restaure son slot », vraie en v4) |
| D-40 | **E** | `B/controller.rs:562-577,528-559`, `K/key_negotiation.rs:681` ; §7.5:1128-1129, §12.2:1831-1833 | code : `abort_task`, reçu retiré, envoi (≤ 2 s), reçu détruit en fin de `release_installed_psk`, puis `down()`. Cet ordre est celui de §7.5 (« zéroïse sa copie et démonte »). §12.2:1831-1832 (« release avant le démontage, puis la zéroïsation locale ») n'ordonne pas la zéroïsation contre le démontage de façon incompatible | Remplacer « les deux textes diffèrent » par : conforme à §7.5, §12.2 compatible par une lecture ; ambiguïté résiduelle seulement |
| D-41 | **C** | `B/controller.rs:428-445`, `B/tests.rs:333-348`, `E/service.rs:622-625` ; §12.2:1834-1841 | `Connect` d'un autre profil n'appelle pas `stop_connection` ; `connect` jette le reçu sans `release` ni `down()` ; l'adaptateur est reconfiguré (« déjà montée »). §12.2:1834 ne traite que la désinstallation ; contrat muet | Ajouter que ni `down()` ni `release` n'ont lieu et que le slot de l'ancien profil reste jusqu'au vieillissement (§12.4) |
| D-42 | **C**, nature **R** | `K/key_negotiation.rs:575-600`, `N/messages.rs:338-376`, `K/certificates.rs:680-708`, `K/certificate_renewal/trust_store.rs:268-284`, `K/trust_update.rs:270-325,363-409` ; §13:2300-2302 | un état de confiance avec feuille gateway active et suivante existe (`gateway.next_gateway_certificate`) mais n'est lu que par l'inventaire, la récupération et la mise à jour de confiance ; la négociation compare à la seule feuille du profil. Aucun écrivain de `settings.gateway_pq_certificate` trouvé hors import et brouillon (`K/`, `E/`) : NV (effet d'une rotation de feuille gateway) | Remplacer « état actif/suivant non trouvé » par la localisation de cet état et par l'absence de lecture dans la négociation ; nature : écart probable, NV pour l'effet |
| D-43 | **R** | `K/key_negotiation.rs:61-72,509-523,610` ; AUD-07 P23 (ligne 146) | P23 est « non spécifié », source implémentation seulement, et dit lui-même qu'il ne vise pas les renouvellements dans le tunnel : pas une clause du contrat. La promotion a lieu aussi au renouvellement (même `prepare_for_profile_via`). La note `AUD-08` « promotion écrite pendant un `.await` » est imprécise : l'impl (61-72) n'a aucun `.await` interne | Requalifier en observation sans clause (surplus) ; corriger la formule sur l'`.await` |
| D-44 | **C** (portée élargie) | `P/admission.rs:153-217,318-345,480-481`, `N/config.rs:1004-1082`, `P/certificates/staging.rs:574-599`, `heliosd/src/commands/peer.rs:58-110,176-206` ; tableau 3136 et §3.3:480-484 | aucune comparaison d'empreinte dans `admit_with_key_negotiation` ; un test admet deux pairs de clés différentes avec le même couple d'empreintes de l'aide (481, 335-345). Le registre (`assert_fingerprints_free`) n'est appelé que si un registre existe (`peer.rs:185`). Recherche sur `crates/` des deux champs : aucune autre comparaison | Citer §3.3:480-484 (admission, chargement initial, hot-reload, « nommant les deux clés WireGuard ») comme clause ; voir R-01 pour le chargement ; le registre nomme un pair, pas deux clés |
| D-45 | **E** | `S/signing/enrollment.rs:178,196-247`, `S/signing/mod.rs:215-232`, `N/certificates/x509.rs:183-196,239-262` ; §15.2 (aucune clause) | `assert_client_leaf(leaf, from, from)` ne vérifie que `not_before <= from` et `not_after > from` ; mais l'émetteur fixe lui-même `not_before/not_after = leaf_validity` (mod.rs:231-232) et refuse `1 <= 0` (178) : le contrôle est une cohérence a posteriori, sans effet pratique par lecture | Dire que la validité est imposée à l'émission et que le contrôle d'intervalle est affaibli sans conséquence lisible ; pas d'exécution requise |
| D-46 | **MC** | `K/profile_import/json.rs:187-209,212-231,243-265`, `K/enrollment_draft.rs:132-135`, `K/config.rs:51-53,957-988`, `E/service/profiles.rs:619-637` ; §14:2364-2370 | le seul import qui crée un profil Helios est le document signé v5 (`parse_v5`), qui refuse tout `mode`/`minimum_mode` autre que `ml_kem` (258-264) ; le v1 refuse tout bloc `key_negotiation` (224-229). `ml_kem` est le plancher maximal : suppression puis réimport ne peut pas abaisser le plancher d'un profil Helios. Le texte contredit `AUD-08-orion.md` §7 (« import refusé hors `ml_kem` ») | Retirer l'écart ou le reformuler : suppression locale puis création d'un profil `classic` de même nom n'est pas couverte par « déjà enregistré » (§14:2368) ; sans effet sur le plancher Helios |
| D-47 | **C** | `A/client.rs:56-57`, `A/endpoint.rs:117-134`, `A/server.rs:628` ; §4.5:745-760 | 5 s littéral côté Orion ; `COMMIT_DELIVERY_TIMEOUT` (endpoint.rs:120) n'est utilisée que par la gateway (server.rs:628) ; pas de ligne §4.5 pour ce délai | RAS |
| D-48 | **C** | `B/controller.rs:61-163,503-516`, `K/provisioning.rs:158-188`, `helios-api/src/lib.rs:390` ; §19:2791 | un profil `classic` avec `heliosd_url` et sans PSK appelle `POST /api/provision` après `up`, puis `backend.up` avec un PSK « négocié » (134) ; la route est servie par la gateway ; le chemin n'est pas le protocole v5 (clause littérale non violée), c'est un chemin hérité hors tableau §19. Il est testé (`B/tests.rs:567-640`) : il est vivant | Citer `lib.rs:390` ; dire qu'il est vivant et testé ; nature surplus inchangée |

## 4. Écarts manqués

| Id | Nature | Code et contrat relus | Constat de lecture |
| --- | --- | --- | --- |
| R-01 | absence | `N/config.rs:1004-1082` ; §3.3:482-484 | « l'admission, le chargement initial et le hot-reload refusent les doublons » d'empreintes TLS/PQ : `validate_peer_identities` contrôle VIP et clé publique seulement ; aucun porteur au chargement ni au rechargement dans `crates/` (grep des deux champs) |
| R-02 | écart | `K/key_negotiation.rs:458-471` ; §9.2:1433-1434, §16:2630 | la clé ML-KEM privée est déplacée dans `secret_key` (459) et tenue jusqu'à la fin du bras (471), donc après `derive_negotiated_psk` (466) ; le contrat exige l'effacement « immédiatement après décapsulation, avant la dérivation ». NV : l'effacement par le `Drop` du type `aws-lc-rs` (`N/pq.rs:101`) n'est pas lisible |
| R-03 | écart | `B/controller.rs:528-559`, `K/key_negotiation.rs:696-744` ; §7.5:1083-1087 | Orion n'essaie pas le `release` si le tunnel « ne transporte déjà plus de trafic » : aucun contrôle de fraîcheur du handshake avant l'envoi ; sur tunnel mort la tentative attend les 2 s |
| R-04 | NV | `K/key_negotiation.rs:681,717-722,756` ; §12.2:1832-1833 | « bornée à deux secondes » : `RELEASE_TIMEOUT` ne couvre que la requête HTTP ; `identities.load` (717) n'a pas de borne lisible |
| R-05 | surplus | `B/controller.rs:622-628,655-667,700-733`, `B/wireguard.rs:1061-1072` ; §12.3:1916-1918 | une erreur de lecture du backend vaut `None`, donc « handshake vieilli » : journal « aucun handshake depuis 150 s » et renégociation (budget de 3) sur une simple erreur de lecture |
| R-06 | surplus | `crates/helios-api/src/lib.rs:390`, `provision.rs:1-40` ; §19:2787-2795 | la gateway sert toujours `POST /api/provision` (PSK installé hors v5) ; absent de `AUD-08-gateway.md` ; à porter côté gateway, pas dans D-48 seul |

## 5. Autres points vérifiés sans écart

- Conformes par lecture, ou porteur identifié : vérifications de la réponse (§7.2, §13:2300-2306) : version, transaction, challenge, mode, clés, durée de confirmation `[1,45]`, `psk_lifetime_secs`, longueur du ciphertext, chaîne PQ, empreinte, signature (`N/messages.rs:338-376,557-626`).
- plancher Orion : événement `Protection` émis après le reçu (`B/negotiation.rs:241`) et élevé en tâche détachée, échec journalisé (`E/service/connection.rs:143-151,378-396`) ; §14 ne fixe pas d'instant pour Orion, la mention « après le commit, asynchrone » est exacte.
- PSK candidat laissé posé après un échec initial : conforme à §11.4:1655-1658 et §12.3:1994 (la garde ne vise que le renouvellement).
- seuils 150 s, 1-2-4-8-15 min, 3 renégociations, remise à zéro par handshake frais (`B/controller.rs:633`).
- invitation consommée avant émission : `S/signing/enrollment.rs:192-194` (`consume`, écriture `write_private_atomic` sous verrou, `S/enrollment.rs:288-347,536-543`) puis `with_anchors` / `vault.open` (198, `S/signing/mod.rs:200-209`) puis émission (200-233).
- conforme à §15.2:2506-2508.
- le credential `Opened` est obtenu par l'appelant avant (non lu).
- plancher d'une nouvelle admission : `P/admission.rs:160-162,237` et `peers.rs:149-151`, §14:2381.

## 6. `client_sequence` (12 étapes), points d'annulation, échantillons

**Séquence.** Les ancres des 12 étapes ont été relues dans l'ordre d'exécution (`A/client.rs`, `K/key_negotiation.rs`, `B/negotiation.rs`, `B/wireguard.rs`, `E/service/connection.rs`).
- Seule l'étape 12 est fausse, sur un point : son champ `difference` écrit « Floor persistence is after Up and asynchronous ».
- Par lecture, `sink(Protection)` (`B/negotiation.rs:241`) précède `sink(Up)` (254).
- Le puits lance `raise_key_negotiation_floor` (`E/service/connection.rs:143-151`), tâche détachée (`tokio::spawn`, 378) dont l'achèvement n'est ordonné ni avant ni après `Up`.
- Le `.md` §2 ligne 12 et §11 sont corrects.

**Points d'annulation entre pose et commit.**
- Présents dans les 65 : `B/negotiation.rs` 452 (`up`, sans `.await` interne), 454 puis 487 et 492, 475 ; `K/key_negotiation.rs:230` ; `A/client.rs:54,60` ; `B/slot_renewal.rs` 132, 134, 140, 146, 218-221.
- Sorties anticipées relues : `?` en `B/negotiation.rs:453,455,475`, `K/key_negotiation.rs:224,241,244`, `A/client.rs:46,54,55,61,69,71`.
- Manquant ou mal décrit : B-4, B-5, C-6 ci-dessous.

**`discarded_awaits` (15 sur 30, graine 20261204)** : 12 justes (verrous lus, DNS, chemin classique sans PSK), 3 erronés.
- `B/slot_renewal.rs:223` : point post-commit manquant (B-4).
- `E/service/connection.rs:264` : `settle_mount` appelle `stop_connection` (`E/service/lock.rs:151-155`), donc `release` puis `down` ; la raison « nomad lock » est incomplète.
- `B/controller.rs:134` : classé « legacy » mais pose un PSK par `backend.up` ; chemin vivant et testé (D-48).

**Fonctions (30 sur 251)** : `role` fausse 0 ; `role` réduit au texte « (no doc comment) nom » 7 (`ids`, `duplicate`, `with_ifname`, `parse_prefix`, `new`, `fingerprints`, `deserialize`).
- `calls`, `state_read`, `state_written` ou `locks` faux ou incomplets : 5 sur 30 (17 %).
- `registry_purge_lapsed` : `ids`, `read`, `expire`, `ConsumptionLock` et l'écriture du registre absents.
- `installed_new` : `RenewalClock::start` absent.
- `peer_admit` : verrous `s.network`, `peer_runtime`, aucun état lu ni écrit.
- `prepare_identity_for_connection` : `calls`, lecture et écriture du magasin d'identités vides.
- `mounted_profile` : verrou et lecture vides.

**Tests (20 sur 158)** : existent à la ligne citée 20/20.
- `asserts` : 19/20 justes ; `handshake_poll_moves_stale_tunnel_to_connecting_and_fresh_back_to_up` écrit « engine poll loop » alors qu'il appelle `poll_handshake` directement, profil `classic`.
- `exercises` : 1/20 faux ; `a_pending_request_is_exported_again_without_its_secrets` appelle la méthode `PendingEnrollment::request_file`, pas `pending_request_file`.
- Non vérifié par le corps : `leaves_that_do_not_certify_the_local_keys_are_refused` (passe par l'aide `matched`).
- Taux d'erreur : 2/20 = 10 %.

## 7. Constats sur la carte

**Bloquant**
- **B-1** D-39 : nature « ambigu » et motif faux (commit perdu ; §11.5:1677,1688-1691) ; à requalifier en écart (§3, D-39).
- **B-2** D-46 : écart faux sur le plancher (l'import impose `ml_kem`, plancher maximal ; `json.rs:258-264`) ; à retirer ou reformuler.
- **B-3** `client_sequence` étape 12, champ `difference` : « Floor persistence is after Up » est faux ; le lancement de l'élévation précède `Up` (241 contre 254).
- **B-4** point d'annulation manquant : `B/slot_renewal.rs:223` (`installed.lock().await` avant `settle_renewal`), fenêtre post-commit d'un renouvellement ; une destruction ici laisse la gateway sur la nouvelle transaction et le reçu sur l'ancien (garde déjà désarmée, 141) ; la carte inclut le point jumeau `B/negotiation.rs:227` (AP-O-18) et écarte celui-ci.
- **B-5** points d'annulation du plancher et de la restauration mal décrits : AP-O-65 (`E/service/connection.rs:379`) hérite du texte de la fenêtre post-commit (« receipt not yet stored », « Protection event not emitted ») alors que le reçu est stocké (`B/negotiation.rs:227`) et que l'événement est la cause de cette tâche détachée ; une destruction ne fait que perdre l'élévation du plancher ; AP-O-43 (`B/slot_renewal.rs:77`) est l'`await` de la tâche de restauration elle-même (détachée, non abortée par `abort_task`) et non « Dropping the future runs RestorePrevious::drop ».

**À corriger**
- **C-1** D-31 (voir §3), D-33 (clause primaire), D-34 (portée), D-40, D-42, D-43, D-45, D-48, D-44 (clauses §3.3).
- **C-2** Ajouter R-01 à R-06 ou les écarter avec raison.
- **C-3** `AUD-08-orion.md` §3.4 : « contredit §11.2:1601-1606 transposé au client » à rattacher à §13:2325.
- **C-4** `AUD-08-orion.md` §4 tableau, ligne « écriture ou lecture du commit » : ajouter le cas `verify` en échec après fermeture (D-32).
- **C-5** `AUD-08-orion.md` §8 P23 : ne pas écrire « ne correspond pas au code » ; P23 est de type I.
- **C-6** AP-O-41 (`B/controller.rs:831`) : l'`await` couvre tout `run_renewal`, y compris la préparation antérieure à la garde ; la fenêtre `renewal-armed` est fausse pour la part avant `slot_renewal.rs:124`.
- **C-7** Rôles « (no doc comment) » et champs `calls`/`state_*`/`locks` des fonctions d'état (`peer_admit`, `prepare_identity_for_connection`, `registry_purge_lapsed`, `installed_new`) ; réponse aux fonctions « utiles pour un modèle ».
- **C-8** `discarded_awaits` : `connection.rs:264` et `controller.rs:134` (voir §6).

**Mineur**
- Limites (a) à (e) du script (§2) ; `exercises` déduits des noms (1/20 faux) ; `a_pending_request...` ; `AUD-08-orion.md` §9 (e) « promotion écrite pendant un `.await` ».
- `K/enrollment.rs` : empreinte de la CA épinglée avant `invitation.verify` (236 puis 243-245) conforme à §15.2:2459-2463.

## 8. Taux d'erreur par section

| Section | Échantillon | Erreurs | Taux |
| --- | --- | --- | --- |
| Écarts D-31 à D-48 | 18 | 3 faux ou exagérés (D-40, D-45, D-46), 4 nature à requalifier (D-31, D-39, D-42, D-43), 2 clauses ou portée à corriger (D-33, D-44) | 7/18 sur la nature (39 %) ; 1/18 faux sur le fond (D-46) |
| Écarts manqués | 6 | R-01 à R-06 | à confirmer par le producteur |
| `client_sequence` | 12 | 1 (étape 12, champ `difference`) | 8 % |
| `await_points` relus (négociation, renouvellement) | ≈ 28 sur 65 | 3 (AP-O-41, 43, 65) + 1 manquant | 11 % |
| `discarded_awaits` | 15 | 3 | 20 % |
| `functions` | 30 | 5 champs calculés, 7 rôles vides | 17 % |
| `tests` | 20 | 2 | 10 % |

## 9. Avis

**Accepté sous corrections listées.** La carte est exacte sur les ancres, l'ordre d'exécution de la négociation, la preuve de handshake (D-33, D-34 confirmés), la fermeture avant vérification (D-32), l'absence de porteurs pour le renouvellement à 100 % et pour trois déclencheurs (D-36, D-37), l'unicité des empreintes (D-44) et la consommation de l'invitation avant émission. Elle ne doit pas servir de source pour : le comportement d'Orion après un commit perdu en renouvellement (B-1), le plancher (B-2, B-3), les points d'annulation de la fenêtre post-commit d'un renouvellement et de la tâche de plancher (B-4, B-5), avant ces corrections. Une relecture de ces points suffit, pas une refonte.

## 10. Périmètre non couvert

Aucune exécution : D-33, D-34, D-35, D-39, D-42, D-38 restent des lectures (comportement de `defguard_wireguard_rs`, du noyau et de WireGuard-NT sur `configure_interface`, `remove_peer`, `last_handshake`, saut d'horloge ; effacement par `Drop` d'`aws-lc-rs`). Non relus : les 251 `functions` hors échantillon, les 158 `tests` hors échantillon, les 7 sections YAML (`trust_reads`, `handshake_observation`, `floor`, `enrollment`, `renewal_and_release`, `client_failure_paths`) hors des affirmations recoupées ci-dessus, `S/signing/enrollment.rs:278-375` (signature du document), `K/enrollment.rs:415-597` (import), `K/enrollment_draft.rs`, le tableau §7 du `.md` hors consommation, les transitions T-O-17 à T-O-24 hors lecture de `consume` et `accept_request`, les appelants de `accept_request`, `E/service/enrollment.rs`, `E/lock_watch.rs` (grep seulement), `K/certificate_renewal` hors `promotion.rs`, le registre `helios-provisioning` hors `assert_fingerprints_free`, la partie gateway (`code-map-gateway.yaml`, `AUD-08-gateway.md` hors D-01 à D-30 pour le renvoi). Les clauses ont été lues dans le contrat, non dans les index `clauses-*.yaml`.

## Contre-revue des corrections (commit 5d9954bc)

Méthode : fast-forward sur 5d9954bc ; `git diff 76b3a759..5d9954bc` lu (script, `AUD-08-orion.md`, carte) ; chaque correction rouverte dans le code et le contrat aux lignes citées, par lecture seule ; aucun fichier du dépôt autre que celui-ci modifié. Graine 20261205 pour les tirages.
Script : carte Orion `await_points=67 discarded=28 anchors_checked=540 ERRORS: 0` ; carte gateway `ERRORS: 0`, inchangée. Le chemin en argument est respecté : une copie altérée placée hors du dossier (un `await_points` retiré) est lue et détectée (`await neither ... client.rs:156`) ; un nom sans `code-map-` est refusé ; l'avertissement « report not found » existe. Corrections du script conformes à mes limites (a).

### État des constats
- **B-1** corrigé : D-39 requalifié en écart, texte de §11.5:1677,1688-1691 cité exactement (relu), cas « pas de handshake » dit conforme (§12.3:1988-1992).
- **B-2** corrigé : D-46 retiré (numéro conservé), `floor.can_lower` et §6/§11 réécrits ; cohérent avec `K/profile_import/json.rs:258-264`.
- **B-3** corrigé : étape 12 `difference` dit `Protection` (negotiation.rs:241) puis `Up` (254), élévation détachée (connection.rs:378) non ordonnée ; exact par lecture.
- **B-4** corrigé : `slot_renewal.rs:223` est un point `post-commit` (AP-O-48), retiré des écartés ; conséquence « reçu ancien conservé » exacte (settle_renewal non appelé).
- **B-5** corrigé : AP-O-40 (`slot_renewal.rs:77`, `restore-task`, détachée, non abortée, restauration sautée si l'époque a bougé 70-76) et AP-O-67 (`connection.rs:379`, `floor-task`, reçu stocké, plancher non élevé) sont exacts.
- **C-1 à C-5** corrigés (natures et clauses relues, voir ci-dessous). **C-6** corrigé : AP-O-24 `renewal-run` décrit les deux phases avant et après la garde (124) ; AP-O-11 `connect-run` exact. **C-8** corrigé : AP-O-62 (`connection.rs:264`, `disconnect`) cite `lock.rs:151-155` ; AP-O-10 (`controller.rs:134`, `legacy-posed`) ; `connection.rs:343` écarté à juste titre (`renew_now` rend la main après `start_renewal`, la tâche garde son handle : controller.rs:821-835).
- **C-2** corrigé : D-49 à D-53 reprennent R-01 à R-05 ; R-06 consigné pour la gateway. **C-7** corrigé en grande partie (échantillon ci-dessous). Les 65 points ont tous un texte réécrit ; 18 relus un par un.

### Verdict par écart (contrôle code et contrat)
- D-31 : confirmé par lecture (§12.5:2159-2161 cité, code conforme). D-33 : confirmé. D-34 : confirmé (portée réduite, `up` « déjà montée » 868-872). D-39 : confirmé, requalification exacte.
- D-40 : à resserrer. §12.2:1831-1833 « release avant le démontage, puis la zéroïsation locale » ordonne release avant démontage et zéroïsation après le release ; il ne dit pas que la zéroïsation suit le démontage. Écrire « le §12.2 peut se lire zéroïsation après démontage » au lieu de « place ». §7.5:1128-1129 (zéroïse puis démonte) est explicite et le code (controller.rs:564-577, destruction du reçu avant `down`) le suit : `ambigu` réduit est défendable, sans l'affirmation.
- D-42 : confirmé. D-43 : confirmé (surplus, P23 type I ; `prepare_for_profile` sans `.await` interne). D-44 : confirmé (§3.3:480-484 ; `two_peers_receive_two_vips`, admission.rs:478-483, admet deux pairs avec les mêmes empreintes d'aide ; il n'asserte que des adresses distinctes, c'est la lecture de l'aide 335-345 qui porte). D-45 : confirmé. D-48 : confirmé.
- D-49 : confirmé (config.rs:1004-1082 sans comparaison). D-50 : confirmé (K/key_negotiation.rs:459-471 ; `Drop` non lisible, dit). D-52 : confirmé (key_negotiation.rs:717-722 contre 756, `RELEASE_TIMEOUT` 681). D-53 : confirmé (controller.rs:622-628, 658-667).
- D-51 : confirmé comme `ambigu`, point tranché en faveur du producteur. §7.5:1083-1087 : « Si [l'adresse est] absente, hors des `AllowedIPs`, ou si le tunnel ne transporte déjà plus de trafic, Orion n'essaie jamais le port QUIC public en repli : il démonte ». « En repli » désigne le port public ; le texte n'écrit pas « n'envoie pas de release ». Ma lecture (« il démonte » vaut abstention) est plausible mais non littérale : R-03 retombe en `ambigu`.

### Échantillons
- 20 fonctions parmi les 95 complétées : rôles et `state_*` exacts 18/20 ; `F-ox-config_upsert` omet `check_kind` et `check_replacement_of` dans `calls` ; `F-en-fingerprints` ne cite que `fingerprint_of` (le corps appelle aussi `pq_certificate_fingerprint`). 2/20 = 10 %, mineurs.
- 15 tests `exercises_basis: body` (61 sur 158) : 0 `exercises` faux ; 7 passent par un appel indirect (aides `announced_protection`, `settle_renewal` pour `retry_delay`, `consume` pour `write`, `poll_renewal` pour `due`) : « body » inclut le transitif, ce que le champ ne dit pas. 97 restent `name`, non vérifiés.

### Nouveaux constats
**Bloquant** : aucun.
**À corriger** : D-40, reformuler comme ci-dessus (une phrase).
**Mineur**
- AP-O-56 (`K/key_negotiation.rs:610`) écrit « Dropping the future may interrupt the promotion » : l'impl `prepare_for_profile` (61-72) n'a aucun `.await` interne, la promotion est synchrone (D-43 le dit) ; incohérence interne.
- AP-O-14 (`controller.rs:577`, `backend.down`) reprend le mécanisme du `release` (« abandons the HTTP request ») ; `down` n'a pas de `.await` interne, une destruction avant l'appel laisse l'adaptateur monté et l'état non `Down`.
- AP-O-10 (`controller.rs:134`) : mécanisme « see window legacy-posed » non autonome ; plusieurs `state_at_await` répètent la phrase en double (« X. X »).
- `exercises_basis: body` : préciser « direct ou transitif ».
**Régressions** : aucune trouvée ; toutes les modifications du diff répondent à un constat.

### Périmètre encore non couvert
Aucune exécution. Hors échantillon : 75 fonctions complétées, 46 tests `body`, les 97 tests `name`, 47 des 67 points relus seulement par recoupement, `trust_reads`, `handshake_observation`, `enrollment` du YAML, import `K/enrollment.rs:415-597`, signature du document, appelants de `accept_request`, `E/service/enrollment.rs`. Clauses lues dans le contrat, non dans les index `clauses-*.yaml`.

### Réserves pour l'aval
- Modèles TLA+ et Tamarin : ne pas modéliser D-33/D-34 comme une séquence monotone ; la preuve Orion est un test `age <= elapsed` non lié au PSK (horloge murale contre monotone). Modéliser D-39 (restauration de l'ancien PSK après `confirm` en échec) et D-32 (fermeture avant `verify`) comme comportements du code, non comme conformes. Les fenêtres `restore-task` et `floor-task` sont détachées : hors d'`abort_task`.
- RUST-03/04/08/09 : D-50 (effacement de la clé ML-KEM, `Drop` non lu), D-52 (borne de 2 s), D-53 (`None` ≡ vieilli) et l'unicité des empreintes (D-44, D-49) sont des cibles de lecture Rust ; l'effet de `configure_interface`, `remove_peer` et `last_handshake` reste non lu (defguard, noyau, WireGuard-NT).
- EXP-01 à EXP-04 : D-31, D-34, D-35, D-36, D-37, D-39, D-42 attendent une mesure sur cible (renouvellement avec commit perdu, saut d'horloge, 24 h sans renouvellement, changement de réseau, rotation de feuille gateway) ; la carte n'affirme aucun comportement exécuté.
- CMP-05 : les ids de clause du §11-§14 sont cités en `§x.y:lignes`, non rattachés aux `C-…` ; D-44/D-49 portent §3.3 qui n'est pas dans l'index 11-15.

### AVIS FINAL
**Accepté avec réserves listées.** Toutes les corrections bloquantes et à corriger de la première revue sont faites et exactes par lecture. Reste une reformulation de D-40 (« à corriger », une phrase), les quatre points mineurs ci-dessus et les réserves pour l'aval ; aucune ne bloque l'usage de la carte.
