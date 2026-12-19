# B61 : faits Orion (D-31, D-40, D-43, D-51, D-32-contrat, D-39-contrat, P1-P3 de B60b, constat B46)

Lecture seule, tête `bdb4778e` (worktree `~/helios-wt/fix-formal-lot5`). Numéros de ligne du HEAD ; ceux
d'`AUD-08` (base `fced071d`) diffèrent pour le contrat (sections décalées). « V5 » =
`docs/specification/NEGOCIATION-DE-CLE-V5.md` ; « ROT » = `docs/specification/ROTATION-CERTIFICATS.md`. Le code
est relu au HEAD. Certains numéros de ligne de code sont approximatifs au dizaine près quand je les marque `~`.

---

## D-31 : « deux secondes » (§11.4) contre « onze secondes » (§12.5)

1. **Audit** (`AUD-08-orion.md:184`) : `ambigu`, « incohérence rédactionnelle du contrat ; le code est conforme au
   §12.5 » ; « Pas un écart du code : le §11.4 est périmé ». Q-02.
2. **Contrat au HEAD.**
   - V5:1686-1687 (§11.4) : « Orion tente trois négociations complètes, avec **deux secondes** entre les
     tentatives. »
   - V5:2191-2196 (§12.5) : « L'espacement n'est pas celui de deux secondes que cette section nommait à
     l'origine : chaque tentative est elle-même la boucle bornée de la négociation, dont le délai entre essais
     est de **onze secondes** parce que §4.5 arme dix secondes de repos après un rollback — une reprise à
     l'intérieur de cette fenêtre est refusée par construction. »
   - V5:757 (§4.5) : « repos après rollback post-installation : 10 secondes par pair » ; V5:1676-1678 (§11.3) :
     repos de dix secondes après un rollback post-installation ; V5:2297 (liste de vérification gateway,
     point 11) : refus pendant le repos.
   - Contradiction rédactionnelle réelle entre deux sections d'un même document, le §12.5 amendant explicitement.
3. **ADR-005.** Le corps de l'ADR dit encore (ADR-005:377-378) « jusqu'à trois tentatives, espacées de deux
   secondes ». Aucun amendement ne mentionne onze secondes (grep `onze` : rien). L'ADR cite en revanche le repos
   de 10 s (ADR-005:57, 212) et le §11.3. L'ADR ne tranche donc pas ; il porte la même formulation périmée.
   `AGENTS.md` : rien sur ce délai.
4. **Code.** `crates/orion-core/src/backend/negotiation.rs:33` `KEY_NEGOTIATION_ATTEMPTS = 3` ; `:42`
   `KEY_NEGOTIATION_RETRY_DELAY = from_secs(11)` (commentaire 35-41 : repos de 10 s de la gateway, §4.5 et §11.3,
   une seconde de marge ; retenter plus tôt est rejeté par construction et consommait les deux tentatives
   restantes en quatre secondes) ; sommeil seulement si `attempt < KEY_NEGOTIATION_ATTEMPTS` (`:262-264`) ;
   `STALE_RENEGOTIATIONS_ALLOWED = 3` (`:24`, commentaire 18-23 : « wider than the two seconds it names »).
   Aucune correction fusionnée n'a touché ce point.
5. **Faits pour le classement.**
   - Pour `contrat` : texte qui se contredit (§11.4 contre §12.5), §12.5 explicite l'amendement ; le code
     applique une contrainte du contrat lui-même (§4.5/§11.3).
   - Contre `code` : passer à deux secondes ferait échouer les tentatives suivantes (rejetées par construction).
   - L'ADR-005:377 porte le même chiffre périmé : AGENTS.md:37 (ne pas trancher en silence entre code et ADR
     accepté) demande de le dire dans la fiche. Le nombre de tentatives (trois) est le même ; ce n'est pas un
     invariant normatif.
   - **Escalade** : aucun déclencheur (rien d'affaibli, pas de fil, pas d'invariant). Réserve : texte d'ADR.
6. **Proposition de l'hôte** (« §11.4 périmé par §12.5, corriger le §11.4 ») : **exacte en partie** : juste pour
   le contrat, incomplète car l'ADR-005:377 dit aussi « deux secondes ».
7. **À citer** : `clauses: ['§11.4:1686-1687', '§12.5:2191-2196', '§4.5:757', '§11.3:1676-1678']` ; `adr:
   ['ADR-005:377-378']` ; code `crates/orion-core/src/backend/negotiation.rs:33,42,262-264`.

---

## D-40 : ordre release, démontage, zéroïsation

1. **Audit** (`AUD-08-orion.md:193`, aussi 146 et 296) : `ambigu` réduit ; « le code suit l'ordre du §7.5
   (envoi, zéroïsation, démontage) ; le §12.2 peut se lire comme plaçant la zéroïsation après le démontage,
   sans l'écrire ».
2. **Contrat au HEAD : trois formulations, deux ordres.**
   - V5:1134-1135 (§7.5) : Orion « attend au plus deux secondes, journalise "demandé" si la réponse se perd, puis
     **zéroïse sa copie et démonte** l'adaptateur dans tous les cas » : zéroïsation avant démontage.
   - V5:1857-1860 (§12.2) : « un `release` ... **avant** le démontage de l'adaptateur, **puis** la zéroïsation
     locale » : lecture A, release puis démontage puis zéroïsation ; lecture B, le « puis » ne porte que sur
     release suivi de zéroïsation. Ambigu.
   - V5:2981-2982 (§17, liste de vérification) : « tentative HTTP bornée à deux secondes avant `down()`, puis
     **démontage et zéroïsation** même sans réponse » : lecture A (ou simultané).
   - V5:2670 (§16, tableau) : « PSK négocié, côté Orion : effacé à la déconnexion, au remplacement, à la
     désinstallation » : pas d'ordre relatif au démontage.
3. **ADR-005.** Amendement du 8 août 2026, ADR-005:1061-1063 : « Orion borne l'essai à deux secondes, puis
   **zéroïse et démonte** dans tous les cas » : même ordre que le §7.5 et que le code. ADR-005:1040 (et V5:313) :
   le `release` sert à zéroïser immédiatement le secret. L'ADR tranche donc dans le sens du code.
4. **Code.** `crates/orion-core/src/backend/controller.rs` : `disconnect` (`~:699-720`) : `abort_task`,
   `installed.take()`, `release_installed_psk(installed, &sink)` (`:698-700`, qui appelle `release_receipt`,
   `:253-290`) ; le reçu est passé par valeur et détruit en sortie de `release_receipt`, donc le `SecretString`
   de sa copie de profil (`InstalledNegotiation.data_plane`, `:397-401`) est zéroïsé au `Drop` avant
   `self.backend.down(&sink)` (`:718`). Ordre effectif : release, zéroïsation de la copie du reçu, démontage.
   Les autres copies du PSK (configuration de pair côté bibliothèque WireGuard) ne sont pas zéroïsées par du code
   Orion lu (constat d'`AUD-08:146`, non revérifié : à vérifier). Aucun test dédié à l'ordre zéroïsation /
   démontage (T-O-15, `AUD-08:238`) ; `connecting_another_profile_releases_the_previous_receipt_first`
   (`backend/tests.rs:478`) ne couvre que release avant reconfiguration.
5. **Faits pour le classement.**
   - Pour `contrat` (ambigu, l'ADR tranche dans le sens du code) : ADR-005:1061-1063 et §7.5:1134-1135 disent
     « zéroïse puis démonte » ; aligner §12.2:1857-1860 et §17:2981-2982.
   - Pour `code` : rien (conforme à l'ADR).
   - **Sens de la correction** : aligner le contrat sur « zéroïsation avant démontage » n'affaiblit pas §16 (effacé
     plus tôt). L'inverse (aligner sur « démontage puis zéroïsation ») retarderait l'effacement : affaiblissement,
     à exclure.
   - **Escalade** : aucun déclencheur dans le sens du code. Déclencheur si l'hôte retenait l'ordre inverse ou
     voulait ajouter l'effacement des copies de la bibliothèque (changement de code, propriété §16).
6. **Proposition de l'hôte** (« contrat mal formulé, à corriger ») : **exacte**, sans contenu ; trois endroits à
   aligner (§12.2, §17:2981-2982, éventuellement §16).
7. **À citer** : `clauses: ['§7.5:1134-1135', '§12.2:1857-1860', '§17:2981-2982', '§16:2670']` ; `adr:
   ['ADR-005:1061-1063']` ; code `crates/orion-core/src/backend/controller.rs:253-290,698-720`.

---

## D-43 : promotion d'identité avant un renouvellement dans le tunnel (surplus, sans clause)

1. **Audit** (`AUD-08-orion.md:196`, 173) : `surplus`, sans clause ; « promotion d'identité aussi avant un
   renouvellement dans le tunnel » ; AUD-07 P23 (type I seulement, « ne vise pas les renouvellements dans le
   tunnel »).
2. **Contrat au HEAD.**
   - ROT:3842-3849 : « Avant chaque négociation **pré-WireGuard**, Orion applique aussi toute promotion locale
     arrivée à échéance. » Cette lecture précède le chargement de l'identité TLS/PQ ; avant `activation_at`, la
     connexion est refusée localement. Texte limité à la négociation pré-WireGuard, silencieux sur le
     renouvellement dans le tunnel.
   - V5:1938-1941 (§12.3) : Orion renégocie sur événement, dont « activation (`activation_at`) d'une identité
     cliente renouvelée » ; V5:1955-1957 : « Le renouvellement automatique se négocie dans le tunnel (§7.6) ». Le
     contrat exige donc un renouvellement dans le tunnel à l'activation, qui doit présenter la nouvelle identité ;
     cela suppose d'appliquer la promotion échue avant le chargement de l'identité, sans que le texte le dise.
   - ROT:3061-3062 (§11.2 étape 9) : « Orion bascule à `activation_at` et une connexion v5 réussie marque la
     nouvelle génération observée » (ne cite pas la renégociation ; B60b §5 point 1 propose de la citer).
   - Aucun texte n'interdit ni n'exige explicitement la promotion pour le renouvellement.
3. **ADR.** Rien.
4. **Code.** `crates/orion-core/src/key_negotiation.rs:1178-1198` : `prepare_for_profile_via` appelle
   `identities.prepare_for_profile(profile)` (promotion échue), puis lit l'état de confiance à un seul instant ;
   elle sert `prepare_for_profile` (`:1098-1111`, hors tunnel) et `prepare_renewal_for_profile`
   (`:1117-1133`, dans le tunnel). Implémentation du magasin : `:437-448`
   (`prepare_identity_for_connection`). Le déclencheur « activation d'identité » du contrôleur lit une
   prédiction sans rien promouvoir (`presented_client_pq_fingerprint`, `key_negotiation.rs:78-91`,
   `backend/controller.rs:975-1040`, cache d'une minute, D-37) ; le renouvellement qui s'ensuit promeut vraiment.
   Le chemin de `release` n'appelle jamais la promotion (`key_negotiation.rs:62-66`, D-37, fusionné).
5. **Faits pour le classement.**
   - Pour `pas_un_ecart` : le comportement n'est contredit par aucun texte ; il est la condition pour que le
     renouvellement sur activation (§12.3:1938-1941) présente la nouvelle identité ; sans lui, la prédiction du
     contrôleur (`identity_activation`, `controller.rs:975-995`) déclencherait un renouvellement qui
     présenterait encore l'ancienne leaf.
   - Pour `contrat` (précision facultative) : ROT:3842 dit « pré-WireGuard » seulement ; une phrase étendrait la
     règle à tout renouvellement dans le tunnel, et ROT §11.2 étape 9 pourrait citer la renégociation à
     l'activation.
   - Pour `code` : rien.
   - **Escalade** : aucun déclencheur.
6. **Proposition de l'hôte** (« contrat mal formulé, à corriger ») : **non en l'état** : rien dans le contrat n'est
   contredit ; la nature est `surplus` (comportement non décrit) et le comportement est requis par le §12.3.
7. **À citer** : `clauses: ['ROT:3842-3849', '§12.3:1938-1941', '§12.3:1955-1957', 'ROT:3061-3062']` ; code
   `crates/orion-core/src/key_negotiation.rs:1098-1133,1178-1198`, `backend/controller.rs:975-1040`.

---

## D-51 : tunnel mort et `release` (§7.5)

1. **Audit** (`AUD-08-orion.md:204`, 296) : `ambigu` (R-03, requalifié) ; « aucun contrôle de fraîcheur du
   handshake avant le `release` ; sur tunnel mort la tentative attend les 2 s ; la phrase du contrat porte sur
   l'absence de repli vers le port public (non fait), pas sur l'obligation de s'abstenir : ambigu, non écart ».
   Le relecteur proposait `écart` ; refusé.
2. **Contrat au HEAD.** V5:1090-1093 (§7.5) : « Si elle est absente, hors des `AllowedIPs`, **ou si le tunnel ne
   transporte déjà plus de trafic**, Orion n'essaie jamais le port QUIC public en repli : il démonte l'adaptateur
   et laisse la récupération de §12.4 agir. » Deux lectures : (A) Orion détecte d'avance le tunnel mort et ne
   tente rien ; (B) la phrase ne dit que « jamais de repli public » : Orion tente le `release` dans le tunnel ;
   si rien n'aboutit, il démonte. Le contrat ne donne aucun test de « ne transporte déjà plus de trafic » (âge de
   handshake, seuil). V5:1858-1860 (§12.2) : tentative bornée à deux secondes, son échec ne retarde jamais davantage
   la déconnexion.
3. **ADR-005** (amendement 8 août, ADR-005:1064-1066) : « Une déconnexion brutale, un tunnel déjà mort ou une
   version mixte qui ne comprend pas la route retombent sur la récupération à 300 secondes. Aucun de ces cas ne
   bloque la déconnexion ni ne réactive le `release` public. » C'est la lecture B : le tunnel mort n'est pas un cas
   détecté d'avance.
4. **Code.** `controller.rs:253-290` (`release_receipt`) : pas de contrôle de fraîcheur ;
   `key_negotiation.rs:1308-1321` (`release_for_profile`) enveloppe toute la tentative dans `RELEASE_TIMEOUT` =
   2 s (`:1289`, D-52 fusionné) ; `tunnel_routed_address` refuse adresse absente, nom, hors `AllowedIPs` avant
   toute signature ; `post_release` (`:1379-1405`) : `no_proxy`, aucune redirection, exige `204`. Échec journalisé
   (`controller.rs:283`), puis `disconnect` continue vers `backend.down` (`:718`). Aucun repli vers le port public.
5. **Faits pour le classement.**
   - Pour `contrat` (ambigu, l'ADR tranche dans le sens du code) : ADR-005:1064-1066 ; le code est conforme à la
     lecture B ; préciser « Orion tente le `release` dans la limite de deux secondes ; un tunnel qui ne porte plus de
     trafic fait échouer la tentative, sans repli ».
   - Contre `code` : la lecture A exigerait un seuil de fraîcheur que le contrat ne donne pas ; coût de B : au plus
     deux secondes d'attente.
   - Sécurité : un `release` envoyé dans un tunnel mort ne fuit rien (adresse routée, pas de repli).
   - **Escalade** : aucun déclencheur. Réserve : retenir la lecture A demanderait du code et une valeur à décider.
6. **Proposition de l'hôte** (« contrat mal formulé, à corriger ») : **exacte en partie** : l'ambiguïté est réelle ;
   le sens de la correction est dicté par l'ADR (lecture B).
7. **À citer** : `clauses: ['§7.5:1090-1093', '§12.2:1858-1860']` ; `adr: ['ADR-005:1064-1066']` ; code
   `crates/orion-core/src/key_negotiation.rs:1289-1405`, `crates/orion-core/src/backend/controller.rs:253-290,698-720`.

---

## D-32-contrat : annonce de `Up` et fermeture QUIC (§13 étape 9)

1. **Origine** (`CORRECTIONS.md:45`) : code corrigé par `3768f5d9` (Orion 7.4.3) : `ClientSession::confirm`
   vérifie la signature du commit avant de fermer ; « l'annonce de `Up` reste après la fermeture : le §13 sera
   aligné ».
2. **Contrat au HEAD.**
   - V5:1070-1071 (§7.4) : « Le client vérifie la signature du commit avant de déclarer la négociation terminée,
     puis **ferme la connexion QUIC**. »
   - V5:1771-1772 (§12.1) et ADR-005:763-764 : « Après avoir vérifié le commit, Orion ferme explicitement la
     connexion ».
   - V5:2375-2376 (§13 étape 9) : « Orion vérifie le commit, **déclare `TunnelState::Up`, puis ferme la
     connexion** » ; diagramme V5:2238-2239 : « vérifier le commit, TunnelState::Up » puis « fermeture explicite ».
     Ordre : vérifier, `Up`, fermer. Seul texte qui place `Up` avant la fermeture.
   - V5:395 (objectifs, point 9), V5:1615 (§11.2, côté gateway) et AGENTS.md:124 : fermeture après commit, sans `Up`.
3. **ADR.** Seulement « après vérification du commit, Orion ferme » (ADR-005:763-764) ; rien sur `Up`.
4. **Code.** `crates/aether-key-negotiation/src/client.rs:40-85` : `confirm` envoie la confirmation, lit le commit,
   `commit.verify` (`:77`), en cas d'échec ferme (`b"commit did not verify"`) et rend `Err` (`:78-82`), sinon ferme
   (`b"negotiation committed"`, `:83`) et rend le commit. Dans `crates/orion-core/src/backend/negotiation.rs` :
   `confirm().await` (`:620`) puis reçu, événement `Protection` et `ClientEvent::state(TunnelState::Up)`
   (`:~346-364`). Ordre effectif : vérifier, fermer, reçu, `Up`. Test :
   `a_commit_that_does_not_verify_is_refused_before_the_hang_up`.
5. **Faits pour le classement.**
   - La fermeture n'a aucun effet sur le slot (§12.1) : l'ordre `Up`/fermeture n'est visible que dans les
     événements d'Orion.
   - Pour `contrat` : §13 est le seul texte à placer `Up` avant la fermeture ; §7.4, §12.1 et l'ADR placent la
     fermeture juste après la vérification ; aligner §13 étape 9 et le diagramme (vérifier, fermer, puis `Up`).
   - Pour `code` : déplacer la fermeture après `Up` contredirait §7.4/§12.1 et exigerait de garder la connexion
     ouverte plus longtemps.
   - **Escalade** : aucun déclencheur. `Up` reste conditionné à la vérification du commit ; pas de fil.
6. **Proposition de l'hôte** (« au §13, l'annonce de `Up` vient après la vérification du commit et la fermeture ») :
   **exacte**. Deux endroits : §13:2375-2376 et le diagramme 2238-2239.
7. **À citer** : `clauses: ['§13:2375-2376', '§13:2238-2239', '§7.4:1070-1071', '§12.1:1771-1772']` ; `adr:
   ['ADR-005:763-764']` ; code `crates/aether-key-negotiation/src/client.rs:40-85`,
   `crates/orion-core/src/backend/negotiation.rs:~346-364,620`.

---

## D-39-contrat : confirmation en échec pendant un renouvellement (§12.3)

1. **Origine** (`CORRECTIONS.md:44`) : code corrigé (`95823c30`, Orion 7.4.3) : la restauration de l'ancien PSK est
   désarmée dès que le handshake prouve le nouveau ; une confirmation en échec garde le nouveau PSK (§11.5), le
   reçu nomme sa transaction, un nouveau renouvellement est planifié ; sans handshake ou annulé avant la preuve,
   l'ancien PSK revient (§12.3).
2. **Contrat au HEAD.**
   - V5:1692-1735 (§11.5) : perte du commit : « les deux PSK sont identiques et le tunnel fonctionne » ; Orion garde
     « nouveau PSK, posé à l'étape 7 » et renégocie. Écrit pour la négociation en général, non restreint au premier
     établissement.
   - V5:2019-2030 (§12.3) : « Si le nouveau PSK ne produit pas de handshake sur l'un ou l'autre backend dans le
     délai de confirmation, le rollback de §11.3 restaure le PSK précédent » ; « Garde de rollback côté Orion »
     (V5:2025-2030) : si la réinscription du pair échoue, ancien PSK. Le §12.3 ne dit **rien** du cas
     « handshake prouvé, puis confirmation en échec » pour un renouvellement.
   - Pas de contradiction textuelle : §11.5 couvre le cas ; §12.3 ne couvre que le cas sans handshake. C'est une
     lacune.
3. **ADR.** Amendement du 9 octobre 2026 (renouvellement dans le tunnel) : aucun énoncé sur ce cas relevé (à
   vérifier).
4. **Code.** `crates/orion-core/src/backend/slot_renewal.rs:44-110,185-225` : `RestorePrevious` armé jusqu'à la
   preuve ; `restore.disarm()` (`:207`) avant `pending.confirm()` (`:208`) ; `Renewed::Unconfirmed { receipt,
   error }` (`:227-235`) ; `settle_renewal` (`~:240-280`) garde le nouveau PSK, incrémente `failures`, planifie un
   nouvel essai, journalise « Un handshake a prouvé la nouvelle clé et elle reste en place ». Tests :
   `a_failed_confirmation_after_the_proof_keeps_the_renewed_psk`,
   `a_renewal_without_a_handshake_puts_the_previous_psk_back`,
   `a_renewal_cancelled_while_confirming_keeps_the_proven_psk`.
5. **Faits pour le classement.**
   - Le code suit §11.5 ; §12.3 est lacunaire, non contradictoire : une phrase renvoyant à §11.5 comble.
   - Pour `contrat` (précision) : après l'alinéa de rollback, « si un handshake a prouvé le nouveau PSK puis que la
     confirmation échoue, Orion garde le nouveau PSK (§11.5) et planifie un nouveau renouvellement ; la
     restauration ne vaut qu'avant la preuve ».
   - La garde de rollback (« survit à l'annulation de la tâche », AGENTS.md:129) reste vraie avant la preuve ;
     après désarmement, une annulation pendant `confirm` garde le PSK prouvé (test dédié).
   - **Escalade** : aucun déclencheur ; rien n'est affaibli : l'ancien PSK n'est restauré que tant qu'aucun
     handshake n'a prouvé le nouveau. À noter : l'ancien PSK ne reviendrait pas si la gateway avait annulé le
     candidat ; le handshake vieillit alors et §12.5 renégocie (commentaire `slot_renewal.rs:52-57`).
6. **Proposition de l'hôte** (« au §12.3, une confirmation en échec pendant un renouvellement, après preuve du
   handshake, suit le §11.5 (le nouveau PSK reste) ») : **exacte**.
7. **À citer** : `clauses: ['§12.3:2019-2030', '§11.5:1692-1735']` ; code
   `crates/orion-core/src/backend/slot_renewal.rs:44-110,185-280`.

---

## B60b P1 : le §3.3 ne dit plus contre quoi vérifie un profil sans état de confiance

1. **Origine** : `B60b.md:102-105` ; `fixes.yaml` D-55 (« le §3.3 ne dit plus contre quoi vérifie un profil sans
   état de confiance (le code garde l'épingle d'enrôlement) »). Pas de fiche.
2. **Contrat au HEAD.** V5:473-480 (§3.3), réécrit par `16dddec7` : Orion vérifie la gateway « contre les
   certificats TLS que son état de confiance autorise à l'instant : celui de la paire active et, à partir de
   `activation_at`, celui de la paire suivante. Un état de confiance révoqué ou illisible fait refuser la
   connexion ; **Orion ne retombe jamais sur le certificat d'enrôlement** ». L'ancien texte (« le certificat
   public épinglé dans le profil ») a disparu. Aucun cas de profil sans état de confiance. ROT ne traite pas non
   plus le profil sans bloc de confiance (grep « sans bloc » : rien). V5:2829 (profil hérité sans bloc
   `key_negotiation`) est un autre cas.
3. **ADR.** Rien d'explicite. ADR-005:723 (« Le profil hérité reste servi ») est le seul voisin.
4. **Code.** `crates/orion-core/src/key_negotiation.rs:385-428` (`resolve_gateway_pins`) : `Some(trust)` est « toute
   la vérité » ; sinon (`Ok(None)`) les réglages d'enrôlement (`gateway_ca_der`, `gateway_pq_certificate`, et
   l'ancre `CA-PQ` du bloc de confiance s'il existe) servent de racine QUIC et de feuille PQ. `read_gateway_trust`
   (`crates/orion-core/src/certificate_renewal/promotion.rs:253-277`) rend `Ok(None)` **uniquement** quand
   `settings.trust.is_none()` (profil sans bloc de confiance, antérieur au §19, « connects exactly as before while
   being unable to rotate », `config.rs:80-84`) ; un magasin ou un état illisible est une erreur, jamais un repli.
5. **Faits pour le classement.**
   - « ne retombe jamais sur le certificat d'enrôlement » est faux au sens littéral pour les profils sans bloc de
     confiance : le code les vérifie contre l'épingle d'enrôlement, leur seule racine. Lacune/périmé par omission
     (le texte de `16dddec7` a supprimé le cas sans l'interdire).
   - La garantie « pas de retour à une feuille retirée » vaut pour les profils qui ont un état ; un profil sans
     bloc n'a pas d'autre racine et ne peut pas pivoter. Interdire ces profils changerait la compatibilité.
   - **Escalade** : oui, probable. Toute rédaction qui autorise l'épingle d'enrôlement pour un profil sans état
     relâche la phrase actuelle « jamais » (section « Identity, trust and crypto » d'AGENTS.md ; garantie de
     sécurité) ; et un contrat « collé au code » est le cas visé par la règle dure. L'alternative (refuser ces
     profils) change la compatibilité. À faire décider par le responsable.
6. **Proposition de l'hôte** : aucune propre.
7. **À citer** : `clauses: ['§3.3:473-480']` ; code `crates/orion-core/src/key_negotiation.rs:385-428`,
   `crates/orion-core/src/certificate_renewal/promotion.rs:253-277`, `crates/orion-core/src/config.rs:80-84`.

---

## B60b P2 : paire à viser quand aucune n'a été acceptée (§13 étape 7)

1. **Origine** : `B60b.md:103-104` ; D-42 `reexamen` (« paire visée quand aucune n'a été acceptée (le code vise la
   suivante ; mémoire propre au processus) »).
2. **Contrat au HEAD.** V5:2338-2342 (§13 étape 7) : « Orion vise la paire dont il a observé la feuille TLS ; si les
   deux paires partagent cette feuille, il vise d'abord **la dernière acceptée** puis l'autre, sur `rejected`, sans
   attendre. » « La dernière acceptée » n'existe ni au premier essai ni après redémarrage du processus ; le
   texte ne dit rien de ce cas : lacune (ni contradiction ni double lecture).
3. **ADR.** Rien.
4. **Code.** `crates/orion-core/src/key_negotiation.rs:302-345` : si plusieurs cibles partagent la feuille TLS, la
   dernière acceptée (`preferred_pq_fingerprint`, table `ACCEPTED_PQ_BY_PROFILE` en mémoire du processus,
   `:352-376`, écrite au commit vérifié, `:666`) passe en tête ; **sinon `targets.reverse()`** (`:337-338`), donc la
   paire **suivante** d'abord (ordre des paires `[active, suivante]`, `:166-179`). Le basculement sur
   `rejected` : test `only_a_rejected_switches_the_target`. Perte de mémoire = au plus une requête refusée
   (commentaire `:353-356`).
5. **Faits pour le classement.**
   - Ordre d'essai seulement : chaque cible reste soumise à la vérification de la réponse (feuille TLS de la
     connexion, paire autorisée, ancre en vigueur) ; aucune cible plus large n'est acceptée.
   - Coût : deux handshakes QUIC par essai au pire (six par séquence de trois, d'après la fiche D-42) contre
     8 handshakes par fenêtre de 60 s par adresse et par identité (V5:745-746, §4.5) : marge existante.
   - Pour `contrat` (précision) : « s'il n'a accepté aucune paire (premier essai, processus neuf), il vise d'abord la
     suivante ». Pour `code` : rien dans le contrat n'impose autre chose.
   - **Escalade** : aucun déclencheur ; pas d'impact sécurité. Réserve : « l'active d'abord » changerait le code et
     le nombre de requêtes.
6. **Proposition de l'hôte** : aucune propre.
7. **À citer** : `clauses: ['§13:2338-2342', '§4.5:745-746']` ; code
   `crates/orion-core/src/key_negotiation.rs:166-179,302-345,352-376,666`.

---

## B60b P3 : « sous la `CA-PQ` épinglée » au singulier alors que plusieurs ancres peuvent être en vigueur

1. **Origine** : `B60b.md:104-105`.
2. **Contrat au HEAD.**
   - V5:2334 (§13 étape 7) : « la chaîne du certificat PQ gateway sous la `CA-PQ` épinglée » (singulier).
   - V5:518-519 (§3.4) : « Le profil épingle la CA déjà confirmée hors bande » (singulier).
   - ROT:2730-2733 (§9.2) : « Pendant le chevauchement, `current_ca` et `next_ca` sont les deux seules ancres
     admises ... Les leafs sous l'ancienne CA restent vérifiables jusqu'à `not_after` » ; ROT:2741 : deux ancres
     acceptées jusqu'à `not_after`.
   - Le singulier est vrai hors chevauchement, faux pendant un chevauchement `CA-PQ` ; périmé par omission (la fiche
     D-42 dit déjà « signée sous une ancre `CA-PQ` en vigueur », `CORRECTIONS.md:53`).
3. **ADR.** Rien.
4. **Code.** `crates/orion-core/src/key_negotiation.rs:141-146` (`ca_pq_anchors` = `acceptable_anchors(now)`, de une
   à deux ancres) et `:807-823` (réponse vérifiée contre l'ensemble des ancres, avec la feuille ciblée et la
   feuille TLS de la connexion) ; `:413-422` : profil sans état : l'ancre unique du bloc de confiance. Test :
   `a_leaf_issued_by_the_next_ca_verifies_only_when_that_anchor_is_in_force`.
5. **Faits pour le classement.**
   - Contradiction mineure avec ROT §9.2 et avec le code ; corriger en « sous une ancre `CA-PQ` en vigueur à
     l'instant (courante ou suivante, ROT §9.2) » ne change pas la garantie : elle explicite ce que le code et ROT
     font. Même retouche pour le §3.4 (« la CA »).
   - **Escalade** : aucun déclencheur si l'on s'aligne sur ROT §9.2 (texte accepté) ; oui si l'on ajoutait une
     ancre au-delà.
6. **Proposition de l'hôte** : aucune propre.
7. **À citer** : `clauses: ['§13:2334', '§3.4:518-519', 'ROT:2730-2743']` ; code
   `crates/orion-core/src/key_negotiation.rs:141-146,413-422,807-823`.

---

## Constat B46 : référence `None` et handshake quelconque non nul (Orion)

1. **Origine** : `checkpoints/B46.md:92`, `gov-review/B46/t2-rereview-1.md:20`, EXP-02 `CE-04`
   (`formal/validation/exp-02/EXP-02.md:276`). Renvoyé à B61 « contrat ou code ». Pas de fiche.
2. **Code au HEAD** (confirmé).
   - `crates/orion-core/src/backend/wireguard.rs:1247-1250` : `last_handshake` rend `Ok(None)` tant que `peer_key`
     est vide (fixé par `up` en `:991`, remis à `None` par `down` en `:1123`, aussi fixé `:1172`).
   - `crates/orion-core/src/backend/negotiation.rs:576-583` : la référence est lue avant `up` (`:585`) ; `:664` :
     `reference.is_none_or(|reference| observed > reference)` : référence `None` ⇒ toute valeur non nulle observée
     ensuite confirme. Le renouvellement (`slot_renewal.rs:185-201`) a un pair déjà fixé, donc une référence réelle
     sauf absence de handshake.
   - Scénario du constat : processus Orion neuf sur une interface déjà montée portant un handshake antérieur ;
     référence `None` ; un handshake antérieur à la pose pourrait passer pour la preuve. Si `up` réinitialise la
     session (ReplacePeers Linux, `set_config` Windows), le risque est théorique : **à vérifier** (module noyau
     non lu, hypothèse de B46).
   - Test : `only_a_handshake_later_than_the_reference_confirms_negotiation` (`backend/tests.rs:1596-1611`) ; aucun
     test « référence `None` alors qu'un handshake existe ».
3. **Contrat.** V5:2362-2363 (§13 étape 8) : « La confirmation n'est autorisée que si sa séquence d'observation
   WireGuard a progressé depuis la pose. » ; V5:1618-1627 (§11.2, gateway) : référence relevée **après** la pose ;
   « Un handshake apparu après la pose a nécessairement utilisé le candidat » (constat `ETAT-03` du 5 décembre
   2026). Le contrat n'énonce pas ce que vaut une référence absente côté Orion. Il exige une preuve « depuis la
   pose » : un handshake antérieur n'en est pas une, donc le contrat **interdit** le comportement dans ce scénario ;
   l'état initial n'est cependant pas dit.
4. **ADR/AGENTS.** AGENTS.md:126 : « Commit requires proof of a WireGuard handshake observed after candidate
   installation. » Le constat touche cet invariant.
5. **Faits pour le classement.**
   - Plaide pour `code` (ou `code+contrat`) : le contrat et AGENTS.md exigent un handshake après la pose ; le code
     ne l'assure pas dans le cas « référence absente, handshake préexistant ». Le contrat pourrait préciser la
     règle de l'état initial (échec fermé sans référence lisible, ou référence lue après avoir fixé le pair).
   - Corriger le contrat en acceptant « référence `None` ⇒ tout handshake non nul » affaiblirait l'exigence :
     exclu par la règle dure.
   - **Escalade** : **oui** (invariant d'AGENTS.md « Key negotiation » ; propriété de preuve du §13 étape 8). Le
     motif symétrique côté gateway (`protocol.rs:596`) est hors de ma lecture.
6. **Proposition de l'hôte** : aucune.
7. **À citer** : `clauses: ['§13:2362-2363', '§11.2:1618-1627']` ; AGENTS.md:126 ; code
   `crates/orion-core/src/backend/wireguard.rs:991,1123,1172,1247-1250`,
   `crates/orion-core/src/backend/negotiation.rs:576-590,656-671`, `slot_renewal.rs:185-201`.

---

## Tableau récapitulatif

| Écart | Faits dominants | Escalade | Proposition de l'hôte exacte |
| --- | --- | --- | --- |
| D-31 | §11.4:1686 contredit §12.5:2191-2196 ; code à 11 s exigé par §4.5/§11.3 ; ADR-005:377 dit aussi « deux secondes » | non (réserve : texte d'ADR) | en partie (oublie l'ADR) |
| D-40 | §7.5:1134 et ADR-005:1061-1063 : zéroïse puis démonte ; §12.2:1857-1860 et §17:2981-2982 : flou ou inversé ; code = ordre de l'ADR | non dans le sens du code ; oui si l'ordre inverse | oui, sans contenu (trois endroits) |
| D-43 | surplus ; requis par §12.3:1938-1941 ; ROT:3842 limité à « pré-WireGuard » ; aucune contradiction | non | non (plutôt `pas_un_ecart` ou précision facultative) |
| D-51 | §7.5:1090-1093 ambigu (A détection préalable, B pas de repli) ; ADR-005:1064-1066 = B ; code = B, borne 2 s | non | en partie |
| D-32-contrat | §13:2375-2376 et diagramme 2238 : `Up` avant fermeture ; §7.4/§12.1/ADR : fermer après vérification ; code : vérifier, fermer, `Up` | non | oui |
| D-39-contrat | §12.3 muet sur « preuve puis confirmation en échec » ; §11.5 le couvre ; code conforme | non | oui |
| P1 (§3.3, profil sans état) | « jamais l'enrôlement » faux pour les profils sans bloc de confiance ; code : épingle d'enrôlement seulement si `trust` absent | oui probable (relâche un « jamais » ; compatibilité) | sans objet |
| P2 (§13 étape 7, aucune paire acceptée) | lacune ; code : la suivante d'abord ; pas d'impact sécurité | non | sans objet |
| P3 (« CA-PQ épinglée » singulier) | périmé par omission face à ROT §9.2 ; code : ensemble d'ancres en vigueur | non | sans objet |
| Constat B46 (référence `None`) | code laisse passer un handshake non nul sans référence ; contrat exige « depuis la pose » ; AGENTS.md:126 | **oui** | sans objet |

Non vérifié (à vérifier) : si `up` réinitialise la session WireGuard (constat B46) ; les copies du PSK tenues par la
bibliothèque WireGuard après `disconnect` (D-40) ; l'amendement ADR-005 du 9 octobre 2026 sur « confirmation en
échec » (D-39-contrat) ; quelques numéros de ligne de code marqués `~`.
