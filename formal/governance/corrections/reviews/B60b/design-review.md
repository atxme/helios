# Relecture de la conception B60b (D-42, D-55, D-37)

Relecteur distinct. Les décisions du responsable (2026-12-14) ne sont pas rediscutées : on vérifie que la conception les met en œuvre sans risque. Chemins relatifs à `~/helios-wt/fix-formal-lot4` sauf mention.

## Verdicts

- **D-42 : validée avec réserves** (un point Critique à corriger dans la conception avant tout code).
- **D-55 : validée avec réserves.**
- **D-37 : validée avec réserves** (le déclencheur « noté dans le reçu à la pose » est à remplacer par la variante robuste ci-dessous).

---

## D-42 et D-55

### Ce qui est vérifié et sain

- Le créneau servi bascule bien d'un bloc : `crates/heliosd/src/key_negotiation/identity.rs:378` (`load_served_identity`) compose TLS et PQ dans une même décision, avec repli indépendant de chaque moitié sur l'active quand elle n'est pas dans la transition ; l'identité est chargée une seule fois au démarrage (`server.rs` ~l.54-60, 116-131). Déduire le créneau de la feuille TLS est donc correct, à condition de traiter les moitiés absentes (voir I-2).
- La feuille servie ne peut pas être imposée par un attaquant : il faudrait la clé privée d'une feuille TLS épinglée (active ou suivante), puis une signature ML-DSA-87 de la feuille PQ visée. L'indice TLS n'est qu'un choix de cible ; la sécurité reste portée par la chaîne sous `CA-PQ`, l'ensemble autorisé et la signature (`crates/aether/src/key_negotiation/messages.rs:341-374`).
- Anti-rejeu inter-gateway : la gateway compare par égalité stricte la requête à sa propre feuille servie (`messages.rs:~493-506`, `assert_addressed_to`). Une requête visant une feuille de l'état de confiance de la gateway A est refusée par B, dont la feuille diffère. Le côté gateway ne change pas et la garantie du contrat (§7.1 l.974, l.982-986) est préservée.
- Un seul site construit le client QUIC en production : `crates/orion-core/src/key_negotiation.rs:326` (`client_endpoint_on_socket`) ; `client_endpoint` n'est utilisé qu'en test. La requête est bâtie après le challenge (l.~350-398), donc la feuille TLS de la connexion gagnante est lisible avant de choisir l'empreinte. Rien d'autre à migrer.
- Dérogation à l'ordre de pose : lire le magasin avant la connexion (là où `prepare_for_profile` l'ouvre déjà) fige un instantané cohérent ; la reprise n'est pas à craindre.

### Critique

**C-1. L'« API à ensemble » du `verify` contredit l'`AGENTS.md` (« Identity, trust and crypto », l.136).** Cette règle interdit « une union qui permet des générations mixtes » entre TLS et PQ. Le design propose (design.md l.10) que `verify` accepte toute feuille PQ dont l'empreinte appartient à l'ensemble autorisé. Un serveur présentant la TLS active et signant avec la PQ suivante (ou l'inverse) passerait. Sans escalade, c'est une régression du contrat « paire ».
Changement exigé : `verify` ne prend pas un ensemble libre mais la **paire visée** (feuille PQ + feuille TLS observée), et exige (a) `empreinte(response.certificate) == request.gateway_certificate_fingerprint` (la feuille servie est celle qui a été visée, ce que le code actuel obtient par l'égalité à la seule épingle), (b) cette empreinte appartient à une paire (TLS, PQ) de l'état de confiance autorisée à `now`, (c) la feuille TLS observée appartient à cette même paire. En cas de feuille TLS partagée (les deux paires ont le même TLS), (c) est satisfait par les deux paires, et seul (a) départage. L'ensemble libre ne doit jamais sortir de la couche d'orion-core.

### Important

**I-1. Ne jamais faire l'union avec l'épingle du profil, et échouer fermé.** `settings.gateway_pq_certificate` et `gateway_ca_der` ne sont jamais mis à jour après l'enrôlement (d42-facts §2.5). Après promotion à `not_after`, les ajouter à l'ensemble ressusciterait la feuille retirée ; en cas de révocation, `acceptable_pq_fingerprints` rend vide (`crates/aether/src/certificates/state/gateway_identity.rs:122-135`) et un repli sur les réglages contournerait la révocation. Règle à écrire dans la conception : si le fournisseur rend un état, **seul** cet état fait foi (racines TLS comprises) ; ensemble vide ou erreur de lecture = refus, sans repli. Le repli sur `settings` n'est permis que quand le fournisseur ne connaît pas d'état (implémentation par défaut `Ok(None)`, profils sans bloc de confiance, doubles de test). Un test par cas (révoqué, promu, lecture en erreur).

**I-2. Paires avec moitiés absentes.** `next_gateway_tls_certificate` et `next_gateway_certificate` sont indépendamment optionnelles (`identity.rs:378` : chacune retombe sur l'active). La paire suivante est donc `(next_tls.unwrap_or(active_tls), next_pq.unwrap_or(active_pq))`. Le design (l.11) ne dit pas ce qu'il fait quand la transition ne change que le TLS (PQ suivante absente, ensemble PQ = {active}) : la visée doit alors être l'empreinte PQ active, avec la TLS suivante. Cas à couvrir : TLS seule, PQ seule, les deux, aucune. Le cas « PQ seule » est le « TLS partagée » du design ; le cas « TLS seule » n'est pas traité.

**I-3. Comparer des empreintes, pas des octets non canoniques, et lire le certificat sur la connexion gagnante.** `request_challenge` s'exécute sur plusieurs candidats en course (`key_negotiation.rs:~310-345`) ; la feuille TLS doit venir de la connexion de `PendingChallenge` qui portera la requête (`negotiate` l'impose déjà, `crates/aether-key-negotiation/src/client.rs:231-260`). Il faut un nouvel accesseur public sur `PendingChallenge` (rendre `connection.peer_identity()`), à nommer dans la conception, avec test : la feuille lue est celle de la connexion qui envoie la requête.

**I-4. Ordre de repli et coût.** En TLS partagée, « suivante puis active à la tentative suivante » a trois défauts réels.
1. Les tentatives sont séparées par `KEY_NEGOTIATION_RETRY_DELAY` = 11 s (`crates/orion-core/src/backend/negotiation.rs:41`, pensé pour le repos gateway après rollback). Entre `activation_at` et le redémarrage opérateur (potentiellement des heures, ROT l.3975-3977), chaque connexion paierait 11 s. Un rejet pour mauvaise feuille ne pose aucun slot : il n'y a aucune raison d'attendre 11 s avant de viser l'autre feuille.
2. La boucle (`negotiation.rs:202-250`) rappelle `prepare_attempt` sans numéro de tentative ; il faut dire comment la préférence se transmet (paramètre, ou mémo en processus de la dernière feuille acceptée par profil, essayée en premier).
3. Toute erreur (réseau, timeout) basculerait la préférence ; il faut ne basculer que sur le `rejected` uniforme, ce qui exige un marqueur typé (`is_terminal_negotiation_error` travaille aujourd'hui sur du texte, `negotiation.rs:51-67`).
Demandé : mémo « dernière feuille acceptée » essayé en premier ; bascule immédiate (sans les 11 s) sur `rejected` quand deux visées existent ; au plus une visée par feuille candidate par séquence ; trois tentatives au total restent plafonnées par la limite de 8 par identité et par minute (§13 étape 2).

**I-5. Biais d'horloge et erreur terminale (D-55).** Les racines TLS « autorisées à l'instant » excluent la feuille suivante avant `activation_at` (conforme à la règle de `acceptable_pq_fingerprints` et à ROT §4.1 l.1232-1238 : « de `activation_at` à `not_after`, la nouvelle peut être servie »). Mais l'échec de la poignée de main est **terminal** (`negotiation.rs:51-67`, « invalid peer certificate »/« BadSignature »). Si l'horloge d'Orion retarde de quelques secondes sur celle du poste opérateur qui redémarre `heliosd` juste après `activation_at`, Orion subit une erreur terminale non retentée. Soit une marge de tolérance documentée, soit, à défaut, que l'échec TLS dans les `N` secondes suivant `activation_at` ne soit pas terminal. À trancher dans la conception ; je recommande la seconde (aucun élargissement d'acceptation).

**I-6. Fin du chevauchement à `not_after`.** L'ensemble et les racines doivent être lus **après** `promote_due` (qui appelle `promote_if_due` à `now >= retire_active_at`, `gateway_identity.rs:415`). `acceptable_pq_fingerprints` n'exclut pas elle-même l'active à `retire_active_at` : si la lecture précédait la promotion, l'active resterait acceptée au-delà de `not_after`. La conception doit imposer : nouvelle méthode appelée après `prepare_for_profile`, avec le même `now` pour racines, empreintes et vérification de chaîne, et un test à `not_after - 1`, `not_after`, `not_after + 1`.

**I-7. Contrat à mettre à jour pour D-55 (et D-42).** Le §3.3 (`NEGOCIATION-DE-CLE-V5.md` l.473-474) dit encore « le certificat public épinglé dans le profil » (singulier) pour la TLS gateway ; §3.4 l.514-517 parle de « au plus une leaf active et une suivante » mais le texte TLS reste singulier. Le design dit « pas de changement de contrat » pour D-42 et rien pour D-55. Or, la règle de visée (feuille PQ appariée à la TLS vue ; repli en TLS partagée) et la contrainte de paire sont de la sécurité observable ; ne pas les écrire laisse « deux lectures plausibles » (METHODE.md, escalade 4). Demandé : modifier §3.3 (racines TLS = active et suivante autorisées) et ajouter une phrase en §13 étape 7 (ou §7.1 l.974) sur la visée et la paire ; les fiches passent alors à `code+contrat`. Texte à faire valider par le responsable (c'est un renforcement par précision, pas un affaiblissement).

### Mineur

- **M-1.** Après promotion, `settings.gateway_pq_certificate`/`gateway_ca_der` restent périmés ; `certificate_inventory.rs:263,275` et `config.rs:284` (empreinte affichée) montreront la feuille retirée. À signaler dans la fiche D-55 comme limite connue (pas à corriger ici). Idem : si le magasin de confiance est perdu, `seed` repart des réglages périmés (retour à l'épingle d'enrôlement).
- **M-2.** Appels à l'API `verify` de la réponse : un seul appelant en production (`key_negotiation.rs:448`) ; le côté gateway ne l'appelle pas (confirmé, il n'y a que `assert_addressed_to`). Les sites de test à adapter : `crates/aether/src/key_negotiation/tests.rs:829, 892, 921` (et les variantes `verify(&ca_public, ...)` aux l.605, 774, 802, 985 qui concernent d'autres objets). Aucun fuzz/formal Rust n'appelle cette méthode.
- **M-3.** Nouvelle méthode d'`IdentityProvider` : six implémentations de test existent (`backend/tests.rs:353, 1436` ; `key_negotiation/tests.rs:356, 401, 536` ; `backend/negotiation/tests.rs:62` ; `heliosd/.../interop.rs:71`). Méthode avec implémentation par défaut `Ok(None)`, comme `prepare_for_profile` (`key_negotiation.rs:41-58`) : bon point d'insertion. Elle doit rendre une structure (paires autorisées + racines TLS + ancre `CA-PQ` courante), pas des empreintes seules.
- **M-4.** La lecture ne doit pas se faire sur le chemin `release` : `attempt_release` ne passe pas par `prepare_for_profile` et doit continuer à ne pas ouvrir le magasin pour les bornes de 2 s. Test : un fournisseur factice qui panique si la nouvelle méthode est appelée pendant `release`. Sur la connexion, appeler la nouvelle méthode dans la même ouverture de magasin que `promote_due` (un seul déchiffrement, pas deux).
- **M-5.** Rationale D-42 de la fiche : cite « §13:2300-2302 » ; la ligne exacte à vérifier avant commit (la citation de l'audit est antérieure).

### Tests à exiger (D-42/D-55)

1. Avant `activation_at` : ensemble = {active} ; TLS = {active} ; la TLS suivante est refusée (poignée de main échouée, terminal ou non selon I-5).
2. À `activation_at`, gateway servant la suivante (TLS ≠ active) : visée = PQ suivante ; la poignée de main réussit ; négociation réussie (test d'interopérabilité avec `heliosd`, `TestIdentities`).
3. À `activation_at`, gateway servant encore l'active : visée = PQ active (TLS active vue).
4. Rotation PQ seule : suivante d'abord ; `rejected` → active sans attendre 11 s ; mémo de la dernière feuille acceptée.
5. Rotation TLS seule : paire (TLS suivante, PQ active) ; réponse signée par la PQ active acceptée, par une PQ non listée refusée.
6. Générations mixtes : TLS active + PQ suivante signée, et l'inverse : refusées (test dédié citant l'`AGENTS.md`).
7. Feuille hors état de confiance (chaîne valide sous `CA-PQ` mais empreinte absente) : refusée ; feuille dans l'état mais non visée : refusée.
8. Révoqué : racines vides et ensemble vide, aucun repli sur les réglages ; état lisible en erreur : refus.
9. `not_after - 1 / not_after / not_after + 1` : ancienne feuille TLS et PQ retirées après promotion ; les réglages périmés n'y ressuscitent rien.
10. Fournisseur par défaut (`Ok(None)`) : comportement actuel conservé (épingle des réglages).
11. Rejeu : requête visant la feuille de A refusée par B (existant côté gateway : le conserver).
12. Mêmes racines pour les négociations hors tunnel et dans le tunnel (renouvellement), car `prepare_for_profile_via` les sert toutes les deux.

---

## D-37

### Constat sur la conception

Les faits sont corrects : la gateway accepte la nouvelle identité cliente dès `activation_at` et retire l'ancienne à `not_after` (`crates/aether/src/certificates/state/client_identity.rs:458-517`) ; rien dans le slot n'est lié à l'identité cliente (d37-facts §1.3) ; toute renégociation promeut d'abord (`prepare_for_profile`, `key_negotiation.rs:623`). `poll_renewal` (`crates/orion-core/src/backend/controller.rs:859`) est le bon porteur : il survit à Failed→Up, possède `renewal_path`, `renewing`, la temporisation `next_attempt`.

### Important

**I-8. Noter l'`activation_at` dans le reçu à la pose manque le cas principal.** Le renouvellement du certificat client s'exécute à `renewal_at` (80 %), par la tâche de `crates/orion-engine/src/service/certificates.rs:89-150`, potentiellement tunnel monté. Si l'identité suivante est installée **après** la pose du reçu, le reçu ne porte pas d'`activation_at` et le déclencheur ne part jamais pour ce reçu. Le filet existe (le prochain renouvellement du PSK, au plus 19 h 12 plus tard, présentera la nouvelle identité), mais le but de D-37 est précisément de ne pas attendre ce filet. De plus, « une seule fois par reçu » est fragile : un échec consomme l'unique essai.

**Variante robuste demandée.** Comparer, plutôt que mémoriser : le reçu enregistre l'**empreinte de la feuille PQ cliente effectivement présentée** à la négociation (déjà disponible dans `identity.pq_certificate` au moment de `prepare_for_profile_via`). La nouvelle méthode d'`IdentityProvider` (implémentation par défaut `Ok(None)`) rend « l'identité qui serait présentée à `now` » (après règle de promotion : suivante committée et `now >= activation_at`). `poll_renewal` déclenche `RenewalTrigger::IdentityActivation` quand cette empreinte diffère de celle du reçu. Propriétés :
- plus de dépendance à l'ordre « reçu avant/après installation de la suivante » ;
- pas de drapeau « une fois » : le déclencheur reste vrai jusqu'à ce qu'une renégociation **réussisse** (le nouveau reçu porte la nouvelle empreinte), donc les échecs sont retentés par la temporisation existante (`defer_next_attempt`, 1/2/4/8/15 min) et non abandonnés ;
- pas d'état dans la tâche de renouvellement de certificat (qui meurt sur Down/Failed, `connection.rs:210-231`).
Coût : la lecture du magasin protégé ne se fait pas à chaque tick ; la mettre derrière un cache en mémoire du contrôleur, rafraîchi au plus toutes les 30-60 s (hors verrou du reçu, comme `transfer_bytes`) et à la fin d'un renouvellement de certificat. Variante plus simple si l'on refuse l'empreinte : comparer l'`activation_at` de la suivante committée (relue périodiquement) à l'horloge murale de pose du reçu (`RenewalClock.committed_wall`, `renewal.rs:39-41`) ; plus fragile (une négociation commencée avant `activation_at` et posée après aurait présenté l'ancienne), donc seconde préférence.

**I-9. Interactions à écrire dans la conception.**
- **Expiré à 100 %** : `poll_renewal` rend la main si `receipt.expired` (`controller.rs:~870`) avant tout déclencheur ; l'identité est alors reprise par le vieillissement du handshake (§12.5, 150 s), qui passe par `prepare_for_profile`. Garder le contrôle d'activation **après** ce `return`, comme les autres déclencheurs.
- **Temporisation 80 %** : si l'horloge due et l'activation sont toutes deux vraies, un seul renouvellement part (le drapeau `renewing` existant) ; l'étiquette de déclencheur peut rester `Lifetime`. L'activation doit aussi respecter `next_attempt` (retard après échec), sinon elle contourne la temporisation.
- **Lien étroit** : passer par `renewal_path(tunnel_mtu, profile)` (`renewal.rs:133`) exactement comme `poll_renewal`, donc port public sur lien étroit, adaptateur monté (§7.6, kill-switch).
- **Biais d'horloge** : si l'horloge d'Orion avance sur celle de la gateway, l'identité nouvelle peut être refusée avant `activation_at` côté gateway ; l'échec est retenté par la temporisation. Le dire, sans ajouter de marge.
- **Déconnecté à `activation_at`** : correct (la prochaine connexion promeut avant de présenter, `promotion.rs:88-96`).
- **Seule une identité `next` committée compte** (pas une demande en attente) ; ne pas lire `pending`.

**I-10. Libération sans promotion (point 4 du design).** `attempt_release` charge l'identité sans promouvoir (`key_negotiation.rs:~735-775`) ; après `not_after` de l'ancienne, la libération signée par l'ancienne est refusée et on retombe sur la récupération gateway à 300 s. Le design le classe « hors fiche, à noter » : la note doit vivre quelque part qui survit (une fiche `a_classer` ou une ligne de `fixes.yaml`/ETAT), pas seulement dans ce document, et la fiche D-37 doit l'écrire en limite connue, puisque le déclencheur ne la corrige pas (le tunnel reste monté mais, à la déconnexion, la signature est celle du reçu). Aucun changement de comportement ici sans décision.

### Contrat §12.3

- Fidèle à la décision du responsable : remplacer « rotation de l'identité cliente » par « activation (`activation_at`) d'une identité cliente renouvelée » et retirer « changement de réseau détecté par le poste » et « incident déclaré par l'opérateur » (`NEGOCIATION-DE-CLE-V5.md:1931-1937`). Aucun code ne portait ces deux événements (d37-facts §5.4, aucun écouteur ni canal), donc le retrait remplace une exigence **inobservable** par une exigence vérifiable (vieillissement du handshake à 150 s, §12.3 l.1939-1943 et §12.5 l.2145-2175). Cela entre dans la règle de METHODE.md (« retirer une exigence inobservable en la remplaçant par une exigence vérifiable au moins aussi forte ») et, de toute façon, est décidé par le responsable ; `weakens_guarantee: false` est cohérent.
- **§12.5 est la bonne référence** pour les 150 s côté Orion ; §12.4 (l.2072) est la récupération gateway à 300 s. La fiche D-37 cite à tort §12.4 dans la décision du responsable : ne pas réécrire sa décision, ajouter une note de correction de citation dans la fiche (champ `proposition` ou une ligne de `rationale` datée).
- Ajouter à la phrase du §12.3 que, en cas d'échec, le renouvellement suit le calendrier existant (1, 2, 4, 8, 15 min) et qu'il vise la même présentation que les autres (lien étroit : port public). Ce qui rend la propriété vérifiable.
- Les compagnons à mettre à jour : `docs/superpowers/specs/2026-10-09-renouvellement-psk-design.md:198-199` ; `AMB-24` d'`AUD-05` (devient sans objet) ; `SPEC-EVENTS.md:243` / `SPEC-STATE.md:308` (TR-A07, D-37/D-53) ; `ROTATION-CERTIFICATS.md` §11.2 étape 9 (l.3061, « une connexion v5 réussie marque la nouvelle génération observée ») à nommer pour la renégociation d'activation. L'ADR-005 n'énumère pas les déclencheurs : un amendement n'est pas obligatoire (à décider ; il resterait dans le périmètre d'un amendement D-37 après l.1131).

### Tests à exiger (D-37)

1. Contrôleur de test + fournisseur factice (nouvelle méthode) : reçu posé **avant** l'installation de la suivante ; l'identité devient due ; le renouvellement part à `activation_at` (temps pausé), présente la nouvelle empreinte, le nouveau reçu la porte ; plus aucun déclenchement ensuite.
2. Reçu posé après l'installation, avant `activation_at` : rien avant, un renouvellement à `activation_at`.
3. Échec du renouvellement d'activation : retenté selon `next_attempt` (pas « une fois »).
4. `receipt.expired` : aucun déclencheur d'activation ; le vieillissement du handshake prend le relais.
5. Lien étroit : chemin port public, adaptateur monté.
6. Horloge 80 % et activation simultanées : un seul renouvellement (`renewing`).
7. Déconnecté à `activation_at` : aucun renouvellement ; la connexion suivante présente la nouvelle.
8. `Failed → Up` entre la pose et `activation_at` : le déclencheur survit (poll).
9. Pas de lecture du magasin à chaque tick (compteur d'appels du fournisseur factice) ; `release` ne l'appelle pas.
10. Contrat : test de cohérence qui vérifie que `RenewalTrigger::describe()` couvre exactement les déclencheurs de la liste §12.3 (si une telle vérification existe côté formel).

---

## Question 4 : déclencheurs d'escalade (METHODE.md)

- **Format sur le fil** : inchangé pour les trois fiches. La requête garde `gateway_certificate_fingerprint` (§7.1 l.974) ; la gateway est inchangée (égalité stricte). Aucune rupture : un Orion nouveau face à une gateway déployée envoie la même requête (cible = feuille réellement servie) ; une gateway nouvelle face à un Orion ancien ne change pas. Orion ne dépend d'aucune nouvelle information gateway (pas de champ de challenge : le challenge reste non signé, §6.1 l.931-939).
- **Invariant touché** : oui, la section « Identity, trust and crypto » de l'`AGENTS.md` (l.136, paires TLS/PQ) et l'ADR-005 (épinglage). Le design le dit (l.34) mais n'en tire pas la conséquence C-1. Soumission au responsable avant implémentation, avec la règle de paire explicite.
- **Affaiblissement** : non, tant que C-1, I-1 et I-6 sont retenus. Sans C-1, l'ensemble libre élargirait ce qu'accepte Orion (générations mixtes).
- **Deux lectures plausibles** : le §3.3 singulier (I-7) et la sélection de la feuille visée ; à lever par écrit.
- **D-55** : à classer `code` est défendable (le contrat §13 étape 7 et ROT l.2990-2995/l.3035-3037 sont clairs, le code s'en écarte) ; avec I-7 la fiche devient `code+contrat` pour le §3.3. `weakens_guarantee: false` correct : c'est l'application du chevauchement prévu.

## Modifications concrètes à apporter à la conception avant code

1. Remplacer l'« API à ensemble » par une vérification de **paire visée** (C-1) ; définir la structure rendue par la nouvelle méthode (paires avec moitiés optionnelles, racines TLS, ancre CA-PQ, `now` unique).
2. Écrire les règles d'échec fermé et de non-union avec les réglages (I-1) ; traiter TLS seule / PQ seule (I-2) ; lecture après promotion (I-6).
3. Accesseur de la feuille TLS sur `PendingChallenge` (I-3).
4. Politique de repli : mémo de la dernière feuille acceptée, bascule immédiate sans 11 s, marqueur typé du `rejected` (I-4).
5. Trancher le biais d'horloge TLS (I-5).
6. Contrat : §3.3 (racines active/suivante), phrase de visée/paire en §13 étape 7 ou §7.1 ; fiches D-42 et D-55 en `code+contrat` ; §12.3 pour D-37 (liste + échec/calendrier) ; correction de citation §12.4→§12.5 notée dans la fiche D-37.
7. D-37 : remplacer l'`activation_at` du reçu par la comparaison d'empreinte présentée (I-8), avec cache de lecture et sans drapeau « une fois » ; ajouter les interactions I-9.
8. Fixer la note « libération sans promotion » dans un registre durable (I-10).
9. Reporter dans le plan les tests listés ci-dessus et la note sur la signature de libération sans promotion (chemin `release` : ne pas appeler la nouvelle méthode, borne de 2 s préservée).
