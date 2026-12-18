# B46 T2 : relecture indépendante d'EXP-01 et EXP-02

Relecteur Sonnet, commit 0ed11af0 sur 2e6ebf2e. Rien écrit dans le dépôt ni dans ~/helios ; mutants sous
~/.cache/helios-formal/b46/review-mut/t2/.

## Verdicts
- Conformité : ✅ (une réserve : la règle 4 de la consigne, « aucun exemple de trace marqué mesuré », n'est
  appliquée qu'au fichier machine, pas au .md ; voir I-02).
- Qualité : **approuvé avec réserves**.
- Constats : Critique 0, Important 3, Mineur 5.

## Conformité à la consigne
- Périmètre d'écriture : seuls exp-01/ et exp-02/ touchés (git status propre après lecture). ✅
- label protocole, verdict ouverte, reviewer « à désigner », aucun TODO, aucun chemin personnel (grep : seule
  occurrence de /Users/ = le motif de détection, check_exp_0102.py:65). ✅
- inputs = chemins du dépôt à blob exact (negotiation.rs, Cargo.lock, exp-plan.yaml recalculés : égaux). ✅
- ETAT-03 : trois familles (pose, handshake, observation) distinctes, famille confirmation ajoutée et déclarée (G-01/G-02). ✅
- Identifiants d'EXP-PLAN repris (Q-xx, INS-xx, MH-xx, CK-xx, VC/AC/IR) ; locaux LQ/LINT/CV déclarés en manques. ✅
- Validateur rc 0, dernière ligne `errors: 0`. ✅ Trois règles sur quatre appliquées pleinement ; la quatrième
  partiellement (I-02).
- Écarts carte/code : consignés (IFC-04.c7/c12 sync_peers, §11.2 watcher, c18 sans rôle). ✅

## Exactitude (code au HEAD, sources locales)
- sha256 recalculés, tous égaux à ceux des .md : wgapi_linux.rs 0a4c052a…, netlink.rs a3f14594…, peer.rs (defguard) e8393298…,
  host.rs 79c05e69…, wgapi_windows.rs 8b73eba9…, netlink-packet-wireguard peer.rs 3d44d3c7…, wireguard-nt adapter.rs b91aa5a2…,
  wireguard_nt_raw.rs 04bfdb2c….
- Lignes relues et exactes : netlink.rs 368/393/408 ; peer.rs 136-138 (cast_unsigned, saturating_add) ; host.rs 196-198 (max) ;
  set_host = SetDevice avec ReplacePeers (host.rs ~239) puis set_peer ; configure_peer/remove_peer vides (wgapi_windows.rs 808/813) ;
  conversion adapter.rs 585-591 (0 = None, saturating_sub de 116444736000000000, ×100, commentaire « 1600 ») ; get_config panique
  (adapter.rs 582) ; PSK toujours Some (wgapi_windows.rs 241) ; REPLACE_PEERS (adapter.rs 231) ; negotiation.rs 16, 364, 579,
  586, 620, 656 ; transaction.rs 837 ; protocol.rs 594-598 et 737 ; kernel.rs 275 ; data_plane.rs 364 et 378 ; wireguard.rs 314,
  1046, 1247-1261. Plus de 25 identifiants vérifiés (Q-11..Q-14, INT-02, MH-01/07, IR-05, VC-08, AC-08, TP-05, INS-09, CK-DRV-NT,
  IFC-04.c11/c18, HC-01, DEC-12, H-ETAT03, AUT-03, ETAT-03) : tous existent.
- Pose gateway (configure_peer sans ReplacePeers) contre pose Orion (up -> configure_interface -> ReplacePeers) : exact et bien dit.

## Points soulevés par le producteur
(a) Manques d'EXP-PLAN : justifiés dans l'ensemble. Nuance (M-04) : exp-plan.yaml:279 délègue déjà explicitement
OrionInstallCallIssued à EXP-01/02 (« à définir par EXP-01 et EXP-02 ») : c'est une délégation, pas un manque. La famille
confirmation, l'absence de LINT pose-handshake-confirmation et la conversion/lecture de preuve côté NT sont de vrais manques
(Q-11 est PLT-LINUX seulement : exp-plan.yaml:148).
(b) EXP-02 sur le seul client Windows, gateway PLT-LINUX : choix raisonnable (aucune gateway Windows dans le dépôt), dit dans
l'en-tête, les limites et G-03. Acceptable.
(c) Référence d'Orion None : confirmé au code. `last_handshake()` renvoie Ok(None) tant que `peer_key` est None
(wireguard.rs 1248-1250), peer_key n'étant fixé qu'à l'intérieur de `up` (l. 991) ; `wait_for_new_handshake` accepte alors toute
valeur non nulle (negotiation.rs 664, `reference.is_none_or`). Le même motif existe côté gateway, `(None, Some(_)) => true`
(protocol.rs 596). Le contre-essai du protocole ne peut PAS l'exposer : CE-01 (PSK différent) échoue par absence de handshake
quelle que soit la référence ; la variante « interface absente / première pose » de S-03 ne fait que consigner. Et le critère
déclencheur est mal décrit : None dépend de peer_key, état mémoire du processus, pas de l'existence de l'interface (voir I-03).
(d) configure_peer/remove_peer vides sous Windows et panique de get_config : exacts. Le .md ne dit pas que la boucle de preuve
d'Orion appelle la même `read_interface_data` (M-03).
(e) Contre-épreuve PSK seulement en static_psk : dit honnêtement ; recevable. Mais voir I-01 sur son attendu.
(f) Périmé via Python 3.14.4 : ligne dans les limites, TOOLS-PIN intact. Conforme à l'arbitrage.

## Protocoles
Attendu écrit avant exécution, critères CR et contre-épreuves CE présents, reproduction par un tiers listée (versions, commit des
critères, sha256 des traces), symétrie Linux/Windows contrôlée par E-17 (mêmes phases, étapes, champs), différences dites
(100 ns depuis 1601, configure_peer vide, absence de capture Windows G-03, Q-11 Linux seul). Réserves ci-dessous.

## Constats

### Important
- **I-01** `exp-01/EXP-01.md:271`, `exp-02/EXP-02.md:267`, `exp-01.yaml:304`, `exp-02.yaml:277` : l'attendu de CE-01 « aucun message 2 ne
  répond », et le critère « l'instrument doit voir les messages 1 sans réponse, sinon l'essai n'est pas recevable ». Sous le Noise
  IKpsk2 de WireGuard, le PSK n'entre qu'à la fin du message 2 (réponse) ; le répondeur (la gateway) traite l'initiation et répond
  malgré un PSK différent, c'est l'initiateur (Orion) qui ne peut pas déchiffrer la réponse. Un essai correct serait donc déclaré
  irrecevable, ou la contre-épreuve passerait pour la mauvaise raison. Connaissance du protocole, non vérifiable ici (module noyau
  non lu, TP-04) : à tenir pour « à vérifier ». Correction : écrire l'attendu comme « message 2 possible, aucune valeur nouvelle,
  aucune clé de session côté Orion, pas de commit », et retirer la condition de recevabilité sur l'absence de message 2.
- **I-02** `check_exp_0102.py:552-590` (E-11) et `validate_markdown` (704-767) : la règle « aucun exemple de trace marqué mesuré » ne
  porte que sur le fichier machine. L'exemple JSON du .md (§5.1) n'est ni comparé au yaml ni scanné. Mutations jouées dans le .md,
  toutes survivantes (rc 0) : bannière « SYNTHÉTIQUE » remplacée par « mesuré sur cible », `"origin": "measured"` dans une ligne,
  phrase « la trace a été mesurée sur la cible ». Correction : analyser les lignes JSON du .md, exiger origin synthetic et le même
  contenu que synthetic_example, et appliquer la regex de marqueurs de mesure au corps du .md ; ajouter un cas invalide
  `document: markdown` pour E-11.
- **I-03** `EXP-01.md` §3.2 (dernier point) et S-03, `EXP-02.md` S-03/§6 : le cas « référence None » est classé non-écart et la
  variante est définie par « interface absente ». Or None vient de peer_key (mémoire du processus Orion), pas de l'interface. Le cas
  qui compte (processus Orion neuf, interface et session déjà présentes, Q-10 lu non nul par INS-02/INS-09 alors qu'Orion lit None)
  n'est ni prescrit ni couvert par un critère ; CR-04 comparerait à Q-10 reconstitué, donc pourrait le voir, mais aucun essai ne
  le provoque. Sous Linux le ReplacePeers de `up` remet probablement la session à zéro (non lu, TP-04), ce qui rend le risque
  théorique : à écrire comme hypothèse à vérifier, pas comme réglé. Correction : ajouter une variante S-03 (« processus neuf sur
  interface montée ») et une contre-épreuve (valeur stable non nulle avant la pose, vérifier qu'Orion refuse de confirmer), côté
  Linux et Windows.

### Mineur
- **M-01** Ponts d'horloge : LINT-01-02 / LINT-02-02 (CK-OR-MONO vers CK-OR-WALL) citent MH-01 (écart d'horloge entre hôtes) alors
  que le texte dit « même processus ». MH-01 ne couvre pas une conversion monotone vers murale ; déclarer un point d'ancrage
  (paire de lectures dans Orion) ou une MH locale.
- **M-02** Validateur : trois mutants non tués. (1) retirer la branche Windows `[A-Za-z]:\\Users\\` de PERSONAL (l. 65) : aucun cas
  ne la couvre ; (2) ne plus exiger `resolution` non vide dans E-05 : aucun cas ; (3) retirer l'alternative `origin: measured`
  de la regex E-11 : équivalent (autre règle couvre). Ajouter deux cas invalides.
- **M-03** `EXP-02.md:190-208` : la panique de `get_config` est présentée comme piège du lecteur INS-09 ; elle touche aussi la
  propre lecture de preuve d'Orion (`last_handshake` -> `read_interface_data`). À dire.
- **M-04** Rapport/G-01 : OrionInstallCallIssued/Returned présentés comme manque alors qu'EXP-PLAN les délègue (exp-plan.yaml:279).
- **M-05** `EXP-02.md` CE-02 (2e branche « rejouer sans pose ») ne met pas à l'épreuve la logique de preuve d'Orion ; elle n'échoue
  que si l'instrument est faux. À présenter comme éprouvette d'instrument, pas comme contre-épreuve du critère.

## Validateur : relecture et banc
- 20 règles E-00..E-19 lues ; E-06 (une famille, une horloge par type d'événement ; durées avec intervalle et pont), E-10/E-11
  (couverture des familles, exemple synthétique), E-16 (chemins, reste à faire), E-03 (identifiants) fonctionnent comme annoncé.
- 14 cas invalides échantillonnés au hasard (graine 7) rejoués par mon propre pilote : tous refusés pour la règle annoncée avec le
  constat attendu (INV-85 E-03, 161 E-17, 111 E-04, 69 E-17, 113 E-06, 125 E-07, 177 E-14, 135 E-08, 08 E-02, 34 E-07, 118 E-06,
  163 E-17, 29 E-06, 109 E-04) ; plus lecture directe de INV-120 et INV-55.

## Mutations nouvelles (copies sous ~/.cache/helios-formal/b46/review-mut/t2/m_*)
| Mutant | Résultat |
| --- | --- |
| V1 suppression de la branche Windows de PERSONAL | survit (M-02) |
| V2 B64_KEY {43} -> {44} | tué (INV-61) |
| V3 regex E-11 sans `origin: measured` | survit (équivalent) |
| V4 champ interdit non contrôlé (E-12) | tué (INV-62) |
| V5 DURATION_FIELD réduit | tué (INV-32) |
| V6 `resolution` non exigée | survit (M-02) |
| D1 bannière .md « MESURÉE » | survit (I-02) |
| D2 chemin /Users/bob dans le .md | tué (E-16) |
| D3 phrase « trace mesurée » dans le .md | survit (I-02) |
| D4 `"origin": "measured"` dans le JSON du .md | survit (I-02) |
| D5 bannière remplacée par « mesuré sur cible » | survit (I-02) |
Sorties brutes : ~/.cache/helios-formal/b46/review-mut/t2/out_*.txt.

## Boucle de contrôles (dernières lignes)
Tous `errors: 0` / `ERRORS: 0` (exp-plan, exp-01 `lots=2 ... cas_invalides=364` puis `errors: 0`, prop-schema, aud-01..08, spec-*,
corrections `errors=0`, aud-07 `failures=0`) sauf `check_ind01.py` : `errors: 2` (tracking.yaml et SUIVI.md non régénérés, attendu,
coordinateur). validate_registry : `next eligible batch: B46`. Les __pycache__ créés par la boucle ont été supprimés.
