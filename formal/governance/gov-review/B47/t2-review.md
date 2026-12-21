# Relecture indépendante B47 T2 : EXP-03 et EXP-04 (branche formal-v5/B47, tête 97de5da0)

Relecteur : Claude Sonnet 5.5, indépendant du producteur. Lecture seule sur le dépôt et `~/helios`. Écritures sous `~/.cache/helios-formal/b47/` seulement (copie de l'arbre HEAD dans `review-mut/t2/tree`, mutations dans `review-mut/t2/mt`). Les `__pycache__` créés par ma boucle de contrôles dans le worktree ont été supprimés ; `find formal -name __pycache__` est vide, `git status` propre.

## Verdicts

- Conformité à la consigne : OUI (✅ sur tous les points, avec les réserves mineures ci-dessous qui ne sont pas des manquements à la consigne).
- Qualité : approuvé avec réserves.
- Constats : Critique 0, Important 2, Mineur 6.
- Point 4 (constat de code du producteur) : le raisonnement tient pour le sens « saut en avant » ; gravité modérée (effacement transitoire du PSK d'un pair vivant, auto-réparable), conditionnée au domaine temporel du noyau (non lu). Le sens « valeur datée du futur » est exact aussi, mais sans conséquence sur la récupération (sûr de ce côté). Détail en section 4.

## 1. Conformité point par point

| Exigence | Verdict | Preuve |
|---|---|---|
| write_scope : seulement `formal/validation/exp-03/` et `exp-04/` | ✅ | `git diff --name-only 8b55c431 97de5da0` : 660 fichiers, tous sous ces deux dossiers (aucun hors périmètre) |
| EXP-03 : ETAT-03, VIE-09, plateformes PLT-LINUX et PLT-WGNT, livrable | ✅ | EXP-03.md §1 ; exp-03.yaml |
| EXP-04 : ETAT-03, VIE-06, mêmes plateformes | ✅ | EXP-04.md §1 |
| `label: protocole`, `verdict: ouverte`, aucune trace mesurée, exemple synthétique, attendu avant exécution | ✅ | en-têtes ; EXP-03.md §5.1 (bannière « EXEMPLE SYNTHÉTIQUE », `origin: synthetic`, dates 2000-01-01) ; chaque étape et contre-épreuve : « Attendu écrit avant exécution » |
| Identifiants d'EXP-PLAN repris, manques déclarés | ✅ | EXP-03 G-01 à G-08, EXP-04 G-01 à G-09 ; grandeurs empruntées déclarées et marquées « empruntée » |
| Contre-épreuve non créditée au-delà de ce qu'elle observe | ✅ | colonne « Ne peut pas détecter » ; CE-04 d'EXP-03 et CE-03 d'EXP-04 disent explicitement que les gardes de logique de preuve sont les tests unitaires de D-56 |
| `inputs` : chemins du dépôt seulement ; crates citées avec version et sha256 dans le texte | ✅ | aucun chemin `.cargo` dans les `inputs` ; EXP-0N.md §3.1 (version, sha256 complet) |
| Sources non lues jamais citées comme lues | ✅ | TP-04 (noyau), TP-05 (pilote), TP-06 (wireguard-tools), INS-11 : « non lu / à vérifier » ; règle E-22 |
| Validateur rc 0, dernière ligne `errors: 0`, chaque règle a un cas invalide | ✅ | exécuté : `lots=2 ... regles=31 cas_invalides=653` puis `errors: 0` ; E-19 vérifie la couverture des règles |
| Français, aucun TODO, aucun chemin personnel | ✅ | `grep -rI "/home/\|TODO"` sur les deux dossiers : aucune occurrence |
| Commits terminés par la ligne Co-Authored-By | ✅ | deux commits |
| Population, seuils du contrat | ✅ | voir section 2 |

## 2. Exactitude

### 2.1 Ancres du code (HEAD = 8b55c431, `crates/` identique)
Contrôle mécanique : j'ai relu les 38 ancres de exp-03.yaml et les 23 d'exp-04.yaml (script `rev_anchors.py` dans le dossier de relecture) : le symbole figure à ±3 lignes dans chaque cas (0 échec). Contrôle de rôle sur 14 ancres lues dans le code : EXP-03 CP-01/02/03 (`data_plane.rs` 283, 364, 378 : écriture sur place par `configure_peer`, journal « peer PSK slot {action} »), CP-06 (`kernel.rs` 131 : `preshared_key = Some(psk)`, clé nulle pour effacer), CP-07 (`sync_peers` 227 : `remove_revoked_peers` puis `configure_peer`), CP-08 (`transaction.rs` 166 : « The gateway never re-registers a peer for a new PSK »), CP-11/12/13/15 (`wireguard.rs` 1154 à 1188 : `remove_peer` puis `configure_peer` hors Windows, `replace_peer_on_adapter` sous Windows, référence `Never`), CP-19 (`slot_renewal.rs` 191 : `restore.disarm()` après la preuve), CP-22 (`backend/mod.rs` 128 : contrat du trait) ; EXP-04 CP-03 (`handshake_is_fresh`), CP-06/07 (`due_reclamation`, `SystemTime::now().duration_since(at).ok()` suivi de `.min(age)`), CP-08 (300 s), CP-15 à CP-18 (Orion, `unwrap_or_default`), CP-19 (150 s). Tous exacts. Le commit `320e328e` cité (CP-02, « jamais sync_peers depuis ») existe.

### 2.2 Sources tierces locales
- `defguard_wireguard_rs-0.12.6/src/wgapi_windows.rs` lignes 808 à 819 : `configure_peer` et `remove_peer` ne font que `debug!` puis `Ok(())`. Affirmation « vides sous Windows » exacte.
- `wireguard-nt-0.5.0/src/adapter.rs` ligne 231 : `let mut flags = InterfaceFlags::REPLACE_PEERS;` posé sans condition dans `set_config`. Affirmation « pose toujours REPLACE_PEERS » exacte pour ce crate (le pilote lui-même n'est pas lu, ce que le lot dit).
- `adapter.rs` 585 à 591 : zéro vaut `None`, constante 116444736000000000 (nom du crate : `UNIX_EPOCH_FROM_1_1_1600`, l'origine réelle est 1601 ; le lot écrit 1601, correct).
- sha256 recalculés localement : defguard `wgapi_linux.rs` 0a4c052a…, `netlink.rs` a3f14594…, `peer.rs` e8393298…, `wgapi_windows.rs` 8b73eba9…, `host.rs` 79c05e69… ; `wireguard-nt` `adapter.rs` b91aa5a2…, `wireguard_nt_raw.rs` 04bfdb2c… ; `netlink-packet-wireguard-0.5.1` `peer.rs` 3d44d3c7…. Les huit coïncident avec les sha256 complets du .md (TPR-02, TPR-08, TPR-11, TPR-12 vérifiés en toutes lettres).
- Blobs git d'`inputs` : trois recalculés (`observation.rs`, `NEGOCIATION-DE-CLE-V5.md`, `exp-02.yaml`), égaux.

### 2.3 Seuils d'EXP-03
`NEGOCIATION-DE-CLE-V5.md` lignes 2183 à 2188 (« Critère d'acceptation ») : handshake après réinitialisation < 5 s, interruption applicative < 1 s, aucune session TCP rompue, 20 renouvellements sur 20. EXP-03 CR-01 à CR-04 les reprend et le dit (« ceux du contrat §12.3, pas choisis par ce lot »). La marge de 45 s (EXP-04 CR-01) vient du contrat ligne 773 (« délai de confirmation WireGuard 45 secondes »). Le seuil de 300 s (CP-08) vient de `PSK_RECLAIM_AFTER_STALE_SECS` et du contrat ligne 788.

### 2.4 Identifiants échantillonnés (22)
HYP-08, HYP-09, HYP-18, HC-01, H-ETAT03-wgnt-static_psk, H-ETAT03-linux-ml_kem, VIE-06, VIE-09, ETAT-03, INS-11, Q-15, CK-DRV-LINUX, MH-01, MH-07, AC-06, AC-07, D-56, D-57, IR-05, VC-04, DEC-12, IMP-01, BANC-NETNS : tous présents dans le référentiel, EXP-PLAN ou les registres de gouvernance. Clauses IFC-04 c3 (« une correction d'horloge vers le passé ne peut que bloquer », interfaces.yaml l. 3502), c9, c14, c15, c20 présentes ; IFC-11 présent. INS-11 : `interface: non choisie`, `exists_in_repo: false`, plateformes Linux et Windows, repris tel quel.

## 3. Protocoles

- Attendu écrit avant exécution : oui, étape par étape et contre-épreuve par contre-épreuve, avec un critère de réfutation précis (par exemple EXP-03 S-03 : « un recul des octets ou une valeur absente à ce moment contredit le commentaire du code »).
- Contre-épreuves capables d'échouer : EXP-03 CE-02 (réinitialisation connue sans changement de PSK : si l'instrument ne la voit pas, S-04 est irrecevable) et CE-01/CE-03 (le comportement du noyau sur écriture sur place peut contredire le commentaire de la gateway) peuvent réellement échouer. EXP-03 CE-04 et EXP-04 CE-03 ne testent que la prémisse noyau/pilote et le disent ; elles ne gardent ni la logique d'Orion ni celle de la gateway (renvoi nommé aux tests unitaires D-56). EXP-04 CE-01 éprouve l'instrument INS-11 (t saute, t_mono_ns non) ; CE-04 teste la comparaison stricte et se déclare irrecevable si le domaine est H-LX-A. Portée dite partout.
- Reproduction par un tiers : §4.6 liste versions, commit des critères, commandes, population, période, sha256 des traces ; artefacts requis nommés. Suffisant pour un protocole.
- Symétrie Linux/Windows : tableaux 2.5 (Q-07/Q-12, Q-02/Q-14, LQ-03-xx pairs, Q-08/LQ-04-02, Q-15/LQ-04-01). Mode « sur place » propre à la gateway Linux (MD-01, MD-05), justifié par les sources lues (defguard vide sous Windows, REPLACE_PEERS). CE-01 et CE-03 d'EXP-03 « sans objet » sous Windows avec raison.
- `INS-11` : traité comme proposition (§2.7 d'EXP-04), sauts ±600 s et ±2 s, restauration étape S-07 (tolérance 1 s), AC-06 et AC-07, G-03 déclare l'interface non choisie et rien de lu. Bon. Réserve : le nom d'INS-11 dans le plan est « injection de saut d'horloge **et de suspension** » ; la suspension de l'hôte n'est ni couverte ni déclarée comme manque (Mineur M-1).
- `AC-06` : restauration vérifiée comme étape et critère (CR-04, CR-08) ; l'essai est écarté si l'écart dépasse la tolérance. Bon.
- `CK-DRV-LINUX` et homologue : traités comme hypothèses nommées (TD-01 : H-LX-A / H-LX-B ; TD-02 : H-NT-A / H-NT-B), statut « à vérifier / non lu », test de départage par saut sans handshake (CE-02). CK-DRV-NT « lu partiellement » (unité et origine lues dans le crate, domaine du pilote non lu) : exact.

Faiblesse de protocole (Important I-2) : EXP-04 S-05 dit « sans négocier » et S-06 demande de relever le journal de récupération de la gateway (BO-03) après CI-01. La récupération ne concerne que les slots `Committed` (`reclaimable`, transaction.rs 1177 à 1216). Sans PSK négocié et pair vivant au moment du saut, BO-03 ne peut rien produire. Le protocole ne dit pas qu'un slot ml_kem commité et un pair en trafic doivent précéder le saut pour BO-03, alors que c'est justement l'observation que le point 4 met en jeu.

## 4. Constat de code du producteur (point 4)

Code lu au HEAD.

**Chemin de récupération.** `reclaimable` (transaction.rs 1177) est appelée par la boucle du récupérateur (`server.rs` 204) avec un instantané de pairs ; `reclaim_restored` (1246) l'appelle après un rollback (D-16, `transaction.rs` 900). Les deux passent par `InstalledPsk::due_reclamation` (240). Seuls les slots `SlotState::Committed` sont candidats (les slots statiques configurés sont exclus, commentaire 1170 à 1175).

**Horloges.** Dans `due_reclamation` : `age = max(monotone, mural)` (`age`, 217 à 226 : `now.saturating_duration_since(installed_at)` et `wall.duration_since(installed_wall)`). Le silence est `SystemTime::now().duration_since(last_handshake).ok()?.min(age)`, comparé à `PSK_RECLAIM_AFTER_STALE_SECS = 300` (`helios-wireguard/src/lib.rs` 169). Les deux termes sont sur l'horloge murale locale de la gateway ; `last_handshake` vient de `kernel.rs` 275 (valeur du noyau filtrée contre l'époque Unix).

**Raisonnement saut en avant.** Soit un saut mural de J secondes en avant sur l'hôte gateway, un pair vivant dont le dernier handshake date de s secondes (s ≤ environ 120 s avec le keep-alive de 25 s de la gateway, cf. contrat l. 1934 à 1938) et un slot commité depuis longtemps. Si le noyau publie `last_handshake` comme instant mural réel (hypothèse H-LX-A), alors `now - last_handshake = s + J`, et `age` (≥ mural) inclut aussi J : le `.min(age)` ne protège pas. Le seuil est franchi dès `s + J ≥ 300`, donc certainement pour J ≥ 300, et dès J ≈ 180 si le handshake est vieux d'une minute. `reclaimable` renvoie alors `ReclaimReason::Stale` et `reclaim` appelle `clear_slot` : le PSK d'un pair qui répond encore est effacé côté gateway pendant qu'Orion garde le sien ; les handshakes suivants échouent jusqu'à la renégociation côté Orion (`poll_handshake`, seuil de 150 s, §12.5). Le raisonnement du producteur tient donc, avec la précision que le seuil effectif est `J ≥ 300 - s` (les 300 s sont une borne suffisante, pas nécessaire). Si le noyau convertit à la lecture depuis un compteur monotone (H-LX-B), la valeur lue se déplace avec le saut et `now - last_handshake` reste correct : pas d'effet. Le raisonnement dépend donc entièrement du domaine temporel du noyau, que le lot déclare à juste titre « à vérifier » (TD-01) ; je n'ai pas lu le noyau. De mémoire seulement, non vérifiable depuis le dépôt : le module Linux stocke un instant mural à la fin du handshake, ce qui rendrait H-LX-A probable, mais je ne m'appuie pas dessus.

**Saut en arrière.** `handshake_age` n'existe pas : `duration_since(at).ok()?` renvoie `None` quand `at` est dans le futur, donc `due_reclamation` retourne `None` (pas de récupération). Sûr de ce côté ; seule la règle de durée de vie (`age >= 24 h`, via max des deux horloges) peut agir.

**Asymétrie gateway/Orion.** Exacte. Orion (`controller.rs` 788 à 792) : `SystemTime::now().duration_since(last).unwrap_or_default() < HANDSHAKE_STALE_AFTER`, commentaire « A handshake dated after now means the clock stepped back since: it is recent, not stale ». Gateway (`observation.rs` 72 à 76) : `t.elapsed().ok()` puis `is_some_and`, donc valeur future = `None` = non frais. Conséquence côté gateway : `log_peer_transitions` (l. 114) et le sondeur (l. 214, `peers.iter().any(handshake_is_fresh)`) font passer l'état Up vers Connecting après un saut en arrière tant qu'aucun nouveau handshake (≤ 2 min) ne réinscrit un instant présent ; le commentaire de ce sondeur dit que la table de transfert n'existe que dans les états qui autorisent le trafic, donc une coupure transitoire est plausible. Aucun effacement de PSK dans ce sens.

**Gravité.** Modérée. Conditions : hôte gateway dont l'horloge murale avance d'au moins quelques minutes d'un coup (pas de lissage : reprise de VM, correction NTP en saut, `date -s`) et noyau en domaine mural. Effet : un pair vivant perd son PSK négocié côté gateway, tunnel interrompu jusqu'à la renégociation par Orion, sans perte de sécurité (échec fermé, le pair repasse sur un PSK absent). Réparation automatique par le protocole d'Orion, mais le contrat dit `renégociation budget` (§12.5) et l'effacement transitoire consomme ce budget. Pas Critique ; Important pour EXP-12 (seuils) qui doit en faire un cas d'essai. Correction à proposer à qui tient le code, pas à ce lot : borner la comparaison silencieuse par l'horloge monotone (ancrer la première lecture d'un handshake à `Instant` et mesurer le silence sur l'intervalle monotone entre deux instantanés), ou exiger deux lectures successives de silence avec `Instant` avant de réclamer. Le lot a raison de ne pas proposer de correction (« aucune proposition de correction ici ») et de classer l'observation en BO-03 sans verdict.

**Ce que le lot écrit.** BO-03 (EXP-04) et le rapport disent « hypothèse non confirmée, dépendant de TD-01 » et « au moins 300 s » : exact. À préciser : le seuil effectif dépend de l'ancienneté du dernier handshake (Mineur M-2). BO-02 décrit correctement le côté gateway.

## 5. Validateur et mutations

Lecture du validateur (1509 lignes) : un seul fichier pour les deux lots, adapté de `check_exp_0102.py` ; 31 règles E-00 à E-30 (E-19 vérifie que chaque règle est exercée) ; `EXP_0304_ROOT` permet le rejeu sur une copie. Il applique les règles annoncées. Identifiants existants (E-03), ancres de code (E-08 : fichier, ligne, symbole à ±3), sources tierces et sha256, familles et horloges non mélangées (E-06, E-21), exemple synthétique et pas de secret (E-11, E-12), chemin personnel et reste à faire (E-16), plus les règles propres E-20 à E-30. Au moins aussi exigeant qu'EXP-01/02 sur ce qui s'applique.

### 5.1 Cas invalides
Rejeu complet : 653 cas + 4 auto-contrôles, tous refusés pour la règle annoncée (chaque cas porte `expect_messages` et `expect_count`). Échantillon lu à la main (12) : INV-03-001 (E-00), 017 (E-02), 055 (E-06), 101 (E-10), 140 (E-14 dérive entrées .md/résultat), 188 (E-22), 230 et 310 (E-06), 260 (E-11 .md « mesurée »), 290 (E-17) ; messages cohérents avec la raison testée dans chaque cas. Un cas invalide mis volontairement à 80 au lieu de 72 pour CP-03 dans exp-04.yaml donne `errors: 22` (E-08 le refuse).

### 5.2 Contrôle de dérive .md / .yaml : l'affirmation du producteur est trop forte (Important I-1)
Le rapport dit « le validateur détecte toute dérive ». Faux au sens strict : E-15 (check_exp_0304.py ~1176 à 1205) ne vérifie que la présence des identifiants du fichier machine dans le corps du .md, l'en-tête, les sections, les mots clés et l'exemple synthétique (bannière et lignes JSON). Test : dans une copie, j'ai remplacé dans `exp-04.yaml` « seuil d'obsolescence de 150 s côté Orion » par « 120 s » (rôle de CP-19) sans toucher au .md : `errors: 0`. Une modification d'un rôle, d'un attendu ou d'un seuil en prose passe donc inaperçue si l'identifiant reste cité. L'affirmation du rapport (« un relecteur modifie yaml et .md à la main (le validateur détecte toute dérive) ») est inexacte. Les .md étant générés par un script de scratch non commité, la garantie réelle est plus faible que dite. Correction : ou bien comparer le rendu du yaml au .md (le générateur étant commité sous le périmètre, ou une comparaison des tableaux), ou bien corriger la phrase du rapport et des limites. Le même trou existe très probablement dans `check_exp_0102.py` (non vérifié ligne à ligne), donc « au moins aussi exigeant » reste vrai.

### 5.3 Mutations nouvelles (copie sous `review-mut/t2/`, jamais dans le dépôt)
Script `run_mut.sh`. Résultats bruts (dernière ligne) :

| Mutation | Effet | Résultat |
|---|---|---|
| M1 : `B64_KEY` `{43}=` devient `{44}=` | une clé base 64 de 43 caractères + `=` n'est plus reconnue | tuée : `errors: 6` (INV-04-272, INV-04-284, etc., attendu E-12, obtenu rien) |
| M2 : suppression du contrôle `CK-DRV-NT` hors `PLT-WGNT` (E-21, lignes d'exemple) | | tuée : `errors: 2` (INV-03-182 et INV-04-182, attendu E-21) |
| M3 : `TP-0[456]` devient `TP-0[45]` (E-22, TP-06 non lu) | | tuée : `errors: 2` (INV-03-189 et INV-04-189) |
| M4 : suppression de la branche `/Users/…` de `PERSONAL` (E-16) | chemin personnel macOS non refusé | **survit** : `errors: 0` |
| M5 : suppression de la branche `X:\Users\` de `PERSONAL` | chemin personnel Windows non refusé | **survit** : `errors: 0` |
| M6 : E-06 durée, `(ca != cb or fa != fb)` devient `(ca != cb)` | croisement de familles sur une même horloge non refusé | **survit** : `errors: 0` |

M4 et M5 : la consigne ne vise que `/home/<nom>`, mais le validateur annonce ces branches sans cas qui les teste (Mineur M-3). M6 : la comparaison de famille sur une même horloge (par exemple LQ-03-01 famille pose contre LQ-03-03 famille restauration, toutes deux CK-OR-WALL) n'est exercée par aucun cas ; le producteur la rangeait parmi les survivants « à revérifier » (journal run3, entrée 140). Elle est tuable par un cas invalide : ajouter un intervalle local et une durée entre ces deux grandeurs sans pont (Mineur M-4).

### 5.4 Classement des 28 survivants du producteur
Échantillon de 8 sur 28, lu dans `mut-t2/run3.txt` face au code :
- 0 `sys.dont_write_bytecode` : équivalent, bien classé.
- 275 (E-09, instrument sans plateforme) : inatteignable avec les données du plan, classement plausible.
- 628 (E-28, « CK inconnue d'EXP-PLAN ») : boucle sur deux constantes présentes, classement plausible.
- 410, 441, 474 (garde de forme ; paires de genres égaux) : équivalents sur les données actuelles, plausible.
- 384/385/387, 405, 733 (délégations et `continue` sans effet) : « aucune délégation dans ces lots », plausible.
- 815 à 843 (agrégation de `main()` et `run_cases()` qui n'agit que sur un arbre déjà en échec) : plausible ; ce sont des chemins d'erreur d'infrastructure.
- 140 : le producteur écrit lui-même « à revérifier » ; c'est mon M6 : tuable, donc mal classé comme non tuable. Mon bilan : 27 classements corrects ou plausibles sur 28, 1 survivant tuable (le 140), plus M4 et M5 que le producteur n'a pas listés.

## 6. Boucle de contrôles de la consigne
Commande de la consigne exécutée sur le worktree (dernière ligne de chacun) :

```
formal/results/ind-01/check_ind01.py: errors: 2        # attendu avant import (DEC-20), non régénéré
formal/validation/exp-plan/check_exp_plan.py: errors: 0
formal/validation/exp-01/check_exp_0102.py: errors: 0
formal/validation/exp-03/check_exp_0304.py: errors: 0
formal/governance/corrections/check_corrections.py: fiches=61 ... errors=0
formal/specification/audit/aud-01/check_index.py: errors: 0
formal/specification/audit/aud-05/check_ambiguities.py: errors: 0
formal/specification/audit/aud-02/check_decisions.py: ... errors: 0
formal/specification/audit/aud-gate/check_gate.py: errors: 0
formal/specification/audit/aud-04/check_conflicts.py: errors: 0
formal/specification/audit/aud-06/check_implicit.py: errors: 0
formal/specification/audit/aud-08/check_code_map.py: ERRORS: 0
formal/properties/prop-schema/check_prop_schema.py: errors: 0
formal/specification/reference/spec-{state,interfaces,gate,adversary,hypotheses,events,semantics}/check_*.py: errors: 0
formal/specification/audit/aud-03/check_coverage.py: errors: 0
formal/specification/audit/aud-07/check_anchors.py: anchors=260 cited=260 ... failures=0
formal/governance/tools-pin/validate_registry.py: next eligible batch: B47
```
`check_ind01.py` donne `errors: 2` avant import, comme le producteur le rapporte (non rejoué : l'import écrirait dans le dépôt, hors de ma permission). Tous les `__pycache__` créés ont été supprimés.

## 7. Constats

### Important
- **I-1** — Dérive .md / .yaml non détectée au-delà des identifiants. `formal/validation/exp-03/check_exp_0304.py` ~1176 à 1205 (E-15). Preuve : modification du rôle de CP-19 dans `exp-04.yaml`, `errors: 0`. Le rapport (section « Limites ») affirme le contraire. Correction : comparer le rendu (ou au moins les tableaux de grandeurs, de chemin du code et de seuils) au .md, ou corriger l'affirmation du rapport et des limites, et commiter le générateur sous le périmètre.
- **I-2** — Protocole EXP-04 S-05/S-06 : BO-03 (effacement du PSK sur saut en avant) n'est atteignable que si un slot ml_kem commité et un pair vivant précèdent le saut ; S-05 dit « sans négocier » et ne pose pas cette précondition. `formal/validation/exp-04/EXP-04.md` §4.3 (S-05, S-06) et `exp-04.yaml` (protocol.steps). Correction : ajouter une étape (ou une variante de S-05) « slot commité, trafic actif, pair vivant, puis CI-01 », attendu : relever le journal « reclaiming a negotiated PSK » et l'état du slot ; garder la variante sans négociation pour le départage du domaine (TD-01).

### Mineur
- **M-1** — INS-11 s'appelle « injection de saut d'horloge et de suspension » dans EXP-PLAN ; la suspension d'hôte n'est ni couverte ni déclarée comme manque d'EXP-PLAN dans EXP-04 (G-03 ne parle que du saut). C'est pourtant le déclencheur réaliste du saut en avant du point 4, et le code a un traitement dédié (`installed_wall`, commentaire transaction.rs 159 à 162). Déclarer le manque ou ajouter un cas.
- **M-2** — BO-03 et rapport : « un saut d'au moins 300 s » est une condition suffisante ; le seuil effectif est `J ≥ 300 - s` où s est l'ancienneté du dernier handshake (donc dès ~180 s dans le pire cas avec un rekey toutes les 2 min). Préciser dans BO-03 ; ajouter un saut intermédiaire (par exemple 200 s) à la liste CI.
- **M-3** — Validateur : branches `/Users/…` et `X:\Users\` de `PERSONAL` sans cas invalide (mutations M4 et M5 survivantes). Ajouter deux cas ou retirer les branches.
- **M-4** — Validateur : E-06, croisement de familles sur une même horloge, sans cas invalide (mutation M6 survivante, entrée 140 du journal du producteur, que celui-ci rangeait « à revérifier »). Ajouter un cas (LQ-03-01 à LQ-03-03 sans pont).
- **M-5** — Rapport : les numéros de ligne des survivants (run3) sont ceux du fichier avant resserrage ; avec le fichier au HEAD, ils pointent ailleurs (par exemple « 140 » est dans `_plan_mod`). Les citer par fonction ou par texte.
- **M-6** — EXP-03 S-07 : l'attendu « l'empreinte lue est celle du PSK déclaré pour le pair, ou celle d'un PSK absent » accepte deux issues disjointes ; la condition d'échec (une empreinte d'ancienne admission) est dite, mais l'issue « PSK absent » devrait être qualifiée (conforme à D-17 ? à D-57 ?) pour ne pas masquer une régression. Préciser la qualification.

## 8. Écarts hors périmètre déjà signalés par le producteur : mon avis
1. `observation.rs` l. 5 à 52 : trois blocs de documentation fusionnés au-dessus de `observe_peer_handshake` (le commentaire « new PSK will only be used on the next handshake » est la doc d'`install_peer_psk`). Constat exact (lu : le bloc « On the absence of disruption » à la ligne 40). À traiter hors de ce lot.
2. Point 4 : voir section 4.
