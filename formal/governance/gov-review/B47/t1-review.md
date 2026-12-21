# B47 T1 : relecture indépendante du réexamen d'EXP-01 et EXP-02 (post-B61)

Relecteur : Sonnet 5.5 indépendant. Livrable relu : commit `7669f0ac` (base `66eac551`, branche `formal-v5/B47`). Dépôt et `~/helios` non modifiés (les `__pycache__` créés par ma boucle de contrôles dans le worktree ont été supprimés ; `git status` propre).

## Verdicts

- Conformité à la consigne : ✅ (aucun écart bloquant ; deux défauts mineurs de citation, voir M-1 et M-2).
- Qualité : **approuvé avec réserves** (une réserve d'importance : la portée réelle de CE-04 face à une régression du code n'est pas dite, I-1).
- Constats : Critique 0 / Important 1 / Mineur 6.

## 1. Conformité point par point

| Exigence | Verdict | Preuve |
|---|---|---|
| `write_scope` : seulement `formal/validation/exp-01/` et `exp-02/` | ✅ | `git diff --stat 66eac551 HEAD` : 14 fichiers, tous sous ces deux répertoires |
| `label: protocole`, `verdict: ouverte`, `target_real: false`, `reviewer: à désigner` inchangés | ✅ | `result-EXP-01.yaml`, `result-EXP-02.yaml` (lus par script) |
| Aucune trace présentée comme mesurée ; attendu du code corrigé écrit avant exécution | ✅ | `exp-01.yaml` CE-04 `expected_failure` : « Attendu du code corrigé par B61 (D-56), écrit avant exécution ; rien n'est observé » ; idem `exp-02.yaml` CE-04 ; S-03 « Attendu du code corrigé » |
| ETAT-03 : instants de pose, handshake, observation distingués | ✅ | LQ-01-02 (retour de `up`, borne `negotiation.rs` l. 587), `Pose::now` l. 626 posé après la prise de référence, dit en CP-18 ; Q-10/Q-13 redéfinies comme série d'avant la pose, la référence du code déclarée non lue ni journalisée (cannot_conclude) |
| Chaque ancre (fichier, ligne, symbole) au HEAD | ✅ | script : 22 CP EXP-01 + 18 CP EXP-02, symbole exactement sur la ligne citée (pas seulement dans la fenêtre ±3 du validateur) |
| Le rôle décrit est vrai au HEAD | ✅ | voir §2 |
| Réserve levée : fiche + commit | ✅ avec M-1, M-2 | D-56 : `19c7dca0`, `b12dcbca`, `22808aa7`, fusion `42ab5f0e` (existent, messages D-56) ; *watcher* : fiche D-01 citée sans commit (`2731f505`) |
| `inputs` : chemins du dépôt, empreintes au HEAD de la base | ✅ | script : 26 (EXP-01) et 24 (EXP-02) entrées, `git rev-parse 66eac551:path` et `HEAD:path` égaux à l'empreinte consignée ; aucun chemin absolu ni `~` |
| Changement de règle du validateur => cas invalide + mutation | ✅ (sans objet) | `git diff --stat 66eac551 HEAD -- check_exp_0102.py` vide : aucune règle changée |
| Français, aucun `TODO`, aucun chemin personnel | ✅ | `git diff 66eac551 HEAD | grep '^+'` : aucun `/home/`, `TODO`, nom d'utilisateur |
| Livrable « trace et contrat d'observation, ordre pose–handshake–confirmation côté Orion » | ✅ | CP-10/11/12/18/19/20 couvrent l'ordre côté Orion |
| Commit : anglais, trailer Co-Authored-By | ✅ | `git log -1` |

## 2. Exactitude au regard de B61 (code lu au HEAD de la base)

Vérifié contre `crates/orion-core/src/backend/negotiation.rs`, `wireguard.rs`, `mod.rs`, `dryrun.rs`, `slot_renewal.rs`, `crates/heliosd/src/key_negotiation/{protocol,transaction}.rs` :

- CP-10 (l. 625) : `let reference = backend.take_pose_reference();` juste après `.up(...)`, aucune lecture entre les deux ; commentaire l. 619-624 le dit. Rôle exact.
- CP-11 (l. 617) : `candidate_going_up()` l. 615 avant l'appel ; `up` = `configure_interface` (l. 1056), `Never` (l. 1069), `configure_peer_routing`. Ordre exact.
- CP-12 (l. 678) et l. 683 : `Unknown` => `false` sans lecture ; `Never` => toute lecture `Some` ; `At(p)` => `observed > p`. Exact (y compris « Ok(None) ou échec de lecture ne prouve rien »).
- CP-18 (l. 607) : `Pose::now()` l. 626 pris après le retour de `up` et la prise ; message d'échec « within {} s » identique pour l'échec immédiat sur `Unknown` (l. 683 retourne `false` avant toute attente) : constat exact.
- CP-19/CP-20/CP-21 : `Some(Never)` l. 1069 ; `take()` puis `Unknown` par défaut l. 1285-1288 ; `down` l'efface l. 1140 ; défaut du trait `Unknown` l. 156 ; le dry-run enregistre `Never` (`dryrun.rs` l. 316, 393) : exact.
- CP-22 / EXP-02 CP-18 : `rekey_and_await_proof` l. 213, même `take_pose_reference` ; `remove_peer` puis `configure_peer` l. 1180-1182 et `Never` l. 1188 sous Linux ; `replace_peer_on_adapter` l. 324 sous Windows. Exact. Les `configure_peer`/`remove_peer` de defguard Windows sont bien vides (`wgapi_windows.rs` l. 808-819).
- CP-04/CP-05 (`transaction.rs` l. 968, 974) : `install` puis `observe_handshake` ; échec de lecture => refus et journal « could not be read after posing » ; exact.
- CP-08 (`protocol.rs` l. 603-606) : `(_, None) => false`, `(None, Some(_)) => true`, `(Some, Some) => after > before` ; exact, et inchangé côté gateway comme dit par D-56.
- CP-17 (`protocol.rs` l. 688) : `client_trust_holds` après la garde de génération et avant `raise_security_floor`, journal « the client's trust no longer holds at the commit » : exact (D-12). CP-09 (l. 777) : le journal de commit suit bien la relecture et le plancher.
- Contrat §11.2 « Règle de l'état initial » l. 1692-1715 : cité exactement ; le *watcher* est absent de la version courante et présent à `2e6ebf2e` (l. 1626) ; `2731f505` en est l'auteur.

Dix ancres tirées au hasard et relues à la main en plus du script : EXP-01 CP-03 (`data_plane.rs` 378), CP-06 (`observation.rs` 58), CP-13 (601), CP-15 (1268), CP-16 (1056) ; EXP-02 CP-05 (625), CP-09 (364), CP-11 (324), CP-12 (1268), CP-17 (`mod.rs` 156) : toutes exactes, rôle vrai.

TPR-08 et TPR-09 (`defguard_wireguard_rs-0.12.6/src/netlink.rs`) :
- `sha256sum netlink.rs` = `a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60`, identique au consigné.
- l. 223 `pub(crate) fn create_interface` ; `NLM_F_CREATE | NLM_F_EXCL` ; `Err(NetlinkError::FileAlreadyExists) => Ok(())` : la variante (c) est bien atteignable. L'affirmation « l'interface et ses pairs ne sont pas touchés » est exacte (rien d'autre n'est émis).
- l. 418 `pub(crate) fn delete_peer` = `SetDevice` avec `as_nlas_remove` ; `remove_peer` de `wgapi_linux.rs` l. 150 l'appelle. Exact.
- Au passage : `host.rs` l. 239-241 (`ReplacePeers`, cité par le commentaire du code) exact ; `wireguard-nt-0.5.0/src/adapter.rs` l. 231 `REPLACE_PEERS`, sha256 `b91aa5a2…c6a15` conforme ; `wgapi_windows.rs` l. 652 `adapter.set_config`.

## 3. Contre-épreuves

CE-04 (EXP-01, EXP-02) : l'attendu décrit bien le code corrigé pour une session supprimée : (1) série INS remise à zéro ; (2) PSK différent donc aucun message 2 authentifiable ; (3) échec à 45 s sans LQ de confirmation ni de commit. Les deux issues non nominales (échec < 1 s = `Unknown`, confirmation sur la valeur antérieure = prémisse noyau fausse) sont correctement distinguées et la seconde dit que le code corrigé échoue la contre-épreuve. CE-02 branche 1 d'EXP-02 : l'ancien attendu (échec à 45 s avec session conservée) était faux avec `Never` (la première relecture non nulle suffit) ; le nouvel attendu (confirmation sur la valeur antérieure) est exact, et la branche est honnêtement dite sans moyen établi (il faut un code muté ou un pilote qui conserve la session). Symétrie Linux / Windows : tient (mêmes issues, mêmes renvois ; EXP-02 n'a pas d'équivalent de CP-06/07 gateway, voulu).

Capacité à échouer en cas de régression : voir I-1 (limitée et non dite).

## 4. Réserves, limites, `batch`, PC-08

- Réserve « référence absente prise pour preuve » levée à bon droit : D-56 `fusionne`, `merged_in: 42ab5f0e`, trois commits cités existent. Les réserves gardées sont vraies : prémisse noyau/pilote (TP-04, TP-05 non lus), D-56 non validée sur cible, écart IFC-04.c7/c12 (`interfaces.yaml` l. 3745 : « lit la valeur de référence avant la dérivation du PSK » ; l. 4039 : `sync_peers`).
- Réserve D-03 « corrigée hors campagne sur main » : fiche D-03 `fusionne`, « Corrigé sur main hors campagne (DEC-18) » : vrai.
- `batch: B46` : défendable. `RESULT-HEADER.md` dit « identifiant du batch » sans plus ; le registre (`BATCHES.yaml`, B46) range EXP-01 et EXP-02 dans B46 ; le validateur impose `B46` (E-01) ; le réexamen est tracé par `repo_sha`, `producer` (« réexamen B47 »), `open.tried` et le paragraphe « Réexamen de B47 » du `.md`. Choisir B47 aurait exigé une règle E-01 changée. Réserve : `RESULT-HEADER` laisse ambigu si `batch` désigne le producteur de la révision ; le dire au coordinateur (M-6).
- PC-08 (D-57) : juste. D-57 est `a_classer` ; son cas 1 (install_peer_psk pose le PSK d'une ancienne admission sur un pair réadmis) peut bien fausser l'empreinte de S-06 et le slot lu par INS-03 ; le traitement par précondition (figer la configuration pendant l'essai) plutôt que par grandeur est proportionné. EXP-02 la limite à la gateway Linux : correct.

## 5. Validateur

- `git diff 66eac551 HEAD -- formal/validation/exp-01/check_exp_0102.py` : vide. Aucune règle modifiée : ✅.
- 8 fixtures modifiées : INV-75, INV-169, INV-200 (EXP-01) et INV-79, INV-173, INV-204 (EXP-02) : seul le blob de `TASK-REGISTRY.yaml` (`b2d08d25` -> `6e15c497`, égal au blob de la base) change ; ce que chaque cas teste (entrée modifiée, chemin en double, empreinte mal formée) est inchangé. INV-127 (+CP-18 à CP-22) et INV-131 (+CP-14 à CP-18) : on bascule les nouveaux CP d'Orion côté gateway ; sans cela il resterait un CP Orion et le message « le chemin du code doit couvrir la gateway et Orion » ne serait plus produit. Le validateur (404 cas, auto-contrôle AUTO-1 à 4) les refuse tous pour la règle attendue (`errors: 0`).
- Mutations (copie complète du HEAD sous `~/.cache/helios-formal/b47/review-mut/t1/root`, `EXP_0102_ROOT` pointé dessus) :
  - M1 : fenêtre de symbole de E-08 élargie de ±3 à +40 lignes (`lines[max(0, ln - 4): ln + 40]`). **Survit** (`errors: 0`) : aucun cas invalide ne décale un symbole de 4 à 40 lignes. Lacune ancienne (B46), non introduite ici ; les ancres de ce lot sont toutefois exactes à la ligne près (vérifié par script), donc pas de conséquence sur le livrable.
  - M2 : contrôle des `inputs` limité aux 21 premières entrées (`for i in inputs[:21]`). **Tuée** (8 erreurs, dont `INV-176` et `INV-80`) : les entrées ajoutées en fin de liste sont couvertes.
  - Score de ces deux mutations : 1 tuée sur 2.

## 6. Constats

### Critique
Aucun.

### Important

**I-1. CE-04 ne peut pas détecter les régressions du code qu'elle est censée garder (référence `Unknown` acceptée, référence lue avant la pose), et le texte ne le dit pas.** `exp-01.yaml` CE-04 `expected_failure` (et `exp-02.yaml` CE-04, `EXP-01.md` l. 309, `EXP-02.md` équivalent). Avec un PSK de profil différent, quelle que soit la variante de code :
  - code corrigé (`Never`, session supprimée) : échec à 45 s ;
  - régression « référence lue avant la pose » (`At(ancienne)`) avec session supprimée : aucun handshake neuf, donc échec à 45 s, identique ;
  - régression « `Unknown` traité comme `Never` » : `up` enregistre toujours `Never` ; `Unknown` ne surgit jamais dans l'essai, donc identique encore.
  La contre-épreuve n'échoue que si la **prémisse noyau** est fausse (session conservée, issue 3). Elle éprouve donc le fait noyau/pilote, pas le code d'Orion. C'est une bonne chose à mesurer, mais le texte (« le code corrigé échoue cette contre-épreuve », CP-19 « éprouvée par CE-04 ») peut laisser croire que CE-04 garde aussi D-56 contre une régression. Les gardes de régression de D-56 sont les tests unitaires cités par `fixes.yaml` (`an_unknown_reference_fails_the_proof`, `a_prior_handshake_on_an_up_interface_does_not_prove_the_pose`, etc.), pas ce protocole. L'issue « échec < 1 s » ne détecte `Unknown` que si une pose n'enregistre rien (backend qui ne surcharge pas `take_pose_reference`), cas inatteignable sur Linux et Windows au HEAD.
  Correction proposée : ajouter une phrase à CE-04 des deux lots (et à G-05/G-07) : « CE-04 éprouve la prémisse noyau/pilote, non la logique de preuve d'Orion : une régression du code (référence `Unknown` acceptée, référence lue avant la pose) ne change aucune sortie observable ici ; ces régressions relèvent des tests unitaires de D-56 ». Aucun changement de règle du validateur n'est nécessaire.

### Mineur

**M-1. `EXP-01.md` l. 252 / réserve *watcher* : fiche citée, commit non cité.** La consigne exige fiche et commit pour une réserve levée. Ajouter la fiche D-01 (`fusionne`, `merged_in: 42ab5f0e`) et le commit `2731f505` (« replace the watcher sequence by raw handshake values (D-01) »). Même point pour EXP-02 si la mention existe.

**M-2. Commits D-56 partiels.** La fiche D-56 en liste huit (`9b3593e0, 208e772b, 19c7dca0, b12dcbca, 27e6b594, 1d6371b0, 22808aa7, fcd55d2f`) ; les protocoles en citent trois (code d'Orion) plus la fusion. Suffisant pour lire le code, mais dire « code : trois commits, contrat : `27e6b594`, `1d6371b0`, `fcd55d2f` » éviterait une lecture de la liste comme exhaustive (`EXP-01.md` l. 253, `exp-01.yaml` limits ; idem EXP-02).

**M-3. Nom d'événement `OrionPoseReferenceTaken` (Q-10) devenu trompeur.** Q-10 porte encore cet événement alors que, depuis D-56, la grandeur n'est plus la référence du code (explicitement dit dans `allows`/`forbids`). Le dire aussi dans la colonne événement ou la note de Q-10/Q-13 (par exemple « série d'avant la pose, nom d'événement hérité d'EXP-PLAN »), car l'événement vient d'EXP-PLAN/`events.yaml` et ne peut pas être renommé ici.

**M-4. CE-02 d'EXP-02, branche 1 : l'historique de B46 est mal qualifié.** Le texte dit que l'ancien attendu « décrivait une référence lue avant la pose ». Dans le code de B46 la référence était `None` (non lue) et `is_none_or` acceptait toute valeur : l'ancien attendu (échec à 45 s) était déjà faux pour ce code, il ne décrivait pas non plus une « référence lue avant la pose ». Reformuler : « texte de B46 retiré : il supposait que l'ancienne valeur serait refusée comme référence ; avec `Never` elle est acceptée ». Aucune conséquence sur l'attendu actuel, qui est juste.

**M-5. CE-02 d'EXP-01 inchangée mais sa `mutation` dit « exposer la fenêtre de D-03 »**, alors que le même `.md` dit D-03 corrigée hors campagne (l. 384 / `exp-01.yaml` l. 403). La contre-épreuve garde un sens (vérifier que la correction tient), mais « exposer la fenêtre » est formulé comme si le défaut était ouvert. Reformuler en « éprouver la correction de D-03 ».

**M-6. Choix `batch: B46` : la justification n'est que dans le rapport et le paragraphe `.md`.** Aucun champ du résultat ne dit que `repo_sha` n'est pas la révision de B46. C'est cohérent avec l'importeur (`import_results.py` reprend `batch` du résultat) et le registre ; signaler au coordinateur que `RESULT-HEADER.md` ne tranche pas (producteur ou livrable ?), pour que Fable fixe la lecture une fois pour les futurs réexamens (B47 T2/T3 produiront de vrais B47).

### Hors périmètre (confirmés, rien à corriger ici)
EXP-PLAN : Q-10/Q-13 et la ligne « Côté Orion », « Référence côté gateway » `transaction.rs` l. 837-857, « Relecture » `protocol.rs` l. 570-610, ligne « Comparaison » (*watcher*) ; `interfaces.yaml` IFC-04.c7 et c12. Le message d'échec « within 45 s » de `pose_and_await_proof` pour `Unknown` (message trompeur) et le commentaire du défaut de `take_pose_reference` (« updates the peer in place records a live reading inside the pose call », aucun backend du dépôt) sont des constats de code exacts.

## 7. Sorties brutes

### Boucle de contrôles (worktree `~/helios-wt/formal-b47`, dernières lignes)
```
== formal/results/ind-01/check_ind01.py
errors: 2
== formal/validation/exp-plan/check_exp_plan.py
errors: 0
== formal/validation/exp-01/check_exp_0102.py
errors: 0
== formal/governance/corrections/check_corrections.py
fiches=61 audited=53 a_classer=1 classe=0 clos=8 corrige=0 escalade=0 fusionne=52 errors=0
== formal/properties/prop-schema/check_prop_schema.py
errors: 0
== formal/specification/audit/aud-01/check_index.py
errors: 0
== formal/specification/audit/aud-05/check_ambiguities.py
errors: 0
== formal/specification/audit/aud-02/check_decisions.py
beyond-ADR items: 28; baseline fced071d; errors: 0
== formal/specification/audit/aud-gate/check_gate.py
errors: 0
== formal/specification/audit/aud-04/check_conflicts.py
errors: 0
== formal/specification/audit/aud-06/check_implicit.py
errors: 0
== formal/specification/audit/aud-08/check_code_map.py
ERRORS: 0
== formal/specification/reference/spec-gate/check_spec_gate.py
errors: 0
== formal/specification/reference/spec-adversary/check_adversary.py
errors: 0
== formal/specification/reference/spec-hypotheses/check_hypotheses.py
errors: 0
== formal/specification/reference/spec-events/check_events.py
errors: 0
== formal/specification/reference/spec-semantics/check_semantics.py
errors: 0
== formal/specification/audit/aud-03/check_coverage.py
errors: 0
== formal/specification/audit/aud-07/check_anchors.py
anchors=260 cited=260 files_from_HEAD_fallback=3 failures=0
== formal/specification/reference/spec-state/check_state.py
errors: 0
== formal/specification/reference/spec-interfaces/check_interfaces.py
errors: 0
== formal/governance/tools-pin/validate_registry.py
next eligible batch: B47
```
`check_ind01.py` : `errors: 2` avant import, comme annoncé par le producteur (régénération non commitée du suivi, à faire par le coordinateur) ; je n'ai pas lancé `import_results.py` (écrirait dans le dépôt). Tous les autres : `errors: 0`. `check_exp_0102.py` : `errors: 0`, 404 cas invalides, 20 règles.

### Mutations
```
M1  (fenêtre de symbole E-08 : ln+3 -> ln+40)
lots=2 grandeurs_exp01=16 grandeurs_exp02=15 regles=20 cas_invalides=404
errors: 0              => SURVIT
M2  (inputs[:21])
ERROR INV-176 : le constat attendu manque : 'inputs : formal/absent.md absent du dépôt'
ERROR INV-80 : le constat attendu manque : "inputs : ~/.cargo/registry/src/x/y.rs n'est pas un chemin du dépôt"
lots=2 grandeurs_exp01=16 grandeurs_exp02=15 regles=20 cas_invalides=404
errors: 8              => TUÉE
Original restauré : errors: 0
```
