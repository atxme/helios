# Relecture indépendante B46 / T1 : EXP-PLAN (commit 112478b0)

Relecteur : Sonnet (indépendant). Aucune modification du dépôt ; mutations sous `~/.cache/helios-formal/b46/review-mut/` (clone `clone/`, copies `m_*`, script `mut.sh`).

## Verdicts

- Conformité à la consigne : ✅ (tous les points tenus ; réserves ci-dessous sans écart à une exigence).
- Qualité : **approuvé avec réserves**.
- Constats : Critique 0, Important 2, Mineur 6.

## 1. Conformité point par point

- Périmètre `formal/validation/exp-plan/` seul : ✅ (`git diff c35dc041 --stat` hors dossier : vide ; 104 fichiers tous dans le dossier).
- `label: protocole`, `verdict: ouverte`, `target_real: false` : ✅ (EXP-PLAN.md l. 43 et 53 ; exp-plan.yaml plan et 12 lots ; result-EXP-PLAN.yaml ; R-03 et R-20).
- ETAT-03, instants distincts : ✅ (EXP-PLAN.md §3.1 : genres pose_call/pose_effect/pose_ack, handshake_start/complete, publication, reference_read/proof_read ; Q-01 à Q-15 ; INT-01 à INT-03 avec pont MH-01 ; IR-03).
- Table par lot EXP-01 à EXP-12, une ligne par lot : ✅ (EXP-PLAN.md l. 382-393). Obligations et `depends_on` de chaque lot recoupés avec `TASK-REGISTRY.yaml` : 12/12 identiques ; titres identiques ; table md recoupée avec exp-plan.yaml (obligations, hypothèses, clauses, plateformes) : 12/12 cohérents.
- Validateur rc 0, dernière ligne `errors: 0` : ✅ (rejoué : `lots=12 plateformes=2 grandeurs=15 instruments=11 regles=22 cas_invalides=100` puis `errors: 0`). Les quatre règles de la consigne sont réellement appliquées : un lot par ligne (R-01, check_exp_plan.py l. 203-210), identifiant cité existant (R-04/R-05, l. 242-260 et balayage l. 446-457), étiquette protocole partout (R-03, l. 211-229), un seul genre d'instant par grandeur (R-06/R-07/R-21, l. 293-363, 286-289).
- Français ; aucun TODO/FIXME ; aucun `/home/` : ✅ (grep : seule occurrence de « TODO » est le motif construit en `"TO" + "DO"` dans le validateur, l. 71).
- Résultat PROP-SCHEMA : ✅ (`check_prop_schema.py` : `errors: 0`, R-20 valide via `ps.validate_result`).
- Message de commit conventionnel, anglais, trailer Co-Authored-By : ✅.
- Sources tierces non lues nommées comme telles (module noyau, WireGuardNT/wireguard.dll, wireguard-tools, QUIC) : ✅ (TP-04 à TP-07).

## 2. Exactitude (échantillon recoupé dans les sources)

Plus de 40 identifiants recoupés ; balayage complet du texte d'EXP-PLAN.md avec les motifs du validateur : 80 jetons, 0 inconnu.

- Registre : EXP-01..12 obligations, dépendances, titres ; EXP-RESULTS dépend de EXP-03..12 (✅).
- `IFC-04.c1/c3/c6/c9/c11/c14/c15/c17/c18/c20` : existent ; justification « mesure sur cible requise » ou « source tierce à lire » pour c3, c6, c9, c11, c14, c15, c17 (✅) ; c18 et c20 sont « non justifiée » alors que la phrase d'EXP-PLAN.md l. 377 dit que les clauses citées sont celles « mesure sur cible requise » ou « source tierce à lire » (voir M-02). Clauses des lots EXP-03, 05, 06, 07, 08, 09, 12 recoupées une à une : toutes dans ces deux catégories.
- `HYP-09`, `HYP-15`, `HYP-18`, `HC-01`, `HC-02`, `HYP-19`, `H-ETAT03-*` : existent ; `measure_lots` et `measure_required.protocols` du référentiel tous repris dans les lignes (R-09 ; vérifié). Consommateurs d'IFC (IFC-01 à IFC-11) tous repris (R-10).
- Code actuel (c35dc041, identique dans le worktree) : transaction.rs l. 837-857 (référence lue après la pose, lecture impossible défait la pose) ✅ ; protocol.rs l. 565-610 (relecture jusqu'à l'échéance, pause 10 ms doublée jusqu'à 200 ms, `after > before`, `(None, Some)` prouve) ✅ ; key_negotiation/mod.rs l. 51-53 ✅ ; negotiation.rs l. 16 (250 ms) et l. 578-581 (référence juste avant la pose) ✅ ; kernel.rs l. 275 et wireguard.rs l. 1247 (filtre époque Unix) ✅ ; data_plane.rs l. 349-364 (`configure_peer` du seul pair) ✅ ; `replace_peer_on_adapter` (wireguard.rs l. 314, 1160) ✅.
- Crates locales : `WireguardTimeSpec { seconds: i64, nano_seconds: i64 }` (netlink-packet-wireguard 0.5.1 peer.rs l. 88-91) ✅ ; chaîne `read_interface_data` → `netlink::get_host` (wgapi_linux.rs l. 163-165) ✅ ; `configure_peer` et `remove_peer` vides sous Windows (wgapi_windows.rs l. 808-819) ✅ ; conversion LastHandshake (adapter.rs l. 588-591, constante 116444736000000000) ✅ ; unité « 100ns intervals since 1601-01-01 UTC » (wireguard_nt_raw.rs l. 1057) ✅ ; le commentaire « 1-1-1600 » d'adapter.rs l. 588 est relevé par le producteur, sans effet. SHA-256 de deux sources Cargo et blobs Git de trois entrées recalculés : exacts.
- TOOLS-PIN : §1.2 (3.12.3 / 6.0.1, rustc 1.100.0), noyau conteneur 6.6.87.2, §11 sans noyau ni Python de l'hôte ✅. Hôte : noyau 6.18.58.1, wg v1.0.20250521, Python 3.14.4, iperf3 présent ; tcpdump absent (`which` sans réponse) ✅.
- TESTING.md : « Banc netns » (WSL2 6.18, module, constat du 18 octobre 2026), APPROVAL.md (renvoie à TESTING.md pour l'exclusion WSL2) : la question ouverte du §5 est correcte ✅. `poignee_depuis` avec `>=` (target_campaign.py l. 1344-1354) ✅.
- PROP-SCHEMA : P-01, T-01, N-01, N-02, N-04 existent et disent ce que l'EXP-PLAN leur fait dire ✅.

### Points signalés par le producteur, jugés

(a) `import_results.py` classe le résultat « périmé » : **la cause n'est pas repo_sha**. Rejoué sur un clone (`review-mut/clone`) : raisons = (1) les 7 entrées Cargo `~/.cargo/...` sont déclarées « entrée modifiée » parce que l'importeur fait `os.path.join(root, "~/.cargo/...")` (import_results.py l. 184-187) et ne développe pas `~`, donc `absente` ; (2) « version d'outil python3 + PyYAML : 3.14.4 au lieu de 3.12.3 (TOOLS-PIN) ». Voir I-01.
(b) Écarts hors périmètre : les quatre sont **confirmés** par lecture. IFC-04.c12 et IFC-04-implementation (interfaces.yaml l. 619, 3745, 4039) disent `sync_peers`, le code fait `configure_peer` (data_plane.rs l. 349-364) ; CORRECTIONS §4 liste c12 pour D-01/D-03 mais pas pour ce changement (commit 320e328e, postérieur). NEGOCIATION-DE-CLE-V5 §11.2 : « Le watcher lui… » à la l. 1626. APPROVAL.md / TESTING.md : confirmé. TOOLS-PIN Python : confirmé (c'est plutôt une lacune de §11 qu'un écart).

## 3. Validateur

Lu en entier (690 lignes). Il applique les 22 règles, ne lève jamais d'exception sur un plan mal formé (R-00), exige que la règle nommée par chaque cas soit levée et que chaque règle ait un cas, et dispose d'un auto-contrôle (4 mauvais cas).

Fixtures `invalid/` rejouées avec `judge_case` : 35 examinées, toutes refusées pour la règle annoncée (règle nommée dans l'ensemble levé, aucune anomalie d'application) : INV-03 (R-02), 10, 100, 11, 12, 13, 18, 25, 26, 34 (R-01+R-03), 42, 46 (R-04+R-05), 47, 48, 49, 50 (R-06+R-08), 51 à 56, 57 à 59, 66, 74 (R-07+R-11), 82, 90, 98. Les doubles levées sont des dépendances naturelles ; aucune n'est refusée par une erreur sans rapport. Lecture directe de INV-07 (HYP-99, R-04) et INV-40 (variante remplacée par une clause, R-04).

Mutations nouvelles (ce relecteur ; 9 mutants sur copies `m_*`, hors dépôt) :

| Mutant | Changement | Résultat |
| --- | --- | --- |
| M1 | `measure_required.protocols` ignoré (R-09) | tué (INV-99) |
| M2 | pont d'horloge : toute valeur non nulle acceptée | tué (INV-59) |
| M3 | motif de chemin personnel amputé de `/Users/` et `C:\Users\` | **survit** (errors: 0) |
| M4 | motif d'identifiant `D-xx` retiré du balayage R-04 | **survit** |
| M5 | R-02 : égalité d'ensembles remplacée par inclusion | tué (INV-03, règle sans cas) |
| M6 | consommateurs d'IFC ignorés (R-10) | tué (INV-16) |
| M7 | R-07 : contrôle des horloges désactivé | tué (INV-13, INV-59) |
| M8 | R-12 : seul `text` exigé (ni `title` ni `links`) | **survit** |
| M9 | R-03 : label de ligne non contrôlé | tué (INV-04) |

Score 6 tués sur 9 ; les trois survivants sont de vrais trous de fixtures (voir M-03), pas des équivalents.

## 4. Hypothèses

Aucune des hypothèses MH-01 à MH-08 n'impose le résultat cherché : chacune porte sur l'instrument, se rattache à des identifiants existants, a un « réfutable par » et un « si fausse » (R-11, `imposes_result: false`). Réserve : MH-06 (static_psk : « aucune mesure ne distingue la pose d'une absence de pose ») reprend la non-garantie IFC-04.c16 sous forme d'hypothèse ; elle est réfutable comme écrit et ne conclut rien sur ETAT-03, donc acceptée. Le plan dit explicitement que la relation de l'observation au candidat reste le résultat recherché (§1).

## 5. Boucle de contrôles de la consigne (dernières lignes)

```
check_ind01.py: errors: 2          (attendu : suivi non régénéré, voir I-01 ; avant ajout : errors: 0)
check_exp_plan.py: errors: 0
check_corrections.py: fiches=56 audited=53 a_classer=20 classe=0 clos=7 corrige=0 escalade=0 fusionne=29 errors=0
check_prop_schema.py: errors: 0
check_code_map.py: ERRORS: 0
check_coverage.py, check_index.py, check_ambiguities.py, check_gate.py, check_conflicts.py, check_implicit.py: errors: 0
check_decisions.py: beyond-ADR items: 28; baseline fced071d; errors: 0
check_anchors.py: anchors=260 cited=260 files_from_HEAD_fallback=3 failures=0
check_state.py, check_interfaces.py, check_spec_gate.py, check_adversary.py, check_hypotheses.py, check_events.py, check_semantics.py: errors: 0
validate_registry.py: next eligible batch: B46
```

`check_ind01.py` : 2 erreurs = `tracking.yaml` et `SUIVI.md` à régénérer par le coordinateur (hors périmètre, attendu par la consigne). Régénération rejouée sur le clone : `results=1 states={'prêt': 0, 'revu': 0, 'périmé': 1}`, anomalies 0.

## 6. Constats

### Critique
Aucun.

### Important

- **I-01** result-EXP-PLAN.yaml l. 6-35 (inputs `~/.cargo/...`) et l. 36-38 / `status.operational: prêt` : le résultat sera « périmé » dès l'import, pour deux causes que le producteur n'a pas identifiées (il soupçonnait repo_sha, ce qui est faux) : (1) l'importeur ne développe pas `~` dans les chemins d'entrée sha256 (import_results.py l. 184-187), donc les 7 sources Cargo valent `absente` ; (2) `tool.version: 3.14.4 / 6.0.3` contre 3.12.3 épinglé par TOOLS-PIN. Le résultat se déclare pourtant `operational: prêt`. Correction proposée : décision du coordinateur (hors périmètre pour l'importeur et TOOLS-PIN) ; dans le périmètre, soit retirer les sources Cargo des `inputs` du résultat (les garder dans l'en-tête de l'EXP-PLAN.md et dans exp-plan.yaml, avec Cargo.lock comme entrée suivie), soit signaler dans le rapport que le suivi les marquera périmées ; et déclarer l'outil à la version épinglée ou obtenir que TOOLS-PIN §11 épingle l'hôte. À signaler au coordinateur avant la régénération du suivi.
- **I-02** exp-plan.yaml l. 298 (`MH-01.if_false`) : « les durées **D-02 et D-03** ne sont pas interprétables » ; l'intention est `INT-02` et `INT-03` (EXP-PLAN.md l. 301 reprend la même faute). `D-02` et `D-03` sont des fiches d'écart (`fixes.yaml`), et D-02 est « retiré, fusionné dans D-01 ». Le validateur ne le voit pas : `D-02` existe (R-04) et le motif `dev` n'est exercé par aucune fixture (M4). Correction : remplacer par `INT-02 et INT-03` dans les deux fichiers ; ajouter une fixture qui cite un `D-99` inconnu.

### Mineur

- **M-01** EXP-PLAN.md §10 point 1 (l. 435) : ne signale que c12 ; `IFC-04.c7` (interfaces.yaml l. 3745) dit encore « puis pose le candidat (`sync_peers`), puis lit une seule fois » et la référence avant la dérivation (obsolète depuis D-03/D-21) ; `IFC-04.c4` est dans le même cas. CORRECTIONS §4 liste c7 et c4 (D-01/D-03) mais pas la pose du seul pair. Correction : ajouter c7 à la liste du point 1.
- **M-02** EXP-PLAN.md l. 377 : « Les clauses citées sont celles … `mesure sur cible requise` ou `source tierce à lire` » ; c18 (EXP-02) et c20 (EXP-04) sont « non justifiée » dans interfaces.yaml. Correction : « ou nommées par le registre comme à mesurer par le lot (c18 : EXP-02) ».
- **M-03** check_exp_plan.py l. 70 (`PERSONAL`), l. 66 (`dev`), l. 420 (R-12 `title`/`links`) : trois chemins du validateur n'ont aucune fixture (mutants M3, M4, M8 survivants). Correction : ajouter trois fixtures (chemin `/Users/x`, `D-99`, condition VC sans `links`). Le score de 98,8 % du producteur concerne ses propres mutants, pas ceux-ci.
- **M-04** EXP-PLAN.md l. 190-206 : EXP-02 déclare la famille « handshake » (`required_families`) satisfaite uniquement par Q-05 et Q-06, capture côté Linux (`PLT-LINUX`, INS-06) ; aucune grandeur de handshake n'existe sur `PLT-WGNT` (outil de capture Windows « non choisi », §2.2). Le contrôle R-21 passe grâce à la plateforme Linux de la ligne. Correction : le dire dans la colonne « Reste ouvert » d'EXP-02.
- **M-05** EXP-PLAN.md l. 190-206 : plusieurs « grandeurs » (Q-04, Q-07, Q-10, Q-12, Q-13) sont des valeurs brutes de handshake (domaine du noyau), pas des instants d'observation ; elles portent un genre d'instant (`reference_read`, `publication`) tout en étant des valeurs. Sans conséquence pour R-06 ; à clarifier pour que EXP-01 ne confonde pas valeur publiée et instant de lecture (l'horloge CK-DRV-* le dit déjà).
- **M-06** R-04 ne balaie que exp-plan.yaml, pas EXP-PLAN.md (check_exp_plan.py l. 446-457 contre `validate_markdown`) : un identifiant inventé dans le seul markdown passerait. Mon balayage manuel (80 jetons, 0 inconnu) montre qu'il n'y en a pas ; à noter pour les lots suivants qui reprendront ce validateur.

## 7. Sorties brutes utiles

```
$ python3 -I formal/validation/exp-plan/check_exp_plan.py | tail -2
lots=12 plateformes=2 grandeurs=15 instruments=11 regles=22 cas_invalides=100
errors: 0
M3_no_users_path rc=0 ... errors: 0
M4_no_dev_ids  rc=0 ... errors: 0
M8_vc_text     rc=0 ... errors: 0
M1/M2/M5/M6/M7/M9 rc=1 (tués)
import_results (clone) : results=1 states={'prêt': 0, 'revu': 0, 'périmé': 1} legacy=25+17 anomalies=0
raisons : 7 x « entrée modifiée : ~/.cargo/registry/... » ; « version d'outil python3 + PyYAML : 3.14.4 au lieu de 3.12.3 (TOOLS-PIN) »
```
