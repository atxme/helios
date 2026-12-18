# Rapport B46 / T1 : EXP-PLAN (producteur, reprise du brouillon d'un producteur arrêté)

Statut : DONE_WITH_CONCERNS. Commit : `112478b0` sur `formal-v5/B46` (rien d'autre ; pas de push, pas de fusion).

## Fichiers (tous sous formal/validation/exp-plan/)
EXP-PLAN.md (10 sections), exp-plan.yaml, check_exp_plan.py, result-EXP-PLAN.yaml, invalid/INV-01..100.yaml.
`__pycache__` supprimé, non commité.

## Audit du brouillon : ce qui était juste
- Les 30 empreintes d'entrées de l'en-tête (blobs Git et SHA-256 des sources Cargo) : toutes recalculées, toutes exactes.
- Faits de code recoupés : référence gateway lue après la pose (transaction.rs ~l. 835), relecture jusqu'à 45 s avec pauses 10 ms à 200 ms (mod.rs l. 51-53 ; protocol.rs l. 579-603), référence Orion avant `backend.up` (negotiation.rs l. 578-581 ; 250 ms l. 16), filtre époque Unix (kernel.rs l. 275 ; wireguard.rs l. 1247), `configure_peer`/`remove_peer` vides sous Windows (wgapi_windows.rs l. 808-819), conversion FILETIME (adapter.rs, constante 116444736000000000 ; en-tête brut wireguard_nt_raw.rs : « 100ns intervals since 1601-01-01 UTC », le commentaire d'adapter.rs dit 1600 : sans effet sur la valeur), `WireguardTimeSpec` i64 + i64, commit 320e328e (pose du seul pair).
- Versions de Cargo.lock (defguard 0.12.6, netlink-packet-wireguard 0.5.1, wireguard-nt 0.5.0, generic 0.5.0, sys 0.9.0) ; hôte : noyau 6.18.58.1, wg v1.0.20250521, iproute2 6.19.0, iperf3 présent, tcpdump absent, Python 3.14.4 / PyYAML 6.0.3 ; TOOLS-PIN consigne 6.6.87.2 et Python 3.12.3.
- Identifiants (HYP, HC, H-ETAT03, IFC et clauses, CT, IMP, obligations) : balayage indépendant du mien contre les registres bruts, aucun manquant ; le validateur les contrôle aussi.

## Ce que j'ai changé et pourquoi
1. EXP-PLAN.md : une puce de la section 2.2 rendait un dict Python (`{'toute chaîne…': …}`) ; remplacée par le texte. 
2. Marqueur « à renseigner » en section 8 remplacé par le score de mutation réel.
3. Renvois « voir §11 » (inexistant) corrigés en §10.
4. IFC-04.c18 : le brouillon disait qu'elle « décrit un backend gateway WireGuard-NT » ; la clause dit seulement « Backend WireGuard-NT, sans source propre ». Reformulé (md, yaml) : le rôle n'est pas dit, le dépôt n'a pas de gateway Windows ; la question reste au coordinateur.
5. Partie Orion headless Linux et lacunes TOOLS-PIN, restées en cours : ajouté la ligne d'épingle `Orion headless` (feature `headless` de orion-core/orion-engine, jointe à `wireguard`, build debug, source Cargo.toml + TESTING.md), la ligne `to_pin` setcap/sudo local, l'entrée « build de test d'Orion headless et outils de la campagne » dans `missing_in_tools_pin` (md et yaml), et une ligne `ORION-HEADLESS` détaillée (ce qu'il couvre : événements protection/renewal, empreintes SHA-256 des deux slots, orion.log ; ce qu'il ne couvre pas : dry-run, série brute du handshake, aucune validation sur cible, DNS à confirmer ; pourquoi pas une cible).
6. check_exp_plan.py : (a) balayage R-04 simplifié (clauses redondantes qui produisaient des mutants équivalents) ; (b) logique de cas invalides extraite en `judge_case`/`verdict_case`, plus un auto-contrôle (quatre mauvais cas dont un cas neutre, un correctif inapplicable, un document inconnu : le banc doit les signaler) ; (c) chemins personnels : le motif et les fixtures n'écrivent plus `/home/…` en clair (`@HOME@` développé à l'exécution) ; le dépôt ne contient plus aucun `/home/`.
7. Quatre fixtures ajoutées (INV-97 à 100) pour des chemins que la suite de mutations montrait non exercés : ligne de lot non-mapping (R-01), événement inconnu dans un genre d'instant (R-04), fiche H-ETAT03 confiée au lot non citée (R-09), suppression de la clé `open` (R-03).

## Règles du brief et fixtures
Les quatre règles demandées : un lot par ligne (R-01), identifiant cité existant (R-04, R-05), étiquette protocole et verdict ouverte partout (R-03), un seul genre d'instant par grandeur (R-06, R-07, R-21). J'ai rejoué chaque fixture et listé les règles levées : chacune lève bien la règle qu'elle nomme ; les 8 qui en lèvent aussi d'autres le font à cause de la dépendance naturelle (ex. INV-34 ligne en trop : R-01 et R-03 ; INV-74 plus d'hypothèse de mesure : R-07 et R-11 ; INV-83 plus de plateforme : R-08 et R-13). Aucune n'est refusée par une erreur antérieure sans lien : le plan de base a zéro constat, donc tout constat vient du correctif. Le validateur exige que la règle nommée figure parmi les règles levées et que chacune des 22 règles ait un cas.

## Sorties du validateur
`lots=12 plateformes=2 grandeurs=15 instruments=11 regles=22 cas_invalides=100` puis `errors: 0`.
Résultat : accepté par `ps.validate_result` (R-20, via check_prop_schema) ; `check_prop_schema.py` : `errors: 0`.

## Mutations (copie hors dépôt : ~/.cache/helios-formal/b46/mut/, mutate.py et pass2.py)
Mutation par AST de check_exp_plan.py : comparaisons, and/or, not, booléens, suppression de constat et de `continue`.
- Passe 1 (dépôt sain) : 244 mutants, 233 tués, 11 vivants.
- Passe 2 (les 11 vivants rejoués sur sept copies fautives : lot renommé, md absent ou amputé, résultat absent ou mauvais, fixture neutre, règle sans cas) : 8 tués de plus.
- Score final 241/244 = 98,8 %.
- Vivants et explication : n°14 (`or []` sur imp_directed : les IMP-xx sont aussi relevés dans le texte, équivalent sur les données), n°46 (`or []` dans le texte d'un message, équivalent), n°137 (filtre `to_pin` inversé : le contrôle reste levé par les épingles non `to_pin`, équivalent sur les données actuelles).
- Avant mes ajouts : 254 mutants, 25 vivants (dont des chemins réellement non testés, corrigés par INV-97..100 et l'auto-contrôle).

## Contrôles du brief
Boucle complète : tous `errors: 0`, sauf `check_ind01.py` ; `validate_registry.py` termine par « next eligible batch: B46 » (pas de ligne errors, comme avant). 
check_ind01 : avant commit, `errors: 2` (tracking.yaml et SUIVI.md ne correspondent plus à la régénération : l'ajout de EXP-PLAN.md/result change le suivi, comme attendu). Après commit, `import_results.py` régénère (`results=1 states={'prêt': 0, 'revu': 0, 'périmé': 1}`, anomalies 0) puis `check_ind01` : `errors: 0`. tracking.yaml et SUIVI.md restaurés par `git checkout -- formal/results/ind-01/` ; le coordinateur doit les régénérer. À noter : le résultat est classé « périmé » (probable : son repo_sha c35dc041 n'est plus la tête après mon commit ; à vérifier par le coordinateur).

## Sources lues / non lues
Lues : TASK-REGISTRY, CORRECTIONS (§2, §4), ETAT, APPROVAL, TOOLS-PIN (§1.2, §11), PROP-SCHEMA, RESULT-HEADER (tools-pin), interfaces.yaml, hypotheses.yaml, events.yaml, semantics.yaml (par le validateur et par grep), TESTING.md (Orion headless relu en entier ; autres sections par le brouillon, recoupées par grep), code Rust aux lignes citées, sources Cargo locales aux fichiers cités.
Non lues (dites « non lu » dans le livrable) : module noyau WireGuard, pilote WireGuardNT/wireguard.dll (et wireguard.h, présent mais non lu), wireguard-tools, pile QUIC/TLS. Non relues par moi : les cartes de code AUD-08 en entier, le catalogue VERIFICATION-FORMELLE (ses obligations passent par le registre), la spec de conception headless (2026-12-01).
Les lignes de code citées sont celles de c35dc041 : un décalage de quelques lignes (transaction.rs 835-857, negotiation.rs 578-581) est possible ; à vérifier si le relecteur veut la ligne exacte.

## Limites
Aucune mesure, aucune trace ; le validateur contrôle forme et liens entre registres, pas la physique des instruments ; les hypothèses de mesure MH-xx sont locales (versement au référentiel : décision du coordinateur) ; le trailer de commit utilise « Claude Sonnet 5.5 » comme le brief et l'attribution du système (la consigne de la tâche écrivait « Claude Sonnet »).

## Points pour le coordinateur (hors périmètre, non modifiés)
1. interfaces.yaml IFC-04.c12, IFC-04-implementation et code-map-gateway décrivent une pose par `sync_peers` ; le code fait `configure_peer` sur le seul pair (320e328e). CORRECTIONS §4 ne le liste pas.
2. IFC-04.c18 et H-ETAT03-wgnt : rôle du backend WireGuard-NT non dit alors que seul Orion Windows existe.
3. NEGOCIATION-DE-CLE-V5 §11.2 parle encore d'un watcher (ligne ~1626) ; le code compare deux valeurs brutes.
4. APPROVAL.md et TESTING.md divergent sur le noyau WSL2 (question ouverte laissée au responsable, AC-01).
5. TOOLS-PIN §1.2 : Python 3.12.3 / PyYAML 6.0.1 contre 3.14.4 / 6.0.3 sur l'hôte ; §11 ne consigne pas le noyau de l'hôte.
6. Régénérer le suivi IND-01 (tracking.yaml, SUIVI.md).

# Ronde de correction 1 (commit 2e6ebf2e)

Contrôle final : check_exp_plan.py `lots=12 ... cas_invalides=106` / `errors: 0` ; check_prop_schema.py `errors: 0` ; boucle complète : tout `errors: 0` sauf check_ind01.py `errors: 2` (suivi non régénéré, attendu), validate_registry.py « next eligible batch: B46 ». `__pycache__` supprimés.

- I-01 partie 1 : les 7 entrées `~/.cargo/...` sont retirées de `inputs` dans result-EXP-PLAN.yaml et dans l'en-tête d'EXP-PLAN.md ; leurs SHA-256 sont dans un tableau d'EXP-PLAN.md §2.3 et dans `files_sha256` des sources TP-01 à TP-03 d'exp-plan.yaml (le validateur n'en contrôle pas le contenu). Commande : `python3 -I formal/results/ind-01/import_results.py` puis lecture de SUIVI.md : la seule raison de péremption restante est « version d'outil python3 + PyYAML : 3.14.4 au lieu de 3.12.3 (TOOLS-PIN) » ; les 7 « entrée modifiée » ont disparu. Suivi restauré (`git checkout -- formal/results/ind-01/`), non commité.
- I-01 partie 2 : version vraie conservée ; une phrase ajoutée aux limites du résultat et d'EXP-PLAN.md (l'importeur signale l'écart tant que TOOLS-PIN §11 n'épingle pas l'hôte). TOOLS-PIN non touché.
- I-02 : `D-02 et D-03` remplacé par `INT-02 et INT-03` (yaml et md). Le validateur exclut désormais des identifiants citables les fiches `disposition: retire` (D-02). Fixtures INV-101 (D-99 inconnu) et INV-102 (D-02 retiré), toutes deux R-04. Le D-03 de la ligne EXP-01 est conservé : c'est bien l'écart D-03 (fiche fusionnée, citable).
- M-01 : §10 point 1 cite aussi IFC-04.c7 (interfaces.yaml l. 3745, « pose le candidat (sync_peers) »).
- M-02 : phrase de la table par lot corrigée : exception explicite pour IFC-04.c18 et c20 (« non justifiée », vérifié dans interfaces.yaml) ; le rattachement à EXP-02 et EXP-04 est dit choix du plan, non du registre.
- M-03 : fixtures INV-103 (/Users/), INV-104 (C:\Users\), INV-105 (VC sans links), INV-106 (VC sans title).
- Mutants du relecteur rejoués sur le validateur actuel (copies ~/.cache/helios-formal/b46/mut/rm/m_M3, m_M4, m_M8) : tous tués. M3 : INV-103 et INV-104 acceptés à tort, `errors: 2` ; M4 : INV-101 et INV-102, `errors: 2` ; M8 : INV-105 et INV-106, `errors: 2`.
- Écart de nombre : INV-27 visait `~/.cargo/registry` dans l'en-tête ; le tableau §2.3 garde ce texte dans le corps, le cas reste valide.
