# Re-relecture 1 B46 / T1 : EXP-PLAN (correctif 2e6ebf2e, base 112478b0)

Aucune modification du worktree, de l'index, de HEAD ni des branches. Clone jetable `rr-clone/`, mutants sous `review-mut/rr/`.

## Verdicts

- I-01 partie 1 (entrées ~/.cargo) : ADDRESSED. Les 7 entrées sont retirées de `result-EXP-PLAN.yaml`. Les sources restent citées avec version et SHA-256 : table EXP-PLAN.md §2.3 (l. 162-) et `files_sha256` de TP-01/02/03 dans exp-plan.yaml. Les 7 SHA-256 recalculés sur `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/` sont identiques. Importeur rejoué sur clone : `results=1 states={'périmé': 1} anomalies=0`, `state_reasons` = une seule ligne (python3 + PyYAML 3.14.4 au lieu de 3.12.3), `stale.inputs: []`.
- I-01 partie 2 (arbitrage du coordinateur) : ADDRESSED. Version vraie conservée (3.14.4 / 6.0.3), phrase en `limits` du résultat et en EXP-PLAN.md l. 43 (écart signalé tant que TOOLS-PIN §11 n'épingle pas l'hôte, hors périmètre). TOOLS-PIN non touché : les 10 fichiers du correctif sont tous sous `formal/validation/exp-plan/`.
- I-02 : ADDRESSED. `INT-02 et INT-03` dans exp-plan.yaml (MH-01.if_false) et EXP-PLAN.md (ligne MH-01). Plus aucun « D-02 et D-03 » dans le dossier. Le validateur exclut désormais les fiches `disposition: retire` (`fixes.yaml` : D-02 est `retire`, la valeur coïncide). INV-101 (D-99) et INV-102 (D-02 retiré) ajoutés. Mutant M4 rejoué : tué (INV-101 et INV-102 « accepté », errors: 2).
- M-01 : ADDRESSED. EXP-PLAN.md §10 point 1 cite maintenant `IFC-04.c7` (« puis pose le candidat (`sync_peers`) »).
- M-02 : ADDRESSED. La phrase l. 377 nomme les exceptions c18 et c20 (« non justifiée », rattachées par le plan à EXP-02 et EXP-04, « choix du plan et non du registre »). Vérifié dans interfaces.yaml : c18 et c20 sont bien `justification: non justifiée`. Le correctif est vrai.
- M-03 : ADDRESSED. INV-103 (`/Users/`), INV-104 (`C:\Users\`), INV-105 (VC sans `links`), INV-106 (VC sans `title`), INV-101/102 (D-xx). Mutants rejoués sur copies du clone du correctif : M3 tué (INV-103 et INV-104 acceptés), M4 tué (INV-101 et INV-102), M8 tué (INV-105 et INV-106). Chaque fixture est refusée pour la règle annoncée sur le plan non muté (`check_exp_plan.py` : `cas_invalides=106`, `errors: 0`).

Contrôles : `check_exp_plan.py` rc 0, `errors: 0` ; `formal/properties/prop-schema/check_prop_schema.py` `errors: 0`.

## Examen du diff du correctif

- Citation de D-03 dans la ligne EXP-01 (exp-plan.yaml l. 418, « publication tardive d'un handshake à l'ancien PSK (D-03) ») : conservée, légitime. `fixes.yaml` : D-03 `status: fusionne`, `disposition: code+contrat`, `merged_in: 79d06016`, commits dc997386/2e005336/d083b544 ; 79d06016 est un ancêtre de HEAD et de `origin/docs/verification-formelle-v5`. Citable. Le validateur l'accepte (non retiré).
- SHA-256 : exacts (voir plus haut). Aucune référence croisée cassée (section « 2.3 » existe).
- Fixtures : aucune refusée pour une mauvaise règle.

Nouveaux constats dans le diff du correctif : Critique 0, Important 0, Mineur 1.

- **M-N1** EXP-PLAN.md l. 377 : « dont la note dit que le comportement du noyau ou de WireGuard-NT est inconnu » ne vaut que pour c20 (`justification_note` : « que le noyau ou WireGuard-NT se comportent ainsi est inconnu ») ; la note de c18 dit « le contrat déclare l'absence de mesure ; la fiche wgnt n'a pas de source propre ». Formulation approximative, sans conséquence sur la conclusion de la phrase.

## Observations hors périmètre

- M-04, M-05, M-06 de la première revue (non retenus par la consigne de correction) restent ouverts ; M-06 (R-04 ne balaie pas EXP-PLAN.md) : la ligne EXP-PLAN.md citant D-03 ou INT-02 n'est pas vérifiée par le validateur.
- Le résultat reste « périmé » pour la seule raison d'outil (attendu, TOOLS-PIN §11) ; tracking.yaml et SUIVI.md sont à régénérer par le coordinateur.
- Incident de ma part : une première commande a créé par erreur trois copies `m_M3`, `m_M4`, `m_M8` dans `~/helios` (non suivies par git) ; elles ont été déplacées (mv) vers `~/.cache/helios-formal/b46/review-mut/rr/`. `git status` de `~/helios` est propre.
