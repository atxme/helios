# B15 tâche 2, PROP-IDE : ronde de correction 2

FIX_BASE : 24b8846b. Relecture : `t2-rereview-1.md`. Mêmes fichiers permis, contrôles et règles de commit que `t2-fix1.md`.

1. **N-1 et H-2** : exiger la DERNIÈRE lecture du profil avant l'acceptation (`¬∃` lecture entre les deux), pour IDE-03-P10, P12, P14 et IDE-01-P08, P09. Aucune relecture imposée. Rejouer la trace du relecteur (lecture favorable, lecture avec feuille retirée, acceptation) : les énoncés corrigés doivent être faux dessus. La garder comme cas.
2. **N-2** : une entrée par prédicat et par fonction abstraite : arité, sens, événement ou instantané lu dont il dépend, générations concernées (active, suivante, en attente), et rapports entre eux (client_trusted / retired / revoked / admission). Règle dans `check_ide.py` : tout nom employé a son entrée complète, et l'inverse.
   - `*_secret` et `state_authentic` : définis par l'absence de `SecretDisclosed` correspondant avant l'instant, donc datés. Au moins une trace de profil contient `SecretDisclosed`.
   - Un prédicat ne contient jamais la conclusion : `peers_unchanged`, `unique_fps`, `backend_monotone` sont à déplier dans l'énoncé (états avant et après nommés). `made_with` (AUT-03-P10) : relier aux événements de pose et de handshake, ou dire que la fiche est une HYP et non une propriété à prouver.
   - `cert_checks_ok` : liste nominative des contrôles, révocation comprise ou non.
3. **N-3** : `lemma_groups` couvre toute fiche portée par TAM-02, TAM-03, TAM-04, soit dans un groupe, soit comme lemme séparé, soit différée ou redondante avec la raison. Contrôle de couverture par porteur dans `check_ide.py`.
4. **N-4** : FIL-01 C05 est transmise à PROP-ETAT (B16), à énoncer sous ETAT-01 et porter par TLA-01. Retirer RUST-08. FIL-01 reste déclarée sans porteur pour cette clause jusque-là.
5. **m-1 à m-4** : comme demandé par le relecteur. m-3 : liste nommée.
6. **H-1** : corriger `_identifiers` dans `check_props.py` (premier argument ignoré), avec un cas invalide. Si PROP-FRA devient rouge parce que des noms n'y sont pas déclarés, compléter seulement ses listes `conventions`, sans toucher un énoncé.
7. **H-3** : borner IDE-03-P08 à la feuille du client. **H-4** : lier IDE-01-P13 à la connexion. **H-5** : à inscrire dans les transmissions vers `events.yaml`.
8. Refaire la recherche de la trace la plus courte pour CHAQUE énoncé changé dans cette ronde, à la main.

Rapport : section « Fix round 2 » de `t2-report.md`, une ligne par constat.
