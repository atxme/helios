# B17 tâche 2, PROP-OBS : seconde relecture distincte

Objet : `git diff 61e194db 549396d9`, jugé sur les fichiers et non sur `t2-report.md`. Rust et contrat relus à `27be942c` (tête de la branche) ; les ancres du lot sont à `d44d569b`.

**Verdict : approuvé avec réserves.** 0 critique, 0 important, 5 mineurs nouveaux. Les 5 constats importants et les 6 mineurs de la première relecture sont fermés. N-1 est à corriger avant la clôture : le validateur ne tient pas entièrement ce que son en-tête dit des traces conformes, qui gardent la correction d'I-1. Le contenu actuel du registre n'est pas touché.

## Constats de la première relecture

| Constat | État | Vérifié dans les fichiers |
| --- | --- | --- |
| I-1 | fermé (réserve N-1) | `rank_source` compte à `QuicAddressValidated`, `rank_identity` à `TlsFingerprintResolved` vers un pair ; c'est l'ordre du §13 étape 2 et du code (`server.rs:286`, `:395`). Avec l'ancien ancrage, remis par mes soins, CF-OBS-01 et CF-OBS-02 sont rejetées (rangs 16 et 63) ; avec le nouveau, rangs 8 et 32. |
| I-2 | fermé (réserve N-3) | OBS-01-P07 porte sur tous les tests de l'observateur, pas sur l'égalité des engagements. Les deux mutants demandés y sont. L'ancien énoncé est rejeté, même sans CT-OBS-30. |
| I-3 | fermé | `RequestSent`, `RequestReceived`, `RequestAccepted`, `ChallengeIssued` et `CommitSigned` ont la signature de `PROP-FRA` et `PROP-IDE` ; O-14 la compare. |
| I-4 | fermé (réserve N-4) | OBS-05 est à EXP-09 dans `TASK-REGISTRY.yaml`, seul changement de ce fichier. P09, P10 et P11 sont des fiches Cible, « ouverte sans mesure ». Un porteur EXP-03 est rejeté (X-09). |
| I-5 | fermé | OBS-02-E01 et E02 : `ml_kem` seul. E03 et E04 : `static_psk`, sans `ReleaseApplied`. O-15 exige une atteignabilité par mode. |
| m-1 | fermé (réserve N-2) | Gravité absente, vide ou hors liste : rejetée (5 essais). Révision ou écart supprimé, ou identifiant inexistant cité : rejeté. |
| m-2 | fermé | P04 ne traite que le TPM de la gateway. DPAPI passe à P07 (§20.2) et P08 (§17.1). |
| m-3 | fermé | Chaque fiche dit l'hôte lu. P07 sans `ADV-HOST-CLI` est rejetée (O-08). |
| m-4 | fermé | La phase commune est dans la définition de `twin_refusals`. Le lot dit qu'aucune règle ne la contrôle. |
| m-5 | fermé | E02 atteint la création des clés, E03 et E04 les opérations ML-DSA et ML-KEM. Le lot dit que l'écriture d'une clé n'est pas un événement. |
| m-6 | fermé | Fermeture et libération : une seule étape, dans la portée de P08 et la transmission à `TLA-11`. |

## Constats nouveaux (tous mineurs)

- **N-1. O-05 ne couvre pas les traces conformes.**
  - `all_traces` (`check_obs.py`) parcourt les atteignabilités, les traces par profil et les contre-traces, pas `conforming_traces` ; et `replay` laisse les valeurs écrites à la main l'emporter sur les valeurs calculées.
  - Essai : CF-OBS-02 avec 40 admissions dans la seconde fenêtre et des rangs déclarés à 1 est **acceptée sans erreur**. L'en-tête dit pourtant que les compteurs sont recalculés pour chaque trace.
  - Correction : ajouter `conforming_traces` à `all_traces` ou y interdire les compteurs déclarés ; ajouter un cas invalide.
  - Liée : CF-OBS-02 réduite à ses deux premiers éléments reste acceptée, alors qu'elle ne distingue plus les deux ancrages. À écrire dans les limites, ou à tester avec l'ancien ancrage.
- **N-2. Doublons acceptés.** Un second F-05 ou un second R-05 ne produit aucune erreur. Les identifiants mal formés (« F-7 », « R-111 »), les propriétés inexistantes citées dans un texte et la prose de `PROP-OBS.md` ne sont pas contrôlés non plus ; le lot ne le dit pas. Refuser les doublons, écrire le reste.
- **N-3. `observer_test` est trop large si on la lit à la lettre.** Un test qui compare à une constante (« le nonce de la première requête vaut n1 ») est calculable. Il réussit sur un couple de sessions et échoue sur l'autre, donc P07 serait fausse même pour un engagement parfait. Préciser : une recette sans valeur propre à une session. La modélisation par diff demandée à `TAM-11` n'a pas ce défaut.
- **N-4. La ligne EXP-09 d'`exp-plan` n'est alignée que sur les obligations.**
  - Ses clauses IFC-07.c3 et c4, son hypothèse HYP-08 et sa grandeur « provenance des paquets, règles du pare-feu » conviennent à P09, P10 et P11 : le rattachement est cohérent.
  - Ses événements restent `TunnelConnectionClassified` et `ReleaseRequestedByOrion`. Les trois fiches observent `QuicAddressValidated`, `AdversaryMessageInjected` et `ReleaseReceivedByGateway`.
  - EXP-09 ne dépend pas de `PROP-OBS`, à la différence d'EXP-10. À compléter avant B48, au registre et au plan ensemble (règle R-15).
- **N-5. F-06 est coté trop haut**, voir le classement.

## Révisions (SG-7)

R-01, R-03, R-05 et R-11, refusées ou à corriger au premier tour, sont **approuvées**. R-12, complétée selon m-3, est approuvée. R-10, étendue à neuf fiches sans événement, est approuvée. Les autres décisions ne changent pas. Calcul refait pour R-05 : 63 admissions dans un intervalle de 60 secondes ouvert à un bout, 64 si les deux bornes comptent, 95 connexions vivantes au plus en 90 secondes.

Affaiblissement : les 36 fiches élémentaires sont toujours là. Quatre énoncés élémentaires ont changé.
- OBS-01-P05 et OBS-03-P06 : réécriture des arguments.
- OBS-01-P07 : renforcé.
- OBS-05-P04 : scindé, sa part DPAPI est entière dans P07, limitée au poste Windows, ce que la fiche et les limites disent.

`PROP-FRA` et `PROP-IDE` ne sont pas modifiés.

## Classement proposé de F-01 à F-06

`P` = `crates/heliosd/src/key_negotiation/protocol.rs`, `S` = `crates/aether-key-negotiation/src/server.rs`. Lignes à `27be942c`. Les six écarts sont confirmés par lecture.

| Écart | Classe | Gravité | Raison |
| --- | --- | --- | --- |
| F-01 | code | moyenne | Le §5.3 (l. 958) veut le motif « en clair et nommé ». Les huit cas sont exacts : `P:260`, `P:266`, `P:538`, `P:566`, `P:693`, `P:743`, `P:747`, `P:763`, `S:642`, plus l'élévation du plancher et `read_peer` dans `transaction.rs`. Une signature de confirmation invalide ne laisse que « rejected ». Aucun secret ni commit en jeu. Correction : des lignes de journal. |
| F-02 | code | faible | Le §4.5 conclut « et donc sur le pair ». `S:395` compte par empreinte, et deux générations sont admises pendant un recouvrement : 16 au lieu de 8. Pair authentifié, une seule transaction en vol par pair. `admitted_peer` est déjà résolu juste avant (`S`, `resolve_admitted_peer`) : la correction est locale. |
| F-03 | code | faible | Le §11.2 (l. 2117 à 2120) dit `rejected` pour un pair retiré. `settle_admission` retire la transaction, puis `P:743` rend `internal`. Aucun commit n'est signé ; fenêtre étroite, vue du seul pair retiré. |
| F-04 | contrat | faible | Le §7.5 dit que les statuts ne révèlent jamais l'état du slot, puis prévoit 500, que le §11.3 confirme (l. 2312). Le code suit la table. Connu : CT-37. Le contrat doit nommer l'exception. |
| F-05 | contrat | faible | `helios-api/src/key_negotiation.rs:223` rend 204 sans vérifier la signature quand aucun service de négociation ne tourne ; le code le dit voulu et l'écrit au journal. Aucun slot à retirer, et l'appelant est déjà résolu par le tunnel. Le §7.5 doit décrire ce cas. |
| F-06 | code | faible (le lot dit moyenne) | Le §4.5 veut la place rendue « dès que la connexion se termine », et le §11.3 compte la fermeture parmi les causes de rollback. Rien n'observe la fermeture pendant `prepare` (`S:582`) ni `confirm` (`S:675`). Mais `P:287` n'admet qu'une transaction en vol par pair : un pair admis retient ainsi **une** place dans `confirm`, 45 secondes au plus. Reste une gêne : sa reconnexion est refusée pendant ce temps. Un commit peut aussi être signé après la fermeture, ce que le §11.5 tolère. |

Aucun n'est classé « sans défaut » ni « limite écrite » : le contrat n'écrit aujourd'hui aucune de ces limites. Si l'hôte garde le comportement de F-05 ou F-06, il faut l'y écrire.

## Exécuté, avec sortie réelle

- `check_obs.py` : `elementary=41 reachability=20 profile_traces=20 counter_traces=35 conforming_traces=2 bounds=11 findings=6`, `invalid cases: 120`, `errors: 0`. Deux notes de dérive : le contrat et `fixes.yaml` ont changé avec la fusion `27be942c`.
- `check_props.py` sur `prop-obs.yaml` : `errors: 0`. Sur `prop-fra` : 117 cas, `errors: 0`. `check_ide.py` : 74 cas, `errors: 0`.
- `check_exp_plan.py` : `errors: 0`. `validate_registry.py` : `tasks=114 batches=61 errors=0`.
- Variantes invalides à moi, en mémoire, hors dépôt : 47 essais et le registre inchangé, accepté.
  - Rejetées, dont : ancien ancrage, seconde salve à 59 s, bornes 16 et 33, fenêtre de 30 s, ancien énoncé de P07, temps non exclu, garde de divulgation retirée, P09 portée par EXP-03, P11 dite mesurée, verdict « établie sous hypothèses », P09 à P11 retirées.
  - Acceptées à tort ou hors contrôle : voir N-1 (2 essais) et N-2 (6 essais).
  - Acceptées sans conséquence : une seule des deux implications de P07 (équivalente quand les tests sont clos par négation) ; `observer_test` retiré de P07 (énoncé plus fort).
- Verdicts : les 61 fiches sont « ouverte ». Aucune mesure, preuve ou exécution n'est revendiquée.
- Ancres Rust : 67 sur 67 exactes à `d44d569b`. Deux se sont décalées de 23 lignes à la tête (`transaction.rs`, OBS-02-P03 et F-01), par la fusion.
- Mutations du producteur : `result.txt` contient bien 511 tués, dont 111 par exception, et 48 survivants ; `result-added.txt`, 15 tués. Chiffres du rapport exacts ; campagne non rejouée.

## Lu seulement, ou non vérifié

- F-01 à F-06 : lecture du code, sans test ni exécution. Les 45 secondes et l'unique place de F-06 sont déduites du code, pas mesurées.
- `check-all.sh` et les six scripts que le rapport dit en échec : non lancés.
- Les survivants des mutations : comptés, pas relus un par un.
- L'absence de fiche existante pour F-01, F-02, F-03, F-05 et F-06 : recherche par mots dans `fixes.yaml`, non exhaustive.
- Orion, AWS-LC, scellement TPM et DPAPI : non lus. P04, P05 et P07 restent « non examinée », comme le lot le dit.
