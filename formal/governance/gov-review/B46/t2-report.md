# T2 : rapport EXP-01 et EXP-02 (B46)

Commit : 0ed11af0 sur formal-v5/B46 (baseline code 2e6ebf2e). Rien d'écrit hors formal/validation/exp-01/ et exp-02/.

## Fichiers
- exp-01/ : EXP-01.md, exp-01.yaml, result-EXP-01.yaml, check_exp_0102.py (validateur commun), invalid/ (180 cas).
- exp-02/ : EXP-02.md, exp-02.yaml, result-EXP-02.yaml, invalid/ (184 cas).

## Choix
- Un seul validateur, dans exp-01/ : même schéma pour les deux lots et la symétrie Linux/Windows (E-17) ne se contrôle qu'en lisant les deux. Il charge le validateur d'exp-plan en lecture seule (sys.dont_write_bytecode, aucun écrit dans exp-plan/). 20 règles E-00 à E-19.
- EXP-02 mesure seulement le client Orion Windows ; la gateway reste PLT-LINUX (pas de gateway Windows dans le dépôt).
- Banc de cas : chaque cas porte expect_messages (constats enregistrés puis relus), pour que la suppression d'un constat précis soit vue.

## Sources lues (version, sha256 dans les .md)
defguard_wireguard_rs 0.12.6 (wgapi_linux.rs, netlink.rs, peer.rs, host.rs, wgapi_windows.rs), netlink-packet-wireguard 0.5.1 (peer.rs), wireguard-nt 0.5.0 (adapter.rs, wireguard_nt_raw.rs). Code Helios/Orion relu au SHA 2e6ebf2e, fichier et ligne vérifiés par le validateur.
Non lues : module noyau WireGuard (TP-04), pilote WireGuardNT 1.1 et wireguard.dll (TP-05), wireguard-tools (TP-06).

## Constats de lecture
- Linux : up d'Orion passe par set_host (ReplacePeers puis set_peer) ; la pose gateway par set_peer sans ReplacePeers. host.rs retient le maximum du dernier handshake si l'entrée du pair est éclatée (hors portée de TP-01).
- Orion : la référence vaut None à la première pose (peer_key non fixé) ; toute valeur non nulle ensuite fait preuve.
- WGNT : LastHandshake en 100 ns depuis 1601, 0 = jamais, soustraction saturante de 116444736000000000 (constante recalculée par le validateur ; le commentaire du crate dit 1600) ; configure_peer/remove_peer vides sous Windows ; get_config panique sur famille d'adresse inconnue ; PSK toujours Some.

## Manques d'EXP-PLAN (définis localement)
Famille « confirmation » et genres orion_confirm_sent, gw_commit, orion_declared ; événements Orion OrionInstallCallIssued/Returned sans instrument ; intervalles pose-handshake-confirmation (LINT-xx-xx) ; côté WGNT : conversion CV-01 (LQ-02-03), lecture de preuve d'Orion (LQ-02-04, Q-11 est Linux seulement), confirmation ; pas de capture ni outil d'horloge Windows ; host.rs hors TP-01 ; Q-12 existe déjà (le brief la disait absente).

## Contrôles
Validateur commun : errors 0, 364 cas refusés pour leur règle. Boucle du brief : tous errors 0 sauf check_ind01 (2 erreurs avant import = tracking/SUIVI non régénérés ; après import_results puis checkout, état propre). Importeur : 3 résultats, tous « périmé » (écart Python 3.14.4/PyYAML 6.0.3 contre TOOLS-PIN 3.12.3/6.0.1, noté dans les limites, TOOLS-PIN non touché).

## Mutations (copie hors dépôt ~/.cache/helios-formal/b46/mut-t2/)
499 mutants, 476 tués ; 7 copies fautives en tuent 10 de plus : 486/499 = 97,4 %. 13 survivants : bytecode flag, `continue` redondants, 4 chemins qui exigent les sources Cargo locales (non portables), redondances de seuil, deux chemins d'auto-contrôle.

## Points pour le coordinateur
- Récurrents hors périmètre : IFC-04.c7/c12 disent sync_peers ; §11.2 parle d'un watcher ; c18/H-ETAT03-wgnt sans rôle.
- Population (20 essais par mode, 10 par contre-épreuve) est un choix de protocole, pas un calcul de puissance.
- Contre-épreuve PSK différent : jouable en static_psk seulement (config), pas en ml_kem sans modifier le code.
- Le générateur des .md/cas (scratchpad) est perdu ; les fichiers commités font foi.

## Ronde de correction 1

Commit : 1aedb604 sur formal-v5/B46 (sur 0ed11af0). Fichiers touchés : formal/validation/exp-01/ et exp-02/ seulement. Scripts de génération perdus : les .md et fixtures ont été édités par scripts ponctuels dans le scratchpad.

Contrôles finaux : `python3 -I formal/validation/exp-01/check_exp_0102.py` -> `lots=2 ... regles=20 cas_invalides=402`, `errors: 0` (199 cas EXP-01, 203 cas EXP-02). Boucle du brief : tous `errors: 0` ; check_ind01 donne `errors: 2` avant `import_results.py` puis `errors: 0` après (results=3 périmé, legacy=27+17 anomalies=0) ; `git checkout -- formal/results/ind-01/` fait, arbre propre.

- I-01 (CE-01) : EXP-01.md/EXP-02.md et les deux yaml réécrits. Le message 2 peut être émis (IKpsk2 : PSK mélangé en fin de message 2) ; Orion le rejette, pas de donnée de transport, pas de confirmation ni de commit, échec à 45 s. Valeur du dernier handshake de chaque côté : hypothèse « à vérifier » (le répondeur n'enregistrerait qu'à la réception de données). L'essai n'est irrecevable que si le message 1 n'est pas vu. Aucune fixture ne codait l'ancien attendu.
- I-02 (E-11 sur le .md) : `validate_markdown` contrôle la bannière (identique à celle du fichier machine, en gras, dans §5.1), le bloc JSON unique, chaque ligne origin synthetic, l'égalité avec synthetic_example, et des phrases de mesure (`MEASURED_PHRASES`, aussi appliquées au yaml). 8 fixtures markdown par lot (bannière retirée, origin measured, phrase « trace mesurée », bannière remplacée, en-tête MESURÉE, ligne divergente, JSON illisible, 5.1 absente, deux blocs).
- I-03 (référence périmée) : variante (c) de S-03 (processus neuf sur interface déjà montée avec handshake antérieur) et contre-épreuve CE-04 dans les deux lots ; attendu d'ETAT-03 énoncé ; code attendu en échec cité : wireguard.rs l. 1248-1250 (Ok(None) tant que peer_key vide, fixé l. 991), negotiation.rs l. 664 (`reference.is_none_or`), gateway protocol.rs l. 596 (`(None, Some(_)) => true`, observé dans EXP-01 seulement). Hypothèse à vérifier : le ReplacePeers de up (Linux) ou le set_config (Windows) réinitialise la session, donc risque peut-être théorique (TP-04 non lu). §3.2 d'EXP-01 corrigé ; bullet ajouté en §3.2 d'EXP-02 ; le même wireguard.rs sert Linux et Windows. **Constat de code et de contrat à porter au coordinateur** (aucun code changé).
- M-01 (pont) : `local_bridges` LMH-01-01 / LMH-02-01 (paire de lectures Instant/SystemTime, même hôte) ; LINT-0N-02 l'utilise ; G-02 (EXP-01) et G-06 (EXP-02) signalent que MH-01 ne couvre que la dérive entre hôtes (manque d'EXP-PLAN). E-06 accepte un pont local déclaré et le contrôle ; 4 fixtures par lot.
- M-02 : fixtures branche Windows de PERSONAL (placeholder @WINHOME@) et `resolution` vide (E-05). V3 n'est plus équivalent : le message de phrase mesurée du .md est exigé par une fixture, donc le mutant est tué.
- M-03 : EXP-02 (yaml et .md : TPR-07, PC-05, §3.2) dit que la panique de get_config touche aussi la lecture de preuve d'Orion (last_handshake puis read_interface_data), effet exact à vérifier.
- M-04 : OrionInstallCallIssued/Returned sont une délégation (DL-01, exp-plan.yaml l. 279), pas un manque : retirés des gaps, `delegations` ajouté, LQ-0N-01/02 en exp_plan_gap false avec delegated_by DL-01 ; E-18 adapté (fixtures). La mention « manque d'EXP-PLAN » du rapport initial est à lire comme délégation.
- M-05 : CE-02 d'EXP-02 : la branche 2 (rejeu sans pose) est dite éprouver l'instrument INS-09 et non la logique de preuve d'Orion ; la logique est éprouvée par la branche 1 et par CE-04.

Mutants du relecteur rejoués sur une copie du dépôt corrigé (`~/.cache/helios-formal/b46/review-mut/t2/n_*`, sorties new_*.txt ; D1, D3, D4, D5, V1, V3, V6) : tous tués. D1 errors 2, D3 3, D4 3, D5 5, V1 2, V3 2 (V3 réécrit : suppression de la regex origin measured), V6 2.

Mutation du validateur : 536 mutants, 522 tués (512 + 10 par copies fautives), 97,4 % ; 14 survivants (bytecode, 5 continue redondants, 4 chemins E-08 dépendants des sources Cargo, 2 contrôles redondants, 2 chemins du banc). Score dans t2-mut-score.json.

## Ronde de correction 2

Commit : 9f4f3b6f sur formal-v5/B46. Constat : E-14 échouait quand le blob d'une entrée épinglée (formal/TASK-REGISTRY.yaml) changeait ; la péremption est un état suivi par IND-01, pas une invalidité du lot.
Changement (check_exp_0102.py) : la dérive de blob est émise comme règle interne N-14 et imprimée « note E-14 … entrée modifiée depuis la production (péremption suivie par IND-01) », jamais comptée dans `errors`. Restent des erreurs : chemin hors dépôt, entrée absente, doublon, empreinte mal formée, entrées obligatoires manquantes, écart entre l'en-tête du .md et le résultat. Texte de la règle E-14 et §7 des deux .md réécrits. Fixtures INV-75 (EXP-01) et INV-79 (EXP-02) remplacées par un cas qui exige « note sans erreur » (champ md_replace pour garder l'en-tête du .md cohérent) ; fixtures de chemin non dépôt / absent conservées (INV-39, INV-172, INV-176). Aucun blob recalé, exp-plan/ intact.
Vérifications : `python3 -I formal/validation/exp-01/check_exp_0102.py` -> `errors: 0` (402 cas). Clone jetable ~/.cache/helios-formal/b46/drift-clone avec un statut modifié dans TASK-REGISTRY.yaml, commité : même commande -> deux lignes `note E-14 ...` puis `errors: 0`. Boucle du brief : tout à zéro erreur ; check_ind01 `errors: 2` avant import_results, 0 après (arbre remis propre par git checkout -- formal/results/ind-01/). Pas de __pycache__.
Note : la mutation (536/522) n'a pas été rejouée après ce changement mineur.

## Ronde de correction 3

Commit : voir `git log` de formal-v5/B46 (après 9f4f3b6f).
- Forme de l'empreinte : avant toute comparaison, `git_blob_or_sha256` doit valider `[0-9a-f]{40}|[0-9a-f]{64}` (minuscules seulement, décision dite dans la règle E-14 et le §7 des .md) ; sinon erreur E-14 « empreinte mal formée ». Fixtures INV-200 (EXP-01) et INV-204 (EXP-02) : `abc` posé dans le résultat et l'en-tête du .md (cohérents), seul ce contrôle se déclenche. Le cas `abc` du relecteur est donc une erreur.
- Robustesse : la lecture d'une entrée est dans un `try/except OSError` (constat « illisible », jamais une exception) ; retirer le contrôle d'existence est tué proprement par INV-172/176 (le constat attendu « absent du dépôt » manque).
- Les fixtures de dérive (INV-75, INV-79) exigent maintenant les messages de note (sans dépendre du blob courant).
- Mutation rejouée (mutate.py puis pass2.py) : 549 mutants, 531 tués (519 + 12), 96,7 % ; 18 survivants (bytecode, 8 continue redondants, 4 chemins E-08, 2 contrôles redondants, lecture illisible malgré présence, 2 chemins du banc). Score mis à jour dans le §7 des deux .md et t2-mut-score.json.
- Contrôles : validateur `errors: 0` (404 cas : 200 + 204) ; boucle du brief tout à zéro ; check_ind01 2 avant import_results, 0 après ; ind-01 restauré ; pas de __pycache__.
