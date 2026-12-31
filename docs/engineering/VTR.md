# VTR — Rapport de vérification

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document
consigne les résultats des campagnes du [VTP](VTP.md). Une campagne absente
d'ici n'a pas été jouée, ou son résultat n'est pas consigné.

## 1. Règle

Chaque entrée nomme la version, la date, l'environnement, la commande et le
résultat. On ajoute une entrée, on ne réécrit pas une ancienne. Un essai non
joué se note « non joué ».

Un **essai sur cible** ajoute : le matériel (gateway, poste, TPM, clé), les versions
exactes de Helios et d'Orion, l'identifiant de l'essai (`VTP-nn` ou `VTP-SYS-nn`), les
exigences visées, la valeur mesurée, le verdict, la personne qui l'a joué, et le lien
vers le relevé. Sans relevé, l'essai ne compte pas.

## 2. Campagne du 23 décembre 2026

Commit `aef81fb4` (Helios 6.8.6, Orion 7.8.6), plus ce dossier de documentation,
sans modification de code. Environnement VTP-ENV-01 : WSL2, Rust 1.100.0, Node 24.17.0.

| ID | Contrôle | Commande | Résultat |
| --- | --- | --- | --- |
| VTR-01 | formatage | `cargo fmt --check` | conforme |
| VTR-02 | tests des scripts | `python3 -B -m unittest discover -s scripts/tests -p 'test_*.py'` | 232 tests, 0 échec, 2 ignorés |
| VTR-03 | console : tests et construction | `npm run test:unit`, `npm run build` dans `web` | 250 tests, 0 échec ; construite |
| VTR-04 | interface d'Orion : tests et construction | idem dans `apps/orion` | 679 tests, 0 échec ; construite |
| VTR-05 | tests Rust, toutes les options | `scripts/wsl-cargo test --workspace --all-features --no-fail-fast` | 5 256 tests, 0 échec, 2 ignorés (joués par VTR-06) |
| VTR-06 | tests de `heliosd`, options par défaut | `scripts/wsl-cargo test -p heliosd --no-fail-fast` | 618 tests passés, **3 échecs** |
| VTR-07 | vulnérabilités Rust | `cargo audit` | aucune vulnérabilité ; 6 avis tolérés |
| VTR-08 | vulnérabilités npm | `npm audit --audit-level=moderate`, deux interfaces | aucune |

Les 351 tests nommés dans la RTM ont tous été exécutés et sont passés.

**Les trois échecs de VTR-06**, reproduits en relançant la seule cible
`--test daemon` :

- `a_real_start_with_an_unreadable_config_still_reaches_for_the_kill_switch`
- `a_second_real_instance_is_refused_without_touching_the_data_plane`
- `a_real_start_that_cannot_open_the_lock_file_touches_no_data_plane`

Ils lancent `heliosd run` et attendent un démarrage réel. Sur ce poste, WSL2 sans
module WireGuard chargé, `heliosd` passe seul en simulation : le comportement
visé n'est donc pas exercé. C'est ECA-20. Ces tests n'existent pas dans VTR-05,
qui active les backends réels. Leur résultat avec le module chargé, ou hors de
WSL2, n'a pas été relevé.

**Ce n'est pas la campagne VTP-01 complète.** N'ont pas été joués : Clippy, la
campagne de provisioning simulée, les contrôles de construction en `release`,
`cargo deny` et le contrôle du verrou de `fuzz/`.

## 3. Campagne du 24 décembre 2026

Commit `e1fd662b` : `main` à Helios 6.8.20 et Orion 7.8.15 (`6a45cdee`), plus le
correctif qui retire la simulation automatique sous WSL2. Même environnement que
la campagne précédente.

| ID | Contrôle | Commande | Résultat |
| --- | --- | --- | --- |
| VTR-15 | tests Rust, toutes les options | `scripts/wsl-cargo test --workspace --all-features --no-fail-fast` | 5 452 tests passés, 0 échec, 2 ignorés |
| VTR-16 | tests de `heliosd`, options par défaut | `scripts/wsl-cargo test -p heliosd --no-fail-fast` | 745 tests passés, 0 échec |
| VTR-17 | Clippy, toutes les options | `scripts/wsl-cargo clippy --workspace --all-targets --all-features -- -D warnings` | aucun avertissement |
| VTR-18 | Clippy de `heliosd`, options par défaut | `scripts/wsl-cargo clippy -p heliosd --all-targets -- -D warnings` | aucun avertissement |
| VTR-19 | tests des scripts | comme VTR-02 | 252 tests, 0 échec, 2 ignorés |
| VTR-20 | console : tests | `npm run test:unit` dans `web` | 252 tests, 0 échec |
| VTR-21 | interface d'Orion : tests | `npm run test:unit` dans `apps/orion` | 680 tests, 0 échec |
| VTR-22 | Orion et Astra sous Windows | CI « Régression », job `orion-windows`, commit `e099cbbb` | conforme au second passage. Au premier, un test de débit a échoué : port UDP refusé par Windows. Les neuf tests `sealed_store` sont passés |
| VTR-23 | corrections de D-66, D-78 et D-81 (ECA-27, ECA-26, ECA-24), commit `a8d8eabc` | `clippy` avec et sans features, `cargo test --workspace --all-features`, `cargo test -p heliosd`, interfaces, campagne de provisioning simulée | 5509 tests Rust réussis toutes features, 0 échec ; interfaces : 252 et 680 tests, 0 échec ; campagne simulée conforme. Les nouveaux tests d'ECA-24, d'ECA-26 et d'ECA-27 échouent sans la correction. Relecture par un relecteur distinct à faire |
| VTR-24 | limites par adresse, 32 par minute et 32 à la fois, et texte de V5 §13 (D-70, ECA-28), commit `6fe8c246` | `clippy` toutes features, `cargo test --workspace --all-features`, `cargo test -p heliosd`, tests des scripts, campagne de provisioning simulée | 5520 tests Rust réussis toutes features, tests de documentation compris, 0 échec, 2 ignorés ; `heliosd` : 0 échec ; scripts : 0 échec ; campagne simulée conforme. Les nouveaux tests échouent avec l'ancienne limite, sans la limite de places, et si une place n'est pas rendue. Essai de charge et relecture par un relecteur distinct à faire |
| VTR-25 | PSK scellé lié à son admission (D-93, ECA-25), sur Helios 6.9.3, commit `862acf3d` : corrections de la campagne jusqu'à D-148 comprises | `clippy` avec et sans features, `cargo test --workspace --all-features`, tests des scripts, campagne de provisioning simulée | 5739 tests Rust réussis, 2 ignorés. Quatre tests de l'installateur ont échoué pendant que la campagne tournait en même temps, et réussi seuls ; `a_refused_certificate_body_is_journalled_without_its_values` a échoué une fois sur huit. Scripts : 0 échec ; campagne conforme. Les tests nommés en ECA-25 échouent si l'admission n'est pas comparée. Essai sur la gateway, avec sa vraie table, et relecture par un relecteur distinct à faire |
| VTR-26 | `main` à Helios 6.9.3 et Orion 7.9.2, commit `4df0f0bf` | CI « Régression » | réussie. Les relectures de la campagne sont dans ses vagues 8 à 20 |
| VTR-27 | D-93 réunie à Helios 6.9.4 et Orion 7.9.3 (D-154, D-155), commit `93e141c3` ; livrée en Helios 6.9.5 et Orion 7.9.4, commit `b11ca307` | `cargo test --workspace --all-features`, `cargo fmt --check`, tests des scripts ; CI « Régression » sur `main` | 5755 tests Rust réussis, 2 ignorés ; scripts : 0 échec ; CI : réussie ; sur un push, elle ne lance pas les tests Rust sous Linux. `clippy`, les tests par défaut de `heliosd` et la campagne simulée n'ont pas été rejoués sur ce poste : cache de compilation au-delà de son budget |
| VTR-28 | pair `ml_kem` sans PSK posé sous une clé aléatoire (ECA-53), sur Helios 6.9.5 | `cargo test --workspace --all-features`, tests par défaut de `heliosd`, `cargo clippy` (toutes options, puis `heliosd` par défaut), `cargo fmt --check`, tests des scripts, `netns-bench.sh`, `campaign.sh` | 5760 tests Rust réussis, 2 ignorés ; 842 avec les options par défaut de `heliosd` ; `clippy`, format et scripts : 0 échec ; banc réseau : 29 vérifications, dont le refus d'un pair qui n'a que sa clé WireGuard ; campagne : 31 vérifications. Rejoué en entier après réunion avec Helios 6.9.6 (D-156, D-157) : 5773 et 849 tests, mêmes résultats ailleurs. Correction désactivée : 10 tests et le banc échouent. Non fait : gateway réelle |
| VTR-29 | registre supprimé (ECA-54), route de pare-feu retirée (ECA-10), émetteur d'Astra chiffré (ECA-09), révocation répétée (ECA-38), réunis à Helios 6.9.8 | `cargo test --workspace --all-features`, tests par défaut de `heliosd`, `cargo clippy` (toutes options, puis `heliosd` par défaut), `cargo fmt --check`, compilation des cibles de fuzzing, tests des scripts et de la console web, `netns-bench.sh`, `campaign.sh`, protections retirées une à une | 5793 tests Rust réussis, 2 ignorés ; 862 avec les options par défaut de `heliosd` ; `clippy`, format, fuzzing et scripts : 0 échec ; console web : 257 ; banc réseau : 29 vérifications ; campagne : 31. Au premier passage, `a_refused_certificate_body_is_journalled_without_its_values` a échoué : défaut du test, corrigé (10 échecs sur 60 avant, 0 sur 200 après). `heliosd` par défaut, le banc et la campagne datent d'avant cette réparation, qui ne touche que des tests et le fuzzing. Six protections retirées une à une : un test échoue à chaque fois. Non fait : gateway réelle, `deploy.sh`, relecture par un relecteur distinct |
| VTR-30 | version exigée par `POST /api/network` (ECA-47), révocation manquée ou ancienne (ECA-49), sur Helios 6.10.0 | comme VTR-29, sans les tests de la console web | 5795 tests Rust réussis, 2 ignorés ; 862 avec les options par défaut de `heliosd` ; `clippy`, format, fuzzing et scripts : 0 échec ; banc réseau : 29 vérifications ; campagne : 31. Six protections retirées une à une : un test échoue à chaque fois ; pour l'une, le test de l'API a dû être renforcé, puis les 258 tests de `helios-api` rejoués. Non fait : gateway réelle, relecture par un relecteur distinct |
| VTR-31 | version minimale de Rust (ECA-19), test renommé (ECA-14), spécification alignée (ECA-16, 21, 22, 23, 35), sur Helios 6.10.1, commit `c274ee85` | comme VTR-30, sans le banc réseau ni la campagne : aucun code exécuté ne change | 5795 tests Rust réussis, 2 ignorés ; 862 avec les options par défaut de `heliosd` ; `clippy`, format, fuzzing et scripts : 0 échec. Cargo 1.100 refuse le workspace quand la version exigée est portée à 1.999. Un commentaire corrigé ensuite, `clippy` rejoué sur `aether`. Non fait : relecture par un relecteur distinct |
| VTR-32 | AWS-LC seul fournisseur cryptographique (ADR-009, ECA-17, ECA-18), sur Helios 6.10.2 | comme VTR-30, plus `cargo deny check bans licenses sources` (workspace et `fuzz/`) et chaque produit compilé seul | 5819 tests Rust réussis, 2 ignorés ; 862 avec les options par défaut de `heliosd` ; `clippy`, format, fuzzing et scripts : 0 échec ; banc réseau : 29 vérifications ; campagne : 31. Huit protections retirées une à une : un test échoue à chaque fois. `cargo deny` refuse le retour de `ring` sous QUIC, de `fips204`, de `x25519-dalek`, et une seconde version d'AWS-LC. Hors dépôt : 25 connexions QUIC mutuellement authentifiées dans chaque sens entre TLS sur `ring` et TLS sur AWS-LC. Non fait : compilation et essai sous Windows, gateway réelle, relecture par un relecteur distinct |
| VTR-33 | `main` après réunion, Helios 6.11.0 et Orion 7.11.0 (`b827da69`), dont les corrections de la campagne pour ECA-44, ECA-45 et ECA-51 | `cargo test --workspace --all-features`, tests par défaut de `heliosd`, `cargo clippy`, `cargo fmt --check`, tests des scripts, `cargo deny check bans licenses sources` | tout vert : 5 819 tests passés, 0 échec, 2 ignorés ; 862 pour `heliosd` seul. Windows et la gateway réelle ne sont pas essayés |
| VTR-34 | Trafic du poste pendant et après une connexion (SDD-MEC-19, ECA-37, ECA-43), sur la branche de correction partie d'Helios 6.11.0 et Orion 7.11.0 | comme VTR-33, plus `scripts/netns-bench.sh`, `scripts/campaign.sh`, `tsc` et `vitest` d'Orion, et un essai du vrai pilote WireGuard de Linux dans un espace réseau isolé | 5 832 tests Rust passés, 0 échec, 3 ignorés, dont cet essai, joué à part et réussi ; `cargo test -p heliosd` : 884 ; interface d'Orion : 683 ; banc réseau : 29 vérifications ; campagne : 31. Dix protections retirées une à une : un test échoue à chaque fois. Non fait : compilation et essai sous Windows, gateway réelle, relecture par un relecteur distinct |
| VTR-35 | Écarts ECA-04, 46, 47, 48, 52, 55 à 59, et D-182, D-185, D-187, D-188, D-190 en partie, réunis à Helios 6.11.14 et Orion 7.11.10 (D-152, D-153 et D-178 compris) | comme VTR-34, sans l'essai cité, plus les tests de la console web, `cargo deny` et sept essais avec le vrai pilote WireGuard de Linux (`scripts/orion-driver-trial.sh`) | 6 014 tests Rust passés, 0 échec, 10 ignorés, dont ces sept essais, joués à part et réussis ; `cargo test -p heliosd` : 931 ; interface d'Orion : 684, dont un test hors délai pendant la compilation, réussi une fois rejoué seul avec toute la suite ; console web : 260 ; banc réseau : 29 vérifications ; campagne : 31. Protections retirées par groupes pour le dernier lot (ECA-59 et PSK scellé d'un pair mis à l'écart) : tous les tests ajoutés échouent ; l'IPv4 réglé seul sous Windows n'a pas de test. Relecture par un relecteur distinct : approuvé avec réserves, traitées ou inscrites comme limites. Non fait : compilation et essai sous Windows, que la CI joue après la fusion ; gateway réelle |
| VTR-36 | Réunion de VTR-35 avec les lots de la campagne jusqu'à Helios 6.11.19 et Orion 7.11.14 : une seule marque `pins_refused` (D-127, D-194), abandon tardif côté gateway et côté Astra (D-182, D-195), D-187, D-188, D-190 sous Linux, D-192, D-193 | comme VTR-35, avec neuf essais sur le vrai pilote WireGuard de Linux | 6 047 tests Rust passés, 0 échec, 11 ignorés, dont ces neuf essais, joués à part et réussis ; `cargo test -p heliosd` : 940 ; interface d'Orion : 684 ; console web : 260 ; banc réseau : 29 vérifications ; campagne : 31. Relecture par un relecteur distinct, en trois passes : approuvé avec réserves. Une régression qu'elle a trouvée, un remplaçant d'urgence déjà en file qui ne s'installait plus, est corrigée, avec un test qui échoue sans la correction. Non fait : compilation et essai sous Windows, que la CI joue ; gateway réelle |
| VTR-37 | reconfiguration sans arrêt de l'adaptateur sous Windows (D-190, ECA-61), commit `4ff0b487` | CI « Régression », dont sept essais avec le vrai pilote WireGuard de Windows et de vraies connexions vers Internet ; sur ce poste, `clippy`, `cargo test --workspace --all-features`, `cargo test -p heliosd`, tests des scripts, au commit `9f0e015b` (seule la mesure d'un essai a changé ensuite) | CI : réussie, sept essais sur sept. 6 069 tests Rust passés, 0 échec ; `heliosd` : 947. Sans la correction, `a_mounted_adapter_configured_again_lets_nothing_out` échoue. Un essai échouait par intermittence, correction ou non : il comptait comme fuites des connexions passées après l'abandon, pendant le retrait de l'adaptateur ; sa mesure s'arrête maintenant à l'abandon |
| VTR-38 | retrait de l'interface quand le moteur meurt sous Linux (D-191, ECA-60), à partir du commit `7d3e8b31` | comme VTR-36, sans le banc réseau, la campagne ni la console web, avec dix essais sur le vrai pilote WireGuard de Linux (`scripts/orion-driver-trial.sh`) ; puis le binaire `orion --adapter-guard` seul, dans un espace réseau isolé, avec la seule capacité `cap_net_admin` sur le fichier et un faux `resolvectl` | 6 069 tests Rust passés, 0 échec, 12 ignorés, dont ces dix essais, joués à part et réussis ; `cargo test -p heliosd` : 947 ; interface d'Orion : 691. Les dix essais passent ; sans le gardien, `the_driver_gives_the_access_back_when_the_engine_dies` échoue. Le binaire seul garde l'interface tant que son tube est ouvert, même après `SIGTERM`, puis la retire avec ses règles et la route de garde en 0,2 s, sans appeler `resolvectl` |
| VTR-39 | changement de profil sans déconnexion (ECA-65), commit `3c1d0d17` | comme VTR-37, avec huit essais sur le vrai pilote WireGuard de Windows dans la CI et 13 sur celui de Linux (`scripts/orion-driver-trial.sh`) | 6 072 tests Rust passés, 0 échec, 15 ignorés, dont les essais de pilote, joués à part et réussis ; `cargo test -p heliosd` : 947 ; interface d'Orion : 691. Sans la correction, `another_profile_on_a_mounted_adapter_replaces_the_former_one` échoue sous Windows (le poste émet depuis l'ancienne adresse) et sous Linux (l'IPv6 reste capté). Un essai s'arrêtait quand Windows refusait un instant un socket : il échoue maintenant si plus de 100 ms n'ont pas été surveillées |
| VTR-40 | révocation de la gateway relayée et numérotée par son compteur (ECA-67, question 35), commit `045edb8d` | `scripts/regression.sh` sur ce poste, tests des scripts locaux ; CI « Régression », Windows compris | 7 531 tests Rust passés, 0 échec, 15 ignorés ; interfaces : 261 et 693 ; scripts locaux : 76 ; politique des dépendances respectée. Avec le compteur de décisions à la place du compteur de révocations, cinq tests d'Astra échouent. Non essayé avec une vraie gateway |
| VTR-41 | relecture de la RTM et ses corrections (ECA-66, ECA-68 à ECA-72), commit `efac420f` | `scripts/regression.sh` sur ce poste avec Rust 1.100, campagne de provisioning simulée comprise, tests des scripts locaux ; banc réseau (`scripts/netns-bench.sh`) et essais du pilote Linux (`scripts/orion-driver-trial.sh`) ; CI « Régression », avec les huit essais du pilote Windows ; deux relectures distinctes | 7 575 tests Rust passés, 0 échec, 15 ignorés ; interfaces : 265 et 693 ; scripts locaux : 76 ; politique des dépendances respectée. Les tests de l'état déduit, de la source SSH IPv6, d'ICMPv6 et du journal de l'API échouent sans leur correction. Les essais de pilote, que la régression ignore, sont joués à part et réussis, comme le banc réseau. SRS-FW-022 reste non conforme (ECA-73) |
| VTR-42 | chaque cause d'une confirmation inutilisable nommée au journal (ECA-74, D-199), commit `7cece268`, `main` `3a0bf9b5` fusionnée | `scripts/regression.sh` sur ce poste avec Rust 1.100, tests des scripts locaux ; relecture distincte | 7 576 tests Rust passés, 0 échec, 15 ignorés ; scripts locaux : OK ; audit et politique des dépendances respectés, RUSTSEC-2026-0724 accepté nommément (ECA-75). `each_unusable_confirmation_names_its_cause` passe ; sans la correction, il échoue sur la première cause, puis, après la relecture, sur la version d'un autre protocole. Un premier passage a échoué sur `a_revocation_is_applied_past_a_kept_file_lock` de `helios-api`, que la correction ne touche pas : ce test échoue par intermittence, trois fois sur treize lancés en parallèle, jamais lancé seul |
| VTR-43 | source SSH prise dans le réseau du tunnel (ECA-73, SRS-FW-022), commit `5d49988d`, `main` `b18c185c` fusionnée | `scripts/regression.sh` sur ce poste avec Rust 1.100, tests des scripts locaux ; deux relectures distinctes | 7 583 tests Rust passés, 0 échec, 15 ignorés ; tests des scripts, dont `test_network_bootstrap_ssh_source.py` : 3 ; scripts locaux : OK ; audit et politique des dépendances respectés. Sans leur partie de la correction, `a_network_post_refuses_a_new_ssh_source_inside_the_tunnel`, `a_reload_refuses_a_new_ssh_source_inside_the_tunnel` et `test_none_pins_no_source` échouent. `target-bootstrap.sh` n'a tourné sur aucune cible, et aucune gateway réelle n'a été essayée |
| VTR-44 | réponse à un `release` indépendante du slot (ECA-76, D-202, D-203), `field-offset` 0.3.8, capture du journal d'un test de `helios-api`, commit `eddf4bdc`, `main` `a0b94350` fusionnée | `scripts/regression.sh` sur ce poste avec Rust 1.100, tests des scripts locaux ; relecture distincte de chaque commit | 7 585 tests Rust passés, 0 échec, 15 ignorés ; scripts locaux : OK ; audit et politique des dépendances respectés. Sans la correction, `a_release_that_fails_to_clear_answers_as_a_no_op` échoue. Un premier passage a bloqué sur le retrait de `field-offset` 0.3.6 de crates.io, tous les tests étant passés. La CI de VTR-43 avait d'abord échoué, après la fusion, sur `a_body_the_configuration_rules_refuse_is_a_400`, dont la capture du journal revenait vide par intermittence ; relancée, elle est passée |
| VTR-45 | place d'un client parti rendue dès la fermeture de sa connexion (ECA-77, D-204), commit `1a07b60e`, `main` `ce55dac4` fusionnée | `scripts/regression.sh` sur ce poste avec Rust 1.100 ; relecture distincte de la correction, de ses retouches et de la fusion de `main` | 7 593 tests Rust passés, 0 échec, 15 ignorés ; audit et politique des dépendances respectés. Sans la correction, les trois essais d'un départ avant la preuve échouent ; celui d'une transaction déjà prouvée passe, V5 §11.5 n'étant pas en cause |
| VTR-46 | texte libre du pair écarté du journal de la négociation (ECA-78), avec D-204 et `main` `6cd756ec` fusionnés, commit `404c996c` | `scripts/regression.sh` sur ce poste avec Rust 1.100 ; relecture distincte du correctif et des fusions ; ses réserves ont été suivies par `404c996c`, sauf la perte du nom du champ d'une trame illisible, acceptée | 7 597 tests Rust passés, 0 échec, 15 ignorés ; audit et politique des dépendances respectés. Sans la correction, les quatre cas de `no_text_of_the_peer_reaches_the_journal`, dont un inconnu sans certificat, et `the_server_name_a_peer_asks_for_is_not_repeated` écrivent le texte du pair au journal. Les niveaux `debug` et `trace` n'ont pas été examinés |
| VTR-47 | texte de la gateway écarté d'Orion (ECA-79), `main` `e53942de` fusionnée, commit `93aa070e` | `scripts/regression.sh` sur ce poste avec Rust 1.100 ; relecture distincte du commit `dfd25f7d` ; ses réserves ont été suivies par `c5b1bc91`, sauf l'essai de bout en bout d'une nouvelle tentative d'Orion, établie par lecture | 7 600 tests Rust passés, 0 échec, 15 ignorés ; audit et politique des dépendances respectés. Sans la correction, `the_text_a_gateway_closes_with_is_neither_returned_nor_journalled` et `the_identity_a_gateway_announces_is_not_repeated` échouent |
| VTR-48 | compteur et réponses d'une gateway à révoquer (ECA-80, D-205), `main` `96b4eb13` fusionnée, commit `5b9e7cf8` | `scripts/regression.sh` sur ce poste avec Rust 1.100 ; relecture distincte en deux passes ; ses réserves ont été suivies par `c4acab60` et `1078d6df` ; seuls des documents ont changé ensuite | 7 611 tests Rust passés, 0 échec, 15 ignorés ; interfaces : 265 et 693 ; audit et politique des dépendances respectés. Dix des treize tests nouveaux ou réécrits (dix nouveaux, trois réécrits) échouent quand leur correction est retirée. `an_expected_gateway_counter_is_not_told` et `a_gateway_revocation_at_another_counter_is_never_hidden` gardent un comportement voulu et passent aussi sans elle ; `a_counter_that_does_not_follow_names_both_numbers` ne vérifie que le texte de l'avertissement. Aucun test ne voit : la borne de 5 s de la lecture faite avant l'envoi et le cas où cette lecture échoue, le fait qu'elle précède l'envoi, une révocation qui nomme l'ancienne feuille TLS et la feuille PQ active, et l'affichage de l'avertissement sur la console. Gateway réelle : non essayée |
| VTR-49 | gateway prise dans un tunnel partagé sous Linux (ECA-81, D-197), `main` `00b1b014` fusionnée, commit `918092f6` | `scripts/regression.sh` sur ce poste avec Rust 1.100, en deux fois : arrêtée à la construction d'Orion `--features headless`, dont le script de construction gardé en cache visait un dossier de travail supprimé, puis cette étape et les suivantes rejouées sur le même commit après recompilation du script ; 14 essais du pilote Linux (`scripts/orion-driver-trial.sh`) ; relecture distincte en trois passes, dont les réserves ont été suivies | 7 615 tests Rust passés, 0 échec, 16 ignorés, dont les 14 essais de pilote, joués à part et réussis ; interfaces : 265 et 693 ; audit et politique des dépendances respectés. Sans la vérification, `a_split_tunnel_that_swallows_its_gateway_fails_and_names_the_network` et l'essai du pilote échouent ; sans la cause rendue à l'écran, `nothing_is_negotiated_while_the_traffic_cannot_be_held` échoue. Sans le contrôle avant la négociation, `a_gateway_inside_the_tunnel_is_named_and_never_asked` et `a_repair_names_the_network_that_swallows_the_gateway` échouent ; si les adresses prises dans le tunnel restent candidates, `a_gateway_is_only_asked_at_the_addresses_its_tunnel_leaves_out` échoue. Aucun test ne voit : la liste filtrée effectivement transmise à la négociation, un refus après une négociation réussie, un réseau local qui change entre deux essais, et une vraie connexion à double pile |
| VTR-50 | sortie d'urgence de la gateway de bout en bout (D-185, ECA-82, ECA-83), commit `e6242b37` | `scripts/emergency_exit_trial.py`, hors CI : `heliosd`, Astra et Orion réels, vrai tunnel WireGuard, puce TPM et clés de sécurité simulées ; `scripts/regression.sh` sur ce poste avec Rust 1.100 ; relecture distincte en deux passes, dont les réserves ont été suivies ; seuls des documents ont changé ensuite | essai : dix contrôles sur dix ; 7 619 tests Rust passés, 0 échec, 16 ignorés ; interfaces : 265 et 693 ; audit et politique des dépendances respectés. `peer_add_takes_its_pins_from_the_two_leaves` et `the_inventory_shows_the_gateway_identity_the_trust_state_holds` échouent sans leur correction |
| VTR-51 | « Ajouter ce PC » sur un domaine neuf (ECA-84) et essai du guichet d'enrôlement (ADR-010), commit `5aca2666` | `scripts/enrolment_door_trial.py` et `scripts/emergency_exit_trial.py`, hors CI ; `scripts/regression.sh` sur ce poste avec Rust 1.100 ; relecture distincte, dont les remarques ont été suivies. Ensuite, seuls ont changé des documents et le verrou des outils de fuzzing de l'interface (`tar` 8.2.3), que la régression locale ne lit pas | guichet : 22 contrôles passés, ECA-85 affiché ouvert ; sortie d'urgence : dix sur dix ; 7 654 tests Rust passés, 0 échec, 16 ignorés ; interfaces : 265 et 696 ; audit et politique des dépendances respectés. `a_device_is_added_on_a_domain_whose_anchor_never_rotated` échoue sans la correction |
| VTR-52 | tunnel monté quand la gateway, le réseau ou l'admission manquent, et les deux parcours d'ajout (ADR-010, ADR-011), sur Helios 6.13.0, commit `cb0aa407` plus les essais eux-mêmes | `scripts/tunnel_resilience_trial.py` et `scripts/device_code_trial.py`, hors CI : `heliosd` et Orion headless réels, vrai tunnel WireGuard, puce TPM et clés de sécurité simulées ; les cérémonies d'ajout sont le code d'Orion (`ceremony/tests/real_gateway.rs`), sans sa fenêtre ; relecture distincte, dont les réserves ont été suivies | résilience : 19 contrôles passés. Adaptateur et routes gardés après une perte et rendus à la déconnexion (SRS-ORI-001, SRS-ORI-025) ; pair retiré ôté du plan de données, plus aucun paquet vers la gateway (SRS-ADM-006, sans essai d'un flux relayé vers un tiers) ; échec affiché quand la reprise s'arrête (SRS-PSK-050, sans compter les tentatives). Après un redémarrage de `heliosd`, l'API revient en 153 s, ce qui concorde avec la péremption à 150 s (V5 §12.5). Ajout d'appareil : 6 contrôles passés, chaque nouvel appareil monte son tunnel et y fait passer un paquet |
| VTR-53 | refus, à « Ajouter ce PC », d'un guichet présentant une identité de gateway que le coffre a révoquée (ECA-85) | tests `signing_a_revocation_keeps_the_revoked_leaf_in_the_relay` (`astra-operator`) `no_device_is_added_at_a_door_presenting_a_revoked_identity` (Orion) et `apply_local_keeps_a_leaf_revoked_while_the_rotation_waited` (rotation reprise après la révocation), ces deux derniers vus échouer sans la correction ; `an_invitation_never_pins_a_revoked_leaf` ; `scripts/enrolment_door_trial.py`, hors CI, qui joue la cérémonie d'Orion contre `heliosd` après une révocation réelle | tests passés ; essai : refus avant toute clé, les autres contrôles du guichet inchangés |
| VTR-54 | refus du retour d'une clé retirée par `heliosd peer add` et `POST /api/peers` sans demande explicite (SRS-ADM-056) | les trois tests de la RTM ; les deux tests de refus vus échouer sans la vérification | tests passés |

Les trois tests en échec de VTR-06 passent. Les 463 tests nommés dans la RTM ont
tous été exécutés et sont passés. La RTM en nomme 599 au 25
décembre : 502 pris dans ces suites, neuf ajoutés par les corrections de VTR-23, trois par
celle de VTR-24, cinq par celle de VTR-25, cinq par celle de VTR-28, douze par
celles de VTR-29, trois par celles de VTR-30, sept par celle de VTR-34 et 53 par les
corrections de la campagne.
Au 26 décembre elle en nommait 630, tous exécutés et passés dans VTR-36 ; elle en nomme 639 depuis,
les neuf ajoutés passés avant fusion, dont deux dans VTR-37, un dans VTR-38 et quatre dans VTR-39.
Au 27 décembre elle en nomme 694, tous exécutés et passés dans VTR-41 ; puis 695, le dernier passé dans VTR-42 ; puis 700, les cinq ajoutés passés dans VTR-43 ; puis 701, le dernier passé dans VTR-44 ; puis 706, les cinq ajoutés passés dans VTR-45 ; puis 708, les deux ajoutés passés dans VTR-46 ; puis 711, les trois ajoutés passés dans VTR-47 ; puis 713, les deux ajoutés passés dans VTR-48 ; puis 718, les cinq ajoutés passés dans VTR-49, dont l'essai de pilote, joué à part ; puis 721, les trois ajoutés passés dans VTR-50 ; puis 740 avec l'ajout du guichet (ADR-010), sans fiche propre ; puis 741, tous passés dans VTR-51.

N'ont pas été joués : les contrôles de construction en `release`, l'audit des
dépendances et `cargo deny`, joué en partie pour VTR-32, VTR-35 et VTR-36. La campagne de provisioning simulée ne l'a été que
pour VTR-23 à VTR-25 et VTR-28 à VTR-30, VTR-32 et VTR-34 à VTR-36, le verrou de `fuzz/` que pour VTR-23, VTR-35 et VTR-36.

## 4. Essais sur cible

Aucun essai sur cible n'a été joué pour ce rapport. Voici ce que l'ancienne
documentation déclare, sans relevé joint sauf mention contraire. **Ces lignes ne
suffisent pas à conclure une exigence `C`.**

| ID | Date | Essai | Déclaré | Relevé |
| --- | --- | --- | --- | --- |
| VTR-09 | non datée | pare-feu posé et conservé à l'arrêt, scellement TPM, tunnel réel, PSK posé avant annonce | constaté | description dans [TESTING](../testing/TESTING.md) |
| VTR-10 | 18 octobre 2026 | banc réseau, premier passage | un défaut trouvé puis corrigé | description dans TESTING |
| VTR-11 | 24 octobre 2026 | renouvellement du PSK sous trafic, chemin sain | validé | aucun (ECA-07) |
| VTR-12 | 28 octobre 2026 | séparation moteur / interface sous Windows | validé | aucun (ECA-11) |
| VTR-13 | non datée | lot d'installation reconstruit trois fois à l'identique, commit `6ad5b278` | identique | [procès-verbal](../testing/reproductibilite-f15.md) |
| VTR-14 | 24 novembre 2026 | reproductibilité en CI, commit `06568672` | identique | workflow `reproducible.yml` |

Non joués d'après la [ROADMAP](../ROADMAP.md) : campagnes V3, V4, V6 et V7
(coupures réseau, IPv6 et Windows, TPM et clé FIDO2 réels, fenêtre de mise à
jour).

## 5. Conclusion

### 5.1 Exigences logicielles

Le verdict de chacune est dans la [RTM §4](RTM.md#4-du-logiciel-aux-tests).

| Verdict | Nombre |
| --- | --- |
| vérifiée | 87 |
| à jouer sur cible | 35 |
| à inspecter | 14 |
| à relire | 256 |
| partielle | 42 |
| non vérifiée | 0 |
| non conforme | 0 |
| **total** | **434** |

- **Non conformes** : aucune. Écarts soldés : [ECARTS §4](ECARTS.md#4-écarts-soldés).
- La campagne du 24 décembre est concluante pour les contrôles joués ; elle
  remplace VTR-05 et VTR-06. Tests verts ne veut pas dire exigence vérifiée : le
  corps de la plupart des tests reste à comparer au critère d'acceptation.
- Aucune exigence `C` ne peut être déclarée vérifiée sur la base de ce rapport.

### 5.2 Exigences système

Aucune n'est vérifiée : aucun essai du [VTP §5](VTP.md#5-vérification-des-exigences-système)
n'est consigné. SYS-04 l'est par des tests
seulement : la coupure au plafond n'a jamais été vue sur un vrai noyau.
