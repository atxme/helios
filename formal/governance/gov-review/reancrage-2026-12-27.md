# Relecture du recalage des ancres EXP-01 à EXP-05

- **Date** : 2026-12-27
- **Relecteur** : relecteur distinct, sous-agent. Il n'a écrit ni le recalage ni les lots.
- **Révision relue** : `2560c2fb..660eb26f`, branche `formal-v5/reancrage`, worktree
  `~/helios-worktrees/reancrage`. Code de référence : `main` `0d737402`. `git diff 0d737402 HEAD -- crates apps` est vide.
- **Exécuté** :
  - `bash formal/governance/gov-review/B15/outils/check-all.sh "$PWD"` : 29 contrôles, dont 27 à `rc=0`
    (`check_exp_0102`, `check_exp_0304`, `check_exp_05` et `check_corrections` compris). En échec, comme attendu
    faute de Tamarin : `tam-00/check_core.py` et `tam-00/check_challenge.py`.
  - Script de suivi en lecture seule, hors dépôt (`/tmp/rv`). Pour chaque ancre déplacée, il cherche la
    dernière révision où l'ancienne ligne portait le symbole à ±3, puis suit cette ligne par `git diff -U0`
    jusqu'à `0d737402`. Il compte aussi les occurrences du symbole dans le fichier.
  - Lectures par `git show`, `git diff`, `git log -S`, `grep`.
  - Aucune compilation, aucun essai, aucun fichier du dépôt modifié en dehors de ce rapport.

## 1. Les lignes désignent-elles le même point ?

Sur 90 entrées déplacées (57 couples fichier-symbole distincts) :

- 34 tombent exactement sur la ligne suivie par le diff.
- 41 tombent à ±2 de cette ligne. L'ancienne ancre visait déjà ±3 autour du symbole, et le recalage la pose sur
  la ligne exacte.
- 15 (7 couples distincts) se trouvent dans un bloc réécrit. Je les ai relues à la main.

Les symboles présents plusieurs fois sont tous bien placés :

- `async fn last_handshake` (2172, et non `last_handshake_age` en 2159) ;
- `*self.pose_reference() = Some(HandshakeReading::Never)` : 1877 dans `up`, 2090 dans `rekey_peer`, chacun
  suivi exactement depuis 1112 et 1231 ;
- `restore.disarm()` (310 et non 168) ;
- `self.abandon(` (482 parmi 372, 397, 421, 482 et 893) ;
- `POST_INSTALL_REST` (457 et non 1176 à 1182).

Les six cas demandés :

| Ancre | Verdict sur le point |
|---|---|
| `negotiation.rs` `.up(negotiated_profile` 648 → 815 | Même appel `backend.up(negotiated_profile, sink)`, désormais passé à `replace_peer(progress, candidate, …)` (l. 815). Même point. |
| `wireguard.rs` `api.configure_interface(&config)` 1099 → 1843 | Même appel dans `mount`/`up`. Il n'est plus inconditionnel : il ne s'exécute que si l'interface n'est pas déjà portée (l. 1825) et si `replace_peer_only` refuse (l. 1836-1839). Il est précédé de `guard_tunnel_routes` (l. 1842). Même point textuel, mais pas le même rôle : voir §2. |
| `wireguard.rs` `api.remove_peer(&peer.public_key)` 1223 → 1688 | Le retrait est sorti de `rekey_peer` vers l'aide commune `fn replace_peer` (l. 1680), qu'appellent `rekey_peer` (l. 2086) **et** `up` quand l'interface est déjà portée (l. 1826). Même opération pour le renouvellement, mais elle n'est plus propre à ce chemin. |
| `transaction.rs` `key-negotiation rollback failed` 957 → 1205 | Même `tracing::error!` à la fin d'`abandon`. Le texte du journal a changé : « … the restore is asked again at the next poll ». Voir §2. |
| `data_plane.rs` `wg.configure_peer(&peer)` 412 (réécrit) | Même appel d'`install_peer_psk`. `peer_config` rend maintenant un `Result`, d'où `Some(Ok(peer))` et une branche `Some(Err)`. La réécriture du symbole est fidèle. |
| `wireguard.rs` `replace_peer_on_adapter(&self.ifname, peer)` 1684 (réécrit) | Même appel Windows, déplacé dans `fn replace_peer` (d'où `peer` au lieu de `&peer`). La réécriture est fidèle, avec la même réserve que `remove_peer` : `up` l'emprunte aussi. |

Les deux autres blocs réécrits sont aussi au bon point :

- `protocol.rs` `let proven = match` 609 → 641 : même `match`. Seul `observe_peer` a gagné un `inspect_err`.
- `negotiation.rs` `wait_for_new_handshake` et ses voisins : bon point.

**Conclusion §1** : aucune ligne ne désigne un autre point du code. Le critère 1 est tenu.

## 2. Les rôles sont-ils encore vrais à `0d737402` ?

Non pour plusieurs ancres. Le recalage met des descriptions périmées sur des lignes justes, et le validateur
ne le voit pas (il ne contrôle que le symbole).

### 2.1 Pose d'Orion : `configure_interface` n'est plus le chemin de la négociation (D-111/ECA-37, ECA-59, D-190)

À `0d737402`, la négociation retient d'abord le trafic : `prepare_attempt` appelle `hold_traffic`
(`negotiation.rs` l. 671-678), ce qui monte l'adaptateur avec un pair sous une clé que personne ne partage
(`hold_traffic`, l. 693-700 ; `wireguard.rs` l. 1980-1981 ; commit `2c37d35b`). Le `up` négocié trouve donc
en général une interface déjà portée, et il pose le pair seul :

- `replace_peer` sur la branche de l'interface portée (`wireguard.rs` l. 1825-1833) ;
- `replace_peer_only` sous Linux (l. 1836, 1698-1730), qui retire chaque pair puis fait `configure_peer` ;
- `configure_interface` seulement dans le reste des cas (l. 1839-1845) ; commits `c7594d4f`, `0c452739`,
  `ff69dee4`.

« Never » tient toujours par construction, puisque le pair est recréé dans les trois cas. Mais les rôles
suivants disent faux :

- `formal/validation/exp-01/exp-01.yaml` l. 216, CP-11 : « up (configure_interface, enregistrement …, puis
  configure_peer_routing) ».
- `exp-01.yaml` l. 221, CP-16 : « remplace les pairs … (netlink SetDevice avec ReplacePeers, puis set_peer) :
  le fondement de la référence « aucun handshake » ».
- `exp-01.yaml` l. 224, CP-19 : « après configure_interface (pair recréé) ».
- `formal/validation/exp-02/exp-02.yaml` l. 189, CP-06, et l. 193, CP-10 : « un seul set_config avec
  REPLACE_PEERS … le fondement de la référence ».
- `exp-02.yaml` l. 198, CP-15.
- `exp-02.yaml` l. 194, CP-11 : `replace_peer_on_adapter` y est dit « hors du chemin de négociation ». C'est
  faux sous Windows : `up` l'emprunte par `replace_peer` dès que l'adaptateur est porté.
- `formal/validation/exp-03/exp-03.yaml` l. 317, CP-21, et l. 320, CP-24.
- `formal/validation/exp-04/exp-04.yaml` l. 606-611, CP-22.

La pose de retenue (`hold_traffic`) n'apparaît pas non plus dans l'ordre des événements d'EXP-01 et EXP-02.
C'est hors du recalage, mais cela conditionne ce que ces lots mesurent.

### 2.2 Échec de restauration : la restauration est maintenant reprise (D-112, `5ed58dd4`)

`resume_refused_restores` (`transaction.rs` l. 1210-1240) est appelée à chaque tour du récupérateur
(`key_negotiation/server.rs` l. 221). Le commentaire de `transaction.rs` l. 1062-1069 et le journal l. 1205
le disent. Trois textes d'EXP-05 sont donc faux :

- `formal/validation/exp-05/exp-05.yaml` l. 466, CP-19 : « le slot reste preparing et le pair réservé ;
  l'appelant ne le sait pas … ». Le rôle tait la reprise.
- `exp-05.yaml` l. 336, SC-06 : « La garde est désarmée et rien ne reprend ». C'est contredit par le code.
- `exp-05.yaml` l. 73, LQ-05-06 : il cite l'ancien libellé du journal (« … until its owner confirms or rolls
  back, or an operator acts ») et `transaction.rs l. 957`. L'instrument qui reconnaît ce journal ne
  reconnaîtrait plus la ligne réelle.

### 2.3 Récupération : le silence n'est plus borné par l'âge du PSK (D-58, fusionnée)

`exp-04.yaml` l. 518, CP-07 : « borné par l'âge du PSK (.min(age)) ». Le code, en `transaction.rs`
l. 386-389, prend `.min(now.saturating_duration_since(self.handshake_seen.at))`, c'est-à-dire le temps
monotone depuis le dernier changement de la valeur. Le rôle était déjà périmé avant ce diff, puisque la
révision suivie (`5ed58dd4`) portait déjà ce code, et le recalage le reconduit.

`exp-04.yaml` l. 507-512, CP-06 (« durée de vie, compteurs, puis silence ») oublie la cause `Owed` du plafond
de D-112 (l. 360-362). Le rôle est incomplet, mais rien n'y est faux.

### 2.4 Écriture d'un PSK absent côté gateway (`d2c80941`)

`peer_config` (`data_plane.rs` l. 76-94) pose, pour un pair `ml_kem` sans PSK, une clé de retenue aléatoire
(`static_psk::withholding_key`). Après un effacement, le plan de données ne porte donc pas « aucun PSK ». Les
rôles « effacement (psk absent) » (`exp-03.yaml` l. 297, CP-01) et « écriture sur place d'un PSK absent »
(l. 321, CP-25) restent vrais de la mémoire, faux du noyau pour ces pairs. C'est à préciser.

### 2.5 Renvois de ligne restés dans les rôles et la prose

Les nombres `line:` ont bougé, mais les « l. N » écrits dans les rôles n'ont pas suivi. Dans `code_path`
seul :

- EXP-01 : CP-11 l. 640 (aujourd'hui 807), CP-12 et EXP-02 CP-07 l. 718 (883), CP-13 et EXP-02 CP-08 l. 612
  (733), CP-18 et EXP-02 CP-14 l. 661 (826), CP-20 et EXP-02 CP-16 l. 1183 (2034), CP-22 `wireguard.rs`
  l. 1223 à 1225 et l. 1231 (1688-1690 et 2090) ;
- EXP-02 : CP-11 l. 1231 (2090) ;
- EXP-03 : CP-12 l. 1225 (1690), CP-25 l. 764 ;
- EXP-05 : CP-06 l. 689 (ligne de `guard.roll_back()`), CP-08 l. 486, CP-10 l. 1016, CP-12 l. 383, 436, 357
  et 412 (l. 412 désigne aujourd'hui `configure_peer` lui-même, et non le journal d'acquittement en l. 430),
  CP-13 `daemon.rs` l. 277, CP-16 l. 861, CP-20 `protocol.rs` l. 198.

Hors `code_path`, les cinq `exp-0*.yaml` gardent environ quarante renvois vers les fichiers déplacés. Par
exemple : `wireguard.rs l. 1310` dans CV-01, `negotiation.rs l. 612` et `l. 661` dans LQ-01-02 et LQ-01-03,
`transaction.rs l. 1033`, `l. 1246` et `l. 485` dans EXP-05.

`formal/governance/checkpoints/REPRISE-FABLE.md` l. 230-232 annonce « cinq renvois de ligne dans la prose
d'EXP-01 et EXP-02 ». Le nombre est faux et laisse croire que le reste est juste.

### 2.6 Base des lots

`baseline.repo_sha` vaut toujours `66eac551` (EXP-01 et 02), `8b55c431` (EXP-03 et 04) et `97de5da0` (EXP-05).
L'en-tête de `exp-01.yaml` l. 203, de `exp-03.yaml` l. 294 et de `exp-05.yaml` l. 445 dit encore « lu au SHA
de baseline ». Seul EXP-05 consigne le recalage sur `0d737402`, dans `revisions` (l. 410). EXP-01 à EXP-04
n'en gardent aucune trace, si bien que rien n'y dit à quelle révision les lignes valent.

La révision d'EXP-05 (l. 410) cite aussi `replace_peer_on_adapter(&self.ifname, peer)`, symbole d'EXP-03 qui
n'est pas une ancre d'EXP-05.

## 3. Cas invalides

- INV-38 (EXP-01, EXP-02), INV-126, INV-130, INV-03-072, INV-03-081, INV-04-081, INV-03-318 et INV-05-371 :
  seuls la ligne ou le symbole recopiés changent. Chaque cas garde le défaut qu'il décrit et son nombre de
  messages. Les validateurs passent.
- D-93 → D-204 (INV-05-340, -470, -475, -477, -479). D-93 est `fusionne` (`b11ca307`) et D-204 est `classe`.
  Le sens est gardé : une fiche non fusionnée qui porte un attendu, une fiche ouverte déclarée close, un
  statut différent de la fiche (`escalade` contre `classe`), un texte absent. Comme le registre ne compte plus
  aucune fiche `escalade`, INV-05-340 teste désormais `classe` au lieu d'`escalade` ; la règle reste la même.
  **Réserve** : D-204 est la prochaine correction prévue (« Suite : D-202 à D-204 », `REPRISE-FABLE.md`
  l. 234). Sa fusion cassera ces cinq cas comme celle de D-93 les a cassés. Il vaudrait mieux une fiche
  `classe` sans correction planifiée, ou une fiche fictive si le validateur le permet.
- `check_exp_05.py` l. 51 : `wg.configure_peer(peer)` devient `wg.configure_peer(&peer)`. Le point exigé est
  le même appel, la garantie n'est pas affaiblie.

## 4. D-125 et D-126

- `formal/governance/corrections/fixes.yaml` : D-125 est `fusionne`, `merged_in: c831e1e0` ; D-126 est
  `fusionne`, `merged_in: c95cd7f2`. Les deux commits sont ancêtres de `0d737402`.
- `exp-05.yaml` l. 407 (D-125) : le texte rend bien la fiche (une révocation ne republie que les clés que le
  fichier déclare encore ; §11.2 corrigé).
- `exp-05.yaml` l. 408 (D-126) : le texte rend bien DEC-25 (jeton de version de `GET`, exigé par `POST`).
  **Réserve** : le `reexamen` de la fiche dit « Relecture par un relecteur distinct de la campagne : à
  faire ». « Corrigée » est exact, mais cette relecture manquante n'est pas mentionnée.
- `open_corrections: []`, et la prose de `observability_limits` est ajustée (« corrigées depuis »).

## 5. Empreintes des résultats

`git diff 2560c2fb..660eb26f -- formal/validation/exp-0*/result-EXP-0*.yaml formal/results` est vide. Les
cinq résultats sont `périmé` dans `formal/results/ind-01/SUIVI.md` l. 84-88. Le critère 5 est tenu.

## 6. Garanties et prétentions

- Aucune garantie n'est affaiblie : la chaîne imposée désigne le même appel, et les cas invalides gardent
  leur défaut.
- Rien ne prétend avoir été exécuté : textes « Non joué par le protocole », résultats inchangés.
- Le §2 montre en revanche que le recalage, en rendant les validateurs verts, donne l'air juste à des rôles et
  à un attendu (SC-06) que le code de `0d737402` contredit.

## Hors du diff, à signaler

- `fixes.yaml` : D-111 est encore `classe`, alors que son correctif (`2c37d35b`, ECA-37 et ECA-43) est dans
  `0d737402`.
- `exp-05.yaml` : SC-06 (« rien ne reprend ») contredisait déjà D-102 (« redemandée une fois à la sortie de
  la connexion », l. 405), avant même D-112.

## Non vérifié

- Je n'ai relu en détail que les rôles des ancres de `negotiation.rs`, `wireguard.rs`, `data_plane.rs`,
  `transaction.rs` (rollback, récupération) et `protocol.rs`. Les autres (`server.rs`, `slot_renewal.rs`,
  `controller.rs`, `observation.rs`, `kernel.rs`) ont été vérifiées pour la ligne, sans relecture complète du
  rôle.
- Je n'ai pas vérifié que l'interface est en pratique « portée » au `up` négocié sous Windows : c'est déduit
  de la lecture de `mount`, de `Mounted::carries` (non relu) et des messages de commit.
- Je n'ai pas vérifié le comportement du noyau ou du pilote pour « pair recréé, aucun handshake » sur les
  nouveaux chemins (`remove_peer` puis `configure_peer`), ni les lectures tierces correspondantes.
- Le décompte « 52 + 4 + 2 » de `REPRISE-FABLE.md` n'est pas recompté exactement. J'en trouve 58 entrées
  distinctes, dont 7 dans des blocs réécrits.
- Rendus `.md` : l'égalité avec le rendu de la machine est vérifiée par les validateurs, pas relue à la main.

## Verdict

**À CORRIGER.** Les lignes sont justes. Les rôles et un attendu ne le sont plus, et ce lot les présente comme
recalés.

Corrections demandées :

1. Récrire les rôles de pose d'Orion d'après `0d737402` : EXP-01 CP-11, CP-16 et CP-19 ; EXP-02 CP-06,
   CP-10, CP-11 et CP-15 ; EXP-03 CP-21 et CP-24 ; EXP-04 CP-22. Ils doivent dire `hold_traffic` puis
   `replace_peer` / `replace_peer_only` / `configure_interface` ; retirer « hors du chemin de négociation »
   d'EXP-02 CP-11 ; nommer D-111, ECA-59 et D-190.
2. EXP-05 : récrire le rôle de CP-19, l'attendu de SC-06 et la note de LQ-05-06 (libellé et ligne du
   journal) d'après D-112 et `resume_refused_restores`.
3. EXP-04 CP-07 : remplacer « .min(age) » par la mesure actuelle (D-58) ; compléter CP-06 avec la cause
   `Owed`.
4. EXP-03 CP-01 et CP-25 : préciser la clé de retenue des pairs `ml_kem` (`d2c80941`).
5. Recaler, ou retirer, les renvois « l. N » des rôles listés au §2.5 et ceux de la prose. Corriger
   `REPRISE-FABLE.md` l. 230-232 (« cinq renvois »).
6. Consigner dans EXP-01 à EXP-04 la révision `0d737402` des lignes, ou corriger l'en-tête « lu au SHA de
   baseline ». Retirer `replace_peer_on_adapter` de la révision d'EXP-05 (l. 410).
7. Réserves, non bloquantes : choisir pour les cas invalides une fiche ouverte que rien ne doit fusionner
   bientôt ; mentionner que la relecture distincte de D-126 reste à faire.
