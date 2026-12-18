# B46 T2 : seconde relecture, ronde de correction 1 (0ed11af0 -> 1aedb604)

Validateur rejoué sur HEAD : `errors: 0` (402 cas invalides), check_prop_schema `errors: 0`. Rien écrit dans le dépôt
(un __pycache__ créé par check_prop_schema dans tools-pin a été supprimé). Mutants rejoués sur une copie `git archive` sous
~/.cache/helios-formal/b46/review-mut/t2-rr/ (script mut.py, mut2.py).

## Verdicts
- I-01 : TRAITÉ. CE-01 réécrit dans les deux .md et les deux yaml (EXP-01.md:275, EXP-02.md:273) : message 2 possible sous IKpsk2,
  rejeté par l'initiateur, pas de donnée de transport ni de confirmation ni de commit, échec à 45 s ; valeur du dernier handshake
  de chaque côté « hypothèse à vérifier, à consigner telle que lue » ; irrecevable seulement si le message 1 n'est pas vu.
  grep : plus aucun « aucun message 2 ».
- I-02 : TRAITÉ. validate_markdown contrôle la bannière en gras dans §5.1 (identique au yaml), un seul bloc json, origin synthetic
  par ligne, égalité avec synthetic_example, et MEASURED_PHRASES sur tout le .md (et le yaml). Mutants rejoués sur le code corrigé,
  tous tués pour la bonne règle E-11 : bannière « MESURÉE » (D1), bannière retirée, phrase « La trace a été mesurée sur la cible »
  (D3), `"origin": "measured"` dans le JSON (D4, deux constats), bannière remplacée (D5, EXP-02), `origin: measured` en texte libre.
  Limite (non bloquante) : la détection de phrases est lexicale, des synonymes passeraient ; le JSON et la bannière sont, eux,
  contrôlés structurellement.
- I-03 : TRAITÉ. Variante S-03 (c) « processus neuf sur interface déjà montée avec handshake antérieur » et CE-04 dans les deux lots.
  Lignes citées vérifiées au HEAD : wireguard.rs:991 (`*self.peer_key() = Some(...)` dans up), 1248-1250 (`let Some(peer_key) ...
  else { return Ok(None) }`), negotiation.rs:664 (`reference.is_none_or`), protocol.rs:596 (`(None, Some(_)) => true`). CE-04 peut
  réellement échouer sur le code actuel : référence None (peer_key vide dans un processus neuf, lecture l. 579 avant up), donc
  toute valeur non nulle survivante est une « preuve » ; l'attendu ETAT-03 (échec à 45 s, ni confirmation ni commit) est énoncé,
  le PSK différent empêche tout handshake neuf donc tout succès vient du handshake antérieur ; l'hypothèse « ReplacePeers /
  set_config réinitialise la session, risque théorique » est écrite comme à vérifier (TP-04), aucun code changé. §3.2 corrigé
  (None dépend de la mémoire du processus, non de l'interface). Côté gateway, motif cité, dit observable par Q-04/Q-07 (EXP-01).
- M-01 : TRAITÉ. `local_bridges` LMH-01-01 / LMH-02-01 (paire Instant/SystemTime, même hôte, même processus), E-06 les accepte et
  contrôle (id, énoncé, portée, exp_plan_gap vrai) ; G-02 / G-06 disent que MH-01 ne couvre que l'écart entre hôtes.
- M-02 : TRAITÉ. V1 (branche Windows de PERSONAL) tué par INV-190/194 (E-16) ; V6 (`resolution` non exigée) tué par INV-189/193
  (E-05) ; V3 (regex origin measured retirée) tué par INV-182/186 (message du .md exigé).
- M-03 : TRAITÉ (EXP-02.md:196, 213, 237 et yaml : la lecture de preuve d'Orion emprunte le même get_config, effet à vérifier).
- M-04 : TRAITÉ. `delegations` DL-01 (exp-plan.yaml l. 279), LQ-0N-01/02 en exp_plan_gap false + delegated_by, E-18 adapté ; le
  raccourci `"LQ-" not in gtext` est même supprimé (contrôle plus strict).
- M-05 : TRAITÉ. EXP-02 CE-02 : branche 2 dite éprouver l'instrument INS-09 et non la logique d'Orion, qui est éprouvée par la
  branche 1 et CE-04.

## Fix diff : nouveaux problèmes
- Critique 0, Important 0, Mineur 1.
- Mineur N-01 : faute d'accord, EXP-02.md:276 et exp-02.yaml (CE-04) « sur une adaptateur déjà monté » (un adaptateur).
- Le champ `delegated_by`/`exp_plan_gap false` accepté par E-18 repose sur une délégation textuelle non comparée au contenu
  d'exp-plan.yaml (seule la présence de la source « exp-plan.yaml » est exigée) : acceptable, signalé pour mémoire.

## Observations hors périmètre
- LINT-0N-01 (Q-03 -> Q-05, CK-GW-WALL vers CK-CAP) cite encore MH-01 : même hôte exigé par le texte, pas un pont cross-clock Orion ;
  hors du constat M-01 d'origine.
- Le constat « référence None accepte tout handshake antérieur » reste un constat de code et de contrat à porter au coordinateur
  (le producteur le dit) ; aucune correction du code dans ce lot.
