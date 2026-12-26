# B62, vague 45 : relecture de D-196 (part sûre) et de D-197

Date : 2026-12-26. Coordinateur : Fable. Deux lots écrits par des implémenteurs
et relus par des agents distincts, fusionnés ensemble sur `main` `2df45657`,
au-dessus du `main` du responsable `46f21d6f`. Régression complète sur
`2df45657` : 32 étapes, code de retour 0.

Une première régression, sur `46f21d6f` avec D-196 seul, avait échoué à
l’étape « Analyse Rust, features par défaut » : `clippy -D warnings`,
`crates/orion-core/src/backend/tests/test_gateway.rs:27`, champs jamais lus
sans la feature `wireguard`. L’erreur vient du `main` du responsable
(`c7594d4f`), pas des lots. Réparée par `f5bd6071` (code d’essai conditionné à
la feature qui le lit, aucun `allow`), commit séparé porté par
`fix/formal-D-197`, **non relu** par un relecteur distinct.

## Verdict

| Lot | Fiche | Verdict |
|---|---|---|
| `fix/formal-D-196` | D-196, part sûre | code approuvé ; une phrase du contrat corrigée par Fable sur le texte du relecteur (`ROTATION` §10.2) |
| `fix/formal-D-197` | D-197, part DNS | ronde 1 : à corriger (essais) ; ronde 2 vérifiée par Fable dans le diff ; fusion de `main` `46f21d6f` (`d2e54328`) non relue |

## Ce que les essais établissent

- D-196 : Astra ne **sert** que la première des révocations de gateway de même
  effet (`ca_epoch`, clé, nom, compteur, empreintes et échéances des deux
  feuilles, remplaçant ; date d’effet, motif et signature ignorés ; ordre du
  registre). L’acceptation ne change pas. Registre d’Astra réel et magasin
  `orion-core` réel : avec les deux au registre, un poste neuf et un poste qui
  tient la première appliquent la révocation puis le remplaçant. `heliosd` y
  est remplacé par un relais d’essai. Cinq mutations tuées.
- D-197 : une seule règle `covers_family` décide pour le DNS, l’alerte IPv6 et
  le routage Linux ; l’écran en porte une copie. Un tunnel complet écrit
  `0/1` + `128/1` reçoit les résolveurs du tunnel : rejoué sur le pilote du
  noyau par le relecteur avant la fusion de `main` ; après elle, par les essais
  unitaires de `dns.rs` seulement. Le contrôle de trou rougit côté Rust et côté
  écran.
- Sur le binaire fusionné (`d2e54328`), en espaces de noms :
  `scripts/orion-driver-trial.sh` 9 sur 9, dont les sept essais du responsable
  et ceux de D-190 et D-192. Non relancé après `f5bd6071`.

## Restes

- D-196, question 35 au responsable : une seconde révocation qui nomme un autre
  remplaçant ou aucun (poste neuf jamais révoqué, établi par essai) ; une
  première jamais relayée ni refaite. La fiche reste `classe`.
- D-197 : un partage qui couvre la gateway sans route locale plus précise ne
  monte pas (établi au pilote, sans fuite ; limite écrite au §11.4). La fiche
  reste `classe` pour cette part.
- `real_driver.rs:188` (essai du responsable) juge « tunnel complet » sur
  `0.0.0.0/0` écrit.
- Sous Windows et macOS la règle de couverture s’applique aussi : rien de
  compilé ni d’essayé. Ordre du registre d’Astra après redémarrage ou
  restauration : par lecture.
