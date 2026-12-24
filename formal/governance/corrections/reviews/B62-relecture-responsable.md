# B62 : relecture distincte des corrections du responsable (D-66, D-78, D-81)

Date : 2026-12-24. Corrections écrites par le responsable hors de la campagne
et fusionnées sur `main` `e6029956` ; relecture demandée par lui
(`docs/engineering/FORMAL-MAPPING.md` §8, point 7), faite par un agent distinct
qui n'a rien modifié. « Essai » : test temporaire, retiré ensuite ; « lecture » :
non exécuté. Ce fichier sert de source aux fiches D-125 à D-127.

## Verdicts

| Fiche | Commits | Verdict |
|---|---|---|
| D-81 | `d400685e`, `beedd175` | conforme avec réserves |
| D-78 | `2330d5d9` | conforme avec réserves |
| D-66 | `402ad53f` | conforme |

Aucun constat critique. Mutations : sept sur sept détectées (trois pour D-81,
deux pour D-78, deux pour D-66). Les tests cités dans ECARTS existent.

## D-81

- Fermé : admission contre retrait, appliqué ou non encore lu ; deux
  modifications croisées. Toutes les routes de l'API qui écrivent
  `network.toml` passent par le contrôle ; aucun interblocage vu.
- Important, essai : fichier non applicable à chaud, deux révocations
  rapprochées, la seconde republie le premier pair (fiche D-125).
- Important, limite déclarée au §11.2 : un corps de `POST /api/network` préparé
  avant un retrait réadmet le pair (fiche D-126).
- Important, essai : un changement d'interface montante est annulé par une
  requête construite avant lui (fiche D-126).
- Mineurs : révocation répondue 200 avant l'application du pare-feu ; 404 pour
  un pair admis au fichier et pas encore appliqué ; phrase du §11.2 sur le
  veilleur fausse après une période d'attente (fiche D-125).

## D-78

- Fermé : changement d'épingles d'un pair présent ; le 409 n'atteint jamais la
  révocation ; pas de retour d'ancien PSK vu à la réadmission (lecture).
- Important, lecture : retrait puis rajout avec d'autres épingles accepté, la
  fiche du registre et l'ancien certificat restent (fiche D-127).
- Important : les épingles refusées restent dans le fichier et font refuser
  toute modification suivante par l'API (fiche D-127).
- L'ancienne identité reste active sans coupure : c'est la décision prise ; un
  certificat compromis demande une révocation.

## D-66

- Le refus vaut à l'import et à chaque réponse ; un profil sans ancre garde sa
  feuille auto-signée ; la coupure d'un parc en migration est voulue et dite
  dans ROTATION §13.2.
- Mineurs : pas d'avertissement côté gateway ; le test `orion-core` cité pour
  ECA-27 demande la feature `certificate-signing`.

## Résultats

`aether`, `helios-api`, `heliosd`, `orion-core` : 2669 tests réussis avec
`--all-features`, 2401 sans option, 0 échec ; clippy strict et `fmt --check` :
code 0.

## Non vérifié

Cibles réelles (noyau, nftables, TPM, Windows) ; console web ; les scénarios
marqués « lecture ».
