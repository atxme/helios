# B62, vague 8 : relectures de D-110, D-114 et D-107

Date : 2026-12-24. Coordinateur : Fable. Lots écrits par des implémenteurs et
relus par des agents distincts, sur `fix/formal-D-110`, `fix/formal-D-107` et
`fix/formal-D-115`, partis de `main`. Ce fichier résume les verdicts et sert de
source aux fiches D-119 à D-124 et au classement de D-116. Il est complété à la fusion de la vague.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-110` | D-110, D-114 | approuvé avec réserves |
| `fix/formal-D-107` | D-107 | approuvé avec réserves, puis approuvé |
| `fix/formal-D-115` | D-115 (côté Orion), D-116 | approuvé avec réserves, puis approuvé |

## Constats de la relecture de `fix/formal-D-110`

- Aucune course trouvée, par lecture et par essais, où l'échéance écrase un
  tunnel sain ou un PSK neuf : le tic d'échéance et les deux poses de candidat
  tiennent le même verrou.
- Important : une restauration dont la pose réussit puis le routage échoue
  laisse l'ancien PSK dans le pilote, marqué remplacé, donc jamais retiré à
  l'échéance. Par lecture ; correction demandée.
- Important : le §12.2 réécrit affirmait que §12.5 rétablit le tunnel après
  l'échéance. Faux sous Linux en tunnel complet (fiche D-119) ; limite à écrire.
- D-114 : la garde baisse le compteur sur retour, erreur et abandon ; aucun
  état bloqué trouvé ; un renouvellement dans le tunnel reste affiché `up` ;
  profils `static_psk` et WireGuard nu inchangés.
- Neuf mutations sur dix détectées ; la dixième (condition `!negotiating` du
  bras `Failed`) demande un essai de plus.
- Comportements antérieurs mis en fiche : D-120, D-121, D-122.

## Ronde 2 et fusion de `fix/formal-D-110`

- Restauration échouée à mi-chemin : le PSK restauré est de nouveau soumis à
  l'échéance ; essai vu en échec avant le correctif.
- Essai ajouté pour la dixième mutation, vu en échec sans la condition.
- §12.2 : limite Linux en tunnel complet écrite, confirmée par lecture du code
  par l'implémenteur, sans essai réseau ; le texte ne garantit plus que ce
  qu'Orion écrit lui-même dans ses journaux.
- Ronde 2 non relue. Fusion : `main` `4c150d5d`, Orion 7.8.20 ; régression
  complète, 32 étapes, code de retour 0.

## Constats de la relecture de `fix/formal-D-107`

- La révocation n'est pas bloquée : `peer remove` retire le pair du fichier
  avant de prendre le verrou de la table ; aucun chemin ne tient les deux
  verrous. Lu, expiration du verrou non essayée.
- Important : un PSK révoqué était encore scellé après un retrait puis un
  rajout de la même clé sans PSK pendant le démarrage (antérieur au lot).
- Important, reproduit : la relecture faite dès le démarrage publiait la
  `wg_private_key` en clair du fichier à la place de l'identité scellée
  (fiche D-118, point 4, rendu atteignable au démarrage par ce lot). Correction
  demandée dans le lot.
- Six mutations sur six détectées ; champs d'API additifs, sans secret.

## Constats de la relecture de `fix/formal-D-115`

- Côté Orion : le rejeu n'est accepté que pour l'objet signé identique
  (empreinte SHA-256 entière, signature comprise), après la vérification
  complète ; rien n'est écrit. Aucun affaiblissement trouvé.
- Côté gateway : non corrigé, constat de l'implémenteur exact ; fiche D-123,
  question 17 au responsable.
- D-116 reproduite, gravité haute : classée `code` et ajoutée au lot (Astra
  n'offre une révocation de portée client qu'au poste concerné).
- Restes antérieurs reproduits : fiche D-124.

## Rondes suivantes et fusion de `fix/formal-D-107` et `fix/formal-D-115`

- D-107, ronde 2 : les deux réserves importantes corrigées, essais vus en échec
  avant. Changement de comportement déclaré et jugé par la contre-relecture
  (lecture seule) : sans identité scellée, une `wg_private_key` changée à la
  main n'est plus prise à chaud ; sur `main` cette prise à chaud laissait un
  état incohérent ; aucune procédure du dépôt n'en dépend. Ronde 3 :
  avertissement au journal.
- D-107 a été fusionnée avec les corrections D-66, D-78 et D-81 du responsable
  (`ed0277db`) : une fusion automatique sans marqueur appelait une fonction
  supprimée, corrigée ; résolution relue par lecture seule, approuvée, aucun
  cycle de verrous trouvé.
- D-115 et D-116, ronde 2 : approuvé ; le filtre d'Astra compare l'identité
  authentifiée de l'appelant ; la gateway reçoit les révocations de clients par
  le canal privé.
- Fusion : `main` `a7041291`, Helios 6.8.30 / Orion 7.8.25, avec les commits
  D-70 du responsable ; régression complète sur `e13db9e4`, 32 étapes, code de
  retour 0. `a7041291` n'ajoute qu'une ligne de `Cargo.lock`, perdue par ma
  résolution de la fusion et vérifiée par `cargo metadata --locked`.

## Non vérifié

Aucun essai sur noyau, WireGuard-NT ni réseau réel ; code Windows lu, non
compilé ; la preuve « rouge avant correctif » de l'implémenteur n'a pas été
rejouée par le relecteur.
