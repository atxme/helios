# B62, vague 3 : relectures de D-73, D-76, D-77, D-83 à D-87

Date : 2026-12-23. Coordinateur : Fable. Chaque lot a été écrit par un
implémenteur et relu par un agent distinct, sur une branche `fix/formal-<lot>`
partie de `main` (`536a5687`). Ce fichier résume les verdicts et sert de source
aux fiches D-88 à D-94 ouvertes par ces relectures.

## Verdicts

| Lot | Fiches | Rondes | Verdict final |
|---|---|---|---|
| `fix/formal-D-85` | D-85, D-86 | 3 | approuvé avec réserves, levées |
| `fix/formal-D-76` | D-76 | 3 | refusé, puis approuvé avec réserves, levées |
| `fix/formal-D-84` | D-87, D-84, D-83 | 3 | approuvé avec réserves, puis approuvé |
| `fix/formal-D-73` | D-73, D-77 | 3 | refusé, puis approuvé avec réserves, levées |

Les dernières rondes de `fix/formal-D-85`, `fix/formal-D-76`,
`fix/formal-D-84` et `fix/formal-D-73` appliquent les corrections écrites par
le relecteur et n'ont pas été relues une fois de plus.

## Constats qui ont changé une correction

- D-76 : une purge de la table scellée au démarrage, ajoutée hors consigne,
  vidait la table sur un `network.toml` vide, réduit à un commentaire ou
  écrit `[[peer]]` (sonde du relecteur) ; le balayage à la publication
  purgeait aussi toute entrée absente des deux configurations. Les deux sont
  retirés : seuls un pair vu retiré par une publication, une épingle existante
  modifiée et un nouvel essai après échec purgent.
- D-77 : la première version abaissait un plancher et retirait une épingle
  quand le fichier revenait à une configuration antérieure (contre le §14).
  Plancher et épingles sont réadoptés à l'application, sous la garde
  d'écriture.
- D-73 : écrire la mémoire depuis `abandon` était annulé par une publication
  en cours. La règle est portée par `InstallPskRequest.restoration` dans la
  boucle de l'orchestrateur.
- D-83 : la condition (iii) du classement (« recul sans changement =
  périmé ») n'est tenue que si le handshake se retrouve daté dans le futur ;
  un recul plus petit ne prolonge rien (âge sur `CLOCK_BOOTTIME`). Deux cas
  restent plus ouverts qu'avant, bornés à 150 s : pause d'hyperviseur non
  comptée, pair qui se tait juste avant un saut avant. Acceptés en relecture.
- D-86 : la liste des contrôles du §13 étape 4 va jusqu'à 15 ; quatre autres
  phrases contredites par le code (diagramme, `internal`, ALPN, §6.2) sont
  corrigées dans le même lot.
- D-85 : `run --dev` à côté d'un service actif est maintenant refusé (il le
  tuait par `pkill -x heliosd`).

## Non vérifié

Aucun essai sur cible réelle (TPM, noyau, WireGuard, nftables), aucune veille
ni saut d'horloge réels, aucune compilation 32 bits ou hors Linux. Les
constats des fiches D-88 à D-94 viennent de lectures du code, sauf mention.

## Fiches ouvertes

D-88 (horloge d'Orion), D-89 (console et âge de slot), D-90 (origine du délai
du challenge), D-91 (publications périmées et PSK), D-92 (`peer remove` avec
identité en clair), D-93 (reste de D-76, à décider), D-94 (commit pendant une
publication, famille de D-81).
