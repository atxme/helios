# B62, vague 6 : relectures de D-100 et D-101

Date : 2026-12-24. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-101`, partie de `main`. Ce fichier
résume les verdicts et sert de source aux fiches D-108 et D-110. Il est complété à la
fusion de la vague.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-101` | D-101, D-100 | refusé, puis approuvé avec réserves |
| `fix/formal-D-104` | D-104, D-105, D-109 | approuvé avec réserves |

## Constats

- Le relecteur a sondé chaque champ chaîne de `network.toml`, les routes de
  l'API d'administration et l'import de profil d'Orion avec trois secrets
  témoins. Seule fuite par message d'erreur : une `public_key` refusée, citée
  en entier par les backends WireGuard (`helios-wireguard`), que la première
  ronde n'avait pas balayés.
- Rien d'affaibli : mêmes refus, mêmes codes HTTP ; l'indice `peers[i]` est
  celui du fichier ; quatre mutations sur quatre détectées.
- D-100 (1) reste partielle par construction : un succès de `peer remove` ne
  prouve pas que le démon a appliqué le fichier ; le fermer demande un accusé
  du démon.

## Non vérifié

Backend noyau non exécuté ; `peer add` et routes de certificats non sondés
champ par champ ; aucun essai sur cible réelle.
