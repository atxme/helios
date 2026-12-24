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

- Lot `fix/formal-D-104` : huit mutations sur huit détectées. La ronde 2 a fermé
  une course entre la lecture des compteurs et le remplacement du reçu, vue en
  échec avant le correctif.
- Les dernières rondes des deux lots appliquent des corrections écrites par le
  relecteur ; elles n'ont pas été relues ensuite.
- Fusion : `main` `fdbebd87`, Helios 6.8.23 / Orion 7.8.18, après fusion des
  commits du responsable ; régression complète, 32 étapes, code de retour 0. Un
  renvoi de la matrice `docs/engineering/RTM.md` vers un test renommé par D-101
  a été corrigé sur `fix/formal-D-101-rtm`.

## Non vérifié

Backend noyau non exécuté ; `peer add` et routes de certificats non sondés
champ par champ ; aucun essai sur cible réelle.
