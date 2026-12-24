# B62, vague 4 : relectures de D-90 à D-95 et de D-97

Dates : 2026-12-23 et 2026-12-24. Coordinateur : Fable. Chaque lot a été écrit
par un implémenteur et relu par un agent distinct, sur une branche
`fix/formal-<lot>` partie de `main`. Ce fichier résume les verdicts, sert de
source aux fiches D-96 à D-98, D-100 et D-101 (l'identifiant D-99 n'est pas
attribué : les cas invalides des lots EXP s'en servent comme fiche inconnue) et tient lieu de relecture de classement pour
D-95, D-96 et D-97.

## Verdicts

| Lot | Fiches | Rondes | Verdict final |
|---|---|---|---|
| `fix/formal-D-90` | D-90 | 1 | approuvé |
| `fix/formal-D-94` | D-94, D-95 | 3 | approuvé avec réserves, levées |
| `fix/formal-D-91` | D-91, D-93 (2) | 5 | refusé, puis approuvé avec réserves, levées |
| `fix/formal-D-92` | D-92, D-97 | 3 | refusé, puis approuvé avec réserves, levées |

Les dernières rondes de `fix/formal-D-94`, `fix/formal-D-91` et
`fix/formal-D-92` appliquent des corrections écrites par le relecteur et n'ont
pas été relues une fois de plus.

## Constats qui ont changé une correction

- D-94 : la course résiduelle (écriture de l'API ou de la CLI entre la lecture
  et le renommage du commit) peut réadmettre un pair retiré ; fermée pour
  l'API par D-95 (réadoption et écriture sous une même garde de lecture),
  ouverte pour la CLI (D-96). Deux requêtes API concurrentes ne s'excluent
  pas (famille D-81).
- D-91 : la première version posait un ancien PSK statique sur une nouvelle
  identité (sonde du relecteur), contre le §11.1. Règle retenue : un PSK
  fourni n'est appliqué que s'il diffère du courant et n'a jamais été tenu par
  le pair ; refournir le dernier PSK statique fourni (la base) est un no-op à
  identité inchangée ; l'API répond `409` avant toute écriture pour un PSK
  plus ancien. Comparé à `main` chemin par chemin par le relecteur : aucun
  chemin plus ouvert hors D-93 (2), voulu.
- D-92 : la première version refusait `peer remove` quand le `preshared_key`
  d'un autre pair restait dans le fichier (révocation bloquée, possiblement
  sans issue avec une table abîmée). `remove` édite maintenant le document sur
  disque ; sur un fichier que le démon refuse, le pair sort du fichier mais la
  révocation n'est pas effective sur un démon en marche, et le message le dit.
- D-97 : l'erreur d'analyse ne nomme une clé que si elle appartient à la
  liste des champs connus de la configuration.

## Classements relus ici

- **D-95** : `code`. Confirmé sur le code par le relecteur de D-94, qui a
  proposé la correction retenue (pas de repersistance à l'application d'une
  publication, qui annulerait la baisse locale prévue au §14).
- **D-96** : `escalade`, à joindre à D-81. La fermer demande un verrou de
  fichier entre processus ou de faire passer la CLI par le démon : c'est la
  question de qui écrit `network.toml`.
- **D-97** : `code`. Confirmé par lecture par le relecteur et l'implémenteur
  de D-94 ; invariant sur les secrets dans les journaux.

## Effets à connaître pour un déploiement

Aucun format sur le fil ni sur disque ne change. L'API d'administration répond
`409` à un PSK statique que le pair a déjà tenu et qui n'est pas le dernier
fourni ; revenir à un ancien PSK statique demande un redémarrage avec ce PSK
dans le fichier. `heliosd peer add` et `peer remove` fonctionnent avec une
identité en clair héritée et la signalent. Les erreurs de chargement d'un
fichier TOML donnent la position et la clé, plus l'extrait. Le commit qui
relève un plancher et `peer remove` resérialisent `network.toml` (commentaires
perdus, comme les écritures existantes).

## Non vérifié

Aucun essai sur cible réelle (TPM, noyau, WireGuard), aucun démon réel pour
les parcours de la CLI, Windows non essayé. Les fiches D-96 à D-98, D-100 et D-101 viennent
de lectures du code.
