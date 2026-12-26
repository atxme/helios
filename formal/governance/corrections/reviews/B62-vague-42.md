# B62, vague 42 : relecture de D-188, D-187, D-192 et D-191

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (ronde 1 : code approuvé, textes et un essai à
corriger ; ronde 2 : approuvé), sur `fix/formal-D-188`, parti de `main`
`c831e1e0`, fusionné sur `main` `17b8f631`. Régression complète sur
`17b8f631` : 32 étapes, code de retour 0.

## Verdict

| Fiche | Verdict |
|---|---|
| D-188 | à corriger (ROTATION §10.2 devenu faux), puis approuvé |
| D-187 | approuvé |
| D-192 | (a) pas de défaut, le relecteur retire son reste ; (b) approuvé avec réserves, puis approuvé |
| D-191 | approuvé avec une précision ; la part `ADR-001` reste à décider (question 33) |

## Ce que les essais établissent

- D-188 (`orion-engine`, vrai chemin, magasin scellé) : gateway révoquée sans
  remplaçant, tunnel monté : la confiance est redemandée toutes les cinq
  minutes moins au plus une de gigue ; aucune tempête. Le rattrapage d’un
  remplaçant perdu ou tardif « en une quinzaine de minutes » est **déduit**,
  non rejoué avec Astra.
- D-187 : remontage depuis `Failed` avec reçu, rien sans reçu ; aucun
  remontage d’un tunnel refusé ou annulé.
- D-192 (a) : avec un nom de gateway devenu irrésoluble, la réparation aboutit
  sur les dernières adresses connues ; pas de défaut. (b) établi sur le pilote
  du noyau : un tunnel complet écrit `0/1` + `128/1` ne laissait sortir aucun
  handshake ; il est routé comme `/0`. Un essai de séquence de la suite
  ordinaire rougit si l’une des deux poses disparaît.
- D-191 : une déconnexion pendant la retenue met fin à l’essai et rend le
  trafic (vrai moteur). Textes de NEGOCIATION §11.4 corrigés : résolution du
  nom avant la retenue, changement de profil, profil déjà capté ; la « limite
  connue » retirée était périmée depuis D-119.

## Fait constaté pour le responsable (question 33, `ADR-001:213`)

Après `kill -9` d’Orion en tunnel complet, sur le pilote du noyau, en espace de
noms (implémenteur puis relecteur) : `orion0`, ses règles et sa table restent,
le trafic reste capté. Le poste n’est pas coupé tout de suite : le noyau garde
clé et PSK et le tunnel continue (déduit, sans pair réel) jusqu’au retrait du
PSK par la gateway, puis le poste est coupé. Un nouvel Orion voit
`adapter_is_up=false` ; son `down()` rend l’accès. `ADR-001:213` et
`SDD.md:817` disent que le tunnel tombe : ni l’un ni l’autre état.

## Restes

- D-197 : partage incomplet couvrant la gateway ; DNS et écran qui voient
  partagé un tunnel complet en deux moitiés.
- Windows : rien compilé. Une collision de noms sous Windows, introduite à la
  ronde 1, a été levée à la ronde 2, **par lecture**. La cadence de D-188 et un
  événement `Connecting` de plus (D-187) s’y appliquent aussi.
- Non vérifié : IPv6 réel, gateway réelle.
