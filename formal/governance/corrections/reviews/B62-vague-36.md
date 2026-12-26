# B62, vague 36 : relecture de D-153 et D-152

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (ronde 1 : à corriger, une phrase du contrat et un
essai ; ronde 2 : approuvé), sur `fix/formal-D-152`, parti de `main`
`0caecfde`, fusionné sur `main` `3abb2ed1` après les corrections du
responsable (`70d4574a`). Régression complète sur `3abb2ed1` : 32 étapes, code
de retour 0. Rien n’a tourné sur un plan de données ou un pare-feu réels ;
Orion sous Windows par lecture seulement.

## Verdict

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-152` | D-153, D-152 | à corriger (contrat, un essai), puis approuvé |

## Ce que les essais établissent

- D-153 (`heliosd`) : un candidat `ml_kem` posé lors d’une première
  négociation, dont la restauration est refusée, est jugé au même plafond et
  coupé comme un PSK en service. Jamais pour `static_psk`, jamais pour une pose
  non entreprise, jamais pour une préparation non terminée ; le commit
  ordinaire n’est pas touché. La coupure ferme reste à 25 heures ou 120 Gio.
- Le retrait est tenu pour refusé dès 24 heures ou 100 Gio, comme pour un PSK
  committé (mécanisme gardé par le responsable, question 24).
- Ajout de la ronde 2, défaut antérieur (D-112) : sur un renouvellement dont la
  restauration est refusée, 100 Gio marquent maintenant le retrait refusé. La
  marque seule ne coupe pas ; aucun pair sain n’est coupé, **par lecture**.
- D-152 (`orion-core`) : verrou de processus sur les écritures d’identité,
  décision prise sous le verrou. Deux essais : identité retirée pendant une
  sélection qui revenait, copie périmée qui manquait la promotion.
- Mutations : 8 sur 10 tuées à la ronde 1, les deux restantes vues ensuite
  (filtre « restauration due » tué par un essai ajouté ; verrou `PROMOTIONS`
  sans essai, jugé acceptable : double promotion idempotente).

## Restes

- Non bloquant : marquer le volume même sans restauration refusée
  (`transaction.rs`, vers 1496) ne fait rougir aucun essai.
- Au redémarrage de la gateway, la date de pose et le PSK ne sont pas
  persistés (§12.5) : non essayé.
- Contrat §12.3 : phrase « Ces limites ne visent jamais un candidat
  `preparing` » remplacée ; le reste relu exact.
