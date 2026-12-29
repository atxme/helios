# B62, vague 48 : relecture de la fin de D-197 (ECA-81)

Date : 2026-12-29. Relecteur distinct : aucun de ces commits n’est de lui. Rapport transcrit et résumé
par la session hôte. Le relecteur a travaillé par lecture seule ; ce qui a été exécuté l’a été par la
session hôte, et le dit.

| Passe | Commit relu | Verdict | Suite |
| --- | --- | --- | --- |
| 1 | `4c9adc26` | à corriger | six constats, suivis par `edd25265` |
| 2 | `edd25265` | à corriger | un constat de code et trois phrases trop larges, suivis par `918092f6` |
| 3 | `918092f6` | **tenu** | une phrase du VTR sur ECA-80, corrigée par `e93aa086` |

## Ce que les passes ont trouvé

- *Passe 1, moyen à élevé* : la première version refusait une gateway à deux adresses dont une seule
  était prise dans le tunnel, alors que l’autre marchait. Elle restait aussi muette quand l’adaptateur
  était déjà monté. Le contrôle est passé avant la négociation, sur toutes les adresses, à chaque essai.
- *Passe 2, moyen* : une adresse prise dans le tunnel restait candidate et pouvait gagner à travers un
  tunnel encore vivant ; la pose échouait ensuite. Seules les adresses restées dehors sont interrogées.
- *Passe 3* : les constats précédents sont réglés. Par lecture, aucun
  faux refus trouvé pour une première connexion.

Limites acceptées : une négociation et un WireGuard sur deux hôtes, après un changement de réseau, peuvent
être refusés alors que le tunnel vivant aurait suffi (V5 §11.4) ; le journal répète l’avertissement pour
une adresse écartée même quand une autre marche.

## Exécuté par la session hôte

- Régression complète à `918092f6`, en deux fois (VTR-49) : 7 615 tests passés, 0 échec, 16 ignorés. CI verte
  à `e93aa086`, Windows compris.
- 14 essais sur le pilote WireGuard du noyau, dont un nouveau, `the_driver_refuses_a_split_tunnel_that_swallows_its_gateway`.
- Corrections retirées une à une : les tests nouveaux échouent.

## Ce qu’aucun test ne voit

Que seule la liste filtrée atteint la course entre adresses (une ligne) ; une vraie connexion à double
pile ; un refus à la pose après une négociation réussie ; un réseau local qui change entre deux essais ; un
renouvellement sur lien étroit dans ce cas. Windows n’est pas concerné par la correction.
