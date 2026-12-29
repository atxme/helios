# B62, vague 47 : relecture de D-205 (ECA-80) et du texte de D-206

Dates : 2026-12-28 et 2026-12-29. Relecteur distinct : aucun de ces commits n’est de lui. Rapport
transcrit et résumé par la session hôte. Le relecteur a travaillé par lecture seule ; ce qui a été
exécuté l’a été par la session hôte, et le dit.

| Passe | Commit relu | Verdict | Suite |
| --- | --- | --- | --- |
| 1 | `65802628` | à corriger | cinq constats et trois mineurs, suivis par `c4acab60`, sauf deux mineurs acceptés |
| 2 | `c4acab60` | **tenu** | trois précisions de texte, suivies par `1078d6df` |
| 3 | `f1be2d09` (texte de D-206) | textes normatifs **tenus** ; une phrase du VTR à corriger | suivie par `f0e8b021` |

## D-205, constat par constat

- (1) *Compteur annoncé* : tenu. Astra signale l’écart au journal et à la console, avant la signature, et
  ouvre. Elle refuse la valeur maximale, après laquelle rien n’est signable. Le refus d’un compteur plus
  bas qu’une révocation encore en attente demeure. ROTATION §10.2 dit ce qu’une gateway qui ment obtient.
- (2) *Révocation tardive* : tenu. Astra n’écrit « appliquée » que si la révocation nomme la feuille TLS
  active, lue avant l’envoi. Sinon elle ne tranche pas, car la feuille PQ peut être celle qui est nommée.
- (3), (4) *Textes* : tenus (ROTATION §10.2, SRS-PKI-067).
- (5) *Deux révocations au même numéro* : tenu. Seule la première est servie, sous une même ancre.
- (6) *Texte de la gateway au journal* : tenu, dans les deux sens. La première passe avait trouvé un site
  oublié, la route `open` du canal privé.

Mineurs acceptés : un dépôt identique répété après l’installation du remplaçant est journalisé comme
indécis ; le balayage lit l’état de la gateway une seule fois par passe.

## D-206

Le responsable a accepté le 2026-12-29 de retirer la promesse d’Astra pour la seule révocation de la
gateway. Le nouveau §4.2 ne relâche que ce cas : la gateway refuse toujours un saut, Astra aussi pour une
révocation de client. Aucun autre document de `docs/` ne répétait l’ancienne promesse.

## Exécuté par la session hôte

- Régression complète à `5b9e7cf8` : 7 611 tests passés, 0 échec, 15 ignorés (VTR-48). CI verte à `f0e8b021`.
- Corrections retirées par groupes : dix des treize tests nouveaux ou réécrits échouent (sept des dix
  nouveaux, et les trois réécrits). Deux gardent un comportement voulu et passent aussi sans elles ; le
  troisième ne vérifie que le texte de l’avertissement. VTR-48 ne compte que les dix nouveaux : la
  précision vient avec ECA-81.

## Ce qu’aucun test ne voit

La borne de 5 s de la lecture faite avant l’envoi et le cas où elle échoue ; le fait qu’elle précède
l’envoi ; une révocation qui nomme l’ancienne feuille TLS et la feuille PQ active ; l’affichage de
l’avertissement par la console ; quatre des cinq routes de la gateway qui lisent une demande. Aucune gateway
réelle n’a été essayée.
