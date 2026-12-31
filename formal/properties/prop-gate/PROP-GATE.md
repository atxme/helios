# PROP-GATE : registre consolidé des propriétés (B18)

## Ce que ce jalon constate

Les sept registres de propriétés sont livrés et chaque obligation du catalogue
a au moins une propriété élémentaire. Ce sont des énoncés : aucun modèle n'en a
encore tranché un seul. `build_gate.py` régénère les tableaux et vérifie
l'unicité des identifiants, la couverture et l'absence de verdict.

<!-- BEGIN:registres -->
| Registre | Fiches | Élémentaires | Atteignabilité | Obligations | Limites |
| --- | --- | --- | --- | --- | --- |
| [PROP-ENR](../prop-enr/prop-enr.yaml) | 34 | 25 | 9 | 8 | 11 |
| [PROP-IDE](../prop-ide/prop-ide.yaml) | 152 | 124 | 28 | 10 | 25 |
| [PROP-FRA](../prop-fra/prop-fra.yaml) | 49 | 30 | 19 | 4 | 22 |
| [PROP-CLE](../prop-cle/prop-cle.yaml) | 32 | 26 | 6 | 6 | 13 |
| [PROP-ETAT](../prop-etat/prop-etat.yaml) | 75 | 44 | 31 | 9 | 18 |
| [PROP-VIE](../prop-vie/prop-vie.yaml) | 50 | 31 | 19 | 9 | 8 |
| [PROP-OBS](../prop-obs/prop-obs.yaml) | 61 | 41 | 20 | 5 | 15 |

453 fiches, 51 obligations du catalogue, toutes `ouverte`.
<!-- END:registres -->

## Stratégie par bloc

Chaque fiche nomme ses porteurs. `TAM` : modèle symbolique ; `TLA` : modèle
d'état ; `TIM` : temps ; `CMP` : composition ; `EXP` : expérience sur cible ;
`RUST` : rattachement au code. Une fiche à plusieurs porteurs compte dans
chacun.

<!-- BEGIN:blocs -->
| Bloc porteur | Fiches | Obligations |
| --- | --- | --- |
| CMP-05 | 1 | ETAT-03 |
| EXP-01 | 2 | AUT-03 |
| EXP-02 | 2 | AUT-03 |
| EXP-05 | 2 | CLE-02, VIE-09 |
| EXP-06 | 5 | ETAT-08, ETAT-09 |
| EXP-07 | 6 | ETAT-02, ETAT-07, OBS-04 |
| EXP-08 | 4 | OBS-05 |
| EXP-09 | 5 | OBS-05 |
| EXP-10 | 2 | OBS-01 |
| EXP-11 | 4 | OBS-03, OBS-04 |
| RUST-01 | 41 | AUT-01, FIL-01, FIL-02, IDE-04 |
| RUST-02 | 12 | FIL-03, FRA-04 |
| RUST-05 | 18 | FIL-01, OBS-04 |
| RUST-06 | 45 | CLE-01, CLE-03, CLE-04, CLE-05, CLE-06, OBS-05, VIE-01, VIE-02, VIE-03, VIE-04, VIE-05, VIE-06, VIE-07, VIE-09 |
| RUST-07 | 3 | OBS-05 |
| RUST-08 | 1 | ETAT-05 |
| RUST-10 | 16 | IDE-01, OBS-01 |
| TAM-01 | 28 | ENR-01, ENR-02, ENR-03, ENR-05, ENR-06, ENR-07, ENR-08 |
| TAM-02 | 36 | CLE-01, IDE-01, IDE-02, IDE-03, IDE-04 |
| TAM-03 | 23 | AUT-01 |
| TAM-04 | 58 | AUT-01, AUT-02, CLE-01, CLE-02, CLE-03, CLE-05, ETAT-03, ETAT-06, ETAT-09 |
| TAM-05 | 37 | FRA-01, FRA-02, FRA-03, FRA-04, VIE-01, VIE-02, VIE-04 |
| TAM-07 | 29 | AUT-02, IDE-02, IDE-03 |
| TAM-09 | 32 | ETAT-07, FRA-03, IDE-03 |
| TAM-11 | 16 | OBS-01, OBS-02 |
| TAM-FRA-02 | 14 | FRA-02 |
| TIM-01 | 10 | ETAT-05, FRA-01, FRA-04 |
| TIM-02 | 4 | FIL-03 |
| TIM-09 | 2 | FRA-04 |
| TIM-10 | 5 | OBS-03 |
| TLA-01 | 11 | ETAT-01, ETAT-07 |
| TLA-02 | 24 | FRA-01, FRA-02 |
| TLA-03 | 2 | ETAT-03 |
| TLA-04 | 53 | AUT-03, ETAT-02, ETAT-03, ETAT-04, ETAT-05, ETAT-06, ETAT-07, FIL-03 |
| TLA-05 | 9 | CLE-05, ETAT-05, ETAT-06, ETAT-07 |
| TLA-06 | 26 | ENR-02, ENR-04, ENR-08, ETAT-04, ETAT-08 |
| TLA-07 | 56 | ETAT-04, ETAT-07, ETAT-08, ETAT-09, VIE-01, VIE-02, VIE-03, VIE-04, VIE-05, VIE-06, VIE-07, VIE-08, VIE-09 |
| TLA-08 | 39 | ENR-05, ETAT-01, ETAT-02, ETAT-07, IDE-02, IDE-03 |
| TLA-09 | 10 | VIE-03, VIE-06, VIE-07 |
| TLA-10 | 8 | OBS-02 |
| TLA-11 | 8 | OBS-03 |
<!-- END:blocs -->

Ordre proposé : les blocs `TAM` et `TLA` d'abord, sur les fiches dont les
atteignabilités sont écrites ; `TIM` ensuite ; `CMP` une fois ses interfaces
fixées ; `EXP` sur cible ; `RUST` en dernier, contre une révision figée.

## État des revues

Chaque registre a eu au moins une passe d'un relecteur distinct de l'auteur.
Les corrections des dernières passes de `PROP-ENR`, `PROP-ETAT`, `PROP-CLE` et
`PROP-VIE` n'ont pas été relues : le consolidé les tient pour à vérifier par
`REV-TAM` et `REV-TLA` avant tout verdict.

## Limites communes

- Les limites de chaque registre s'appliquent telles quelles ; elles ne sont
  pas recopiées ici.
- La couverture est celle d'une propriété par obligation au moins, pas de chaque
  phrase du catalogue.
- Les faits de modèle « proposés » par les fiches ne sont pas dans
  `events.yaml`.
- Les hypothèses déclarées ne sont pas déchargées.
