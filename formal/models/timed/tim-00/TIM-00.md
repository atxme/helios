---
task: TIM-00
batch: B36
repo_sha: 3868e594
inputs:
  - {path: formal/specification/reference/spec-semantics/semantics.yaml, git_blob_or_sha256: df152b4ea59ced5693817a3527105e7f0e5a314a}
  - {path: formal/models/timed/tim-00/Ticks.tla, git_blob_or_sha256: 27d460968817c580fbc09e26cb16cb98fa994ca1}
  - {path: formal/models/timed/tim-00/check_tim00.py, git_blob_or_sha256: 2ee97654c6b12ca1f05d996c31991ead9983a1f7}
  - {path: formal/models/timed/replay_timed.py, git_blob_or_sha256: 393a1ede91c10c4d63eb0f6104f4c87f70f0d77e}
tool:
  name: tchecker, tlc
  version: "TChecker 0.8 (tck-reach sha256 43cc6f58…c464) ; TLC2 2.19 (rev 5a47802), tla2tools.jar sha256 936a2620…0e88"
command: python3 -B formal/models/timed/tim-00/check_tim00.py
bounds: sondes d’expressivité sur un processus ; horloge entière de 0 à 47 pour TLC (-Xmx2g, 1 fil) ; 120 s par exécution ; hôte WSL2
verdict: établie sous hypothèses
limits: les sondes portent sur des outils, pas sur le protocole ; équivalence sous suspension et équité non instruites (ouvertes) ; voir « Limites »
reviewer: aucune relecture à ce stade
artifacts: journaux non conservés ; la commande les régénère
---

# TIM-00 : choix de la représentation du temps

Auteur : producteur de B36 (Claude Sonnet 5.6). UPPAAL n’est pas utilisé
(`APPROVAL.md`).

## Ce que les sondes montrent

| Sonde | Résultat observé |
| --- | --- |
| `guard_with_integer_*` | une garde d’horloge peut comparer à une expression entière (`x <= 30 + d`) |
| `reset_to_integer_expression` | une horloge peut recevoir une expression entière |
| `read_clock_into_integer` | TChecker refuse de copier une horloge dans un entier |
| `diagonal_constraint` | `tck-reach` refuse `x - y <= 0` |
| `relative_clock_step`, `clock_from_other_plus_offset` | TChecker refuse `x = x + 5` et `x = y + 1` |
| `dense_instant_between_45_and_46` | le temps dense atteint un instant strictement entre 45 et 46 |
| `ticks_*` | le temps discret à pas de 1 s atteint 45 et 46, et aucun instant entre les deux |

Conséquences. Un saut relatif d’horloge murale ne s’écrit pas sur une horloge
d’automate. Une remise à une valeur entière est acceptée
(`reset_to_integer_expression`) : un saut vers des écarts finis, tenus dans une
variable entière, reste exprimable ; les autres cas vont en TLA+. Une garde stricte telle que `now > deadline` n’a sa zone
de dépassement exacte qu’en temps dense ; en temps discret à la seconde, un
dépassement de moins d’une seconde disparaît.

## Critères

Appliqués dans l’ordre ; le premier qui s’applique décide.

| Critère | Condition sur la propriété | Représentation |
| --- | --- | --- |
| C1 | elle porte sur un ordre d’événements, sans durée | TLA+ non temporisé |
| C2 | elle lit une horloge comme une donnée (valeur mémorisée, comparée plus tard, transmise) | TLA+ à temps discret |
| C3 | elle dépend d’un saut relatif ou arbitraire d’une horloge | TLA+ à temps discret, sauts dans un ensemble fini |
| C4 | elle porte sur la progression sous équité | TLA+ avec équité |
| C5 | elle dépend d’un volume ou d’un compteur non borné | TLA+ |
| C6 | elle compare des durées écoulées depuis des événements à des constantes | automates temporisés (TChecker) |

**Exception à C2.** Quand la valeur mémorisée ou transmise ne sert qu’à une
comparaison équivalente à un temps écoulé contre une constante, C2 ne
s’applique pas et C6 décide. C’est le cas de l’échéance du challenge (origine
plus 45 s) et de l’horodatage signé de `FRA-04-P01` : avec un écart d’horloge
constant, `now - ts` est le temps écoulé depuis la signature moins cet écart.

## Choix par tâche et par propriété

| Tâche | Propriétés ou objet | Critère | Représentation |
| --- | --- | --- | --- |
| TIM-01 | `FRA-01-P04`, `P05`, `P08`, `ETAT-05-P05` : 45 s, 90 s, 10 s | C6 | TChecker |
| TIM-01 | `FRA-04-P01` : ±30 s, écart d’horloge constant | C6, écart en entier fini | TChecker |
| TIM-02 | `FIL-03-P01`, `P06`, délais de confirmation et de commit | C6 | TChecker |
| TIM-03 | `VIE-03` : début et échéance de la durée de vie de 24 h | C6 par l’exception ; C2 si la valeur mémorisée sert à autre chose | TChecker, TLA+ pour la valeur mémorisée |
| TIM-04 | premier seuil temps ou volume | C5 | TLA+ à temps et volume discrets |
| TIM-05 | franchissement, observation, retrait | C6 | TChecker |
| TIM-06 | retard d’observation borné | C6 | TChecker |
| TIM-07 | suspension et remise à zéro de compteur | C2, C3 | TLA+ à temps discret |
| TIM-08 | reprise, budget, disponibilité | C4 | TLA+ avec équité ; TChecker pour les seules échéances |
| TIM-09 | recul d’horloge | C3 | TLA+ à temps discret |
| TIM-10 | fenêtres et échéances absolues ; permis | C6 ; C5 | TChecker pour les fenêtres, TLA+ pour les compteurs |

Deux choix précisent la table `time.properties` de `semantics.yaml`, qui laisse
l’alternative ouverte : TIM-07 et TIM-09 vont en temps discret.

## Hypothèses

| ID | Hypothèse | État |
| --- | --- | --- |
| `H-TOOL` | un refus ou une acceptation est celui des versions d’outils ci-dessus | constaté par les sondes, sans portée sur d’autres versions |

Les résultats temporels que ce choix prépare se déclarent sous le contrat
`IFC-06` ; les sondes, qui portent sur les outils, ne l’importent pas.

## Limites

- Aucun critère n’établit l’équivalence entre les deux représentations ; pour
  la suspension elle reste à instruire par TIM-07 (ouverte).
- Les conditions d’acceptation de `tck-liveness` n’ont pas été sondées
  (TIM-08, ouvert).
- Les performances sur des modèles de grande taille ne sont pas mesurées.
- Un résultat temporel ne vaut pas mesure sur cible.
