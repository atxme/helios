# B15 : revue d’ensemble indépendante

Périmètre : `f9555c87..84a6f855` (branche `formal-v5/B15`), en priorité la vague finale `93e54277..84a6f855`.
Lecture seule du worktree (resté propre, tête inchangée) ; essais sur des copies jetables, supprimées.
`formal/governance/METHODE.md` n’existe pas : règles lues dans `formal/AGENTS.md`, `corrections/METHODE.md` et `PROP-SCHEMA.md` (L-02, SG-7).

## Verdict : à corriger (correction ciblée)

Critique 0, Important 1, Mineur 5. Les deux validateurs sont à 0 erreur à la tête (121 + 28 et 27 + 16), et encore à 0 erreur
après une fusion d’essai `--no-ff` dans `docs/verification-formelle-v5` (contrat corrigé compris, sans conflit). Les 155 verdicts restent `ouverte`.

## Constats

### I-1 (Important) : AUT-03-P08 est affaibli plus que nécessaire
`prop-ide.yaml`, fiche AUT-03-P08 (et son `scope`, son `summary`, la limite associée, R-15).

**Le motif de la révision est exact.** `crates/orion-core/src/backend/controller.rs` : `abort_task` (l. 1278-1287) appelle
`handle.abort()` sans attendre, `connect` (l. 581-682) lance ensuite une nouvelle tâche ; le moteur tourne sur un runtime multi-fil
(`apps/orion/src-tauri/src/engine_host.rs:184`). Entre l’expiration (`client.rs:59-62`) et le journal d’échec
(`backend/negotiation.rs`, bras `Err` de `commit_negotiated_slot`) il n’y a aucun `await` : la tâche interrompue enregistre toujours
son échec, mais la nouvelle boucle peut démarrer avant sur un autre fil (fenêtre très étroite ; non reproduite à l’exécution).

**Ce n’est pas un écart du code au contrat : pas de fiche.** Aucune clause n’ordonne une connexion demandée par l’utilisateur par rapport
à l’échec de la tentative qu’elle abandonne. Les §11.4 et §11.5 (« Orion, ne recevant rien, épuise le délai et renégocie ») portent sur
la renégociation de la même boucle. La révision d’énoncé est donc la bonne voie.

**Mais `retry ∧ n2 = attempt_of(t) + 1` perd des cas que le code et le modèle produisent.** Après la perte du commit de la troisième
et dernière tentative, il n’y a pas de `retry` : la suite est un renouvellement ou une réparation, numérotée 1. Plus aucune des fiches
AUT-03 n’exige alors l’échec (P06 et P07 ne portent que sur `OrionDeclaredUp`), contre l’objectif « la tentative échoue ».
Essai à l’évaluateur, `attempt_of(t1) = 3` :

```text
OrionNegotiationStarted(pr1,retry,3;a3) ; ConfirmationSent(t1,c1) ; TimerExpired(commit_wait,orion,t1) ; OrionNegotiationStarted(pr1,renewal,1;a4)
ancien : faux    nouveau : vrai    proposé : faux
```

**Correction demandée.** Exclure seulement la reconnexion, au lieu de ne retenir que la tentative suivante :

```text
∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ∧ r ≠ connect ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k
```

Essayé sur une copie : REG-R5a à R5d gardent leurs valeurs ; seule erreur restante `X-21` (ajouter `connect` à `conventions.literals`).
À ajuster avec : le cas de régression ci-dessus (REG-R5e), `scope`, `summary`, `refutation`, la limite et R-15. Point à vérifier par le
producteur : la réparation par handshake vieilli passe par `connect()` (`renegotiate_on_stale_handshake`) ; sa raison dans le modèle
doit rester distincte de `connect`. Si le producteur garde l’énoncé restreint, déclarer en limite la troisième tentative et les
démarrages `renewal` et de réparation, et non la seule reconnexion.

### m-1 (Mineur) : une limite contredit R-15
`prop-ide.yaml`, `limits` (bloc engendré, `PROP-IDE.md` l. 3400) : « le code d’Orion n’en produit pas (…, tâche précédente annulée) (…)
AUT-03-P08 n’a pas été réexaminée sous cette concurrence ». R-15 dit le contraire sur les deux points.
Correction : dire que `connect` peut faire se chevaucher brièvement deux boucles, et que P08 a été réexaminée et restreinte (R-15).

### m-2 (Mineur) : deux conditions d’AUT-03-P08 ne sont tenues par aucun cas
Retirer `i < f`, ou remplacer `attempt_of(t)` par `_` dans `NegotiationAttemptFailed`, laisse 0 erreur (mutations 2 et 4). Le tableau du
rapport producteur cite ces deux traces fautives (« échec avant l’expiration seulement », « échec d’un autre numéro »), sans cas REG.
Correction : les inscrire dans `regressions` (REG-R5f, REG-R5g).

### m-3 (Mineur) : `conventions.never_reached` désarme X-25 pour n’importe quelle fiche
`check_props.py`, fin de `_check_conventions` : il suffit que l’antécédent ne soit atteint nulle part et qu’un motif non vide existe.
Ajouter `∧ 1 = 0` à l’antécédent de FRA-01-P07 et la déclarer dans `never_reached` : 0 erreur (mutation 13). En FRA, rien d’autre ne l’arrête
(Y-09 n’existe qu’en PROP-IDE). Aujourd’hui seule AUT-03-P05 est déclarée, à bon droit.
Correction : n’admettre `never_reached` que si la conclusion est `0 = 1`, avec un cas invalide.

### m-4 (Mineur) : la garde de circularité de X-27 cède à une retouche typographique
`_restates` compare des sous-chaînes exactes. Acceptés comme énoncé de H-RELOAD-SER (mutations 18 à 20) : le résumé de la fiche sans
son point final, le même avec l’initiale en minuscule, un seul conjoint de la conclusion. La docstring renvoie le reste à SG-7, ce qui
couvre le conjoint, mais pas les deux premiers. Correction : comparer après `casefold` et retrait de la ponctuation, avec un cas invalide.

### m-5 (Mineur) : R-15 n’est pas marquée comme affaiblissement à approuver
Contrairement à R-12 à R-14, elle ne porte ni « à approuver (SG-7) » ni le mot « affaibli ». L’ancien énoncé est conservé dans REG-R5*
(champ `old`), la traçabilité existe. Correction : ajouter ces deux mentions (et de même « énoncé renforcé » dans R-09 de PROP-FRA).

## Décisions SG-7 sur la vague finale

| Révision | Décision |
| --- | --- |
| AUT-03-P08 restreinte | **non approuvée en l’état** (I-1) |
| FRA-04-P01, `ts = ts_of(req)` | **approuvée** : renforcement ; vraie et non vide sur les 23 traces avec acceptation |
| IDE-03-E02, deux tentatives distinctes | **approuvée** : renforcement, vraie sur sa trace |
| IDE-03-P16 cite IDE-03-E02 | **approuvée** |

## Mutations (copies d’un arbre à 0 erreur ; D détectée, S survivante)

| N° | Mutation (registre) | Résultat |
| --- | --- | --- |
| 1 | P08 sans `n2 = attempt_of(t) + 1` | S (énoncé plus fort sur les mêmes traces, attendu) |
| 2 | P08 : `∧ i < f ∧ f < k` devient `∧ f < k` | **S** (m-2) |
| 3 | P08 sans `f < k` | D, Y-06 REG-R5d |
| 4 | P08 : `attempt_of(t)` devient `_` dans l’échec | **S** (m-2) |
| 5 | P08 : ancien énoncé restauré | D, Y-06 REG-R5a et R5c |
| 6 | IDE-03-P14 sans `j < i` | D, Y-06 REG-R4e |
| 7 | `never_reached` sans AUT-03-P05 | D, X-25 |
| 8 | `never_reached` sur une fiche atteinte (IDE, puis FRA) | D, X-25 |
| 9 | PT-NET-01 sans l’échange légitime ajouté | D, X-25 |
| 10 | étage `confirmation` ou `honnete` modifié en PROP-IDE seul | D, Y-05 |
| 11 | `conventions` absent ; argument en trop | D, X-19 ; D, X-17 |
| 12 | profils d’adversaire vides | D, X-18 |
| 13 | antécédent rendu insatisfiable, puis `never_reached` | **S** (m-3) |
| 14 | X-27 : destinataire = PROP-IDE | D |
| 15 | X-27 : `conditions_result: false` | D |
| 16 | X-27 : énoncé = conclusion exacte | D |
| 17 | FRA-04-P01 : ancien énoncé | S au registre ; tenue par le cas INV-X24-ts (attendu) |
| 18-20 | X-27 : résumé sans point ; initiale minuscule ; un conjoint | **S** (m-4) |
| 21 | IDE-03-P16 cite de nouveau E04 ; E02 sans `a1 ≠ a2` | S (aucune règle ne tient m-R4-1 ; relecture seulement) |

Mutations du validateur, jugées par les cas invalides : X-25 sans `fired > 0` (D), `_restates` neutralisé (D, INV-X27j et k),
`never_reached` sans contrôle d’atteinte (D), X-17 de nouveau facultative (D, FRA), `conventions` facultatif (D), Y-05 retirée (D),
X-27 sans contrôle du destinataire (D), Y-06 sans l’ancien énoncé (D).

## Autres points vérifiés

- **132 lectures retirées** (`8e73c8b1`) : comparé sur les 132 instantanés et non sur dix traces seulement : chacun portait exactement les
  faits de l’instantané gardé (0 différence). Dix traces tirées au hasard relues dans le diff. Sur 4 522 couples (trace, fiche) évalués
  avant et après : aucune valeur changée, aucune propriété devenue vraie à vide, aucune atteignabilité devenue fausse. Seul énoncé changé
  par ce commit : AUT-03-P08.
- **M-4** : la règle mesure la non-vacuité, et elle l’obtient ici par un échange honnête ajouté. C’est dit sans détour dans les limites de
  PROP-FRA (fiches nommées, « non qu’il résiste à l’attaque »). Pas un contournement caché. La résistance reste à établir par les mutants
  des modèles (B20, B21) : à inscrire au point de reprise. Les traces de profil de PROP-IDE n’ont pas été examinées sous cet angle.
- **m-R4-2** : R-06, FIL-02, AUT-01-P20 et P21 concordent avec le §8 corrigé (`text_key` / `text_hash` pour certificat, requête, réponse ;
  32 octets pour libération, invitation, enrôlement ; HMAC en hexadécimal). Paraphrases à repasser en citations après fusion, facultatif.
- **Cohérence** : aucun identifiant en double entre les deux lots (fiches, traces, cas) ; sections du contrat citées toutes existantes ;
  hypothèses connues de `check_props.py` (HC-10 comprise), sauf H-RELOAD-SER, proposée ; obligations de `TASK-REGISTRY.yaml` toutes
  couvertes, un seul manque déclaré (FIL-01 C05, PROP-ETAT). Aucune propriété annoncée établie.
- **Réserve 1 du producteur** : confirmée (`dfed6610` : 7 et 2 erreurs ; `76e593dc` : 0 et 3). Acceptable avec `--no-ff` : la règle vise les
  commits de la branche dédiée, et le premier parent ne verra que la fusion verte. À dire au point de reprise (un `bisect` peut y tomber).

## Corrections au référentiel : avant la clôture ou après

Aucune n’est nécessaire à la justesse des livrables de B15 (les arguments manquants sont déclarés dans `event_additions`). **Nécessaire à la
clôture** : les inscrire toutes, avec un destinataire et une échéance, au point de reprise et dans `ETAT.md` (DEC-19 : pas de simple constat).

| Correction | Échéance proposée |
| --- | --- |
| `mutation-lot.yaml`, MUT-02 (FRA-02-P04 et non P03 ; trace 2 exclue) | à la clôture si possible (petite), au plus tard avant TAM-FRA-02 |
| `events.yaml`, LIN-01, `state.yaml` : ordre d’avant B61 | fiche à ouvrir ; avant le premier modèle FRA (B20) |
| `hypotheses.yaml` : H-RELOAD-SER (admettre ou refuser) | avant le modèle qui porte IDE-02-P06 |
| `events.yaml` : `attempt`, `att(s)`, raisons fermées, `target`/`timestamp`/`req`, points de lecture | SPEC-EVENTS, avant les modèles qui les emploient (`attempt` sur l’échec fermerait la limite d’AUT-03-P08) |
| `schema.yaml` : `proposed_hypotheses`, `never_reached` | B16 (le validateur les tolère déjà) |

## Non vérifié

Aucun modèle, cargo, Tamarin, TLC ni `check-all.sh`. L’entrelacement des deux boucles d’Orion est déduit de la lecture du code, non
reproduit. Commit `034c8fbe` non rejoué seul. Ancres Rust non revues au-delà de X-11. §10.2 du contrat et `authentication.rs` non relus.
Fiches non touchées par la vague finale : non relues une à une.

## Relecture ciblée (`84a6f855..7d884dab`, commits `747d5bf8` et `7d884dab`)

**Verdict du batch : approuvé avec réserves.** Critique 0, Important 0.

| Constat | État | Preuve |
| --- | --- | --- |
| I-1 | levé | énoncé `r ≠ connect ∧ r ≠ repair`, REG-R5e : un renouvellement après la troisième tentative est de nouveau refusé |
| m-1 | levé | limite réécrite ; l’ancienne phrase a disparu du `.md` |
| m-2 | levé | REG-R5f et R5g ; les mutations « sans `i < f` » et « numéro `_` » sont détectées (Y-06) |
| m-3 | levé | `never_reached` exige une conclusion `0 = 1` ; la mutation est détectée (X-25) |
| m-4 | levé | résumé sans point ou en minuscule refusé (X-27) ; un seul conjoint passe encore, dit dans la docstring et laissé à SG-7 |
| m-5 | levé | R-15 et R-09 complétées |

- **`repair`** : raison distincte, littéral du lot (`conventions.literals`, REG-R5h). `events.yaml` ne ferme pas la liste et le code ne
  porte aucune raison : c’est le modèle qui devra étiqueter `renegotiate_on_stale_handshake` en `repair` (transmis à SPEC-EVENTS).
  `abort_task` n’est appelé que par `connect` et `disconnect` ; `retry` reste dans sa boucle et aucun des deux renouvellements ne
  l’appelle (le chemin sur lien étroit refuse tant que la tâche de connexion n’est pas finie). L’exclusion de `repair` est donc
  nécessaire et suffisante. Exclure aussi `retry` ou `renewal`, ou retirer l’une des deux exclusions, est détecté. Je ne trouve pas
  d’énoncé plus fort, avec ces événements, qui reste vrai sur une trace fidèle.
- **R-15** : ancien énoncé (identique à celui de `93e54277`), nouveau (identique à la fiche), « affaiblie », motif et état intermédiaire
  écarté. **Approuvée (SG-7)**, AUT-03-P08 comprise.
- **Destinataires** de `transmitted` : tous présents dans `TASK-REGISTRY.yaml`.
- **Validateurs** : 0 erreur à la tête (74 et 111 cas invalides) et après fusion d’essai `--no-ff` dans la branche dédiée, sans conflit.

**Réserve restante (clôture, pas de retouche des lots)** : les destinataires des corrections au référentiel sont des tâches de phases
antérieures. Les inscrire avec leur échéance au point de reprise et dans `ETAT.md`, avec les mutants attendus de B20 et B21 (M-4).
