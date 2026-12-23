# B15 tâche 2, PROP-IDE : re-relecture ciblée de la ronde 1

Périmètre : `85c15422` et `24b8846b`, base `7581be56`. Les numéros « md:N » sont des lignes de `PROP-IDE.md` à `24b8846b`.

## Verdict

- **Conformité : ❌** (un reliquat de la décision 6 ; la clause FIL-01 C05 est confiée à une tâche qui ne la recevra pas).
- **Qualité : refusée.**
- **Total ouvert : Critique 0, Important 4, Mineur 4.**

Les quatre critiques sont levées. Aucun énoncé nouveau ou réécrit n'a été trouvé faux sur la trace fidèle la plus courte sous ses profils déclarés (examen à la main).

## 1. Constats de la première relecture

| Constat | État | Preuve |
| --- | --- | --- |
| C-1 | ADDRESSED | md:2576, `∃ ... HandshakeReadByOrion@h ∧ r < h ∧ h < i ∧ newer` ; REG-C1a/b |
| C-2 | ADDRESSED | R-09 (md:3102) et limite md:3154 ; IDE-01-P06 md:239, IDE-04-P10 md:1199 lisent l'instantané et l'horloge. Le `τ(i)` restant (IDE-03-P04) est une borne basse, stable. La liaison des lectures d'Orion ouvre N-1 |
| C-3 | ADDRESSED | FIL-01-P09 retirée (R-08, md:3101) ; REG-C3 |
| C-4 | ADDRESSED | IDE-01-P12 md:347 conclut sur `gfp` ; AUT-03-P08 md:2648 en sûreté ; REG-C4a/b |
| I-1 | ADDRESSED | IDE-03-P05 md:762, `RequestAccepted(g,p,s,c,t,...)` avec le `c` du commit ; REG-I1 |
| I-2 | ADDRESSED | gardes dans les formules : IDE-01-P13 md:365, AUT-01-P10 md:1990. Les prédicats eux-mêmes : N-2 |
| I-3 | ADDRESSED | Y-05 compare `honnete` et `stages` à PROP-FRA ; formes `RequestSent` reprises ; X-19 à X-25 appliquées (réserve m-2) |
| I-4 | NOT ADDRESSED (reste Mineur) | P22 md:2236 et P23 md:2254 ferment l'accord sur la requête acceptée et `gateway_nonce`. Le mode de la réponse face au mode demandé reste porté par FIL-03-P03 seul (TLA-04, RUST-02) : ni les groupes TAM (md:3046-3050) ni la couverture AUT-01 ne le rattachent, contre la décision 6 |
| I-5 | ADDRESSED | AUT-03-P10 md:2729, frontière réécrite (R-10) |
| I-6 | ADDRESSED | IDE-02-P10 md:637 et P11 sur l'instantané ; IDE-03-P01 md:690 et IDE-04-P11 md:1217 admettent N+1 |
| I-7 | ADDRESSED | `has_trust_state` dans IDE-03-P10, P12, P13, P14 (md:852-924) |
| I-8 | ADDRESSED | IDE-03-P12 md:888, plus de `pt_response` imposé ; D-42 sans écart |
| I-9 | ADDRESSED | IDE-03-P14 md:924 sur instantané ; AUT-03-P07 md:2630 en `¬(∃ k ...)` ; P09 md:834 côté Orion |
| I-10 | ADDRESSED | IDE-01-E02 md:398 et IDE-03-E05 md:1020 montrent la tentative après la décision ; AUT-02-E02 md:2505 avec retrait et réadmission dans la trace |
| I-11 | ADDRESSED | mutations AUT-01-P08 et FIL-03-P01 reformulées (`to = cto_signed ≤ 45`) ; R-07 md:3100 |
| I-12 | ADDRESSED | toute fiche IDE d'événements nomme ADV-CA-TLS ; limite md:3165 avec SR-02 |
| I-13 | ADDRESSED | FIL-02-P08 à P11 (md:1599 et suivantes) ; info HKDF non énoncée, dite md:3166 |
| I-14 | ADDRESSED | plus de porteur inventé, manque déclaré md:106 (propriétaire : N-4) |
| Mineur 1 | ADDRESSED | IDE-02-P08 md:556, `pr = p` |
| Mineur 2 | ADDRESSED | liste md:3156 |
| Mineur 3 | ADDRESSED | RPL-09 réécrit md:3155 |
| Mineur 4 | ADDRESSED | AUT-01-E02 md:2221 sous ADV-C-TLS et ADV-G-TLS |
| Mineur 5 | ADDRESSED | A-V4-17 md:3035 |
| Mineur 6 | ADDRESSED | écart (c) md:3161 |
| Mineur 7 | ADDRESSED | `forged_with` dans IDE-04-E03 md:1265 |
| Mineur 8 | ADDRESSED | limite md:3153 |

### Décisions SG-7

| Décision | Première relecture | Après réécriture |
| --- | --- | --- |
| R-01 | refusée en partie | approuvée |
| R-02 | approuvée | approuvée |
| R-03 | refusée | approuvée, avec la correction m-4 |
| R-04 | approuvée sous condition | approuvée (cumul manquant déclaré) |
| R-05 | refusée en partie | approuvée |
| R-06 | approuvée | approuvée |
| R-07 | refusée | approuvée |
| R-08 | refusée en partie | retrait approuvé ; propriétaire RUST-08 refusé (N-4) |
| Changements non listés | refusés | relecture forcée retirée ; jugement à l'instant remplacé par R-09, approuvée sous la réserve N-1 |
| R-09 (nouvelle) | | approuvée sous réserve N-1 |
| R-10, R-11 | | approuvées |

## 2. Casse nouvelle dans ce diff

### N-1 (Important) : les lectures d'Orion ne sont liées ni à la tentative ni à la dernière lecture

`OrionTrustStateRead(profil, point, instantané)` ne porte pas de connexion. IDE-03-P10 (md:852), P12 (md:888) et P14 (md:924) demandent seulement qu'une lecture passée quelconque soit favorable. Essai avec l'évaluateur commun : première lecture favorable, seconde lecture avec la feuille retirée, puis réponse acceptée. **P10, P12 et P14 valent « vrai ».** La mutation propre à P14 (« Orion ne relit pas le retrait ») n'est donc pas détectée après une seule lecture ancienne favorable. P10 est plus faible qu'à la base (`pt_response` exigé) ; P14 perd la décision de retrait.

Correction : exiger la dernière lecture du profil avant l'acceptation (`∧ ¬(∃ k,pt2,s2. OrionTrustStateRead(prof(s0),pt2,s2)@k ∧ j < k ∧ k < i)`), ou une lecture postérieure à `OrionNegotiationStarted` de la tentative. Aucune relecture n'est ainsi imposée.

### N-2 (Important) : 32 prédicats et les fonctions abstraites n'ont aucune définition

`conventions.predicates` et `conventions.functions` sont des listes de noms (md:53). Un auteur de lemme doit tout inventer.

- La conclusion entière est un prédicat non défini : `peers_unchanged(i)` (IDE-02-P06 ; son argument est un instant, sans état comparé), `unique_fps` (IDE-02-P04, P05), `backend_monotone` (AUT-03-P09), et, pour la partie propre à la fiche, `made_with` (AUT-03-P10 ; défini « par construction » sous HYP-09, l'énoncé n'ajoute rien à P04).
- `client_trusted` (IDE-03-P05) : rapport avec `retired` (P06), `revoked` (P07) et l'admission N+1 non dit ; il peut les contenir tous.
- `pair_authorised`, `leaf_authorised`, `pq_target`, `admits_tls`, `admits_pq` : générations (active, suivante, en attente) et activation non dites.
- `tlsc_secret`, `tlsg_secret`, `mldsag_secret`, `state_authentic` : aucun lien avec `SecretDisclosed`. Aucune des dix traces par profil ne contient cet événement ; les gardes sont des faits posés à la main, sans date.
- `cert_checks_ok` : ni la liste des contrôles (IDE-04-P01 à P08 ?) ni la révocation ne sont dites.

Correction : une entrée par prédicat et fonction, avec arité, sens, et l'événement ou l'instantané lu dont il dépend ; la contrôler dans `check_ide.py`.

### N-3 (Important) : `lemma_groups` n'est pas utilisable telle quelle (point 7)

md:3041 et la limite disent que les lots de preuve écrivent un lemme par groupe. Or la table omet **26 fiches de TAM-02** (IDE-01-P05 à P10, P12, P13, IDE-03-P10, P11, IDE-04-P10, P11, les atteignabilités), **AUT-01-P19** (TAM-03, TAM-04) et, pour TAM-04, **AUT-02-P04 à P07, P11, P12, E01, E02**, dont les contrôles de génération de D-04. Rien ne dit si ces fiches sont des lemmes séparés, différées ou redondantes. Les porteurs des fiches listées sont cohérents et les deux fusions de TAM-04 sont écrivables (après N-2). Y-11 ne contrôle que l'existence.

Correction : dire que la table ne fait que regrouper et que toute fiche hors table reste due, ou la compléter et faire contrôler la couverture par porteur.

### N-4 (Important) : RUST-08 ne recevra pas FIL-01 C05 (point 6)

Dans `formal/TASK-REGISTRY.yaml`, RUST-08 (« Correspondance des événements et des traces ») n'a **aucune obligation** et dépend de SPEC-GATE et AUD-08, **pas de PROP-IDE**. Le sujet convient, le registre non : la clause peut rester sans lecteur. FIL-01 n'est portée que par RUST-01 et RUST-05. Correction : faire inscrire la clause chez une tâche qui porte FIL-01 ou modifier le registre (décision du coordinateur) ; d'ici là, propriétaire « à désigner ».

### Mineurs

- **m-1** : reste d'I-4 (mode).
- **m-2** : `p1_of`, `own_tlsfp`, `profile_of`, `cert_of`, `gcert_of` sont employées par des fiches d'événements sans être déclarées, contrairement à R-03. X-21 ne les voit pas (cause hors diff, H-1).
- **m-3** : Y-09 dispense tout énoncé finissant par `0 = 1`. Essai : IDE-01-P10 remplacé par `... ∧ 0 = 1 ⇒ 0 = 1`, 0 erreur. Limiter la dispense à une liste nommée (AUT-03-P05).
- **m-4** : R-03 (md:3096) dit « comparée par Y-11 » ; c'est Y-05.

## 3. Évaluateur commun, exemption, AUT-03-P05 (points 5 et 6)

- Fonctions à plusieurs arguments et prédicats déclarés : corrects. La liaison par les tuples vrais ne vaut que pour un conjoint positif ; un prédicat absent de la trace est faux.
- X-26 **ne peut pas cacher une propriété sur événements** : essais sur AUT-03-P04, IDE-03-P05 et AUT-02-P01 (exemption avec `formal.events` vidé, puis énoncé absurde) : X-06 refuse, car les événements de l'énoncé doivent égaler `formal.events`. Exemption sans vider la liste : X-26 refuse.
- AUT-03-P05 (`... ⇒ 0 = 1`) : forme correcte de l'interdiction « référence inconnue et preuve acceptée » ; non-vacuité montrée par AUT-03-E03. Réserve : m-3.
- Contrôles relancés sur un clone jetable : `check_ide.py` 0 erreur, 32 cas invalides ; `check_props.py` 0 erreur, 98 cas invalides.

## 4. Hors diff (sans effet sur le verdict)

- **H-1** : `_identifiers` (`check_props.py`) saute le **premier argument** de toute fonction et de tout événement (arguments en n-uplet, parcours à partir de `f[1:]`). X-21 y est aveugle, pour PROP-FRA aussi (`commit_wait`, `gateway`, noms de fonctions imbriquées).
- **H-2** : IDE-01-P08 et P09 ont la faiblesse de N-1 (lecture `pt_conn` de n'importe quelle connexion passée) ; inchangées depuis la base.
- **H-3** : IDE-03-P08 exige un `ClientGenerationCommitted` pour tout `OrionGenerationSwitched`, alors que `events.yaml` emploie aussi cet événement pour la promotion de la feuille gateway.
- **H-4** : IDE-01-P13 se satisfait de n'importe quelle négociation passée d'Orion, sans lien avec la connexion.
- **H-5** : `commit_wait` n'est pas dans les temporisateurs décrits par `TimerExpired` dans `events.yaml`.

## Non vérifié

Aucun modèle, test Rust, cargo, Tamarin ou TLC ; `check-all.sh` et les mutants du producteur non relancés ; écart (d) non rejoué ; le paquet de diff des traces n'a pas été lu en entier (registre lu par extraction).
