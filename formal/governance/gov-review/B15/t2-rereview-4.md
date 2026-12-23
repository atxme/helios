# B15 tâche 2, PROP-IDE : re-relecture ciblée de la ronde 4
Périmètre : `482fdda0..93e54277` (`e14a8577`, `fb4e2b41`, `93e54277`), branche `formal-v5/B15`. Lecture seule du worktree.

## Verdict
- **Conformité : ✅**
- **Qualité : approuvée avec réserves.**
- **Ouvert : Critique 0, Important 0, Mineur 2.**

## 1. Constats de la ronde 3
| Constat | État | Preuve |
| --- | --- | --- |
| C-R2-1 | ADDRESSED | six énoncés en `OrionTrustStateRead(…;att(s0))` ; code : une lecture (`key_negotiation.rs:1203-1206`), puis `prepare` ouvre une connexion par cible (l. 681-792) ; essais ci-dessous |
| I-R3-1 | ADDRESSED | rédaction « autre que ce rechargement » ; `proposed_hypotheses`, champ `hypotheses` d'IDE-02-P06, transmission SPEC-HYPOTHESES ; HC-09 écartée avec motif |
| m-R3-1 | ADDRESSED | IDE-03-E04 : une tentative, une lecture `on_a1`, connexions `s2` (refusée) puis `s1`, aucune mise à jour avant la réponse (exigé par l'énoncé) |

### C-R2-1 : essais à l'évaluateur (P08, P09, P10, P12, P13, P14 ; V vrai, F faux)
| Trace (dérivée d'IDE-03-E04) | Résultat |
| --- | --- |
| deux connexions, refusée puis acceptée | V V V V V V |
| lecture d'une tentative précédente, aucune dans la tentative | F F F F F F |
| tentative concurrente du même profil lisant un état défavorable, avant ou après | V V V V V V |
| la tentative lit un état révoqué et retiré, racine TLS présente (P08 ne juge que la racine) | V F F F F F |
| lecture placée après la première connexion | F F V V V V (attendu) |
| retrait enregistré après la lecture (permis, D-42) | V V V V V V |
| relecture défavorable dans la tentative, puis connexions | V V V V V V |
| connexions rattachées à la tentative close (réserve `att`) | V V V V V V |

Je n'ai trouvé aucune trace qui rende un des six énoncés faux sur un Orion fidèle : course d'adresses, seconde cible, renouvellement dans le
tunnel (`prepare_renewal_for_profile` passe par la même fonction, donc une lecture par tentative) et concurrence sont couverts.
Les deux dernières lignes sont les seules voies « vrai sur un Orion fautif » : la relecture n'est exigée par aucun texte (limite déclarée), et la
dernière est la réserve déclarée.

### Réserve sur `att(s)` : acceptable comme limite
Aucun événement d'`events.yaml` ne porte à la fois la connexion et la tentative ; `events.yaml` n'est pas modifiable par ce lot. La limite est écrite
(`limits`), définie (`conventions.definitions.att`) et transmise à SPEC-EVENTS. Ce n'est pas un défaut à corriger ici. Le modélisateur devra fixer
`att(s)` à l'ouverture de la connexion, pas le déduire de l'origine des épingles employées.

### Unicité de l'identifiant : la fiche est fondée
Sans identifiant unique, les six fiches sont vraies à tort (REG-R4-reuse). IDE-03-P16 n'est pas vraie par construction : identifiant réemployé ou partagé
par deux profils : faux ; identifiants distincts avec `attempt_no` répété : vrai. Avec un identifiant frais Tamarin elle est presque immédiate
(déclaré). Une hypothèse nommée aurait aussi convenu, mais la fiche oblige un modèle à compteur à répondre : je l'approuve, sous réserve de m-R4-1.

### I-R3-1 : hypothèse et règle X-27
- L'hypothèse ne contient pas la conclusion : REG-R3-reload-silent et REG-R3-reload-admitted-before (seul le rechargement agit) donnent IDE-02-P06
  **faux** à l'évaluateur. REG-R4-reload-other-peer (hypothèse violée) donne faux : elle est nécessaire (§11.1, l. 1612-1620 : verrou commun permis, non exigé).
- X-27 ne juge pas le contenu : un lot peut proposer n'importe quel énoncé, conclusion comprise (mutation M2, non détectée), ou se désigner lui-même
  comme destinataire (M3, non détectée). Le garde-fou est l'état « proposée », la transmission visible et SG-7. Pas un constat pour ce lot.
- Le contrôle retiré par `fb4e2b41` est bien redondant : destinataire inconnu ou absent reste refusé (X-14 ou X-27, essayé).

## 2. Décisions SG-7
| Révision | Décision |
| --- | --- |
| R-12 réécrite (lectures de la tentative) | **approuvée** |
| R-13 amendée | **approuvée** |
| R-14 : argument `attempt` sur `OrionTrustStateRead`, fonction `att` | **approuvé** |
| R-14 : argument `attempt` sur `OrionNegotiationStarted` (au-delà de la consigne) | **approuvé** : nécessaire pour énoncer l'unicité |
| R-14 : fiche IDE-03-P16 | **approuvée**, atteignabilité à corriger (m-R4-1) |
| R-14 : formes d'IDE-01-P13, AUT-03-P08, AUT-03-E02 | **approuvées** : identifiant quantifié sans contrainte, sens inchangé |
| R-14 : IDE-01-E01 liée à `att(s)` ; IDE-03-E04 | **approuvées** |
| R-14 : `pq_target` « une feuille appariée » | **approuvée** : conforme à `targets_for` et au §13 étape 7 (deux paires, même feuille TLS) |
| R-14 : H-RELOAD-SER proposée et citée | **approuvée** comme proposition ; son admission reste à SPEC-HYPOTHESES |
| R-06 (écart (a) dit clos) | **approuvée sur le fond**, texte à corriger (m-R4-2) |

## 3. Constats nouveaux
### m-R4-1 (Mineur) : l'atteignabilité d'IDE-03-P16 ne met jamais deux tentatives en présence
`prop-ide.yaml`, fiche IDE-03-P16 : `reachability: [IDE-03-E04]`. E04 n'a qu'un `OrionNegotiationStarted` (et une seule tentative par définition) :
l'antécédent n'y est atteint que par `i = j`. La trace nominale annoncée (« deux séquences ») n'y figure pas, et la mutation « identifiant =
`attempt_no` … E04 reste atteinte » ne peut produire aucun contre-exemple dans la portée d'E04. Un modèle à une seule tentative prouverait P16 à vide.

Correction : citer IDE-03-E02, dont la trace a déjà `(pr1,connect,1;a_s1)` et `(pr1,connect,1;a_s4)`, et ajouter à son énoncé
`∧ OrionNegotiationStarted(pr,r0,n0;a1)@y1 ∧ OrionNegotiationStarted(pr,r0,n0;a2)@y2 ∧ a1 ≠ a2` (variables `r0,n0,a1,a2,y1,y2` à quantifier) ;
essayé : énoncé actuel et énoncé renforcé vrais sur la trace d'E02. Mettre « IDE-03-E02 reste atteinte » dans la mutation.

### m-R4-2 (Mineur) : R-06 se contredit
`prop-ide.yaml`, `revisions`, R-06 : les énoncés « visent l'encodage normatif du §8 (… décodés sur 32 octets, sans longueur) » et, même phrase,
« écart (a), clos par D-60 : le contrat a été corrigé ». Après `1c2d9f09`, l'encodage normatif du certificat, de la requête et de la réponse est
`text_key`/`text_hash` : les 32 octets décodés ne sont plus normatifs pour eux. La limite correspondante le dit correctement.

Correction : « visent l'encodage du §8 antérieur à D-60, présent dans cette branche (…) ; à relire sur le §8 corrigé à la fusion ».

## 4. Observations, non comptées
- Aucun cas ne protège `j < i` : retirer cette condition d'IDE-03-P14 laisse `check_ide.py` à 0 erreur (M6). La trace « lecture après l'événement »
  a été évaluée à la main par le producteur mais n'est pas gardée ; la consigne ne l'exigeait pas.
- Réserve 3 (trois lectures par tentative dans les traces héritées) : sans effet sur les énoncés existentiels, déclarée dans `limits`. Acceptable.
- Réserve 6 (AUT-03-P08 sous concurrence) : énoncé inchangé sur le fond, le code n'en produit pas, déclaré. Acceptable ; non réexaminée par moi.
- Retouches manuelles du `.md` : section à marqueurs contrôlée (Y-10), phrase sur REG-R4 exacte, empreinte `f79bff34` égale à `git hash-object` ;
  `--write` sur une copie redonne le `.md` commité à l'identique.
- Le rapport du producteur étiquette mal les blocs AUT-03-P08 / AUT-03-E02 (sans effet sur les fichiers ; comparaison refaite sur `git show`).

## 5. Contrôles
- `check_ide.py` : 0 erreur (121 élémentaires, 28 atteignabilités, 56 cas invalides). `check_props.py` : 0 erreur (102 cas invalides).
- `prop-fra.yaml` et `PROP-FRA.md` : aucun changement. Worktree propre, tête `93e54277`.
- Énoncés changés comparés à `482fdda0` par script : la liste du rapport est complète (11 modifiés, IDE-03-P16 ajoutée).
- Mutations (clone jetable, `--write`) : M1 `att` remplacé par une variable libre dans P12 : détectée (Y-06) ; M2 hypothèse égale à la conclusion : non ;
  M3 destinataire = PROP-IDE et `conditions_result: false` : non ; M4 E04 en deux tentatives : détectée (X-24) ; M5 P16 sans `i = j` : détectée
  (Y-06) ; M6 P14 sans `j < i` : non ; M7 mise à jour d'état avant la réponse dans E04 : détectée (X-23, X-24).

## 6. Non vérifié
Aucun modèle, cargo, Tamarin ou TLC ; `check-all.sh` non relancé ; matrice complète et comptes « 81 antécédents » non recomptés (seul X-24, via
`check_ide.py`) ; correctif D-62 non relu ; énoncés FIL-02, AUT-01-P20 et P21 non relus sur le §8 corrigé ; rechargement de `heliosd` non lu ;
pistes du brouillon `85e7c7bd` non reprises (dont IDE-01-P06) non jugées ; ancres Rust non revues une à une.
