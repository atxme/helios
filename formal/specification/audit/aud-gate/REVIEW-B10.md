---
task: [AUD-09, AUD-GATE]
batch: B10
reviewed_commit: c4d52d6f
method: >-
  Relecteur indépendant, lecture seule, worktree formal-v5/b10-review. Rejeu des deux commandes ; mutations de
  gate.yaml dans une copie sous le répertoire temporaire de session (jamais dans le dépôt) ; concordance par
  script entre les trois tableaux d'AUD-GATE.md et gate.yaml, entre AUD-09.md et balance.yaml, puis entre
  balance.yaml, les décomptes de coverage.yaml et implicit.yaml ; comparaison par script des lots et questions de
  gate.yaml avec les options de conflicts.yaml ; relecture du contrat, de l'ADR-005 et des registres aux lignes
  citées pour CT-01, 04, 12, 18, 19, 21, 22, 26, 27, 33, 36, 37, 42, 44, 52, 55, pour AMB-01, 02, 03, 30, 41 et pour
  IMP-01, 03, 04, 05, 06, 09, 12, 13, 14, 15, 19, 21, 25, 30, 36 ; échantillon de 17 propositions P-xx sur 24.
verdict: accepté avec réserves   # seconde passe ; première passe : accepté sous corrections listées
verdict_premiere_passe: accepté sous corrections listées
reviewed_commit_seconde_passe: 3416cccf   # fusion de formal-v5/b10 ; corrections c6ccb517
---

# Revue B10 : AUD-09 et AUD-GATE

Verdict : **accepté sous corrections listées**. Aucun P0. Quatre P1, huit P2, huit P3. Les décomptes, les
références croisées et la discipline « aucun verdict » tiennent ; les P1 portent sur des arbitrages absents ou
mal rendus, sur un statut de bloc contredit par `balance.yaml`, et sur deux affirmations fausses dans le dépôt.
Aucune source normative n'a changé depuis `fced071d` (`git diff fced071d 2ae1f28a -- docs` vide ; les 11 blobs
cités par AUD-GATE.md, rejoués par `git hash-object`, correspondent).

## 1. Commandes exécutées

```text
$ python3 formal/specification/audit/aud-09/build_balance.py --check
balance.yaml up to date                                  (code 0)
$ python3 formal/specification/audit/aud-gate/check_gate.py   (code 0)
contradictions decided: 20 {'retenue': 9, 'sans-effet': 2, 'variantes': 9}
blocking ambiguities decided: 5
questions opened: 10
implicit dispositions: 33 {'hypothese': 9, 'ifc': 12, 'limite': 2, 'propriete': 5, 'question': 1, 'variante': 4}
rust divergence groups: 12; blocks: 9
errors: 0
```

Identique aux sorties consignées dans AUD-09.md §8 et AUD-GATE.md §11. Python 3.12.3, PyYAML 6.0.1.

Mutations de `gate.yaml` (copie hors dépôt, une faute à la fois) et résultat de `check_gate.py` :

| Faute introduite | Détectée |
| --- | --- |
| option inexistante (`choice: [Z]`) ; `first` hors du choix | oui |
| lot inexistant (contradiction, exigence implicite) ; divergence D-99 inexistante ; question Q-77 inexistante | oui |
| décision supprimée (CT-26) ; id dupliqué ; disposition inconnue ; mode `retenue` avec deux options | oui |
| lecture non placée (L6, L5) ; question de bloquante différente du registre | oui |
| décompte de bloc faux ; Q-19 retirée de `opened` ; partition Q-13 amputée ; rationale vide | oui |
| `balance.yaml` altéré à la main (`build_balance.py --check`) | oui (code 1) |
| lots vidés sur une décision `retenue` ou `variantes` | **non** |
| mode `variantes` avec une seule option | **non** (neuf CT en `variantes`, trois avec une seule lecture : CT-22, 36, 56) |
| `REN-27` supprimé de `referral_residue` ; un groupe de `rust_divergences` supprimé | **non** |
| disposition d'une exigence changée (IMP-04 `limite` vers `ifc`, IMP-13 `propriete` vers `hypothese`) | non (attendu : pas de contrôle de fond) |
| texte `usable`/`conditional`/`open` d'un bloc contredisant `balance.yaml` | **non** (voir constat 2) |
| tableaux ou prose d'AUD-GATE.md divergeant de `gate.yaml` | **non**, aucun contrôle ne lit le Markdown |

Concordance par script : les trois tableaux d'AUD-GATE.md (20 contradictions, 5 ambiguïtés bloquantes, 33
exigences implicites) concordent ligne à ligne avec `gate.yaml` (statut, mode, lectures, première lecture,
questions, disposition, destination, note). Le tableau de blocs d'AUD-09.md et la liste des 12 obligations ouvertes
concordent avec `balance.yaml`. Contrôles de chiffres sources, tous exacts : 69 clauses à instruire et 23 lacunes
distinctes, 59/15/5 clauses exclues (`coverage.yaml`), 17 lignes partielles sur 32 en §17.1, 13 obligations de
nature Cible, 16 exigences implicites vérifiables sur cible, 26 écartées (`dismissed`), 9 points Astra non
spécifiés sur 24, 13 trous de composition (`ETAT.md` l. 75).

## 2. Complétude par rapport à `B09.md` (« Prochaine action »)

| Demande de B09 | Traitement |
| --- | --- |
| 6 contradictions réelles (CT-01, 04, 21, 36, 41, 42) | décidées, mode et motif par entrée |
| 14 incertaines | décidées (20 au total, `check_gate.py` le garantit) |
| 5 ambiguïtés bloquantes | lectures réparties par contrat ; `check_gate.py` garantit que chaque lecture est placée |
| Q-10 à Q-18 | ouvertes, Q-13 découpée en trois parts (16 ambiguïtés, partition vérifiée) ; Q-19 créée |
| adversaire d'IMP-04 | « admis » (ADV-IMP-04), voir constat 8 |
| 33 exigences implicites | une disposition chacune |
| REN-26, REN-27 | correspondance consignée (DIS-10, DIS-25) ; REN-26 vers IMP-11 et EXP-09, REN-27 vers P-07 |

Trou : AMB-89 et AMB-99 ne figurent pas dans la demande de B09 mais AUD-05 les adresse expressément à AUD-GATE
(champ `lots`). Voir constat 1.

## 3. Constats

### P1

**1. AMB-89 et AMB-99, adressées à AUD-GATE, ne sont ni décidées ni déclarées ouvertes ; R-G4 tranche AMB-89 sans le dire.**
Sources : `aud-05/ambiguities.yaml` l. 8392 (AMB-89, structurante, `lots: [AUD-GATE, SPEC-HYPOTHESES, PROP-GATE]`) et
l. 9152 (AMB-99, idem, `ct_links` CT-04, CT-07, CT-22) ; `AUD-05.md` l. 2976 (« l'arbitrage appartient au coordinateur
(AUD-GATE) ») ; `AUD-GATE.md` l. 55 et `gate.yaml` l. 24 (R-G4) ; `AUD-GATE.md` l. 155 (« les 96 autres ... chaque lot
aval lit celles de son périmètre »).
Objection : AMB-89 porte sur le statut des 79 dispositions `unclear` de l'ADR (L1 : aucune exigence n'en est tirée ;
L2, lecture « fail-closed » du registre : elles valent exigences d'architecture). R-G4 écrit « une disposition du corps
v4 n'est en vigueur que si un amendement la nomme », ce qui adopte L1 pour toute la campagne et change la population
des exigences normatives (critère « fidélité normative »), sans nommer AMB-89, sans mentionner L2 ni les 79
dispositions, et en ajoutant une règle d'AUD-02 (R2) au rang de règle d'arbitrage. AMB-99 (préséance par la date entre
préambule et corps) est traitée en creux par la seconde phrase de R-G4 et par les motifs de CT-04 et CT-22. Les
deux entrées ont pour lot `AUD-GATE` : aucun lot aval ne les lira, la phrase « chaque lot aval lit celles de son
périmètre » est donc fausse pour elles.
Correction : ajouter AMB-89 et AMB-99 à `gate.yaml` (lecture retenue, lecture écartée visible, question Q-15) ; si
R-G4 vaut adoption de L1, le dire et rendre L2 visible comme lecture écartée ; sinon laisser AMB-89 ouverte
explicitement. Confiance : élevée sur l'omission, moyenne sur l'intention de R-G4.

**2. Le texte des blocs contredit `balance.yaml` sur CLE-01 et ETAT-05.**
Sources : `gate.yaml` l. 408-417 (bloc CLE, `usable` : « CLE-01, CLE-04, CLE-06 ») et l. 418-427 (bloc ETAT) ;
`AUD-GATE.md` l. 262 et 264 ; `balance.yaml` (`CLE-01` et `ETAT-05` : `ouverte`) ; `AUD-09.md` §2 (liste des 12).
Objection : CLE-01 est classée ouverte (AMB-41) par `balance.yaml` et par AUD-09, mais le bloc CLE la donne comme
utilisable. Le bloc ETAT compte 6 ouvertes et n'en nomme que 5 (ETAT-05 manque), tout en rangeant « rollback » (ETAT-05
et ETAT-06) parmi les conditionnelles. Le bloc CLE ne nomme pas CLE-01, 02, 05 dans `open`. Les décomptes
(`counts`) sont justes, c'est la prose, seule lue par les lots aval, qui est incohérente ; `check_gate.py` ne la
contrôle pas.
Correction : nommer les obligations par identifiant dans `usable`, `conditional` et `open` de chaque bloc, ôter CLE-01
de `usable`, ajouter ETAT-05 à `open`, et faire vérifier par script que l'union des identifiants nommés égale celle de
`balance.yaml`.

**3. CT-01 : lecture retenue `A` fondée sur une citation mal portée, qui écarte la lecture B posée par Q-02.**
Sources : `gate.yaml` l. 42-52 ; `conflicts.yaml` CT-01 (option B, justification) ; contrat l. 1660-1661 (§11.4,
deux secondes) et l. 2155-2163 (§12.5, onze secondes) ; `OPEN-QUESTIONS.md` Q-02 ; `aud-04/REVIEW-B09-AUD-04.md` P3-4.
Objection : le motif dit que « le §12.5 dit lui-même que les deux secondes sont la valeur d'origine ». « Cette section
nommait à l'origine » (l. 2158-2159) désigne le §12.5 lui-même, pas le §11.4 ; la revue B09 et le registre le disent. Le
§12.5 règle l'espacement de sa propre boucle (réparation sur handshake vieilli) ; le §11.4 décrit la reprise après
échec suivant la pose. Q-02, ouverte et reprise par le gate, demande précisément « si les portées diffèrent ». Le
mode `retenue A` décide que les portées ne diffèrent pas (onze secondes « pour tout espacement ») : c'est trancher
Q-02 en la déclarant ouverte, et sortir l'espacement de deux secondes du modèle de VIE-07 (il est gardé comme « cas négatif
de sensibilité », pas comme boucle). « Seule valeur compatible avec le §4.5 » est inexact : toute valeur au-dessus de
dix secondes l'est. R-G3 (paramètre laissé libre) conduirait à l'option C du registre, non appliquée sans motif.
Correction : passer CT-01 en `variantes [A, B]` (B : deux boucles, chacune avec sa valeur) ou en C, corriger le motif
(auto-référence du §12.5), et dire que Q-02 n'est pas réduite. Confiance : moyenne (environ 65 %) ; A est admissible
d'après le texte, c'est son statut de lecture unique qui ne l'est pas.

**4. Deux affirmations fausses dans le dépôt : DEC-16 « enregistrée » et Q-10 à Q-19 « ouvertes ».**
Sources : `AUD-GATE.md` l. 59 (« Ces règles sont enregistrées comme `DEC-16` au journal ») ; `formal/governance/DECISIONS.md`
(s'arrête à DEC-15) ; `formal/governance/OPEN-QUESTIONS.md` (s'arrête à Q-09) ; `AUD-GATE.md` §4.
Objection : DEC-16 n'existe pas, et l'enregistrement d'une décision exige auteur, relecteur, portée et révision
(`DECISIONS.md` fin de fichier). Q-10 à Q-19 sont « ouvertes » dans `gate.yaml` seulement. Le champ d'écriture de B10 se limite à
`aud-gate/`, l'intégration est donc probablement prévue après revue, mais le livrable l'affirme déjà accomplie. De
plus R-G2 généralise DEC-11 (qui vise « le contrat d'interface le plus permissif ») à toute paire de lectures,
extension à enregistrer comme décision.
Correction : écrire « à enregistrer comme DEC-16 à l'intégration » et « Q-10 à Q-19 à inscrire à
`OPEN-QUESTIONS.md` à l'intégration », ou faire l'intégration avant clôture ; consigner dans DEC-16 l'extension de R-G2
par rapport à DEC-11.

### P2

**5. AUD-09 §1 : « 14 dispositions du corps v4 classées `unclear` » est faux.** `AUD-09.md` l. 49 ; `aud-02/decisions.yaml`
(79 `unclear`, dont 78 dans le corps) ; `AUD-02.md` §9 (« 79 entrées »). Je n'ai trouvé aucune source du chiffre 14 (14
désigne ailleurs des entrées `diverges` ou « sujet confirmé »). Corriger en 79 (78 corps, 1 AM1) ou citer la source.
Cet écart touche le constat 1 : AMB-89 porte sur ces 79.

**6. CT-19 : « le seul chemin écrit vers `static_psk` pour un pair v5 est l'abaissement local du plancher » n'est pas écrit.**
`gate.yaml` l. 94-105 ; `AUD-GATE.md` §2 (point `static_psk`) ; contrat l. 2381 (« sans exception »), l. 2352-2354, l. 2805-2807 ;
`conflicts.yaml` CT-19 (justification : le contrat ne dit pas comment un pair `static_psk` est admis ni comment son plancher
est abaissé ; option A : « chemin Orion à définir »). Aucune ligne du contrat n'écrit l'abaissement du plancher (grep
« abaiss » : aucune occurrence pour le plancher d'un pair). C'est l'option A du registre, une lecture. Remplacer
« écrit » par « seul chemin imaginable » ou « lu dans l'option A ». Le choix du plancher comme paramètre (C) reste bon et la
précondition nommée aussi.

**7. Les lots des décisions s'écartent des lots des options du registre sans le dire, et certains manquent.**
Comparaison par script de `gate.yaml` avec `conflicts.yaml` (union des options retenues). Omissions notables : CT-19 et
CT-44 sans `TAM-08` (« Mode PSK statique ») ni `CMP-02` ; CT-37 sans `TLA-10` (« Release et vieillissement ») alors que
l'observable porte sur `release` ; CT-55 sans `TLA-01` ni `TAM-09` (révocation) ; CT-33 sans `EXP-09` ni la question `Q-01`
de l'option ; CT-01 sans `TLA-05` ; CT-04 sans `TIM-04`, `EXP-03`, `EXP-12`. Ajouts non motivés : `PROP-*` presque partout.
Les titres du registre de tâches rendent les omissions de TAM-08 et TLA-10 les plus gênantes. Corriger ces deux au
minimum, et ajouter une phrase générale sur la règle de choix des lots (par exemple : « les `PROP-*` s'ajoutent, les lots
du registre sont conservés »).

**8. ADV-IMP-04 : statut incohérent avec AUD-06, libellé de portée en retrait de DEC-11, approbation non mentionnée.**
`gate.yaml` l. 316-330 (ADV-IMP-04) et IMP-04 (`limite`) ; `AUD-GATE.md` l. 179-185 et l. 234 ; `implicit.yaml` IMP-04
(`status_reason` : « le statut devient `nécessaire` si AUD-GATE admet cet adversaire dans le catalogue ; sinon l'entrée est
une limite de portée »). (a) L'adversaire est « admis » mais IMP-04 reste une `limite` et n'est pas comptée parmi les
« exigences nécessaires » (§6 : quatre), contrairement à la règle du registre. (b) Si le contre-exemple en `static_psk`
est obtenu sous le contrat permissif, DEC-11 impose « contredite dans le modèle » avec portée ; « se rapporte comme limite de
portée de la revendication » adoucit le libellé et annonce le résultat (« est attendu »). (c) Admettre un profil de
divulgation est un changement de condition de compromission, à approuver par le relecteur du lot (`DEC-13`) : à dire
sous réserve de la relecture de SPEC-ADVERSARY. (d) « les divulgations sont indépendantes » est posé sans source.
Correction : trancher (a) (IMP-04 `nécessaire` avec disposition d'adversaire, ou adversaire « proposé »), reprendre le
libellé DEC-11 pour (b), ajouter la réserve (c). Les passages sur la fraîcheur et l'appartenance (DEC-12) sont, eux, conformes.

**9. Le vocabulaire « conditionnelle / ouverte / utilisable » frôle les verdicts.** `balance.yaml` (`reference_status` par
obligation), `AUD-09.md` §2, `AUD-GATE.md` §8 (colonnes « Conditionnel », « Ouvert »). `ACCEPTANCE-CRITERIA.md` : « il n'existe
pas de quatrième verdict » ; `ARBITRAGE-B01.md` N1 : « conditionnelle n'est pas un verdict », `DEC-11`. Les documents disent
bien « pas un verdict », mais `ouverte` est un verdict de l'échelle et `conditionnelle` est le mot que N1 retire. Un lot aval
qui lit `reference_status: ouverte` sur `ETAT-03` peut le prendre pour le verdict de l'obligation. Renommer (par exemple
`reserve-bloquante`, `reserve`, `sans-reserve`) ou préfixer systématiquement `referentiel_`.

**10. CT-33 : première lecture instruite contraire à R-G2.** `gate.yaml` l. 144-156. R-G2 : la lecture la plus permissive
pour l'adversaire ou le backend passe d'abord. Pour CT-33, la lecture B (réparation après redémarrage non satisfaisable) est la
plus défavorable au protocole ; le gate met A d'abord sans le justifier, alors que pour CT-37 et CT-55 il applique R-G2.
Mettre B d'abord ou motiver l'exception.

**11. CT-41 : le gate renvoie à AUD-09 pour la liste des limites sans levée, qui n'est pas complète.** `gate.yaml` l. 183-
198 (« listées par AUD-09 ») ; `AUD-09.md` §3.7 ; `AUD-04.md` l. 1057 (6 limites sur 13 nomment ce qui les lèverait). Sept
limites ne le font pas ; AUD-09 §3.7 n'en nomme que trois. Soit lister les sept (clauses C-21-xx), soit retirer l'engagement.

**12. Risque de circularité sur IMP-05 et IMP-09 (R-G6, « absence de circularité »).** `gate.yaml` l. 341 et 344 ;
`implicit.yaml` IMP-05, IMP-09. IMP-05 est « prouvée dans le modèle » : la non-interférence entre pairs est une condition sur
l'écriture du backend ; un modèle qui écrit un pair à la fois la garantit par construction. Le gate ne demande pas, comme pour
IMP-01 et IMP-14, que son retrait donne un contre-exemple. IMP-09 (le PSK qui change reste couvert par l'analyse de sécurité de
WireGuard) est envoyée à `SPEC-HYPOTHESES` avec la note « portée par CMP-03 » : c'est la conclusion de la composition de CLE-02
(AMB-41 L2, ouverte sans spécialiste). La note doit dire que l'hypothèse nommée ne décharge pas CLE-02 et reste importée avec
sa réserve. Corriger les notes ; pour IMP-05, ajouter la clause d'interface et la mutation de retrait.

### P3

**13. Trous des contrôles mécaniques** (voir tableau de mutations) : lots vides, `variantes` à une option, renvois et groupes
de divergences supprimés, prose des blocs, Markdown. Ajouter au moins : lots non vides hors `sans-effet`, présence de REN-26 et
REN-27, union des identifiants de bloc égale à `balance.yaml`.

**14. CT-52 et CT-04.** CT-52 (`gate.yaml` l. 208) retient en lecture unique que les contrôles FIPS sont « de forme » ; le
relecteur B09 (`REVIEW-B09-AUD-04.md` P3-2) notait que « cette lecture est elle-même la question ». La réserve de vocabulaire est
notée, mais `variantes [A, B]` serait plus sûr. CT-04 (l. 63) invoque la date (« postérieure au préambule ») alors que R-G4 refuse
de trancher par la date seule ; la spécificité est le vrai motif, à écrire.

**15. CT-55 : « ce que lit AUD-08 (D-17) ».** `gate.yaml` l. 217-228 ; `AUD-08-gateway.md` D-17 est `ambigu` et dit que l'ordre « n'est
pas démontrable (chemin partiellement lu) ». Écrire « compatible avec D-17 ».

**16. CT-37 : « `500` n'est atteignable que sur le chemin de retrait effectif ».** `gate.yaml` l. 165-175. C'est la prémisse de la
lecture B du registre, non un fait ; le registre signale que « transition interne échouée » peut couvrir des échecs indépendants de l'état.
Écrire « est supposé atteignable seulement ». La première lecture B est correcte au regard de R-G2 et de DEC-11.

**17. Destinations incomplètes.** IMP-13 (`gate.yaml` l. 348) : `PROP-ETAT` seul, alors que le registre cite `SPEC-STATE`, `TLA-06`,
`TLA-07`, `TLA-08` et que « le modèle doit représenter explicitement les écrivains ». IMP-01 et IMP-02 : la note ne mentionne pas
l'héritage de H-ETAT03 par `TLA-04`, `TIM-06`, `CMP-05` (DEC-12).

**18. AUD-09, P-08 : citations mélangées.** `AUD-09.md` P-08 cite C-07.5-07 à -10 (adresse du `release` côté Orion : pas de DNS, pas de
repli, démontage) pour une proposition sur les comparaisons de la gateway (C-07.5-14, -17, -44). À scinder ou à reformuler.
Confiance faible : je n'ai pas relu le contrat à ces lignes, seulement l'index `clauses-*.yaml`.

**19. AMB-41 : lecture « permissive » L2 non instruisible.** `gate.yaml` l. 288-300. L2 (trafic capturé, argument de composition)
est désignée « permissive, instruite d'abord » mais le même motif la déclare ouverte sans relecteur spécialisé (DEC-13) ; la lecture
effectivement instruite est L1. Le dire. La grille par objet et par mode (B01 N7) est correctement reprise.

**20. Règle de `reference_status` : défendable, avec deux réserves.** `build_balance.py` l. 70-81 correspond à la règle décrite
(AUD-09 §2 et `balance.yaml`). Réserves : (a) la contradiction est rattachée à une obligation par l'union des conséquences de toutes
les options, y compris les non retenues par le gate ; (b) le statut n'est pas recalculé après arbitrage, et une contradiction
réelle (CT-21) donne le même statut qu'un verdict AUD-03 « à préciser ». Le seul « utilisable » (ENR-07) montre la sévérité : AUD-09
le dit. Acceptable si le constat 9 est traité.

## 4. Contrôles de règles

- Aucun verdict rendu sur une obligation : tenu (en-têtes `verdict: ouverte`, « Aucune obligation n'est instruite »). Réserve de
  vocabulaire au constat 9, et de libellé aux constats 8 et 16.
- Aucune source normative modifiée : tenu (diff `docs/` vide, HEAD ne touche que six fichiers sous `aud-09/` et `aud-gate/`).
- DEC-11 : « contredite dans le modèle » repris (CT-37, AMB-03) ; composante Cible ouverte (bloc OBS) ; réserve au constat 8(b).
- DEC-12 : H-ETAT03 non équivalente, jamais déchargée sans mesure sur cible, retrait donnant le contre-exemple (IMP-01, AMB-01) ;
  fraîcheur et appartenance séparées ; pas d'appartenance par égalité de PSK en `static_psk` : tenus. Héritage par TLA-04, TIM-06,
  CMP-05 non rappelé (constat 17).
- DEC-13 : revue spécialisée de composition laissée ouverte (CLE, IMP-09, AMB-41) ; approbation d'un changement de condition de
  compromission non mentionnée (constat 8c).
- « Une hypothèse ne peut pas imposer le résultat recherché » : bien appliqué à IMP-13 (refus d'en faire une hypothèse parce qu'elle
  imposerait ETAT-09, raison confirmée par le texte de l'exigence), IMP-14, IMP-30, IMP-36 ; risque aux constats 12 et 19.

## 5. Résultats sur l'échantillon de fond

Lectures retenues admissibles d'après le texte : CT-04, 12, 18, 21, 22, 26, 27, 36, 37, 42, 44, 55 ; AMB-01, 02, 03, 30. Pour
CT-44, `retenue A` est solide : le contrat dit lui-même l. 1393 « La v5 remplace l'empreinte par un engagement lié à la transaction »
(le motif ne cite pas cette ligne ; il cite R3 et R4). Pour AMB-01 à 03, la répartition permissive, référent et implémentation est
cohérente avec les lectures du registre et AUD-08 (D-01, D-03, D-21, D-33, D-34 relus). Lectures écartées à tort : aucune retrouvée
au sens strict ; réserves aux constats 1, 3 et 14 (lecture écartée sans visibilité). Population, quantificateur ou observable changé
sans le dire : constat 1 (population des exigences) et constat 3 (portée de l'espacement). Disposition d'IMP-01, 13, 14 : conforme
au registre, sous les corrections des constats 12 et 17.

Propositions P-xx vérifiées (clauses, K, L, IMP, D existent et disent ce qui est rapporté) : P-01, 02, 04, 05, 06, 09, 10, 11, 12,
13, 17, 18, 19, 20, 22, 24 ; P-03 et P-07 partiellement. Exclusions de §4 : aucune abusive ; la frontière `classic` est
correctement reclassée en lacune (P-10). Lacune importante absente : les 79 dispositions `unclear` de l'ADR (AMB-89) ne figurent
pas parmi les lacunes d'AUD-09 §3 (constats 1 et 5).

## 6. Ce que les contrôles mécaniques ne couvrent pas

Le contenu et la justesse des décisions ; la prose des blocs, des « points saillants » et des conséquences d'AUD-GATE.md ; la
cohérence entre `gate.yaml` et le Markdown ; la justification des lots choisis ; l'existence de lots non vides ; les citations
de clauses dans les motifs (le script n'ouvre jamais le contrat) ; les chiffres d'AUD-09.md hors table des blocs et liste des 12
(vérifiés ici à la main ou par script ponctuel) ; la fidélité des « réserves ouvertes » d'AUD-09 §1.

## 7. Ce que je n'ai pas relu

Les 96 ambiguïtés non bloquantes (hors AMB-89 et AMB-99, lues pour le constat 1) ; les 38 contradictions apparentes ;
les entrées IMP non citées plus haut ; les revues B05 à B09 en entier (grep ciblé seulement, dont le chiffre « 14 ») ; les réserves
d'AUD-09 §1 pour AUD-03, AUD-04, AUD-05, AUD-07, AUD-08 (non revérifiées) ; ROTATION-CERTIFICATS.md ; le Rust ; les propositions
P-14, P-15, P-16, P-21, P-23 ; les textes de AUD-07 et AUD-08 au-delà des entrées D-xx, G-A15, N-A05, ND-07, ND-16 et E-04 à E-06
consultées. Aucun outil de preuve, aucun build, aucun accès réseau. Aucun blocage rencontré.

## Seconde passe

Fusion de `formal-v5/b10` dans la branche de revue (commit de fusion 3416cccf, corrections c6ccb517). Les sorties ci-dessous
sont celles du rejeu.

```text
$ python3 formal/specification/audit/aud-09/build_balance.py --check
balance.yaml up to date                                  (code 0)
$ python3 formal/specification/audit/aud-gate/check_gate.py   (code 0)
contradictions decided: 20 {'retenue': 7, 'sans-effet': 2, 'variantes': 11}
blocking ambiguities decided: 5; addressed to the gate: 2
questions opened: 10
implicit dispositions: 33 {'hypothese': 9, 'ifc': 12, 'limite': 2, 'propriete': 5, 'question': 1, 'variante': 4}
rust divergence groups: 12; blocks: 9
errors: 0
```

Mutations rejouées sur une copie hors dépôt : lots vidés (détecté, « no lot named » et lots du registre perdus) ; lot du registre
retiré (CT-19 sans TAM-08, détecté) ; REN-27 supprimé (détecté) ; obligation déplacée d'un niveau de réserve dans un bloc
(CLE-01, détecté, y compris la ligne du tableau Markdown) ; disposition d'IMP-13 changée (détecté par la comparaison avec
AUD-GATE.md) ; ligne de tableau de CT-19 modifiée dans le Markdown (détecté) ; AMB-89 avec une lecture non placée (détecté).
Non rejoué : suppression d'un groupe entier de `rust_divergences`. Toujours non détecté : mode `variantes` avec une seule
lecture (CT-22, 36, 56 ; la valeur C y désigne « explorer les deux comportements », ce qui est admissible mais non contrôlé).

| # | État | Motif |
| --- | --- | --- |
| 1 | levé | AMB-89 (L1, L2 et L3 visibles) et AMB-99 (L3) décidées dans `gate_ambiguities`, `check_gate.py` contrôle la liste et la partition des lectures ; lacune des 79 dispositions déclarée en AUD-09 §3.2 ; « 94 autres » exact. Réserve en N1. |
| 2 | levé | blocs par identifiants (`reserve_bloquante`, `reserve`, `sans_reserve`), égalité contrôlée avec `balance.yaml` ; CLE-01 et ETAT-05 corrigées. |
| 3 | levé | CT-01 en `variantes [A, B]`, auto-référence du §12.5 corrigée, Q-02 dite non réduite ; la formule « seule valeur compatible » est retirée. |
| 4 | levé | DEC-16 et Q-10 à Q-19 formulées « à l'intégration du batch » ; l'extension de DEC-11 par R-G2 et la fonction de R-G4 sont écrites. À tenir : l'intégration doit effectivement avoir lieu. |
| 5 | levé | AUD-09 §1 : 79 dont 78 dans le corps. |
| 6 | levé | CT-19 : « le contrat ne dit ni comment un pair `static_psk` est admis ni comment son plancher est abaissé ». |
| 7 | levé | lots du registre conservés, contrôlé par script (mutation sur TAM-08 détectée) ; TAM-08, CMP-02, TLA-10, TLA-01 présents. |
| 8 | levé | ADV-IMP-04 « proposé », IMP-04 `limite` tant que non admis et `nécessaire` s'il l'est, libellé DEC-11, approbation DEC-13 mentionnée. L'affirmation « les divulgations sont indépendantes » est retirée. |
| 9 | levé | `referentiel_reserve` : bloquante, non-bloquante, aucune ; « ce n'est pas un verdict » écrit en AUD-09 §2. |
| 10 | levé | CT-33 `[B, A]`, B d'abord, motif R-G2. |
| 11 | levé | CT-41 et AUD-09 §3.7 : sept limites, trois nommées, les quatre autres renvoyées à l'index AUD-01. L'engagement de les lister est retiré. |
| 12 | levé | notes d'IMP-05 (clause d'interface, retrait donnant un contre-exemple) et d'IMP-09 (ne décharge pas CLE-02). |
| 13 | levé en partie | lots non vides, lots du registre, REN-26 et REN-27, blocs et tableaux du Markdown sont contrôlés ; restent non contrôlés les modes `variantes` à une lecture et la suppression d'un groupe de divergences (non rejoué). |
| 14 | levé | CT-52 en `variantes [A, B]` ; motif de CT-04 par la spécificité, plus par la date. |
| 15 | levé | « compatible avec AUD-08 D-17 (ordre non démontrable par lecture) ». |
| 16 | levé | CT-37 : « supposé atteignable seulement », prémisse de lecture dite. |
| 17 | levé | IMP-13 vers SPEC-STATE et TLA-06 ; héritage de H-ETAT03 par TLA-04, TIM-06, CMP-05 dans la note d'IMP-01. |
| 18 | levé | P-08 reformulée côté gateway, clauses Orion renvoyées à part. |
| 19 | levé | AMB-41 : L2 dite non instruisible, L1 instruite d'abord. |
| 20 | levé | les deux réserves (union des options, pas de recalcul après arbitrage) sont écrites en AUD-09 §2 et dans `balance.yaml`. |

### Constats nouveaux

**N1 (P2). AMB-89 : le choix de L1 est la lecture la moins protectrice et son approbation n'a pas de titulaire.**
`gate.yaml` (`gate_ambiguities`, AMB-89), `AUD-GATE.md` §3 (sous-section « Ambiguïtés adressées au jalon »), `ambiguities.yaml` AMB-89
(`fail_closed_reading`: L2). La décision est maintenant visible et motivée, mais elle est « soumise à l'approbation du relecteur
(DEC-13) » sans dire lequel. Ce n'est pas moi : je relis B10 et je ne lève pas cette objection d'adoption, qui change la
population des exigences. Correction attendue : nommer le lot dont le relecteur approuve (SPEC-HYPOTHESES, B12, ou PROP-GATE) et
inscrire cette condition au point de reprise B10. Confiance : élevée.

**N2 (P3). Contrôle des modes.** Trois CT restent en `variantes` avec une seule lecture (CT-22, 36, 56) et rien ne l'impose :
soit imposer au moins deux lectures ou la valeur C seule, soit écrire dans `gate.yaml` que C vaut « deux affectations ».

**N3 (P3). Obligation d'intégration.** DEC-16, Q-10 à Q-19 et la condition de N1 sont formulées au futur ; aucun contrôle ne
vérifie leur inscription. À reprendre à la clôture du batch.

Régressions cherchées et non trouvées : cohérence entre `gate.yaml`, AUD-GATE.md et AUD-09.md (tableaux comparés par le script,
décomptes de réserve, « 94 autres », sept limites) ; aucun résidu de « conditionnelle », « utilisable » ou « admis » comme statut
d'obligation dans AUD-GATE.md ; aucune formulation de verdict ajoutée.

### Verdict final

**Accepté avec réserves.** Aucun P0 ni P1 ouvert. Réserves : N1 (approbation de L1 pour AMB-89, à porter par un relecteur
nommé), N2 et N3, constat 13 partiel. Ce que je n'ai pas relu reste celui du premier passage ; les corrections ont été lues par
`git diff` complet de `gate.yaml`, `check_gate.py` (contrôles), `build_balance.py` et des passages modifiés d'AUD-09.md et AUD-GATE.md,
non du tableau de blocs d'AUD-GATE.md ligne à ligne (contrôlé par le script).
