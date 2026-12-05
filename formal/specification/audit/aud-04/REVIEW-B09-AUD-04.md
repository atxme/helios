---
task: AUD-04
batch: B09
repo_sha: 6273c9db7175fc8ab3219c501097e4b7b887abf2   # remise corrigée du producteur (second tour) ; premier tour à d74840468b93122ef7e1047b115b2b47071bb2bf ; sources normatives lues à fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: AGENTS.md
    git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328
  - path: formal/AGENTS.md
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/specification/audit/aud-04/AUD-04.md
    git_blob_or_sha256: 91d2b99998f6afeca9a01843331f01dae3be70b3   # 6273c9db (76b123ff au premier tour)
  - path: formal/specification/audit/aud-04/conflicts.yaml
    git_blob_or_sha256: 94054e002a946748de42767f1285fec05076e031   # 6273c9db (89a75e70 au premier tour)
  - path: formal/specification/audit/aud-04/check_conflicts.py
    git_blob_or_sha256: 6fbf9afb85b1e1f479299ec1ab66969f01502e1b   # 6273c9db (7f50dde0 au premier tour)
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2
  - path: docs/specification/ROTATION-CERTIFICATS.md
    git_blob_or_sha256: e14b521aff0cf643fcbfed761ee5e884072e2627
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/specification/audit/aud-01/README.md
    git_blob_or_sha256: 005867d9eef00f448f9930106291fb420f7d7bec
  - path: formal/specification/audit/aud-01/README-11-15.md
    git_blob_or_sha256: 5971e0154a022081a7ae97fcbfa9895da2fdba9d
  - path: formal/specification/audit/aud-01/README-16-22.md
    git_blob_or_sha256: a101c852117d8b979a7ee60fe3f9ac040009552d
  - path: formal/specification/audit/aud-05/AUD-05.md
    git_blob_or_sha256: 9e4002daa957439309cd4e858a8b971a3e4cb95a   # 818f9004, lu pour les renvois
  - path: formal/specification/audit/aud-06/AUD-06.md
    git_blob_or_sha256: 8896d2845ef087f196928db78f95528f54862eac   # 73849a05, survol seulement
  - path: formal/TASK-REGISTRY.yaml
    git_blob_or_sha256: d250e4075e28bac6bcf19a3e8ea9569fb86a08ea
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-04/check_conflicts.py   # lancé depuis la racine du worktree ; le reste de la revue est une lecture
bounds: >-
  Lecture seule, aucun build, aucun outil de preuve. Graines : 20261206 (24 clauses normatives du contrat, tirage dans les clauses `must`, `must-not`, `may` de l'index triées par identifiant), 20261207 (14 entrées « apparente » sur 36), 20261208 (17 points du triage : 6 écartés, 5 renvois, 6 contradictions).
verdict: ouverte
limits: >-
  Revue par lecture. Les entrées `apparente` et `incertaine` ont été relues sur un échantillon, pas toutes. ROTATION-CERTIFICATS.md (4440 lignes) n'a été lue que sur environ 30 % de son étendue, le corps de l'ADR-005 (l. 31-747) seulement par l'index AUD-02 et par recherche ciblée. Ni le Rust, ni TESTING.md, ni les autres ADR, ni les modèles formels n'ont été lus. L'absence d'une contradiction signalée ci-dessous dans une zone non lue ne prouve rien.
reviewer: relecteur indépendant du lot AUD-04 (agent distinct du producteur)
artifacts: n/a (aucun artefact hors Git)
---

# Revue indépendante du lot AUD-04 (B09) : registre des contradictions normatives

## 0. Avis global

**Accepté sous corrections.**

- Aucun constat P0 : le registre n'est pas invalidé. Le script se rejoue à l'identique, les citations que j'ai rouvertes sont exactes, les neuf entrées `réelle` portent toutes une vraie tension, aucune entrée `apparente` relue n'est une contradiction réelle rangée à tort, et le cadre (pas d'arbitrage, pas de correction normative présentée comme acquise) est respecté.
- Deux constats P1 : un point des 138 est mal trié et couvre une tension qui manque au registre (B03-05, couple `rejected` / `internal`) ; le décompte des entrées « nouvelles » (5) est faux, il est de 2 d'après les champs `origin` du producteur.
- Cinq constats P2 et quatre P3.
- Le producteur déclare lui-même avoir lu moins de 10 % de ROTATION-CERTIFICATS.md. Ma recherche indépendante y a trouvé une contradiction manquante (leaf gateway auto-signée) et une dans l'index du contrat (code public, constat P1-1). La couverture de ROTATION par le registre reste donc faible, et le §9 du producteur le dit à bon droit.

## 1. Reproduction et portée du script

`python3 formal/specification/audit/aud-04/check_conflicts.py`, lancé depuis la racine du worktree à `d7484046` : code de sortie 0, 0 erreur. La sortie est identique à celle reproduite au §10 de `AUD-04.md` : 54 entrées, 187 énoncés, 22 renvois, statuts `apparente` 36, `incertaine` 9, `réelle` 9, types 13/10/9/9/9/4, 5 « nouvelles », triage 138 (63 contradiction, 44 renvoi AUD-05, 15 renvoi AUD-06, 16 écartées).

J'ai aussi rejoué le contrôle de l'en-tête : les 28 `git_blob_or_sha256` de `AUD-04.md` sont les blobs de `d87d03dc` (0 écart), et `git diff --stat fced071d d87d03dc -- docs` est vide.

**Ce que le script garantit.** Chaque citation est une sous-chaîne d'une seule ligne dans les bornes données, à la baseline. Chaque clause du contrat existe dans l'index et recouvre les lignes citées. Chaque décision AUD-02, ancre AUD-07 et obligation citée existe. Obligations, questions et lots des options existent dans les registres. Les 138 points sont présents une fois chacun, dans l'ordre. Les décomptes de `AUD-04.md` sont ceux du YAML. Aucun marqueur interdit.

**Ce qu'il laisse passer.**

- Que la citation soutienne ce qu'on lui fait dire, et que deux énoncés portent sur le même objet (une citation de 12 caractères suffit).
- La justesse des statuts et la cohérence entre entrées traitant d'une même règle (voir P2-1).
- La pertinence des obligations et des lots listés : seule leur existence est testée.
- La distinction réelle des options : 5 entrées (CT-10, CT-27, CT-37, CT-40, CT-46) ont des options aux conséquences strictement identiques (P2-5).
- La justesse du rattachement d'un point du triage à une entrée `CT-nn` (seule l'existence de la référence est testée) : c'est ce qui laisse passer P1-1.
- La cohérence entre `is_new` et `origin` (voir P1-2).
- La complétude de la recherche.

Le producteur le dit pour les statuts et la complétude (§7, §9). Il ne dit pas que le rattachement du triage et la cohérence `is_new` / `origin` ne sont pas contrôlés.

## 2. Constats

### P1-1 · Le point B03-05 est mal rattaché ; la tension qu'il porte n'est dans aucune entrée

**Preuve.** `README.md` d'AUD-01, §4 point 5 : « Périmètre de `rejected` : "tout refus avant installation du slot" (C-05.3-04, l. 857) face à `internal` "après authentification, à l'installation du slot ou après" (l. 858) ; la liste de causes de `rejected` (C-05.3-06) n'inclut pas les dépassements de budget de débit ni les refus de 4.5. Les dépassements de limites (C-04.5-05, -06, -07) n'ont pas de code nommé. »

`conflicts.yaml` : `B03-05` → `contradiction`, refs `['CT-36']`. CT-36 traite `protocol` contre `rejected` pour version, encodage et forme, qui est le point 4 de B03 (rattaché à CT-36 et RN-20). Aucun énoncé de CT-36 ne porte sur `internal`. Un recoupement mécanique des identifiants de clause cités par chaque point `contradiction` et par ses entrées ne laisse que trois non-recoupements ; seul B03-05 est une vraie erreur (B03-29 et B04a-31 sont corrects).

Le texte source porte pourtant une tension :

- §5.3, l. 857-858 : `rejected` = « tout refus **avant** installation du slot », `internal` = « à l'installation du slot ou après ».
- §11.3, l. 1637-1646 : plusieurs causes de refus surviennent après la pose du candidat (étape 6) : « la signature de confirmation échoue », « la transaction ou le challenge est invalide ».
- §20.1, l. 2892-2893 : « chaque cause de refus produit exactement `rejected` sur le fil ».
- l. 2295 : « Une erreur de pose refuse la négociation avec `internal` ».

Pour un refus de la confirmation survenant après l'installation, §5.3 dit `internal` (ou ne dit rien) et §20.1 dit `rejected`. Les dépassements de limite du §4.5 n'ont aucun code nommé.

**Correction attendue.**

- Ajouter une entrée, que je propose en `incertaine` : type `valeur divergente` ou `condition`, poids moyenne, obligations OBS-01, OBS-02 et ETAT-05, avec les énoncés ci-dessus. Ce qui permettrait de trancher : une phrase donnant le code d'un refus de confirmation post-installation, ou la définition de « refus » en §20.1.
- Rattacher B03-05 à cette entrée.
- Renvoyer à AUD-06 le code des dépassements de limite : aucune ligne des renvois RN ne le couvre.
- Recompter : contradiction 63 inchangé, la référence de B03-05 change.

**Vérifié.** Lecture des lignes 850-880, 1636-1651, 2290-2296 et 2890-2894 du contrat à `fced071d`, du point 5 du README, et recoupement mécanique des 63 points `contradiction`. Non vérifié : si le Rust nomme un code pour ces cas (hors périmètre).

### P1-2 · Le décompte « 5 entrées nouvelles » est faux

**Preuve.** `AUD-04.md` §0 : « 5 sont nouvelles par rapport aux lots antérieurs (AUD-01, AUD-02, AUD-03, AUD-07, `OPEN-QUESTIONS.md`) » ; §1 point 4 : la recherche active « a produit cinq entrées nouvelles (CT-26, CT-27, CT-28, CT-33, CT-34) » ; §6 : « apparentes nouvelles 2, incertaines nouvelles 3, réelles nouvelles 0 ». Or les champs `origin` du YAML disent :

- CT-26 : « AUD-01 README-16-22 §4 pt 26 ; AUD-07 (G-A15, N-A) ». Le point 26 pose déjà la question : « entre le redémarrage de l'étape 5 et l'étape 7, la gateway accepte-t-elle deux CA ? ».
- CT-27 : « AUD-07 §7 E-17 (nature "contradiction") ». E-17 oppose déjà « Astra planifie ce redémarrage » à « rien ne redémarre le démon ».
- CT-28 : « AUD-03 L-07 et §3 ; AUD-07 E-06 ».

Les trois sont des reprises d'un point déjà signalé, mises en regard du contrat. Seules CT-33 et CT-34 sont nouvelles. De plus, E-17 qualifie la tension de « contradiction » alors que CT-27 la range `incertaine` : le choix est défendable (marques N, I, L d'AUD-07) mais devrait être dit.

**Correction attendue.** `is_new: false` pour CT-26, CT-27 et CT-28, et décompte à 2 (CT-33 `incertaine`, CT-34 `apparente`) dans §0, §1 point 4 et §6 ; le script n'a rien à changer, il compte `is_new`. Les ventilations de §6 deviennent : apparentes nouvelles 1, incertaines nouvelles 1, réelles nouvelles 0. L'énoncé « la recherche active a produit cinq entrées » doit devenir « deux entrées nouvelles et trois mises en regard avec le contrat ». Ajouter la mention de l'écart de qualification pour CT-27.

**Vérifié.** Lecture des `origin` de CT-26 à CT-28, CT-33 et CT-34, `AUD-07.md` l. 185 et 246, `README-16-22.md` point 26.

### P2-1 · Statuts incohérents entre CT-44 et CT-45 pour la même règle

**Preuve.** L'ADR §6 (l. 953-958) : « Restent en vigueur, tels que décrits dans le corps de l'ADR : le second port UDP et son rôle, les deux modes v5 choisis par le client […], ML-KEM-1024 et HKDF-SHA-512 avec leur justification de paramètres […] ». CT-44 (`static_psk` : engagement HMAC contre « comparaison d'empreinte », corps ADR l. 136) est rangée `incertaine` : la portée de la phrase (sujet ou mécanisme) n'est pas tranchée. CT-45 (`info` HKDF : clés WireGuard préfixées de leur longueur, ADR l. 219-220, contre `K_O:32` sans préfixe, contrat l. 1475-1481) est rangée `apparente` : « la disposition du corps v4 n'est pas en vigueur […] l'amendement du 6 août ne la nomme pas ». C'est la même phrase de l'ADR, lue en sens opposé selon l'entrée. Si la règle R3 d'AUD-02 (« la valeur filaire vient du contrat ») suffit pour CT-45, elle suffit aussi pour CT-44 (l'engagement est une valeur filaire). Si la portée est douteuse, CT-45 est `incertaine`.

**Correction attendue.** Aligner les deux statuts, ou expliciter pourquoi « avec leur justification de paramètres » exclut la disposition de CT-45 et pas celle de CT-44. Effet : un statut sur 54, `apparente` 36 ou 35, `incertaine` 9 ou 10. Je n'ai pas qualifié moi-même le statut correct : c'est un arbitrage de lecture.

**Vérifié.** Lecture de l'ADR l. 950-958, 216-222, du contrat l. 1475-1481, et des deux entrées.

### P2-2 · Quatre entrées `réelle` portent une lecture de dissolution plausible

La formule du producteur (« aucune lecture raisonnable ne permet de satisfaire ensemble les énoncés ») est trop forte pour ces quatre. L'effet est un surclassement, donc moins dangereux que l'inverse, mais il fausse le décompte 9 réelles.

- **CT-05** (« aucun chiffre d'interruption ne doit être cité » face à « typiquement moins d'une seconde »). Le §12.3 écrit lui-même, l. 2004-2006 : « Tout ce qui précède est un raisonnement sur le comportement de WireGuard, pas une mesure. Il reste **conditionnel** ». Le chiffre est présenté comme attente conditionnelle, et l'interdit du §21 (l. 3070-3071) vise la communication d'un chiffre mesuré. Lecture raisonnable : `apparente`. Le producteur la note pourtant faible.
- **CT-22** (point 4 du §15.3 face à l'amendement du 23 octobre). L'amendement dit, l. 131, « Choix d'implémentation que ce texte ne fixait pas » : une implémentation plus stricte que la norme, qui admet sans confirmation. Le §15.3 (l. 2592-2594) ne dit pas « doit appliquer sans confirmation » mais « est appliquée sans nouvelle confirmation ». Contradiction réelle sur le texte, mais l'amendement se présente comme précision d'implémentation : `incertaine` serait plus fidèle (ce qui permettrait de trancher : le statut normatif d'un amendement d'implémentation).
- **CT-40** (« trois » contre quatre décisions renversées). L'ADR dit « renversent **ou restreignent** » (l. 756-758) ; l'écart de compte peut venir de ce que le contrat ne compte que les renversements. Poids faible, effet nul sur un modèle ; `apparente` ou `incertaine`.
- **CT-21** (admission par API dans le tunnel ou par ligne `heliosd peer add`). Les deux amendements décrivent deux branches distinctes, toutes deux « non fusionnées » (l. 113-114 : `feat/f14-orion-seul-client` ; l. 119-120 : `feat/v5-enrolement`), dont la première est plus récente (27 contre 23 octobre) et nomme l'ancienne CLI comme « retirée ». Une lecture par branche existe. La tension subsiste sur le texte (le §15.2 garde la ligne imprimée), donc `réelle` reste défendable, mais « aucune lecture raisonnable » est excessif. À qualifier.

**Correction attendue.** Reclasser CT-05 en `apparente`, CT-22 et CT-40 en `apparente` ou `incertaine`, noter pour CT-21 la lecture par branche dans `justification`, ou garder `réelle` avec la lecture réfutée par écrit. Les décomptes (9 réelles) changent en conséquence.

**Vérifié.** Lecture des lignes 106-155 et 2585-2596 (contrat), 1998-2012, 3060-3072 (§12.3, §21), ADR l. 750-758.

### P2-3 · Triage : six points écartés qui devraient être des renvois ou des rattachements

- **B04b-30** : disposition `écartée`, note « renvoi AUD-05 ». La note et la disposition se contredisent ; la valeur `0` dans deux conteneurs (message filaire refusé, `mode_id` de coffre lu comme `ml_kem`) est un renvoi : B04b-59 est écartée avec la même note et appelle la même correction.
- **B03-18** : `écartée` « aucune tension entre deux énoncés », mais la référence est `CT-54`, qui s'appuie sur ce fait. Disposition et référence se contredisent ; B03-18 doit être `contradiction` rattachée à CT-54, ou CT-54 ne doit pas citer ce point.
- **B04b-53 et B04b-56** : écartées « sans effet normatif » pour l'incohérence des dates (note du 9 août 2026 face à des amendements d'octobre et novembre ; amendement du 27 octobre citant un retrait du 15 novembre). Or le producteur dit lui-même (§1) que le contrat n'a pas de règle de récence, et les dates sont l'argument de préséance de CT-04 (décision du 24 octobre), CT-07 et CT-22. L'incohérence de datation touche la préséance : c'est un renvoi AUD-05, pas un rejet.

Ajouter B04a-09 (acteur de la fermeture QUIC), écartée au motif qu'« aucune phrase n'exclut l'un des deux » : l'acteur de l'étape 8 du §11.2 n'est pas nommé (l. 1599) alors que le §12.1 (l. 1745) nomme Orion ; ce motif dissout par une lecture, il relève d'un renvoi.

**Correction attendue.** Reclasser les six points (B04a-09, B04b-30, B04b-53, B04b-56 et B04b-59 en renvois AUD-05, B03-18 en contradiction rattachée à CT-54), et mettre à jour §0, §4, §5 et les décomptes : écartées 16 → 10, renvois AUD-05 44 → 49, contradiction 63 → 64.

**Vérifié.** Lecture de ces points dans les README et de leurs lignes citées ; les 11 autres points tirés (graine 20261208) tiennent, voir §4.

### P2-4 · Incohérences internes de `AUD-04.md`

- §7 : « Les neuf [réelles] ont été rouvertes… CT-12 a été rétrogradée… Les huit autres sont maintenues. » Il y a donc eu dix réelles avant la rétrogradation, ou neuf après. Le texte doit dire laquelle.
- §6, tableau des thèmes : deux lignes « comportement sur erreur et codes de rejet » (8) et « comportement sur erreur » (3). Le total (54) est juste, le libellé est dupliqué.
- §4 : les renvois sautent de RN-14 à RN-20 sans RN-15 à RN-19.
- Les décomptes de renvois du §5 (44 + 15) ne se rattachent qu'à 22 lignes RN ; le §4 le dit (« le §5 renvoie point par point ») mais aucun contrôle ne le vérifie.

### P2-5 · Options sans conséquences distinctes

Les entrées CT-10, CT-27, CT-37, CT-40 et CT-46 présentent deux options (ou plus) dont les listes d'obligations, de questions et de lots sont identiques. Les options sont distinctes dans leur texte, mais le lecteur ne voit pas ce qui change pour la modélisation. Le critère « conséquences sur les obligations et les lots plausibles » n'est satisfait que formellement. À corriger en précisant la conséquence qui diffère, ou en écrivant que l'arbitrage est sans effet sur les obligations pour CT-40 (le producteur le dit pour CT-40 et pas pour les autres). Les lots cités que j'ai recoupés dans `formal/TASK-REGISTRY.yaml` (TIM-02, TIM-04, TIM-05, TIM-08, TLA-09, TLA-12, EXP-03, EXP-12, RUST-02) existent et correspondent au thème.

### P3 · Remarques

- **P3-1 · CT-36.** Le statut `réelle` est juste pour la version, mais le §5.3 vise aussi « trame, encodage » : un type de message historique est une erreur `protocol` (l. 842), ce qui montre que `protocol` s'applique après mTLS. L'entrée gagnerait à restreindre la contradiction à la version et aux formes de la requête, et à citer l. 842. RN-07 (AUD-05) dit que la portée de « avant toute authentification » « commande la lecture de CT-36 » : le producteur devrait expliquer pourquoi `réelle` survit à cette dépendance (son argument en deux branches la couvre, mais il est dans `justification`, pas dans RN-07).
- **P3-2 · CT-52.** La lecture « les contrôles FIPS sont des contrôles de forme, pas de la cryptographie » est elle-même la question. `incertaine` ou renvoi AUD-05, poids faible.
- **P3-3 · CT-28.** La lecture (la révocation signée ne remplace pas `peer remove`) est soutenue, mais le texte de ROTATION §0.11 (l. 473) fait retirer l'admission par `POST /api/peers/revoke` depuis Orion. L'entrée devrait citer cette ligne : le canal (API ou ligne de commande) est le véritable point de comparaison avec la ligne « `helios peer remove` » du §12.2 (l. 1826).
- **P3-4 · CT-01.** `réelle` confirmée. L'énoncé du §12.5 « que cette section nommait à l'origine » (l. 2158-2159) désigne le §12.5 lui-même, pas le §11.4 ; la justification de CT-01 l'indique correctement. Une mention explicite que le §11.4 n'a pas été aligné suffirait.

## 3. Contradictions manquantes trouvées

La recherche est partie des textes, pas du registre. Trois ont été retenues.

**M-1 (P1-1) · Code public d'un refus après installation.** Voir P1-1. Entrée `incertaine` proposée, types `valeur divergente` ou `condition`. Citations : contrat l. 857-858, 1637-1646, 2295, 2892-2893. Options possibles, non arbitrées : (A) `rejected` couvre tout refus de message authentifié, `internal` seulement l'erreur de pose ; (B) `internal` pour tout refus postérieur à l'installation, et le test du §20.1 ne vise que les refus avant installation ; (C) laisser la frontière ouverte et rendre OBS-01 conditionnel.

**M-2 (P2) · Leaf gateway auto-signée : « la v5 refuse » contre l'admission transitoire.** Contrat §3.4, l. 511-512 : « La v5 refuse une leaf gateway auto-signée. » ROTATION §0.2, l. 54 : « l'auto-signature actuelle n'est admise que jusqu'à la bascule de §13 » ; §13.1, l. 4015-4017 : « le chargement d'un registre existant reste inchangé et les installations antérieures continuent donc de redémarrer. Sans registre, le lecteur historique exige encore une leaf auto-signée ». Le §15.4 du contrat (l. 2612) place le refus à la création du registre, ce qui est compatible avec ROTATION ; seul l. 512 est général. Statut proposé `apparente` (la phrase du §3.4 décrit l'état cible, ROTATION décrit la transition), mais l'entrée manque, et l'obligation ENR-08 (« refuse une leaf auto-signée ») est concernée. Poids moyenne pour les modèles d'initialisation de domaine.

**M-3 (P3) · « Chaque pair porte un plancher » contre « un pair ordinaire n'a aucun plancher ».** Contrat §14, l. 2352 : « Chaque pair porte `minimum_key_negotiation_mode` » (ADR l. 467, en vigueur) ; amendement du 18 octobre, l. 181-183 : « un pair WireGuard ordinaire n'a aucun plancher ( `minimum_key_negotiation_mode` absent de `network.toml`) ». Différence de population (« chaque pair » contre « pair qui négocie »). `apparente`, poids faible : « chaque pair » est naturellement « chaque pair Helios », mais le texte ne le dit pas, et ETAT-09 en dépend.

**Examinés et sans contradiction (pour transparence).** Les valeurs de délais du §4.5 recoupées avec §7.5, §7.6, §11.3, §12.3, §12.4, §13 (10 s, 15 s, 45 s, 50 s, 90 s, 150 s, 300 s, 25 s, 250 ms, 24 h, 80 %, 100 Gio, 8 par 60 s) ; les fenêtres de réception QUIC (196620 = 3 × 65540) ; l'ordre des étapes 5 à 9 du §13 contre §11.2 ; les priorités du §11.1 contre §12.2 ; ROTATION §4.1 à §4.4 (30 jours, 80 %, 90 % et 95 % d'alerte, `current + 1`) ; ROTATION §10.2 contre §11.1 du contrat ; ROTATION §0.9 à §0.11 (tables de la porte) entre elles ; le catalogue (`ETAT-*`, `VIE-*`, `OBS-*`, `ENR-*`, `IDE-*`, `FIL-*`, `AUT-*`, `FRA-*`, `CLE-*`) contre le contrat : aucune divergence de valeur autre que celles déjà dans le registre. Les `MEN` et `HYP` n'ont été lus qu'en survol : je n'affirme rien sur leur rapprochement clause par clause.

## 4. Échantillons tirés

### 4.1 Clauses du contrat (graine 20261206, 24 tirées sur 906 `must`, `must-not`, `may`)

Résultat : C-00-53, C-03.4-22, C-03.4-33, C-08-32, C-10.2-08, C-11.1-42, C-11.2-04, C-11.3-14, C-12.2-12, C-12.3-74, C-12.3-99, C-13-14, C-13-66, C-15.2-03, C-15.2-71, C-15.2-83, C-15.3-19, C-19-23, C-20.1-15, C-20.1-68, C-20.1-78, C-20.1-94, C-20.2-36, C-20.2-37.

- **Déjà dans le registre** : C-08-32 (CT-25), C-11.3-14 (CT-01), C-15.3-19 (CT-22), C-11.2-04 (CT-12, CT-13).
- **Rapprochées d'autres textes sans trouver de contradiction nouvelle** : C-03.4-22 et C-03.4-33 (contrôles du certificat, contre ROTATION §3.1 et §4.1), C-10.2-08 (valeurs de mode réservées ; l'octet `mode_id` `0` du coffre est le point B04b-30), C-11.1-42 (annulation de l'échéance mémorisée, contre §12.3 « ces limites ne visent jamais un candidat `preparing` » : concordant), C-12.2-12 (retrait par `release`, population plus étroite en §11.1 priorité 2 : concordant), C-12.3-74 et C-12.3-99, C-13-14 (8 par minute : concordant avec §4.5), C-13-66 (réponse après acquittement : à l'origine de M-1 par la voie `internal`), C-15.2-03, C-15.2-71 et C-15.2-83 (CT-21, CT-23), C-19-23, C-20.1-15, -68, -78, -94 et C-20.2-36, -37 (cibles d'essai : pas de tension de valeur).
- **Fait émerger** : C-13-66 (via l. 2295 : M-1).
- **Non rapprochées** faute de lecture complète de ROTATION : aucune des 24 n'a été comparée à l'ensemble des §5 à §9 de ROTATION.

### 4.2 Entrées « apparente » (graine 20261207, 14 tirées sur 36, plus les deux de poids élevé)

Tirées : CT-03, CT-07, CT-11, CT-15, CT-16, CT-30, CT-31, CT-32, CT-34, CT-47, CT-49, CT-51, CT-52, CT-54. Poids élevé : CT-13, CT-14. Relues en plus, hors tirage : CT-17, CT-28, CT-45.

| Entrée | Résultat |
| --- | --- |
| CT-13 (poids haute) | tient ; la lecture « le diagramme du §13 n'est pas un ordre » est soutenue par le texte (il place la signature avant le plancher, l'Étape 4 l'inverse) ; le §1, le §6.1 et le rang 12 concordent sur la décision d'acceptation |
| CT-14 (poids haute) | tient ; la lecture « condition suffisante » est écrite par le §11.2 (l. 1622-1628, « une capacité démontrée, pas une session réussie ») et ETAT-04 |
| CT-03 | tient ; couvre la décision du 24 octobre (§20.2) ; voir cependant la tension avec CT-04, qui s'appuie sur la même décision en sens inverse |
| CT-07 | tient ; règle de récence explicite de l'ADR, et le contrat date lui-même le changement (l. 754) |
| CT-11 | tient ; énoncé d'état d'implémentation contre énoncé normatif |
| CT-15 | tient avec réserve ; « Après avoir vérifié le commit » (§12.1, l. 1745) borne la phase, mais la liste « Disparaissent » (l. 1756) n'est pas qualifiée ; lecture soutenue, pas arbitrage déguisé |
| CT-16 | tient ; renvoi AUD-05 déjà fait (RN-01) |
| CT-30, CT-31 | tiennent ; portée `ml_kem` du §12.3 et du §7.1 écrite dans leur ouverture |
| CT-32 | tient ; renvoi explicite du §12.3 vers le §12.5 |
| CT-34 | tient ; le §7.6 réserve le port public à « l'établissement initial et à la reconnexion » |
| CT-47 | tient ; le §12.1 (l. 1778) dit que la gateway pose elle-même le keep-alive |
| CT-49 | tient ; le §4.4 borne son périmètre (l. 720-721) |
| CT-51 | tient ; règle R3 d'AUD-02 et vocabulaire « v4 » du contrat (l. 1511) |
| CT-52 | tient avec réserve, voir P3-2 |
| CT-54 | tient ; liaison transitive, pas champ à champ |
| CT-17, CT-28, CT-45 | CT-17 tient ; CT-28 voir P3-3 ; CT-45 voir P2-1 |

Aucune contradiction réelle rangée `apparente`. Les deux réserves (CT-15, CT-52) et l'incohérence P2-1 sont les seuls points où la lecture dissolvante repose sur une interprétation, ce qui est le risque signalé par la consigne.

### 4.3 Entrées « réelle » (les 9) et « incertaine » (les 9)

`réelle` : CT-01 (tient, voir P3-4), CT-04 (tient : le préambule et le §20.2 s'excluent sur le contenu de la recette ; la date de la décision du 24 octobre laisse penser qu'elle prime, mais le contrat n'écrit pas de règle), CT-05 (voir P2-2), CT-21 (voir P2-2), CT-22 (voir P2-2), CT-36 (voir P3-1), CT-40 (voir P2-2), CT-41 (tient : le §21, l. 3023, annonce « ce qui la débloquerait » pour chaque limite ; la limite du redémarrage dit que le choix est volontaire), CT-42 (tient : le §12.3, l. 2037-2038, « seul retrait de PSK que le client ne demande pas » face au tableau du §12.2 qui en liste d'autres sans demande du client). Citations rouvertes aux lignes : exactes pour les neuf.

`incertaine` : CT-02, CT-12, CT-18, CT-19, CT-26, CT-27, CT-33, CT-37, CT-44. Pour chacune, le champ `decides` nomme bien ce qui trancherait. Remarques : CT-33 (poids haute) est bien posée, y compris la conséquence « une renégociation par le tunnel est refusée après redémarrage car le slot n'est plus committé » (§7.6 l. 1170-1171, §12.5 l. 2124) ; CT-26 renvoie à un texte non lu par le producteur (ROTATION §9.4) et son `decides` demande la lecture de ROTATION ; CT-27, voir P1-2 ; CT-12 a été rétrogradée de `réelle`, avec une justification honnête.

### 4.4 Points du triage (graine 20261208, 17 tirés)

Écartées (6) : B04a-09 (revoir, P2-3), B04b-30 (revoir, P2-3), B03-18 (revoir, P2-3), B04b-24 (tient), B04b-66 (tient : l'ordre de §0 et celui de §7.5 se recouvrent, la clé gateway est omise de la phrase de §0), B04b-68 (tient : méta-point d'annulation).

Renvois (5) : B04a-14 (tient, AUD-05), B03-15 (tient, AUD-06), B04b-13 (tient, AUD-05), B04a-32 (tient, AUD-06), B03-27 (tient, AUD-06).

Contradictions (6) : B03-05 (mal rattaché, P1-1), B04b-29 (CT-50, tient), B04b-08 (CT-06, tient), B04b-65 (CT-38, tient), B04b-67 (CT-05, tient), B04b-55 (CT-11, tient) ; B04b-35 (CT-20) tient.

Les 138 points sont tous présents. La perte est « d'une demi-tension » : B03-05, dont la moitié (`rejected` / `internal`, budgets sans code) n'est portée par aucune entrée ni aucun renvoi.

## 5. Fidélité du cadre

- **Pas d'arbitrage, pas de correction acquise.** Respecté. Les options sont présentées comme « lectures de travail » ; j'ai cherché `recommande`, `préférable`, `à corriger` : aucune occurrence. Les lignes « Préséance » ne citent que des règles écrites (ADR l. 12-13, R1 à R4 d'AUD-02, N7 d'après AUD-03). Une réserve de forme : l'option A de CT-07 (« Appliquer R1 : 80 % ; la valeur de 90 % n'est qu'historique ») est rédigée comme une conclusion. Elle reste dans les limites parce que le contrat écrit lui-même la date du changement.
- **Renvois AUD-05 et AUD-06.** Les ambiguïtés (RN-01 à RN-14) et les exigences non écrites (RN-20 à RN-27) sont bien renvoyées. Le défaut est P2-3 et la lacune du code des dépassements de limite (P1-1).
- **Options distinctes.** Satisfait pour 49 entrées sur 54, voir P2-5 pour les 5 autres.
- **En-tête.** Conforme à `RESULT-HEADER.md` : tous les champs sont présents, `verdict` vaut `ouverte`, `reviewer` vaut `n/a` justifié (la relecture est postérieure). Les blobs sont exacts.
- **Limites honnêtes.** Le §9 est franc sur ROTATION (moins de 10 %), l'ADR et les `MEN` / `HYP`. Il ne dit pas que le rattachement du triage n'est pas contrôlé (voir §1).
- **Français accentué, pas de marqueur.** Vérifié par recherche sur les mots courants sans accent et sur les marqueurs interdits : rien.

## 6. Ce que je n'ai pas vérifié

- Les 22 entrées `apparente` non tirées (hors CT-17, CT-28 et CT-45) : leur lecture dissolvante n'a pas été relue. Les statuts des entrées `incertaine` ont été relus sur leur texte, mais pas sur les sources de ROTATION que CT-26 et CT-27 mobilisent au-delà des lignes citées.
- Les 22 renvois RN et leurs clauses d'index : seule leur cohérence avec les points relus est contrôlée.
- ROTATION-CERTIFICATS.md : lue aux §0.2 à §0.11 (en partie), §2.2 à §4.4, §8.1.1, §8.5.4, §10, §11.1, §11.3, §13, §15 (en survol) et par recherche. Pas lue : §5 à §7, §8.2 à §8.4, §9 (hors l'ancre CA-TLS), §12, §14, §16, §17. Une contradiction interne à ROTATION ou entre ROTATION et le contrat y est possible.
- Le corps de l'ADR-005 (l. 31-747) : lu seulement par les lignes de `decisions.yaml` d'AUD-02 qui s'y rapportent ; les amendements (l. 748-1111) ont été parcourus par recherche de valeurs, pas relus en entier.
- Le catalogue : `MEN` et `HYP` survolés ; les obligations rapprochées du contrat par lecture, pas clause par clause.
- Le Rust, `TESTING.md`, les autres ADR, `OPEN-QUESTIONS.md` au-delà des identifiants `Q-xx`, `DECISIONS.md` : non lus. Aucune assertion sur un écart d'implémentation.
- Le poids « pour la modélisation » : estimation du producteur, que je n'ai pas contestée faute de modèle.

---

# Second tour : vérification des corrections (`6273c9db`)

**Avis final : accepté avec réserves** (aucune réserve P0 ou P1 ; quatre réserves mineures listées en fin de section).

## S1. Reproduction et script

`python3 formal/specification/audit/aud-04/check_conflicts.py` à `6273c9db` (après fusion dans ce worktree) : code de sortie 0, 0 erreur, sortie identique au §12 de `AUD-04.md` : 58 entrées, 208 énoncés, 19 renvois, 38 apparentes, 14 incertaines, 6 réelles, 4 nouvelles, triage 64 / 47 / 8 / 19. Les décomptes des §0, §6 et §10 de `AUD-04.md` (entrées, statuts, types, thèmes, poids, ventilation « nouvelles ») concordent avec le YAML et le script ; les thèmes totalisent 58.

Contrôles ajoutés : `is_new` doit valoir vrai exactement quand `origin` commence par « nouvelle » ; chaque renvoi porte une origine et des points de triage existants ; chaque point « contradiction » doit partager une clause avec l'entrée qui le reçoit. Trois exemptions écrites en dur (B03-18, B03-29, B04a-31). Je les ai relues : B03-29 et B04a-31 sont celles que j'avais moi-même trouvées correctes au premier tour (rattachement par objet, pas par identifiant de clause). B03-18 cite « C-08.4-01, -03 » et « C-08.3-01 » avec des identifiants abrégés que l'expression régulière ne lit pas, et CT-54 cite C-08.4-03 : l'exemption est honnête. Réserve : le contrôle reste un recoupement d'identifiants, pas de sens ; il aurait attrapé B03-05 (aucun identifiant commun), mais pas un rattachement dont les identifiants se recoupent par hasard.

## S2. Constats du premier tour

| Constat | Résultat | Preuve |
| --- | --- | --- |
| P1-1 (B03-05, `rejected` / `internal`) | **levé** | CT-56 (`incertaine`) cite §5.3 l. 857-858, §11.3 l. 1642, §13 l. 2295-2296, §20.1 l. 2892-2893 ; je les ai rouverts, les citations sont exactes. B03-05 est rattaché à CT-56 et à RN-19 (code des dépassements de limite, AUD-06). Trois options distinctes (A, B, C), obligations OBS-01/OBS-02. Aucune arbitrage |
| P1-2 (décompte des « nouvelles ») | **levé** | `is_new` faux pour CT-26, CT-27, CT-28 (origines AUD-01, AUD-07, AUD-03) ; nouvelles = CT-33, CT-34, CT-57, CT-58 = 4 ; la qualification « contradiction » d'AUD-07 E-17 est dite dans l'origine de CT-27 ; le script contrôle |
| P2-1 (CT-44 / CT-45) | **levé**, avec note, voir S3 | |
| P2-2, CT-05 | **levé** | `apparente`, lecture écrite et dite contestable ; §12.3 l. 2004-2006 relu |
| P2-2, CT-22, CT-40 | **levés** | `incertaine` ; la justification explique la lecture (« est appliquée » contre « doit être appliquée » ; « renversent » contre « renversent ou restreignent », l. 868) |
| P2-2, CT-21 | **levé** | maintenue `réelle` avec lecture par branche consignée ; §15.2 l. 2512-2513 relu : le corps reprend « Accepter une demande… » dans Orion tout en gardant la ligne `heliosd peer add` imprimée, ce qui n'est pas un état de branche. L'argument est soutenu |
| P2-3 (six points) | **levé** | B04a-09, B04b-30, B04b-53, B04b-56, B04b-59 sont `renvoi AUD-05`, B03-18 est `contradiction` rattaché à CT-54 ; motifs lus |
| P2-4 (incohérences internes) | **levé en partie** | §7 reformulé (dix réelles avant CT-12), thème unique, RN-01 à RN-19 sans trou. Reste : §7 renvoie encore « voir §10 » pour la sortie du script, qui est au §12 (P3, voir S6) |
| P2-5 (options identiques) | **levé en partie** | CT-10, CT-27, CT-37 distingués. CT-40 garde des options à conséquences identiques mais écrit dans l'option que rien ne change (« aucune propriété ne dépend du nombre ») ; acceptable pour un constat de poids faible |
| P3-1 (CT-36) | **levé** | contradiction restreinte à la version et aux formes ; l. 842 citée ; `réelle` conservée. Reste (P3) : l'origine de CT-36 cite encore « README §4 pt 3, 4, 5 » alors que le point 5 est désormais porté par CT-56 |
| P3-2 (CT-52) | **levé** | `incertaine` |
| P3-3 (CT-28) | **levé** | ROTATION l. 473 citée (vérifié : statement de lignes 473-473) |
| P3-4 (CT-01) | **levé** | mention ajoutée |
| M-1 | **levé** | CT-56 |
| M-2 | **levé** | CT-57 (`apparente`) : citations contrat l. 511-512, 2611-2612, ROTATION l. 54 et 4017, catalogue ENR-08 rouvertes, exactes ; deux options distinctes et conséquences sur ENR-08 |
| M-3 | **levé** | CT-58 (`apparente`, poids faible) : citations l. 2352, 182, ADR l. 466-467 exactes ; lecture soutenue par « chaque pair Helios » (ADR) et l. 183 |

## S3. Objection P2-1 (CT-44 contre CT-45) : tranchée, levée

Relu : ADR l. 131-136 (§1 « Trois modes, choisis par le client, jamais substitués », table dont la cellule `static_psk` est « retrouvé par comparaison d'empreinte »), l. 200-222 (§3 « Dérivation liée à toute la transaction », bloc de formule avec `len(clé WG client)` et `len(clé WG gateway)`, puis la phrase « sont préfixées de leur longueur »), l. 224 (sous-section « Choix des paramètres », qui commence au niveau suivant), l. 953-956 (« les deux modes v5 choisis par le client et jamais substitués […] ML-KEM-1024 et HKDF-SHA-512 avec leur justification de paramètres »).

Le producteur a raison sur le texte : la formule d'`info` n'est pas dans la sous-section « Choix des paramètres » que l. 955-956 désigne par « leur justification de paramètres », et la section 3 n'est nommée nulle part par l'amendement. À l'inverse, l. 953-954 reprend l'intitulé du §1, dont la table porte la cellule `static_psk`. La distinction de statut repose donc sur une différence de texte, désormais écrite dans les deux entrées (j'ai rouvert les deux justifications). Je l'avais présentée comme une incohérence faute de cette lecture. Je note seulement, sans maintenir l'objection, que cette distinction suit la granularité des intitulés, ce qui est elle-même une interprétation (l'amendement dit « deux modes » là où l'intitulé du §1 dit « Trois modes ») : les deux entrées la déclarent, et CT-44 reste `incertaine`, ce qui donne le bon signal. **Objection levée.**

## S4. Entrées nouvelles et modifiées : relecture des sources

- **CT-55** (ordre de la révocation, `incertaine`, moyenne). §11.1 l. 1563-1565 : « `peer remove` incrémente la génération, passe en `revoked`, détruit candidat et précédent, puis retire le pair » ; préambule l. 161-163 : « l'orchestrateur retire le pair du plan de données et refuse dès lors toute pose de PSK pour lui. Le slot l'apprend sous le verrou… ». Citations exactes. Les deux textes ordonnent différemment retrait du plan de données et passage en `revoked`. La justification propose elle-même la lecture qui les concilie sans la présenter comme acquise ; trois options distinctes (deux niveaux, événement unique, ordre non contraint) ; origine AUD-06 §8 et AUD-08 D-17, `is_new: false`. **Acceptée.** Il est cohérent de la ranger `incertaine` et pas `réelle` : l'amendement décrit un mécanisme d'arrivée (nouveau `network.toml`), la priorité 1 une séquence du slot.
- **CT-05, CT-22, CT-40, CT-52, CT-21** : voir S2.
- **CT-56, CT-57, CT-58** : voir S2.

## S5. Renvois reçus d'AUD-05 et d'AUD-06 (§11 de `AUD-04.md`)

**AUD-05.** J'ai lu `AUD-05.md` à `818f9004` (§6 et traçabilité). Échantillon de 8 renvois sur 19, graine 20261209 : REN-06, REN-09, REN-10, REN-11, REN-12, REN-14, REN-15, REN-19. Correspondances : REN-06 → CT-19 (admission `ml_kem` sans exception contre `static_psk`) tient ; REN-09 → CT-25 (JSON jamais message signé contre JCS) tient ; REN-10 → CT-22 tient ; REN-11 → CT-10 et CT-11 (reseed 2^20 contre 4096, et prédiction par appel contre limite connue) tient, les deux demi-points vont chacun à la bonne entrée ; REN-12 → CT-05 tient ; REN-14 → CT-24 tient ; REN-15 → CT-21 tient. **REN-19 écarté comme entrée propre** : AUD-07 E-14 est de nature « silence (normatif contre I) », pas « contradiction » (contrairement à E-17, retenu en CT-27) ; l'écart de traitement est justifié par la nature qu'AUD-07 lui-même donne. Réserve (P3) : le texte dit « rattaché par mention à CT-26 et CT-27 », or ni REN-19 ni E-14 ne figurent dans `conflicts.yaml` ; la mention n'est que dans le §11 de `AUD-04.md`. Les classements incompatibles signalés (B04b-53 et B04b-56 ; B04b-21, -27, -28, -46) sont dits et renvoyés à `AUD-GATE`.

**AUD-06.** Retrait de RN-22 : **exact**. §4.3 l. 698 écrit « Un identifiant, nonce ou challenge entièrement nul est refusé à la réception » ; la prémisse du premier tour (exigence écrite pour le seul `transaction_id`) était fausse, B03-25 est correctement `écartée` avec le motif « écrit ». Je n'avais pas relevé cette erreur au premier tour (RN-22 faisait partie du §4 que j'avais jugé « bien renvoyé ») : c'est mon omission, corrigée par le producteur. Je n'ai pas relu `AUD-06.md` au-delà de la table des blobs (`73849a05`) : les motifs DIS-01 à DIS-10 et le retrait de RN-20, RN-24, RN-25 sont crus sur parole, avec les trois renvois de §11 qui ont des correspondants (CT-18, CT-19, CT-01). L'affirmation « RN-19 n'est pas traité par AUD-06 à ma connaissance » est honnête mais non vérifiée.

## S6. Réserves restantes (aucune P0 ni P1)

1. **P3.** `AUD-04.md` §7 dit « voir §10 » pour le contrôle mécanique ; la sortie est au §12.
2. **P3.** L'origine de CT-36 cite encore le point 5 de B03, désormais porté par CT-56.
3. **P3.** REN-19 « rattaché par mention » à CT-26 et CT-27 : la mention est absente du YAML.
4. **P3.** Le contrôle de rattachement des points du triage (identifiants de clause partagés) reste un recoupement mécanique ; trois exemptions écrites à la main.

## S7. Non revérifié au second tour

Les 11 renvois d'AUD-05 hors échantillon (REN-01 à REN-05, REN-07, REN-08, REN-13, REN-16 à REN-18) et les 9 points de l'index AUD-05 « renvoyée-AUD-04 » au-delà de ce que ces renvois recouvrent ; les motifs DIS-01 à DIS-10 d'AUD-06 ; les 19 points désormais écartés (seuls B03-25 et B04b-30/-59 relus) ; les 38 entrées `apparente` et les 14 `incertaine` non citées ci-dessus (inchangées depuis le premier tour sauf CT-05, CT-22, CT-40, CT-52) ; ROTATION et le corps de l'ADR hors lignes citées ; les limites du premier tour (§6) restent valables.
