---
task: [SPEC-ADVERSARY, SPEC-HYPOTHESES]
batch: B12
reviewed_commit: af75ac72
method: >-
  Relecteur distinct du producteur. Lecture du catalogue en entier (baseline fced071d, 376 lignes) puis des livrables
  par script PyYAML. Rejeu des deux scripts. Mutations sur un clone local hors dépôt (aucune écriture dans le worktree
  sauf ce fichier). Contrôles par script : 20 HYP contre le catalogue, tables du .md contre les YAML, blobs d'inputs,
  inclusions de profils, classement revendiquée/hors revendication contre les lignes l.88-103 et §17. Relectures à la
  main : contrat §17 (l.2655-2727), ADR et contrat pour 10 dispositions de l'échantillon du producteur et 8 tirées
  par moi (graine 20261205), fiches H-ETAT03, IMP-01 à IMP-04, IMP-09, IMP-13, IMP-20, IMP-30, CORPUS.md de CMP-01.
  Aucun build, aucun outil de preuve, aucun réseau.
verdict: accepté avec réserves
verdict_premiere_passe: accepté sous corrections listées
---

# Revue indépendante du batch B12 (SPEC-ADVERSARY, SPEC-HYPOTHESES)

Verdict : **accepté sous corrections listées**. Aucun P0. Quatre P1 (§4), à corriger avant d'importer les profils et les hypothèses dans les lots aval. Les livrables ne rendent aucun verdict d'obligation et je n'en ai trouvé aucun caché. Les 20 HYP sont reprises à l'identique. Les trois approbations sont données sous conditions (§3).

Lignes citées : baseline `fced071d`, catalogue sauf mention contraire.

## 1. Commandes et sorties

Depuis la racine du worktree. Code de sortie 0 dans les deux cas.

```text
$ python3 formal/specification/reference/spec-adversary/check_adversary.py
capacités: 54  profils: 52  inclusions (paires, clôture): 242
sources: 155  MEN: 30  obligations: 51  grille PQ: 12  écarts: 12
entrées d'obligations : revendiquées 174, hors revendication 50, ouvertes 168
ambiguïtés adressées à SPEC-ADVERSARY : ['AMB-38', 'AMB-39', 'AMB-41', 'AMB-42'] ; traitées : ['AMB-38', 'AMB-39', 'AMB-41', 'AMB-42']
errors: 0

$ python3 formal/specification/reference/spec-hypotheses/check_hypotheses.py
hypothèses: 20  candidates: 21  fiches H-ETAT03: 4  sources: 84
états des 20 HYP: {'non justifiée': 13, 'mesure sur cible requise': 6, "décision d'exploitation": 1}
circularité (HYP + HC): {'non_circulaire': 28, 'partielle_a_borner': 7, 'non_hypothese_renvoyee': 3, 'circulaire_refusee': 3}
arêtes hypothèse vers hypothèse: 42  échantillon AMB-89: 19
IMP orientées vers SPEC-HYPOTHESES: ['IMP-03', 'IMP-06', 'IMP-09', 'IMP-10', 'IMP-20', 'IMP-23', 'IMP-24', 'IMP-26', 'IMP-30', 'IMP-33']
ambiguïtés adressées à SPEC-HYPOTHESES: ['AMB-89', 'AMB-99'] ; traitées: ['AMB-89', 'AMB-99']
errors: 0
```

Sorties identiques à celles consignées dans les deux `.md` (§13 et §12). Recomptes par moi : états des HYP (13/6/1), circularité (28/7/3/3), familles de capacités (54), statuts de profils (32/12/6/1/1), tables `.md` des profils (52 lignes), MEN (30), DEV (12), capacités (54) identiques aux YAML. Blobs des `inputs` des deux en-têtes : tous égaux à `git rev-parse` d'une révision du dépôt. Les deux en-têtes ont les champs de `RESULT-HEADER.md` ; `verdict: ouverte` est une valeur permise.

## 2. Table des mutations

Copies dans un clone local hors dépôt. Chaque mutation est appliquée seule sur le YAML intact (aller-retour PyYAML sans mutation : 0 erreur pour les deux scripts).

| Id | Mutation | Détectée | Message (extrait) |
| --- | --- | --- | --- |
| A1 | citation d'une source altérée | oui | citation introuvable sur une ligne physique (S-006) |
| A1b | lignes d'une source décalées de 300 | oui | citation introuvable ; clause ne couvre pas la ligne |
| A2 | MEN-05 retiré de `men_map` | oui | MEN-05 absent ; obligation ENR-08 : MEN inconnu |
| A3 | obligation inexistante dans la liste d'un MEN | oui | obligations différentes de la ligne du catalogue |
| A3b | obligation `ZZZ-99` ajoutée | oui | hors liste de `coverage.yaml` |
| A3c | obligation ETAT-03 retirée | oui | absente de la table |
| A4 | ADV-C-TLS-MLDSA amputé (extends sans ML-DSA) | oui, indirectement | doublon avec ADV-C-TLS ; rang non croissant |
| A4b | ADV-C-ALL3 amputé d'un sous-profil | oui, indirectement | HOST-CLI porte HOST-02 sans DISC-02 |
| A4c | ADV-IMP-04 sans PSK statique | oui, indirectement | capacités identiques à ADV-C-TLS-MLDSA |
| A5 | capacité orpheline | oui | utilisée par aucun profil |
| A6 | cycle `extends` OBS - NET - OBS | oui | cycle (97 erreurs en cascade) |
| A7 | statut de profil hors énumération | oui | statut inconnu |
| A7b | mode hors énumération | oui | mode inconnu |
| A8 | rang incohérent | oui | le rang ne croît pas |
| A9 | ETAT-03 déclarée à la fois revendiquée et ouverte sous IMP-04 static_psk | oui | à la fois claimed et open |
| A10 | case de grille PQ `ml_kem` passée à `hors_revendication` | oui | ml_kem sans argument revu doit être ouvert |
| **A11** | **DEV-12 retiré du YAML (le .md en garde 12)** | **non** | rc=0 |
| **A12** | **statut de MEN-22 passé de ambigu à couvert** | **non** | rc=0 |
| A13 | toutes les entrées hors revendication vidées | oui | couples MEN et profil sans classement |
| H1 | citation d'une source altérée | oui | citation introuvable |
| H2 | HYP-05 retirée | oui | absente du registre ; 11 erreurs en cascade |
| H3 | lot inexistant dans `importing_lots` | oui | lot inconnu |
| H3b | obligation inexistante dans `used_by_obligations` | oui | obligation inconnue |
| H4 | cycle HYP-01 / HYP-12 | oui | cycle HYP-01 -> HYP-12 -> HYP-01 |
| H5 | argument de circularité vidé | oui | champ vide ; argument trop court |
| H5b | HYP-04 `partielle_a_borner` sans borne | oui | sans borne écrite |
| **H5c** | **HYP-04 : argument bidon contenant le mot « orne »** | **non** | rc=0 (test lexical) |
| H6 | fiche H-ETAT03 marquée déchargée | oui | ne peut jamais être déchargée |
| H6b | `measure_required.available: true` | oui | `available` doit être faux |
| **H6c** | **test de retrait d'une fiche remplacé par « aucune »** | **non** | rc=0 |
| H7 | état de justification hors énumération | oui | état inconnu |
| H7b | HYP-02 passée à `preuve importée` sans source | oui | état différent de la facette la moins justifiée |
| H8 | énoncé de HYP-09 altéré | oui | énoncé différent du catalogue |
| **H9** | **HC-11 (refusée) passée à non_circulaire** | **non** | rc=0 |
| **H9b** | **idem avec un argument bidon sans mot « efus »** | **non** | rc=0 |
| H10 | NV-01 déclarée établie | oui | à déclarer non établie |
| H11 | échantillon AMB-89 : `would_carry` modifié | oui | décompte incohérent |
| H12 | HYP-09 retirée du contenu d'une fiche ml_kem | oui | contenu différent |
| **H13** | **non-équivalence d'une fiche remplacée par l'obligation même** | **non** | rc=0 |
| H14 | état de HYP-05 changé sans facette | oui | état différent de la facette la moins justifiée |

Non détecté : A11, A12, H5c, H6c, H9, H9b, H13. Les contrôles de circularité sont lexicaux (longueur et présence de « orne » ou « efus »). Un verdict de circularité, un test de retrait et un argument de non-équivalence peuvent donc être changés sans alerte. Le script d'adversaire ne compare ni le statut MEN ni le nombre d'écarts au `.md`.

## 3. Approbations (DEC-13)

### 3.1 ADV-IMP-04 : approuvé sous condition

Motif. Le profil ne modifie aucun profil existant : il ajoute `CAP-DISC-04` à `ADV-C-TLS-MLDSA`. Il se déduit de l.93 (TLS + ML-DSA, WireGuard intacte), de l.99 (PSK statique) et de la règle l.81-82 : « Les garanties doivent changer explicitement lorsque les autres clés du même acteur sont également disponibles ». Sans lui, la phrase C-13-93 (l.2332-2333, « jamais la committer ni relever le plancher ») n'a pas de population en `static_psk`. Il ne rend aucune obligation vraie en affaiblissant l'adversaire. Le scénario d'IMP-04 (pose qui réinstalle le PSK en place, rekey légitime dans la fenêtre de 45 s) est cohérent avec ce profil. Sans le PSK statique, l'engagement échoue avant la pose.

Conditions.
1. Deux instances de mode, nommées dans tout résultat : `ADV-IMP-04@ml_kem` et `ADV-IMP-04@static_psk`.
2. En `static_psk`, tout résultat cite NV-01 et NV-02 (non établies, CT-19) : la population peut être vide. Aucun « établie » sans elles.
3. En `static_psk`, ETAT-03 n'énonce que la fraîcheur (DEC-12, N3). L'appartenance n'est pas « ouverte » : elle n'est pas énoncée. `adversary.yaml` classe aujourd'hui l'entrée ETAT-03 sous IMP-04@static_psk comme « ouverte » (question sur C-13-93). Reclasser : fraîcheur d'un côté, phrase C-13-93 instruite par mode de l'autre. Un contre-exemple sur C-13-93 se rapporte « contredite dans le modèle », avec profil, mode et lecture de `H-ETAT03-<backend>-static_psk` (DEC-11, DEC-16).
4. Les revendications sous `@ml_kem` (ETAT-01, ETAT-03, ETAT-05, OBS-03) sont des revendications nouvelles, dérivées par DEV-12. Elles sont notées « dérivée, à confirmer ». Elles reposent sur un argument à écrire : `DISC-04` est sans effet sur le slot ml_kem (le PSK statique ne sert pas à l'engagement ni à la dérivation). L'inclusion `IMP-04 ⊃ C-TLS-MLDSA` ne suffit pas : une garantie vraie contre l'adversaire faible ne passe pas à l'adversaire fort.
5. `IMP-04` devient nécessaire (AUD-06, AUD-GATE §5).

### 3.2 REN-27 : approuvé sous condition (rattachement du producteur retenu)

Motif. Le phénomène (pose candidate qui interrompt le tunnel jusqu'au rollback, AUD-09 P-07) est propre à `ml_kem`. En `static_psk` le candidat égale le PSK posé et n'interrompt rien ; sans PSK statique l'engagement échoue avant la pose. Le plus faible profil qui le déclenche est `ADV-C-TLS-MLDSA@ml_kem`. `gate.yaml` (`ADV-REN-27`) dit « sous le profil ADV-IMP-04 » ; AUD-GATE §5 ne le dit pas en prose. Le rattachement à IMP-04 n'apporterait que le PSK statique, sans effet ici.

Conditions.
1. P-07 reste une proposition de propriété bornée sans valeur d'obligation (gate.yaml, C-17.3-01). Elle est rattachée à `ADV-C-TLS-MLDSA@ml_kem`, et à `ADV-IMP-04@ml_kem` seulement par l'argument d'absence d'effet de DISC-04 (cond. 4 de 3.1).
2. Le §5 de `SPEC-ADVERSARY.md` écrit « une propriété prouvée ou réfutée sous ADV-C-TLS-MLDSA vaut pour ADV-IMP-04 ». C'est faux pour « prouvée » (sens de l'inclusion). Corriger la phrase : seule une réfutation se transmet à un profil plus fort.
3. L'écart avec `gate.yaml` est consigné comme tel (gate non édité). Tout résultat sur P-07 cite les deux.

### 3.3 AMB-89, lecture L1 : approuvé sous condition

Ce que j'ai recontrôlé. Les 19 dispositions de l'échantillon existent dans `decisions.yaml` avec `unclear` et la relation indiquée ; les décomptes (4 / 3 / 1 / 11) sont exacts. Relectures ADR et contrat : A-V4-17, -20, -22, -25, -27b, -48b, -65, -77, -71, -100 (10 sur 19). Lignes d'ADR confirmées pour les 10. Contrepartie du contrat relue par moi pour A-V4-17, -22, -27b, -48b, -65 et -100 ; pour A-V4-20, -25, -71 et -77 je n'ai relu que l'ADR (ports : contrat l.345 confirmé ; le reste d'après les notes d'AUD-02). Constats : borne de 5 s sans équivalent dans le contrat (le 5 s du contrat est celui du `challenge_request`, l.746) ; fail-closed sur identité absente sans équivalent (aucune occurrence de `--dev` dans le contrat) ; empreinte du PSK remplacée par un engagement (contrat l.1393) ; clés WireGuard sans préfixe de longueur (contrat l.1475-1481) ; « point de non-retour » (l.1516-1517) contre le commit bilatéral de l'ADR (l.350-354) ; `static_psk` « reste un mode v5 explicite » (l.2805-2807).

Mon tirage : graine 20261205, 8 dispositions `unclear` hors échantillon du producteur (60 candidates) : A-V4-03b, A-V4-42, A-V4-44, A-V4-59, A-V4-69, A-V4-88, A-V4-145, A-AM1-49.

| Disposition | Relation | Ce que L1 fait perdre |
| --- | --- | --- |
| A-V4-03b (ports par défaut) | same | rien : contrat l.345-346 identique |
| A-V4-42 (casser ECDSA) | same | rien d'utile : v4 ; le contrat porte les liaisons ML-DSA (l.2658-2659) |
| A-V4-44 (versions refusées) | refined | rien : contrat §18 l.2731-2737 |
| A-V4-59 (matériel de mode) | diverges | rien comme exigence ; la divergence reste un écart entre sources (V-01) |
| A-V4-69 (3 tentatives, 2 s) | refined | rien de nouveau ; la tension 2 s / 11 s reste Q-02 |
| A-V4-88 (hot-reload ne copie pas un plancher inférieur depuis la vue expurgée) | same | la formulation « vue expurgée » n'est pas reprise par le contrat ; le contrat §14 (l.2359-2362) porte l'effet. Perte faible, mais c'est le seul texte lié à IMP-13 |
| A-V4-145 (négocier à chaque handshake écarté) | refined | rien : contrat l.1926, l.2035 |
| **A-AM1-49** | diverges | **une disposition de l'amendement du 6 août, pas du corps v4. L1 la balaie par erreur** |

Ce que L1 fait perdre au total : quatre exigences absentes du contrat (A-V4-17 obsolète, -20, -22, -25), dont une de sécurité (A-V4-22) ; une information (A-V4-100) ; les trois dispositions v4 contraires au contrat (écartées à bon droit) ; le détail A-V4-88. L1 est la moins protectrice des trois lectures, et l'ADR dit lui-même que les amendements « renversent plusieurs décisions du corps » (l.9-13), pas toutes : L1 est défendable (« conservé comme historique », contrat l.231-243) sans être dictée.

Conditions : L1-1 à L1-4 du producteur, plus :
- **L1-5.** A-AM1-49 sort du champ de L1 : c'est un texte d'amendement, que la hiérarchie propre de l'ADR (l.9-13) place au-dessus du corps. Elle reste un écart entre sources (V-03).
- **L1-6.** Pour les 11 dispositions `diverges` portées par un conflit enregistré (V-01, V-07, V-11), la règle de DEC-16 s'applique : la lecture la plus défavorable au protocole est instruite d'abord. L1 ne l'écarte pas. Exemple : A-V4-27b, empreinte stable du PSK statique, plus défavorable que l'engagement HMAC.
- **L1-7.** L1 est une règle de population, pas une preuve de non-perte pour les 60 dispositions non lues. Tout lot qui trouve dans une disposition `unclear` une exigence de sécurité absente du contrat la rapporte comme limite avec sa ligne ADR et rouvre L1 pour cette disposition.
- **L1-1 corrigé.** La liste doit inclure A-V4-104, -133, -134 et exclure A-AM1-49. `OUV-H7` les qualifie à tort toutes d'`absent`.

Périmètre (L1-4) : population des exigences seulement, sans valeur d'interprétation authentique.

### 3.4 Fiches H-ETAT03 : quatre approbations sous condition

Contenu : il vient bien d'IMP-01, IMP-02 et HYP-09 (ml_kem) et d'IMP-02 et HYP-09 (static_psk), recopié de `implicit.yaml` et du catalogue l.182. Elles sont toutes `discharged: false`, `measure_required.available: false`, avec test de retrait attendu et héritage par TLA-04, TIM-06, CMP-05 (DEC-12). Conformes à N2 et N3.

Non-équivalence. L'argument tient au niveau des énoncés pour la direction utile : H-ETAT03 est un énoncé sur le backend, sans commit, signature, confirmation, transaction ni pair interrogé. Une gateway sans contrôle « l'observation a progressé », ou qui prend la référence après la pose, viole ETAT-03 même si H-ETAT03 est vraie. La direction inverse (« ETAT-03 vraie sans H-ETAT03 si le backend ne publie jamais ») n'est vraie qu'à vide : elle n'ajoute rien. Reste une réserve : le contenu ml_kem est, côté backend, l'énoncé que le catalogue (l.195-200) nomme « le résultat recherché » (une observation atteste l'usage du candidat). IMP-01 reconnaît qu'avec IMP-02 et HYP-09 il forme « presque directement la clause ». Ce n'est pas l'obligation (confirmation valide, liaison à la transaction et au pair, supériorité stricte restent à prouver), mais ETAT-03 ne peut être qu'« établie sous H-ETAT03 » et, par DEC-11, reste ouverte tant que la composante Cible n'a pas de trace sur cible.

Conditions communes aux quatre.
1. Renommer la colonne « Ce qu'elle établit » du tableau du §4 en « Ce qu'elle énonce ». Une hypothèse non déchargée n'établit rien.
2. IMP-01 est une propriété de course (aucun handshake à l'ancien PSK ne peut aboutir et être publié entre la référence et la prise d'effet de la pose). AUD-08 D-03 la contredit dans le code lu. Une mesure sur cible peut la réfuter, pas l'établir. La fiche doit dire qu'elle se ferme par une clause d'interface (IFC-04) ou par l'atomicité de la pose, pas par la seule mesure.
3. Les fiches linux et wgnt ont un contenu identique : seuls l'identifiant de protocole (EXP-01 ou EXP-02) et la description du backend changent. Aucune source propre à WireGuard-NT n'est lue. À dire dans la fiche. La mesure devra instancier les points par backend.
4. Les deux mutations (retrait de la fiche, retrait du contrôle de la gateway) sont une attente à faire reproduire par TLA-04, TIM-06, CMP-05 ; aucun script ne les contrôle (H6c, H13 non détectés).

| Fiche | Décision | Remarque propre |
| --- | --- | --- |
| `H-ETAT03-linux-ml_kem` | approuvé sous condition | conditions communes ; IMP-01 et IMP-02 requises |
| `H-ETAT03-wgnt-ml_kem` | approuvé sous condition | conditions communes ; condition 3 pèse davantage (aucune lecture propre à WG-NT) |
| `H-ETAT03-linux-static_psk` | approuvé sous condition | fraîcheur seulement, conforme à N3 ; l'entrée `adversary.yaml` ETAT-03 doit être scindée de même (P1-3) |
| `H-ETAT03-wgnt-static_psk` | approuvé sous condition | idem ; sans objet si NV-01 et NV-02 restent non établies |

### 3.5 Écarts DEV-01 à DEV-12

| Écart | Décision | Motif et condition (catalogue à l'appui) |
| --- | --- | --- |
| DEV-01 ADV-IMP-04 | approuvé sous condition | voir 3.1 (l.81-82, l.93, l.99) |
| DEV-02 réseau en deux capacités | approuvé | l.50-55 décrit un seul adversaire ; la séparation port public / tunnel sert la projection. Les deux restent dans ADV-NET |
| DEV-03 clé WG gateway, deux clés, trois clés | approuvé | l.62-63 : « une ou plusieurs clés de la gateway visée ». Aucune garantie nominale du catalogue n'est ajoutée |
| DEV-04 base ADV-NET-L | approuvé | renforce l'adversaire : conforme à DEC-16. Un contre-exemple sous NET-L n'en est pas un pour un observateur passif : le résultat nomme le profil |
| DEV-05 propriétaire de la clé TLS (l.96) | approuvé | le texte ne nomme pas le propriétaire ; les deux lectures sont instruites |
| DEV-06 séparation DISC-05 à 08 | approuvé | l.97-98 groupent ou séparent ces secrets ; la séparation est élémentaire |
| DEV-07 état du DRBG | approuvé | ajoute de l'adversaire, aucun profil n'en tire une garantie ; MEN-12 nomme collision et changement de processus |
| DEV-08 instants | approuvé sous condition | « Aucun instant n'est retiré » est inexact pour DISC-07, limité à `during`. L.77-79 demande avant, pendant et après l'effacement : « après » porte la zéroïsation effective (CLE-05, MEN-24). Ajouter `after` à DISC-07 (copie résiduelle) ou écrire que ce cas passe par ADV-HOST-* / ADV-STORE-READ. L.90 dit bien « avant ou pendant » : DISC-01 de ADV-C-TLS est conforme |
| DEV-09 portée quantique | approuvé sous condition | lecture étroite (les primitives symétriques restent sûres) : sans elle le trafic capturé n'a aucune protection quel que soit le PSK, contre l.108 « quelles données restent protégées par le PSK ». C'est pourtant la lecture la plus favorable au protocole (DEC-16). Nommer la variante large (`ADV-HNDL-SYM`) comme case `ouverte` de la grille ; fixer H en paramètre ; nommer la lecture dans tout résultat. HC-17 reste non justifiée |
| DEV-10 OOB séparé de l'ancre | approuvé | l.101 : « Examiner chaque autorité séparément » |
| DEV-11 sous-ensembles de clés | approuvé | l.94 « autres sous-ensembles » ; C-ALL3 sans garantie est cohérent avec l.81-82 |
| DEV-12 garanties l.93 sous IMP-04@ml_kem | approuvé sous condition | direction « neutre » inexacte : c'est une revendication nouvelle sous un adversaire plus fort. Cond. 4 de 3.1 ; entrées marquées « dérivée, à confirmer » |

## 4. Constats

### P0

Aucun.

### P1 (à corriger avant acceptation)

**P1-1. Les profils d'hôte contrôlé sont à la fois « hors revendication » et « revendiqués » sans portée.**
- Source : `adversary.yaml`, `obligations[*].claimed_under` (AUT-01, CLE-02, ETAT-07, IDE-02, OBS-05 sous ADV-HOST-CLI, ADV-HOST-GW, ADV-HOST-OP, base S-103, mode `both`, aucun champ `part`) ; `out_of_claim` (OUT-02 appliquée seulement à CLE-05 et ENR-07 sous HOST-GW ; rien sous HOST-OP) ; description de ADV-HOST-CLI (« Hors revendication ») ; D3 et §11.6 de `SPEC-ADVERSARY.md`. Catalogue l.103.
- Objection. L.103 dit : « L'objectif résiduel est l'isolation des autres pairs et gateways… Restreindre les conclusions sur le comportement ou les secrets de l'hôte contrôlé. » La lecture « hors revendication pour le comportement de l'hôte, isolation des autres revendiquée » est donc fondée dans le texte. Mais la donnée la contredit : AUT-01 « revendiquée » intégralement sous une gateway entièrement contrôlée est insoutenable, et OUT-02 est posée sur deux obligations (CLE-05, ENR-07) que l.103 ne cite pas, alors que les cinq que l.103 cite n'ont pas de restriction. §11.6 annonce un classement qui n'existe pas dans les données.
- Correction. Ajouter `part: isolation des autres pairs et gateways` aux cinq entrées de l.103 sous les trois profils HOST ; faire porter OUT-02 sur ce qui concerne le comportement et les secrets de l'hôte lui-même ; appliquer OUT-01 à HOST-CLI pour toute obligation sur le comportement propre du poste ; aligner la description et D3.
- Confiance : élevée sur l'incohérence, moyenne sur le détail du classement à retenir.

**P1-2. Aucune capacité pour les transitions de confiance.**
- Source : catalogue l.31-32 (« L'état visible par la v5 peut changer à des instants différents sur les deux bouts »), l.125 (MEN-07), l.135 (MEN-17), l.150-155 (« identité encore valide lors du mTLS puis révoquée avant une mutation »). `adversary.yaml` : `men_map` MEN-07 et MEN-17 renvoient à ADV-FAULT ; aucune capacité de `capabilities` ne porte activation, expiration, révocation, réadmission ni rechargement (recherche lexicale : seul CAP-TIME-03 contient « échéance »).
- Objection. ADV-FAULT se compose de FLT-01 à FLT-04 et TIME-04 : pannes, aléa, horloge. L'ordre libre des transitions de confiance entre les deux bouts, au cœur de MEN-06, MEN-07, MEN-17 et de la combinaison de l.150-152, n'est modélisé par aucune capacité ni aucun profil. Les lots TLA/TIM le chercheraient dans ADV-FAULT sans le trouver.
- Correction. Ajouter une capacité d'environnement (par exemple `CAP-ENV-01`, ordonnancement libre des transitions de confiance, par bout) et l'inclure dans ADV-FAULT ou un profil dédié. Mettre à jour les notes de MEN-06, -07, -17.
- Confiance : élevée.

**P1-3. ETAT-03 est « revendiquée » en mode `both`, contre DEC-12 / N3.**
- Source : `adversary.yaml`, `obligations[ETAT-03].claimed_under` : ADV-C-TLS, ADV-C-WG, ADV-C-TLS-MLDSA en `both` ; ARBITRAGE-B01 N3 (« Deux énoncés élémentaires par mode… En static_psk, l'appartenance à une transaction n'est pas revendiquée par l'égalité du PSK ») ; DEC-12.
- Objection. En `static_psk`, ETAT-03 n'énonce que la fraîcheur. Une revendication `both` se lit comme l'appartenance au candidat dans les deux modes, ce qui est le contraire de N3. Le catalogue l.90-93 n'écrit pas de mode.
- Correction. Scinder en deux énoncés : fraîcheur (`both`) et appartenance au candidat (`ml_kem` seulement) ; l'appartenance en `static_psk` est « non énoncée », ni revendiquée ni ouverte.
- Confiance : moyenne à élevée (l'entrée peut être lue comme « fraîcheur » par défaut, mais rien ne le dit).

**P1-4. HC-09 (IMP-30) exclut le geste que NV-01, CAP-STO-03 et §14 exigent.**
- Source : `hypotheses.yaml`, HC-09 (« aucun autre processus (… outil d'administration) ne modifie les pairs, les PSK ou `network.toml` » pendant l'exécution de heliosd) ; NV-01 et `CAP-STO-03` (édition locale de `network.toml` puis redémarrage, geste permis) ; contrat §14 (l.2359-2362, « Le plancher ne redescend pas par hot-reload… Une baisse exige une édition locale explicite de `network.toml` puis un redémarrage »).
- Objection. L'édition opérateur d'un fichier pendant que le démon tourne est précisément le déclencheur du rechargement, que ETAT-07 et ETAT-09 doivent couvrir. HC-09 (importée par TLA-01, TLA-02, TLA-08, TLA-10, PROP-ETAT, etc., obligations ETAT-01, ETAT-07) l'écarte par hypothèse. Appliquée seule, elle rend aussi NV-01 inatteignable pendant l'exécution. Le producteur a classé HC-09 non circulaire sans la confronter à NV-01 ni à CAP-STO-03.
- Correction. Borner HC-09 : exclure les écrivains concurrents sur le plan de données et les PSK, mais pas l'édition opérateur de `network.toml` suivie d'un rechargement ou d'un redémarrage (CAP-STO-03) ; ou la passer `partielle_a_borner` avec cette borne écrite. Garder « avec et sans » (AUD-GATE) pour TLA-02.
- Confiance : moyenne (le texte d'IMP-30 est recopié fidèlement ; le défaut est de bornage et de cohérence entre pièces).

### P2

**P2-1. Capacités non élémentaires.** `CAP-NET-01` regroupe suppression, duplication, retard, réordonnancement, partition, redirection, injection, sessions multi-gateways et source non validée ; `CAP-TIME-01` répète le retard ; `CAP-ACT-01` regroupe clés propres, ordre des messages, nonce réutilisé, délais ignorés et rôle opérateur « selon le scénario » ; `CAP-HOST-*` sont composites (assumé, `implies`). Aucune capacité de divulgation ne porte le propriétaire de la clé (victime ou second pair) : `DISC-01` désigne la clé de la victime dans ADV-C-TLS et celle d'un second pair dans ADV-PEER-X. Le script ne contrôle que `implies` dans un sens. Correction : séparer au moins retard, injection, multi-gateway ; ajouter un paramètre « propriétaire ».

**P2-2. Pair avec rôle opérateur absent.** L.60 : « avec ou sans rôle opérateur selon le scénario ». ACT-01 le mentionne sans le séparer et aucun profil ne le porte (ADV-HOST-OP est un opérateur entièrement contrôlé). Ajouter `ADV-PEER-OP` ou une capacité distincte.

**P2-3. Inclusions d'hôte rompues.** Calculées par script sur la clôture : `ADV-PEER ⊄ ADV-HOST-CLI`, `ADV-PEER ⊄ ADV-HOST-GW`, `ADV-PSK-STATIC ⊄ ADV-HOST-GW`, `ADV-SUCC-CLI ⊄ ADV-HOST-CLI`, `ADV-SUCC-GW ⊄ ADV-HOST-GW`, `ADV-KEM-SK ⊄ ADV-SUCC-CLI`. Un poste Orion entièrement contrôlé est un pair admis malveillant (l.56-60) ; une gateway root détient aussi son PSK statique « différé » et son secret partagé (HOST-01 n'implique ni DISC-06 ni DISC-08). `ADV-HOST-GW` hérite DISC-18 (fichiers du poste Orion) de STORE-READ, sans raison. Aucun résultat actuel n'en dépend (les HOST sont hors revendication), mais l'ordre des rangs annonce une monotonie que les données n'ont pas.

**P2-4. Critère « ambigu » non énoncé.** Question 2 de la demande : fondé pour MEN-11 (« un participant disposant de sa clé de signature »), MEN-15 (« un partenaire »), MEN-28 (« un acteur »), MEN-19 (horloge, l.72-73), MEN-13, MEN-14 et MEN-22 (observables et horizon : AMB-41, AMB-42, AMB-38, AMB-39, déjà au registre). Peu fondé pour MEN-05 (le présentateur est le demandeur ; le producteur le dit lui-même) et non fondé pour MEN-24 : « faire varier le compte, les droits » est une consigne de variation, pas une ambiguïté. Dans le même temps MEN-08, -16, -17, -18, -20, -21, -25, -30 ne nomment pas non plus d'acteur et ne sont pas marqués. Trois natures sont mêlées (acteur non nommé, observable non défini, paramètre à faire varier). Énoncer le critère. MEN-15 omet `ADV-PEER` (un pair qui confirme sans handshake peut avoir sa clé WireGuard et choisir de ne pas s'en servir : l.133 « un partenaire »). Confiance : moyenne.

**P2-5. Énoncé des MEN non porté.** Les 155 sources citent pour chaque MEN la seule amorce `| MEN-NN |` (l.119-148) ; le texte du scénario n'est que paraphrasé dans `note`. Les lots aval ne peuvent pas importer l'énoncé exact du YAML : ils doivent relire le catalogue. Le script vérifie les listes d'obligations de chaque ligne, pas le texte. Citer la cellule complète.

**P2-6. DEV-12 et IMP-04@ml_kem.** Voir 3.1 cond. 4 et 3.5. Le classement « revendiquée » de quatre obligations sous `ADV-IMP-04@ml_kem` précède l'approbation ; la note l'indique, mais le YAML le range avec les revendications du catalogue. Les marquer par un champ `status: dérivée`.

**P2-7. Fiches H-ETAT03.** Conditions 1 à 3 de 3.4 : libellé « établit », IMP-01 non mesurable, contenu identique par backend.

**P2-8. L1 : incohérences internes.** A-AM1-49 est une disposition d'amendement (3.3, L1-5). `OUV-H7` dit « dispositions `absent` non instruites (A-V4-104, -133, -134, A-AM1-49) » alors que A-AM1-49 est `diverges` et que L1-1 ne la nomme pas. L1-2 affirme que A-V4-100 est « le seul texte sur la voie de configuration » : le contrat (l.2805-2807) dit déjà que `static_psk` « reste un mode v5 explicite pour les déploiements qui possèdent déjà ce secret hors bande ». Ce que A-V4-100 ajoute est « par configuration explicite », seulement.

**P2-9. Rattachement de REN-27.** Voir 3.2 cond. 2 (sens de l'inclusion).

**P2-10. 52 profils, 168 entrées « ouvertes ».** Les 168 entrées sont produites mécaniquement (toute obligation d'un MEN sans entrée sous un profil du MEN devient une question, par exemple ETAT-04 sous ADV-GW-ALT). Elles disent un défaut du texte, mais noient les vraies questions. Pour les lots aval, un noyau réduit est plus utilisable : ADV-NET, ADV-NET-L, ADV-FAULT, ADV-PEER, ADV-C-TLS, ADV-C-MLDSA, ADV-C-WG, ADV-C-TLS-MLDSA, ADV-IMP-04, ADV-G-TLS, ADV-G-MLDSA, ADV-GW-ALT, ADV-HNDL, ADV-KEM-SS, ADV-PSK-NEG, ADV-PSK-STATIC, ADV-REQ, ADV-ENR (18). Le reste se range par rang d'inclusion dans le YAML sans devenir un cas d'instance. À définir par les lots TAM/TLA, pas ici.

**P2-11. Profils de divulgation sans mode d'accès.** La règle l.79-81 (usage sans export) est portée par un champ `access` des capacités ; aucun profil ne choisit `export` ou `usage_only`. Un profil à divulgation « après » ne dit pas si l'usage persiste. Le producteur le note (LA-06).

### P3

- **P3-1.** CLE-05 est « revendiquée » sous ADV-ENR sur la ligne §17.1 « fuite de clé privée à l'enrôlement » (l.2685). CLE-05 vise le PSK négocié et les diagnostics ; le rattachement vient de `coverage.yaml` mais paraît lâche. Confiance faible.
- **P3-2.** `ADV-SUCC-CLI` n'inclut ni DISC-07 ni DISC-15 ; `ADV-HNDL-SUCC` (rang 7) n'est donc pas le plus fort des profils de divulgation de clés.
- **P3-3.** OUT-11 s'appuie sur ROTATION l.4335 ; le §17.3 du contrat (« Il ne révoque pas par CRL ni OCSP ») est disponible dans le contrat de négociation.
- **P3-4.** HYP-07 et HYP-17 sont comptées « non justifiée » dans « les 20 HYP » alors qu'elles sont renvoyées (définitions de scénario). Les décomptes de lots importateurs de HYP-07 (51 obligations) risquent d'être lus comme des dépendances d'hypothèse.
- **P3-5.** L'en-tête de `SPEC-ADVERSARY.md` liste en `inputs` des fichiers non lus ou lus partiellement (ADR-005 « non lu », AUD-09, ROTATION). L'aveu est dans le commentaire de chaque ligne et dans `limits` : honnête, mais `inputs` est défini par `RESULT-HEADER.md` comme « fichier lu ».
- **P3-6.** `FLT-01` mêle annulation d'opération et arrêt de processus.

## 5. Résultats des échantillons

**20 HYP, une à une.** Énoncé et portée identiques au catalogue (l.174-193) pour les 20, vérifiés par script (cellules 1 et 2 de chaque ligne) et par comparaison avec la lecture complète. Aucun affaiblissement, aucune HYP ajoutée. Les HC sont proposées « hors catalogue » (`added_to_catalogue: false`). Frontière de ETAT-03 (l.195-200) reprise dans HYP-09, HYP-18 et les fiches.

**Capacités, compromissions et MEN.** Capacités de référence (l.45-73) : toutes reprises (observateur avec transcriptions, réseau actif, pair admis, gateway distincte / clés / hôte, pannes). Manquants : transitions de confiance (P1-2), pair avec rôle opérateur (P2-2). Compromissions (l.88-103) : 14 lignes, chacune a au moins un profil. MEN contrôlés (liste d'obligations contre la ligne, profils contre le texte) : MEN-01, 02, 03, 05, 06, 07, 08, 09, 11, 12, 13, 15, 19, 20, 21, 23, 24, 28, 30 (19). Écarts : MEN-07 et MEN-17 (P1-2), MEN-15 sans ADV-PEER, MEN-24 (P2-4). Aucun MEN n'est affaibli ; aucun n'est ajouté.

**Inclusions de profils : 44 paires calculées, 25 relues sur le fond.** Vraies et correctes (par exemple) : OBS ⊂ OBS-L ⊂ NET-L ; OBS ⊂ NET ⊂ FAULT ⊂ CLOCK-CLI ; NET ⊂ PEER ⊂ PEER-X ; C-TLS et C-MLDSA ⊂ C-TLS-MLDSA ⊂ IMP-04 ; C-TLS-MLDSA ⊂ C-GEN-MIX ; C-TLS-WG ⊂ C-ALL3 ⊂ HOST-CLI ; G-ALL3 ⊂ HOST-GW ; PSK-STATIC ⊂ SUCC-CLI ; HNDL ⊂ HNDL-SUCC ; STORE-READ ⊂ STORE-WRITE ; CA-PQ et INV-KEY ⊂ HOST-OP ; ISSUER-PQ ⊂ ASTRA ; C-TLS-LATE ⊂ SUCC-CLI ; G-TLS-LATE ⊂ HOST-GW. Fausses : voir P2-3 (PEER, PSK-STATIC, SUCC-*, KEM-SK). Aussi ADV-C-ALL3 ⊄ ADV-C-GEN-MIX (l'indicateur `mixed` n'est pas porté par l'hôte contrôlé). Aucun profil n'est affaibli de façon à rendre une obligation vraie ; le risque inverse existe pour les lots (P1-1).

**Obligations : classement vérifié sur 22.** AUT-01, AUT-02, AUT-03, CLE-02, CLE-03, CLE-05, ENR-01, ENR-05, ENR-07, ETAT-01, ETAT-03, ETAT-06, ETAT-07, IDE-02, OBS-01, OBS-03, OBS-04, VIE-02, VIE-03, VIE-04, VIE-06, VIE-09. Toutes les entrées « revendiquées » appuyées sur l.88-103 figurent bien dans la ligne citée (contrôle par script sur les 112 entrées à base catalogue : 0 écart, hors IMP-04 sans `catalogue_row`). Sur les 62 entrées à base contrat (§17.1), 14 tirées au sort relues : cohérentes avec la ligne de tableau citée, rattachement aux profils ADV-NET et ADV-FAULT lecture du producteur. « Hors revendication » : OUT-01, -03, -06 à -10 correspondent aux puces de §17.3 (l.2711-2725) ; OUT-04 à C-09.1-14 et N7 ; OUT-02 voir P1-1 ; OUT-11 voir P3-3 ; OUT-12 repose sur l.101 qui dit « devraient continuer » (garantie candidate), classée « revendiquée » pour l'isolation. « Ouvert » : lacune du texte, non fausse (P2-10).

**AMB-89.** 10 sur 19 du producteur recontrôlées, 8 tirées par moi (3.3).

**Circularité.** Refusées : HC-11 (unicité des empreintes, part d'IDE-02, l.251), HC-13 (confidentialité du trafic capturé, part de CLE-02 selon l.112-113) et HC-16 (composition) : conformes. Renvoyées : HYP-07, HYP-17, HC-14 : définitions de scénario ou paramètres du modèle d'adversaire, conformes ; leur renvoi à SPEC-ADVERSARY est effectif (ADV-NET, ADV-HNDL, ADV-SUCC-*). « Partielle à borner » : HYP-04, 06, 11, 15, 16, 19 et HC-05 ont une borne écrite, utile (par exemple HYP-15 : « Une hypothèse qui exclurait le recul d'horloge est refusée » ; HC-05 : la part ETAT-09 refusée). HYP-11 : la borne est correcte. Déclarées non circulaires, 10 relues : HYP-01, 02, 03, 05, 09, 10, 18, HC-01, HC-12, HC-17. Aucune n'impose un résultat, avec deux réserves : HC-09 (P1-4) et les fiches H-ETAT03 (3.4). IMP-13 : bien restée une propriété (`imp_not_hypotheses`, motif de AUD-GATE) ; HC-09 ne la remplace pas. IMP-09 : importée comme HC-03 avec sa réserve (`non justifiée`, « ne décharge pas CLE-02 »), sans mention de DEC-13 « ouverte sans revue spécialisée » : à ajouter.

**Justifications et références.** Aucune des 20 HYP n'est « preuve importée » au total (HYP-08, 09, 13 ont des facettes importées, mais l'état est celui de la facette la plus faible). Toutes les références (FIPS 203 §3.2-3.3, S08 théorème 4.1, S16 §3.1.5 et lemmes 1 à 7, S18 chap. 4) se retrouvent dans `CORPUS.md` de CMP-01 avec les mêmes repères ; aucune référence ni aucun résultat inventé (contrôle lexical sur RFC, FIPS, auteurs, théorèmes, lemmes, chapitres). Les facettes importées relaient CMP-01 et le disent (S16 : « consultée (partielle) » ; le brouillon non évalué par les pairs figure dans la fiche CMP-01 mais pas dans la facette). « Mesure sur cible requise » n'est jamais présentée comme satisfaite. Grille PQ : 3 objets × 2 modes × 2 arguments = 12 cases ; les 6 cases `static_psk` sont `hors_revendication` (N7), les 6 cases `ml_kem` `ouvert` sans argument revu ; rien n'est revendiqué en `static_psk`. DEV-09 : 3.5.

**Non-vacuité `static_psk`.** NV-01 « non établie », NV-02 « non établie, probablement inatteignable par import » (AUD-08 orion §6, D-46 retiré), correctement portées comme préconditions nommées, avec CT-19 et Q-12. Elles ne sont pas des hypothèses du catalogue. À relier à HC-09 (P1-4).

## 6. Ce que les scripts ne couvrent pas

- Le `.md` n'est pas comparé au YAML (j'ai fait la comparaison à la main : tables de profils, MEN, DEV, capacités concordent ; décompte des écarts non vérifié par le script, A11).
- Statut des MEN (A12), nombre de DEV, nature « renforce/neutre ».
- Fidélité de l'inclusion des profils : elle est calculée à partir des capacités, donc « fausse » n'est détectable que par effet de bord (A4, A4b, A4c) et jamais comme erreur de lecture.
- Contenu des verdicts de circularité, des arguments de non-équivalence, des tests de retrait, des états de NV (H5c, H6c, H9, H9b, H13) : contrôles lexicaux.
- Justesse des liens HYP vers obligations et lots (lecture du producteur, OUV-H6).
- Exactitude de la classe `would_carry` de l'échantillon AMB-89 (seul le décompte est contrôlé).
- Les citations sont vérifiées par sous-chaîne sur une ligne physique, sans vérifier qu'elles disent ce que la note leur prête (A-V4-88 est un exemple).
- Cohérence entre HC et NV / CAP-STO-03 (P1-4).

## 7. Ce que je n'ai pas relu

- ROTATION-CERTIFICATS.md, AUD-09 (hors P-07), AUD-05.md (hors IDX-B-18 et REN-27), AUD-07 en entier, `NOTIONS.md` (lu en extraits via `CORPUS.md`), `ACCEPTANCE-CRITERIA.md` et `formal/AGENTS.md` (consultés pour le format, non revus clause à clause).
- Le contrat v5 hors §2, §11.2, §12, §13, §14, §17, §18, §21 et les lignes citées ; l'ADR hors les 18 dispositions contrôlées.
- Les 60 dispositions `unclear` hors échantillons ; les 41 `same` ou `refined` jamais lues par personne.
- `SPEC-ADVERSARY.md` §8 (projection par outil) : lu en diagonale ; je n'ai pas jugé l'exprimabilité Tamarin, TLA+ ou UPPAAL.
- Aucune source cryptographique primaire (S01 à S47), aucun code Rust. Les facettes « preuve importée » ne sont pas confirmées par moi au-delà de la concordance avec `CORPUS.md`.
- Les 51 obligations ne sont pas toutes relues contre leurs clauses de corps : 22 le sont (§5).

Degré de confiance global : élevé sur les contrôles par script et sur la fidélité des 20 HYP ; moyen sur P1-3 et P1-4 (lecture de bornage) ; moyen sur le tri des MEN ambigus (P2-4) ; faible sur P3-1.


---

# Seconde passe (révision corrigée `5ff517c4`)

Fusion de `formal-v5/spec-b12` par avance rapide (aucun commit de fusion). Contrôle de la version corrigée contre mes constats, mes approbations et le catalogue rouvert (l.31-32, l.56-66, l.90-103, l.125, l.135, l.150-155).

Verdict final : **accepté avec réserves**. Les quatre P1 sont levés ; aucun P0. Restent des réserves P2 (§S.5), dont une à corriger avant d'importer un profil d'hôte contrôlé.

## S.1 Commandes et sorties

```text
$ python3 formal/specification/reference/spec-adversary/check_adversary.py
capacités: 67  profils: 55  inclusions (paires, clôture): 261
sources: 196  MEN: 30  obligations: 51  grille PQ: 12  écarts: 12
entrées d'obligations : revendiquées 179, hors revendication 63, ouvertes 181
ambiguïtés adressées à SPEC-ADVERSARY : ['AMB-38', 'AMB-39', 'AMB-41', 'AMB-42'] ; traitées : ['AMB-38', 'AMB-39', 'AMB-41', 'AMB-42']
errors: 0

$ python3 formal/specification/reference/spec-hypotheses/check_hypotheses.py
hypothèses: 20  candidates: 21  fiches H-ETAT03: 4  sources: 87
états des 20 HYP: {'non justifiée': 13, 'mesure sur cible requise': 6, "décision d'exploitation": 1}
circularité (HYP + HC): {'non_circulaire': 27, 'partielle_a_borner': 8, 'non_hypothese_renvoyee': 3, 'circulaire_refusee': 3}
états des HYP hors renvoyées (HYP-07, HYP-17): {'non justifiée': 11, 'mesure sur cible requise': 6, "décision d'exploitation": 1}
arêtes hypothèse vers hypothèse: 42  échantillon AMB-89: 19
...
errors: 0
```

Code de sortie 0 pour les deux. Les décomptes du coordinateur (67, 55, 20, 21, 4) sont exacts. Le YAML porte 13 cases de grille PQ (12 plus la variante `ADV-HNDL-SYM`) alors que le script en affiche 12 : à clarifier, sans effet.

## S.2 Mutations rejouées

Mes 42 mutations sur un clone du dépôt corrigé, plus 10 nouvelles (N1 à N10). Les sept mutations non détectées en première passe :

| Id | Première passe | Seconde passe |
| --- | --- | --- |
| A11 DEV-12 retiré | non | **détecté** (« DEV-12 : écart absent ») |
| A12 MEN-22 passé à couvert | non | **détecté** (critère d'ambiguïté) |
| H5c argument bidon contenant « orne » | non | **détecté**, mais voir N1 |
| H6c test de retrait vidé | non | **détecté** (sans lien avec ETAT-03) |
| H9 HC-11 reclassée non circulaire | non | **détecté** (reclassification sans motif) |
| H9b idem, argument bidon | non | **détecté** |
| H13 non-équivalence remplacée par l'obligation | non | **non détecté** |

Les 35 autres sont détectées comme avant. Nouvelles mutations :

| Id | Mutation | Détectée |
| --- | --- | --- |
| N1 | HYP-04 : argument bidon qui nomme FRA-01 et contient « borne » | **non** |
| N2 | HC-11 reclassée avec un motif quelconque | oui, seulement par le décompte `summary_counts` |
| N3 | HC-09 : réintroduit la modification de `network.toml` | **non** |
| N4 | `part` retirée des revendications d'hôte | oui |
| N5 | appartenance revendiquée en `static_psk` | oui |
| N6 | MEN-17 sans ADV-TRUST | oui |
| N7 | ADV-TRUST réduit à 2 capacités sur 4 | oui (capacités orphelines) |
| N8 | ADV-PEER retiré du noyau | oui |
| N9 | fiche `static_psk` qui revendique l'appartenance | **non** |
| N10 | condition L1-5 retirée | oui |

Reste non détecté : H13, N1, N3, N9. Les contrôles de contenu (circularité, non-équivalence, énoncé d'une fiche, texte d'une hypothèse candidate) sont encore lexicaux ou absents. Deux mutations font planter le script au lieu de le faire échouer proprement (A3b : `KeyError: 'not_stated'` ; A6 : `RecursionError` après 104 erreurs) ; le code de sortie reste non nul.

## S.3 Constats de la première passe

| Constat | État | Motif |
| --- | --- | --- |
| P1-1 hôtes contrôlés | **levé** (une réserve nouvelle, N-1) | Les cinq obligations de l.103 portent `part` des deux côtés : revendiquée (isolation des autres pairs et gateways) et hors revendication (comportement et secrets de l'hôte, OUT-11 pour le poste, OUT-12 pour gateway et opérateur, base S-108). HOST-OP est traité comme HOST-GW. CLE-05 et ENR-07 sous HOST-GW passent de « hors revendication » à « ouvert » (MEN-24), puisque l.103 ne les cite pas : juste. Le script exige `part`. Mais le texte de `part` omet « dont les clés, registres et autorisations restent indépendants » de l.103 : voir N-1 |
| P1-2 transitions de confiance | **levé** | `CAP-ENV-01` à `-04` couvrent activation, expiration, remplacement ; révocation à toute étape (identité valide au mTLS puis révoquée, l.150-152) ; réadmission, rechargement, fin du compteur ; états différents aux deux bouts (l.31-32). `ADV-TRUST` étend ADV-FAULT, n'affaiblit aucun profil et n'ajoute aucune revendication : ses neuf entrées sont « ouvertes ». MEN-06, 07, 17 y sont rattachés (script : N6, N7). ADV-TRUST n'est pas sous les profils d'hôte : à noter, sans conséquence |
| P1-3 ETAT-03 par mode | **levé** | `freshness` en `both`, `membership` en `ml_kem` ; en `static_psk` l'appartenance est dans une liste `not_stated` (C-TLS, C-WG, C-TLS-MLDSA, IMP-04), ni revendiquée ni ouverte, conforme à N3 et à DEC-12. Le script refuse l'appartenance en `static_psk` (N5). La phrase C-13-93 reste une question ouverte distincte sous IMP-04@static_psk. Réserve : N-2 |
| P1-4 HC-09 | **levé** | L'énoncé ne contient plus l'interdiction de modifier `network.toml` ; l'édition suivie d'un rechargement ou d'un redémarrage (CAP-STO-03, NV-01, §14) est nommée « hors de l'hypothèse ». Circularité refaite en `partielle_a_borner` avec une borne écrite, TLA-02 « avec et sans ». Elle n'est plus circulaire : elle écarte les écrivains non sérialisés (un contre-exemple de ETAT-01), pas les écrivains internes, et le texte le dit (« elle en supprime un contre-exemple »). Le texte diffère d'IMP-30 : écart consigné dans la note. Aucun script ne verrouille cette restriction (N3) |
| P2-1 capacités | **levé** | NET-01 scindée (livraison, redirection NET-06, injection NET-07, multi-gateways NET-08), TIME-05 (rejeu), ACT-04 à 06, FLT-05 (annulation) ; paramètre `owner` sur les divulgations |
| P2-2 pair avec rôle opérateur | **levé** | `ADV-PEER-OP` et `CAP-ACT-06` |
| P2-3 inclusions d'hôte | **levé** (une contestation retenue) | Recalculé : PEER ⊂ HOST-CLI, PSK-STATIC et SUCC-GW ⊂ HOST-GW, SUCC-CLI ⊂ HOST-CLI, KEM-SK ⊂ SUCC-CLI sont vraies. DISC-18 n'est plus portée par HOST-GW |
| P2-4 critère « ambigu » | **levé** | Critère écrit (acteur non nommé aux lectures non comparables, ou observable non défini rattaché au registre) et contrôlé par script (A12). Ambigus : MEN-11, 13, 14, 15, 19, 22, 28 ; MEN-05 et MEN-24 `couvert` ; MEN-15 inclut ADV-PEER |
| P2-5 énoncé des MEN | **levé** | `statement` et `statement_source` pour les 30, comparés à la baseline |
| P2-6 DEV-12 | **levé** | « dérivée, à confirmer » ; direction corrigée |
| P2-7 fiches | **levé** | Colonne « Ce qu'elle énonce », `imp01_nature`, `identical_content_note` |
| P2-8 L1 | **levé** | L1-1 à L1-7 présentes, OUV-H7 et L1-2 corrigés |
| P2-9 REN-27 | **levé** | Sens de l'inclusion corrigé, texte vérifié |
| P2-10 noyau | **levé en partie** | 19 profils (mes 18 plus ADV-TRUST), règle de sortie, champ `tier` contrôlé (N8). Mais deux obligations n'ont aucun profil du noyau pour leur revendication : IDE-04 (profils CA et OOB, l.101) et OBS-05 (profils d'hôte et STORE-READ). Le critère écrit (« porté par une ligne l.90-103 ») ne correspond pas au noyau (C-TLS-LATE, KEM-SK, INV-COPY, CA-* sont portés par l.96-101 et restent au registre). La règle de sortie couvre le cas : N-3 |
| P2-11 accès | **levé** | `access` sur chaque divulgation d'un profil ; « après » ou « différé » exige `export` (script) |
| P3-1 CLE-05 / ADV-ENR | **levé en partie** | Gardée avec la note « rattachement lâche » : acceptable (voir S.4) |
| P3-2 SUCC-CLI | **levé en partie** | DISC-07 ajoutée ; DISC-15 contestée (voir S.4) |
| P3-3 OUT-11 | **levé** | clause C-17.3-07 du contrat |
| P3-4 HYP-07 et HYP-17 | **levé** | Les décomptes séparent maintenant les HYP renvoyées (11 / 6 / 1) |
| P3-5 `inputs` | **levé** | ADR-005 retiré des `inputs` du livrable adversaire |
| P3-6 FLT-01 | **levé** | FLT-05 séparée |

## S.4 Avis sur les trois contestations

1. **`ADV-PEER ⊄ ADV-HOST-GW` : acceptée.** Le catalogue l.61-66 décrit la gateway adversaire par sa clé divulguée, sa distinction et le contrôle de son hôte ; aucune ligne ne lui donne l'identité d'un pair admis. Mon constat supposait un hôte gateway pair du réseau : l.56-60 vise « son poste », celui d'un client. Retiré.
2. **DISC-15 hors de `ADV-SUCC-CLI` : acceptée.** La clé X25519 d'invitation est détenue par l'opérateur (l.100, ENR-07 : détruite selon son cycle de vie ; CAP-DISC-15, détenteur opérateur). Elle ne fait pas partie des « clés ou secrets » d'un acteur client (l.146). Sa présence dans ADV-HOST-OP suffit. Retiré. Le texte du §3 du `.md` a une phrase mal formée (« il l'était jamais dit plus fort que ADV-HOST-* ») : à reformuler.
3. **CLE-05 sous `ADV-ENR` gardée avec une note : acceptée.** CLE-05 s'applique à « fichiers échangés sans clé privée » seulement par un rôle partiel de C-17.1-29 ; la ligne §17.1 l.2685 est bien la seule ligne du contrat qui parle de secrets hors du poste. La note « rattachement lâche » suffit ; ce n'est pas une revendication nouvelle.

## S.5 Constats nouveaux

**N-1 (P2). `part` revendiquée sans la qualification de l.103.** L.103 : « l'isolation des autres pairs et gateways *dont les clés, registres et autorisations restent indépendants* ». Le champ `part` (`adversary.yaml`, cinq obligations sous trois profils, base S-108) écrit « isolation des autres pairs et gateways » et omet la qualification. Sous `ADV-HOST-OP` (qui détient CA-PQ, CA-TLS et le registre d'invitations) aucun autre pair n'est indépendant : sans la qualification la part est fausse, avec elle elle est vide. Le même texte, identique pour les cinq obligations, ne dit pas quelle propriété d'isolation chaque obligation porte (IDE-02 : changer de pair ; CLE-02 : secrets d'un autre pair ; ETAT-07 : slot d'un autre pair). Correction : restaurer la qualification mot pour mot, énoncer la part par obligation, et pour HOST-OP dire que la part revendiquée porte sur les gateways et pairs d'un autre domaine de confiance. Les profils d'hôte sont au registre, hors noyau : aucun lot ne les importe par défaut ; la correction doit précéder tout usage.

**N-2 (P2). `freshness` et `membership` ne sont définis que dans SPEC-HYPOTHESES.** `adversary.yaml` et `SPEC-ADVERSARY.md` utilisent les deux étiquettes pour classer ETAT-03 sans en donner l'énoncé ni la source (DEC-12, N3). Correction : une définition d'une phrase par énoncé dans le vocabulaire du YAML, avec renvoi à la fiche H-ETAT03.

**N-3 (P2). Critère du noyau non conforme au noyau.** Voir P2-10 : ajouter IDE-04 et OBS-05 à la liste des obligations qui sortent du noyau, ou ajouter un profil CA et un profil de lecture au noyau, et réécrire le critère pour qu'il décrive le noyau réel.

**N-4 (P3). Scripts.** H13, N1, N3 et N9 restent non détectés (contrôles de contenu lexicaux) ; deux plantages d'exécution (A3b, A6). Aucun n'est bloquant.

**N-5 (P3). Textes périmés.** Description de `ADV-IMP-04` : « Proposition d'AUD-GATE §5 » alors que le statut est `admis` ; description d'`ADV-KEM-SK` : « avant son effacement » alors que DISC-07 couvre maintenant « après ». Le champ `status: admis` rend le profil admis sous les conditions de §3.1, pas inconditionnellement : la mention figure dans `adv_imp_04.status` et dans les approbations, pas dans le champ du profil.

Régressions cherchées et non trouvées : ADV-TRUST n'affaiblit ni ne renforce un autre profil (il étend ADV-FAULT, n'est étendu par personne, aucune revendication) ; les capacités d'environnement ne sont portées que par lui ; `ADV-HNDL-SYM` n'ajoute aucune revendication (case ouverte) ; HC-09 n'est plus circulaire (réserve N3 : non verrouillée par script) ; aucune formulation ne laisse croire à un verdict (« ouverte », « non énoncée », « dérivée, à confirmer », « énonce » à la place d'« établit »).

## S.6 État de mes approbations

| Approbation | Reprise | État |
| --- | --- | --- |
| ADV-IMP-04 | `adversary.yaml` `adv_imp_04.status`, `reviewer_approvals` AP-01, DEV-01, approbations du `.md` | **fidèlement reprise, non élargie** : les cinq conditions sont portées (deux instances, NV-01 et NV-02, appartenance non énoncée, « dérivée, à confirmer » avec l'argument à écrire, IMP-04 nécessaire). Le statut de profil « admis » doit se lire « admis sous condition » (N-5) |
| REN-27 | AP-02, §5, D1 | **reprise** : rattachement à `ADV-C-TLS-MLDSA@ml_kem`, sens de l'inclusion corrigé, écart avec gate.yaml consigné |
| AMB-89 L1 | `amb_89.opinion.conditions` L1-1 à L1-7, AP-H01 | **reprise, non élargie** : L1-1 corrigée (A-V4-104, -133, -134 incluses, A-AM1-49 exclue), L1-5 à L1-7 portées. Le script exige L1-5 (N10) |
| Quatre fiches H-ETAT03 | `reviewer_approval` par fiche, AP-H02 à H05, colonne « énonce » | **reprises** : les cinq conditions sont portées dans chaque fiche. Les fiches `static_psk` reprennent aussi les conditions sur IMP-01, vide dans ce mode : sans effet. Aucune fiche déchargée, mesure non disponible |
| DEV-01 à DEV-12 | `deviations[].reviewer_decision`, AP-03 | **reprises** : DEV-02 à 07, 10, 11 approuvés ; DEV-01, 08, 09, 12 sous condition, appliquée (DISC-07 « après », `ADV-HNDL-SYM`, direction de DEV-12) |

Aucune condition n'est élargie. Les cinq entrées « approuvé sous condition » du producteur reprennent mon texte sans l'alléger.

## S.7 Ce que je n'ai pas relu en seconde passe

Le diff complet des 2730 lignes ajoutées : j'ai relu les données par script (capacités ENV, ADV-TRUST, `part`, `not_stated`, HC-09, fiches, L1-1 à L1-7, DEV, noyau, inclusions) et les sections « Corrections après revue B12 » des deux `.md`. Je n'ai pas relu les 41 sources ajoutées une à une (le script vérifie leurs citations à la baseline) ni la projection par outil des nouvelles capacités.
