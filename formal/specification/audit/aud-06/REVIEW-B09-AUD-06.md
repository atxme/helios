---
task: AUD-06
batch: B09
repo_sha: 876aab33d67f6f4697a4e8a375c818d58cad2ed2   # remise du producteur (branche formal-v5/aud-06, issue de f3260fa2) ; sources normatives figées à fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: AGENTS.md
    git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328   # git rev-parse 876aab33:AGENTS.md ; lignes 1-120 lues (source de vérité, invariants gateway)
  - path: formal/AGENTS.md
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3   # lu en entier
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf   # lu en entier
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5   # lu en entier
  - path: formal/specification/audit/aud-06/AUD-06.md
    git_blob_or_sha256: 8896d2845ef087f196928db78f95528f54862eac   # lu en entier
  - path: formal/specification/audit/aud-06/implicit.yaml
    git_blob_or_sha256: c47beaba7c54aef0d285f1fdaa198b35bb46b5f4   # chargé par script ; champs lus pour 25 des 29 entrées (IMP-03, IMP-06, IMP-08, IMP-09 lues dans le rendu de AUD-06.md), les 5 nécessaires en entier
  - path: formal/specification/audit/aud-06/check_implicit.py
    git_blob_or_sha256: ba9611192a8563d747cb5fbfd58657be5cc2542f   # lu en entier et rejoué
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # git rev-parse fced071d:... ; lignes 40-60, 150-215, 625-775, 1366-1382, 1500-1625, 1650-1745, 1775-1870, 1958-2012, 2112-2180, 2260-2380, 2448-2456, 2614-2730, 2850-2880 lues ; reste interrogé par recherche de termes
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f   # catalogue : HYP-01 à HYP-20, ETAT-*, VIE-*, CLE-*, AUT-*, FRA-*, OBS-*, IDE-*, FIL-*, ENR-*, MEN-06/07/15 à 18/22/23/26 lus
  - path: docs/specification/ROTATION-CERTIFICATS.md
    git_blob_or_sha256: e14b521aff0cf643fcbfed761ee5e884072e2627   # lecture partielle (lignes 148-160, 505-535, 1776-1790, 1960-1990, 2852-2866, 2944-2985, 3050-3066, 3246-3330, 3410-3418, 3745-3770, 4286-4298) et recherche de termes ; non lu en entier
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2   # lignes 1-20, 111-122, 464-500 lues ; reste interrogé par recherche
  - path: formal/governance/OPEN-QUESTIONS.md
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf   # lignes 11-19 (Q-01 à Q-09)
  - path: formal/governance/DECISIONS.md
    git_blob_or_sha256: d868d6ec1fa65be263d2b5721d3f7e5a6f41f7e7   # DEC-12 à DEC-15
  - path: formal/specification/audit/aud-07/AUD-07.md
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d   # lignes P03, P22 à P24
  - path: formal/specification/audit/aud-04/AUD-04.md
    git_blob_or_sha256: 76b123ffc2f60ce53eab193d7ce3ca852a826ef5   # git rev-parse cc603eae:... ; renvois RN-20 à RN-27 et points B03/B04 « renvoi AUD-06 »
  - path: formal/specification/audit/aud-04/REVIEW-B09-AUD-04.md
    git_blob_or_sha256: 0270a0fe36fbbfc81e85e0def79e5dc28dd5d3de   # git rev-parse 605adf49:... ; constats touchant les renvois vers AUD-06
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-06/check_implicit.py
bounds: >-
  n/a (lecture seule, aucun outil de preuve, aucun build). Échantillons : 14 entrées sur 24 non nécessaires (graine 4217) ; 12 obligations sur 51 (graine 7731), tirages par random.Random(graine).sample sur la liste triée.
verdict: ouverte   # le registre revu reste ouvert (non arbitré) ; avis du relecteur : accepté sous corrections
limits: >-
  Relecture sans exécution : aucun comportement de WireGuard, QUIC, TLS, TPM, DPAPI ni du Rust n'a été observé. ROTATION-CERTIFICATS.md (4440 lignes) et le contrat (3145 lignes) n'ont pas été lus en entier ; 4 des 29 entrées (IMP-03, IMP-06, IMP-08, IMP-09) n'ont été lues que dans le rendu de `AUD-06.md` (voir §9). Aucun second relecteur : les objections P1 ci-dessous ne sont pas levées.
reviewer: relecteur indépendant de B09 (Claude Sonnet 5.5), distinct du producteur
artifacts: n/a (aucun artefact hors Git)
---

# Revue indépendante de AUD-06 / B09 : exigences implicites

## 1. Avis global

**Accepté sous corrections.** Aucun P0. Le registre est utile et son contrôle mécanique est sain (citations littérales, identifiants, décomptes). Mais trois constats P1 changent l'énoncé ou le statut d'entrées, et le producteur n'a pas lu `ROTATION-CERTIFICATS.md` ni les passages de l'ADR-005 qui énoncent déjà deux exigences retenues comme implicites. Ces objections P1, tant qu'elles ne sont pas levées par leur auteur ou par un second relecteur (`DEC-13`), interdisent de s'appuyer sur IMP-04, IMP-15 et IMP-18 telles quelles dans la suite de la campagne.

| Priorité | Nombre |
| --- | ---: |
| P0 | 0 |
| P1 | 3 |
| P2 | 12 |
| P3 | 8 |

Exigences implicites manquantes : 6 (§6).

## 2. Reproduction et portée du script

Rejoué depuis la racine du worktree : `python3 formal/specification/audit/aud-06/check_implicit.py` rend le code 0, `errors: 0`, et les 26 lignes de décomptes sont identiques, ligne à ligne, à celles du §9 et du §12 de `AUD-06.md` (29 entrées ; 5/11/13 ; 24 entrées avec HYP, 17 HYP distinctes, 13 avec Q, 3 avec la résiduelle, 2 sans recouvrement ; 70 citations ; 21 candidats écartés ; 23 renvois AUD-04 dont 8/4/11 ; 9 points AUD-07 ; 14 trous CMP-01 ; 79 `unclear`).

Ce que le script garantit réellement : existence et unicité des identifiants ; énumérations ; références `HYP`, `Q`, `MEN`, obligations et clauses de l'index existantes ; chaque citation est une sous-chaîne littérale d'une ligne de l'intervalle cité, à la baseline, et l'intervalle recoupe la clause AUD-01 ; les 23 renvois AUD-04, les 9 points AUD-07 « non spécifié », G1 à G13, les 8 lacunes AUD-03 et les 79 `unclear` sont tous traités ; le tirage d'auto-contrôle est reproductible ; les blobs de l'en-tête sont exacts (je les ai tous revérifiés : 0 écart).

Ce qu'il laisse passer :

1. La **pertinence** d'une citation : la sous-chaîne existe, rien ne dit qu'elle soutient l'exigence. Les numéros de ligne cités dans les champs libres (`scenario`, `not_excluded_by`, `note`, `reason` des écartés) ne sont pas contrôlés.
2. La **nécessité**, la non-circularité et le recouvrement : un `overlap` n'est contrôlé que sur l'existence des identifiants (voir P1-1, P2-8).
3. Le motif d'un écart (`DIS-nn`) : seul sa longueur (40 caractères) l'est.
4. Les décomptes sont **tautologiques** : le bloc de `AUD-06.md` est rendu par un générateur local non versionné (aveu du §0 de `AUD-06.md`) à partir du même YAML, puis comparé à lui-même.
5. L'auto-contrôle ne contrôle que la reproductibilité du tirage, pas que la relecture a eu lieu ; le champ `result` n'a qu'une longueur non nulle à tenir.
6. Fragilité : le script lit AUD-04 par `git show cc603eae`, commit qui **n'est pas un ancêtre** de la remise (`git merge-base --is-ancestor cc603eae 876aab33` échoue). Il ne rejoue que dans un dépôt qui détient cette branche ; et AUD-04 a été revu depuis (`605adf49`).

## 3. Constats

### P1

**P1-1 · IMP-15 : la seconde moitié de l'exigence est l'obligation `ETAT-05` reformulée (circularité).**
- Preuve. `implicit.yaml`, IMP-15, `statement` : « la restauration que le backend exécute en cas d'échec ne peut elle-même échouer sans que l'échec soit détectable par le contrôleur **et conserve une responsabilité de nettoyage** ». Catalogue, `ETAT-05` : « Une restauration échouée ou interrompue garde une responsabilité de nettoyage. » `MEN-16` : « ou échouer pendant la restauration ». L'argument de nécessité de l'entrée dit lui-même que « ETAT-05 exige une responsabilité de nettoyage persistante ».
- Pourquoi c'est un P1. `formal/ACCEPTANCE-CRITERIA.md`, « Absence de circularité » : une hypothèse ne peut pas être équivalente à l'obligation. Adoptée en `hypothese` ou `ifc`, la moitié « conserve une responsabilité de nettoyage » garantirait par construction `ETAT-05` dans le modèle. Le statut `à confirmer` et le reste de l'énoncé ne sont pas en cause.
- Correction attendue. Restreindre l'énoncé à ce qui est propre au composant tiers : la synchronisation backend est tout-ou-rien pour le pair visé et l'échec de sa propre restauration est rendu **observable** par le contrôleur. Retirer toute mention de la responsabilité de nettoyage (portée par `ETAT-05`) et corriger le champ `non_circularity` en conséquence.
- Vérifié : lecture de l'entrée, de `ETAT-05` et de `MEN-16` dans le catalogue à la baseline.

**P1-2 · IMP-18 : l'énoncé est déjà écrit (clause fermée), et sa prémisse « la promotion ne retire pas le PSK » est contredite côté gateway par un texte non lu.**
- Preuve. (a) Contrat §12.2, l. 1819-1820 : « les cas suivants, et seulement ceux-là » ; l'entrée cite elle-même cette ligne (`C-12.2-11`). (b) `AUD-07.md` P22 classe ce point « interdit/figé ([V-PSK-LIST]) » avec « cohérent avec le test "rotation cliente sous trafic, sans changement du PSK négocié courant" » ; ce test figure à `ROTATION-CERTIFICATS.md` l. 4293. (c) Contrat §15.4, l. 2616 : « Une rotation exige `systemctl restart heliosd` » ; `ROTATION-CERTIFICATS.md` l. 3750-3757 : « Toute bascule programmée est donc un redémarrage — `activation_at`, `not_after` » ; contrat §12.5, l. 2122-2124 : « tous les slots négociés sont donc vidés au démarrage ». Donc, côté gateway, une promotion ou une expiration de leaf aboutit **par redémarrage** à vider les slots. (d) `ROTATION-CERTIFICATS.md` l. 2971 : « Pour un client, `peer remove` reste la révocation immédiate de référence ». Le producteur déclare n'avoir pas lu ce document.
- Pourquoi c'est un P1. L'entrée est comptée parmi les 29 comme exigence **implicite** alors que sa moitié « ne retire pas le PSK sans les six causes » est une clause écrite fermée (la définition du lot exclut ce cas) et que sa moitié « promotion » est fausse ou mal posée côté gateway. Le décompte (29, 13 `à confirmer`, famille `state-invariant`) et la conséquence pour la modélisation (une hypothèse « le PSK survit à la promotion » serait contraire au contrat) changent.
- Correction attendue. Retirer IMP-18 du registre ou le requalifier : (i) la part écrite devient un écart `written` ; (ii) ce qui reste est une **ambiguïté** sur l'intention pour `not_after` et la révocation par objet signé côté client (AUD-05 / AUD-07 E-05, E-06), à renvoyer, avec `MEN-28` comme scénario concerné ; (iii) citer le redémarrage de rotation (l. 2616, §12.5). Corriger le décompte à 28 entrées, 12 `à confirmer`.
- Vérifié : lecture des lignes citées dans le contrat, `ROTATION-CERTIFICATS.md`, `AUD-07.md` P22 ; je n'ai **pas** lu l'ADR-008 ni le code d'Astra.

**P1-3 · IMP-04 : statut `nécessaire` et nature (`propriete`) non établis pour ce qui est en réalité une restriction d'une revendication écrite, sous un adversaire que le catalogue ne nomme pas.**
- Preuve. L'énoncé est négatif : « Aucune propriété ne peut donc s'appuyer sur la preuve de handshake [...] la revendication "le commit exige la clé privée WireGuard" est restreinte à `ml_kem` ». Ce n'est pas une condition qui rend une propriété vraie, mais l'aveu qu'une phrase du contrat (§13 étape 8, l. 2332-2333 : « mais jamais la committer ni relever le plancher ») est fausse sous une capacité adverse supplémentaire : connaître le PSK statique (scénario de l'entrée, corrigé à l'auto-contrôle). La ligne d'adversaire du catalogue (« Clés TLS et ML-DSA du même client, clé WireGuard intacte », sans PSK) n'inclut pas cette capacité ; sans elle, l'engagement échoue avant la pose (étape 5, l. 2275-2279) et la phrase tient. `DEC-12` impose déjà « deux énoncés par mode » ; `AUD-03` K-07 relève l'absence de grille par mode.
- Pourquoi c'est un P1. Le statut `nécessaire` (« la propriété est fausse sans l'exigence ») est atteint par un glissement : la propriété n'est fausse que si l'on ajoute une capacité adverse hors catalogue ; l'énoncé omet cette capacité ; et la classe correcte est une **limite de portée d'une revendication** (relève d'`AUD-04`/`AUD-05` et de `DEC-12`), non une hypothèse de modèle. Un modeleur qui lirait l'énoncé tel quel ne saurait pas quel adversaire modéliser.
- Correction attendue. Reformuler : « En `static_psk`, pour un adversaire qui connaît le PSK statique et possède les clés TLS et ML-DSA, un handshake observé après la pose peut provenir du pair légitime » ; classer comme limite de revendication avec renvoi à `DEC-12` et à la ligne 2332-2333 ; ne garder `nécessaire` que si `AUD-GATE` admet cet adversaire dans le catalogue, sinon `à confirmer`. Ajuster le décompte des `nécessaire` en conséquence (5 → 4 dans le second cas).
- Vérifié : lecture du contrat l. 2275-2279, 2318-2335, du catalogue l. 90-93 et de `DEC-12`.

### P2

**P2-1 · IMP-01 et IMP-02 : leur conjonction, avec `HYP-09`, entraîne la clause « handshake avec le candidat » d'`ETAT-03`.** « Toute valeur postérieure à la référence est postérieure à la pose » (IMP-01) et « la valeur ne change que sur un handshake abouti » (IMP-02), plus `HYP-09`, donnent presque directement l'implication de l'obligation sur le plan de données. La non-circularité de chaque entrée prise seule est argumentée ; la conjonction ne l'est pas. Correction : l'écrire au §7 et au champ `non_circularity`, rappeler que ce sont les candidats de contenu de `H-ETAT03` (`DEC-12`), jamais déchargés sans mesure sur cible, et que la confirmation valide, la transaction et le pair restent à prouver. Voir aussi P2-2.

**P2-2 · IMP-01 : énoncé incomplet, et portée par mode non dite.** (a) L'énoncé borne les handshakes « entre la référence et la prise d'effet », mais un handshake à l'ancien PSK, abouti **avant** la lecture de référence et publié **après** (retard de publication de `HYP-18`, `Q-01` « observation ancienne »), fait la même faute : la référence est périmée. Il manque la condition « la lecture de référence est à jour (tout handshake abouti avant la lecture est déjà publié) » ; sans elle, le modèle qui adopte IMP-01 garde ce contre-exemple (voir §6, M-4). (b) En `static_psk` le candidat égale l'ancien PSK : l'exigence est vide dans ce mode, ce que l'énoncé ne précise pas. Cherché sans succès dans le contrat une clause qui exclurait le scénario : « Il n'y a jamais deux PSK valides » (l. 1862) dit que la pose est atomique, pas que lecture de référence et pose le sont ; « immédiatement avant la mutation » (l. 2288) n'est pas une exclusion. Le scénario reste réel.

**P2-3 · IMP-02 : le scénario repose sur un backend hypothétique, et l'énoncé est celui que `HYP-18` et `Q-01` demandent de déclarer.** « valeur = maintenant moins un âge » n'est pas le backend gateway examiné (`Option<SystemTime>` absolu, D-01) ; le contrat parle d'une « valeur brute » (l. 1601-1602). Le noyau et WireGuard-NT ne sont pas lus. `HYP-18` demande de « déclarer la provenance [...] et les remises à zéro possibles » et `ETAT-03` de « justifier la relation entre la preuve demandée et le contrat du backend » : IMP-02 est le contenu de ce contrat d'interface, pas un présupposé caché. Le statut `nécessaire` tient pour la propriété abstraite ; Correction : énoncer la version unilatérale suffisante (« toute valeur non nulle publiée après la référence correspond à un handshake abouti postérieur à la dernière remise à zéro »), décrire le scénario comme condition d'un contrat d'interface plutôt que comme un fait du backend, et dire que `HYP-18` n'est pas « partielle » pour la provenance mais **le réceptacle** de cette exigence.

**P2-4 · IMP-14 : le scénario suppose qu'une annulation laisse une écriture backend en vol, ce que le texte cité contredit dans l'autre sens.** Le préambule (l. 44-47) dit que vérification, écriture backend et insertion forment « une seule section sérialisée » ; le rollback emprunte le même sérialiseur (l. 1553-1559). Le dépassement n'est possible que si l'annulation de la tâche quitte la section avec la requête émise : c'est `MEN-16` (« une opération backend peut agir avant que son retour soit reçu ») qui l'admet, pas le contrat. Le statut `nécessaire` se fonde donc sur le catalogue plus une lecture de l'implémentation. De plus la version FIFO par pair est plus forte que nécessaire : « toute opération compensatrice n'est émise qu'après quiescence ou annulation effective de l'opération en vol » suffit. Correction : citer `MEN-16` comme fondement, énoncer la version faible, garder la FIFO en option d'`ifc`.

**P2-5 · IMP-13 : mécanisme sur-prescrit.** La version suffisante est « le plancher persisté est monotone sous tout écrivain légitime, hors abaissement local explicite » (contrat l. 1723, 2359-2362) ; l'exclusion mutuelle et la relecture sous verrou sont une manière de l'obtenir. Le scénario (`peer add` relit puis réécrit tout le fichier) reste réel et aucun texte lu ne l'exclut (l. 2359 ne traite que le hot-reload). Correction : reformuler en propriété de monotonie. Voir aussi §6, M-2.

**P2-6 · Échelle de statuts : deux axes confondus (nécessité et vérifiabilité).** La définition du §1 de `AUD-06.md` range sous `à confirmer` ce qui « dépend d'un fait que le dépôt ne permet pas d'établir ». Appliquée uniformément, IMP-03 (résolution de `last_handshake` « non visible dans le dépôt ») et IMP-08 (comportement de WireGuard et du routage, « non lu ») seraient `à confirmer`, alors qu'elles sont `plausible` ; inversement IMP-06 et IMP-07 reçoivent un argument de nécessité de même force que IMP-03 (« le renouvellement échoue systématiquement », « Orion renégocie un tunnel sain ») mais restent `à confirmer`. Les 5 `nécessaire` sont tous de la même famille d'effets (preuve de handshake, plancher, ordre) : l'échelle ne dit pas si IMP-06/07 sont sous-estimées. Correction : ajouter un second champ (`vérifiable par` : lecture, mesure sur cible, décision) et appliquer la règle de façon uniforme ; réexaminer IMP-03, IMP-06, IMP-07, IMP-08.

**P2-7 · IMP-06 : bornes trop faibles pour la propriété qu'elles servent.** L'énoncé exige un handshake « au plus toutes les 150 s » ; or 150 s est précisément le seuil d'Orion, et la période d'observation est de 10 s (contrat l. 759). Pour qu'Orion ne renégocie pas un tunnel sain, il faut « intervalle maximal + période d'observation + latence de lecture < 150 s » (et < 300 s côté gateway). Avec rekey à 120 s et un keep-alive de 25 s de part et d'autre, la marge est de l'ordre de quelques secondes (calcul à partir des valeurs écrites ; le comportement réel de WireGuard n'a pas été observé). Correction : reformuler avec la marge ; renvoyer à `Q-06`.

**P2-8 · IMP-16 et IMP-17 : recouvrement total avec `Q-07` selon le texte même du producteur, et énoncé disjonctif.** `status_reason` d'IMP-16 : « Recouvre entièrement Q-07 [...] l'exigence manquante est de spécifier, non d'inférer » ; `overlap.level` : `partial`. L'énoncé d'IMP-16 est une **disjonction** (état stable, ou relecture avant signature) : c'est une décision à prendre, pas une hypothèse de modèle ; le garde-fou « le lot ne devait pas arbitrer » est respecté, mais le registre présente comme exigence ce qui est une alternative. `ROTATION-CERTIFICATS.md`, non lu, réduit la portée : côté gateway les transitions de leaf sont des redémarrages (l. 3750-3757, `ETAT-08` invalide les transactions pendantes), et la révocation d'un client en cours de transaction est écrite (`peer remove`, contrat l. 163-167 et §11.1 point 1 ; `ROTATION-CERTIFICATS.md` l. 2971). Correction : `overlap.level: total` pour la part « spécifier », séparer la part écrite (`peer remove`), citer les redémarrages, présenter IMP-16 et IMP-17 comme points de décision de `Q-07` (devenir `limite` ou question), non comme candidats d'hypothèse.

**P2-9 · IMP-26 : la clause universelle d'aléa n'est pas citée, et la couverture par `HYP-19`, `HYP-20` et `CLE-04` est presque totale.** Contrat §4.3, l. 633-635 : « Tout matériel aléatoire du protocole — `transaction_id`, [...] clés ML-KEM et ML-DSA — suit le même pipeline ». L'énumération est introduite par un tiret et la phrase est universelle : l'argument de nécessité (« énumère [...] sans nommer X25519 ») l'ignore. `CLE-04` vise « les clés » ; `HYP-20` pose que le secret X25519 d'une preuve honnête reste inconnu, `HYP-19` l'entropie des secrets tirés honnêtement. Ce qui est réellement implicite est étroit : la règle de reseed « avant toute génération de clé privée ML-DSA-87, ML-KEM ou TLS » (l. 683-684) n'inclut ni X25519 ni la clé WireGuard cliente. Correction : réduire l'énoncé à ce résidu (reseed et résistance à la prédiction pour les clés X25519/WireGuard), citer l. 633-635, passer le recouvrement à « presque total » et réexaminer le statut `plausible`.

**P2-10 · IMP-27 et IMP-28 : exigences écrites dans l'ADR-005, que les entrées déclarent absentes.** ADR-005 l. 117-120 : « matériel absent, illisible ou impossible à desceller → le démarrage du service échoue explicitement ; hors `--dev`, aucune identité en clair ne remplace le TPM » (énoncé de IMP-27, quasi littéral). ADR-005 l. 489-490 : « DPAPI, liée au compte de l'utilisateur et à une entropie propre à cet usage » (énoncé de IMP-28). IMP-27 dit « AGENTS.md pose la règle au niveau du dépôt, non au niveau du contrat » et IMP-28 « Aucune clause de §1 à §15 ne décrit DPAPI comme mécanisme v5 » ; la ligne 17.1-28 du contrat nomme pourtant DPAPI (l. 2684). Le corps de l'ADR-005 est déclaré historique v4, mais je n'ai trouvé aucune contradiction dans les amendements v5 sur ces deux points (recherche de termes seulement). Reste réellement implicite, et à garder : l'effectivité du composant tiers (le TPM descelle bien ou échoue ; DPAPI lie bien au compte). Correction : citer l'ADR-005 aux deux entrées, reformuler comme hypothèse sur le composant (devenir `ifc`/mesure `EXP-08`), et rectifier les deux arguments de nécessité. Le point est d'autant plus utile que `check_implicit.py` ne lit aucun ADR.

**P2-11 · IMP-07 : écrite comme critère conditionnel et énoncé plus fort que nécessaire.** Contrat l. 1958-1976 énonce la règle (retrait puis réinscription pour forcer le handshake) et l. 2004-2010 : « Tout ce qui précède est un raisonnement sur le comportement de WireGuard, pas une mesure. Il reste **conditionnel** [...] essai V1 ». Par la définition du lot, un présupposé que le texte déclare lui-même conditionnel est écrit comme limite ; le résidu est étroit (que la réinscription provoque l'initiation avec un keep-alive persistant de 25 s des deux côtés, l. 1783). « sans autre trafic ni geste de l'utilisateur » est plus fort que nécessaire puisque le keep-alive est posé. Correction : ramener l'entrée au résidu, la lier à `DIS-19` plutôt que de la compter à part, ou la requalifier `limite` écrite.

**P2-12 · Famille « composant tiers » : QUIC et TLS quasi absents, et `DIS-17` mal étiqueté ; incohérence IMP-22 / DIS-11.** (a) `DIS-17` écarte « validation d'adresse par Retry, limites QUIC, reprise TLS et 0-RTT » comme `covered-by-hyp` sur `HYP-01`, qui ne porte que la liaison d'une livraison authentifiée à sa connexion ; le catalogue classe `OBS-03`, `OBS-04` et `IDE-01` de nature **Cible** : l'effectivité de Retry, de l'échéance absolue, des limites de flux, de TLS 1.3 sans reprise ni 0-RTT est une hypothèse sur la pile tierce, couverte par aucune `HYP`. Aucune entrée n'a le composant `tls` ; les deux entrées `quic` portent sur autre chose (marge de délai, NAT). Voir §6, M-6. (b) `DIS-11` écarte les présupposés d'horloge comme `covered-by-hyp` `HYP-15`, tandis qu'IMP-22 est retenue avec `HYP-15` « partielle » ; le contrat traite déjà l'écart d'horloge comme « erreur d'exploitation » visible (l. 2703-2704). Correction : requalifier `DIS-17` (obligation de nature Cible, avec ajout de l'entrée manquante) et harmoniser IMP-22 et `DIS-11`.

### P3

- **P3-1.** Liens `HYP` peu pertinents au §7 : IMP-11 avec `HYP-01` (la frontière déployée de `HYP-08`, 2e colonne, est plus proche) ; IMP-06 avec `HYP-08` ; IMP-07 avec `HYP-09` ; IMP-12 et IMP-23 avec `HYP-16`. Sans effet sur les statuts.
- **P3-2.** IMP-10 : l'argument reconnaît que la propriété `17.1-03` tient sans l'exigence (signature, `HYP-02`). Par la définition du lot (aucune propriété nommée n'en dépend), `not-necessary` ou `plausible` conviendrait mieux que `à confirmer`.
- **P3-3.** IMP-25 : « seul un handshake réussi rend le budget » est écrit (l. 2163-2164) ; l'espacement de 11 s est conçu pour que l'essai automatique tombe hors du repos (l. 2159-2164), de sorte que le scénario ne concerne que les reconnexions manuelles. À préciser.
- **P3-4.** IMP-05 : l'argument assimile `IDE-02` (isolation d'autorisation entre pairs) à un effet de bord noyau ; la seconde moitié de l'énoncé (config mémoire = état backend) est un invariant d'implémentation.
- **P3-5.** `DIS-08` s'appuie sur « la spécification de rotation » non lue ; les options `--staging-dir` et `promote-key-negotiation` n'apparaissent pas littéralement dans `ROTATION-CERTIFICATS.md` (recherche de termes sans résultat).
- **P3-6.** AUD-04 a été revu depuis (`605adf49`) : la revue demande de renvoyer à AUD-06 « le code des dépassements de limite » et corrige l'affectation de B03-05 ; le §5 de `AUD-06.md` ne peut pas en tenir compte et le dit déjà (limites). À intégrer à la prochaine passe.
- **P3-7.** §7 de `AUD-06.md` : « IMP-01, IMP-02 et IMP-04 (IMP-01, IMP-02, IMP-04) » et remarques de la table des questions redondantes (artefacts du générateur) ; IMP-03 (résolution) manque dans la liste des candidats de contenu de `H-ETAT03` alors qu'elle conditionne la non-vacuité.
- **P3-8.** Le rendu de `AUD-06.md` par un générateur local non versionné n'est pas reproductible par un tiers : seul le YAML fait foi (déclaré) ; le script vérifie le bloc de décomptes mais pas le reste du rendu.

## 4. Entrées `nécessaire` : épreuves

Pour chacune : scénario réel, exclusion cherchée dans le contrat, condition nécessaire ou reformulation, version plus faible.

| Entrée | Scénario | Exclusion cherchée | Nécessaire, non reformulée | Version plus faible | Conclusion |
| --- | --- | --- | --- | --- | --- |
| IMP-01 | réel (course référence-pose, rekey légitime à l'ancien PSK) | l. 1608, 1862, 2288-2289, liste des causes de rollback : aucune exclusion | oui, mais conjonction avec IMP-02 à signaler (P2-1) | non : l'intervalle vide est le minimum, plus la référence à jour (P2-2) | retenu, énoncé à compléter |
| IMP-02 | réel pour un backend qui publie un âge ; non démontré pour les backends visés | l. 1601-1606 : « valeur brute », non une garantie | oui, contenu du contrat d'interface de `HYP-18` / `Q-01` | oui, unilatérale (P2-3) | retenu, reformulé |
| IMP-04 | réel sous un adversaire connaissant le PSK statique | `DEC-12`, ligne d'adversaire l. 93 du catalogue : exclu pour l'adversaire sans PSK | restriction de revendication, pas condition | sans objet | à reclasser (P1-3) |
| IMP-13 | réel (`peer add` relit puis réécrit) | l. 1723, 1574-1576, 2359-2362 : hot-reload seulement | oui | oui, monotonie (P2-5) | retenu, reformulé |
| IMP-14 | réel sous `MEN-16` ; non fondé sur le contrat seul | l. 44-47 et 1553-1559 : sérialisation, sens inverse | oui | oui, quiescence (P2-4) | retenu, reformulé |

## 5. Échantillons tirés

### 5.1 Entrées `plausible` et `à confirmer` (graine 4217)

`random.Random(4217).sample(sorted(entrées non nécessaires), 14)` sur les 24 entrées : IMP-16, IMP-10, IMP-27, IMP-07, IMP-15, IMP-19, IMP-25, IMP-11, IMP-29, IMP-28, IMP-20, IMP-05, IMP-17, IMP-24.

| Entrée | Statut du producteur | Mon avis | Remarque |
| --- | --- | --- | --- |
| IMP-16 | à confirmer | statut juste, nature fausse | P2-8 |
| IMP-10 | à confirmer | `plausible` ou écartée | P3-2 |
| IMP-27 | à confirmer | juste pour le résidu | écrite à l'ADR-005 (P2-10) |
| IMP-07 | à confirmer | juste, mais écrite en partie | P2-11 |
| IMP-15 | à confirmer | statut juste, énoncé circulaire | P1-1 |
| IMP-19 | plausible | juste | « transaction courante » (`ETAT-06`) ; ni `HYP` ni `Q` ; ok |
| IMP-25 | à confirmer | juste | P3-3 |
| IMP-11 | à confirmer | juste | partiellement écrite (l. 2212, 1162) ; P3-1 |
| IMP-29 | plausible | juste | règles 1 et 2 de §16 universelles ; le résidu est le conteneur |
| IMP-28 | à confirmer | juste pour le résidu | écrite à l'ADR-005 (P2-10) |
| IMP-20 | plausible | juste | l. 2366-2370 écrit le downgrade ; le lieu et la durabilité de l'historique ne le sont pas |
| IMP-05 | plausible | juste | P3-4 |
| IMP-17 | à confirmer | statut juste, nature fausse | P2-8 |
| IMP-24 | plausible | juste | condition d'exploitation ; ok |

Hors échantillon, examinées pour les besoins d'autres contrôles : IMP-06 (P2-7), IMP-12, IMP-18 (P1-2), IMP-21, IMP-22, IMP-23, IMP-26 (P2-9). IMP-21 : la phrase « Le chargement de `network.toml` et sa relecture à chaud valident la même règle » (l. 1801) existe pour le keep-alive seulement, non pour le PSK : l'exigence reste implicite, et le contrat montre que le motif est connu. IMP-23 : marge réelle ; le délai écrit de 45 s plus traitement dépasse 50 s sans keep-alive QUIC (l. 750, 756). IMP-12 : `à confirmer` juste ; le contrat écrit le vidage au démarrage et l'effet « plus sévère » (l. 2042-2045), non l'intervalle d'arrêt. Sous-estimation possible : voir P2-6 (IMP-06, IMP-07).

Lues dans le rendu de `AUD-06.md` seulement : IMP-03, IMP-06, IMP-08, IMP-09 (énoncé, nécessité, statut ; pas les champs YAML). Voir §9.

### 5.2 Recouvrements avec les `HYP` (au moins 10 vérifiés)

| Recouvrement annoncé | Verdict | Remarque |
| --- | --- | --- |
| IMP-01 / `HYP-09` | partiel, juste | `HYP-09` : « ne rattache aucun handshake observé par Helios à un candidat » |
| IMP-01 / `HYP-18` | partiel, juste | `HYP-18` est le réceptacle (P2-2, P2-3) |
| IMP-02 / `HYP-18` | partiel à total pour la provenance | P2-3 |
| IMP-04 / `HYP-09` | partiel, juste | |
| IMP-09 / `HYP-14`, `HYP-09` | partiel, juste | `HYP-14` porte l'extraction, non la rotation du PSK d'une paire |
| IMP-10 / `HYP-03`, `HYP-02` | partiel, juste | |
| IMP-11 / `HYP-01` | sans rapport | `HYP-08` plus proche (P3-1) |
| IMP-12 / `HYP-16` | sans rapport (ténu) | `Q-08` plus proche |
| IMP-13 / `HYP-05` | partiel, juste | `HYP-05` : « contrat de persistance » non défini (M-2) |
| IMP-13 / `HYP-11` | partiel, faible | altération hors contrat, non écrivain légitime |
| IMP-14 / `HYP-06` | sans rapport | nettoyage planifié, non ordre |
| IMP-22 / `HYP-15` | quasi total pour la borne, partiel pour « l'opérateur la tient » | P2-12 |
| IMP-26 / `HYP-19`, `HYP-20`, `HYP-04` | quasi total | P2-9 |
| IMP-27, IMP-28, IMP-29 / `HYP-11` | partiel, faible | IMP-27 et IMP-28 : écrites à l'ADR-005 |
| IMP-06 / `HYP-08`, IMP-07 / `HYP-09`, IMP-23 / `HYP-16` | sans rapport | P3-1 |

17 `HYP` distinctes, 20 au catalogue ; `HYP-12`, `HYP-13`, `HYP-17` sans entrée : cohérent avec les écarts G5, G7, G9. Aucun recouvrement total n'est reconnu par le producteur ; je lui en vois deux quasi totaux (IMP-26, la borne d'IMP-22) et deux totaux avec une `Q` (IMP-16, IMP-17).

## 6. Exigences implicites manquantes

Chacune est donnée comme candidat, sans arbitrage ni statut définitif ; statut proposé entre parenthèses.

- **M-1 · Exclusivité de l'écrivain du plan de données (plausible).** Une seule instance de `heliosd` pilote une interface WireGuard et un `network.toml` ; aucun autre outil (`wg set`, `wg-quick`, second démon, interface d'administration) ne modifie pairs ou PSK. Le sérialiseur et le compare-and-swap du §11.1 sont internes au processus (« un acteur ou un verrou », l. 1557) et ne protègent pas contre un second écrivain. Dépend : `ETAT-01`, `ETAT-07`, `FRA-02` (consommation atomique du challenge), `VIE-04`. Seul le test « deux instances `heliosd` distinctes partageant la même `CA-PQ` » (l. 2868-2869) évoque deux instances, pour le rejeu inter-gateway. Recouvrement : `HYP-11` seulement, de loin. Famille `mutual-exclusion` / `operator`.
- **M-2 · Contrat de persistance du plancher (plausible, proche de nécessaire pour `ETAT-04`).** Le remplacement du fichier est atomique (après panne, ancien ou nouveau contenu, jamais tronqué ni amputé du plancher d'un autre pair), la « synchronisation disque » (l. 1594) couvre fichier et répertoire, et son échec avant signature fait échouer la transaction. `HYP-05` suppose un « contrat de persistance » que personne n'écrit ; `MEN-18` et `MEN-26` demandent de distinguer la panne qui interrompt une écriture ; `Q-08` pose la question sans la fermer. Dépend : `ETAT-04`, `ETAT-08`, `ENR-04`. Devenir : `ifc` (IFC-05).
- **M-3 · Le démarrage écrase le PSK déjà présent dans un noyau qui a survécu au processus (à confirmer).** « tous les slots négociés sont donc vidés au démarrage » (l. 2122-2124) ne tient que si la resynchronisation **remplace** le PSK d'un pair déjà configuré dans l'interface, au lieu d'ajouter les pairs absents. IMP-12 ne traite que l'intervalle d'arrêt. Dépend : `ETAT-08`, `ETAT-05` (une pose en vol au moment d'un crash), `VIE-03`. Composant `wireguard` (noyau et WireGuard-NT). Devenir : `ifc` et mesure.
- **M-4 · Latence et fraîcheur de la publication des handshakes (à confirmer).** Un handshake abouti est publié par le backend dans un délai borné, inférieur à la marge du délai de confirmation ; la lecture de référence n'est pas retardée (voir P2-2). `HYP-18` demande de déclarer « le retard » sans en fixer le contenu. Dépend : `ETAT-03`, `VIE-08` (non-vacuité de l'antécédent). Peut être fusionnée à IMP-01/IMP-03.
- **M-5 · Non-duplication de l'état du DRBG hors `fork` (à confirmer).** Le contrat traite `fork` (l. 692) ; il ne dit rien d'une restauration d'instantané de VM, d'un clone de conteneur ou d'une reprise après suspension (environnement de développement WSL2 compris) qui rejouerait les mêmes `transaction_id`, challenges et clés. `HYP-04` pose la distinction symbolique des valeurs fraîches « entre redémarrages » ; `CLE-06` cite « fork » et « instanciation ». Dépend : `CLE-04`, `CLE-06`, `FRA-01`, `FRA-02`. Famille `operator` / `third-party`.
- **M-6 · Effectivité des piles QUIC et TLS tierces (à confirmer).** Retry avant tout travail protégé, anti-amplification, échéance absolue non renouvelable, limites de flux et de trames, TLS 1.3 sans reprise ni 0-RTT, validation de chaîne mTLS (expiration, nom) : tenus par la pile, non par le protocole. Dépend : `OBS-03`, `OBS-04`, `IDE-01`, `FRA-01`. Aucune entrée `tls`. Le catalogue marque ces obligations « Cible », donc la suite naturelle est une clause d'interface et la mesure `EXP-07`, non une hypothèse nue.

Aussi relevé, non retenu comme entrée séparée : l'effet du retrait de pair sur le backend (les clés de transport sont détruites et les paquets du pair cessent d'être acceptés avant le retour de l'opération ; `ETAT-07` « retrait effectif », `VIE-04` « plan de données d'abord »). À fusionner avec M-3 si l'on regroupe les exigences sur `remove_peer`.

### Obligations tirées (graine 7731)

`random.Random(7731).sample(sorted(51 obligations), 12)` : OBS-03, FRA-03, FRA-02, ENR-04, ENR-06, IDE-01, ETAT-05, VIE-07, CLE-01, VIE-04, ETAT-01, FIL-02.

| Obligation | Ce qui doit être vrai hors du texte | Écrit, `HYP`, `IMP` ou manquant |
| --- | --- | --- |
| OBS-03 | piles QUIC appliquent Retry, échéance absolue ; adresses sources réelles ; population honnête par adresse | `IMP-24` (population) ; piles : manquant (M-6) |
| FRA-03 | liaisons vérifiées à chaque réception ; encodage injectif | `HYP-02`, `HYP-12`, `FIL-02` ; rien d'environnemental |
| FRA-02 | consommation atomique ; pas de second processus ; aléa non rejoué | atomicité écrite (§6) ; instance unique et DRBG : manquants (M-1, M-5) |
| ENR-04 | registre d'invitations durable, verrou par invitation | écrit (l. 2455-2456) ; durabilité `HYP-05` ; sémantique de persistance : M-2 |
| ENR-06 | confirmation hors bande effectuée sur un canal non contrôlé | `HYP-10` |
| IDE-01 | pile TLS applique TLS 1.3 mutuel sans reprise ni 0-RTT | `DIS-17` mal étiqueté ; manquant (M-6) |
| ETAT-05 | ordre des écritures, restauration observable, pose en vol au crash | `IMP-14`, `IMP-15` (P1-1) ; M-3 pour le crash |
| VIE-07 | cadence de rekey, horloges, budget par adresse, marge de délai | `IMP-06`, `IMP-22` à `IMP-25` |
| CLE-01 | HKDF, domaine, liaison KEM | `HYP-14`, `IMP-10` |
| VIE-04 | résolution VIP, retrait effectif du plan de données | `HYP-08` (2e colonne), `DIS-14` ; effet du retrait : note ci-dessus |
| ETAT-01 | slot à propriétaire unique, pas d'écrivain externe | sérialiseur écrit ; écrivain unique : manquant (M-1) |
| FIL-02 | canonisation déterministe | `HYP-12`, rien d'environnemental |

Points demandés explicitement : **`ETAT-03`** (handshake observé et PSK candidat) — couvert par IMP-01 à IMP-04 sous les réserves P1-3, P2-1 à P2-3 et M-4 ; **durabilité du plancher** — IMP-13, IMP-20, mais M-2 manque ; **annulation et redémarrage** — IMP-12, IMP-14, IMP-15 ; manque M-3 ; **révocation en cours de transaction** — écrite pour `peer remove` (contrat l. 163-167), `Q-07` pour le reste, IMP-16 à rectifier (P2-8) ; **unicité des aléas** — IMP-26 réduite (P2-9) ; manque M-5.

## 7. Candidats écartés et renvois AUD-04 écartés

Relus tous les 21 candidats et les 11 renvois écartés.

- **Écarts justifiés (17)** : DIS-01 (observateur muni d'une identité admise, rien de `17.1-12` n'en dépend), DIS-02 (l. 698 écrit bien le rejet des valeurs nulles pour « identifiant, nonce ou challenge » ; la prémisse d'AUD-04 est corrigée à raison, et `ROTATION-CERTIFICATS.md` l. 717-718 le répète), DIS-03, DIS-04, DIS-05, DIS-06, DIS-07 (§9.1 l. 1376-1382 renvoie la génération du PSK statique à l'outillage ; `HYP-19`), DIS-09, DIS-10, DIS-12 à DIS-16, DIS-19, DIS-20, DIS-21.
- **Écarts à reprendre** : DIS-17 (étiquette `covered-by-hyp` fausse, P2-12) ; DIS-08 (motif non vérifié, P3-5) ; DIS-11 (incohérent avec IMP-22, P2-12) ; DIS-18 (écarté comme « type I seulement », alors que la promotion locale d'Orion avant négociation, P23, est le mécanisme même par lequel l'état de confiance change sous IMP-17 ; le motif devrait dire que le texte normatif ne le dit pas, ce qui est la définition de « non spécifié » et non de « détail d'implémentation »).
- Renvois écartés : RN-20, RN-22, RN-24, RN-25, B03-23, B03-25, B03-27, B04b-09, B04b-28, B04b-45, B04b-46. Les motifs de RN-20, RN-22, RN-24, RN-25, B03-23, B03-25, B04b-09, B04b-45 tiennent ; B03-27 : la revue AUD-04 le dit « tient (AUD-06) », le producteur le range sous `covered-by-obligation` (`FIL-01`) avec un code relevant d'`AUD-04`/`AUD-05`, ce qui est défendable mais mérite une ligne de réponse ; B04b-28 et B04b-46 : voir P3-5 et `DIS-10` (4032 contre 4896 vérifié dans le texte cité par le producteur, non rouvert par moi).

## 8. Fidélité du cadre

- Rust cité comme indice : oui. Chaque entrée porte « Indice, non source » ou équivalent, aucun statut ne s'appuie sur le code. Je n'ai pas rouvert AUD-08 ; les identifiants `D-nn` sont contrôlés par le script, leur contenu non.
- Aucune décision d'adoption : oui. Tous les « devenir proposé » sont étiquetés « non décidé » et renvoient à `AUD-GATE`. Réserve : P1-3 et P2-8 viennent de ce que certaines entrées ressemblent à des décisions déguisées.
- En-tête conforme à `RESULT-HEADER.md` : les 11 clés sont présentes et non vides ; `verdict: ouverte` est l'une des trois valeurs ; `reviewer` est « à désigner » (acceptable à la remise, à remplacer par l'intégrateur par ce relecteur) ; les blobs sont exacts. Écart de forme : un commentaire de fin de ligne sur `repo_sha` mêle deux SHA.
- Limites honnêtes : oui dans l'ensemble (§11 de `AUD-06.md` annonce le contrat partiellement lu, `ROTATION-CERTIFICATS.md` non lu, aucun ADR lu). L'annonce est exacte, mais le risque qu'elle désigne s'est réalisé (P1-2, P2-10).
- Français accentué : conforme. Aucun marqueur de travail restant (type à-faire ou à-définir) dans les trois fichiers du producteur (recherche faite).
- Garde-fous du lot : circularité (P1-1, P2-1) ; exigence déjà écrite (P1-2, P2-10, P2-11) ; arbitrage (P2-8) ; contradictions et ambiguïtés renvoyées : correct pour IMP-25 et IMP-22, à compléter pour IMP-16, IMP-17, IMP-18.

## 9. Ce que je n'ai pas vérifié

- Aucun comportement réel : ni WireGuard noyau ni NT, ni QUIC, TLS, TPM, DPAPI, ni les temporisations de rekey. Les arguments de calcul de P2-7 partent des valeurs écrites.
- Le Rust : aucun fichier source, ni AUD-08 rouvert ; les mentions de `D-nn` ne sont pas revues.
- Contrat : lu en partie (voir l'en-tête) ; §1, §2, §5, §7.1-7.2, §8, §10.1, §15.2-15.3, §17.1 hors lignes citées et §18 à §22 interrogés par recherche de termes seulement. D'autres clauses écrites qui rendraient une entrée non implicite peuvent y figurer.
- `ROTATION-CERTIFICATS.md` : environ un quart des lignes ; ADR-005 : trois passages ; ADR-006 à ADR-008, `TESTING.md`, modèles formels : non lus.
- Entrées lues dans le rendu seulement : IMP-03, IMP-06, IMP-08, IMP-09 ; entrées dont j'ai lu les champs mais dont je n'ai pas rouvert toutes les citations dans le contrat : IMP-03, IMP-08, IMP-09, IMP-12, IMP-21, IMP-22, IMP-23, IMP-24, IMP-29 (lignes lues en contexte seulement pour les passages cités dans les constats). Les citations non rouvertes ne sont garanties que par le script.
- Les 70 citations : seulement celles des entrées lues ; les autres reposent sur le script (pertinence non vérifiée).
- Les trous CMP-01, les lacunes AUD-03, les 79 dispositions `unclear` d'AUD-02 : la table de disposition n'a pas été rouverte, hormis les lignes recoupées avec IMP-13, IMP-27 et IMP-28.
- La revue d'AUD-05, en parallèle, n'est pas disponible ; les renvois vers elle (IMP-01, IMP-04, IMP-14, IMP-15) n'ont pas été jugés.
