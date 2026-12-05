---
task: AUD-05
batch: B09
repo_sha: d7c140f01fc2078a707345f74e6149492837a2c6   # second tour : remise corrigée du producteur (premier tour : 818f90042c21252bb36aba32c2a7f4b7115ba017) ; sources normatives lues à fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: formal/specification/audit/aud-05/AUD-05.md   # lu en grande partie (méthode, synthèse, §4 à §12, 33 entrées sur 91 en détail)
    git_blob_or_sha256: 9e4002daa957439309cd4e858a8b971a3e4cb95a
  - path: formal/specification/audit/aud-05/ambiguities.yaml   # exploité par script (comparaison avec AUD-05.md, tirages, trace), non relu en entier
    git_blob_or_sha256: 1f24c47eeae97fa36d0ab468f152c9a6a19cfa65
  - path: formal/specification/audit/aud-05/check_ambiguities.py   # lu en entier et rejoué
    git_blob_or_sha256: 09dbe6bc373bcaaab91e872ac5f75d4815c4fe73
  - path: AGENTS.md   # lu (règles du dépôt ; lignes 37, 91-94, 113, 142 en particulier)
    git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328
  - path: formal/AGENTS.md   # lu
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3
  - path: formal/ACCEPTANCE-CRITERIA.md   # lu en entier
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md   # lu en entier
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/governance/OPEN-QUESTIONS.md   # lu en entier (Q-01 à Q-09)
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md   # lu aux lignes citées par les entrées échantillonnées et aux §4.3, §4.5, §6.1, §10, §11.2-11.4, §12.3, §13 (étapes 6 à 8), §14, §15.4, §16, §22
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed
  - path: docs/specification/ROTATION-CERTIFICATS.md   # lignes 1216-1348 (§4) seulement ; le reste non relu
    git_blob_or_sha256: e14b521aff0cf643fcbfed761ee5e884072e2627
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md   # lignes 944-1010 seulement
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # lignes 133-134, 176-190, 281-283 (MEN-15, MEN-16, HYP-03, HYP-05, HYP-14, HYP-17, ETAT-02 à ETAT-04)
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/specification/audit/aud-01/README.md, README-11-15.md, README-16-22.md   # §4 de chacun, lu par script ; points échantillonnés relus en texte
    git_blob_or_sha256: n/a (lecture par script sur la révision 818f9004 ; empreintes non recalculées une à une)
  - path: formal/specification/audit/aud-04/AUD-04.md (révision d7484046, non corrigée après revue)   # §2 et §4, §5 lus ; CT-33 et CT-34 lus
    git_blob_or_sha256: sha256 6da4f626c6b3871be05592dab29d230a5a1c9c097aa2d41292b0d811b4f01f31 (git show d7484046:formal/specification/audit/aud-04/AUD-04.md)
  - path: formal/specification/audit/aud-08/AUD-08-gateway.md, AUD-08-orion.md   # entrées D-10, D-14, D-15, D-24, D-31, D-32, D-35 lues ; code Rust non lu
    git_blob_or_sha256: n/a (lecture par grep sur la révision 818f9004)
  - path: formal/specification/audit/aud-05/AUD-05.md, ambiguities.yaml, check_ambiguities.py   # SECOND TOUR : versions à d7c140f0 (blobs cb5b5084a157fcba5706c523bfadc504808a621f, 5b04d5c2cf1d707c4ddf4f2e7849c88b3484fd9c, 263683f33769346803a6d1c96e97d9d615cafa1b) ; AUD-05.md §1, §2, §5, §9, §10, §11 à §14 lus, entrées AMB-01, 05, 30, 31, 36, 63, 77 et AMB-92 à AMB-101 lues en entier, 10 entrées requalifiées examinées
    git_blob_or_sha256: voir blobs ci-contre
  - path: formal/specification/audit/aud-04/conflicts.yaml (révision 6273c9db, AUD-04 corrigé)   # second tour : liens CT et triage lus par script
    git_blob_or_sha256: 94054e002a946748de42767f1285fec05076e031
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  cd /home/dbenech/tmp/helios-worktrees/aud-05-review && python3 formal/specification/audit/aud-05/check_ambiguities.py
  (plus des scripts de comparaison ad hoc décrits au §7 ; tirages : random.Random(20260605) ; second tour : random.Random(20261207), commande rejouée aussi depuis /tmp)
bounds: "lecture seule ; aucun build, aucun outil de preuve ; graine unique 20260605 pour tous les tirages (16 structurantes, 11 locales, 13 fusions, 26 clauses)"
verdict: ouverte
limits: >-
  SECOND TOUR : voir la section « Second tour » ; avis final « accepté avec réserves ». Limites du premier tour :
  Relecture par échantillon : les 6 entrées bloquantes, 16 structurantes sur 45, 11 locales sur 38, 13 fusions sur 45 et les 11 écartés ont été relus contre le texte ;
  les autres entrées (environ 50 sur 91) ne l'ont pas été. ROTATION-CERTIFICATS.md lu sur 130 lignes de 4440, ADR-005 sur 67 lignes, code Rust non lu, AUD-08 lu sur
  7 entrées. Aucun arbitrage fait par le relecteur. Le verdict « ouverte » signifie qu'aucune conclusion de lot n'est « établie » tant que les constats P1 ne sont pas levés.
reviewer: relecteur indépendant du lot AUD-05 (agent distinct du producteur) ; aucune levée d'objection par le producteur à ce stade
artifacts: n/a (aucun artefact hors Git)
---

# Revue indépendante de AUD-05 (batch B09) : registre des ambiguïtés du contrat v5

## 1. Avis global

**Avis : accepté sous corrections.**

Aucun constat P0. Le registre est sérieux : citations exactes, traçabilité complète, lectures le plus souvent distinctes et codables, renvois vers AUD-04 et AUD-06 cohérents
dans l'ensemble. Il contient cependant **5 constats P1** : trois lectures présentées comme « admissibles » que le texte exclut ou qui reprennent le comportement du Rust,
une lecture admissible manquante que `OPEN-QUESTIONS.md` demande expressément, des gravités sous-classées au regard de la définition du producteur, et une étiquette
« fail-closed » sans critère uniforme, inversée sur l'entrée bloquante `AMB-30`. Au titre de la règle des objections P0 et P1 de `formal/ACCEPTANCE-CRITERIA.md`,
aucune conclusion « établie » ne doit s'appuyer sur les entrées visées (`AMB-01`, `AMB-30`, `AMB-31`, `AMB-35`, `AMB-36`, `AMB-46`, `AMB-63`, `AMB-77`) tant que le producteur
ou un second relecteur n'a pas levé ces objections.

Décompte des constats : **P0 : 0 ; P1 : 5 ; P2 : 11 ; P3 : 6.** Huit ambiguïtés ou lectures manquantes sont proposées (§4).

## 2. Contrôle 1 : reproduction du script

**Reproduit.** Depuis la racine du dépôt (le script lit `formal/TASK-REGISTRY.yaml` en chemin relatif, il échoue ailleurs), `python3 formal/specification/audit/aud-05/check_ambiguities.py`
rend `ambiguities: 91 (readings: 248)`, `bloquante=6, structurante=45, locale=38, rédactionnelle=2`, trace `retenue=71, fusionnée=45, renvoyée-AUD-04=9, renvoyée-AUD-06=2, écartée=11`,
`statements checked: clause=525 anchor=17 direct=5`, `renvois: AUD-04=19 AUD-06=7`, `errors: 0`, code de sortie 0. Cette sortie est identique à celle reproduite dans `AUD-05.md` §11.

J'ai complété par trois contrôles que le script ne fait pas, sans écart :
- comparaison entrée par entrée de `AUD-05.md` et de `ambiguities.yaml` (gravité, nature, question, texte des 248 lectures, citations des énoncés) : 0 différence ;
- recalcul du tableau Q × gravité de `AUD-05.md` §2 et des listes par gravité : exact ;
- vérification des 31 empreintes d'entrée de l'en-tête de `AUD-05.md` : toutes correspondent à un blob de `d87d03dc` ou de `fced071d`.

**Ce que le script garantit.** Forme des champs et énumérations ; existence des clauses de l'index AUD-01, des lots et des obligations ; au moins deux lectures non vides ; chaque énoncé
reprend la ligne et la citation de l'index et la citation est une sous-chaîne d'**une** ligne de la source à la baseline ; décompte des 138 points et couverture de la trace ;
cohérence des compteurs avec `AUD-05.md`.

**Ce qu'il laisse passer** (constat P2-09) :
- qu'un énoncé soutienne la lecture proposée (reconnu par le producteur) ; que deux lectures soient distinctes ; qu'une lecture soit exclue par une clause voisine ;
- la plage de lignes est seulement bornée, elle n'est pas contrainte (la citation peut se trouver n'importe où dans une plage de douze lignes, par exemple `C-08.1-01`, l. 1255-1266) ;
- `rust_hint` est du texte libre : aucun identifiant `D-xx` n'est vérifié contre AUD-08 ;
- l'étiquette « fail-closed » portée par une lecture n'est pas comparée au champ `fail_closed_reading` : l'incohérence d'`AMB-89` passe (P2-08) ;
- un point « fusionné » n'est contrôlé que par la liste `index_entries`, jamais par le contenu : la perte de distinction d'`IDX-A-26` (P2-02) passe ;
- la nature et la gravité ne sont contrôlées que contre une énumération.

## 3. Constats

### P1

**P1-01 · Lectures présentées comme admissibles mais exclues par le texte ou calquées sur le Rust (AMB-36 L2, AMB-01 L3, AMB-63 L2).**

- `AMB-36` L2 (étiquette « suivie par le Rust ») : « accepter est un événement séparé (`RequestAccepted`) qui suit les douze contrôles ; il existe un intervalle où le challenge est consommé
  sans acceptation ». Le contrat dit le contraire en toutes lettres, à une clause que l'entrée cite elle-même : `C-06.1-12/13`, contrat l. 917-919, « il est **consommé atomiquement** au
  moment où la gateway accepte la requête qui le porte : la consommation et la décision d'acceptation sont la même opération, sous le même verrou ». AUD-08 `D-10` (gateway) le lit
  de même : « la consommation précède validation et décision d'acceptation alors que le contrat la place en dernier et la veut « la même opération » ». L2 décrit donc le comportement
  du code (un écart, AUD-08), pas une lecture du texte. Le principe fixé par la mission est que le Rust est un indice, jamais ce qui fixe le sens.
- `AMB-01` L3 : « Aucun watcher n'attribue de séquence : « Séquence » n'est alors qu'un nom pour cette comparaison de valeurs optionnelles ». `C-11.2-14` (l. 1602-1604) : « le watcher lui
  attribue une séquence monotone chaque fois que le backend publie une nouvelle valeur non nulle ». Le producteur le concède (« Indice seulement ; le texte du §11.2 décrit un watcher »).
  L3 est l'écart `D-01`/`D-33`, pas une lecture. (Le contrat annonce aussi le watcher dans `helios-wireguard` à l'état cible, l. 3136 : le texte vise la cible.)
- `AMB-63` L2 : « l'émission des certificats (F) peut précéder la consommation ». `C-15.2-70` (l. 2507-2508) : l'opérateur « marque ensuite l'invitation `consumed` et synchronise ce registre
  **avant** d'émettre un certificat ou de modifier l'admission ». La phrase de l'interface Orion citée en appui (« traite la demande, écrit les deux feuilles et imprime la ligne », l. 2512-2513)
  ne dit rien de l'ordre de consommation. Aucune clause ne soutient L2.

*Conséquence pour la modélisation.* Un modélisateur qui code L2 d'`AMB-36` ou L3 d'`AMB-01` code la divergence du Rust et non une lecture du contrat : le résultat serait lu comme
« ambiguïté normative » (`ACCEPTANCE-CRITERIA.md`, ligne Contre-exemples) alors qu'il relève d'un « écart d'implémentation ».
*Correction attendue.* Pour chaque lecture d'étiquette « suivie par le Rust », montrer la clause qui l'admet, sinon la sortir des lectures et la porter en indice (champ `rust_hint`) ou en
renvoi AUD-08 ; ajouter pour `AMB-36` une lecture sur « accepte » (au sens de la clause 5 : la décision elle-même, rang 12 contre rang 3) qui conserve L1 et L3 ; retirer L2 d'`AMB-63` ou la fonder sur un texte.
*Vérifié.* Texte des §6.1, §11.2, §13 (étape 8 et liste de l. 2250-2266), §15.2 aux lignes citées, entrées `D-01`, `D-10`, `D-33`. *Non vérifié* : sur les 8 lectures étiquetées « suivie par le Rust » (`AMB-01` L3, `AMB-03` L3, `AMB-04` L3, `AMB-08` L1, `AMB-13` L2, `AMB-36` L2, `AMB-56` L1, `AMB-57` L1), trois ont été confrontées au texte (`AMB-01` L3 et `AMB-36` L2 : exclues ; `AMB-04` L3 : admise, l. 2328-2330, « interroge à son tour le backend … dans le même délai ») ; les cinq autres (`AMB-03`, `AMB-08`, `AMB-13`, `AMB-56`, `AMB-57`) ne l'ont pas été.

**P1-02 · `AMB-77` L1 contredit le §4.3 et porte l'étiquette « fail-closed ».**

`AMB-77` L1 : « l'absence d'une seule des deux conditions (dérivation, pleine entropie) suffit au refus (« ni... ni » = « pas l'un des deux ») ». Le §4.3 (l. 644-649) dit : « Pour CTR-DRBG, deux
instanciations sont acceptables et une seule doit être annoncée : avec fonction de dérivation (`use_df = true`) ou avec une entrée d'entropie pleine ». Un CTR-DRBG instancié avec dérivation
est donc **admis** ; la lecture L1 le refuserait. La formule de §20.1 (l. 2884-2885, « CTR-DRBG ni dérivé ni semé en pleine entropie … refusés ») est cohérente avec le §4.3 si elle vise
l'absence des deux. La lecture exclue par une clause est ici étiquetée « fail-closed » et désignée « la plus prudente ». Le §4.3 fait partie des sections que le producteur déclare ne pas avoir rouvertes (§10 de `AUD-05.md`).
*Conséquence.* L'entrée n'a plus de vraie ambiguïté en l'état ; la seconde lecture (L2, « une instanciation à moitié conforme est admise », mal formulée) est en réalité la lecture du texte. Si une ambiguïté subsiste, c'est
« une seule doit être annoncée » (annonce au démarrage : observable ou obligation ?), non « ni… ni ».
*Correction attendue.* Reformuler l'entrée sur l'annonce de la forme d'instanciation et sur la portée de « refusés », retirer L1 ou la fonder, corriger l'étiquette.
*Vérifié.* §4.3 en entier, §20.1 l. 2879-2886.

**P1-03 · Lecture manquante : remise à zéro de l'observation du backend par la réinscription du pair (`AMB-01`, `AMB-05`).**

`OPEN-QUESTIONS.md` Q-01 demande de « vérifier Linux et WireGuard-NT, observation ancienne, **réinitialisation** et lecture autour d'une pose ». Le contrat impose au renouvellement de forcer le handshake par
« retrait puis réinscription du pair » (§12.3, l. 1968-1970 ; `C-12.3-57` est citée dans `AMB-02` et `AMB-05`), et AUD-08 note que « l'effet du retrait/réinscription sur `last_handshake` n'est pas visible » (AUD-08-orion, §3).
Aucune lecture des entrées `AMB-01` à `AMB-05` ne traite ce que devient la « valeur brute mémorisée avant la pose » et la « séquence strictement supérieure » quand le backend recrée le pair : (a) la valeur brute repart à zéro ou
`None` et la comparaison à la valeur mémorisée donne un faux négatif (rollback sûr, mais renouvellement qui n'aboutit jamais) ; (b) la séquence du watcher est conservée par pair mais la valeur brute repart, d'où
une séquence qui progresse sans handshake réel ; (c) la séquence est remise à zéro et « strictement supérieure » ne peut plus être comparée à une valeur mémorisée avant la réinscription. Le cas (b) est le plus défavorable pour la sécurité
et il est précisément ce que `C-11.2-17` (« elle ne peut pas fabriquer une preuve ») nie. La recherche de « réinitialis », « reset », « réinscription » dans `AUD-05.md` ne trouve rien sur ce point (les occurrences concernent le compteur d'octets et la génération).
*Conséquence.* ETAT-03, `IFC-04`, `EXP-01` à `EXP-04` : le contrat d'interface du backend ne peut pas être écrit sans cette lecture.
*Correction attendue.* Ajouter une lecture (ou une entrée) « effet de la recréation du pair sur la valeur brute et la séquence » dans `AMB-01`, avec la lecture (b) en lecture défavorable ; la rattacher à Q-01.
*Vérifié.* Texte de §11.2 et §12.3 ; absence dans le registre par recherche textuelle.

**P1-04 · Gravités sous-classées au regard de la définition du producteur (`AMB-35`, `AMB-46`, `AMB-32`).**

`AUD-05.md` §1 point 6 définit `structurante` : « change un verdict ou l'ensemble des exécutions à explorer » et `locale` : « change un cas ou une valeur sans changer l'architecture du modèle ». Trois entrées `locale` décrivent elles-mêmes un
effet de la première catégorie :
- `AMB-35` (acteur de la fermeture QUIC) : « l'ensemble des traces de perte du commit (§11.5) change ». AUD-08 `D-32` relève que le code ferme avant la vérification du commit et avant `Up` ; la lecture L3 fait de la fermeture côté Orion une cause d'abandon. Cela touche ETAT-06, TLA-04 et la divergence tolérée de §11.5.
- `AMB-46` (chemins de retrait) : « l'ensemble des événements de révocation (une ou plusieurs causes) change le nombre d'exécutions à explorer ; la propriété « aucun retour d'un propriétaire obsolète » doit couvrir chaque chemin d'arrivée ». C'est ETAT-07 et TLA-08.
- `AMB-32` (génération épuisée) : « ETAT-01 et ETAT-07 ont des états atteignables différents : sous L1 l'état terminal est levé par un événement externe, sous L2 il ne l'est jamais ». AUD-04 a une entrée `incertaine` (CT-18, poids moyen) sur le même point.
Sous-classement à examiner aussi : `AMB-62` (locale) reçoit la ligne `mode_id` du coffre lu `ml_kem` pour `0` alors que `0x00` est refusé dans un message (`C-19-05`, `C-P-118`) : cette confusion de valeur de mode est pertinente pour ETAT-09 (voir P2-11).
*Correction attendue.* Soit requalifier `AMB-35`, `AMB-46`, `AMB-32` en `structurante` (ce qui fait passer la répartition de 45/38 à 48/35), soit justifier dans l'entrée pourquoi l'effet décrit ne change pas l'ensemble des exécutions. Ré-échantillonner les 27 autres `locale` non relues avec ce critère.
*Vérifié.* 11 locales sur 38 (§6). Aucune requalification en `rédactionnelle` à contester ; sur-classement : voir P2-06 pour `AMB-39`.

**P1-05 · Étiquette « fail-closed » sans critère uniforme, inversée pour `AMB-30` (bloquante) et `AMB-31`.**

`AUD-05.md` §1 point 5 : « fail-closed » = « la lecture qui refuse ou protège davantage en cas de doute ». Ce critère est celui du comportement protégé, pas celui de l'hypothèse prudente pour la vérification. Il donne des étiquettes qui, lues par l'arbitre de `AUD-GATE`, orientent mal :
- `AMB-30` (bloquante) : la lecture « la plus prudente » est L1, « écriture atomique suivie d'un `fsync` du fichier et du répertoire… survit à une coupure de courant ». C'est l'hypothèse de durabilité **la plus forte**, donc la moins prudente pour un modèle de panne ; la lecture défavorable à la sécurité est L2 (durabilité réelle = hypothèse sur le support, HYP-05) ou L3. Le texte du contrat ne cite ni `fsync` ni répertoire (« attendre la synchronisation disque », l. 1593-1594).
- `AMB-31` : « la plus prudente » est L3 (« la phrase n'ajoute pas de règle »), alors que l'entrée écrit elle-même « L2 est strictement plus forte que L1 » et que L2 refuse davantage.
- `AMB-36` : L1 (consommation à la décision) est étiquetée prudente alors que la consommation dès réception (L2) détruit le challenge même sur refus ; l'effet sur le rejeu va dans le sens inverse. (Voir aussi P1-01 pour la validité de L2.)
Le critère n'est donc pas appliqué de façon homogène, et `AUD-05.md` dit que ces étiquettes « ne fixent pas le sens » sans dire qu'elles ne désignent pas la lecture à retenir comme hypothèse de modèle.
*Correction attendue.* Définir deux champs distincts (« protège le plus » et « hypothèse la plus défavorable pour la propriété visée ») ou supprimer l'étiquette sur les entrées bloquantes ; corriger `AMB-30`, `AMB-31`, `AMB-36` ; contrôler dans le script la cohérence entre étiquette de lecture et `fail_closed_reading`.
*Vérifié.* Les 6 bloquantes et 16 structurantes ; l'ensemble des 91 entrées n'a pas été reclassé.

### P2

**P2-01 · Duplication `AMB-04` et `AMB-08`.** Les deux entrées partagent les lectures « une seule lecture après la confirmation » (`AMB-04` L3, `AMB-08` L1, tous deux `D-21`) et « attente jusqu'à l'échéance » (`AMB-04` L1, `AMB-08` L2), avec des questions différentes (Q-11 et Q-01), des gravités qui coïncident par hasard, et des étiquettes qui désignent la même lecture. `AMB-08` est déclarée « nouvelle » alors que `AMB-04` reprend `IDX-B-07`. Risque : arbitrage double et décompte gonflé (91 devient 90). *Correction.* Fusionner ou séparer nettement (début du délai pour `AMB-04`, cadence de lecture pour `AMB-08`) et ne garder qu'un rattachement.

**P2-02 · Fusion `IDX-A-26` dans `AMB-36` : distinction perdue.** Le point d'index porte la destruction du challenge « à refus, à expiration, à fermeture », et note que « la phase de destruction à expiration n'est décrite qu'en C-06.1-11 ». `AMB-36` ne cite pas `C-06.1-11` (règle 4, l. 913-914 : le challenge « expire au bout de 45 secondes, ou avec la connexion ») et n'a aucune lecture sur l'expiration. Question sans réponse : l'expiration est vérifiée au contrôle 3 (rang 3), la consommation a lieu au rang 12 ; un challenge peut-il expirer entre les deux, et la consommation réévalue-t-elle l'échéance ? Le contrat ne le dit pas. *Correction.* Ajouter la clause et une lecture (échéance évaluée une fois au rang 3, ou de nouveau à la consommation) ; ajouter l'ambiguïté à §7 des manques si le producteur préfère une entrée distincte.

**P2-03 · Points écartés que l'autre lot a renvoyés à AUD-05 ou AUD-06 : personne ne les traite.**
- `IDX-C-21` (16 lignes en gras de §17.1, « lesquelles absentes, lesquelles partielles en v4 ») : AUD-04 RN renvoie à AUD-05 (B04b-21), AUD-05 écarte en disant que « la comparaison v4 / v5 relève d'AUD-02 » sans renvoi. AUD-02 est clos et ne l'a pas repris.
- `IDX-C-27` (fenêtre d'indisponibilité : « le temps de l'import sur chaque poste » contre « du redémarrage de la gateway à l'import du dernier profil », deux mesures de la même durée) : AUD-04 renvoie à AUD-05 (B04b-27), AUD-05 écarte comme sans effet sur un modèle.
- `IDX-C-28` (`promote-key-negotiation` : « vérifie à nouveau », « remplace atomiquement les fichiers publics et scellés, puis synchronise leur répertoire », `C-18-35` l. 2771-2772) : AUD-04 renvoie à AUD-06 ; AUD-05 écarte. C'est un cas d'atomicité multi-fichier et de durabilité de même nature qu'`AMB-30`/`AMB-63` (Q-08), ce que le motif « procédure d'exploitation hors catalogue » ne dit pas ; l'ordre de promotion renvoie en outre à l'ordre de la rotation (`AMB-68`).
- `IDX-C-46` : la part « règle de pare-feu sur `wg_iface` partielle » (C-20.2-25) n'est reprise par aucun renvoi AUD-06, alors qu'AUD-04 la signale.
*Correction.* Remplacer l'écart par un renvoi explicite (`REN-nn`) pour `IDX-C-21`, `IDX-C-27`, `IDX-C-28` et `IDX-C-46`, ou retenir `IDX-C-28` dans `AMB-30`/`AMB-63`. Les sept autres écartés (`IDX-A-28`, `IDX-B-04`, `IDX-C-47`, `IDX-C-53`, `IDX-C-56`, `IDX-C-67`, `IDX-C-68`) m'ont paru bien motivés ; AUD-04 les classe de façon compatible (écartés ou contradiction).

**P2-04 · Questions proposées Q-10 à Q-16 : délimitation et rattachements.**
- Q-13 réunit 19 entrées sur au moins cinq sujets (événements de la transaction, causes de retrait, effacement mémoire, ordre du `release`, contrôles FIPS `AMB-45`, fuite `AMB-87`) : ce n'est pas une question délimitée, c'est le reliquat. Q-16 mêle des encodages à `AMB-81` (liaisons signées, structurante) et `AMB-85` (catégorie de sécurité). Q-15 attache `AMB-16` (bornes informelles) à « statut des revendications ».
- Chevauchement entre Q-10, Q-11 et Q-06 sur « début et fin des délais » : `AMB-12`, `AMB-13`, `AMB-14` (Q-06) et `AMB-18`, `AMB-04` (Q-11) ont le même objet ; `AMB-19` (délai d'inactivité) est en Q-06 et `AMB-18` (délais de phase) en Q-11.
- Rattachements contestables : `AMB-07` (effet d'une pose candidate sur un tunnel existant) en Q-01 n'est pas une question de provenance de handshake ; `AMB-69` (persister avant réception) en Q-07 est de Q-08 (« persistance avant signature ou émission ») ; `AMB-90` (relecture du plancher sous sérialiseur) en Q-08 porte sur la concurrence et non la durabilité.
- Le cœur de Q-07 (« autorisée à l'ouverture du canal puis expirer… avant une mutation ») n'a aucune entrée en Q-07 : `AMB-22` (instant de lecture de la validité) est en Q-10 et le silence est renvoyé à AUD-06 par `REN-23`. Les sept entrées de Q-07 (`AMB-46`, `47`, `67` à `71`) portent du vocabulaire et des chemins de révocation.
- Q-10 à Q-16 sont par ailleurs distinctes de Q-01 à Q-09 (pas de doublon textuel) ; Q-09 reste vide, ce qui est exact.
*Correction.* Scinder Q-13, déplacer `AMB-69`, `AMB-81`, `AMB-16`, justifier ou déplacer `AMB-07` et `AMB-90`, et dire que le cœur de Q-07 est couvert par `AMB-22` et `REN-23`.

**P2-05 · Surdéclaration de relecture du texte (`AUD-05.md` §9, §10, §12).** §9 : « Pour chaque entrée `bloquante` ou `structurante`, le texte source a été rouvert … les entrées reposant sur le seul index sont celles de gravité `locale` ou `rédactionnelle` ». §10 liste comme non rouverts « §4.3, §10, §16, §20.1, §22, ROTATION hors ancres ». Or cinq entrées de gravité `bloquante` ou `structurante` citent ces sections : `AMB-41` (`C-10-01`, bloquante), `AMB-42` (`C-16-11`), `AMB-43` (`C-10-01`, `C-10-11`, `C-20.1-01`), `AMB-48` (`C-10-11`), `AMB-74` (`C-20.1-78`). Ce défaut a un effet : le §4.3 non relu a produit P1-02. *Correction.* Corriger la phrase de §9 et signaler ces cinq entrées comme reposant sur l'index.

**P2-06 · `AMB-39` classée `bloquante` : sur-classement probable.** Le texte restreint explicitement l'indistinguabilité au « code ou forme de la réponse » (`C-05.3-07`) et exclut le temps (`C-05.3-11`, `C-17.3-11`, citées par l'entrée). La lecture L2 « la trace complète… moment et ordre de fermeture » est donc une extension du texte, que la question Q-04 (« distinguer la revendication de trace de la mesure temporelle ») suffit à écarter ou à poser. Les observables restant ouverts (fermeture, nombre de trames) forment une question réelle mais `structurante`. *Correction.* Requalifier ou justifier « aucun modèle sans choix » (un modèle sur code et forme est écrivable à partir du texte).

**P2-07 · Lectures faibles ou internes contradictoires.** `AMB-12` L1 lit le point de départ des octets « enregistré au commit » comme l'instant de pose, alors que `C-12.3-16` écrit « enregistre au commit `rx_bytes + tx_bytes` ». `AMB-46` L1 : « `peer remove` est la seule action de révocation » puis « les retraits par API… sont des variantes » (la lecture se contredit). `AMB-31` L2 : phrase finale incohérente (« par exemple après baisse du mode du profil, quel que soit le mode demandé »). `AMB-77` L2 : « une instanciation à moitié conforme est admise » mal formulé. `AMB-41` L3 mêle deux axes (portée à la première connexion, horizon de sécurité non fixé) : le modélisateur a quatre cas et non trois. *Correction.* Reformuler pour que chaque lecture soit codable seule.

**P2-08 · Incohérence interne d'`AMB-89`.** La lecture L1 porte « fail-closed, étiquette du producteur » dans le texte, la ligne « lecture la plus prudente » désigne L3, et le champ `fail_closed_reading` vaut `L3`. Le script passe (P2-09). 21 entrées n'ont aucune lecture « fail-closed » désignée ; ce n'est pas dit dans la synthèse.

**P2-09 · Contrôle mécanique insuffisant sur les cinq points listés au §2.** Ajouter au script : cohérence étiquette / `fail_closed_reading`, existence de chaque `D-xx` cité dans AUD-08 (y compris les entrées retirées : `AMB-30` cite `D-07 (retiré)`), plage de lignes resserrée à la clause, présence d'une clause source de la lecture, recherche d'identifiants de clause de l'index présents dans le point d'index d'origine mais absents de l'entrée de fusion (aurait détecté `C-06.1-11`).

**P2-10 · `AMB-44` : sept lignes du tableau 17.1 dans une seule entrée.** Les lignes 17.1-11, -21, -22, -23, -26, -28, -30 portent cinq conditions différentes (entropie, non validé, keep-alive, reçu, DPAPI) et des obligations différentes. Les trois lectures sont un choix de politique sur le statut du tableau (L1 hypothèses, L2 ligne seule, L3 ligne non validée) valable pour toutes, ce qui justifie la fusion, mais la liste des conditions par ligne et l'obligation qu'elle conditionne ne sont qu'indiquées. `AMB-61` redonne la condition de la ligne -23. *Correction.* Ajouter un tableau « ligne, condition du corps, obligation » dans l'entrée.

**P2-11 · `AMB-62` : la valeur `0` du `mode_id` du coffre fusionnée dans une entrée `locale` d'encodage.** `C-19-05` refuse la valeur filaire `0x00` ; le préambule (`C-P-118`) lit `0` comme `ml_kem` dans un manifeste de coffre. C'est une confusion de valeur de mode entre deux conteneurs, avec une conséquence sur ETAT-09 et sur le plancher, au-delà d'une valeur d'encodage non définie. AUD-04 a classé `B04b-30`/`B04b-59` « écartée » avec renvoi à AUD-05 ; AUD-05 les a fusionnées (`IDX-C-30`, `IDX-C-59`) dans la même entrée que `role:u8`. *Correction.* Entrée distincte, gravité à justifier.

### P3

- **P3-01.** `AMB-30` cite comme indice Rust `D-07 (retiré)` ; citer §8 d'AUD-08 ou `D-07` seulement avec la mention de retrait en tête.
- **P3-02.** `AMB-84` : la référence « §12.5 » de `C-21-64` (qui désigne `ROTATION-CERTIFICATS.md`) n'est que dans les effets, sans énoncé cité ; AUD-04 RN-13 la renvoie à AUD-05. La nature « portée d'un mode » d'`AMB-84` est incorrecte (« terme non défini » ou « autre »).
- **P3-03.** `AMB-69` cite l'ADR-008 (`A-GW-AUTH`) alors que §12 de `AUD-05.md` déclare ADR-008 « non couvert ». Reprendre par l'ancre AUD-07, qui est du lot, mais le dire.
- **P3-04.** `AMB-72` L2 (« clés legacy en clair tolérées ») vient de `AGENTS.md` l. 142 (« plaintext config keys are legacy compatibility »), non du contrat ; citer la source de cette lecture, comme `AMB-72` L1 le fait pour la règle du dépôt.
- **P3-05.** `AMB-41` est de nature « observable » ; la nature « population ou quantificateur » (données protégées, horizon) correspond mieux. `AMB-41` est présentée « nouvelle (non relevée par l'index) » alors que Q-03 pose exactement le même problème : le dire.
- **P3-06.** `AMB-63` énonce deux fois la même citation (`C-15.2-71` et `C-15.2-72`, mêmes mots) : doublon de l'index, à signaler plutôt qu'à reproduire.

## 4. Ambiguïtés ou lectures manquantes (recherche indépendante)

Recherche partie des textes (voir §5), le registre n'étant consulté qu'ensuite par recherche de mots.

- **M-01 · Remise à zéro de l'observation par réinscription du pair.** Voir P1-03. Gravité proposée : `structurante` (rattachée à `AMB-01`, Q-01).
- **M-02 · Chemin de la renégociation à 150 s : tunnel ou port public, et sens de « renouvellement » contre « reconnexion ».** `C-07.6-09` (l. 1170-1171) : le classement « tunnel » exige un slot « committé en `ml_kem` » ; `C-12.5-03` (l. 2124) : après un redémarrage de la gateway « tous les slots négociés sont donc vidés » ; `C-07.6-14` (l. 1177-1179) : « Aucun repli vers le port public. Un renouvellement qui échoue est retenté… dans le tunnel » ; §12.5 et §12.3 ne nomment pas le chemin du déclencheur à 150 s. Les deux lectures (tunnel : réparation inopérante après redémarrage ; port public : la renégociation est une « reconnexion », pas un « renouvellement ») ne sont dans aucune entrée d'AUD-05 (`AMB-61` ne parle ni de chemin ni de classement ; `AMB-82` ne traite que `/32` et `/128`). AUD-04 la porte comme `CT-33` (poids haute, incertaine) et `CT-34`. Le terme « renouvellement » contre « reconnexion » est une ambiguïté de vocabulaire au sens d'AUD-05 ; le coordinateur doit décider quel lot la modélise. Gravité proposée : `structurante` (VIE-01, VIE-07, ETAT-08 ; Q-02 ou une question nouvelle).
- **M-03 · « Fin de transaction » comme libération du permis global (§4.5).** `Le permis global est acquis après validation de l'adresse et libéré au premier des événements suivants : fermeture, erreur, fin de transaction ou échéance absolue de 90 secondes` (l. 779-781). « Fin de transaction » n'est défini nulle part (commit signé, commit envoyé, fin d'écriture, réception par Orion) ; il fixe le nombre de négociations concurrentes atteignables (limite de 128) et OBS-03. `AMB-18` ne cite que l'échéance absolue, `AMB-91` ne traite que « transaction concurrente ». Gravité proposée : `locale` à `structurante` (OBS-03, TLA-02).
- **M-04 · Bornes incluses ou exclues des fenêtres de transition (`ROTATION-CERTIFICATS.md` §4.1, l. 1222-1233).** `not_before < activation_at < not_after` ; « de `not_before` à `activation_at` … de `activation_at` à `not_after` … à `not_after`, l'ancienne identité est retirée » : l'instant `activation_at` appartient aux deux phases, l'instant `not_after` à « peut être servie » et à « retirée » ; « valide au plus tard à `activation_at` et … valide au-delà de `not_after` ». Aucune convention d'extrémité ; un modèle à temps discret en a besoin. Rapprocher de `AMB-68` (activation) et `AMB-22`. Gravité proposée : `locale` (TIM-09, IDE-04).
- **M-05 · §4.3 : « profil validé » et reseed avant clé privée.** « La borne de `2^20` est configurée dans le fournisseur ou garantie par son profil validé » (l. 691) alors que « la validation CAVP/ACVP du fournisseur n'est pas exigée » (l. 659) : de quel profil s'agit-il ? Et la règle « reseed … avant toute génération de clé privée » (l. 682-683) coexiste avec `prediction_resistance = true pour une clé privée` (l. 684) : deux mécanismes pour la même exigence, sans dire lequel fait foi. Les pistes `REN-11` (reseed 2^20 contre 4096) ne les couvrent pas. Gravité proposée : `locale` (CLE-04, CLE-06). Section non rouverte par le producteur.
- **M-06 · Ordre des octets des entiers de l'`info` HKDF (§10.2).** `protocol_version:u16`, `timestamp_unix:u64`, `len(SN):u16` : la règle « Les entiers sont big-endian » (l. 1234) figure en §8 pour les sérialisations signées, la trame (l. 554) pour sa longueur ; §10.2 n'y renvoie pas, et précise seulement que la longueur `u16` est propre à HKDF. Gravité proposée : `locale` (CLE-01 : accord des deux bouts sur la dérivation ; FIL-02). Section non rouverte par le producteur.
- **M-07 · Expiration du challenge entre contrôle 3 et consommation (rang 12).** Voir P2-02.
- **M-08 · Mode de la valeur `0` du coffre.** Voir P2-11 (entrée distincte).

Les clauses du contrat tirées avec la graine 20260605 ont aussi été confrontées au registre : voir §5.

## 5. Échantillons tirés, graine et résultats

Graine unique `random.Random(20260605)`, tirages effectués sur les listes triées par identifiant, dans l'ordre : structurantes, locales, fusions, clauses.

| Contrôle | Échantillon | Résultat |
| --- | --- | --- |
| Bloquantes (toutes, 6) | `AMB-01`, `02`, `03`, `30`, `39`, `41` | citations exactes ; gravité acceptée sauf `AMB-39` (P2-06) ; P1-01 (`AMB-01` L3), P1-03, P1-05 (`AMB-30`) |
| Structurantes (16 sur 45) | `AMB-07`, `10`, `12`, `18`, `27`, `36`, `37`, `42`, `50`, `58`, `61`, `63`, `67`, `68`, `81`, `89` | 10 sans défaut (`AMB-10`, `18`, `27`, `37`, `42`, `50`, `58`, `61`, `67`, `68`), défauts : `AMB-12` L1 (P2-07), `AMB-36` (P1-01, P1-05, P2-02), `AMB-63` (P1-01), `AMB-81` (rattachement Q-16, P2-04), `AMB-89` (P2-08), `AMB-07` (rattachement Q-01, P2-04) |
| Locales (11 sur 38) | `AMB-20`, `32`, `35`, `46`, `53`, `55`, `66`, `72`, `85`, `88`, `91` | 3 sous-classements (`AMB-32`, `35`, `46` : P1-04) ; les 8 autres restent justifiées |
| Fusions (13 sur 45) | `IDX-A-26`, `IDX-B-34`, `IDX-C-03`, `C-05`, `C-06`, `C-11`, `C-14`, `C-19`, `C-24`, `C-33`, `C-34`, `C-59`, `C-62` | `IDX-A-26` (distinction perdue, P2-02) ; `IDX-C-59` (valeur `0`, P2-11) ; `IDX-C-14`, `C-19` (fusion dans `AMB-44`, acceptable, P2-10) ; les 9 autres : point d'index relu, fusion cohérente avec l'entrée cible |
| Écartés (tous, 11) | `IDX-A-28`, `B-04`, `C-21`, `C-27`, `C-28`, `C-46`, `C-47`, `C-53`, `C-56`, `C-67`, `C-68` | 4 écarts discutables (P2-03) ; 7 bien motivés |
| Clauses du contrat (26 sur 1626) | `C-04.3-22`, `C-13-90`, `C-20.2-11`, `C-09-04`, `C-18-35`, `C-08-07`, `C-20.1-03`, `C-20.0-10`, `C-20.0-08`, `C-19-04`, `C-00-06`, `C-04.5-08`, `C-04.3-39`, `C-03.4-04`, `C-04.2-17`, `C-20.2-12`, `C-15.1-03`, `C-11.5-07`, `C-00-02`, `C-12.3-57`, `C-22-15`, `C-04.4-01`, `C-21-20`, `C-13-20`, `C-19-12`, `C-17.1-31` | texte relu avec son voisinage pour les 26 ; 3 ambiguïtés non relevées trouvées (`C-04.3-39` : M-05 ; `C-04.5-08` : M-03 ; `C-18-35` : P2-03) ; 19 clauses sans ambiguïté nouvelle ; 4 déjà couvertes par une entrée (`C-12.3-57`, `C-11.5-07`, `C-03.4-04`, `C-13-90`) |
| Passages non tirés (recherche dirigée) | contrat §4.3, §4.5, §10, §16, §22 ; ROTATION §4 ; ADR-005 §6 et §7 ; catalogue ETAT-02 à ETAT-04, MEN-15, MEN-16, HYP-03, HYP-05, HYP-14, HYP-17 | M-02 à M-06, P1-02 ; §22 : rien à relever (la phrase « cette table décrit la cible » est couverte par `AMB-84` et `REN-13`) ; ADR-005 §6 et §7 : rien de nouveau au regard d'`AMB-89` ; ROTATION §4 : M-04 |

Les clauses tirées sont majoritairement des clauses de table, de diagramme ou de récit (`C-00-*`, `C-20.*`) : peu d'énoncés normatifs au sens strict. La recherche dirigée a donc été plus productive que le tirage ; le tirage seul n'aurait trouvé que M-03 et M-05.

## 6. Contrôles des fusions, rattachements et frontière avec AUD-04

**Fusions.** Sur 45, 13 relues (§5). Une distinction utile perdue (`IDX-A-26`), une valeur de mode noyée (`IDX-C-59`). `IDX-B-34` est une entrée de reprise (six points de B03) dont la cible est correctement listée dans la colonne « Cible » mais absente de `index_entries` ; le script ne le voit pas (aucune erreur). Les écartés sont traités en P2-03.

**Rattachements à Q-01.** `AMB-01`, `02`, `03`, `05`, `06` : justes (provenance, ordre, appartenance). `AMB-07` : faible (P2-04). `AMB-08` : doublon d'`AMB-04` (P2-01). **Q-07** : cœur de la question non porté (P2-04). **Q-08** : `AMB-29`, `30`, `63` justes ; `AMB-31`, `AMB-90` à discuter, `AMB-69` mal placée.

**Incompatibilités de classement avec AUD-04** (révision `d7484046`, §5 de AUD-04 contre §4 de `AUD-05.md`, comparaison faite par script sur les 138 points) :

| Cas | AUD-04 | AUD-05 | Constat |
| --- | --- | --- | --- |
| `IDX-C-21`, `IDX-C-27` | renvoi AUD-05 | écartée, sans renvoi | **Aucun des deux ne traite** (P2-03) |
| `IDX-C-28`, `IDX-C-46` | renvoi AUD-06 | écartée, sans renvoi | AUD-06 n'aura le point que par AUD-04 ; partie pare-feu de `IDX-C-46` perdue côté AUD-05 (P2-03) |
| `CT-33`, `CT-34` (poids haute, incertaine) | contradiction | aucune entrée | **Manque** côté AUD-05 pour la part « terme » (M-02) ; AUD-04 la porte comme contradiction |
| `CT-18` (génération épuisée, incertaine) | contradiction, poids moyen | `AMB-32` locale, sans renvoi | classement différent (P1-04) |
| 11 points écartés par AUD-04 et retenus ou fusionnés par AUD-05 | `IDX-A-18`, `A-22`, `A-26`, `B-09`, `C-10`, `C-24`, `C-25`, `C-30`, `C-59`, `C-66`, `B-34` | `AMB-81`, `09`/`17`, `36`, `35`, `42`, `13`, `46`, `62`, `86` | non incompatible (AUD-04 dit « aucun énoncé opposé », AUD-05 dit « plusieurs lectures ») mais à rapprocher : `AMB-35`, `AMB-46`, `AMB-42` |
| 52 points à la fois « contradiction » (AUD-04) et « retenue ou fusionnée » (AUD-05) sans renvoi | dont `AMB-19` (« le timeout QUIC n'existe plus » contre l'idle timeout), `AMB-23`, `AMB-43`, `AMB-44`, `AMB-50`, `AMB-59`, `AMB-60`, `AMB-81`, `AMB-85` | pas de `REN-nn` | critère de frontière appliqué de façon inégale : `AMB-27`, `AMB-29`, `AMB-38`, `AMB-40` reçoivent un renvoi « aussi » AUD-04, les entrées citées non, alors que leur titre est de la forme « X contre Y » ; AUD-04 les classe « apparentes ». À normaliser par une règle écrite (un point qui oppose deux énoncés est traité par AUD-04, la lecture qui les concilie reste dans AUD-05) et par un tableau commun (le coordinateur dispose de 52 points traités deux fois) |

Les 9 points renvoyés à AUD-04 (`IDX-A-08`, `C-42`, `C-48`, `C-52`, `C-54`, `C-55`, `C-57`, `C-58`, `C-60`) sont tous des « contradiction » chez AUD-04 : compatibles. Les 2 renvoyés à AUD-06 (`IDX-B-35`, `IDX-C-45`) y sont aussi. 28 points « renvoi AUD-05 » chez AUD-04 sont retenus, 14 fusionnés, 2 écartés (P2-03) : le lot AUD-05 a donc repris 42 des 44 renvois de AUD-04.

## 7. Contrôle de fidélité du cadre

- **Pas d'arbitrage** : respecté dans la forme ; chaque entrée garde plusieurs lectures. Réserves : les étiquettes « fail-closed » (P1-05) et trois lectures calquées sur le Rust (P1-01).
- **Étiquette « suivie par le Rust »** : 8 lectures étiquetées, chacune accompagnée d'un indice AUD-08. J'ai relu les entrées `D-01`, `D-03`, `D-10`, `D-14`, `D-15`, `D-21`, `D-24`, `D-31`, `D-32`, `D-33`, `D-35` : les indices cités existent et correspondent aux entrées d'`AMB-01`, `02`, `03`, `04`, `08`, `10`, `12`, `27`, `35` et `36` ; une seule lecture (`AMB-36` L2) est contredite par l'entrée AUD-08 citée (P1-01). Indices Rust non vérifiés dans le code (le producteur le dit).
- **En-tête** : conforme à `RESULT-HEADER.md` (tous les champs présents, `verdict: ouverte`, blobs corrects). `reviewer` indique « à désigner » : à mettre à jour par le coordinateur.
- **Limites honnêtes** : en partie ; la phrase sur les sections rouvertes est inexacte (P2-05) ; le reste (index comme point de départ, Rust non relu, ADR et ROTATION non lus) est exact.
- **Français accentué ; pas de marqueur `TODO`, `FIXME` ou `TBD`** dans les trois fichiers : vérifié par recherche.

## 8. Ce que je n'ai pas vérifié

- Environ 50 entrées sur 91 (45 structurantes moins 16, 38 locales moins 11, 2 rédactionnelles) n'ont pas été relues contre le texte ; le sous-classement possible parmi les 27 locales non relues (P1-04) n'est pas exclu.
- `ROTATION-CERTIFICATS.md` : seulement §4 (130 lignes sur 4440). Les ancres d'AUD-07 qui fondent `AMB-67` à `AMB-71` n'ont pas été rouvertes au texte. ADR-005 : lignes 944-1010 ; ADR-001, ADR-002, ADR-008, `TESTING.md` non lus.
- Le code Rust : aucun fichier. Les indices `D-xx` ont été comparés au texte d'AUD-08 pour sept entrées seulement.
- Cinq des huit lectures « suivie par le Rust » n'ont pas été comparées au texte (P1-01).
- Les 138 points d'index n'ont pas été relus un à un ; 13 fusions, 11 écartés et ceux traités par comparaison de classement avec AUD-04 l'ont été. Les 71 points « retenus » n'ont été examinés que par le titre de l'entrée cible.
- Les obligations et lots attachés à chaque entrée (champs `obligations`, `lots`) : seule leur existence est contrôlée (par le script) ; leur pertinence n'a été regardée que pour les entrées échantillonnées.
- La complétude de la recherche indépendante : 26 clauses sur 1626 et six sections lues ne couvrent pas le contrat ; l'absence d'autres ambiguïtés non relevées n'est pas établie.
- Aucun outil de preuve, aucun build n'a été exécuté (hors du script du producteur et de scripts de lecture).


---

# Second tour (remise corrigée d7c140f0)

Le producteur a corrigé son registre (101 ambiguïtés). J'ai fusionné `formal-v5/aud-05` dans ma branche sans toucher à ses fichiers et relu les corrections contre le texte source (`fced071d`). Le premier tour ci-dessus est inchangé.

## S1. Reproduction et contrôles ajoutés

`python3 formal/specification/audit/aud-05/check_ambiguities.py` rejoué depuis la racine et depuis `/tmp` : sortie identique (`errors: 0`, code 0) et identique à `AUD-05.md` §14 : 101 ambiguïtés, 283 lectures admissibles et 4 exclues, 5 bloquantes, 66 structurantes, 28 locales, 2 rédactionnelles, trace 75 / 44 / 9 / 2 / 8, 9 questions proposées, renvois AUD-04 19 et AUD-06 8, 75 liens CT sur 46 entrées.
Les décomptes sont cohérents entre `AUD-05.md` (§2, §4, §14), `ambiguities.yaml` (bloc `counts`) et le script ; j'ai recomparé à la main le tableau Q × gravité et les listes par gravité.
Contrôles ajoutés au script (lus) : étiquette de lecture contre `fail_closed_reading`, existence des `D-xx` dans AUD-08, plage de lignes d'au plus 15, clause source obligatoire pour « suivie par le Rust », au moins deux lectures admissibles, clauses d'un point d'origine perdues, liens CT valides et couvrant le triage d'AUD-04, exécution depuis tout répertoire. Je n'ai **pas** rejoué le contrôle négatif du producteur (§11, 17 erreurs) : sa description est plausible, non reproduite.

## S2. Décision par constat

| Constat | Décision | Preuve |
| --- | --- | --- |
| P1-01 | **levé** | `AMB-01` L3, `AMB-36` L2 et `AMB-63` L2 sont maintenant des « lectures exclues par le texte » avec la clause (C-11.2-14, C-06.1-12/13, C-15.2-70) et ne comptent plus parmi les lectures admissibles ; j'ai relu les trois clauses : l'exclusion est exacte. `AMB-36` L1 et L3 sont reformulées sur « décision d'acceptation » (règle 5). L'étiquette « suivie par le Rust » est retirée d'`AMB-03` L3 et portée par quatre lectures seulement (`AMB-08` L1, `AMB-13` L2, `AMB-56` L1, `AMB-57` L1), chacune avec un champ `supported_by` (clauses) ; contrôlé dans le YAML. Réserve : je n'ai pas relu le texte de ces quatre clauses de soutien. |
| P1-02 | **levé** | `AMB-77` réécrite sur « une seule doit être annoncée » et la portée de « refusés » ; l'ancienne lecture est L4, exclue par C-04.3-06 (§4.3, l. 644-649), plus étiquetée fail-closed. Texte du §4.3 relu : exact. |
| P1-03 | **levé** | `AMB-01` L4 (valeur brute à zéro, séquence conservée), L5 (cas défavorable : la réinscription publie une valeur non nulle, séquence strictement supérieure sans handshake réel) et L6 (séquence remise à zéro) ; `AMB-05` L4 (côté Orion). Lectures distinctes, codables, L5 est bien le cas défavorable pour la sûreté et est rapproché de C-11.2-17 ; sources C-12.3-61/62 (l. 1968-1973) conformes à ce que j'avais lu. |
| P1-04 | **levé** (réserve P2-N2) | 14 entrées requalifiées `structurante`, chacune avec une phrase « Gravité : … » qui dit pourquoi. J'en ai examiné 10 : `AMB-24`, `35`, `47`, `55`, `64`, `69`, `70`, `82`, `88`, `91` ; la justification est conforme à la définition du §1 (verdict ou ensemble d'exécutions) pour 9 ; `AMB-88` (liste de scénarios à atteindre) est à la limite et `AMB-69` garde « effet local » dans son texte à côté de « structurante » (incohérence de rédaction). Pas de sur-classement net. `AMB-93` (valeur `0` du mode) est séparée et `structurante`. |
| P1-05 | **levé** (réserve P2-N1) | Critère unique écrit au §1 point 5 ; un seul champ `fail_closed_reading`, étiquette dérivée, divergence = erreur du script ; `AMB-30` : L2 (durabilité non supposée), `AMB-31` : L2, `AMB-36` : L3 : conforme au critère « moins de garanties, puis plus de refus ». 12 entrées « sans objet » nommées au §1 (AMB-34, 35, 56, 59, 66, 69, 79, 80, 83, 84, 85, 86). |
| P2-01 | levé | `AMB-04` ne garde que début et fin du délai (trois lectures nouvelles) ; cadence dans `AMB-08` ; renvois croisés. |
| P2-02 | levé | `AMB-92` (origine `IDX-A-26`, C-06.1-11 citée) : trois lectures distinctes (échéance au rang 3 seulement, réévaluée à la consommation, origine des 45 s). Citations vérifiées par le script ; texte conforme. |
| P2-03 | **levé** | `IDX-C-28` retenu (`AMB-101`) ; part pare-feu d'`IDX-C-46` renvoyée à AUD-06 (`REN-26`). `IDX-C-21` et `IDX-C-27` : voir S4. |
| P2-04 | levé avec réserve | Scission Q-13 / Q-17 et Q-16 / Q-18 faite et mieux délimitée ; `AMB-22` en Q-07 (cœur de la question, avec `REN-23`), `AMB-69` en Q-08, `AMB-16` et `AMB-19` en Q-11, `AMB-81`, `84`, `85` en Q-18, `AMB-07` et `AMB-90` en Q-13. Q-13 reste large (16 entrées dont `AMB-45`, `AMB-59`, `AMB-86`) : P3-N4. |
| P2-05 | levé sous réserve | Phrase fausse supprimée, §4.3, §10, §16, §20.1, §22 déclarés rouverts (§12) ; `AMB-41`, `42`, `43`, `48`, `74` ne sont plus dans le cas ; non revérifié que ces lectures ont été refaites (sauf `AMB-77`, correcte). |
| P2-06 | levé | `AMB-39` requalifiée `structurante` avec la justification (code et forme s'écrivent à partir du texte). 5 bloquantes restent (`AMB-01`, `02`, `03`, `30`, `41`). |
| P2-07 | levé | `AMB-12`, `46`, `31`, `41` (scindée en L3 et L4), `77` reformulées ; `AMB-31` L2 lue : cohérente. |
| P2-08 | levé | `AMB-89` : étiquette dérivée du champ (L2) ; le script rejette toute divergence ; 12 entrées sans objet dites. |
| P2-09 | levé | Contrôles listés en S1 ; lus dans le script. |
| P2-10 | levé | `AMB-44` : tableau « ligne, condition, obligation » pour sept lignes. |
| P2-11 | levé | `AMB-93` distincte ; relue (S3). |
| P3-01 à P3-06 | levés | `AMB-30` (D-07 retiré dit tel), `AMB-84` (nature, C-21-64/65), `AMB-69` (ADR-008 non lu, dit), `AMB-72` L2 (source AGENTS.md l. 142), `AMB-41` (nature, Q-03 mentionnée), `AMB-63` (doublon C-15.2-71/72 signalé). |
| M-01 | levé | voir P1-03. |
| M-02 | levé | `AMB-94` (Q-02, structurante, liens CT-32/33/34) : trois lectures distinctes sur le chemin de la renégociation à 150 s ; la lecture fail-closed L1 (tunnel, réparation inopérante après redémarrage) est bien le cas défavorable. |
| M-03 | levé | `AMB-95`. |
| M-04 | levé | `AMB-96` (locale). |
| M-05 | levé | `AMB-97` (locale). |
| M-06 | levé | `AMB-98` (structurante). |
| M-07, M-08 | levés | `AMB-92`, `AMB-93`. |

## S3. Entrées nouvelles `AMB-92` à `AMB-101` (relues en entier)

Citations : exactes (script et vérification de plusieurs au texte : l. 915, 2255, 1860, 779-784, 659, 683-685, 1234, 2770-2772). Lectures distinctes et codables pour les dix entrées ; `AMB-92`, `93`, `94`, `98`, `100` sans réserve. Réserves :
- `AMB-95` : la lecture fail-closed est L3 (permis libéré à l'issue de la transaction, la connexion restant ouverte), alors que le permis ne protège le plus que si on le garde jusqu'à la fermeture (L1) : l'étiquette ne suit pas le critère (P2-N1).
- `AMB-98` : L1 (big-endian partout) est étiquetée fail-closed alors que L2 (ordre non fixé) suppose moins de garanties (P2-N1).
- `AMB-101` est `locale` alors que son effet est l'ensemble des états d'identité atteignables après un crash pendant la promotion, de même famille qu'`AMB-30` et `AMB-63` (structurantes) : à requalifier ou justifier (P2-N2).
- `AMB-97` L1 (« profil de configuration par défaut de la bibliothèque ») n'a pas d'appui dans le texte ; lecture à justifier ou retirer (P3-N3).
- `AMB-96` L2 (« bornes fermées des deux côtés ») ne se distingue de L1 que par l'absence de priorité ; codable mais faible.
- `AMB-99` (datation, préséance) : nature « autre », recouvre en partie `CT-04`, `CT-07`, `CT-22` d'AUD-04 ; la référence croisée est explicite, ce qui satisfait la règle du coordinateur.

## S4. Points contestés : `IDX-C-21` et `IDX-C-27` (décision)

**Je tranche : écart accepté pour les deux. Mon objection P2-03 est levée sur ces deux points.**
- `IDX-C-21` : `C-17.1-33` (l. 2690) dit seulement « Les lignes en gras sont celles que la v4 n'avait pas, ou n'avait qu'en partie » : citation exacte. Sans le texte de la v4 (hors périmètre ; AUD-02 compare l'ADR, non le corps du code v4), aucune lecture alternative modélisable ne peut être codée, et aucune obligation ne porte sur ce partage.
- `IDX-C-27` : le catalogue (introduction, l. 12-13) ne fait intervenir la migration v4 que par le refus des anciens formats et l'absence de repli : vérifié. Les deux mesures de la fenêtre (C-18-28 contre C-21-43) ne sont l'observable d'aucune obligation.
- Les deux lots sont désormais alignés : AUD-04 corrigé (`6273c9db`, triage B04b-21 et B04b-27) les écarte aussi. Mon incompatibilité du §6 n'existe plus pour ces deux points. Réserve : la décision repose sur l'absence d'obligation du catalogue concernée ; si une obligation sur la fenêtre de migration était ajoutée, il faudrait rouvrir `IDX-C-27`.

## S5. Frontière avec AUD-04

- **Liens `ct_links`** : 12 liens tirés (graine 20261207) et confrontés au titre de la contradiction dans `conflicts.yaml` (`6273c9db`) : `AMB-11/CT-02`, `AMB-16/CT-09`, `AMB-21/CT-50`, `AMB-23/CT-06`, `AMB-45/CT-52`, `AMB-49/CT-19`, `AMB-50/CT-30`, `AMB-51/CT-43`, `AMB-89/CT-51`, `AMB-94/CT-34`, `AMB-99/CT-04` pertinents ; `AMB-15/CT-08` : lien faible (l'unité « Gio » et le point de départ des durées sont deux objets, le lien ne tient que par l'origine `IDX-B-06`) : à vérifier, sans conséquence sur les lectures. Le script impose en outre que tout CT que le triage d'AUD-04 rattache à un point retenu ou fusionné figure dans l'entrée.
- **47 points renvoyés par AUD-04 à AUD-05** : vérifiés par script (47 sur 47 `retenue` ou `fusionnée`, aucun écarté ou renvoyé) ; 8 tirés et relus (`B03-16`, `B03-20`, `B04a-21`, `B04a-27`, `B04b-44`, `B04b-56`, `B04b-59`, `B04b-64`) : l'entrée cible porte bien le sujet. Remarque côté AUD-04 : les notes de `B04b-56`, `B04b-59` (et le passage « AUD-05 les écarte » de sa fin) restent celles de la première remise d'AUD-05 ; AUD-05 retient maintenant ces points (`AMB-99`, `AMB-93`). Texte périmé à corriger côté AUD-04, non côté AUD-05.
- Classement des écartés et des renvois : plus de point classé de façon incompatible ou non traité.

## S6. Constats nouveaux

- **P2-N1 · Le critère unique de fail-closed se contredit lui-même et s'applique mal à `AMB-95`, `AMB-98` et à `AMB-01`.** Le critère (§1 point 5) enchaîne « suppose le moins de garanties » puis « impose le plus de refus à garanties égales » ; ces deux clauses pointent des lectures différentes. Conséquence : `AMB-95` (L3 alors que L1 protège le plus), `AMB-98` (L1 alors que L2 suppose moins), `AMB-01` (L2 suppose que la valeur brute du backend est monotone, alors que L1 et L5 n'ont pas cette hypothèse). Les entrées visées par P1-05 sont, elles, conformes. *Correction* : préciser l'ordre d'application des deux clauses et revoir ces trois entrées, ou ne plus désigner de lecture quand elles divergent. Non bloquant : l'étiquette est dite non décisive.
- **P2-N2 · Gravité résiduelle** : `AMB-101` (`locale`, mais effet d'ensemble d'états après crash) à requalifier ; `AMB-69` garde « effet local » dans ses effets alors qu'elle est `structurante` ; `AMB-88` à la limite.
- **P3-N3** : `AMB-97` L1 sans appui textuel.
- **P3-N4** : Q-13 (16 entrées) reste hétérogène.

## S7. Avis final

**Accepté avec réserves.** Toutes mes objections P1 (P1-01 à P1-05) sont **levées** par moi (`DEC-13`) : les lectures exclues sont identifiées comme telles avec la clause, `AMB-77` est corrigée, les lectures de réinscription sont ajoutées, 14 gravités sont requalifiées avec justification et le critère fail-closed est unique et contrôlé. Il ne reste aucun P0 ni P1. Les entrées citées (`AMB-01`, `30`, `31`, `35`, `36`, `46`, `63`, `77`) peuvent être utilisées par la suite comme énoncés sous réserve que les lectures marquées « exclues » ne soient pas arbitrées comme lectures du texte.

Réserves (à traiter à l'occasion d'une prochaine passe, sans bloquer l'avis) : P2-N1, P2-N2, P3-N3, P3-N4, la lecture faible `AMB-96` L2, le lien `AMB-15/CT-08`, et les textes périmés d'AUD-04 signalés en S5.

## S8. Ce que je n'ai pas revérifié au second tour

- Les entrées corrigées autres que celles listées en S2 et S3 (environ 80 sur 101) ne sont relues que par le script, la comparaison `AUD-05.md` / YAML (les décomptes) et les extraits ci-dessus ; en particulier les 4 clauses `supported_by` des lectures « suivie par le Rust » et les 27 `locale` restantes.
- Les corrections de P2-05 (réouverture du §4.3, §10, §16, §20.1, §22 pour les entrées structurantes) : seul `AMB-77` a été confronté au texte.
- Le contrôle négatif du producteur (17 erreurs) n'a pas été rejoué ; les nouveaux contrôles du script ont été lus mais non mis en défaut.
- Les 12 « sans objet » : liste lue, entrées non relues une à une.
- Les liens CT : 12 sur 75 contrôlés ; le triage d'AUD-04 est lu par script et par ses notes, non par re-lecture des 58 contradictions.
- Toujours non vérifiés : le code Rust, ROTATION-CERTIFICATS.md hors §4, ADR hors §6 et §7 d'ADR-005, ADR-001, ADR-002, ADR-008.
